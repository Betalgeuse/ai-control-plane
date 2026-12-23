"""The impact preview of a cap policy change, and the gate that every policy save passes.

A change that can suspend someone (a lower cap, another service, automatic mode, a different period, ...) is saved only
after an administrator saw who it would suspend. The Caps API evaluates the change (POST /v1/caps/policy/preview, same
code as its enforcement run); this module decides when a preview is needed and binds the save to what was confirmed:

- preview(): the body the save would send, the Caps API's answer for it, blockers, and a token describing what was shown.
- authorize(): the save. The preview runs again and the save is refused when the values or the Caps policy differ from
  the confirmed ones, or when the new answer holds anyone (or an added service for anyone) that was not shown. Fewer
  people is fine: usage moves all the time.

Changes that can only loosen (a higher cap, a service off, manual review, notify only) need no preview, so missing
telemetry never stops anyone from loosening a cap. A Caps API older than 1.9.0 has no preview: saves work as before,
except that Gemini Platform cannot be newly turned on, because the control plane cannot confirm its own protection.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import threading
import time

from ..caps_client import CapsApiError, api_error_for
from ..httpkit import ApiError
from ..security import is_service_account, uid_for
from . import caps_governance, caps_identity, caps_rules
from .base import to_int

PREVIEW_PATH = "/v1/caps/policy/preview"
ENDPOINTS = (("POST", PREVIEW_PATH),)

SERVICE_FIELDS = ("default_block_services", "metered_surfaces")
CAP_FIELDS = ("cost_cap", "token_cap", "request_cap")
PLATFORM = "gemini_platform"
GEMINI_ENTERPRISE = "gemini_enterprise"
MISSING_GE_REASON = "telemetry_missing:gemini_enterprise"
_ADVISORY_LOGGING_MISSING_GE = (
    "Gemini Enterprise usage telemetry is unavailable on a Cloud Logging hub; proceeding covers Antigravity and "
    "Gemini Platform telemetry only."
)
_ADVISORY_MANUAL_MISSING_GE = (
    "Gemini Enterprise usage telemetry is unavailable right now; verify the change before enforcing."
)
_ADVISORY_NON_GE_MISSING_GE = (
    "Gemini Enterprise usage telemetry is unavailable, but this change only touches non-Gemini Enterprise surfaces "
    "or cost/token limits."
)
_ADVISORY_SA_CONFIRMED_EMPTY = (
    "No usage has been recorded yet for this period; service account impact was explicitly confirmed."
)
# Policy fields whose value decides who is over a cap; the confirmed preview is bound to them.
BASE_FIELDS = CAP_FIELDS + SERVICE_FIELDS + (
    "currency", "period", "window", "reset_timezone", "reset_time", "reset_weekday", "reset_day", "cycle_days",
    "cycle_start", "enforcement_mode", "enforcement_backend", "cap_scope", "exclude_included_quota", "project_defaults",
    "wtu_anchor_project", "wtu_edition", "wtu_location", "service_account_caps", "workspace_timezone",
    "block_batch_prediction", "group_resolution")
KINDS = ("user", "service_account", "workforce")
# Groups of the Caps answer that hold people a run does not suspend now but a later one can.
PENDING_GROUPS = ("deferred", "held", "review")
EFFECTS = ("denied_next_run", "denied_later", "held", "review_queue")
MAX_ROWS = 200

MESSAGES = {
    "preview_required": "Review who this change would suspend before you save it.",
    "preview_stale": "The impact changed since you reviewed it, so nothing was saved. Review it again.",
    "preview_indeterminate": "The impact of this change cannot be determined right now, so nothing was saved.",
    "self_protection_unconfirmed": ("The Caps API has not confirmed that the service account of this control plane is "
                                    "protected, so Gemini Platform blocking could stop the control plane itself. Nothing "
                                    "was saved."),
    "caps_upgrade_required": caps_identity.UPGRADE_MESSAGE,
    "unavailable": "The Caps API is unavailable, so the change was not applied. Try again later.",
}


def _error(code):
    return ApiError(code, MESSAGES[code])


# ---------------------------------------------------------------------------------------------------------------
# Which changes can suspend someone
# ---------------------------------------------------------------------------------------------------------------

def _norm(name, value):
    if name in SERVICE_FIELDS:
        return sorted({str(s) for s in value or ()})
    if name in CAP_FIELDS:
        return float(value or 0)
    if name == "block_batch_prediction":
        return bool(value)
    if name == "currency":
        return str(value or "").upper()
    if name == "group_resolution":
        return str(value or "priority")   # an older Caps API: priority decides
    if name == "user_warning_thresholds":
        return sorted({to_int(v) for v in value or ()})
    return value


def _relaxes(name, old, new):
    """True only when going from old to new can never put someone over a cap or into a block. Zero caps are unlimited."""
    if name in CAP_FIELDS:
        return new == 0 or (old > 0 and new > old)
    if name in SERVICE_FIELDS:
        return set(new) <= set(old)
    if name == "user_warning_thresholds":
        return True   # a warning level never suspends anyone
    # group_resolution can suspend people in both directions: with priority the first group may leave a limit to the
    # default cap that another group sets higher.
    return (name, new) in (("enforcement_mode", "manual"), ("enforcement_backend", "notify_only"),
                           ("block_batch_prediction", False),
                           ("service_account_caps", "explicit_only"), ("exclude_included_quota", True))


def risky_fields(current, body):
    """The fields of a PUT body that differ from the current policy and are not provably a relaxation."""
    out = []
    for name in sorted(body):
        old, new = _norm(name, current.get(name)), _norm(name, body[name])
        if old != new and not _relaxes(name, old, new):
            out.append(name)
    return out


def added_services(current, body):
    out = []
    for name in SERVICE_FIELDS:
        if name in body:
            out += [s for s in _norm(name, body[name]) if s not in _norm(name, current.get(name)) and s not in out]
    return out


# ---------------------------------------------------------------------------------------------------------------
# The Caps answer in the page's shape
# ---------------------------------------------------------------------------------------------------------------

def _rows(items):
    out = []
    for item in items or ():
        row = item if isinstance(item, dict) else {"email": item}
        email = str(row.get("email") or "").strip().lower()
        if not email:
            continue
        out.append({"uid": uid_for(email), "email": email, "principalType": row["principal_type"]
                    if row.get("principal_type") in KINDS else caps_governance.principal_type(email),
                    "projects": [str(p) for p in row.get("projects") or () if isinstance(p, str)],
                    "services": [str(s) for s in row.get("services") or () if isinstance(s, str)],
                    # A permission added to an existing denial (batch prediction jobs) is shown like an added service.
                    "addedServices": [str(s) for name in ("added_services", "added_operations")
                                      for s in row.get(name) or () if isinstance(s, str)],
                    "cost": row.get("cost"), "limit": row.get("limit"), "currency": row.get("currency"),
                    "effect": row.get("effect") if row.get("effect") in EFFECTS else None,
                    "caused": row.get("caused_by_change") is not False,   # an answer without the field counts as caused
                    "incomplete": bool(caps_rules.unmetered(row)) or row.get("amount_incomplete") is True, "reason": str(row.get("reason") or "")[:200] or None})
    return out


def _projects(items):
    """Project hard caps the change would trip: such a cap stops everyone in the project."""
    return [{"project": str(p["project"]), "services": [str(s) for s in p.get("services") or ()],
             "amount": p.get("amount"), "spent": p.get("current_spend"), "currency": p.get("currency"),
             # A cap that is enforced already can get wider: more services, or service accounts as well.
             "enforced": p.get("already_enforced") is True,
             "addedServices": [str(s) for s in p.get("added_services") or ()],
             "stopsServiceAccounts": p.get("stops_service_accounts") is True,
             "removedExceptions": [str(e) for e in p.get("removed_exceptions") or ()]}
            for p in items or () if isinstance(p, dict) and p.get("project")]


def _counts(raw, rows):
    raw = raw if isinstance(raw, dict) else {}
    listed = {k: sum(1 for r in rows if r["principalType"] == k) for k in KINDS}
    return {k: max(to_int(raw.get(k)), listed[k]) for k in KINDS}


def _pending(data, suspend):
    """People a run holds back now and a later one can suspend, each once. With manual review the Caps API lists the
    same people under would_suspend and review, and they are already shown there."""
    seen, out = {r["uid"] for r in suspend}, []
    for name in PENDING_GROUPS:
        for row in _rows(data.get(name)):
            if row["uid"] not in seen:
                seen.add(row["uid"])
                out.append(dict(row, group=name))
    return out


def _caused(rows):
    return [r for r in rows if r["caused"]]


def _ask(client, body, caused_only=False):
    """The normalized preview, or raises CapsApiError. Anything but an explicit true is "not determinate"."""
    data = client.write("POST", PREVIEW_PATH, body, invalidate=False)
    data = data if isinstance(data, dict) else {}
    counts = data.get("counts") if isinstance(data.get("counts"), dict) else {}
    suspend, extend = _rows(data.get("would_suspend")), _rows(data.get("would_extend"))
    if caused_only:   # a rule change: people who are over another cap anyway are not its impact
        suspend, extend = _caused(suspend), _caused(extend)
    pending = _pending(data, suspend)
    if caused_only:
        pending = _caused(pending)
    held_back = sum(sum(_counts(counts.get(name), ()).values()) for name in ("deferred", "held"))
    return {"determinate": data.get("determinate") is True,
            "reasons": [str(r.get("code") or r.get("message") or r) if isinstance(r, dict) else str(r)
                        for r in data.get("reasons") or ()][:20],
            "enforcementMode": data.get("enforcement_mode"), "truncated": bool(data.get("truncated")),
            "revision": data.get("policy_revision") if isinstance(data.get("policy_revision"), (str, int)) else None,
            "suspend": suspend, "extend": extend, "pending": pending, "restore": _rows(data.get("would_restore")),
            "protected": _rows(data.get("protected_skipped")),
            "projects": _projects([p for p in data.get("would_block_projects") or () if not caused_only or not
                                   isinstance(p, dict) or p.get("caused_by_change") is not False]),
            "confirmation": data["confirmation"] if isinstance(data.get("confirmation"), dict) and
            data["confirmation"].get("required") else None,
            "incomplete": _rows(data.get("amount_incomplete")),
            "counts": {"suspend": _counts(None if caused_only else counts.get("suspend"), suspend),
                       "restore": _counts(counts.get("restore"), _rows(data.get("would_restore"))),
                       "extend": len(extend) if caused_only else max(len(extend), sum(_counts(counts.get("extend"),
                                                                                             extend).values())),
                       # The lists can be cut; the counts are not. "review" repeats would_suspend, so it is not added.
                       "pending": max(len(pending), held_back) if data.get("truncated") and not caused_only
                       else len(pending),
                       "protectedSkipped": max(to_int(counts.get("protected_skipped")),
                                               len(data.get("protected_skipped") or ()))}}


# ---------------------------------------------------------------------------------------------------------------
# What was confirmed (the token), and whether a new answer is still covered by it
# ---------------------------------------------------------------------------------------------------------------

def _digest(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def _base_digest(current):
    return _digest({name: _norm(name, current.get(name)) for name in BASE_FIELDS})


def _impacted(answer):
    """One short key per person (and added service) the change can cut off now or in a later run."""
    keys = {r["uid"][:10] for r in answer["suspend"] + answer["pending"]}
    keys |= {"project:%s:%s" % (p["project"], s) for p in answer["projects"]
             for s in p["services"] + p["addedServices"] + p["removedExceptions"] +
             (["accounts"] if p["stopsServiceAccounts"] else []) + [""]}
    keys |= {"%s+%s" % (r["uid"][:10], s) for r in answer["extend"] for s in (r["addedServices"] or [""])}
    return sorted(keys)


def _total(answer):
    return sum(answer["counts"]["suspend"].values()) + answer["counts"]["extend"] + answer["counts"]["pending"] + \
        len(answer["projects"])


def _sa_total(answer):
    suspend = (answer.get("counts") or {}).get("suspend") or {}
    return int(suspend.get("service_account") or 0)


def _usage_source(ctx, feats=None):
    src = (feats or {}).get("usageSource")
    if isinstance(src, str) and src:
        return src
    try:
        status = caps_governance.caps_api_status(ctx, probe=False)
        if status.get("usageSource"):
            return status["usageSource"]
        if not status.get("reachable"):
            status = caps_governance.caps_api_status(ctx, probe=True, probe_usage_tz=False)
            return status.get("usageSource")
    except Exception:  # pylint: disable=broad-except
        return None
    return None


def _touches_ge_requests(current, body, risky, added):
    """True when a policy change could tighten enforcement driven by Gemini Enterprise request counts."""
    if GEMINI_ENTERPRISE in (added or ()):
        return True
    effective = dict(current or {}, **(body or {}))
    surfaces = set(effective.get("metered_surfaces") or effective.get("default_block_services") or ())
    if GEMINI_ENTERPRISE not in surfaces:
        return False
    # Changes strictly limited to cost/token caps or non-GE surface toggles do not read GE request telemetry.
    non_ge_only = {"cost_cap", "token_cap", "currency", "default_block_services", "metered_surfaces",
                   "block_batch_prediction", "user_warning_thresholds", "exclude_included_quota"}
    return not (set(risky or ()) <= non_ge_only)


def _rule_touches_ge_requests(target, rule):
    if target == "project":
        return False
    rule = rule if isinstance(rule, dict) else {}
    metered = rule.get("metered_services")
    if metered is not None and GEMINI_ENTERPRISE not in metered:
        return False
    svc_caps = rule.get("service_caps") if isinstance(rule.get("service_caps"), dict) else {}
    ge_cap = svc_caps.get(GEMINI_ENTERPRISE) if isinstance(svc_caps.get(GEMINI_ENTERPRISE), dict) else {}
    return bool(float(rule.get("request_cap") or 0) > 0 or float(ge_cap.get("request_cap") or 0) > 0)


TOKEN_TTL = 600
_TOKEN_MAX_LEN = 65536
_TOKEN_PURPOSE = b"control-plane/caps-policy-preview"
_EPHEMERAL_LOCK = threading.Lock()
_EPHEMERAL_KEY = None


def _ephemeral_key():
    global _EPHEMERAL_KEY  # pylint: disable=global-statement
    if _EPHEMERAL_KEY is None:
        with _EPHEMERAL_LOCK:
            if _EPHEMERAL_KEY is None:
                _EPHEMERAL_KEY = os.urandom(32)
    return _EPHEMERAL_KEY


def _token_key(ctx=None):
    """Derives an HMAC-SHA256 signing key from the app's session secret (or Caps API key when running under IAP
    without SESSION_SECRET, or a process-local random secret in tests/local runs without either)."""
    app = getattr(ctx, "app", None) if ctx is not None else None
    environ = getattr(app, "environ", None)
    raw = ""
    if environ is not None and hasattr(environ, "get"):
        raw = str(environ.get("SESSION_SECRET") or "").strip() or str(environ.get("CAPS_API_KEY") or "").strip()
    if not raw:
        client = getattr(app, "caps_client", None)
        for attr in ("api_key", "_api_key"):
            api_key = getattr(client, attr, None)
            if isinstance(api_key, str) and api_key.strip():
                raw = api_key.strip()
                break
    seed = raw.encode("utf-8") if raw else _ephemeral_key()
    return hmac.new(seed, _TOKEN_PURPOSE, hashlib.sha256).digest()


def _b64e(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _token(body, current, answer, ctx=None, now=None):
    ts = int(time.time() if now is None else now)
    doc = {"v": 2, "iat": ts, "exp": ts + TOKEN_TTL, "b": _digest(body), "p": _base_digest(current),
           "d": answer["determinate"], "n": _total(answer), "sa": _sa_total(answer),
           "t": answer["truncated"], "k": _impacted(answer)}
    payload = _b64e(json.dumps(doc, separators=(",", ":"), sort_keys=True).encode("ascii"))
    mac = _b64e(hmac.new(_token_key(ctx), payload.encode("ascii"), hashlib.sha256).digest())
    return "%s.%s" % (payload, mac)


def _covered(token, body, current, answer, ctx=None, now=None):
    try:
        if not isinstance(token, str) or not token or len(token) > _TOKEN_MAX_LEN or token.count(".") != 1:
            return False
        payload, mac = token.split(".")
        expected = _b64e(hmac.new(_token_key(ctx), payload.encode("ascii"), hashlib.sha256).digest())
        if not hmac.compare_digest(mac.encode("ascii"), expected.encode("ascii")):
            return False
        doc = json.loads(_b64d(payload))
        if not isinstance(doc, dict) or doc.get("v") != 2:
            return False
        exp = doc.get("exp")
        ts = int(time.time() if now is None else now)
        if isinstance(exp, bool) or not isinstance(exp, int) or exp <= ts:
            return False
        if doc["b"] != _digest(body) or doc["p"] != _base_digest(current):
            return False
        if doc["d"] and not answer["determinate"]:
            return False
        if not doc["d"] and answer["determinate"] and (
                _total(answer) > doc["n"] or _sa_total(answer) > int(doc.get("sa") or 0)):
            return False   # the unknown impact is known now, and it is more than was shown
        if doc["t"] or answer["truncated"]:
            if _sa_total(answer) > int(doc.get("sa") or 0):
                return False   # truncated preview: service account count must never grow silently
            return _total(answer) <= doc["n"]   # the lists are cut; the exact counts still bind
        return set(_impacted(answer)) <= set(doc["k"])
    except (ValueError, KeyError, TypeError, AttributeError, binascii.Error, UnicodeError):
        return False


# ---------------------------------------------------------------------------------------------------------------
# Preview and save
# ---------------------------------------------------------------------------------------------------------------

class Change:
    """One policy change: the PUT body, the policy it starts from, and why it cannot be saved (blockers)."""

    def __init__(self, ctx, body):
        self.ctx, self.body = ctx, body
        self.client = caps_governance._require_client(ctx)  # pylint: disable=protected-access
        self.current, self.risky, self.added, self.blockers, self.advisories, self.answer = {}, [], [], [], [], None
        self.supported = False
        self.protection = None
        self.feats = {}
        if not body:
            return
        feats = caps_identity.features(ctx, fresh=True)
        self.feats = feats
        self.supported = caps_identity.POLICY_PREVIEW in feats["capabilities"]
        if feats["known"] and ((not self.supported and "service_account_caps" in body)
                               or (body.get("block_batch_prediction") and caps_identity.BATCH_BLOCK
                                   not in feats["capabilities"])):
            self.blockers.append("caps_upgrade_required")   # it would answer 200 and ignore the field
            return
        if feats["known"] and not self.supported and PLATFORM not in (body.get("default_block_services") or ()):
            return   # an older Caps API: saved as before
        try:
            reply = self.client.get(caps_governance.POLICY_PATH, fresh=True)
        except CapsApiError:
            reply = None
        if reply is None or reply.stale or not isinstance(reply.data, dict):
            # Legacy: the write itself fails closed (503) as before. 1.9.0+: never save against an unknown policy.
            if self.supported or not feats["known"]:
                self.blockers.append("unavailable")
            elif PLATFORM in (body.get("default_block_services") or ()):
                self.blockers.append("caps_upgrade_required")
            return
        self.current = reply.data
        self.risky = risky_fields(self.current, body)
        self.added = added_services(self.current, body)
        if not self.risky:
            return
        if not feats["known"]:
            self.blockers.append("unavailable")
        elif not self.supported:
            if PLATFORM in self.added:
                self.blockers.append("caps_upgrade_required")
        elif self._blocks_platform():
            self.protection = caps_identity.ensure_self_protected(ctx.app, fresh=True)
            if self.protection["status"] != "confirmed":
                self.blockers.append("self_protection_unconfirmed")

    @property
    def required(self):
        return bool(self.risky) and self.supported

    def _blocks_platform(self):
        return PLATFORM in (dict(self.current, **self.body).get("default_block_services") or ())

    def run(self):
        """Asks the Caps API. A failed preview is an unknown impact, not an empty one."""
        self.answer = _ask(self.client, self.body)
        if not self.answer["determinate"]:
            accepted, advisory = self._acceptable_indeterminate()
            if not accepted:
                self.blockers.append("preview_indeterminate")
            elif advisory:
                self.advisories.append(advisory)
        return self.answer

    def _acceptable_indeterminate(self):
        """Returns (accepted, advisory) when determinate is False.

        Real degraded/unreadable/truncated telemetry ALWAYS fails closed (False). Only `telemetry_empty` (in manual
        mode) and `telemetry_missing:gemini_enterprise` (on a logging-mode hub, when only non-GE surfaces or
        cost/token caps change, or in manual mode) may proceed with explicit operator confirmation."""
        reasons = set(self.answer["reasons"])
        if not reasons or not (reasons <= {"telemetry_empty", MISSING_GE_REASON}):
            return False, None
        mode = dict(self.current, **self.body).get("enforcement_mode")
        if MISSING_GE_REASON not in reasons:
            return (True, None) if mode == "manual" else (False, None)
        if "telemetry_empty" in reasons and mode != "manual":
            return False, None
        if _usage_source(self.ctx, self.feats) == "logging":
            return True, _ADVISORY_LOGGING_MISSING_GE
        if mode == "manual":
            return True, _ADVISORY_MANUAL_MISSING_GE
        if not _touches_ge_requests(self.current, self.body, self.risky, self.added):
            return True, _ADVISORY_NON_GE_MISSING_GE
        return False, None

    def _nothing_measured_yet(self):
        """Backwards-compatible predicate delegating to _acceptable_indeterminate()."""
        return self._acceptable_indeterminate()[0]


def _public(answer):
    """The answer of the Caps API for the page."""
    return {"determinate": answer["determinate"], "reasons": answer["reasons"], "counts": answer["counts"],
            "wouldSuspend": answer["suspend"][:MAX_ROWS], "wouldRestore": answer["restore"][:MAX_ROWS],
            "wouldExtend": answer["extend"][:MAX_ROWS], "pending": answer["pending"][:MAX_ROWS],
            "protectedSkipped": answer["protected"][:MAX_ROWS], "blockProjects": answer["projects"],
            "amountIncomplete": answer["incomplete"][:MAX_ROWS], "confirmation": answer["confirmation"],
            "truncated": answer["truncated"] or any(len(answer[k]) > MAX_ROWS for k in ("suspend", "restore")),
            "enforcementMode": answer["enforcementMode"]}


def _audit(answer, **extra):
    counts = answer["counts"]
    return dict(extra, determinate=answer["determinate"], reasons=answer["reasons"],
                suspend=sum(counts["suspend"].values()), suspendByType=counts["suspend"], extend=counts["extend"],
                pending=counts["pending"], projects=len(answer["projects"]))


def preview(ctx, body):
    change = Change(ctx, body)
    out = {"supported": change.supported, "required": change.required, "fields": sorted(body),
           "riskyFields": change.risky, "addedServices": change.added, "determinate": None, "reasons": [],
           "counts": None, "wouldSuspend": [], "wouldRestore": [], "wouldExtend": [], "pending": [],
           "protectedSkipped": [], "blockProjects": [], "amountIncomplete": [], "confirmation": None, "truncated": False, "enforcementMode": None, "token": None,
           "selfProtection": change.protection}
    if change.required:
        try:
            answer = change.run()
        except CapsApiError as err:
            raise api_error_for(err)
        out.update(_public(answer))
        out["enforcementMode"] = answer["enforcementMode"] or dict(change.current, **body).get("enforcement_mode")
        if not change.blockers:
            out["token"] = _token(body, change.current, answer, ctx=ctx)
        if change.advisories:
            out["advisories"] = list(dict.fromkeys(change.advisories))
            for adv in out["advisories"]:
                ctx.warn("caps_api:" + PREVIEW_PATH, "preview_partial_telemetry", adv)
    out["blockers"] = [{"code": code, "message": MESSAGES[code]} for code in dict.fromkeys(change.blockers)]
    return out


def authorize(ctx, body, token=None):
    """Raises unless `body` may be saved now. Returns what the audit entry records ({"revision", "audit"})."""
    change = Change(ctx, body)
    if change.blockers:
        raise _error(change.blockers[0])
    if not change.required:
        return {"revision": None, "audit": None}
    if not token:
        raise _error("preview_required")
    try:
        answer = change.run()
    except CapsApiError as err:
        raise api_error_for(err)
    if change.blockers:
        raise _error(change.blockers[0])
    if not isinstance(token, str) or not _covered(token, body, change.current, answer, ctx=ctx):
        raise _error("preview_stale")
    return {"revision": answer["revision"], "audit": _audit(answer, fields=change.risky)}


# ---------------------------------------------------------------------------------------------------------------
# Rules: one person, a group or a project hard cap
# ---------------------------------------------------------------------------------------------------------------

def _tightens(target, method, rule, stored, account):
    """Whether saving a rule can block someone who is not blocked today. An explicit block of one identity is not a cap:
    it has its own confirmation. Removing a rule can, because the person falls back to a group or default cap."""
    if method == "DELETE":
        return True
    if target == "project":
        if rule.get("action") != "hard_cap":
            return False
        old = stored or {}
        same = old.get("action") == "hard_cap" and str(old.get("currency") or "").upper() == rule.get("currency") and \
            set(rule.get("services") or ()) == set(old.get("services") or ()) and \
            old.get("service_accounts", "block") == rule.get("service_accounts", "block")
        return not (same and float(rule.get("amount") or 0) >= float(old.get("amount") or 0) > 0)
    if rule.get("type") != "limit":
        return False
    return caps_rules.can_block(rule, account) and not caps_rules.only_raises(stored, rule)


def _blocks_accounts(target, rule):
    if target == "project":
        return rule.get("service_accounts", "block") != "exempt"
    return rule.get("service_account_action") == "block"


def confirm_change(ctx, target, ident, method, rule=None, stored=None):
    """The gate of a rule save (target user, group or project). The server asks the Caps API what the rule would do: when
    it affects nobody the save goes on, otherwise the refusal carries the impact and a token, and the same request with
    that token (previewToken) saves it as long as the impact did not grow. Returns the audit note, or None when nothing
    had to be checked, as with a Caps API older than 1.9.0."""
    feats = caps_identity.features(ctx)
    if feats["known"] and caps_identity.POLICY_PREVIEW not in feats["capabilities"]:
        return None
    account = target == "user" and is_service_account(ident)
    if not _tightens(target, method, rule or {}, stored, account):
        return None
    if not feats["known"]:   # it may be a 1.9.0 whose health answer is missing: never save without asking
        raise _error("unavailable")
    if target == "project" and (rule or {}).get("service_accounts", "block") == "block" and \
            PLATFORM in ((rule or {}).get("services") or (PLATFORM,)):
        if caps_identity.ensure_self_protected(ctx.app, fresh=True)["status"] != "confirmed":
            raise _error("self_protection_unconfirmed")
    change = {"target": target, "id": ident, "method": method}
    if rule is not None:
        change["body"] = rule
    try:
        answer = _ask(caps_governance._require_client(ctx), {"change": change},  # pylint: disable=protected-access
                      caused_only=True)
    except CapsApiError as err:
        raise api_error_for(err)
    # The confirmation the Caps API wants before it lets a service account be blocked is part of the same dialog.
    asks = answer["confirmation"] is not None
    given = ctx.body if isinstance(getattr(ctx, "body", None), dict) else {}
    if answer["determinate"] and not _total(answer) and (not asks or given.get("confirmServiceAccountImpact") is True):
        return _audit(answer)
    out = dict(_public(answer), token=None, blockers=[])
    # One named identity is a deliberate choice. For a whole group or project only benign telemetry gaps
    # (`telemetry_empty`, or `telemetry_missing:gemini_enterprise` on logging hubs / non-GE changes / DELETE)
    # are accepted; real degraded/unreadable telemetry stays fail-closed.
    if not answer["determinate"] and target != "user":
        reasons = set(answer["reasons"])
        allowed_reasons = False
        advisories = []
        if reasons == {"telemetry_empty"}:
            allowed_reasons = True
        elif reasons and reasons <= {"telemetry_empty", MISSING_GE_REASON}:
            if _usage_source(ctx, feats) == "logging":
                allowed_reasons = True
                advisories.append(_ADVISORY_LOGGING_MISSING_GE)
            elif method == "DELETE":
                allowed_reasons = True
                advisories.append(_ADVISORY_MANUAL_MISSING_GE)
            elif not _rule_touches_ge_requests(target, rule or {}):
                allowed_reasons = True
                advisories.append(_ADVISORY_NON_GE_MISSING_GE)
        if not allowed_reasons:
            out["blockers"] = [{"code": "preview_indeterminate", "message": MESSAGES["preview_indeterminate"]}]
            raise ApiError("preview_indeterminate", MESSAGES["preview_indeterminate"], details={"preview": out})
        blocks_sa = method != "DELETE" and _blocks_accounts(target, rule or {})
        if blocks_sa:
            # Require explicit typed service-account confirmation ("BLOCK") via confirmServiceAccountImpact=True
            # while still returning a preview token so the impact dialog can render the confirmation input instead
            # of deadlocking with token=None.
            asks = True
            if out.get("confirmation") is None:
                out["confirmation"] = {
                    "service_accounts": [],
                    "telemetry": "empty" if "telemetry_empty" in reasons else "partial",
                    "applies_to_future_service_accounts": True,
                }
            advisories.append(_ADVISORY_SA_CONFIRMED_EMPTY)
        if advisories:
            out["advisories"] = list(dict.fromkeys(advisories))
            for adv in out["advisories"]:
                ctx.warn("caps_api:" + PREVIEW_PATH, "preview_partial_telemetry", adv)
    token = given.get("previewToken")
    if isinstance(token, str) and token and _covered(token, change, {}, answer, ctx=ctx) and (
            not asks or given.get("confirmServiceAccountImpact") is True):
        return _audit(answer)
    out["token"] = _token(change, {}, answer, ctx=ctx)
    code = "preview_stale" if token else "preview_required"
    raise ApiError(code, MESSAGES[code], details={"preview": out})
