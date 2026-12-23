"""Antigravity governance helpers shared by the Caps API backend-for-frontend and other pages.

The Caps API is the only enforcement engine (services/caps_governance.py is the backend-for-frontend over it). The
local engine that lived here (allow-policy marker swap, IAM deny policy writer, enforcement job, real-time usage
events, scheduled cycles) is removed. What stays is shared by other modules:
- the control plane's own audit log (write_audit / audit_entries) used by every administrator action;
- the governance state document (exception rule copies with credit terms, suspension records, marker summary);
- cap policy helpers (periods, credit budget model D1, organization unit budgets D4, the plan and safety gates that
  caps_governance evaluates on Caps API rows);
- Antigravity inference-log readers that FinOps still uses (agy_fields, _logging_usage_project);
- the release of marker roles left by the retired allow-policy swap (release_markers, run by the maintenance tick
  for one more release, then removed together with the runtime's project IAM write role).

Safety rules kept for the marker release: only direct, unconditional `user:` bindings are ever modified, in one
etag-guarded read-modify-write (a concurrent modification triggers one retry with a fresh read).
"""

from __future__ import annotations

import copy
import datetime as dt
import logging
import math
import re
import threading
from dataclasses import dataclass

from .. import config, identity, timeutil
from ..gcp import GcpError
from ..httpkit import ApiError
from ..schema import expr, quote_ident
from ..security import is_human
from ..settings_store import EMPTY_GOVERNANCE
from . import base as _base, credit_ledger
from .base import discovery_host, discovery_locations, iso, parse_rfc3339, to_int

LOG = logging.getLogger("controlplane.governance")

CRM_V3 = "https://cloudresourcemanager.googleapis.com/v3"
DENY_PRINCIPAL_LIMIT = 2500     # denied principals across the deny policies of one resource (IAM limit)
DENY_WARN_AT = 2000             # gate G6 warns from this many principals at an attachment point
LOGGING_V2 = "https://logging.googleapis.com/v2"

EA = "ENFORCEABLE_ALLOWED"
CAPPED = "CAPPED_BY_TOOL"
BLOCKED = "BLOCKED_BY_ADMIN"
NE = "NOT_ENFORCEABLE"
NO_ACCESS = "NO_ACCESS"
UNKNOWN = "UNKNOWN"
STATES = (EA, CAPPED, BLOCKED, NE, NO_ACCESS, UNKNOWN)

NON_USER_PREFIXES = ("group:", "domain:", "principalset:", "principal:")
NON_USER_EXACT = ("allusers", "allauthenticatedusers")
# Checked by the health page. setIamPolicy (marker release, legacy role restore) and iam.roles.create (marker role
# setup) are no longer required: the Caps API enforces, and no marker role is created any more.
REQUIRED_PERMISSIONS = ("resourcemanager.projects.getIamPolicy", "logging.logEntries.create")
_WRITE_LOCK = threading.Lock()

NOTIFY_ONLY_REFUSED = ("The enforcement method is notify only, so the dashboard does not change access. Change it in "
                       "Settings > Governance policy.")


# ---------------------------------------------------------------------------
# Configuration and policy index (pure)
# ---------------------------------------------------------------------------

# In Google Cloud IAM, roles/discoveryengine.user ("Discovery Engine User") has the exact same 135 permissions as
# roles/discoveryengine.agentspaceUser ("Gemini Enterprise User"), including every businessaicode.* permission.
# Administrators often grant one or both in the console. roles/businessaicode.user (9 permissions) is a strict subset
# whose non-businessaicode.* permissions are also in the marker roles, whereas roles/discoveryengine.podcastApiUser
# adds podcast permissions that a marker role would drop.
EQUIVALENT_ACCESS_ROLES = ("roles/discoveryengine.agentspaceUser", "roles/discoveryengine.user")
SUBSET_ACCESS_ROLES = ("roles/businessaicode.user",)
BUILTIN_EXTRA_ACCESS_ROLES = ("roles/discoveryengine.podcastApiUser",)


@dataclass(frozen=True)
class GovConfig:
    project: str
    access_role: str
    cap_marker: str
    admin_marker: str
    legacy_markers: tuple
    privileged_roles: tuple
    extra_access_roles: tuple
    cap_marker_id: str = ""
    admin_marker_id: str = ""
    change_budget_min: int = 10
    change_budget_ratio: float = 0.2

    @property
    def markers(self):
        return {self.cap_marker, self.admin_marker, *self.legacy_markers}

    @property
    def access_roles(self):
        if self.access_role in EQUIVALENT_ACCESS_ROLES:
            return (self.access_role, *(r for r in EQUIVALENT_ACCESS_ROLES if r != self.access_role))
        return (self.access_role,)

    @property
    def replaceable_roles(self):
        if self.access_role in EQUIVALENT_ACCESS_ROLES:
            return (*self.access_roles, *SUBSET_ACCESS_ROLES)
        return self.access_roles

    @property
    def all_extra_access_roles(self):
        own = set(self.access_roles) | set(self.privileged_roles) | self.markers
        out = list(self.extra_access_roles)
        for role in BUILTIN_EXTRA_ACCESS_ROLES:
            if role not in own and role not in out:
                out.append(role)
        return tuple(out)


def utcnow():
    """The current time (aware UTC); tests replace it to pin the clock."""
    return dt.datetime.now(dt.timezone.utc)


def marker_name(project, role_id):
    return "projects/%s/roles/%s" % (project, role_id)


def gov_config(settings):
    ag = settings["governance"]["antigravity"]
    project = settings["workspace"]["project_id"]
    return GovConfig(
        project=project, access_role=ag["access_role"],
        cap_marker=marker_name(project, ag["cap_marker_role"]),
        admin_marker=marker_name(project, ag["admin_marker_role"]),
        legacy_markers=tuple(marker_name(project, r) for r in ag.get("legacy_marker_roles") or []),
        privileged_roles=tuple(ag.get("privileged_roles") or []),
        extra_access_roles=tuple(ag.get("extra_access_roles") or []),
        cap_marker_id=ag["cap_marker_role"], admin_marker_id=ag["admin_marker_role"],
        change_budget_min=int(ag.get("change_budget_min", 10)),
        change_budget_ratio=float(ag.get("change_budget_ratio", 0.2)))


def period_anchor(settings):
    """Keyword arguments that locate calendar period boundaries: the reset time zone (empty = the
    workspace time zone), the weekly reset weekday, the reset time, the monthly start day and the length and first day
    of custom periods."""
    ag = settings["governance"]["antigravity"]
    tz = ag.get("reset_timezone") or (settings.get("workspace") or {}).get("timezone") or "UTC"
    return {"tz": tz, "weekday": ag.get("reset_weekday", 0) or 0, "at": ag.get("reset_time") or "00:00",
            "day": timeutil.reset_day_of_month(ag.get("reset_day", 1)),
            "cycle_days": timeutil.cycle_length(ag.get("cycle_days", timeutil.CYCLE_DAYS_DEFAULT)),
            "cycle_start": str(ag.get("cycle_start") or "")}


def estimate_cost(rec, pricing):
    """(cost, partial) of one user's usage in the pricing currency, per model: prompt tokens served from
    the prompt cache (cachedContentTokenCount, a subset of promptTokenCount) at the cached-token price,
    the other prompt tokens at the input price, and every other token (candidates and thinking) at the
    output price. This follows how the calls are billed; cache writes are not in the log and count as
    input. cost is None when no price is available (or none of the user's tokens could be priced);
    partial is True when some tokens belong to a model without a price (those tokens add nothing)."""
    if not pricing.configured:
        return None, False
    from . import models as models_service
    parts = list((rec.get("byModel") or {}).items()) or [(None, rec)]
    total = 0.0
    partial = False
    priced_tokens = 0
    used_tokens = 0
    for model, agg in parts:
        tokens = to_int(agg.get("tokens"))
        if model and models_service.is_non_token_model(model):
            continue
        prompt = max(0, to_int(agg.get("promptTokens")))
        cached = min(max(0, to_int(agg.get("cachedTokens"))), prompt)
        output = max(tokens - prompt, to_int(agg.get("candidateTokens")), 0)
        pin, pout, priced = pricing.price(model)
        pcached, _known = pricing.cached_price(model, pin)
        used_tokens += tokens
        if pin or pout:
            priced_tokens += tokens
        if not priced and tokens > 0:
            partial = True
        total += (prompt - cached) * pin / 1e6 + cached * pcached / 1e6 + output * pout / 1e6
    if used_tokens > 0 and priced_tokens == 0:
        return None, True
    return round(total, 6), partial


# ---------------------------------------------------------------------------
# Credit caps: weekly free credit (Gemini models) and a monthly paid budget, in USD (services/credit_ledger.py)
# ---------------------------------------------------------------------------

CREDIT_MODEL = "credit_budget"
PERIOD_MODEL = "period"


PERIOD_CAP_KEYS = ("cost_cap", "token_cap", "request_cap")
CREDIT_BUDGET_KEYS = ("paid_budget_month", "org_paid_budget_month")


def _positive(value):
    try:
        return float(value or 0) > 0
    except (TypeError, ValueError):
        return False


def credit_mode(ag):
    """True when caps follow the Antigravity credit (cap_model "credit_budget"); False for the fixed caps per period
    (cap_model "period"), where a person who reaches a cap stays suspended until the configured period ends (for
    example the end of the month) and nothing resets weekly. When cap_model was never chosen (empty) the fixed period
    caps apply (the default), except that an installation of an earlier version that relied on credit caps (a paid
    budget set and no fixed cap) keeps them: an upgrade must never drop caps a customer relies on."""
    model = ag.get("cap_model") or ""
    if model:
        return model == CREDIT_MODEL
    if any(_positive(ag.get(key)) for key in PERIOD_CAP_KEYS):
        return False
    return any(usd_budget(ag.get(key)) is not None for key in CREDIT_BUDGET_KEYS)


def usd_budget(value):
    """A USD budget from settings or a rule: None (no limit) for a negative or missing value, 0 = credits only."""
    if value is None or isinstance(value, bool):
        return None
    try:
        amount = float(value)
    except (TypeError, ValueError):
        return None
    return None if amount != amount or amount < 0 else amount


def credit_cycle(settings):
    anchor = period_anchor(settings)
    return credit_ledger.Cycle(tz=anchor["tz"], weekday=int(anchor["weekday"] or 0), at=anchor["at"])


credit_prefixes = credit_ledger.credit_prefixes


def credit_terms(ag, exc, tier_credit=None):
    """(monthly credit, monthly paid budget or None) for one person: the credit of their license tier when known
    (tier_credit), else credit_per_user_month; an individual limit rule replaces both."""
    credit = float(ag.get("credit_per_user_month") or 0) if tier_credit is None else float(tier_credit)
    budget = usd_budget(ag.get("paid_budget_month"))
    if exc and exc.get("type") == "limit":
        if exc.get("creditMonth") is not None:
            credit = float(exc["creditMonth"])
        if exc.get("paidBudget") is not None:
            budget = usd_budget(exc["paidBudget"])
    return max(0.0, credit), budget


def credit_source_of(exc, tier):
    """Where a person's monthly credit comes from: an individual rule, their license tier, or the fixed default."""
    if exc and exc.get("type") == "limit" and exc.get("creditMonth") is not None:
        return "rule"
    return "license" if tier else "fixed"


def license_credits(ctx):
    """{person: (tier, monthly credit in USD)} from assigned Gemini Enterprise licenses whose subscription tier is in
    credit_by_tier, when credit_source is "license". Empty when the source is "fixed" or licenses cannot be read:
    everyone then gets credit_per_user_month. A person with licenses of several tiers gets the largest credit."""
    ag = ctx.settings["governance"]["antigravity"]
    if (ag.get("credit_source") or "license") != "license":
        return {}
    amounts = config.tier_amounts(ag.get("credit_by_tier"))
    if not amounts:
        return {}
    try:
        from . import gemini_enterprise
        index = gemini_enterprise.license_index(ctx)
    except Exception as err:  # pylint: disable=broad-except
        LOG.warning("license tiers unavailable: %s", type(err).__name__)
        return {}
    out = {}
    for person, items in index.people.items():
        best = None
        for item in items:
            tier = item.get("tier")
            if tier in amounts and (best is None or amounts[tier] > best[1]):
                best = (tier, amounts[tier])
        if best is not None:
            out[person] = best
    return out


def split_cost(rec, pricing, prefixes=credit_ledger.CREDIT_MODEL_PREFIXES):
    """(gemini_cost, other_cost, known, partial) of one usage record in the pricing currency. Gemini models draw on
    the included credit; every other model (Claude) is paid. known is False when tokens were used but none of a part
    could be priced (its cost then counts as 0 and the caps do not act on it)."""
    gemini, other = {}, {}
    for model, agg in (rec.get("byModel") or {}).items():
        (gemini if credit_ledger.credit_eligible(model, prefixes) else other)[model] = agg
    costs, known, partial = [], True, False
    for part in (gemini, other):
        if not part:
            costs.append(0.0)
            continue
        cost, part_partial = estimate_cost({"byModel": part}, pricing)
        partial = partial or part_partial
        if cost is None:
            known = False
            cost = 0.0
        costs.append(cost)
    return costs[0], costs[1], known, partial


class PolicyIndex:
    """Read-only view over an IAM policy (or an unreadable placeholder)."""

    def __init__(self, policy, readable=True):
        self.readable = readable and isinstance(policy, dict)
        self.policy = policy if isinstance(policy, dict) else {}
        self.bindings = [b for b in self.policy.get("bindings") or [] if isinstance(b, dict)]

    def user_bindings(self, email):
        member = "user:%s" % (email or "").lower()
        out = []
        for binding in self.bindings:
            members = [str(m).lower() for m in binding.get("members") or []]
            if member in members:
                out.append((binding.get("role"), bool(binding.get("condition"))))
        return out

    def non_user_members(self, role):
        out = []
        for binding in self.bindings:
            if binding.get("role") != role:
                continue
            for m in binding.get("members") or []:
                low = str(m).lower()
                if low.startswith(NON_USER_PREFIXES) or low in NON_USER_EXACT:
                    out.append(low)
        return out

    def direct_users(self, roles):
        users = set()
        for binding in self.bindings:
            if binding.get("role") not in roles:
                continue
            for m in binding.get("members") or []:
                low = str(m).lower()
                if low.startswith("user:"):
                    users.add(low[5:])
        return users


def grants_via_non_user(members, email):
    domain = (email or "").rpartition("@")[2].lower()
    for m in members:
        if m.startswith(("group:", "principalset:")) or m in NON_USER_EXACT:
            return True
        if m == "domain:%s" % domain:
            return True
    return False


def classify(email, has_usage, idx, cfg, ancestor_check=None):
    """Classifies one user into (state, reason) following the agy-admin rules. `email` is a person key: a Google
    Account e-mail, or a workforce identity principal (never enforceable through direct user: bindings)."""
    if not idx.readable:
        return UNKNOWN, "POLICY_UNREADABLE"
    if identity.is_workforce_key(email):
        return NE, "WORKFORCE_IDENTITY"
    direct = idx.user_bindings(email)
    roles = {role for role, _ in direct}
    if roles & set(cfg.privileged_roles):
        return NE, "PRIVILEGED_ROLE"
    if roles & set(cfg.all_extra_access_roles):
        return NE, "OTHER_ACCESS_ROLE"
    markers = cfg.markers
    access_set = set(cfg.access_roles)
    subset_only = SUBSET_ACCESS_ROLES if cfg.access_role in EQUIVALENT_ACCESS_ROLES else ()
    has_access = bool(roles & access_set)
    has_subset = bool(roles & set(subset_only))
    has_marker = bool(roles & markers)
    managed = access_set | set(subset_only) | markers
    conditional = any(cond for role, cond in direct if role in managed)
    if ((has_access or has_subset) and has_marker) or conditional:
        return NE, "CONFLICTING_BINDINGS"
    if has_subset and not has_access:
        return NE, "OTHER_ACCESS_ROLE"
    if cfg.admin_marker in roles or roles & set(cfg.legacy_markers):
        return BLOCKED, None
    if cfg.cap_marker in roles:
        return CAPPED, None
    if has_access:
        return EA, None
    if has_usage:
        non_user_roles = (*cfg.access_roles, *subset_only, *cfg.all_extra_access_roles)
        if any(grants_via_non_user(idx.non_user_members(r), email) for r in non_user_roles):
            return NE, "GROUP_GRANT_PRESENT"
        result = ancestor_check(email) if ancestor_check is not None else None
        if result is True:
            return NE, "INHERITED_BINDING"
        if result is None:
            return UNKNOWN, "ANCESTOR_UNCHECKED"
        return NO_ACCESS, None
    return NO_ACCESS, None


def cap_check(tokens, requests, token_cap, request_cap, cost=None, cost_cap=0.0):
    """(over, usage_ratio, reasons) of one user's period usage. Caps of 0 are disabled; the cost
    cap is evaluated only when an estimated cost is available. usage_ratio is None when the cost
    cap is the only enabled cap and no cost could be estimated (unknown, not 0)."""
    reasons = []
    ratios = [0.0]
    if token_cap > 0:
        ratios.append(tokens / token_cap)
        if tokens >= token_cap:
            reasons.append("tokens")
    if request_cap > 0:
        ratios.append(requests / request_cap)
        if requests >= request_cap:
            reasons.append("requests")
    if cost_cap and cost_cap > 0:
        if cost is not None:
            ratios.append(cost / cost_cap)
            if cost >= cost_cap:
                reasons.append("cost")
        elif token_cap <= 0 and request_cap <= 0:
            return False, None, []
    return bool(reasons), round(max(ratios), 4), reasons


def suspension_ended(suspension, now):
    """True when a suspension recorded by the control plane has reached its period end."""
    until = parse_rfc3339((suspension or {}).get("until"))
    return until is not None and now >= until


def evaluate(users, policy_readable, telemetry_ok, telemetry_records, non_user_on_access, cfg, access_role,
             mode="auto", now=None, telemetry_truncated=False, backend="iam_allow_swap", deny=None):
    """Computes gates and the plan. `users` items need uid, state and overCap; optional
    `exception` ({"type": allow|block|limit}) and `suspension` ({"until": iso}) refine the plan:
    - block exception: users with access (EA or CAPPED) are disallowed in every cycle.
    - allow exception: never capped; CAPPED users are restored (an explicit administrator decision,
      so not gated by G3).
    - a suspension whose period has ended is restored regardless of telemetry (the usage window
      restarted), unless usage is known to be over the cap again.
    - mode "manual": over-cap users go to the review queue instead of the block list.
    - telemetry_truncated: usage was read only partly (log read cap), so counts are lower bounds. Over-cap
      results stay valid, but usage-based restores are withheld (G3 warns).
    - approved (iam_deny): an administrator approved the suspension of this over-cap user (review decision), so it
      is planned even in manual mode. forceReview: the user is over only because of an organization unit budget with
      the review action, so the user goes to the review queue even in automatic mode. hold: a suspended user stays
      suspended until the recorded suspension ends (no usage-based restore).
    backend iam_deny adds G6 (denied principals per attachment point) and G7 (surge guard) from `deny`:
    {"attachments": [attachment points], "unreadable": n, "foreign": n, "current": people denied now,
     "surgeMin": n, "surgeRatio": r}."""
    now = now or utcnow()
    population = len(users)
    determinate = sum(1 for u in users if u["state"] != UNKNOWN)
    deny = deny or {}
    gates = []
    gates.append({"id": "G1_POLICY_READABLE", "status": "pass" if policy_readable else "fail",
                  "detail": _g1_detail(backend, policy_readable, deny)})
    g2_ok = population == 0 or determinate > 0
    gates.append({"id": "G2_ANY_DETERMINATE", "status": "pass" if g2_ok else "fail",
                  "detail": "%d of %d users have a determinate state." % (determinate, population) if population
                  else "No users are in scope."})
    g3_ok = bool(telemetry_ok) and telemetry_records > 0 and not telemetry_truncated
    if g3_ok:
        g3_detail = "%d inference log records in the window." % telemetry_records
    elif not telemetry_ok:
        g3_detail = "The usage query failed; automatic restores are withheld."
    elif telemetry_truncated:
        g3_detail = ("Inference log entries were truncated at max_log_entries, so usage is a lower bound; "
                     "automatic restores are withheld. Route the log to BigQuery for complete counts.")
    else:
        g3_detail = "No inference log records in the window; automatic restores are withheld."
    gates.append({"id": "G3_TELEMETRY_HEALTHY", "status": "pass" if g3_ok else "warn", "detail": g3_detail})
    block, review, restore, disallow, manual = [], [], [], [], []
    withheld = False
    for u in users:
        uid, state, over = u["uid"], u["state"], u["overCap"]
        kind = (u.get("exception") or {}).get("type")
        if state in (NE, UNKNOWN):
            if over or kind == "block":
                manual.append(uid)
            continue
        if kind == "block":
            if state in (EA, CAPPED):
                disallow.append(uid)
            continue
        if kind == "allow":
            if state == CAPPED:
                restore.append(uid)
            continue
        if state == EA and over:
            if u.get("approved"):
                block.append(uid)
            elif mode == "manual" or u.get("forceReview"):
                review.append(uid)
            else:
                block.append(uid)
        elif state == CAPPED and over is not True:
            # Restores require known (non-null) usage below the caps and healthy telemetry (G3),
            # or a suspension whose settlement period has ended.
            if suspension_ended(u.get("suspension"), now) or (over is False and g3_ok and not u.get("hold")):
                restore.append(uid)
            elif not g3_ok:
                withheld = True
    severity = {u["uid"]: u.get("capUsage") or 0 for u in users}
    approved = {u["uid"] for u in users if u.get("approved")}
    # G7 (iam_deny): a deny policy stops access however it is granted, so a sudden wave of automatic suspensions (a
    # telemetry or pricing glitch) is held for review instead of applied. Approved suspensions and block rules are
    # administrator decisions and are not held.
    g7 = None
    if backend == "iam_deny":
        smin = max(1, to_int(deny.get("surgeMin") or 10))
        sratio = float(deny.get("surgeRatio") or 0.5)
        auto = [uid for uid in block if uid not in approved]
        if auto and len(auto) >= smin and len(auto) >= sratio * population:
            review.extend(auto)
            block = [uid for uid in block if uid in approved]
            g7 = {"id": "G7_SURGE_GUARD", "status": "warn",
                  "detail": "%d new suspensions of %d people reach the surge guard (%d people and %s%%), so nobody is "
                            "suspended in this run." % (len(auto), population, smin, _pct(sratio))}
        else:
            g7 = {"id": "G7_SURGE_GUARD", "status": "pass",
                  "detail": "%d new suspensions of %d people; the surge guard starts at %d people and %s%%."
                            % (len(auto), population, smin, _pct(sratio))}
    # The change budget limits how many people one run suspends: a circuit breaker against a telemetry or pricing
    # glitch suspending everyone at once. Suspensions above it are deferred to the next run (block rules first, then
    # the people furthest over their limits), so a real wave, such as an organization budget being spent or a new
    # credits-only policy, is still applied within a few runs. Restores give access back and are never limited: at a
    # weekly reset every suspended person is restored in the same run, however many there are.
    budget = max(cfg.change_budget_min, int(math.ceil(cfg.change_budget_ratio * population)))
    planned = len(block) + len(disallow)
    g4_ok = planned <= budget
    deferred = []
    if not g4_ok:
        # stable: approved suspensions first, then the people furthest over; equal severity keeps the population order
        block.sort(key=lambda uid: (uid not in approved, -severity.get(uid, 0)))
        keep = disallow[:budget]
        room = budget - len(keep)
        deferred = disallow[len(keep):] + block[room:]
        disallow, block = keep, block[:room]
    gates.append({"id": "G4_CHANGE_BUDGET", "status": "pass" if g4_ok else "warn",
                  "detail": "%d planned suspensions; budget is %d per run." % (planned, budget) if g4_ok else
                  "%d planned suspensions; budget is %d per run, so %d wait for the next run."
                  % (planned, budget, len(deferred))})
    if backend == "iam_deny":
        gates.append({"id": "G5_NON_USER_GRANT_ABSENT", "status": "pass",
                      "detail": "Deny policies also stop access granted through groups, domains and inherited roles."})
    elif backend == "notify_only":
        gates.append({"id": "G5_NON_USER_GRANT_ABSENT", "status": "pass", "detail": "Notify only: nobody loses access."})
    else:
        gates.append({"id": "G5_NON_USER_GRANT_ABSENT", "status": "pass" if not non_user_on_access else "warn",
                      "detail": "No group or domain grants on %s." % access_role if not non_user_on_access else
                      "%d group or domain grant(s) on %s; affected users are not enforceable."
                      % (len(non_user_on_access), access_role)})
    # G6 (iam_deny): one resource holds at most DENY_PRINCIPAL_LIMIT denied principals; with Caps API v1.8.0+
    # sharding + ancestor overflow, `deny["limit"]` carries the dynamic `min_capacity` (preserving explicit 0).
    # New suspensions beyond the limit wait (the least severe first); restores always go through.
    held = []
    if backend == "iam_deny":
        raw_limit = deny.get("limit") if isinstance(deny, dict) else None
        has_dynamic_limit = isinstance(raw_limit, int) and not isinstance(raw_limit, bool)
        limit = max(0, int(raw_limit)) if has_dynamic_limit else DENY_PRINCIPAL_LIMIT
        raw_warn = deny.get("warnAt") if isinstance(deny, dict) else None
        has_dynamic_warn = isinstance(raw_warn, int) and not isinstance(raw_warn, bool)
        if has_dynamic_warn:
            warn_at = max(0, int(raw_warn))
        elif has_dynamic_limit:
            warn_at = max(1, int(limit * 0.8)) if limit > 0 else 0
        else:
            warn_at = DENY_WARN_AT
        states = {u["uid"]: u["state"] for u in users}
        fresh = [uid for uid in disallow + block if states.get(uid) == EA]
        after = max(0, to_int(deny.get("current")) - len(restore)) + len(fresh)
        where = _attachment_label((deny.get("attachments") or [""])[0])
        if after > limit and fresh:
            order = sorted((uid for uid in block if states.get(uid) == EA),
                           key=lambda uid: (uid in approved, severity.get(uid, 0)))
            order += [uid for uid in reversed(disallow) if states.get(uid) == EA]
            held = order[:min(len(fresh), after - limit)]
            block = [uid for uid in block if uid not in held]
            disallow = [uid for uid in disallow if uid not in held]
            gates.append({"id": "G6_DENY_CAPACITY", "status": "warn",
                          "detail": "%d new suspensions wait because %s would go over the limit of %d people."
                                    % (len(held), where, limit)})
        elif after > limit or limit == 0 or (warn_at > 0 and after >= warn_at):
            gates.append({"id": "G6_DENY_CAPACITY", "status": "warn",
                          "detail": "%d people at %s; a warning starts at %d and the limit is %d."
                                    % (after, where, warn_at, limit)})
        else:
            gates.append({"id": "G6_DENY_CAPACITY", "status": "pass",
                          "detail": "At most %d people per attachment point; the limit is %d." % (after, limit)})
    if g7 is not None:
        gates.append(g7)
    failed = [g for g in gates if g["status"] == "fail"]
    plan = {"block": block, "restore": restore, "disallow": disallow, "review": review, "manual": manual,
            "withheldRestores": withheld, "deferredBlocks": deferred, "changeBudget": budget,
            "capacityHeld": held, "aborted": bool(failed),
            "abortReason": "; ".join("%s: %s" % (g["id"], g["detail"]) for g in failed) if failed else None}
    return gates, plan, budget


def _pct(ratio):
    """A ratio as a percentage without trailing zeros: 0.5 -> "50", 0.125 -> "12.5"."""
    return "%g" % round(float(ratio) * 100, 1)


def _attachment_label(attachment):
    """An attachment point without the service prefix (projects/p, folders/1, organizations/1)."""
    text = str(attachment or "")
    return text.split("googleapis.com/", 1)[-1] or "-"


def _g1_detail(backend, readable, deny):
    if backend == "notify_only":
        return "Notify only: no IAM policy is read or changed."
    if backend != "iam_deny":
        return "Project IAM policy read (version 3)." if readable else "The project IAM policy could not be read."
    total = len(deny.get("attachments") or [])
    if readable:
        return "Deny policies read at %d attachment point(s)." % total
    if not total:
        return "No deny policy attachment point is configured: the workspace has no valid project or scope."
    if deny.get("unreadable"):
        return "The deny policy could not be read at %d of %d attachment points." % (deny["unreadable"], total)
    return ("The deny policy at %d of %d attachment points was changed outside the dashboard, so the dashboard does "
            "not change it." % (deny.get("foreign") or 0, total))


# ---------------------------------------------------------------------------
# Policy mutation (pure)
# ---------------------------------------------------------------------------

def _remove_member(policy, role, member):
    keep = []
    for binding in policy.get("bindings") or []:
        if binding.get("role") == role and not binding.get("condition"):
            members = [m for m in binding.get("members") or [] if str(m).lower() != member]
            if not members:
                continue
            binding = dict(binding, members=members)
        keep.append(binding)
    policy["bindings"] = keep


def _add_member(policy, role, member):
    for binding in policy.get("bindings") or []:
        if binding.get("role") == role and not binding.get("condition"):
            if member not in [str(m).lower() for m in binding.get("members") or []]:
                binding["members"] = list(binding.get("members") or []) + [member]
            return
    policy.setdefault("bindings", []).append({"role": role, "members": [member]})


def apply_changes(policy, changes, cfg):
    """Returns a new policy with the (email, action) changes applied. Only unconditional
    bindings are touched; every other binding (including conditional ones) is preserved."""
    new = copy.deepcopy(policy)
    new["bindings"] = [dict(b) for b in new.get("bindings") or []]
    for email, action in changes:
        member = "user:%s" % email.lower()
        if action == "block":
            for role in cfg.replaceable_roles:
                _remove_member(new, role, member)
            _add_member(new, cfg.cap_marker, member)
        elif action == "restore":
            _remove_member(new, cfg.cap_marker, member)
            _add_member(new, cfg.access_role, member)
        elif action == "disallow":
            for role in (*cfg.replaceable_roles, cfg.cap_marker, *cfg.legacy_markers):
                _remove_member(new, role, member)
            _add_member(new, cfg.admin_marker, member)
        elif action == "allow":
            for role in (*cfg.replaceable_roles, cfg.cap_marker, cfg.admin_marker, *cfg.legacy_markers):
                _remove_member(new, role, member)
            _add_member(new, cfg.access_role, member)
        else:
            raise ValueError("unknown action")
    new["version"] = 3
    return new


ALLOWED_TRANSITIONS = {"block": {EA}, "restore": {CAPPED}, "disallow": {EA, CAPPED},
                       "allow": {BLOCKED, CAPPED, NO_ACCESS}}
TARGET_STATE = {"block": CAPPED, "restore": EA, "disallow": BLOCKED, "allow": EA}


def check_transition(state, action):
    """Raises ValueError unless the action is allowed from the state. Never for NE/UNKNOWN."""
    if state in (NE, UNKNOWN):
        raise ValueError("not enforceable")
    if state not in ALLOWED_TRANSITIONS.get(action, set()):
        raise ValueError("transition not allowed")


# ---------------------------------------------------------------------------
# Upstream calls
# ---------------------------------------------------------------------------

def get_policy(ctx, project=None):
    project = project or ctx.project
    url = "%s/projects/%s:getIamPolicy" % (CRM_V3, project)
    return ctx.rest("POST", url, json_body={"options": {"requestedPolicyVersion": 3}})


def set_policy(ctx, policy):
    url = "%s/projects/%s:setIamPolicy" % (CRM_V3, ctx.project)
    return ctx.rest("POST", url, json_body={"policy": policy, "updateMask": "bindings,etag"})


# A person is stopped by replacing the access role with a marker role: a custom role with the permissions of the
# access role except businessaicode.* (Antigravity), so the Gemini Enterprise app keeps working. Which marker a person
# holds also records why they are stopped: the cap marker (over a limit, restored at the reset) or the admin marker
# (blocked by an administrator until unblocked). The deployment creates both roles. When an administrator's action
# needs one that is missing or deleted, the helpers below create or restore it instead of refusing the action.


def permission_status(ctx):
    url = "%s/projects/%s:testIamPermissions" % (CRM_V3, ctx.project)
    try:
        data = ctx.rest("POST", url, json_body={"permissions": list(REQUIRED_PERMISSIONS)})
    except GcpError:
        return {p: None for p in REQUIRED_PERMISSIONS}
    granted = set(data.get("permissions") or [])
    return {p: p in granted for p in REQUIRED_PERMISSIONS}


# ---------------------------------------------------------------------------
# Usage (BigQuery sink or Cloud Logging)
# ---------------------------------------------------------------------------


def agy_user_sql(user_expr):
    """BigQuery expression: the person key behind labels.user_id (lower-cased, a leading "user:" removed)."""
    return identity.sql_person_key(user_expr)


AGY_PAYLOAD_COLUMN = "jsonpayload_v1_inferenceresponselog"


def payload_paths(schema, path):
    """`path` under every payload column of a Log Router table.

    Log Router names the payload column of an entry whose jsonPayload carries an @type after that type, and lower-cases
    the field names: Antigravity's InferenceResponseLog lands in jsonpayload_v1_inferenceresponselog.metadata.
    prompttokencount, not jsonPayload.metadata.promptTokenCount (seen in a real sink table). Lookups are
    case-insensitive, so the documented camelCase path finds the lower-cased columns."""
    typed = sorted(node.name for name, node in ((schema.tree or {}).items() if schema else ())
                   if name.startswith("jsonpayload_"))
    typed.sort(key=lambda n: n.lower() != AGY_PAYLOAD_COLUMN)
    return ["%s.%s" % (col, path) for col in typed] + ["jsonPayload.%s" % path]


def agy_fields(src, alias="t"):
    s = src.schema
    user = expr(alias, s, "labels.user_id", cast="STRING")

    def tokens(name):
        return expr(alias, s, *payload_paths(s, "metadata.%s" % name), cast="INT64")
    return {
        "user": agy_user_sql(user) if user else None,
        # The label as logged: workforce subjects are case-sensitive, the key above is lower-cased (_note_principal).
        "principal": user,
        "client": expr(alias, s, "labels.client_name", cast="STRING"),
        "model": expr(alias, s, "labels.model_id", "labels.model", cast="STRING"),
        "total": tokens("totalTokenCount"),
        "prompt": tokens("promptTokenCount"),
        "candidates": tokens("candidatesTokenCount"),
        # Optional: the column exists only after the first call served from the prompt cache.
        "cached": tokens("cachedContentTokenCount"),
        # Written by newer Antigravity clients: outcome of the call, consumed quota and the cost Google computed.
        "status": expr(alias, s, *payload_paths(s, "metadata.status"), cast="STRING"),
        "wtu": tokens("quotaUnitsConsumedWtu"),
        "cost_usd": expr(alias, s, *payload_paths(s, "metadata.estimatedPaygCostUsd"), cast="FLOAT64"),
        "ts": "%s.%s" % (alias, quote_ident(src.time_column())),
    }


def reported_cost_usd(value):
    """metadata.estimatedPaygCostUsd of a log row as a positive finite number of USD (to 1e-9), else 0.0."""
    if value is None or isinstance(value, bool):
        return 0.0
    try:
        cost = float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    return round(cost, 9) if math.isfinite(cost) and cost > 0 else 0.0


def agy_outcome(meta):
    """(cost in USD reported by Google, failed) of one Antigravity log row, the rules of the Caps API: a call that did
    not end OK is no usage and is not charged, unless the row records consumed quota or a cost."""
    meta = meta if isinstance(meta, dict) else {}
    cost = reported_cost_usd(meta.get("estimatedPaygCostUsd"))
    status = str(meta.get("status") or "").strip().upper()
    return cost, status not in ("", "OK") and not cost and to_int(meta.get("quotaUnitsConsumedWtu")) <= 0


def agy_outcome_sql(fields):
    """(cost in USD, failed) BigQuery expressions with the rules of agy_outcome; columns that a sink table does not
    have yet count as absent."""
    usd = fields.get("cost_usd")
    cost = ("(CASE WHEN IS_INF(%s) OR IS_NAN(%s) OR NOT IFNULL(%s, 0) > 0 THEN 0 ELSE ROUND(%s, 9) END)"
            % (usd, usd, usd, usd) if usd else "0.0")
    if not fields.get("status"):
        return cost, "FALSE"
    wtu = "IFNULL(%s, 0)" % fields["wtu"] if fields.get("wtu") else "0"
    return cost, "(IFNULL(NULLIF(UPPER(TRIM(%s)), ''), 'OK') != 'OK' AND %s = 0 AND %s <= 0)" % (
        fields["status"], cost, wtu)


USAGE_COUNTERS = ("requests", "tokens", "promptTokens", "candidateTokens", "cachedTokens")


class Usage:
    def __init__(self, source):
        self.source = source
        self.ok = False
        self.records = 0
        self.truncated = False
        self.users = {}
        self.by_model = {}
        self.by_client = {}
        self.daily = {}
        # {project: newest entry timestamp} of a BigQuery sink table read (see _logging_tail_ranges).
        self.project_last = {}
        # {workforce person key: principal as logged} (see _note_principal).
        self.principals = {}

    def user(self, email):
        return self.users.setdefault(email, {"requests": 0, "tokens": 0, "promptTokens": 0, "candidateTokens": 0,
                                             "cachedTokens": 0, "clients": set(), "models": set(), "last": None,
                                             "byModel": {}, "byProject": {}})

    @staticmethod
    def add_model(rec, model, requests, tokens, prompt, cand, cached=0):
        agg = rec["byModel"].setdefault(model or "unknown", {"requests": 0, "tokens": 0, "promptTokens": 0,
                                                             "candidateTokens": 0, "cachedTokens": 0})
        agg["requests"] += requests
        agg["tokens"] += tokens
        agg["promptTokens"] += prompt
        agg["candidateTokens"] += cand
        agg["cachedTokens"] = agg.get("cachedTokens", 0) + cached

    @staticmethod
    def add_project(rec, project, model, requests, tokens, prompt, cand, cached=0):
        """Adds one model's usage in one project to rec["byProject"] (Google bills per project)."""
        prec = rec.setdefault("byProject", {}).setdefault(project or "unknown", {
            "requests": 0, "tokens": 0, "promptTokens": 0, "candidateTokens": 0, "cachedTokens": 0, "byModel": {}})
        prec["requests"] += requests
        prec["tokens"] += tokens
        prec["promptTokens"] += prompt
        prec["candidateTokens"] += cand
        prec["cachedTokens"] += cached
        Usage.add_model(prec, model, requests, tokens, prompt, cand, cached)

    def merge(self, other):
        """Adds `other`, which must hold different log entries (Cloud Logging entries the sink table never received)."""
        self.records += other.records
        self.truncated = self.truncated or other.truncated
        for email, rec in other.users.items():
            u = self.user(email)
            for key in USAGE_COUNTERS:
                u[key] += rec.get(key) or 0
            u["clients"] |= set(rec.get("clients") or ())
            u["models"] |= set(rec.get("models") or ())
            if rec.get("last") is not None and (u["last"] is None or rec["last"] > u["last"]):
                u["last"] = rec["last"]
            for model, agg in (rec.get("byModel") or {}).items():
                Usage.add_model(u, model, agg.get("requests") or 0, agg.get("tokens") or 0,
                                agg.get("promptTokens") or 0, agg.get("candidateTokens") or 0,
                                agg.get("cachedTokens") or 0)
            for project, prec in (rec.get("byProject") or {}).items():
                for model, agg in (prec.get("byModel") or {}).items():
                    Usage.add_project(u, project, model, agg.get("requests") or 0, agg.get("tokens") or 0,
                                      agg.get("promptTokens") or 0, agg.get("candidateTokens") or 0,
                                      agg.get("cachedTokens") or 0)
        for mine, theirs in ((self.by_model, other.by_model), (self.by_client, other.by_client)):
            for key, agg in theirs.items():
                cur = mine.setdefault(key, {k: 0 for k in USAGE_COUNTERS})
                for k in USAGE_COUNTERS:
                    cur[k] = (cur.get(k) or 0) + (agg.get(k) or 0)
        for (person, bucket), (req, tok) in other.daily.items():
            if isinstance(bucket, str):
                bucket = dt.date.fromisoformat(bucket[:10])
            r0, t0 = self.daily.get((person, bucket), (0, 0))
            self.daily[(person, bucket)] = (r0 + req, t0 + tok)
        for person, raw in (getattr(other, "principals", None) or {}).items():
            self.principals.setdefault(person, raw)


def _user_label_regex(email):
    """RE2 pattern for labels.user_id of one person: optional "user:" prefix, case-insensitive, exact email."""
    parts = []
    for ch in email.lower():
        parts.append(ch if (ch.isalnum() or ch in "@_") else "[%s]" % ch)
    return "(?i)^(user:)?%s$" % "".join(parts)


_LABEL_SAFE_PUNCT = frozenset(".-:/+=~!$&'()*,;%")


def _principal_label_regex(key):
    """RE2 pattern for labels.user_id of one workforce identity: the exact principal, case-insensitive. Symbols become
    character classes (no escapes); a principal with other symbols cannot be filtered on."""
    parts = []
    for ch in key:
        if ch.isalnum() or ch in "@_":
            parts.append(ch)
        elif ch in _LABEL_SAFE_PUNCT:
            parts.append("[%s]" % ch)
        else:
            raise GcpError("invalid", message="unsupported principal")
    return "(?i)^%s$" % "".join(parts)


def _log_ts(value):
    """A Cloud Logging filter timestamp: RFC 3339 UTC, with microseconds when the value has them (a tail read starts
    just after a sink table's newest entry, stored to the microsecond)."""
    value = value.astimezone(dt.timezone.utc)
    return value.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if value.microsecond else iso(value)


def _logging_usage_project(ctx, project, log_id, start, end, email=None, rng=None):
    flt = 'logName="projects/%s/logs/%s" AND timestamp>="%s" AND timestamp<"%s"' % (
        project, log_id, _log_ts(start), _log_ts(end))
    if email:
        if identity.is_workforce_key(email):
            flt += ' AND labels.user_id=~"%s"' % _principal_label_regex(email)
        elif not config.EMAIL_RE.match(email):
            raise GcpError("invalid", message="invalid email")
        else:
            # labels.user_id is "user:<email>" (documented format); older entries carried the bare email. The match
            # is case-insensitive like IAM principals; dots and other symbols become character classes (no escapes).
            flt += ' AND labels.user_id=~"%s"' % _user_label_regex(email)
    ag = ctx.settings["governance"]["antigravity"]
    limit = int(ag.get("max_log_entries") or 20000)
    tz = timeutil.get_zone(ctx.tz_name)
    token = None
    fetched = 0
    entries_out = []
    truncated = False
    while True:
        body = {"resourceNames": ["projects/%s" % project], "filter": flt, "orderBy": "timestamp desc",
                "pageSize": min(1000, max(1, limit - fetched))}
        if token:
            body["pageToken"] = token
        data = ctx.rest("POST", "%s/entries:list" % LOGGING_V2, json_body=body, timeout=45)
        entries = data.get("entries") or []
        entries_out.extend(entries)
        fetched += len(entries)
        token = data.get("nextPageToken")
        if not token:
            break
        if fetched >= limit:
            truncated = True
            break
    return entries_out, truncated, tz


DEV_TOOLS_LOCATIONS = ("global", "us", "eu")
DEV_TOOLS_CACHE_TTL = 300


def _call_safe(fn):
    try:
        return True, fn()
    except (GcpError, ValueError) as err:
        return False, err


MAX_DEV_TOOLS_LOGGING_PROJECTS = 20
MAX_DEV_TOOLS_LOGGING_CALLS = 24


def dev_tools_logging_status(ctx):
    """Reads Gemini Enterprise AI developer tools compliance settings across multi-region locations (global, us, eu)
    to detect active locations where Metadata logging is still off.

    Gemini Enterprise configures AI developer tools and Metadata logging separately per location, while Antigravity
    routes Gemini 4 and preview models to `global`. Read-only; failures never break the status page."""
    from . import ge_features
    raw_projects = [p for p in (getattr(ctx, "projects", None) or [getattr(ctx, "project", None)])
                    if config.valid_project(p)]
    locs = list(DEV_TOOLS_LOCATIONS)
    if hasattr(ctx, "ws"):
        for loc in discovery_locations(ctx):
            if loc not in locs and config.LOCATION_RE.match(loc or ""):
                locs.append(loc)
    locations = tuple(locs)
    proj_limit = min(MAX_DEV_TOOLS_LOGGING_PROJECTS, max(5, MAX_DEV_TOOLS_LOGGING_CALLS // max(1, len(locations))))
    selected, total_projects, truncated_projects = _base.rest_fanout_projects(ctx, limit=proj_limit,
                                                                              projects=raw_projects)
    projects = tuple(selected)
    empty = {"checked": False, "locations": [], "enabledLocations": [], "missingLocations": [], "allEnabled": None}
    if not projects or not locations:
        return empty

    def probe():
        tasks = {}
        for proj in projects:
            for loc in locations:
                if proj != getattr(ctx, "project", None) and ge_features._is_de_disabled(ctx, proj, loc):  # pylint: disable=protected-access
                    continue
                url = "%s/v1alpha/projects/%s/locations/%s/devToolsConfig" % (discovery_host(loc), proj, loc)
                tasks[(proj, loc)] = (lambda u=url: ctx.rest("GET", u, timeout=15, quiet_statuses=(400, 404)))
        results = ctx.run(tasks) if (tasks and hasattr(ctx, "run")) else {k: _call_safe(fn) for k, fn in tasks.items()}
        checked = False
        items, enabled, missing = [], [], []
        for proj in projects:
            for loc in locations:
                ok, val = results.get((proj, loc), (False, None))
                if not ok:
                    if isinstance(val, GcpError) and ge_features._api_disabled(val):  # pylint: disable=protected-access
                        ge_features._mark_de_disabled(ctx, proj, loc)  # pylint: disable=protected-access
                    continue
                if not isinstance(val, dict):
                    continue
                checked = True
                if not val.get("devToolsEnabled"):
                    continue
                log_cfg = val.get("loggingConfig") if isinstance(val.get("loggingConfig"), dict) else {}
                meta_on = bool(log_cfg.get("metadataLoggingEnabled"))
                items.append({"project": proj, "location": loc, "devToolsEnabled": True,
                              "metadataLoggingEnabled": meta_on})
                (enabled if meta_on else missing).append({"project": proj, "location": loc})
        all_on = (bool(enabled) and not missing) if (enabled or missing) else None
        out = {"checked": checked, "locations": items, "enabledLocations": enabled,
               "missingLocations": missing, "allEnabled": all_on}
        if truncated_projects:
            out["truncated"] = True
            out["totalProjects"] = total_projects
        return out

    cache = getattr(getattr(ctx, "app", None), "cache", None)
    if cache is None:
        return probe()
    try:
        val, _ = cache.get_or_compute(("agy_dev_tools_logging", projects, locations), DEV_TOOLS_CACHE_TTL, probe)
        return val
    except (GcpError, ValueError):
        return empty


# ---------------------------------------------------------------------------
# Exception rules and suspension records (persistent governance state)
# ---------------------------------------------------------------------------

EXCEPTION_TYPES = ("allow", "block", "limit")


def _state_store(ctx):
    store = getattr(ctx.app, "settings", None)
    return store if store is not None and hasattr(store, "mutate_governance") else None


def governance_state(ctx):
    store = _state_store(ctx)
    return store.governance_state() if store is not None else copy.deepcopy(EMPTY_GOVERNANCE)


def mutate_state(ctx, fn, required=False):
    """Applies fn(state) to the persistent governance state. Without a store (unit tests) the
    change is skipped unless required."""
    store = _state_store(ctx)
    if store is None:
        if required:
            raise ApiError("upstream_error", "The governance state store is unavailable.")
        return None
    return store.mutate_governance(fn, ctx.identity.email)


def _expired(item, now):
    until = parse_rfc3339(item.get("until")) if item.get("until") else None
    return until is not None and until <= now


def active_exceptions(state, now):
    return {e["email"]: e for e in state.get("exceptions") or [] if not _expired(e, now)}


def public_exception(item):
    if not item:
        return None
    return {"type": item["type"], "scope": "period" if item.get("until") else "permanent",
            "until": item.get("until"), "tokenCap": item.get("tokenCap"), "requestCap": item.get("requestCap"),
            "costCap": item.get("costCap"), "paidBudget": item.get("paidBudget"),
            "creditMonth": item.get("creditMonth"), "note": item.get("note") or "",
            "createdBy": item.get("createdBy") or None, "createdAt": item.get("createdAt"),
            **(item.get("fine") or {})}


# Settings whose change can suspend or restore someone: saving one in automatic mode applies the policy at once.
POLICY_KEYS = frozenset({
    "cap_model", "period", "window", "reset_timezone", "reset_weekday", "reset_time", "reset_day", "cycle_days",
    "cycle_start", "token_cap", "request_cap", "cost_cap", "currency", "pricing_source", "model_prices",
    "input_price_per_million", "output_price_per_million", "credit_per_user_month", "paid_budget_month",
    "org_paid_budget_month", "credit_model_prefixes", "credit_source", "credit_by_tier", "enforcement_mode",
    "enforcement_backend", "deny_antigravity", "deny_ge_app", "deny_agent_platform", "service_account_caps",
    "block_batch_prediction", "group_resolution", "user_warning_thresholds",
    "wtu_anchor_project", "wtu_edition", "cap_scope", "exclude_included_quota"})


# ---------------------------------------------------------------------------
# Status
# ---------------------------------------------------------------------------


def _credit_row(led, budget, known, org_used_up):
    used_up = credit_ledger.budget_used_up(led, budget, org_used_up)
    return {"creditWeek": round(led.credit_week, 6), "freeUsedWeek": round(led.free_used_week, 6),
            "freeLeftWeek": round(led.free_left_week, 6), "paidWeek": round(led.paid_week, 6),
            "paidMonth": round(led.paid_month, 6), "freeMonth": round(led.free_month, 6),
            "costMonth": round(led.cost_month, 6), "geminiMonth": round(led.gemini_month, 6),
            "otherMonth": round(led.other_month, 6), "budget": budget,
            "budgetLeft": None if budget is None else round(max(0.0, budget - led.paid_month), 6),
            "budgetUsedUp": used_up, "costKnown": known}


def _credit_ratio(led, budget):
    if budget is not None and budget > 0:
        return led.paid_month / budget
    if budget == 0 and led.credit_week > 0:
        return led.free_used_week / led.credit_week + (1.0 if led.paid_month > credit_ledger.EPS else 0.0)
    return 0.0


# ---------------------------------------------------------------------------
# Enforcement backends: deny policy state and organization unit budgets
# ---------------------------------------------------------------------------


def _unit_budgets(ctx, credit, ledgers, month_usage, pricing, people):
    """Organization unit budgets of the running month (services/budgets.py). Returns ({person: {"suspend": [unit ids],
    "review": [unit ids], "paid": bool}}, BudgetStatus or None) for the people whose usage is attributed to a unit,
    or a unit above it, whose budget is used up; attribution through a project label counts for the BudgetStatus only,
    never for these decisions. With credit caps the facts come from the same month ledgers as enforcement (fresh);
    with period caps from the chargeback report of the month (kept for 5 minutes). Never raises: a failure is a
    warning, and then no unit budget applies."""
    from . import budgets, chargeback, org_model   # budgets imports chargeback, which imports this module
    try:
        tree = budgets.load(ctx)
        if not tree.units and not tree.projects:
            return {}, None
        org = org_model.load(ctx)
        cb = ctx.settings.get("chargeback") or {}
        if credit:
            mode = cb.get("allocation_mode") or "credit_share"
            prefixes = credit_prefixes(ctx.settings["governance"]["antigravity"])
            facts = []
            for email in people:
                item = ledgers.get(email)
                rec = month_usage.users.get(email) if month_usage is not None else None
                if item is None or not rec:
                    continue
                led, _budget, known, _partial, _week = item
                row = {"email": email, "cost": led.cost_month if known else None,
                       "chargeable": led.paid_month if known else None,
                       "byProject": project_split(rec, pricing, prefixes, led.free_month, "gemini", known)}
                facts.extend(chargeback.usage_facts(row, mode))
            label_key = cb.get("project_unit_label") or ""
            labels = chargeback._project_labels(ctx) if label_key else {}   # pylint: disable=protected-access
            for fact in facts:
                fact["unit"], fact["via"] = org.unit_for(fact["person"], fact["project"],
                                                         labels.get(fact["project"]) or {}, label_key)
        else:
            facts, currency = budgets._facts(ctx, chargeback.current_month(ctx))  # pylint: disable=protected-access
            if currency != "USD":
                ctx.warn(budgets.SOURCE, "currency_mismatch", "Budgets are in USD, so they are not measured against "
                                                              "a chargeback report in %s." % currency)
                return {}, None
        status = budgets.evaluate(tree, org, facts)
        # Project labels are set by project owners, not administrators, so spend attributed through a label counts for
        # the status (report and notify alerts) but never decides a suspension or a review: a label must not be able
        # to spend another unit's budget away and get its members suspended.
        decided = [fact for fact in facts if fact.get("via") != "label"]
        decide = status if len(decided) == len(facts) else budgets.evaluate(tree, org, decided)
    except ApiError as err:
        LOG.warning("unit budgets unavailable: %s", err.code)
        ctx.warn(budgets.SOURCE, "status_unavailable", "The budget status is unavailable: %s" % err.message)
        return {}, None
    except GcpError as err:
        ctx.warn_error(budgets.SOURCE, err, "The chargeback figures of the budget status")
        return {}, None
    except Exception:  # pylint: disable=broad-except
        LOG.exception("unit budgets failed")
        ctx.warn(budgets.SOURCE, "internal_error", "The budget status could not be computed.")
        return {}, None
    units, paid = {}, set()
    for fact in decided:
        units.setdefault(fact.get("person"), set()).add(fact.get("unit"))
        if (fact.get("chargeable") or 0) > 0:
            paid.add(fact.get("person"))
    flags = {}
    for person, unit_ids in units.items():
        ordered = sorted(u for u in unit_ids if isinstance(u, str))
        suspend = decide.suspend_nodes_for(ordered)
        review = decide.review_nodes_for(ordered)
        if suspend or review:
            flags[person] = {"suspend": [n["unitId"] for n in suspend], "review": [n["unitId"] for n in review],
                             "paid": person in paid}
    return flags, status


def current_period_end(ctx, now=None):
    """End of the current settlement period: the weekly credit cycle with credit caps, else the policy period."""
    ag = ctx.settings["governance"]["antigravity"]
    if credit_mode(ag):
        return credit_cycle(ctx.settings).week(now or utcnow())[1]
    return timeutil.governance_period_end(ag["period"], ag["window"], now=now, **period_anchor(ctx.settings))


# ---------------------------------------------------------------------------
# GET /api/v1/governance/antigravity/period-preview
# ---------------------------------------------------------------------------

def _preview_int(params, name, default, lo, hi):
    raw = params.get(name)
    if raw in (None, ""):
        return default
    # ASCII digits only: isdigit() alone also takes superscripts, which int() rejects (a 500 instead of a 400).
    if not (isinstance(raw, str) and raw.isascii() and raw.isdigit() and lo <= int(raw) <= hi):
        raise ApiError("bad_request", "Parameter '%s' must be a whole number from %d to %d." % (name, lo, hi))
    return int(raw)


def period_preview(ctx):
    """The current cap period and the next two for period settings that are being edited (not saved yet), computed by
    the same rules as enforcement: {"periods": [{"start", "end"}], "rolling", "timezone", "now"}. Parameters default to
    the saved policy: period, window, tz, weekday (0 = Monday), at (HH:MM), day (1-31), cycleDays (1-92) and
    cycleStart (YYYY-MM-DD)."""
    params = ctx.params
    ag = ctx.settings["governance"]["antigravity"]
    saved = period_anchor(ctx.settings)
    period = params.get("period") or ag["period"]
    window = params.get("window") or ag["window"]
    if period not in timeutil.PERIODS:
        raise ApiError("bad_request", "Parameter 'period' must be one of daily, weekly, monthly, custom, all.")
    if window not in timeutil.WINDOWS:
        raise ApiError("bad_request", "Parameter 'window' must be 'calendar' or 'rolling'.")
    tz = params.get("tz") or saved["tz"]
    if not timeutil.valid_timezone(tz):
        raise ApiError("bad_request", "Parameter 'tz' must be an IANA time zone.")
    at = params.get("at") or saved["at"]
    if not config.TIME_OF_DAY_RE.match(str(at)):
        raise ApiError("bad_request", "Parameter 'at' must be a time as HH:MM.")
    cycle_start = params.get("cycleStart")
    if cycle_start in (None, ""):
        cycle_start = saved["cycle_start"]
    else:
        try:
            cycle_start = config.VALIDATORS["governance.antigravity.cycle_start"](cycle_start)
        except config.Invalid:
            raise ApiError("bad_request", "Parameter 'cycleStart' must be a date as YYYY-MM-DD.")
    anchor = {"tz": tz, "at": at, "cycle_start": cycle_start,
              "weekday": _preview_int(params, "weekday", int(saved["weekday"] or 0), 0, 6),
              "day": _preview_int(params, "day", saved["day"], 1, 31),
              "cycle_days": _preview_int(params, "cycleDays", saved["cycle_days"], 1, timeutil.CYCLE_DAYS_MAX)}
    now = utcnow()
    periods = timeutil.governance_periods(period, window, now=now, count=3, **anchor)
    return {"period": period, "window": window, "timezone": tz, "now": iso(now),
            "rolling": period == "all" or window == "rolling",
            "cycleStart": timeutil.cycle_start_date(cycle_start).isoformat(),
            "periods": [{"start": iso(start), "end": iso(end)} for start, end in periods]}


# ---------------------------------------------------------------------------
# GET /api/v1/governance/antigravity/billing-report?month=YYYY-MM
# ---------------------------------------------------------------------------

REPORT_MONTH_RE = re.compile(r"([0-9]{4})-([0-9]{1,2})")   # fullmatch; ASCII digits only (isdigit takes superscripts)


def _report_month(ctx, tz, now):
    """(start, end) aware local datetimes of the requested calendar month (default: the current month)."""
    raw = str(ctx.params.get("month") or "").strip()
    local_now = now.astimezone(tz)
    if raw:
        found = REPORT_MONTH_RE.fullmatch(raw)
        if not found:
            raise ApiError("bad_request", "Parameter 'month' must be YYYY-MM.")
        year, month = int(found.group(1)), int(found.group(2))
        if not 1 <= month <= 12 or year < 2020:
            raise ApiError("bad_request", "Parameter 'month' must be YYYY-MM.")
        start = local_now.replace(year=year, month=month, day=1, hour=0, minute=0, second=0, microsecond=0)
    else:
        start = local_now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    if start > local_now:
        raise ApiError("bad_request", "Parameter 'month' must not be in the future.")
    end = (start + dt.timedelta(days=32)).replace(day=1)
    return start, end


def project_split(rec, pricing, prefixes, credit, weight="gemini", known=True):
    """[{project, requests, tokens, cost, credit, chargeable}] of one person's usage. Google bills per project, so
    each project gets the list cost of the usage in it; the credit the person used (`credit`) is spread over the
    projects in proportion to their credit-eligible (Gemini) cost, or to their whole cost with weight="cost" (period
    caps), and the rest is charged back. Amounts are None when the person's cost is unknown."""
    items = []
    for project, prec in sorted((rec.get("byProject") or {}).items()):
        gemini, other, _ok, _partial = split_cost(prec, pricing, prefixes)
        items.append((project, prec, gemini, other))
    basis = sum((g if weight == "gemini" else g + o) for _, _, g, o in items)
    out = []
    for project, prec, gemini, other in items:
        row = {"project": project, "requests": to_int(prec.get("requests")), "tokens": to_int(prec.get("tokens")),
               "cost": None, "credit": None, "chargeable": None}
        if known:
            cost = gemini + other
            part = gemini if weight == "gemini" else cost
            share = (credit or 0.0) * part / basis if basis > 0 else 0.0
            row.update(cost=round(cost, 6), credit=round(share, 6), chargeable=round(cost - share, 6))
        out.append(row)
    return out


# ---------------------------------------------------------------------------
# Audit log and webhook
# ---------------------------------------------------------------------------

def write_audit(ctx, action, payload):
    ag = ctx.settings["governance"]["antigravity"]
    entry = {"tool": "control-plane", "action": action, "actor": ctx.identity.email}
    entry.update(payload)
    body = {"logName": "projects/%s/logs/%s" % (ctx.project, ag["audit_log_name"]),
            "resource": {"type": "global", "labels": {"project_id": ctx.project}},
            "entries": [{"severity": "NOTICE", "jsonPayload": entry}]}
    try:
        ctx.rest("POST", "%s/entries:write" % LOGGING_V2, json_body=body)
        return True
    except GcpError as err:
        LOG.warning("audit log write failed kind=%s", err.kind)
        return False


# ---------------------------------------------------------------------------
# Enforcement cycle: POST /api/v1/governance/antigravity/cap (administrator, ad hoc caps, every
# over-cap user) and POST /api/v1/governance/antigravity/enforce (saved policy and enforcement
# mode; Cloud Scheduler or "Run now")
# ---------------------------------------------------------------------------

MAX_BATCH = 100


# ---------------------------------------------------------------------------
# POST /api/v1/governance/antigravity/review (manual mode decisions)
# ---------------------------------------------------------------------------

def _uids(value):
    if not isinstance(value, list) or not value or len(value) > MAX_BATCH:
        raise ApiError("bad_request", "Field 'uids' must be a list of 1 to %d user ids." % MAX_BATCH)
    out = []
    for uid in value:
        if not isinstance(uid, str) or len(uid) != 16 or any(c not in "0123456789abcdef" for c in uid):
            raise ApiError("bad_request", "Field 'uids' contains an invalid user id.")
        if uid not in out:
            out.append(uid)
    return out


def _note(value):
    if value is None:
        return ""
    if not isinstance(value, str) or len(value) > 200 or config.CONTROL_RE.search(value):
        raise ApiError("bad_request", "Field 'note' must be text of at most 200 characters.")
    return value.strip()


def _exception_item(ctx, email, kind, until, note, caps=None):
    caps = caps or {}
    return {"email": email, "type": kind, "until": iso(until) if until else None,
            "tokenCap": caps.get("tokenCap"), "requestCap": caps.get("requestCap"), "costCap": caps.get("costCap"),
            "paidBudget": caps.get("paidBudget"), "creditMonth": caps.get("creditMonth"),
            "note": note, "createdBy": ctx.identity.email, "createdAt": iso(utcnow())}


def _put_exception(state, item):
    state["exceptions"] = [e for e in state.get("exceptions") or [] if e["email"] != item["email"]] + [item]


# ---------------------------------------------------------------------------
# POST /api/v1/governance/antigravity/exceptions and /exceptions/delete
# ---------------------------------------------------------------------------

def _optional_cap(body, name, integer, hi):
    value = body.get(name)
    if value is None or value == "":
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value or value < 0 or value > hi \
            or (integer and not float(value).is_integer()):
        raise ApiError("bad_request", "Field '%s' must be a non-negative %s." % (name, "integer" if integer else "number"))
    return int(value) if integer else round(float(value), 6)


def _target_email(ctx):
    email = ctx.body.get("email")
    if email is not None:
        email = email.strip().lower() if isinstance(email, str) else ""
        if not config.EMAIL_RE.match(email) or not is_human(email):
            raise ApiError("bad_request", "Field 'email' must be the email address of a user.")
        return email, None
    uid = ctx.body.get("uid")
    if not isinstance(uid, str) or len(uid) != 16 or any(c not in "0123456789abcdef" for c in uid):
        raise ApiError("bad_request", "Field 'email' or 'uid' is required.")
    return None, uid


# ---------------------------------------------------------------------------
# POST /api/v1/governance/antigravity/user-action
# ---------------------------------------------------------------------------


def _unconditional_marker_conflict(idx, email, cfg):
    """True when the user is in CONFLICTING_BINDINGS solely because unconditional replaceable access roles and marker
    roles coexist (for example roles/discoveryengine.user alongside CustomAntigravityAdminBlocked). An explicit
    administrator allow or disallow resolves this cleanly; automated runs never touch it."""
    direct = idx.user_bindings(email)
    roles = {role for role, _ in direct}
    if roles & (set(cfg.privileged_roles) | set(cfg.all_extra_access_roles)):
        return False
    managed = set(cfg.replaceable_roles) | cfg.markers
    if any(cond for role, cond in direct if role in managed):
        return False
    return bool(roles & set(cfg.replaceable_roles)) and bool(roles & cfg.markers)


# ---------------------------------------------------------------------------
# GET /api/v1/governance/antigravity/enforcement
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Marker roles left by the retired allow-policy swap (iam_allow_swap): released for one more release
# ---------------------------------------------------------------------------


def _marker_candidates(ctx, idx, cfg, holders):
    """(release, waiting, manual) of the marker holders, decided by the Caps API status (D2): people it suspends or
    blocks are denied by its deny policy, so their marker role is no longer needed; see release_markers."""
    from . import caps_governance
    payload, internal = caps_governance.compute_status(ctx, mode="manual")
    rows = {u["email"]: u for u in payload["users"] or []}
    listed = {e for e, u in rows.items() if u["state"] in (CAPPED, BLOCKED)}
    exceptions = {r["email"]: r for r in payload.get("exceptions") or []}
    usage = internal.get("usage")
    usage_ok = bool(usage is not None and usage.ok)
    release, waiting, manual = [], [], []
    for email in holders:
        state, reason = classify(email, False, idx, cfg)
        if state == NE and reason == "CONFLICTING_BINDINGS" and _unconditional_marker_conflict(idx, email, cfg):
            release.append(email)   # also holds the access role: removing the marker changes no access
            continue
        if state not in (CAPPED, BLOCKED):
            manual.append(email)
            continue
        kind = (exceptions.get(email) or {}).get("type")
        if kind == "allow":
            free = True
        elif kind == "block":
            free = False
        else:
            row = rows.get(email)
            free = usage_ok and (row is None or row.get("overCap") is False)
        (release if free or email in listed else waiting).append(email)
    return release, waiting, manual


def _caps_mode(ctx):
    """True when the Caps API client is configured (marker roles are released against the Caps status)."""
    from .. import caps_client
    return caps_client.client_for(ctx) is not None


def _save_markers(ctx, summary):
    try:
        mutate_state(ctx, lambda state: state.__setitem__("markers", summary))
    except ApiError as err:
        LOG.warning("marker release summary was not saved: %s", err.code)
    return summary


def release_markers(ctx, trigger="scheduled"):
    """Gives the access role back to the people who still hold a marker role of the retired allow-policy swap in the
    primary project's allow policy (suspended or blocked before the move to the Caps API), so that the move never
    leaves anyone suspended for good. A person is released once the Caps API no longer needs the marker: its deny
    policy lists them (suspended or blocked there), or nothing stops them now (no block rule). People who also hold the
    access role only lose the marker. One etag-guarded setIamPolicy for everyone released (re-read and retried once on
    a conflict). Needs the project IAM write role (roles/resourcemanager.projectIamAdmin), which the deployment keeps
    for this cleanup until a later release removes both; without it nothing changes. Needs the Caps API (returns None
    without it). Never raises for an upstream failure. Run by the maintenance tick (services/maintenance.py); the
    summary (counts only) is kept in the governance state for the enforcement status. Returns {"at", "holders",
    "released", "waiting", "manual", "error"}, or None without the Caps API."""
    if not _caps_mode(ctx):
        return None
    backend = "caps_api"
    cfg = gov_config(ctx.settings)
    now = utcnow()
    out = {"at": iso(now), "holders": 0, "released": 0, "waiting": 0, "manual": 0, "error": None}
    released = []
    with _WRITE_LOCK:
        try:
            policy = get_policy(ctx)
        except GcpError as err:
            LOG.warning("marker roles: getIamPolicy failed kind=%s", err.kind)
            out["error"] = err.kind
            return _save_markers(ctx, out)
        idx = PolicyIndex(policy)
        holders = sorted(idx.direct_users(cfg.markers))
        out["holders"] = len(holders)
        if not holders:
            prev = governance_state(ctx).get("markers")
            if isinstance(prev, dict) and prev.get("holders") == 0 and not prev.get("error"):
                return out
            return _save_markers(ctx, out)
        release, waiting, manual = _marker_candidates(ctx, idx, cfg, holders)
        out["manual"] = len(manual)
        for attempt in (1, 2):
            if not release:
                break
            try:
                set_policy(ctx, apply_changes(policy, [(email, "allow") for email in release], cfg))
                released = list(release)
                break
            except GcpError as err:
                if err.kind == "conflict" and attempt == 1:
                    try:
                        policy = get_policy(ctx)
                    except GcpError as again:
                        out["error"] = again.kind
                        break
                    idx = PolicyIndex(policy)
                    still = idx.direct_users(cfg.markers)
                    release = [email for email in release if email in still]
                    continue
                LOG.warning("marker roles: setIamPolicy failed kind=%s", err.kind)
                out["error"] = err.kind
                break
        out["released"] = len(released)
        out["waiting"] = out["holders"] - out["released"] - out["manual"]
    if released:
        write_audit(ctx, "marker_release", {"result": "success", "target": "%d users" % len(released),
                                            "backend": backend, "trigger": trigger, "users": released[:50]})
        ctx.app.invalidate_governance()
    LOG.info("marker roles: %d holders, %d released, %d waiting, %d manual", out["holders"], out["released"],
             out["waiting"], out["manual"])
    return _save_markers(ctx, out)


# ---------------------------------------------------------------------------
# Full AI service & dashboard access block / restore (Users & Access drawer)
# ---------------------------------------------------------------------------


def restore_removed_roles(ctx, email):
    """Legacy cleanup, kept for one more release: gives back the project roles that the retired local "block all AI
    access" removed from `email` (restoreRoles of the sign-in block record; the access role when none was recorded)
    and drops leftover marker roles, in one etag-guarded setIamPolicy (re-read and retried once on a conflict). Blocks
    made through the Caps API never remove roles, so only people blocked before the move need this. Needs the project
    IAM write role. Returns the restored roles; raises ApiError(upstream_error) when the policy cannot be read or
    written."""
    cfg = gov_config(ctx.settings)
    mgr = getattr(ctx.app, "settings", None)
    blocked = mgr.blocked_accounts() if mgr is not None else {}
    prior = (blocked.get(email) or {}).get("restoreRoles") or []
    restored = [r for r in prior if r not in cfg.markers] or [cfg.access_role]
    member = "user:%s" % email
    with _WRITE_LOCK:
        for attempt in (1, 2):
            try:
                policy = get_policy(ctx)
            except GcpError as err:
                LOG.warning("getIamPolicy failed kind=%s", err.kind)
                raise ApiError("upstream_error", "The project IAM policy could not be read.")
            new_policy = copy.deepcopy(policy)
            new_policy["bindings"] = [dict(b) for b in new_policy.get("bindings") or []]
            for role in cfg.markers:
                _remove_member(new_policy, role, member)
            for role in restored:
                _add_member(new_policy, role, member)
            new_policy["version"] = 3
            try:
                set_policy(ctx, new_policy)
                break
            except GcpError as err:
                if err.kind == "conflict" and attempt == 1:
                    continue
                LOG.warning("setIamPolicy failed kind=%s", err.kind)
                raise ApiError("upstream_error", "The IAM policy update failed.")
    return restored


# ---------------------------------------------------------------------------
# GET /api/v1/governance/audit-log
# ---------------------------------------------------------------------------

_RESULT_MAP = {"ok": "success", "success": "success", "applied": "success", "succeeded": "success",
               "partial": "partial", "error": "failed", "failed": "failed", "failure": "failed",
               "aborted": "aborted", "abort": "aborted", "dry_run": "dry_run", "dry-run": "dry_run",
               "dryrun": "dry_run"}
_KNOWN_KEYS = {"tool", "action", "actor", "target", "result"}


def _normalize_entry(entry):
    payload = entry.get("jsonPayload") or {}
    if not isinstance(payload, dict):
        payload = {}
    text = entry.get("textPayload")
    action = payload.get("action") or payload.get("event") or payload.get("command") or (
        text[:80] if isinstance(text, str) else None)
    actor = payload.get("actor") or payload.get("operator") or payload.get("admin") or payload.get("user")
    target = payload.get("target") or payload.get("email") or payload.get("user_email")
    if target is None and isinstance(payload.get("changes"), list):
        target = "%d users" % len(payload["changes"])
    raw_result = str(payload.get("result") or payload.get("status") or "").lower()
    if payload.get("dry_run") is True or payload.get("mode") == "dry_run":
        raw_result = raw_result or "dry_run"
    result = _RESULT_MAP.get(raw_result)
    if result is None:
        result = "failed" if str(entry.get("severity") or "").upper() in ("ERROR", "CRITICAL", "ALERT") else "success"
    tool = payload.get("tool") or "agy-admin"
    details = {k: v for k, v in payload.items() if k not in _KNOWN_KEYS}
    return {"time": iso(parse_rfc3339(entry.get("timestamp"))) or entry.get("timestamp"),
            "actor": actor if isinstance(actor, str) else None, "action": action if isinstance(action, str) else None,
            "target": target if isinstance(target, str) else None, "result": result,
            "tool": "control-plane" if tool == "control-plane" else "agy-admin", "details": details}


def audit_entries(ctx, limit):
    ag = ctx.settings["governance"]["antigravity"]
    log_name = ag["audit_log_name"]
    body = {"resourceNames": ["projects/%s" % ctx.project],
            "filter": 'logName="projects/%s/logs/%s"' % (ctx.project, log_name),
            "orderBy": "timestamp desc", "pageSize": limit}
    data = ctx.rest("POST", "%s/entries:list" % LOGGING_V2, json_body=body, timeout=30)
    return [_normalize_entry(e) for e in data.get("entries") or [] if isinstance(e, dict)][:limit]


