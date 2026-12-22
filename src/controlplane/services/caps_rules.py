"""Fine-grained cap rule fields of the Caps API 1.9.0, in the page's shape and in the API's.

on_limit says what happens when a cap is reached (notify, review or block), metered_services which services count toward
it, service_caps holds an amount per service, and service_account_action what a group rule does to the service accounts
in the group. A rule write replaces the whole stored rule, so every editor must carry over the fields it does not show:
carry_over() does that for user and group rules alike.
"""

from __future__ import annotations

from ..httpkit import ApiError
from . import governance
from .base import to_int

SERVICES = ("antigravity", "gemini_platform", "gemini_enterprise")
ON_LIMIT = ("notify", "review", "block")
ACCOUNT_ACTIONS = ("notify", "skip", "block")
CAPS = (("costCap", "cost_cap", False, 1e9), ("tokenCap", "token_cap", True, 10 ** 12),
        ("requestCap", "request_cap", True, 10 ** 9))
# page name -> Caps API name of the rule fields that 1.9.0 added
FIELDS = {"onLimit": "on_limit", "meteredServices": "metered_services", "serviceCaps": "service_caps",
          "serviceAccountAction": "service_account_action"}


def require_support(ctx, raw):
    """Refuses 1.9.0 rule fields for an older Caps API, which would answer 200 and ignore them."""
    if not isinstance(raw, dict) or not any(raw.get(name) for name in FIELDS):
        return
    from . import caps_identity
    feats = caps_identity.features(ctx)
    if not feats["known"]:
        raise ApiError("unavailable", "The Caps API is unavailable, so the change was not applied. Try again later.")
    if caps_identity.RULE_ACTIONS not in feats["capabilities"]:
        raise ApiError("caps_upgrade_required", caps_identity.UPGRADE_MESSAGE)


def _choice(raw, field, allowed):
    if raw is None or raw == "":
        return None
    value = raw.strip().lower() if isinstance(raw, str) else None
    if value not in allowed:
        raise ApiError("bad_request", "Field '%s' must be one of: %s." % (field, ", ".join(allowed)))
    return value


def clean_services(raw, field="meteredServices"):
    if raw is None:
        return None
    if not isinstance(raw, list) or not raw or any(s not in SERVICES for s in raw):
        raise ApiError("bad_request", "Field '%s' must list at least one of: %s." % (field, ", ".join(SERVICES)))
    return [s for s in SERVICES if s in raw]


def clean_service_caps(raw, field="serviceCaps"):
    """{service: {cost_cap, token_cap, request_cap, on_limit}} or None. Services without any amount are left out."""
    if raw is None:
        return None
    if not isinstance(raw, dict) or any(s not in SERVICES or not isinstance(v, dict) for s, v in raw.items()):
        raise ApiError("bad_request", "Field '%s' must map services to their caps." % field)
    out = {}
    for service in SERVICES:
        entry = raw.get(service)
        if entry is None:
            continue
        caps = {}
        for ours, theirs, integer, hi in CAPS:
            value = governance._optional_cap(entry, ours, integer, hi)  # pylint: disable=protected-access
            if value is not None:
                caps[theirs] = value
        if not caps:
            continue
        action = _choice(entry.get("onLimit"), "onLimit", ON_LIMIT)
        if action:
            caps["on_limit"] = action
        out[service] = caps
    return out or None


def public_service_caps(raw):
    if not isinstance(raw, dict):
        return None
    out = {}
    for service, entry in raw.items():
        if isinstance(entry, dict):
            out[str(service)] = dict({ours: entry.get(theirs) for ours, theirs, _i, _h in CAPS},
                                     onLimit=entry.get("on_limit"))
    return out or None


def clean_cap(entry):
    """on_limit and service_caps of one projectCaps entry, from the page's names or from a stored rule."""
    out = {}
    action = _choice(entry.get("onLimit", entry.get("on_limit")), "onLimit", ON_LIMIT)
    if action:
        out["on_limit"] = action
    raw = entry.get("serviceCaps") if "serviceCaps" in entry else public_service_caps(entry.get("service_caps"))
    caps = clean_service_caps(raw)
    if caps:
        out["service_caps"] = caps
    return out


def public_project_caps(raw):
    if not isinstance(raw, dict):
        return None
    out = {}
    for project, entry in raw.items():
        if isinstance(entry, dict):
            out[str(project)] = dict({ours: entry.get(theirs) for ours, theirs, _i, _h in CAPS},
                                     onLimit=entry.get("on_limit"),
                                     serviceCaps=public_service_caps(entry.get("service_caps")))
    return out or None


def clean(body, group=False):
    """The 1.9.0 fields that the request names, as Caps API fields. A key sent as null clears the stored value (None)."""
    out = {}
    if "onLimit" in body:
        out["on_limit"] = _choice(body["onLimit"], "onLimit", ON_LIMIT)
    if "meteredServices" in body:
        out["metered_services"] = clean_services(body["meteredServices"])
    if "serviceCaps" in body:
        out["service_caps"] = clean_service_caps(body["serviceCaps"])
    if group and "serviceAccountAction" in body:
        out["service_account_action"] = _choice(body["serviceAccountAction"], "serviceAccountAction", ACCOUNT_ACTIONS)
    return out


def unmetered(row):
    """{"unmeteredRequests": {"total", "byType"}} of a Caps row with calls that are logged without a token count, or {}.
    They are in no amount, so an amount next to them is lower than what was really spent."""
    raw = (row or {}).get("unmetered_requests")
    if not isinstance(raw, dict) or to_int(raw.get("total")) <= 0:
        return {}
    kinds = raw.get("by_type") if isinstance(raw.get("by_type"), dict) else {}
    return {"unmeteredRequests": {"total": to_int(raw["total"]),
                                  "byType": {str(k)[:40]: to_int(v) for k, v in kinds.items() if to_int(v) > 0}}}


def _chosen(entry):
    """`entry` (a rule, a service cap or a project cap) without an on_limit that only follows the enforcement mode, at
    every level: written back, it would become an explicit choice that keeps blocking after a switch to manual mode."""
    out = dict(entry)
    if out.pop("on_limit_source", None) == "enforcement_mode":
        out.pop("on_limit", None)
    for name in ("service_caps", "project_caps"):
        if isinstance(out.get(name), dict):
            out[name] = {k: _chosen(v) if isinstance(v, dict) else v for k, v in out[name].items()}
    return out


def decoded(rule):
    """A stored rule with its real type, or None. The Caps API stores a rule that must not block as "allow" for older
    readers and names what it really is in effective_type; read alone, `type` would show a capped identity as exempt."""
    if not isinstance(rule, dict):
        return None
    return _chosen(dict(rule, type=rule["effective_type"]) if rule.get("effective_type") else rule)


def public(raw):
    """The 1.9.0 fields of a stored rule for the pages; None for each one the rule does not have."""
    raw = raw if isinstance(raw, dict) else {}
    return {"onLimit": raw.get("on_limit"), "meteredServices": list(raw.get("metered_services") or []) or None,
            "serviceCaps": public_service_caps(raw.get("service_caps")),
            "serviceAccountAction": raw.get("service_account_action")}


def carry_over(sent, stored, same_type=True):
    """`sent` (from clean) completed with what the stored Caps rule holds for the fields the request did not name."""
    out = dict(sent)
    if same_type and isinstance(stored, dict):
        for name in FIELDS.values():
            if name not in sent and stored.get(name) not in (None, [], {}, ""):
                out[name] = stored[name]
    return {k: v for k, v in out.items() if v is not None}


def _entries(rule):
    """The rule itself and every service and project cap in it: each has its own on_limit."""
    yield rule
    for cap in list((rule.get("project_caps") or {}).values()) + [rule]:
        if isinstance(cap, dict):
            if cap is not rule:
                yield cap
            for entry in (cap.get("service_caps") or {}).values():
                if isinstance(entry, dict):
                    yield entry


def can_block(rule, account=False):
    """Whether reaching a cap of this limit rule can block someone. Without an on_limit it follows the enforcement mode,
    except for a service account, which then only gets an alert."""
    default = "notify" if account else "block"
    top = rule.get("on_limit") or default
    return any((entry.get("on_limit") or top) == "block" for entry in _entries(rule)
               if entry is rule or any(entry.get(k) for _o, k, _i, _h in CAPS))


# Fields that decide whom a rule can block, apart from the amounts.
_SHAPE = ("type", "on_limit", "metered_services", "service_caps", "project_caps", "scope", "projects", "services",
          "service_account_action", "pool", "until")


def only_raises(stored, rule):
    """Whether `rule` differs from the stored one only by higher amounts (0 = unlimited), so it cannot block anyone new.
    An amount that is missing is not unlimited: the group or default cap applies to it again."""
    if not isinstance(stored, dict) or not stored:
        return False
    if any((stored.get(k) or None) != (rule.get(k) or None) for k in _SHAPE):
        return False
    for _ours, name, _integer, _hi in CAPS:
        old, new = stored.get(name), rule.get(name)
        if old is None and new is None:
            continue
        if new is None or (float(new) > 0 and (old is None or float(old) == 0 or float(new) < float(old))):
            return False
    return True
