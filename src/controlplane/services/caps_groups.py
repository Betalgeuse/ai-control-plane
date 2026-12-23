"""Priority-based group governance and bulk user controls over the Caps API (with local fallback).

Primary mode (`caps_api`, Caps API v1.4.9+):
- Groups are first-class subjects in the Caps API (`/v1/groups`, `/v1/caps/groups`, `/v1/groups/{id}/block|unblock|sync`).
- Policy resolution order:
    1. User exception rule (`user`)
    2. Group cap rule (`group:<id>` — lowest integer `priority` wins, tie-breaker `id`)
    3. Global default policy (`policy`)
- Groups can raise OR lower caps relative to the global default policy (`pool: per_member` or `shared`), link an optional
  Google Group (`google_group`, Cloud Identity transitive sync) while always supporting manual member lists and explicit
  exclusions (`excluded`).

Fallback mode (`local_fanout`):
- If a connected Caps API does not expose `/v1/groups` (HTTP 404), groups are stored durably in the control plane's
  `AuxDocStore` (`antigravity_groups`) and reconciled onto per-user Caps rules (`PUT /v1/caps/users/{email}`,
  `POST /v1/users/{email}/block|unblock`) while preserving explicit user-level rules.
"""

from __future__ import annotations

import logging
import math
import re

from .. import caps_client, config, identity, timeutil
from ..caps_client import CapsApiError, CapsClient
from ..httpkit import ApiError
from ..security import is_admin_email, uid_for
from ..settings_store import StoreError, aux_docs
from . import base as _base, caps_governance, caps_identity, caps_policy, caps_rules, caps_usage, governance
from .base import iso, parse_rfc3339, to_int

LOG = logging.getLogger("controlplane.caps_groups")

GROUPS_PATH = "/v1/groups"
GROUPS_DISCOVER_PATH = "/v1/groups/discover"
GROUP_PATH = "/v1/groups/{group_id}"
GROUP_MEMBERS_PATH = "/v1/groups/{group_id}/members"
GROUP_EXCLUSIONS_PATH = "/v1/groups/{group_id}/exclusions"
GROUP_SYNC_PATH = "/v1/groups/{group_id}/sync"
GROUP_BLOCK_PATH = "/v1/groups/{group_id}/block"
GROUP_UNBLOCK_PATH = "/v1/groups/{group_id}/unblock"
CAPS_GROUPS_PATH = "/v1/caps/groups"
CAPS_GROUP_PATH = "/v1/caps/groups/{group_id}"

# Every Caps API operation this module calls (verified against caps_api_openapi.yaml by test_caps_contract.py).
ENDPOINTS = (
    ("GET", GROUPS_PATH),
    ("POST", GROUPS_PATH),
    ("GET", GROUPS_DISCOVER_PATH),
    ("GET", GROUP_PATH),
    ("PATCH", GROUP_PATH),
    ("DELETE", GROUP_PATH),
    ("POST", GROUP_MEMBERS_PATH),
    ("POST", GROUP_EXCLUSIONS_PATH),
    ("POST", GROUP_SYNC_PATH),
    ("POST", GROUP_BLOCK_PATH),
    ("POST", GROUP_UNBLOCK_PATH),
    ("GET", CAPS_GROUPS_PATH),
    ("PUT", CAPS_GROUP_PATH),
    ("DELETE", CAPS_GROUP_PATH),
)

DOC = "antigravity_groups"
GROUP_ID_RE = re.compile(r"^[a-z][a-z0-9-]{1,62}\Z")
VALID_SERVICES = frozenset(("antigravity", "gemini_platform", "gemini_enterprise"))
VALID_RULE_TYPES = frozenset(("limit", "allow", "block"))
VALID_POOLS = frozenset(("per_member", "shared"))
VALID_SCOPES = frozenset(("total", "per_project"))
MAX_GROUPS = 200
MAX_GROUP_MEMBERS = 500
MAX_BULK_TARGETS = 100
GROUPS_PAGE = 500
GROUPS_MAX_PAGES = 5


# ---------------------------------------------------------------------------------------------------------------
# Input validation & normalization
# ---------------------------------------------------------------------------------------------------------------

def _clean_text(raw, field_name, max_len, required=False):
    if raw is None:
        raw = ""
    if not isinstance(raw, str):
        raise ApiError("bad_request", "Field '%s' must be text." % field_name)
    text = config.CONTROL_RE.sub("", raw).strip()
    if required and not text:
        raise ApiError("bad_request", "Field '%s' is required." % field_name)
    if len(text) > max_len:
        raise ApiError("bad_request", "Field '%s' must be at most %d characters." % (field_name, max_len))
    return text


def _clean_group_id(raw, name_fallback=""):
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        slug = re.sub(r"[^a-z0-9]+", "-", str(name_fallback or "").strip().lower()).strip("-")
        if slug and not slug[0].isalpha():
            slug = "g-" + slug
        if len(slug) == 1:
            slug = slug + "-grp"
        raw = slug[:63].rstrip("-")
    if not isinstance(raw, str):
        raise ApiError("bad_request", "Field 'id' must be a string.")
    gid = raw.strip().lower()
    if not GROUP_ID_RE.match(gid):
        raise ApiError(
            "bad_request",
            "Group id must be 2–63 lowercase characters starting with a letter (letters, digits and hyphens only).",
        )
    return gid


def _clean_priority(raw, default=100):
    if raw is None or raw == "":
        return default
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        try:
            raw = int(str(raw).strip())
        except (ValueError, TypeError):
            raise ApiError("bad_request", "Field 'priority' must be an integer between 0 and 100000.")
    if isinstance(raw, float) and not raw.is_integer():
        raise ApiError("bad_request", "Field 'priority' must be an integer between 0 and 100000.")
    val = int(raw)
    if val < 0 or val > 100000:
        raise ApiError("bad_request", "Field 'priority' must be between 0 and 100000.")
    return val


def _clean_people(raw, field_name, max_items=MAX_GROUP_MEMBERS):
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ApiError("bad_request", "Field '%s' must be a list of email addresses." % field_name)
    if len(raw) > max_items:
        raise ApiError("bad_request", "Field '%s' may contain at most %d people." % (field_name, max_items))
    out = []
    seen = set()
    for item in raw:
        if not isinstance(item, str):
            raise ApiError("bad_request", "Every entry in '%s' must be an email address." % field_name)
        addr = item.strip().lower()
        if not addr:
            continue
        if not identity.is_person_key(addr) and not config.EMAIL_RE.match(addr):
            raise ApiError("bad_request", "Invalid email or principal in '%s': %s" % (field_name, addr[:80]))
        if addr not in seen:
            seen.add(addr)
            out.append(addr)
    return sorted(out)


def _clean_google_group(raw):
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ApiError("bad_request", "Field 'googleGroup' must be a Google Group email address.")
    addr = raw.strip().lower()
    if not addr:
        return None
    if len(addr) > 320 or not config.EMAIL_RE.match(addr):
        raise ApiError("bad_request", "Field 'googleGroup' must be a valid email address.")
    return addr


def _clean_services(raw):
    if raw is None:
        return None
    if not isinstance(raw, list):
        raise ApiError("bad_request", "Field 'services' must be a list.")
    out = []
    for item in raw:
        s = str(item or "").strip().lower()
        if s not in VALID_SERVICES:
            raise ApiError("bad_request", "Invalid service '%s'." % s[:40])
        if s not in out:
            out.append(s)
    return out or None


def _clean_projects(raw):
    if raw is None:
        return None
    if not isinstance(raw, list):
        raise ApiError("bad_request", "Field 'projects' must be a list of project IDs.")
    out = []
    for item in raw:
        p = str(item or "").strip()
        if not p:
            continue
        if not config.valid_project(p):
            raise ApiError("bad_request", "Invalid project ID '%s'." % p[:64])
        if p not in out:
            out.append(p)
    return out or None


def _clean_project_caps(raw):
    """Validates optional per-project group caps {project_id: {costCap?, tokenCap?, requestCap?}} -> snake_case."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ApiError("bad_request", "Field 'projectCaps' must be an object keyed by project ID.")
    if len(raw) > 100:
        raise ApiError("bad_request", "Field 'projectCaps' may contain at most 100 projects.")
    out = {}
    for pid_raw, entry in raw.items():
        pid = str(pid_raw or "").strip()
        if not config.valid_project(pid):
            raise ApiError("bad_request", "Invalid project ID '%s' in 'projectCaps'." % pid[:64])
        if not isinstance(entry, dict):
            raise ApiError("bad_request", "Project cap for '%s' must be an object." % pid)
        triplet = {}
        cc = governance._optional_cap(entry, "costCap" if "costCap" in entry else "cost_cap", False, 1e9)
        tc = governance._optional_cap(entry, "tokenCap" if "tokenCap" in entry else "token_cap", True, 10 ** 12)
        rc = governance._optional_cap(entry, "requestCap" if "requestCap" in entry else "request_cap", True, 10 ** 9)
        if cc is not None:
            triplet["cost_cap"] = cc
        if tc is not None:
            triplet["token_cap"] = tc
        if rc is not None:
            triplet["request_cap"] = rc
        triplet.update(caps_rules.clean_cap(entry))
        if not set(triplet) - {"on_limit"}:
            raise ApiError("bad_request", "Set at least one limit for project '%s' in 'projectCaps'." % pid)
        out[pid] = triplet
    return out or None


def _clean_cap_rule(raw):
    """Validates a UI capRule object and returns a Caps API OpenAPI GroupCapRule dict."""
    if not isinstance(raw, dict):
        raise ApiError("bad_request", "Field 'capRule' must be an object.")
    kind = str(raw.get("type") or "limit").strip().lower()
    if kind not in VALID_RULE_TYPES:
        raise ApiError("bad_request", "Group rule 'type' must be 'limit', 'allow' or 'block'.")
    pool = str(raw.get("pool") or "per_member").strip().lower()
    if pool not in VALID_POOLS:
        raise ApiError("bad_request", "Group rule 'pool' must be 'per_member' or 'shared'.")
    note = _clean_text(raw.get("note"), "note", 200)
    scope = raw.get("scope")
    if scope is not None and scope != "":
        scope = str(scope).strip().lower()
        if scope not in VALID_SCOPES:
            raise ApiError("bad_request", "Group rule 'scope' must be 'total' or 'per_project'.")
    else:
        scope = None
    services = _clean_services(raw.get("services"))
    projects = _clean_projects(raw.get("projects")) if kind == "block" else None
    until = raw.get("until")
    if until is not None and until != "":
        if not isinstance(until, str) or len(until) > 64:
            raise ApiError("bad_request", "Field 'until' must be an ISO-8601 timestamp.")
        until = until.strip()
    else:
        until = None

    body = {"type": kind, "pool": pool, "note": note}
    if scope is not None:
        body["scope"] = scope
    if services is not None:
        body["services"] = services
    if projects is not None:
        body["projects"] = projects
    if until is not None:
        body["until"] = until
    if "reconcile" in raw and isinstance(raw.get("reconcile"), bool):
        body["reconcile"] = raw["reconcile"]

    if kind == "limit":
        cost_cap = governance._optional_cap(raw, "costCap", False, 1e9)
        token_cap = governance._optional_cap(raw, "tokenCap", True, 10 ** 12)
        request_cap = governance._optional_cap(raw, "requestCap", True, 10 ** 9)
        pcaps_raw = raw.get("projectCaps") if "projectCaps" in raw else raw.get("project_caps")
        project_caps = _clean_project_caps(pcaps_raw)
        if cost_cap is None and token_cap is None and request_cap is None and not project_caps and \
                not caps_rules.clean_service_caps(raw.get("serviceCaps")):
            raise ApiError("bad_request", "Set at least one limit (cost cap, token cap, request cap or project caps) for the group.")
        if cost_cap is not None:
            body["cost_cap"] = cost_cap
        if token_cap is not None:
            body["token_cap"] = token_cap
        if request_cap is not None:
            body["request_cap"] = request_cap
        if project_caps:
            body["project_caps"] = project_caps
    body.update({k: v for k, v in caps_rules.clean(raw, group=True).items() if v is not None})
    return body


# A PUT /v1/caps/groups/{id} replaces the whole stored rule, so a field the edit dialog does not send (for example
# `services`, which the group dialog never showed) was silently dropped and the rule widened to every default blocked
# service (QA WS4-01). Edits are merges instead: a key that is absent from the request keeps the stored value; a key
# that is present (even null or []) is the new value. `services` and `note` carry over whatever the rule type is; the
# type-specific fields only when the type does not change (a limit's caps mean nothing on a block rule).
_RULE_KEEP_ANY_TYPE = ("services", "note")
_RULE_KEEP_SAME_TYPE = ("pool", "scope", "until", "projects", "costCap", "tokenCap", "requestCap", "projectCaps",
                        "onLimit", "meteredServices", "serviceCaps", "serviceAccountAction")
_RULE_ALIASES = {"costCap": ("cost_cap",), "tokenCap": ("token_cap",), "requestCap": ("request_cap",),
                 "projectCaps": ("project_caps",)}


def merge_rule_input(raw, existing_raw):
    """The UI capRule `raw` with every field it does not mention filled from the stored Caps rule `existing_raw`
    (snake_case GroupCapRule, or None). Returns `raw` unchanged when there is nothing stored."""
    if not isinstance(raw, dict) or not isinstance(existing_raw, dict) or not existing_raw:
        return raw
    prev = _public_cap_rule(existing_raw)
    new_type = str(raw.get("type") or "limit").strip().lower()
    keys = _RULE_KEEP_ANY_TYPE + (_RULE_KEEP_SAME_TYPE if prev.get("type") == new_type else ())
    merged = dict(raw)
    for key in keys:
        if key in raw or any(alias in raw for alias in _RULE_ALIASES.get(key, ())):
            continue
        val = prev.get(key)
        if val is None or val == [] or val == "":
            continue
        merged[key] = val
    return merged


def _stored_group_rule(client, gid):
    """The stored cap rule of group `gid` from GET /v1/groups/{id} (fresh), or None (no rule, no group, or Caps API
    without the groups endpoint)."""
    try:
        data = client.get(GROUP_PATH.replace("{group_id}", CapsClient.quote(gid)), fresh=True).data
    except CapsApiError as err:
        if err.status in (404, 405):
            return None
        raise
    if not isinstance(data, dict):
        return None
    rule = data.get("cap_rule") if isinstance(data.get("cap_rule"), dict) else (
        data.get("rule") if isinstance(data.get("rule"), dict) else None)
    return rule


# ---------------------------------------------------------------------------------------------------------------
# Comparison against global default policy & view formatting
# ---------------------------------------------------------------------------------------------------------------

def _dim_compare(group_val, policy_val):
    if group_val is None:
        return None
    g = float(group_val)
    p = float(policy_val or 0.0)
    if p <= 0:
        return {"direction": "set" if g > 0 else "equal", "group": group_val, "policy": policy_val, "deltaPct": None}
    if g <= 0:
        return {"direction": "unlimited", "group": 0, "policy": policy_val, "deltaPct": None}
    diff = g - p
    if abs(diff) < 1e-9:
        direction = "equal"
    elif diff > 0:
        direction = "higher"
    else:
        direction = "lower"
    pct = round(((g - p) / p) * 100.0, 1)
    return {"direction": direction, "group": group_val, "policy": policy_val, "deltaPct": pct}


def compare_rule_to_policy(cap_rule, policy):
    """Compares a group cap rule against the global default policy to show raised/lowered indicators."""
    if not isinstance(cap_rule, dict) or cap_rule.get("type") != "limit":
        return None
    p = policy or {}
    dims = {
        "cost": _dim_compare(cap_rule.get("cost_cap"), p.get("cost_cap")),
        "tokens": _dim_compare(cap_rule.get("token_cap"), p.get("token_cap")),
        "requests": _dim_compare(cap_rule.get("request_cap"), p.get("request_cap")),
    }
    active = [v for v in dims.values() if v is not None]
    if not active:
        return None
    dirs = {v["direction"] for v in active}
    if "higher" in dirs and "lower" in dirs:
        overall = "mixed"
    elif "higher" in dirs or "unlimited" in dirs:
        overall = "higher"
    elif "lower" in dirs or "set" in dirs:
        overall = "lower"
    else:
        overall = "equal"
    return {"overall": overall, **dims}


def _public_project_caps(raw):
    if not isinstance(raw, dict) or not raw:
        return None
    out = {}
    for pid, entry in raw.items():
        if not isinstance(entry, dict):
            continue
        out[str(pid)] = {
            "costCap": entry.get("cost_cap") if "cost_cap" in entry else entry.get("costCap"),
            "tokenCap": entry.get("token_cap") if "token_cap" in entry else entry.get("tokenCap"),
            "requestCap": entry.get("request_cap") if "request_cap" in entry else entry.get("requestCap"),
            "onLimit": entry.get("on_limit"),
            "serviceCaps": caps_rules.public_service_caps(entry.get("service_caps")),
        }
    return out or None


def _public_cap_rule(raw):
    raw = caps_rules.decoded(raw)
    if raw is None:
        return None
    return {
        "type": raw.get("type") or "limit",
        "pool": raw.get("pool") or "per_member",
        "costCap": raw.get("cost_cap"),
        "tokenCap": raw.get("token_cap"),
        "requestCap": raw.get("request_cap"),
        "scope": raw.get("scope"),
        "projectCaps": _public_project_caps(raw.get("project_caps")),
        "services": list(raw.get("services") or []),
        "projects": list(raw.get("projects") or []) if raw.get("projects") is not None else None,
        "until": raw.get("until"),
        "note": raw.get("note") or "",
        **caps_rules.public(raw),
    }


def _public_group_block(raw):
    """Sanitized public view of a group block (strips internal confirmation maps with raw SA emails/project IDs)."""
    if not isinstance(raw, dict):
        return None
    return {k: v for k, v in raw.items() if k != "confirmed_service_accounts"}


def _public_group_members(gcap, gid, cap_rule_raw=None, policy=None):
    """Normalizes GroupCap.members[] from Caps API v1.5.0+ (with legacy fallback derivation)."""
    raw_members = (gcap or {}).get("members")
    if not isinstance(raw_members, list):
        return []
    cmp_overall = (compare_rule_to_policy(cap_rule_raw, policy) or {}).get("overall")
    cmp_map = {"higher": "raised", "lower": "lowered", "equal": "same", "mixed": "mixed"}
    out = []
    for item in raw_members:
        if not isinstance(item, dict) or not item.get("email"):
            continue
        email = str(item["email"]).strip().lower()
        rs = str(item.get("rule_source") or "").strip()
        eff_src = item.get("effective_source")
        if eff_src not in ("user", "group", "policy"):
            if rs == "user":
                eff_src = "user"
            elif rs.startswith("group:"):
                eff_src = "group"
            else:
                eff_src = "policy"
        cmp_def = item.get("compared_to_default")
        if cmp_def not in ("raised", "lowered", "same", "exempt", "blocked", "mixed"):
            if item.get("status") == "blocked":
                cmp_def = "blocked"
            elif eff_src == "group" and rs == ("group:%s" % gid):
                if isinstance(cap_rule_raw, dict) and cap_rule_raw.get("type") == "allow":
                    cmp_def = "exempt"
                elif isinstance(cap_rule_raw, dict) and cap_rule_raw.get("type") == "block":
                    cmp_def = "blocked"
                else:
                    cmp_def = cmp_map.get(cmp_overall, "same")
            else:
                cmp_def = "same"
        row_out = {
            "email": email,
            "uid": uid_for(email),
            "principalType": item.get("principal_type") or caps_governance.principal_type(email),
            "status": item.get("status") or "active",
            "ruleSource": rs or eff_src,
            "effectiveSource": eff_src,
            "comparedToDefault": cmp_def,
            "utilizationPct": item.get("utilization_pct"),
            "estimatedCost": item.get("estimated_cost"),
        }
        if item.get("protected") is True:
            row_out["protected"] = True
        if item.get("on_limit") in caps_rules.ON_LIMIT:
            row_out["onLimit"] = item.get("on_limit")
        out.append(row_out)
    return out


def _public_group(g, gcap=None, policy=None, mode="caps_api"):
    gid = str(g.get("id") or "")
    members = sorted({str(m).strip().lower() for m in (g.get("members") or ()) if m})
    synced = sorted({str(m).strip().lower() for m in (g.get("synced_members") or ()) if m})
    excluded = sorted({str(m).strip().lower() for m in (g.get("excluded") or ()) if m})
    eff_raw = g.get("effective_members")
    if isinstance(eff_raw, list):
        effective = sorted({str(m).strip().lower() for m in eff_raw if m})
    else:
        effective = sorted((set(members) | set(synced)) - set(excluded))
    cap_rule_raw = g.get("cap_rule") if isinstance(g.get("cap_rule"), dict) else (
        (gcap or {}).get("rule") if isinstance((gcap or {}).get("rule"), dict) else None
    )
    block = g.get("block") if isinstance(g.get("block"), dict) else (
        (gcap or {}).get("block") if isinstance((gcap or {}).get("block"), dict) else None
    )
    usage = (gcap or {}).get("usage") if isinstance((gcap or {}).get("usage"), dict) else {}
    ms = (gcap or {}).get("member_status") if isinstance((gcap or {}).get("member_status"), dict) else {}
    qb = caps_usage.normalize_caps_quota_breakdown((gcap or {}).get("quota_breakdown"))
    return {
        "id": gid,
        "name": g.get("name") or gid,
        "description": g.get("description") or "",
        "priority": to_int(g.get("priority")) if g.get("priority") is not None else 100,
        "members": members,
        "syncedMembers": synced,
        "excluded": excluded,
        "effectiveMembers": effective,
        "memberCount": len(effective),
        "googleGroup": g.get("google_group") or None,
        "syncedAt": g.get("synced_at") or None,
        "syncError": g.get("sync_error") or None,
        "capRule": _public_cap_rule(cap_rule_raw),
        "comparison": compare_rule_to_policy(cap_rule_raw, policy),
        "blocked": bool(block) or bool(cap_rule_raw and cap_rule_raw.get("type") == "block"),
        "block": _public_group_block(block),
        "pool": (cap_rule_raw or {}).get("pool") or (gcap or {}).get("pool"),
        "usage": {
            "requests": to_int(usage.get("requests")),
            "tokens": to_int(usage.get("total_tokens")),
            "estimatedCost": usage.get("estimated_cost"),
        } if usage else None,
        "quotaBreakdown": qb,
        "utilizationPct": (gcap or {}).get("utilization_pct"),
        "overCap": (gcap or {}).get("over_cap"),
        "overProjects": list((gcap or {}).get("over_projects") or []),
        "memberStatus": {
            "active": to_int(ms.get("active")),
            "overCap": to_int(ms.get("over_cap")),
            "suspended": to_int(ms.get("suspended")),
            "blocked": to_int(ms.get("blocked")),
        } if ms else None,
        "memberDetails": _public_group_members(gcap, gid, cap_rule_raw=cap_rule_raw, policy=policy),
        "models": [],
        "memberUsage": [],
        "updatedAt": g.get("updated_at") or None,
        "updatedBy": g.get("updated_by") or None,
        "source": mode,
    }


# ---------------------------------------------------------------------------------------------------------------
# Local fallback store (AuxDocStore) when a connected Caps API does not expose /v1/groups
# ---------------------------------------------------------------------------------------------------------------

def _local_load(ctx):
    try:
        doc, _ = aux_docs(getattr(ctx, "app", None)).load(DOC)
    except StoreError as err:
        LOG.warning("local groups doc load failed: %s", err)
        return {"version": 1, "groups": {}}
    if not isinstance(doc, dict) or not isinstance(doc.get("groups"), dict):
        return {"version": 1, "groups": {}}
    return doc


def _local_mutate(ctx, fn):
    try:
        return aux_docs(getattr(ctx, "app", None)).mutate(DOC, fn)
    except StoreError as err:
        raise ApiError("storage_error", "Could not save local group configuration: %s" % err)


def _local_effective_members(g):
    return sorted((set(g.get("members") or ()) | set(g.get("synced_members") or ())) - set(g.get("excluded") or ()))


def _local_winning_group(groups_map, email):
    """Returns (gid, group_dict) of the lowest-priority local group that governs `email` with a cap_rule or block."""
    ordered = sorted(
        groups_map.values(),
        key=lambda g: (to_int(g.get("priority")) if g.get("priority") is not None else 100, str(g.get("id") or "")),
    )
    for g in ordered:
        if email in _local_effective_members(g) and (g.get("block") or g.get("cap_rule")):
            return g.get("id"), g
    return None, None


def _reconcile_local_members(ctx, fw, affected_emails, groups_map, mirror, force_unblock=False):
    """Fans out local fallback group policies onto per-user Caps API rules without overwriting explicit user rules."""
    for email in sorted({e for e in affected_emails if e}):
        exc = mirror.get(email)
        if exc and not str(exc.get("note") or "").startswith("[group:"):
            continue   # explicit user-level exception rule always wins over any group
        gid, grp = _local_winning_group(groups_map, email)
        if grp is None:
            fw.call("DELETE", caps_governance.USER_RULE_PATH, email, ok_statuses=(404,))
            fw.call("POST", caps_governance.UNBLOCK_PATH, email,
                    {"reason": "Group rule removed (AI Control Plane)."}, ok_statuses=(404,))
            continue
        note_prefix = "[group:%s] " % gid
        block = grp.get("block")
        rule = grp.get("cap_rule")
        if block or (rule and rule.get("type") == "block"):
            note = (note_prefix + str((block or {}).get("reason") or (rule or {}).get("note") or "Blocked by group"))[:200]
            fw.call("PUT", caps_governance.USER_RULE_PATH, email, {"type": "block", "note": note})
            fw.call("POST", caps_governance.BLOCK_PATH, email, {"reason": note})
        elif rule and rule.get("type") == "allow":
            note = (note_prefix + str(rule.get("note") or "Allowed by group"))[:200]
            body = {"type": "allow", "note": note}
            if rule.get("until"):
                body["until"] = rule["until"]
            fw.call("PUT", caps_governance.USER_RULE_PATH, email, body)
            fw.call("POST", caps_governance.UNBLOCK_PATH, email, {"reason": note}, ok_statuses=(404,))
        elif rule and rule.get("type") == "limit":
            note = (note_prefix + str(rule.get("note") or "Group cap"))[:200]
            body = {"type": "limit", "note": note}
            for k in ("cost_cap", "token_cap", "request_cap", "until"):
                if rule.get(k) is not None:
                    body[k] = rule[k]
            fw.call("PUT", caps_governance.USER_RULE_PATH, email, body)
            if force_unblock:
                fw.call("POST", caps_governance.UNBLOCK_PATH, email,
                        {"reason": "Group block lifted (AI Control Plane)."}, ok_statuses=(404,))


# ---------------------------------------------------------------------------------------------------------------
# Snapshot & read paths
# ---------------------------------------------------------------------------------------------------------------

def _num_or_none(val):
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    f = float(val)
    return f if math.isfinite(f) else None


def _group_usage_rows(client, start, end):
    """Per-identity Caps UserUsage rows across every service (both people and service accounts) for group drilldown."""
    params = {"start": start.isoformat(), "end": end.isoformat(), "limit": caps_governance.USAGE_PAGE}
    reply = client.get_all(caps_governance.USAGE_USERS_PATH, params, max_pages=caps_governance.USAGE_MAX_PAGES)
    rows = {}
    for row in (reply.data or {}).get("data") or []:
        if isinstance(row, dict):
            email = str(row.get("email") or "").strip().lower()
            if identity.is_person_key(email) or caps_governance.is_service_account(email):
                rows[email] = row
    return reply, rows


def _has_calls(m):
    return bool(m["tokens"] or m["requests"] or m["cost"] or caps_usage.sum_metering(m["meters"])["failedRequests"])


def _enrich_groups_with_usage(groups, usage_rows=None, cap_rows=None, is_custom_range=False, policy=None, ctx=None):
    """Hydrates every group (Caps-managed AND inherited GCP IAM groups) with aggregated `models[]` and per-member
    `memberUsage[]` drill-down rows. Preserves all existing fields and backfills `usage` on inherited/local groups
    (or overrides `usage` when a custom date range is requested)."""
    u_map = {}
    if isinstance(usage_rows, dict):
        for email, row in usage_rows.items():
            if isinstance(row, dict):
                u_map[str(email).strip().lower()] = row
    c_map = {}
    if isinstance(cap_rows, dict):
        for email, row in cap_rows.items():
            if isinstance(row, dict):
                c_map[str(email).strip().lower()] = row
    policy_metered = set(caps_governance._metered(policy or {}))

    for g in groups:
        if not isinstance(g, dict):
            continue
        details_by_email = {
            str(md.get("email") or "").strip().lower(): md
            for md in (g.get("memberDetails") or ())
            if isinstance(md, dict) and md.get("email")
        }
        member_emails = []
        seen = set()
        for em in list(g.get("effectiveMembers") or ()) + list(details_by_email.keys()):
            norm = str(em or "").strip().lower()
            if norm and norm not in seen:
                seen.add(norm)
                member_emails.append(norm)

        grp_models = {}
        grp_bases = []
        member_usage = []
        tot_reqs = 0
        tot_toks = 0
        tot_cost = 0.0

        for email in member_emails:
            urow = u_map.get(email) or {}
            crow = c_map.get(email) or {}
            md = details_by_email.get(email) or {}
            c_usage = crow.get("usage") if isinstance(crow.get("usage"), dict) else {}

            # Use each member's actual metered services (e.g. an SA with a gemini_platform rule), else policy default.
            member_surfaces = {str(s) for s in (crow.get("metered_services") or ()) if isinstance(s, str)}
            if not member_surfaces:
                member_surfaces = policy_metered
            per_model = {}
            all_by_model = [m for m in (urow.get("by_model") or ()) if isinstance(m, dict)]
            raw_models = [
                m for m in all_by_model
                if str(m.get("surface") or caps_governance.SURFACE) in member_surfaces
            ]
            for m in raw_models:
                mname = str(m.get("model") or "").strip()
                if not mname:
                    continue
                mtoks = to_int(m.get("total_tokens"))
                mreqs = to_int(m.get("requests"))
                mcost = _num_or_none(m.get("estimated_cost")) or 0.0
                rec = per_model.setdefault(mname, {"model": mname, "tokens": 0, "requests": 0, "cost": 0.0, "meters": []})
                rec["meters"].append(caps_usage.metering(m))
                rec["tokens"] += mtoks
                rec["requests"] += mreqs
                rec["cost"] += mcost

            models_list = sorted(
                (
                    {
                        "model": m["model"],
                        "tokens": m["tokens"],
                        "requests": m["requests"],
                        "cost": round(m["cost"], 4),
                        **caps_usage.sum_metering(m["meters"]),
                    }
                    for m in per_model.values()
                    if _has_calls(m)
                ),
                key=lambda m: (-m["cost"], -m["tokens"], -m["requests"], m["model"]),
            )
            for m in per_model.values():
                if not _has_calls(m):
                    continue
                gm = grp_models.setdefault(m["model"], {"model": m["model"], "tokens": 0, "requests": 0, "cost": 0.0,
                                                        "meters": []})
                gm["meters"] += m["meters"]
                gm["tokens"] += m["tokens"]
                gm["requests"] += m["requests"]
                gm["cost"] += m["cost"]

            if urow:
                sc = caps_governance._service_counts(urow, member_surfaces)
                toks = sc["tokens"] or sum(m["tokens"] for m in models_list)
                reqs = sc["requests"] or sum(m["requests"] for m in models_list)
                if raw_models:
                    cost = sum(_num_or_none(m.get("estimated_cost")) or 0.0 for m in raw_models)
                elif not all_by_model:
                    cost = _num_or_none(urow.get("estimated_cost")) or 0.0
                else:
                    cost = 0.0
            elif not is_custom_range and c_usage:
                toks = to_int(c_usage.get("total_tokens"))
                reqs = to_int(c_usage.get("requests"))
                cost = _num_or_none(c_usage.get("estimated_cost")) or 0.0
            else:
                toks = 0
                reqs = 0
                cost = 0.0 if is_custom_range else (_num_or_none(md.get("estimatedCost")) or 0.0)

            util = _num_or_none(md.get("utilizationPct"))
            if util is None:
                util = _num_or_none(crow.get("utilization_pct"))
            util_out = round(util, 1) if util is not None else None
            status_out = md.get("status") or crow.get("status") or "active"
            prot = caps_identity.protection_of(ctx, email, crow) if ctx is not None else {
                "protected": bool(crow.get("protected") or md.get("protected")),
                "reason": crow.get("protected_reason"),
            }

            tot_reqs += reqs
            tot_toks += toks
            tot_cost += cost
            mu_row = {
                "email": email,
                "uid": uid_for(email),
                "principalType": md.get("principalType") or crow.get("principal_type") or caps_governance.principal_type(email),
                "tokens": toks,
                "requests": reqs,
                "cost": round(cost, 4),
                "utilizationPct": util_out,
                "status": status_out,
                "models": models_list,
                # A person with no model row: the person's own counters, unless other services are in them too.
                **caps_usage.sum_metering([caps_usage.metering(m) for m in raw_models] if all_by_model
                                          else [caps_usage.metering(urow)]),
            }
            grp_bases += caps_usage.usage_bases(raw_models)
            if prot.get("protected"):
                mu_row["protected"] = True
                mu_row["protectedReason"] = prot.get("reason")
            member_usage.append(mu_row)

        member_usage.sort(key=lambda u: (-u["cost"], -u["tokens"], -u["requests"], u["email"]))
        models_out = sorted(
            (
                {
                    "model": m["model"],
                    "tokens": m["tokens"],
                    "requests": m["requests"],
                    "cost": round(m["cost"], 4),
                    **caps_usage.sum_metering(m["meters"]),
                }
                for m in grp_models.values()
            ),
            key=lambda m: (-m["cost"], -m["tokens"], -m["requests"], m["model"]),
        )
        g["models"] = models_out
        g["memberUsage"] = member_usage
        # GET /v1/caps/groups has no basis, WTU, logged cost or failed calls of its own: they come from the members.
        g.update(caps_usage.sum_metering(member_usage))
        qb = g.get("quotaBreakdown")
        if isinstance(qb, dict) and not (qb.get("excludeIncludedQuota") and qb.get("hasIncluded")):
            bases = {b["costBasis"] for b in grp_bases}
            if bases:
                qb["costBasis"] = bases.pop() if len(bases) == 1 else "mixed"
        if is_custom_range:
            g["usage"] = {
                "requests": tot_reqs,
                "tokens": tot_toks,
                "estimatedCost": round(tot_cost, 4),
            }
        elif g.get("usage") is None and (tot_reqs > 0 or tot_toks > 0 or tot_cost > 0):
            g["usage"] = {
                "requests": tot_reqs,
                "tokens": tot_toks,
                "estimatedCost": round(tot_cost, 4),
            }


def _merge_inherited_groups(ctx, managed_groups, policy=None, disc=None):
    """Merges discovered GCP IAM / Cloud Identity groups directly with Caps-managed groups.
    Returns (unified_groups, discovery_dict, all_iam_emails)."""
    if disc is None:
        disc = _discover_iam_groups_core(ctx, existing_groups=managed_groups)
    disc_by_email = {str(g.get("email") or "").strip().lower(): g for g in (disc.get("groups") or ()) if g.get("email")}

    groups = []
    used_ids = set()
    managed_emails = set()
    for g in managed_groups:
        row = dict(g)
        used_ids.add(str(row.get("id") or ""))
        gg = str(row.get("googleGroup") or "").strip().lower()
        dmeta = disc_by_email.get(gg) if gg else None
        if gg:
            managed_emails.add(gg)
        row["managed"] = True
        row["inherited"] = bool(gg)
        row["discoverySources"] = list((dmeta or {}).get("sources") or (["cloud_identity"] if gg else []))
        row["iamProjects"] = list((dmeta or {}).get("projects") or [])
        row["iamRoles"] = list((dmeta or {}).get("roles") or [])
        row.setdefault("models", [])
        row.setdefault("memberUsage", [])
        groups.append(row)

    # Inherit every discovered GCP IAM / Cloud Identity group directly into the list (follows default policy until set).
    for email in sorted(disc_by_email):
        if email in managed_emails:
            continue
        d = disc_by_email[email]
        sources = list(d.get("sources") or [])
        raw_members = sorted({str(m).strip().lower() for m in (d.get("members") or ()) if isinstance(m, str) and m.strip()})
        mcount = d.get("memberCount") if isinstance(d.get("memberCount"), int) else len(raw_members)
        slug = _slug_group_id(email, used_ids)
        groups.append({
            "id": slug,
            "name": d.get("displayName") or email,
            "description": "",
            "priority": None,
            "members": [],
            "syncedMembers": raw_members,
            "excluded": [],
            "effectiveMembers": raw_members,
            "memberCount": mcount,
            "googleGroup": email,
            "syncedAt": None,
            "syncError": None,
            "capRule": None,
            "comparison": compare_rule_to_policy(None, policy),
            "blocked": False,
            "block": None,
            "pool": None,
            "usage": None,
            "quotaBreakdown": None,
            "utilizationPct": None,
            "overCap": False,
            "overProjects": [],
            "memberStatus": None,
            "memberDetails": [],
            "models": [],
            "memberUsage": [],
            "updatedAt": None,
            "updatedBy": None,
            "source": "cloud_identity" if "cloud_identity" in sources else "iam_binding",
            "managed": False,
            "inherited": True,
            "discoverySources": sources,
            "iamProjects": list(d.get("projects") or []),
            "iamRoles": list(d.get("roles") or []),
        })

    groups.sort(key=lambda g: (0 if g.get("managed") else 1,
                               g["priority"] if isinstance(g.get("priority"), int) else 10**9,
                               str(g.get("name") or g.get("id") or "").lower()))
    return groups, disc, sorted(disc_by_email.keys())


def inherited_groups_overlay(ctx, managed_groups, fresh=False):
    """Fast helper for caps_control (project-caps / model-control) that merges cached IAM/Cloud Identity groups
    on top of already-fetched Caps API groups without re-fetching /v1/caps/groups or /v1/caps/policy."""
    disc = _discover_iam_groups_core(ctx, existing_groups=managed_groups, fresh=fresh)
    unified, _, _ = _merge_inherited_groups(ctx, managed_groups, policy=None, disc=disc)
    return unified


def groups_snapshot(ctx, client=None, fresh=False, policy=None, include_inherited=False,
                    preloaded_groups_reply=None, preloaded_caps_reply=None, preloaded_disc=None,
                    usage_rows=None, cap_rows=None, is_custom_range=False):
    """Reads all groups + group caps (in parallel!) for compute_status and list_groups.
    When include_inherited=True, also inherits discovered GCP IAM / Cloud Identity groups (managed=False, priority=None)
    so Users tab badges, filter dropdowns, and Groups tab counters stay 100% consistent with console IAM groups.
    Returns {"mode", "groups", "byId", "memberGroups", "readable"} without failing the caller page."""
    client = client or caps_governance._require_client(ctx)
    mode = "caps_api"
    raw_groups = []
    caps_by_id = {}
    readable = True

    tasks = {}
    if preloaded_groups_reply is None:
        tasks["groups"] = lambda: client.get_all(GROUPS_PATH, {"limit": GROUPS_PAGE},
                                                 max_pages=GROUPS_MAX_PAGES, fresh=fresh)
    if preloaded_caps_reply is None:
        tasks["caps"] = lambda: client.get_all(
            CAPS_GROUPS_PATH,
            {"limit": GROUPS_PAGE, "fresh": True if fresh else None},
            max_pages=GROUPS_MAX_PAGES,
            fresh=fresh,
        )
    if include_inherited and preloaded_disc is None:
        tasks["disc"] = lambda: _discover_iam_groups_core(ctx, existing_groups=(), fresh=fresh)

    res = caps_governance._run_concurrent(tasks, max_workers=4) if tasks else {}

    g_outcome = preloaded_groups_reply if preloaded_groups_reply is not None else res.get("groups", (False, None))
    ok_g, g_val = g_outcome
    if ok_g:
        caps_governance._note(ctx, GROUPS_PATH, g_val)
        raw_groups = [g for g in ((g_val.data or {}).get("data") or ()) if isinstance(g, dict)]
    elif isinstance(g_val, CapsApiError) and g_val.status == 404:
        mode = "local_fanout"
        doc = _local_load(ctx)
        raw_groups = [g for g in (doc.get("groups") or {}).values() if isinstance(g, dict)]
    else:
        readable = False
        if g_val is not None:
            caps_governance._warn(ctx, GROUPS_PATH, g_val)
        return {"mode": mode, "groups": [], "byId": {}, "memberGroups": {}, "readable": False}

    if mode == "caps_api":
        c_outcome = preloaded_caps_reply if preloaded_caps_reply is not None else res.get("caps", (False, None))
        ok_c, c_val = c_outcome
        if ok_c:
            caps_governance._note(ctx, CAPS_GROUPS_PATH, c_val)
            for row in (c_val.data or {}).get("data") or ():
                if isinstance(row, dict) and row.get("group"):
                    caps_by_id[str(row["group"])] = row
        elif isinstance(c_val, CapsApiError) and c_val.status != 404:
            caps_governance._warn(ctx, CAPS_GROUPS_PATH, c_val)

    public = [_public_group(g, caps_by_id.get(str(g.get("id") or "")), policy=policy, mode=mode) for g in raw_groups]
    public.sort(key=lambda g: (g["priority"], g["id"]))
    disc = {}
    iam_emails = []
    if include_inherited:
        if preloaded_disc is not None:
            disc_in = preloaded_disc
        else:
            d_ok, d_val = res.get("disc", (False, None))
            disc_in = d_val if (d_ok and isinstance(d_val, dict)) else None
        public, disc, iam_emails = _merge_inherited_groups(ctx, public, policy=policy, disc=disc_in)

    if usage_rows is not None or cap_rows is not None:
        _enrich_groups_with_usage(public, usage_rows=usage_rows, cap_rows=cap_rows,
                                  is_custom_range=is_custom_range, policy=policy, ctx=ctx)

    by_id = {g["id"]: g for g in public}
    member_groups = {}
    for g in public:
        for email in g["effectiveMembers"]:
            member_groups.setdefault(email, []).append({
                "id": g["id"],
                "name": g["name"],
                "priority": g["priority"],
                "hasRule": bool(g["capRule"]),
                "ruleType": (g["capRule"] or {}).get("type"),
                "pool": g["pool"],
                "blocked": g["blocked"],
                "managed": bool(g.get("managed", True)),
                "inherited": bool(g.get("inherited")),
                "googleGroup": g.get("googleGroup"),
            })
    return {
        "mode": mode,
        "groups": public,
        "byId": by_id,
        "memberGroups": member_groups,
        "readable": readable,
        "discovery": disc,
        "iamEmails": iam_emails,
    }


def _slug_group_id(email, used_ids):
    """Derives a valid Caps API group ID (^[a-z][a-z0-9-]{1,62}$) from a group email without colliding with used IDs."""
    local = str(email or "").split("@", 1)[0].strip().lower()
    base_slug = re.sub(r"[^a-z0-9-]+", "-", local).strip("-")
    if not base_slug or not base_slug[0].isalpha():
        base_slug = "grp-" + (base_slug or "iam")
    if len(base_slug) < 2:
        base_slug = base_slug + "-grp"
    base_slug = base_slug[:56].rstrip("-")
    if base_slug in ("discover",):
        base_slug = "grp-" + base_slug
    cand = base_slug
    idx = 2
    while cand in used_ids or not GROUP_ID_RE.match(cand):
        suffix = "-%d" % idx
        cand = base_slug[:63 - len(suffix)].rstrip("-") + suffix
        idx += 1
    used_ids.add(cand)
    return cand


def list_groups(ctx):
    """GET /api/v1/governance/antigravity/groups — unified list of Caps-managed groups AND automatically inherited
    GCP IAM / Cloud Identity groups enriched with per-model (`models[]`) and per-member (`memberUsage[]`) drill-down."""
    client = caps_governance._require_client(ctx)
    fresh = caps_governance._fresh(client)
    cfg = governance.gov_config(ctx.settings)
    ag = ctx.settings["governance"]["antigravity"]
    anchors = governance.period_anchor(ctx.settings)
    zone = timeutil.get_zone(anchors["tz"])
    now = governance.utcnow()
    today = now.astimezone(zone).date()

    params = getattr(ctx, "params", None) or {}
    has_custom = any(str(params.get(k) or "").strip() for k in ("start", "end", "month", "days"))
    if has_custom:
        _, pred_first, pred_today = caps_governance._resolve_history_dates(params, today)
    else:
        pred_first, pred_today = caps_governance._predict_period_dates(ag, anchors, now, zone)
        if pred_first is None:
            pred_first, pred_today = today.replace(day=1), today

    # Fetch policy, groups, group caps, user caps, user model usage, eligible users, and IAM discovery in ONE batch.
    batch = {
        "policy": lambda: client.get(caps_governance.POLICY_PATH, fresh=fresh),
        "groups": lambda: client.get_all(GROUPS_PATH, {"limit": GROUPS_PAGE},
                                         max_pages=GROUPS_MAX_PAGES, fresh=fresh),
        "group_caps": lambda: client.get_all(
            CAPS_GROUPS_PATH,
            {"limit": GROUPS_PAGE, "fresh": True if fresh else None},
            max_pages=GROUPS_MAX_PAGES,
            fresh=fresh,
        ),
        "caps_users": lambda: client.get_all(
            caps_governance.USERS_PATH,
            {"limit": caps_governance.USERS_PAGE, "fresh": True if fresh else None},
            max_pages=caps_governance.USERS_MAX_PAGES,
            fresh=fresh,
        ),
        "usage_users": lambda pf=pred_first, pt=pred_today: _group_usage_rows(client, pf, pt),
        "eligible": lambda: caps_governance.eligible_users(ctx, cfg),
        "disc": lambda: _discover_iam_groups_core(ctx, existing_groups=(), fresh=fresh),
    }
    res = caps_governance._run_concurrent(batch, max_workers=8)

    ok_p, p_reply = res["policy"]
    if ok_p:
        caps_governance._note(ctx, caps_governance.POLICY_PATH, p_reply)
        policy = p_reply.data if isinstance(p_reply.data, dict) else {}
    else:
        caps_governance._warn(ctx, caps_governance.POLICY_PATH, p_reply)
        policy = {}

    cap_rows = {}
    ok_cu, cu_reply = res["caps_users"]
    if ok_cu and isinstance(getattr(cu_reply, "data", None), dict):
        caps_governance._note(ctx, caps_governance.USERS_PATH, cu_reply)
        for row in cu_reply.data.get("data") or ():
            if isinstance(row, dict) and row.get("email"):
                cap_rows[str(row["email"]).strip().lower()] = row

    range_first, range_last = pred_first, pred_today
    usage_rows = {}
    ok_uu, uu_val = res["usage_users"]
    # If default (non-custom) mode and policy window start differs from prediction, re-fetch exact window.
    if not has_custom:
        cw = policy.get("current_window") if isinstance(policy.get("current_window"), dict) else {}
        cw_start = parse_rfc3339(cw.get("start"))
        if cw_start is not None:
            pol_zone = timeutil.get_zone(policy.get("reset_timezone") or anchors["tz"])
            actual_first = cw_start.astimezone(pol_zone).date()
            actual_today = now.astimezone(pol_zone).date()
            if (actual_first != pred_first or actual_today != pred_today) and (
                actual_first <= actual_today and (actual_today - actual_first).days <= caps_governance.MAX_BYMODEL_DAYS
            ):
                try:
                    uu_val = _group_usage_rows(client, actual_first, actual_today)
                    ok_uu = True
                    range_first, range_last = actual_first, actual_today
                except CapsApiError:
                    pass
    if ok_uu and isinstance(uu_val, tuple) and len(uu_val) == 2:
        caps_governance._note(ctx, caps_governance.USAGE_USERS_PATH, uu_val[0])
        usage_rows = uu_val[1] if isinstance(uu_val[1], dict) else {}

    disc_ok, disc_val = res["disc"]
    preloaded_disc = disc_val if (disc_ok and isinstance(disc_val, dict)) else None

    snap = groups_snapshot(
        ctx, client=client, fresh=fresh, policy=policy, include_inherited=True,
        preloaded_groups_reply=res["groups"],
        preloaded_caps_reply=res["group_caps"],
        preloaded_disc=preloaded_disc,
        usage_rows=usage_rows,
        cap_rows=cap_rows,
        is_custom_range=has_custom,
    )
    elig = res["eligible"][1] if (res["eligible"][0] and isinstance(res["eligible"][1], dict)) else {}
    groups = snap["groups"]
    disc = snap.get("discovery") or {}

    covered = {m for g in groups for m in (g.get("effectiveMembers") or ())}
    all_iam_emails = sorted(set(elig.get("iamGroups") or ()) | set(snap.get("iamEmails") or ()))
    pub_features = caps_identity.public_features(caps_identity.features(ctx))
    return {
        "mode": snap["mode"],
        "readable": snap["readable"],
        "features": pub_features,
        "range": {
            "start": range_first.isoformat(),
            "end": range_last.isoformat(),
            "custom": has_custom,
            "timezone": anchors["tz"],
        },
        "groups": groups,
        "policy": {
            "costCap": float(policy.get("cost_cap") or 0.0),
            "tokenCap": to_int(policy.get("token_cap")),
            "requestCap": to_int(policy.get("request_cap")),
            "currency": str(policy.get("currency") or "USD").upper(),
            "capScope": policy.get("cap_scope") or "total",
            "enforcementMode": policy.get("enforcement_mode") or "manual",
            "groupResolution": str(policy.get("group_resolution") or "priority"),
            "features": pub_features,
        },
        "iamGroups": all_iam_emails,
        "capsServiceAccount": disc.get("capsServiceAccount"),
        "cloudIdentityChecked": bool(disc.get("cloudIdentityChecked")),
        "summary": {
            "total": len(groups),
            "inherited": sum(1 for g in groups if g.get("inherited")),
            "withCaps": sum(1 for g in groups if g.get("capRule")),
            "sharedPools": sum(1 for g in groups if g.get("pool") == "shared"),
            "blocked": sum(1 for g in groups if g.get("blocked")),
            "membersCovered": len(covered),
        },
    }


def groups_viewer_view(data):
    """GET /api/v1/governance/antigravity/groups for viewers and guests: strips IAM project/role details and SA."""
    if not isinstance(data, dict):
        return data
    out = dict(data)
    out["capsServiceAccount"] = None
    groups = data.get("groups")
    if isinstance(groups, list):
        redacted = []
        for g in groups:
            if isinstance(g, dict):
                item = dict(g)
                if "iamProjects" in item:
                    item["iamProjects"] = []
                if "iamRoles" in item:
                    item["iamRoles"] = []
                redacted.append(item)
            else:
                redacted.append(g)
        out["groups"] = redacted
    return out


# ---------------------------------------------------------------------------------------------------------------
# Write paths: group CRUD, members/exclusions, sync, group caps, group block/unblock
# ---------------------------------------------------------------------------------------------------------------

def _fw_call(fw, method, template, group_id=None, body=None, ok_statuses=()):
    path = template.replace("{group_id}", CapsClient.quote(group_id)) if group_id is not None else template
    body = fw.confirmed(body)
    params = fw.write_params(method)
    rec = {"method": method, "path": template, "target": group_id}
    try:
        kwargs = {"params": params} if params else {}
        data, request_id = fw.client.write_ex(method, path, body, **kwargs)
    except CapsApiError as err:
        rec.update(status=err.status, code=err.code, requestId=err.request_id)
        fw.calls.append(rec)
        if err.status in ok_statuses:
            return None
        raise
    if request_id is None and isinstance(data, dict) and isinstance(data.get("id"), str):
        request_id = data["id"][:80]
    rec.update(status=200, requestId=request_id)
    fw.calls.append(rec)
    return data if isinstance(data, dict) else {}


def _emails(items):
    return [str(e) for e in items or () if isinstance(e, str)][:200]


def _put_group_cap_compat(fw, gid, rule):
    """PUT /v1/caps/groups/{gid}, stripping v1.5.0-only 'reconcile' cleanly if a legacy Caps API returns 400."""
    try:
        return _fw_call(fw, "PUT", CAPS_GROUP_PATH, gid, rule)
    except CapsApiError as err:
        if err.status == 400 and isinstance(rule, dict) and "reconcile" in rule:
            fallback = {k: v for k, v in rule.items() if k != "reconcile"}
            return _fw_call(fw, "PUT", CAPS_GROUP_PATH, gid, fallback)
        raise


def _reconcile_summary(res):
    """Extracts immediate reconciliation outcome from a Caps API v1.5.0 group write response, or None on legacy."""
    if not isinstance(res, dict):
        return None
    for key in ("enforcement", "reconciliation", "reconcile", "limit_reconciliation"):
        val = res.get(key)
        if isinstance(val, dict):
            return val
    keys = ("reconciled", "executed", "applied", "suspended", "restored", "blocked", "unblocked", "affected", "deferred")
    found = {k: res[k] for k in keys if k in res}
    return found or None


MAX_IAM_GROUP_SCAN_PROJECTS = 20
IAM_DISCOVERY_TTL = 300


def _read_project_iam(ctx, project):
    """Reads project IAM policy for group discovery (reusing the shared single-flight IAM cache)."""
    data = caps_governance.cached_project_iam_policy(ctx, project)
    if isinstance(data, dict):
        return True, data
    return False, None


_CI_V1 = "https://cloudidentity.googleapis.com/v1"
_CUSTOMER_ID_RE = re.compile(r"^C[A-Za-z0-9]{4,32}\Z")
_ORG_PARENT_RE = re.compile(r"^organizations/([0-9]{1,30})\Z")
_SYSTEM_GROUP_LOCALS = frozenset({"abuse", "postmaster"})


def _resolve_directory_customer_id(ctx):
    """Best-effort lookup of the Cloud Identity directoryCustomerId from the Hub project's GCP Organization."""
    from . import scope
    if not scope._live(ctx):
        return None
    cache = getattr(getattr(ctx, "app", None), "cache", None)
    key = ("ci_customer_id", ctx.project)

    def load():
        org_id = ""
        h = caps_governance.caps_api_status(ctx, probe=True)
        if config.SCOPE_ID_RE.match(str(h.get("orgId") or "")):
            org_id = str(h["orgId"])
        if not org_id:
            meta = scope.project_metadata(ctx, projects=[ctx.project])
            parent = (meta.get(ctx.project) or {}).get("parent") or ""
            m = _ORG_PARENT_RE.match(parent)
            if m:
                org_id = m.group(1)
        if not org_id:
            return None
        try:
            org = ctx.rest("GET", "%s/organizations/%s" % (governance.CRM_V3, org_id), timeout=10) or {}
            cid = str(org.get("directoryCustomerId") or "").strip()
            return cid if _CUSTOMER_ID_RE.match(cid) else None
        except Exception:  # pylint: disable=broad-except
            return None

    if cache is not None and hasattr(cache, "get_or_compute"):
        cid, _ = cache.get_or_compute(key, 600, load)
        return cid
    return load()


def _discover_caps_cloud_identity(ctx, customer_id=None, fresh=False):
    """Calls Caps API GET /v1/groups/discover (v1.5.0+); returns None gracefully on legacy v1.4.12 (404) or errors."""
    client = caps_governance.caps_client.client_for(ctx)
    if client is None:
        return None
    params = {"include_members": "true"}
    if customer_id:
        params["customer_id"] = customer_id
    use_fresh = bool(fresh or caps_governance._fresh(client))
    try:
        reply = client.get(GROUPS_DISCOVER_PATH, params, fresh=use_fresh)
        data = reply.data if isinstance(reply.data, dict) else {}
        return data
    except CapsApiError as err:
        if err.status in (400, 403, 404):
            return None
        LOG.debug("caps cloud identity group discover failed: %s", err.code)
        return None
    except Exception:  # pylint: disable=broad-except
        return None


def _discover_local_cloud_identity(ctx, customer_id=None):
    """Best-effort Cloud Identity groups.list using the Control Plane SA (works when Control Plane SA has Groups Reader)."""
    from . import scope
    if not customer_id or not scope._live(ctx):
        return []
    out = []
    try:
        page = ctx.rest("GET", _CI_V1 + "/groups",
                        params={"parent": "customers/" + customer_id, "view": "BASIC", "pageSize": 100},
                        timeout=12) or {}
        for g in page.get("groups") or ():
            gkey = str((g.get("groupKey") or {}).get("id") or "").strip().lower()
            if gkey and "@" in gkey and config.EMAIL_RE.match(gkey):
                out.append({
                    "email": gkey,
                    "display_name": str(g.get("displayName") or gkey)[:120],
                    "resource_name": str(g.get("name") or ""),
                })
    except Exception:  # pylint: disable=broad-except
        return []
    return out


def _discover_iam_groups_raw(ctx, ws_projects, fresh=False):
    """Runs project IAM policy reads concurrently with Cloud Identity discovery, caching the raw discovery
    snapshot in app.cache (keyed by workspace projects + Caps client generation) so status/groups/project-caps
    do not repeat expensive IAM & Cloud Identity calls."""
    def compute():
        def _run_ci():
            cid = _resolve_directory_customer_id(ctx)
            ci_res = caps_governance._run_concurrent({
                "ci_caps": lambda: _discover_caps_cloud_identity(ctx, customer_id=cid, fresh=fresh),
                "ci_local": lambda: _discover_local_cloud_identity(ctx, customer_id=cid),
            }, max_workers=2)
            return cid, ci_res.get("ci_caps", (False, None)), ci_res.get("ci_local", (False, None))

        tasks = {("iam", proj): (lambda p=proj: _read_project_iam(ctx, p)) for proj in ws_projects}
        tasks[("ci", "")] = _run_ci
        res = caps_governance._run_concurrent(tasks, max_workers=min(12, max(2, len(tasks))))

        discovered = {}

        def ensure_rec(email_addr):
            return discovered.setdefault(email_addr, {
                "displayName": None,
                "sources": set(),
                "memberCount": None,
                "members": None,
                "projects": set(),
                "roles": set(),
            })

        # 1. Project IAM policy `group:<email>` bindings
        scanned = 0
        unreadable = []
        for proj in ws_projects:
            ok, outcome = res.get(("iam", proj), (False, None))
            if not ok or not isinstance(outcome, tuple):
                unreadable.append(proj)
                continue
            read_ok, policy = outcome
            if not read_ok or not isinstance(policy, dict):
                unreadable.append(proj)
                continue
            scanned += 1
            for binding in policy.get("bindings") or ():
                if not isinstance(binding, dict):
                    continue
                role = str(binding.get("role") or "").strip()
                for member in binding.get("members") or ():
                    if not isinstance(member, str):
                        continue
                    low = member.strip().lower()
                    if not low.startswith("group:"):
                        continue
                    gaddr = low[6:]
                    if "@" not in gaddr or not config.EMAIL_RE.match(gaddr):
                        continue
                    rec = ensure_rec(gaddr)
                    rec["sources"].add("iam_binding")
                    rec["projects"].add(proj)
                    if role:
                        rec["roles"].add(role)

        # 2 & 3. Caps API + Control Plane SA Cloud Identity discovery
        ci_bundle_ok, ci_bundle = res.get(("ci", ""), (False, None))
        if ci_bundle_ok and isinstance(ci_bundle, tuple) and len(ci_bundle) == 3:
            customer_id, (ci_ok, ci_caps), (loc_ok, ci_local) = ci_bundle
        else:
            customer_id, ci_ok, ci_caps, loc_ok, ci_local = None, False, None, False, None

        cloud_identity_checked = False
        caps_sa = None
        if ci_ok and isinstance(ci_caps, dict):
            cloud_identity_checked = True
            caps_sa = ci_caps.get("service_account") or None
            for item in ci_caps.get("data") or ():
                if not isinstance(item, dict):
                    continue
                gaddr = str(item.get("email") or "").strip().lower()
                if not gaddr or "@" not in gaddr or not config.EMAIL_RE.match(gaddr):
                    continue
                rec = ensure_rec(gaddr)
                rec["sources"].add("cloud_identity")
                dname = str(item.get("display_name") or "").strip()
                if dname and dname != gaddr:
                    rec["displayName"] = dname
                if isinstance(item.get("member_count"), int):
                    rec["memberCount"] = item["member_count"]
                if isinstance(item.get("members"), list):
                    rec["members"] = [str(m) for m in item["members"] if isinstance(m, str)][:MAX_GROUP_MEMBERS]

        if loc_ok and isinstance(ci_local, list) and ci_local:
            cloud_identity_checked = True
            for item in ci_local:
                gaddr = str(item.get("email") or "").strip().lower()
                if not gaddr or "@" not in gaddr or not config.EMAIL_RE.match(gaddr):
                    continue
                rec = ensure_rec(gaddr)
                rec["sources"].add("cloud_identity")
                dname = str(item.get("display_name") or "").strip()
                if dname and dname != gaddr and not rec["displayName"]:
                    rec["displayName"] = dname

        if not caps_sa:
            caps_sa = caps_governance.caps_api_status(ctx, probe=False).get("runtimeServiceAccount")

        raw_items = []
        for email in sorted(discovered):
            rec = discovered[email]
            raw_items.append({
                "email": email,
                "displayName": rec["displayName"] or email,
                "sources": sorted(rec["sources"]),
                "memberCount": rec["memberCount"],
                "members": list(rec["members"]) if isinstance(rec["members"], list) else None,
                "projects": sorted(rec["projects"]),
                "roles": sorted(rec["roles"]),
            })
        return {
            "items": raw_items,
            "scannedProjects": scanned,
            "totalProjects": len(ws_projects),
            "unreadableProjects": unreadable,
            "cloudIdentityChecked": cloud_identity_checked,
            "capsServiceAccount": caps_sa,
            "customerId": customer_id,
        }

    gcp = getattr(getattr(ctx, "app", None), "gcp", None)
    cache = getattr(getattr(ctx, "app", None), "cache", None)
    client = caps_governance.caps_client.client_for(ctx)
    gen = getattr(client, "_generation", 0) if client is not None else 0
    use_cache = (
        not fresh
        and cache is not None
        and hasattr(cache, "get_or_compute")
        and type(gcp).__name__ == "Gcp"
    )
    if not use_cache:
        return compute()
    key = ("agy_iam_groups_disc", tuple(ws_projects), ctx.project, gen)
    got, _ = cache.get_or_compute(key, IAM_DISCOVERY_TTL, compute)
    return got


def _discover_iam_groups_core(ctx, existing_groups=None, fresh=False):
    """Shared discovery core combining Caps API Cloud Identity groups, Control Plane SA Cloud Identity listing,
    and workspace projects' IAM `group:<email>` bindings."""
    raw_projects = [p for p in dict.fromkeys(getattr(ctx, "projects", None) or getattr(ctx, "all_projects", None) or [ctx.project])
                    if isinstance(p, str) and p]
    ws_projects, total_ws_projects, truncated_projects = _base.rest_fanout_projects(
        ctx, limit=MAX_IAM_GROUP_SCAN_PROJECTS, projects=raw_projects
    )

    managed_by_gg = {}
    if existing_groups is not None:
        for g in existing_groups:
            gg = str((g or {}).get("googleGroup") or "").strip().lower()
            if gg:
                managed_by_gg.setdefault(gg, g.get("id"))
    else:
        try:
            snap = groups_snapshot(ctx)
            for g in snap.get("groups") or ():
                gg = str(g.get("googleGroup") or "").strip().lower()
                if gg:
                    managed_by_gg.setdefault(gg, g.get("id"))
        except ApiError:
            raise
        except Exception as err:  # pylint: disable=broad-except
            LOG.debug("iam group discovery managed-group lookup skipped: %s", type(err).__name__)

    raw = _discover_iam_groups_raw(ctx, ws_projects, fresh=fresh)
    groups = []
    for item in raw.get("items") or ():
        email = item["email"]
        gid = managed_by_gg.get(email)
        local_part = email.split("@", 1)[0]
        if local_part in _SYSTEM_GROUP_LOCALS and not item["projects"] and gid is None:
            continue
        groups.append({
            "email": email,
            "displayName": item["displayName"],
            "sources": list(item["sources"]),
            "memberCount": item["memberCount"],
            "members": list(item["members"]) if isinstance(item["members"], list) else None,
            "projects": list(item["projects"]),
            "roles": list(item["roles"]),
            "alreadyManaged": gid is not None,
            "groupId": gid,
        })
    return {
        "groups": groups,
        "scannedProjects": raw["scannedProjects"],
        "totalProjects": raw["totalProjects"],
        "workspaceTotalProjects": total_ws_projects,
        "truncated": truncated_projects,
        "unreadableProjects": list(raw["unreadableProjects"]),
        "cloudIdentityChecked": raw["cloudIdentityChecked"],
        "capsServiceAccount": raw["capsServiceAccount"],
        "customerId": raw["customerId"],
    }


def discover_iam_groups(ctx):
    """GET /api/v1/governance/antigravity/iam-groups: combines Cloud Identity & project IAM group bindings."""
    return _discover_iam_groups_core(ctx)


def _is_caps_groups_supported(ctx, client):
    try:
        client.get(GROUPS_PATH, {"limit": 1})
        return True
    except CapsApiError as err:
        if err.status == 404:
            return False
        raise caps_client.api_error_for(err) from err


def save_group(ctx):
    """POST /api/v1/governance/antigravity/groups — create or update a group and optionally its cap rule."""
    body = ctx.body
    is_update = bool(body.get("update"))
    name = _clean_text(body.get("name"), "name", 120, required=not is_update)
    gid = _clean_group_id(body.get("id"), name_fallback=name)
    description = _clean_text(body.get("description"), "description", 500)
    priority = _clean_priority(body.get("priority"), default=100)
    members = _clean_people(body.get("members"), "members") if "members" in body else None
    excluded = _clean_people(body.get("excluded"), "excluded") if "excluded" in body else None
    has_gg = "googleGroup" in body
    google_group = _clean_google_group(body.get("googleGroup")) if has_gg else None
    has_rule = "capRule" in body
    rule_raw = body.get("capRule") if has_rule else None
    # Validated up front (a 400 before any Caps call); an update is re-validated after the merge with the stored rule.
    cap_rule = _clean_cap_rule(rule_raw) if (rule_raw is not None and not is_update) else None
    if rule_raw is not None and is_update and not isinstance(rule_raw, dict):
        raise ApiError("bad_request", "Field 'capRule' must be an object.")
    remove_rule = has_rule and rule_raw is None

    client = caps_governance._require_client(ctx)
    if rule_raw is not None:
        caps_rules.require_support(ctx, rule_raw)
    native = _is_caps_groups_supported(ctx, client)
    fw = caps_governance.Forwarder(ctx)

    if not native:
        now_s = iso(governance.utcnow())
        affected = set()
        saved_doc = {}

        def apply(doc):
            groups_map = doc.setdefault("groups", {})
            existing = groups_map.get(gid)
            if not is_update and existing is not None:
                raise ApiError("conflict", "A group with id '%s' already exists." % gid)
            if is_update and existing is None:
                raise ApiError("not_found", "Group '%s' not found." % gid)
            if not is_update and len(groups_map) >= MAX_GROUPS:
                raise ApiError("bad_request", "At most %d groups are allowed." % MAX_GROUPS)
            prev_eff = set(_local_effective_members(existing)) if existing else set()
            rec = dict(existing or {"id": gid, "created_at": now_s, "members": [], "excluded": [],
                                    "synced_members": [], "cap_rule": None, "block": None})
            if name:
                rec["name"] = name
            if "description" in body or not is_update:
                rec["description"] = description
            if "priority" in body or not is_update:
                rec["priority"] = priority
            if members is not None:
                rec["members"] = members
            if excluded is not None:
                rec["excluded"] = excluded
            if has_gg:
                rec["google_group"] = google_group
            if rule_raw is not None:
                rec["cap_rule"] = _clean_cap_rule(merge_rule_input(rule_raw, (existing or {}).get("cap_rule")))
            elif remove_rule:
                rec["cap_rule"] = None
            rec["updated_at"] = now_s
            rec["updated_by"] = ctx.identity.email
            groups_map[gid] = rec
            affected.update(prev_eff | set(_local_effective_members(rec)))
            saved_doc.update(groups_map)

        _local_mutate(ctx, apply)
        mirror = caps_governance._mirror(ctx, governance.utcnow())
        try:
            _reconcile_local_members(ctx, fw, affected, saved_doc, mirror)
        except CapsApiError as err:
            raise fw.fail("group_update" if is_update else "group_create", gid, err)
        caps_governance.after_write(ctx)
        run = caps_governance.request_enforcement(ctx) if caps_governance._auto_mode(ctx) else None
        action = "group_update" if is_update else "group_create"
        audited = fw.audit(action, {"result": "success", "target": gid, "mode": "local_fanout", "priority": priority,
                                    "members": len(saved_doc[gid]["members"]), "hasRule": bool(saved_doc[gid].get("cap_rule"))})
        return {"group": _public_group(saved_doc[gid], mode="local_fanout"), "mode": "local_fanout",
                "run": run, "auditLogged": audited}

    # Native Caps API mode
    action = "group_update" if is_update else "group_create"
    if is_update:
        group_payload = {}
        if name:
            group_payload["name"] = name
        if "description" in body:
            group_payload["description"] = description
        if "priority" in body:
            group_payload["priority"] = priority
    else:
        group_payload = {"id": gid, "name": name or gid, "description": description, "priority": priority}
    if members is not None:
        group_payload["members"] = members
    elif not is_update:
        group_payload["members"] = []
    if excluded is not None:
        group_payload["excluded"] = excluded
    elif not is_update:
        group_payload["excluded"] = []
    if has_gg:
        group_payload["google_group"] = google_group

    reconciliation = None
    saved = {}
    if rule_raw is not None and is_update:
        try:
            stored_rule = _stored_group_rule(client, gid)
        except CapsApiError as err:
            raise fw.fail(action, gid, err)
        cap_rule = _clean_cap_rule(merge_rule_input(rule_raw, stored_rule))
    impact = rule_pending = accounts = None
    if is_update and cap_rule is not None:
        impact = caps_policy.confirm_change(ctx, "group", gid, "PUT", cap_rule, caps_rules.decoded(stored_rule))
    elif is_update and remove_rule:
        try:
            stored_rule = _stored_group_rule(client, gid)
        except CapsApiError as err:
            raise fw.fail(action, gid, err)
        if stored_rule is not None:
            impact = caps_policy.confirm_change(ctx, "group", gid, "DELETE")
    try:
        if is_update:
            if group_payload:
                saved = _fw_call(fw, "PATCH", GROUP_PATH, gid, group_payload)
                reconciliation = _reconcile_summary(saved)
        else:
            saved = _fw_call(fw, "POST", GROUPS_PATH, body=group_payload)
            if cap_rule is not None:
                try:   # the impact of a cap can only be asked for a group that exists
                    impact = caps_policy.confirm_change(ctx, "group", gid, "PUT", cap_rule)
                except ApiError as err:
                    if not (err.details or {}).get("preview"):
                        raise
                    rule_pending = {"code": err.code, "message": err.message, "preview": err.details["preview"]}
                    cap_rule = None   # the group is saved without its cap until the administrator confirms the impact
        if cap_rule is not None:
            cap_res = _put_group_cap_compat(fw, gid, cap_rule)
            accounts = {"unconfirmed": _emails(cap_res.get("unconfirmed_service_accounts")),
                        "protected": _emails(cap_res.get("protected_skipped"))}
            reconciliation = _reconcile_summary(cap_res) or reconciliation
        elif remove_rule:
            del_res = _fw_call(fw, "DELETE", CAPS_GROUP_PATH, gid, ok_statuses=(404,))
            reconciliation = _reconcile_summary(del_res) or reconciliation
        # Re-read the merged group view from Caps API so cap_rule + synced_members are exact.
        refreshed = client.get(GROUP_PATH.replace("{group_id}", CapsClient.quote(gid)), fresh=True).data
        if isinstance(refreshed, dict):
            saved = refreshed
    except CapsApiError as err:
        raise fw.fail(action, gid, err)

    caps_governance.after_write(ctx)
    run = caps_governance.request_enforcement(ctx) if (has_rule and caps_governance._auto_mode(ctx)) else None
    audited = fw.audit(action, {"result": "success", "target": gid, "mode": "caps_api", "priority": priority,
                                "hasRule": bool(cap_rule), "ruleRemoved": remove_rule,
                                "run": (run or {}).get("via"), **({"impact": impact} if impact else {}),
                                **({"rulePending": True} if rule_pending else {})})
    try:
        pol = caps_governance.caps_policy(ctx, client=client)
    except CapsApiError:
        pol = {}
    return {"group": _public_group(saved, policy=pol, mode="caps_api"), "mode": "caps_api",
            "reconciliation": reconciliation, "run": run, "auditLogged": audited, "rulePending": rule_pending,
            # Service accounts in the group that a blocking rule only alerts on, and protected ones it never applies to.
            "serviceAccounts": accounts if accounts and any(accounts.values()) else None}


def delete_group(ctx):
    """POST /api/v1/governance/antigravity/groups/delete {id}."""
    gid = _clean_group_id(ctx.body.get("id"))
    client = caps_governance._require_client(ctx)
    native = _is_caps_groups_supported(ctx, client)
    fw = caps_governance.Forwarder(ctx)

    if not native:
        affected = set()
        remaining = {}

        def apply(doc):
            groups_map = doc.setdefault("groups", {})
            existing = groups_map.pop(gid, None)
            if existing is None:
                raise ApiError("not_found", "Group '%s' not found." % gid)
            affected.update(_local_effective_members(existing))
            remaining.update(groups_map)

        _local_mutate(ctx, apply)
        mirror = caps_governance._mirror(ctx, governance.utcnow())
        try:
            _reconcile_local_members(ctx, fw, affected, remaining, mirror)
        except CapsApiError as err:
            raise fw.fail("group_delete", gid, err)
        caps_governance.after_write(ctx)
        audited = fw.audit("group_delete", {"result": "success", "target": gid, "mode": "local_fanout"})
        return {"id": gid, "deleted": True, "mode": "local_fanout", "auditLogged": audited}

    try:
        stored = _stored_group_rule(client, gid)
    except CapsApiError as err:
        raise fw.fail("group_delete", gid, err)
    impact = None
    if stored and caps_rules.decoded(stored).get("type") != "block":   # members fall back to other caps
        try:
            impact = caps_policy.confirm_change(ctx, "group_delete", gid, "DELETE")
        except ApiError as err:
            if err.code != "bad_request" or "change.target" not in (err.message or ""):
                raise
            impact = caps_policy.confirm_change(ctx, "group", gid, "DELETE")
    try:
        del_res = _fw_call(fw, "DELETE", GROUP_PATH, gid)
    except CapsApiError as err:
        raise fw.fail("group_delete", gid, err)
    reconciliation = _reconcile_summary(del_res)
    caps_governance.after_write(ctx)
    run = caps_governance.request_enforcement(ctx) if caps_governance._auto_mode(ctx) else None
    audited = fw.audit("group_delete", {"result": "success", "target": gid, "mode": "caps_api",
                                        "run": (run or {}).get("via")})
    return {"id": gid, "deleted": True, "mode": "caps_api", "reconciliation": reconciliation,
            "run": run, "auditLogged": audited}


def update_members(ctx):
    """POST /api/v1/governance/antigravity/groups/members {id, target?: members|exclusions, add?: [...], remove?: [...]}."""
    body = ctx.body
    gid = _clean_group_id(body.get("id"))
    target = str(body.get("target") or "members").strip().lower()
    if target not in ("members", "exclusions"):
        raise ApiError("bad_request", "Field 'target' must be 'members' or 'exclusions'.")
    add_list = _clean_people(body.get("add"), "add")
    remove_list = _clean_people(body.get("remove"), "remove")
    if not add_list and not remove_list:
        raise ApiError("bad_request", "Provide at least one person in 'add' or 'remove'.")

    client = caps_governance._require_client(ctx)
    native = _is_caps_groups_supported(ctx, client)
    fw = caps_governance.Forwarder(ctx)

    if not native:
        affected = set(add_list) | set(remove_list)
        saved_doc = {}

        def apply(doc):
            groups_map = doc.setdefault("groups", {})
            rec = groups_map.get(gid)
            if rec is None:
                raise ApiError("not_found", "Group '%s' not found." % gid)
            key = "members" if target == "members" else "excluded"
            cur = set(rec.get(key) or ())
            cur |= set(add_list)
            cur -= set(remove_list)
            if len(cur) > MAX_GROUP_MEMBERS:
                raise ApiError("bad_request", "Group may contain at most %d entries." % MAX_GROUP_MEMBERS)
            rec[key] = sorted(cur)
            rec["updated_at"] = iso(governance.utcnow())
            rec["updated_by"] = ctx.identity.email
            saved_doc.update(groups_map)

        _local_mutate(ctx, apply)
        mirror = caps_governance._mirror(ctx, governance.utcnow())
        try:
            _reconcile_local_members(ctx, fw, affected, saved_doc, mirror)
        except CapsApiError as err:
            raise fw.fail("group_members", gid, err)
        caps_governance.after_write(ctx)
        audited = fw.audit("group_members", {"result": "success", "target": gid, "kind": target,
                                             "added": len(add_list), "removed": len(remove_list), "mode": "local_fanout"})
        return {"group": _public_group(saved_doc[gid], mode="local_fanout"), "mode": "local_fanout",
                "auditLogged": audited}

    template = GROUP_MEMBERS_PATH if target == "members" else GROUP_EXCLUSIONS_PATH
    payload = {}
    if add_list:
        payload["add"] = add_list
    if remove_list:
        payload["remove"] = remove_list
    try:
        res = _fw_call(fw, "POST", template, gid, payload)
    except CapsApiError as err:
        raise fw.fail("group_members", gid, err, {"kind": target})
    reconciliation = _reconcile_summary(res)
    caps_governance.after_write(ctx)
    run = caps_governance.request_enforcement(ctx) if caps_governance._auto_mode(ctx) else None
    audited = fw.audit("group_members", {"result": "success", "target": gid, "kind": target,
                                         "added": len(add_list), "removed": len(remove_list), "mode": "caps_api",
                                         "run": (run or {}).get("via")})
    return {"group": _public_group(res, mode="caps_api") if isinstance(res, dict) and res.get("id") else None,
            "result": res, "mode": "caps_api", "reconciliation": reconciliation, "run": run, "auditLogged": audited}


def sync_group(ctx):
    """POST /api/v1/governance/antigravity/groups/sync {id}."""
    gid = _clean_group_id(ctx.body.get("id"))
    client = caps_governance._require_client(ctx)
    if not _is_caps_groups_supported(ctx, client):
        raise ApiError("conflict", "Google Group sync requires a Caps API deployment that supports /v1/groups.")
    fw = caps_governance.Forwarder(ctx)
    try:
        res = _fw_call(fw, "POST", GROUP_SYNC_PATH, gid, {})
    except CapsApiError as err:
        raise fw.fail("group_sync", gid, err)
    caps_governance.after_write(ctx)
    audited = fw.audit("group_sync", {"result": "success" if res.get("synced") else "partial", "target": gid,
                                      "members": to_int(res.get("members")), "error": res.get("error")})
    return {"id": gid, "synced": bool(res.get("synced")), "members": to_int(res.get("members")),
            "added": list(res.get("added") or []), "removed": list(res.get("removed") or []),
            "error": res.get("error"), "hint": res.get("hint"), "auditLogged": audited}


def save_group_cap(ctx):
    """POST /api/v1/governance/antigravity/groups/cap {id, remove?: bool, capRule?: {...}}."""
    body = ctx.body
    gid = _clean_group_id(body.get("id"))
    remove = bool(body.get("remove"))
    rule_raw = None if remove else (body.get("capRule") if isinstance(body.get("capRule"), dict) else
                                    {k: v for k, v in body.items() if k not in ("id", "remove", "capRule")})
    client = caps_governance._require_client(ctx)
    caps_rules.require_support(ctx, rule_raw)
    native = _is_caps_groups_supported(ctx, client)
    fw = caps_governance.Forwarder(ctx)
    action = "group_cap_delete" if remove else "group_cap_save"
    rule = None

    if not native:
        affected = set()
        saved_doc = {}

        def apply(doc):
            nonlocal rule
            groups_map = doc.setdefault("groups", {})
            rec = groups_map.get(gid)
            if rec is None:
                raise ApiError("not_found", "Group '%s' not found." % gid)
            rule = None if remove else _clean_cap_rule(merge_rule_input(rule_raw, rec.get("cap_rule")))
            rec["cap_rule"] = rule
            rec["updated_at"] = iso(governance.utcnow())
            rec["updated_by"] = ctx.identity.email
            affected.update(_local_effective_members(rec))
            saved_doc.update(groups_map)

        _local_mutate(ctx, apply)
        mirror = caps_governance._mirror(ctx, governance.utcnow())
        try:
            _reconcile_local_members(ctx, fw, affected, saved_doc, mirror)
        except CapsApiError as err:
            raise fw.fail(action, gid, err)
        caps_governance.after_write(ctx)
        run = caps_governance.request_enforcement(ctx) if caps_governance._auto_mode(ctx) else None
        audited = fw.audit(action, {"result": "success", "target": gid, "mode": "local_fanout",
                                    "rule": rule, "run": (run or {}).get("via")})
        return {"id": gid, "capRule": _public_cap_rule(rule), "removed": remove, "mode": "local_fanout",
                "run": run, "auditLogged": audited}

    impact = None
    try:
        if remove:
            stored = _stored_group_rule(client, gid)
            if stored is not None:
                impact = caps_policy.confirm_change(ctx, "group", gid, "DELETE")
            cap_res = _fw_call(fw, "DELETE", CAPS_GROUP_PATH, gid, ok_statuses=(404,))
        else:
            stored = _stored_group_rule(client, gid)
            rule = _clean_cap_rule(merge_rule_input(rule_raw, stored))
            impact = caps_policy.confirm_change(ctx, "group", gid, "PUT", rule, caps_rules.decoded(stored))
            cap_res = _put_group_cap_compat(fw, gid, rule)
    except CapsApiError as err:
        raise fw.fail(action, gid, err)
    reconciliation = _reconcile_summary(cap_res)
    caps_governance.after_write(ctx)
    run = caps_governance.request_enforcement(ctx) if caps_governance._auto_mode(ctx) else None
    audited = fw.audit(action, {"result": "success", "target": gid, "mode": "caps_api",
                                "rule": rule, "run": (run or {}).get("via"),
                                **({"impact": impact} if impact else {})})
    return {"id": gid, "capRule": _public_cap_rule(rule), "removed": remove, "mode": "caps_api",
            "reconciliation": reconciliation, "run": run, "auditLogged": audited}


def group_action(ctx):
    """POST /api/v1/governance/antigravity/groups/action {id, action: block|unblock, reason?, until?, services?, projects?}."""
    body = ctx.body
    gid = _clean_group_id(body.get("id"))
    act = str(body.get("action") or "").strip().lower()
    if act not in ("block", "unblock"):
        raise ApiError("bad_request", "Field 'action' must be 'block' or 'unblock'.")
    reason = _clean_text(body.get("reason"), "reason", 200)
    until = body.get("until")
    if until is not None and until != "":
        if not isinstance(until, str) or len(until) > 64:
            raise ApiError("bad_request", "Field 'until' must be an ISO-8601 timestamp.")
        until = until.strip()
    else:
        until = None
    services = _clean_services(body.get("services"))
    projects = _clean_projects(body.get("projects"))

    client = caps_governance._require_client(ctx)
    native = _is_caps_groups_supported(ctx, client)
    fw = caps_governance.Forwarder(ctx)
    audit_action = "group_block" if act == "block" else "group_unblock"

    if not native:
        affected = set()
        saved_doc = {}

        def apply(doc):
            groups_map = doc.setdefault("groups", {})
            rec = groups_map.get(gid)
            if rec is None:
                raise ApiError("not_found", "Group '%s' not found." % gid)
            if act == "block":
                rec["block"] = {"reason": reason or "Blocked by an administrator.", "until": until,
                                "at": iso(governance.utcnow()), "by": ctx.identity.email}
            else:
                rec["block"] = None
                if isinstance(rec.get("cap_rule"), dict) and rec["cap_rule"].get("type") == "block":
                    rec["cap_rule"] = None
            rec["updated_at"] = iso(governance.utcnow())
            rec["updated_by"] = ctx.identity.email
            affected.update(_local_effective_members(rec))
            saved_doc.update(groups_map)

        _local_mutate(ctx, apply)
        mirror = caps_governance._mirror(ctx, governance.utcnow())
        try:
            _reconcile_local_members(ctx, fw, affected, saved_doc, mirror, force_unblock=(act == "unblock"))
        except CapsApiError as err:
            raise fw.fail(audit_action, gid, err)
        caps_governance.after_write(ctx)
        audited = fw.audit(audit_action, {"result": "success", "target": gid, "mode": "local_fanout",
                                          "affected": len(affected)})
        return {"id": gid, "action": act, "mode": "local_fanout", "affected": len(affected), "auditLogged": audited}

    try:
        if act == "block":
            payload = {"reason": reason or "Group blocked by an administrator."}
            if until is not None:
                payload["until"] = until
            if services is not None:
                payload["services"] = services
            if projects is not None:
                payload["projects"] = projects
            if body.get("serviceAccountAction"):
                caps_rules.require_support(ctx, body)
                payload.update(caps_rules.clean({"serviceAccountAction": body["serviceAccountAction"]}, group=True))
            res = _fw_call(fw, "POST", GROUP_BLOCK_PATH, gid, payload)
        else:
            res = _fw_call(fw, "POST", GROUP_UNBLOCK_PATH, gid,
                           {"reason": reason or "Group unblocked by an administrator."})
    except CapsApiError as err:
        raise fw.fail(audit_action, gid, err)
    caps_governance.after_write(ctx)
    audited = fw.audit(audit_action, {"result": "success", "target": gid, "mode": "caps_api",
                                      "membersBlocked": len(res.get("members_blocked") or []) if isinstance(res, dict) else 0})
    return {"id": gid, "action": act, "mode": "caps_api", "result": res, "auditLogged": audited,
            "stillBlocked": _still_blocked(res) if act == "unblock" else [],
            # False: the state could not be read, so members may be missing from the list.
            "stillBlockedChecked": (res or {}).get("still_blocked_checked") is not False}


def _still_blocked(res):
    """Members a group unblock did not free, [{email, uid, principalType, source, when}]: another block or cap denies
    them now or at the next run. An older Caps API lists only their emails."""
    out = []
    res = res if isinstance(res, dict) else {}
    for item in res.get("still_blocked_details") or res.get("members_still_blocked") or ():
        row = item if isinstance(item, dict) else {"email": item}
        if isinstance(row.get("email"), str) and row["email"]:
            email = row["email"].strip().lower()
            out.append({"email": email, "uid": uid_for(email), "principalType": caps_governance.principal_type(email),
                        "source": str(row.get("source") or "")[:120] or None,
                        "when": "next_run" if row.get("when") == "next_run" else "now"})
    return out[:500]


# ---------------------------------------------------------------------------------------------------------------
# Bulk user action from Users & model costs table
# ---------------------------------------------------------------------------------------------------------------

BULK_ACTIONS = frozenset(("add_to_group", "remove_from_group", "block", "allow", "limit", "clear_rule"))


def _bulk_refusal(ctx, act, email, row):
    """Why a bulk action leaves this service account alone, or None. Blocking one needs its impact confirmed, which only
    the details of that account show; removing a rule is always possible."""
    if act not in ("block", "allow", "limit") or not caps_governance.is_service_account(email):
        return None
    if caps_identity.protection_of(ctx, email, row)["protected"]:
        return "Protected service account."
    if act == "block":
        return "Block a service account from its own details, where its impact is shown first."
    if act == "limit" and caps_identity.account_controls(caps_identity.features(ctx)):
        return "Caps of service accounts need Caps API 1.9.0 or newer."
    return None


BULK_ALREADY_OVER = "Already over this cap, so nothing was saved. Set it in the person's details, where you see the impact first."


BULK_WOULD_SUSPEND = "Removing the rule can suspend this person, so it was kept. Remove it in the person's details, where you see the impact first."


def _over(row, caps):
    """Whether the usage of a Caps row already reaches one of the caps of a bulk limit."""
    usage = (row or {}).get("usage") if isinstance((row or {}).get("usage"), dict) else {}
    return any(caps.get(ours) and float(usage.get(theirs) or 0) >= float(caps[ours])
               for ours, theirs in (("costCap", "estimated_cost"), ("tokenCap", "total_tokens"),
                                    ("requestCap", "requests")))


def _fallback_caps(ctx):
    """What applies to people without a rule of their own: (policy, groups by id, groups of each member), read once."""
    try:
        client = caps_governance._require_client(ctx)
        policy = caps_governance.caps_policy(ctx, client=client)
        snap = groups_snapshot(ctx, client=client, policy=policy)
    except CapsApiError as err:
        raise caps_client.api_error_for(err)
    if not snap.get("readable"):
        raise ApiError("unavailable", "The Caps API is unavailable, so the change was not applied. Try again later.")
    return policy, snap.get("byId") or {}, snap.get("memberGroups") or {}


def _over_without_rule(email, row, fallback):
    """Whether the group or default cap that applies once the rule is gone is reached already. One Caps preview per
    person would use up the rate limit that policy saves and enforcement share, so the row's own usage decides. When it
    cannot (the rule counts other services, or a group pool is shared), the rule is kept: its details show the impact."""
    rule = caps_rules.decoded((row or {}).get("rule"))
    usage = (row or {}).get("usage") if isinstance((row or {}).get("usage"), dict) else {}
    if not rule or rule.get("type") == "block":
        return False
    policy, groups_by_id, member_groups = fallback
    groups = [groups_by_id.get(g["id"]) or {} for g in member_groups.get(email) or ()]
    rules = [g["capRule"] for g in groups if isinstance(g.get("capRule"), dict)]
    has_usage = bool(usage.get("requests") or usage.get("total_tokens"))
    strictest = policy.get("group_resolution") == "strictest"
    if not has_usage:
        if caps_governance.is_service_account(email):
            return (any(r.get("type") == "block" and r.get("serviceAccountAction") == "block" for r in rules) or
                    any((g.get("block") or {}).get("service_account_action") == "block" for g in groups))
        if any(bool(g.get("block")) for g in groups):
            return True
        if strictest and any(r.get("type") == "block" for r in rules):
            return True
        first = rules[0] if rules else None
        return bool(first and first.get("type") == "block")
    if caps_governance.is_service_account(email):
        if policy.get("service_account_caps") != "inherit":
            return (any(r.get("serviceAccountAction") == "block" for r in rules) or
                    any((g.get("block") or {}).get("service_account_action") == "block" for g in groups))
    elif any(bool(g.get("block")) for g in groups):
        return True
    if rule.get("metered_services") or any(r.get("pool") == "shared" or r.get("meteredServices") or r.get("projectCaps")
                                           or r.get("serviceCaps") for r in rules):
        return True
    strictest = policy.get("group_resolution") == "strictest"
    first = rules[0] if rules else None
    if strictest and any(r.get("type") == "block" for r in rules):
        return True
    if strictest and any(r.get("type") == "limit" for r in rules):
        first = None   # an allow rule does not lift the limit of another group
    if first and first.get("type") != "limit":
        return first.get("type") == "block"
    tokens, requests, cost, _source = caps_governance._effective_group_caps(
        member_groups.get(email), groups_by_id, to_int(policy.get("token_cap")), to_int(policy.get("request_cap")),
        float(policy.get("cost_cap") or 0.0), False, policy.get("group_resolution"))
    caps = [{"tokenCap": tokens, "requestCap": requests, "costCap": cost}]
    for entry in (policy.get("project_defaults") or {}).values():
        if isinstance(entry, dict):
            caps.append({"tokenCap": to_int(entry.get("token_cap")), "requestCap": to_int(entry.get("request_cap")),
                         "costCap": float(entry.get("cost_cap") or 0.0)})
    return any(_over(row, c) for c in caps)


def bulk_user_action(ctx):
    """POST /api/v1/governance/antigravity/bulk-action {action, emails, groupId?, costCap?, tokenCap?, requestCap?, scope?, note?}."""
    body = ctx.body
    act = str(body.get("action") or "").strip().lower()
    if act not in BULK_ACTIONS:
        raise ApiError("bad_request", "Field 'action' must be one of: %s." % ", ".join(sorted(BULK_ACTIONS)))
    emails = _clean_people(body.get("emails"), "emails", max_items=MAX_BULK_TARGETS)
    if not emails:
        raise ApiError("bad_request", "Select at least one user.")
    note = _clean_text(body.get("note"), "note", 200)

    if act in ("add_to_group", "remove_from_group"):
        gid = _clean_group_id(body.get("groupId"))
        sub_ctx = type(ctx).__new__(type(ctx))
        sub_ctx.__dict__.update(ctx.__dict__)
        sub_ctx.body = {
            "id": gid,
            "target": "members",
            "add": emails if act == "add_to_group" else [],
            "remove": emails if act == "remove_from_group" else [],
        }
        res = update_members(sub_ctx)
        return {
            "action": act,
            "groupId": gid,
            "results": [{"email": e, "uid": uid_for(e), "status": "applied", "message": "Updated group membership."}
                        for e in emails],
            "group": res.get("group"),
            "run": res.get("run"),
            "auditLogged": res.get("auditLogged"),
        }

    scope = str(body.get("scope") or "permanent").strip().lower()
    if scope not in ("period", "permanent"):
        raise ApiError("bad_request", "Field 'scope' must be 'period' or 'permanent'.")
    caps = {}
    if act == "limit":
        caps = {
            "tokenCap": governance._optional_cap(body, "tokenCap", True, 10 ** 12),
            "requestCap": governance._optional_cap(body, "requestCap", True, 10 ** 9),
            "costCap": governance._optional_cap(body, "costCap", False, 1e9),
        }
        if all(v is None for v in caps.values()):
            raise ApiError("bad_request", "Set at least one cap (cost, token or request).")

    # Regular read (cached copies of this process dropped first); fresh=true would re-read every deny policy live.
    payload, internal = caps_governance._require_status(ctx, fresh=False)
    until = caps_governance._until_text(caps_governance._period_end(ctx, internal)) if scope == "period" else None
    admins = (ctx.settings.get("security") or {}).get("admins") or []
    fw = caps_governance.Forwarder(ctx)
    feats = caps_identity.features(ctx)
    if act in ("limit", "clear_rule") and not feats["known"]:
        raise ApiError("unavailable", "The Caps API is unavailable, so the change was not applied. Try again later.")
    previews = act in ("limit", "clear_rule") and caps_identity.POLICY_PREVIEW in feats["capabilities"]
    fallback = _fallback_caps(ctx) if previews and act == "clear_rule" else None
    cap_rows = dict(internal.get("capsRows") or {})
    service_rows = internal.get("capsServiceRows") or {}
    all_cap_rows = {**service_rows, **cap_rows}
    results = []
    mirrored_put = []
    mirrored_del = []
    stopped = None

    for email in emails:
        uid = uid_for(email)
        if act == "block":
            try:
                caps_governance._refuse_lockout(ctx, email)
            except ApiError as err:
                results.append({"email": email, "uid": uid, "status": "skipped", "message": err.message})
                continue
        if stopped is not None:
            results.append({"email": email, "uid": uid, "status": "failed", "message": stopped})
            continue
        refusal = _bulk_refusal(ctx, act, email, (internal.get("capsServiceRows") or {}).get(email))
        if refusal:
            results.append({"email": email, "uid": uid, "status": "skipped", "message": refusal})
            continue
        try:
            if act == "block":
                reason = note or "Blocked in bulk by an administrator."
                fw.call("PUT", caps_governance.USER_RULE_PATH, email, caps_governance._rule_body("block", None, reason))
                fw.call("POST", caps_governance.BLOCK_PATH, email, {"reason": reason})
                mirrored_put.append(governance._exception_item(ctx, email, "block", None, reason))
                results.append({"email": email, "uid": uid, "status": "applied", "message": "Blocked."})
            elif act == "allow":
                reason = note or "Allowed in bulk by an administrator."
                fw.call("PUT", caps_governance.USER_RULE_PATH, email, caps_governance._rule_body("allow", until, reason))
                fw.call("POST", caps_governance.UNBLOCK_PATH, email, {"reason": reason}, ok_statuses=(404,))
                item = governance._exception_item(ctx, email, "allow", None, reason)
                item["until"] = until
                mirrored_put.append(item)
                results.append({"email": email, "uid": uid, "status": "applied", "message": "Allowed."})
            elif act == "limit":
                reason = note or "Bulk individual cap."
                if previews and not caps_governance.is_service_account(email) and _over(cap_rows.get(email), caps):
                    # Saving it would suspend this person at the next run; in bulk nobody sees who that is.
                    results.append({"email": email, "uid": uid, "status": "skipped", "message": BULK_ALREADY_OVER})
                    continue
                rule = caps_governance._rule_body("limit", until, reason, caps)
                if caps_governance.is_service_account(email):
                    rule["on_limit"] = "notify"
                fw.call("PUT", caps_governance.USER_RULE_PATH, email, rule)
                item = governance._exception_item(ctx, email, "limit", None, reason, caps)
                item["until"] = until
                mirrored_put.append(item)
                results.append({"email": email, "uid": uid, "status": "applied", "message": "Cap saved."})
            elif act == "clear_rule":
                if previews and _over_without_rule(email, all_cap_rows.get(email), fallback):
                    results.append({"email": email, "uid": uid, "status": "skipped", "message": BULK_WOULD_SUSPEND})
                    continue
                fw.call("DELETE", caps_governance.USER_RULE_PATH, email, ok_statuses=(404,))
                row = all_cap_rows.get(email) or {}
                # Service accounts are not in the person rows, so their manual block was never lifted here (live QA):
                # their unblock is always sent (404 = nothing to lift).
                if (row.get("status") == "blocked" and row.get("block_source") in ("manual", "rule")) or \
                        not identity.is_person_key(email):
                    fw.call("POST", caps_governance.UNBLOCK_PATH, email,
                            {"reason": note or "User rule cleared in bulk."}, ok_statuses=(404,))
                mirrored_del.append(email)
                results.append({"email": email, "uid": uid, "status": "applied", "message": "User rule removed."})
        except CapsApiError as err:
            if err.unavailable and not any(r["status"] == "applied" for r in results):
                raise fw.fail("bulk_user_action", "%d users" % len(emails), err, {"bulkAction": act})
            if err.code == "caps_api_timeout" or err.status == 504:
                stopped = "Not sent: an earlier request timed out, so remaining items were stopped."
                results.append({
                    "email": email, "uid": uid, "status": "unknown", "resultUnknown": True,
                    "message": caps_client.UNKNOWN_RESULT,
                })
                continue
            msg = "The Caps API refused the change: %s" % err.message
            if err.unavailable:
                stopped = "Not applied: the Caps API became unavailable."
                msg = stopped
            results.append({"email": email, "uid": uid, "status": "failed", "message": msg})

    for item in mirrored_put:
        caps_governance._mirror_put(ctx, item)
    for email in mirrored_del:
        caps_governance._mirror_remove(ctx, email)
    if fw.calls:
        caps_governance.after_write(ctx)
    done = [r for r in results if r["status"] == "applied"]
    run = None
    if done and act in ("limit", "clear_rule") and caps_governance._auto_mode(ctx, internal):
        run = caps_governance.request_enforcement(ctx)
    audited = fw.audit("bulk_user_action", {
        "result": "success" if len(done) == len(results) else ("partial" if done else "failed"),
        "target": "%d users" % len(results),
        "bulkAction": act,
        "applied": len(done),
        "run": (run or {}).get("via"),
        "changes": [{"email": r["email"], "status": r["status"]} for r in results],
    })
    return {"action": act, "results": results, "run": run, "auditLogged": audited}
