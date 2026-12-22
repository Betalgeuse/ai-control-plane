"""Project Spend Caps and Model Control BFF adapter over the Caps API.

Exposes 8 routes under /api/v1/governance/antigravity/:
  - GET  /project-caps          -> aggregates /v1/caps/projects, /v1/caps/policy, /v1/health
  - POST /project-caps          -> PUT    /v1/caps/projects/{project_id}
  - POST /project-caps/delete   -> DELETE /v1/caps/projects/{project_id}
  - POST /project-caps/lift     -> POST   /v1/caps/projects/{project_id}/lift
  - GET  /model-control         -> aggregates /v1/models, /v1/model-access, /v1/model-rules/default,
                                   /v1/groups (+ /v1/groups/{id}/model-rules), /v1/model-violations
  - POST /model-rules/group     -> PUT/DELETE /v1/groups/{group_id}/model-rules
  - POST /model-rules/default   -> PUT/DELETE /v1/model-rules/default
  - POST /model-rules/evaluate  -> POST /v1/model-rules/evaluate

Every write forwards through caps_governance.Forwarder for control-plane audit logging and calls
caps_governance.after_write(ctx) to invalidate both the Caps client cache and ACP route cache.
"""

from __future__ import annotations

import datetime as dt
import logging
import math
import re

from .. import caps_client, config, timeutil
from ..caps_client import CapsApiError, CapsClient
from ..httpkit import ApiError
from ..security import uid_for
from . import caps_governance, caps_groups, caps_identity, caps_rules, caps_usage, governance, pricing_sync
from .base import parse_rfc3339, to_int

LOG = logging.getLogger("controlplane.caps_control")

PROJECTS_PATH = "/v1/caps/projects"
PROJECT_PATH = "/v1/caps/projects/{project_id}"
PROJECT_LIFT_PATH = "/v1/caps/projects/{project_id}/lift"
POLICY_PATH = caps_governance.POLICY_PATH
HEALTH_PATH = caps_governance.HEALTH_PATH

MODELS_PATH = "/v1/models"
MODEL_ACCESS_PATH = "/v1/model-access"
DEFAULT_MODEL_RULE_PATH = "/v1/model-rules/default"
GROUP_MODEL_RULE_PATH = "/v1/groups/{group_id}/model-rules"
MODEL_VIOLATIONS_PATH = "/v1/model-violations"
MODEL_EVALUATE_PATH = "/v1/model-rules/evaluate"
GROUPS_PATH = "/v1/groups"

ENDPOINTS = (
    ("GET", PROJECTS_PATH),
    ("PUT", PROJECT_PATH),
    ("DELETE", PROJECT_PATH),
    ("POST", PROJECT_LIFT_PATH),
    ("GET", POLICY_PATH),
    ("GET", HEALTH_PATH),
    ("GET", caps_usage.FACTS_PATH),
    ("GET", caps_usage.USERS_PATH),
    ("GET", caps_governance.USERS_PATH),
    ("GET", MODELS_PATH),
    ("GET", MODEL_ACCESS_PATH),
    ("GET", DEFAULT_MODEL_RULE_PATH),
    ("PUT", DEFAULT_MODEL_RULE_PATH),
    ("DELETE", DEFAULT_MODEL_RULE_PATH),
    ("GET", GROUPS_PATH),
    ("GET", GROUP_MODEL_RULE_PATH),
    ("PUT", GROUP_MODEL_RULE_PATH),
    ("DELETE", GROUP_MODEL_RULE_PATH),
    ("GET", MODEL_VIOLATIONS_PATH),
    ("POST", MODEL_EVALUATE_PATH),
)

VALID_SERVICES = frozenset(("antigravity", "gemini_platform", "gemini_enterprise"))
VALID_CAP_ACTIONS = frozenset(("hard_cap", "notify"))
CURRENCY_RE = re.compile(r"^[A-Z]{3}\Z")
GROUP_ID_RE = re.compile(r"^[a-z][a-z0-9-]{1,62}\Z")
MODEL_REF_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._@\-/*?:]{0,199}\Z")
POLICY_VALUE_RE = re.compile(r"^publishers/[^/]+/models/([^/:]+)(?::[a-z]+)?\Z", re.IGNORECASE)
MAX_CAP_AMOUNT = 1e9
MAX_RULE_MODELS = 200
WARNING_THRESHOLD_PCT = 80.0


# ---------------------------------------------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------------------------------------------

def _fw_call(fw, method, template, *, project_id=None, group_id=None, body=None, ok_statuses=()):
    """Forwards a Caps write through caps_governance.Forwarder with project_id or group_id path substitution."""
    path = template
    target = None
    body = fw.confirmed(body)
    if project_id is not None:
        path = path.replace("{project_id}", CapsClient.quote(project_id))
        target = project_id
    if group_id is not None:
        path = path.replace("{group_id}", CapsClient.quote(group_id))
        target = group_id
    rec = {"method": method, "path": template, "target": target}
    try:
        data, request_id = fw.client.write_ex(method, path, body)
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


def _clean_project_id(raw, field="projectId"):
    if not isinstance(raw, str) or not raw.strip():
        raise ApiError("bad_request", "Field '%s' is required." % field)
    pid = raw.strip().lower()
    if not config.valid_project(pid):
        raise ApiError("bad_request", "Field '%s' must be a valid GCP project ID." % field)
    return pid


def _clean_group_id(raw, field="groupId"):
    if not isinstance(raw, str) or not raw.strip():
        raise ApiError("bad_request", "Field '%s' is required." % field)
    gid = raw.strip().lower()
    if not GROUP_ID_RE.match(gid):
        raise ApiError("bad_request", "Field '%s' must match ^[a-z][a-z0-9-]{1,62}$." % field)
    return gid


def _clean_positive_amount(raw, field="amount"):
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ApiError("bad_request", "Field '%s' must be a positive number." % field)
    val = float(raw)
    if not math.isfinite(val) or val <= 0 or val > MAX_CAP_AMOUNT:
        raise ApiError("bad_request", "Field '%s' must be a positive number up to 1e9." % field)
    return val


def _clean_currency(raw, default="USD"):
    if raw is None or raw == "":
        return default
    if not isinstance(raw, str):
        raise ApiError("bad_request", "Field 'currency' must be a 3-letter ISO 4217 code.")
    code = raw.strip().upper()
    if not CURRENCY_RE.match(code):
        raise ApiError("bad_request", "Field 'currency' must be a 3-letter ISO 4217 code such as USD or KRW.")
    return code


def _clean_services(raw):
    if raw is None:
        return None
    if not isinstance(raw, list) or not raw:
        raise ApiError("bad_request", "Field 'services' must be a non-empty list of valid services.")
    out = []
    for item in raw:
        if not isinstance(item, str):
            raise ApiError("bad_request", "Every entry in 'services' must be a service name.")
        s = item.strip().lower()
        if s not in VALID_SERVICES:
            raise ApiError("bad_request", "Invalid service '%s'. Valid services: %s."
                           % (s[:40], ", ".join(sorted(VALID_SERVICES))))
        if s not in out:
            out.append(s)
    return out


def _clean_model_list(raw, field):
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ApiError("bad_request", "Field '%s' must be a list of model IDs or patterns." % field)
    if len(raw) > MAX_RULE_MODELS:
        raise ApiError("bad_request", "Field '%s' may contain at most %d models." % (field, MAX_RULE_MODELS))
    out = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise ApiError("bad_request", "Every entry in '%s' must be a non-empty model identifier." % field)
        val = item.strip().lower()
        if not MODEL_REF_RE.match(val):
            raise ApiError("bad_request", "Invalid model identifier '%s' in '%s'." % (val[:80], field))
        if val not in out:
            out.append(val)
    return out


def _clean_rule_action(raw):
    if raw is None or raw == "":
        return "block_service"
    if not isinstance(raw, str):
        raise ApiError("bad_request", "Field 'action' must be 'block' or 'notify'.")
    val = raw.strip().lower()
    if val in ("block", "block_service"):
        return "block_service"
    if val == "notify":
        return "notify"
    raise ApiError("bad_request", "Field 'action' must be 'block' or 'notify'.")


def _build_model_rule_payload(body, *, is_default=False):
    """Validates BFF model-rule write body and converts it to the Caps API PUT payload."""
    allowed = _clean_model_list(body.get("allowedModels"), "allowedModels")
    denied = _clean_model_list(body.get("deniedModels"), "deniedModels")
    if allowed and denied:
        raise ApiError("bad_request", "Specify either 'allowedModels' or 'deniedModels', not both.")
    raw_mode = str(body.get("mode") or "").strip().lower()
    if allowed:
        mode, models = "allow_list", allowed
    elif denied:
        mode, models = "deny_list", denied
    elif raw_mode in ("allowlist", "allow_list"):
        raise ApiError("bad_request", "An allowlist rule requires at least one entry in 'allowedModels'.")
    elif raw_mode in ("denylist", "deny_list"):
        raise ApiError("bad_request", "A denylist rule requires at least one entry in 'deniedModels'.")
    elif raw_mode in ("", "none", "unrestricted"):
        mode, models = "unrestricted", []
    elif raw_mode == "inherit" and not is_default:
        mode, models = "inherit", []
    else:
        raise ApiError("bad_request", "Invalid rule mode '%s'." % raw_mode[:40])

    on_violation = _clean_rule_action(body.get("action"))
    payload = {
        "mode": mode,
        "models": models,
        "on_violation": on_violation,
    }
    if isinstance(body.get("note"), str) and body["note"].strip():
        payload["note"] = config.CONTROL_RE.sub("", body["note"]).strip()[:300]
    if "surfaces" in body and body.get("surfaces") is not None:
        payload["surfaces"] = _clean_services(body.get("surfaces"))
    return payload


def _normalize_rule(raw):
    """Normalizes a Caps API model rule object to the BFF contract shape (or None)."""
    if not isinstance(raw, dict):
        return None
    raw_mode = str(raw.get("mode") or "").strip().lower()
    raw_models = [str(m).strip() for m in (raw.get("models") or ()) if isinstance(m, str) and m.strip()]
    if raw_mode == "allow_list":
        mode = "allowlist"
        allowed, denied = raw_models, []
    elif raw_mode == "deny_list":
        mode = "denylist"
        allowed, denied = [], raw_models
    else:
        mode = "none"
        allowed, denied = [], []
    on_viol = str(raw.get("on_violation") or "block_service").strip().lower()
    action = "notify" if on_viol == "notify" else "block"
    return {
        "mode": mode,
        "allowedModels": allowed,
        "deniedModels": denied,
        "action": action,
        "updatedAt": raw.get("updated_at") or None,
        "note": raw.get("note") or "",
        "surfaces": list(raw.get("surfaces") or []),
    }


def _extract_policy_models(values):
    """Extracts clean model IDs from Organization Policy values like publishers/google/models/gemini-2.5-pro:predict."""
    out = []
    for v in values or ():
        if not isinstance(v, str) or not v.strip():
            continue
        m = POLICY_VALUE_RE.match(v.strip())
        name = m.group(1) if m else v.strip()
        if name not in out:
            out.append(name)
    return out


def _float_or_none(val):
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    f = float(val)
    return f if math.isfinite(f) else None


def _sorted_model_list(models_map):
    out = [
        {
            "model": m["model"],
            "tokens": to_int(m.get("tokens")),
            "requests": to_int(m.get("requests")),
            "cost": round(float(m.get("cost") or 0.0), 4),
        }
        for m in (models_map or {}).values()
    ]
    out.sort(key=lambda r: (-r["cost"], -r["tokens"], -r["requests"], r["model"]))
    return out


def _build_project_drilldown(pid, drill_entry, all_groups, user_groups_map):
    """Builds hierarchical (topModels, users, groups) drill-down lists for one project."""
    entry = drill_entry if isinstance(drill_entry, dict) else {}
    top_models = _sorted_model_list(entry.get("models"))

    raw_users = entry.get("users") if isinstance(entry.get("users"), dict) else {}
    proj_users = []
    user_view_by_email = {}
    for email, urec in raw_users.items():
        u_models = _sorted_model_list(urec.get("models"))
        u_groups = user_groups_map.get(email) or ()
        g_names = []
        g_ids = []
        for g in u_groups:
            gid = g["id"]
            gname = g["name"]
            if gid not in g_ids:
                g_ids.append(gid)
            if gname not in g_names:
                g_names.append(gname)
        u_cost = round(float(urec.get("cost") or 0.0), 4)
        u_tokens = to_int(urec.get("tokens"))
        u_reqs = to_int(urec.get("requests"))
        kind = caps_governance.principal_type(email)
        row = {
            "uid": uid_for(email),
            "email": email,
            "principalType": kind,
            "tokens": u_tokens,
            "requests": u_reqs,
            "cost": u_cost,
            "groups": g_names,
            "groupIds": g_ids,
            "models": u_models,
        }
        proj_users.append(row)
        user_view_by_email[email] = {
            "uid": uid_for(email),
            "email": email,
            "principalType": kind,
            "spent": u_cost,
            "cost": u_cost,
            "tokens": u_tokens,
            "requests": u_reqs,
            "models": u_models,
        }
    proj_users.sort(key=lambda r: (-r["cost"], -r["tokens"], -r["requests"], r["email"]))

    proj_groups = []
    for g in all_groups or ():
        gid = str(g.get("id") or "").strip()
        if not gid:
            continue
        gname = str(g.get("name") or gid)
        eff_members = g.get("effectiveMembers") or ()
        iam_projects = {str(p).strip().lower() for p in (g.get("iamProjects") or ()) if isinstance(p, str)}
        iam_bound = pid in iam_projects
        active_members = [m for m in eff_members if m in user_view_by_email]
        if not active_members and not iam_bound:
            continue
        g_users = [user_view_by_email[m] for m in active_members]
        g_users.sort(key=lambda r: (-r["spent"], -r["tokens"], -r["requests"], r["email"]))
        g_models_map = {}
        g_spent = 0.0
        g_tokens = 0
        g_reqs = 0
        for m in active_members:
            urec = raw_users[m]
            g_spent += float(urec.get("cost") or 0.0)
            g_tokens += to_int(urec.get("tokens"))
            g_reqs += to_int(urec.get("requests"))
            for mname, mrec in (urec.get("models") or {}).items():
                agg = g_models_map.setdefault(mname, {"model": mname, "tokens": 0, "requests": 0, "cost": 0.0})
                agg["tokens"] += to_int(mrec.get("tokens"))
                agg["requests"] += to_int(mrec.get("requests"))
                agg["cost"] += float(mrec.get("cost") or 0.0)
        total_members = max(len(g_users), to_int(g.get("memberCount")), len(eff_members))
        proj_groups.append({
            "groupId": gid,
            "groupName": gname,
            "inherited": bool(g.get("inherited")),
            "googleGroup": g.get("googleGroup") or None,
            "iamBound": iam_bound,
            "memberCount": len(g_users),
            "totalMembers": total_members,
            "spent": round(g_spent, 4),
            "tokens": g_tokens,
            "requests": g_reqs,
            "models": _sorted_model_list(g_models_map),
            "users": g_users,
        })
    proj_groups.sort(key=lambda r: (-r["spent"], -r["tokens"], -r["requests"], -r["memberCount"], r["groupName"].lower()))

    return {
        "tokens": to_int(entry.get("tokens")),
        "requests": to_int(entry.get("requests")),
        "cost": round(float(entry.get("cost") or 0.0), 4),
        "topModels": top_models,
        "users": proj_users,
        "groups": proj_groups,
        "noIdentity": _no_identity(entry.get("noIdentity")),
    }


def _no_identity(raw):
    """Usage of a project whose logs name no caller, or None: only the project cap can stop it."""
    rec = raw if isinstance(raw, dict) else {}
    if not (to_int(rec.get("requests")) or to_int(rec.get("tokens")) or rec.get("cost")):
        return None
    return {"tokens": to_int(rec.get("tokens")), "requests": to_int(rec.get("requests")),
            "cost": round(float(rec.get("cost") or 0.0), 4)}


def _fx_rate_from_usd(ctx, currency):
    """Returns USD -> currency exchange rate (> 0), 1.0 for USD, or None when unknown."""
    cur = str(currency or "USD").strip().upper()
    if cur == "USD":
        return 1.0
    try:
        info = pricing_sync.fx_rate(ctx, cur)
    except Exception:  # pylint: disable=broad-except
        return None
    if isinstance(info, dict):
        rate = _float_or_none(info.get("rate"))
        if rate is not None and rate > 0:
            return rate
    return None


def _convert_currency(amount, from_ccy, to_ccy, rate_map):
    """Converts `amount` from `from_ccy` to `to_ccy` via USD rates in `rate_map`, or returns None if unavailable."""
    if amount is None:
        return None
    src = str(from_ccy or "USD").strip().upper()
    dst = str(to_ccy or "USD").strip().upper()
    if src == dst:
        return float(amount)
    r_src = rate_map.get(src)
    r_dst = rate_map.get(dst)
    if r_src is None or r_dst is None or r_src <= 0 or r_dst <= 0:
        return None
    return (float(amount) / r_src) * r_dst


def _project_spend_currency(raw_row, row, facts_currency, is_custom_range):
    """Determines the currency of `row['spent']` and any direct USD spend from `iam_deny_cap.current_spend_usd`."""
    if is_custom_range:
        return facts_currency, None
    raw = raw_row if isinstance(raw_row, dict) else {}
    iam = raw.get("iam_deny_cap") if isinstance(raw.get("iam_deny_cap"), dict) else None
    configured = raw.get("configured") if isinstance(raw.get("configured"), dict) else None
    if iam is not None:
        spend_usd = _float_or_none(iam.get("current_spend_usd"))
        if _float_or_none(iam.get("current_spend")) is not None:
            iam_cur = iam.get("currency") or (configured or {}).get("currency") or row.get("currency") or facts_currency
            return str(iam_cur).strip().upper(), spend_usd
        if spend_usd is not None:
            return "USD", spend_usd
    return facts_currency, None


def _summarize_project_currencies(ctx, projects, by_pid, projects_data, policy_data, is_custom_range):
    """Resolves response summary currency and computes FX-normalized or currency-separated totals (DEF-01).

    Never raw-sums mixed currencies (e.g. USD + KRW) under an arbitrary currency symbol.
    """
    billing_ccy = str(projects_data.get("billing_currency") or "").strip().upper() or None
    policy_ccy = str(policy_data.get("currency") or "").strip().upper() or None
    facts_ccy = billing_ccy or policy_ccy or "USD"

    row_meta = []
    cap_ccys = set()
    spend_ccys = set()
    explicit_ccys = set()
    for p in projects:
        raw = by_pid.get(p["projectId"])
        p_cur = str(p["currency"]).strip().upper() if p.get("currency") else None
        if p_cur:
            explicit_ccys.add(p_cur)
        cap_ccy = p_cur or facts_ccy
        spent_ccy, spent_usd = _project_spend_currency(raw, p, facts_ccy, is_custom_range)
        if p["hasCap"] and p["amount"] is not None:
            cap_ccys.add(cap_ccy)
        if p["spent"] is not None and p["spent"] > 0:
            spend_ccys.add(spent_ccy)
        if is_custom_range and p_cur and spent_ccy != p_cur:
            p["spentCurrency"] = spent_ccy
        row_meta.append((p, cap_ccy, spent_ccy, spent_usd))

    active_ccys = cap_ccys | spend_ccys
    multi_currency = len(active_ccys) > 1

    if billing_ccy:
        currency = billing_ccy
    elif len(active_ccys) == 1:
        currency = next(iter(active_ccys))
    elif not active_ccys:
        if len(explicit_ccys) == 1:
            currency = next(iter(explicit_ccys))
        else:
            currency = policy_ccy or "USD"
    else:
        currency = policy_ccy or "USD"

    totals_by_currency = {}
    for c in sorted(active_ccys):
        totals_by_currency[c] = {
            "budget": round(sum(p["amount"] for p, cc, _, _ in row_meta
                                if p["hasCap"] and p["amount"] is not None and cc == c), 2),
            "spent": round(sum(p["spent"] for p, _, sc, _ in row_meta
                               if p["spent"] is not None and sc == c), 2),
            "cappedSpent": round(sum(p["spent"] for p, _, sc, _ in row_meta
                                     if p["hasCap"] and p["spent"] is not None and sc == c), 2),
            "capped": sum(1 for p, cc, _, _ in row_meta if p["hasCap"] and p["amount"] is not None and cc == c),
        }

    fx_converted = False
    fx_rates = None
    if not multi_currency:
        total_budget = round(sum(p["amount"] for p in projects if p["hasCap"] and p["amount"] is not None), 2)
        total_spent = round(sum(p["spent"] for p in projects if p["spent"] is not None), 2)
        capped_spent = round(sum(p["spent"] for p in projects if p["hasCap"] and p["spent"] is not None), 2)
    else:
        needed = active_ccys | {currency}
        rate_map = {c: _fx_rate_from_usd(ctx, c) for c in sorted(needed)}
        missing = sorted(c for c in needed if rate_map.get(c) is None)

        def _conv_spend(p, sc, spent_usd):
            val = p["spent"]
            if val is None:
                return 0.0
            if val == 0:
                return 0.0
            conv = _convert_currency(val, sc, currency, rate_map)
            if conv is not None:
                return conv
            if currency == "USD" and spent_usd is not None:
                return spent_usd
            return None

        budget_vals = [
            _convert_currency(p["amount"], cc, currency, rate_map)
            for p, cc, _, _ in row_meta if p["hasCap"] and p["amount"] is not None
        ]
        spent_vals = [_conv_spend(p, sc, su) for p, _, sc, su in row_meta if p["spent"] is not None]
        capped_spent_vals = [
            _conv_spend(p, sc, su) for p, _, sc, su in row_meta if p["hasCap"] and p["spent"] is not None
        ]

        budget_ok = all(v is not None for v in budget_vals)
        spent_ok = all(v is not None for v in spent_vals)
        capped_spent_ok = budget_ok and all(v is not None for v in capped_spent_vals)

        total_budget = round(sum(budget_vals), 2) if budget_ok else None
        total_spent = round(sum(spent_vals), 2) if spent_ok else None
        capped_spent = round(sum(capped_spent_vals), 2) if capped_spent_ok else None

        if not missing:
            fx_converted = True
            fx_rates = {c: rate_map[c] for c in sorted(rate_map) if c != "USD" and rate_map[c] is not None}
        else:
            ctx.warn(
                "pricing:fx",
                "fx_unavailable",
                "Project caps span multiple currencies (%s) without exchange rates for %s; totals are separated by currency."
                % (", ".join(sorted(active_ccys)), ", ".join(missing)),
            )

    summary_extra = {
        "totalBudget": total_budget,
        "totalSpent": total_spent,
        "cappedSpent": capped_spent,
        "multiCurrency": multi_currency,
        "fxConverted": fx_converted,
        "totalsByCurrency": totals_by_currency,
    }
    if fx_rates:
        summary_extra["fxRates"] = fx_rates
    return currency, summary_extra


def _project_cap_row(pid, raw_row, hub_project, drilldown=None, is_custom_range=False):
    """Normalizes one project's Caps API project-cap row into the BFF contract (with hierarchical drill-down).
    Never exposes raw upstream payloads (cloud_billing_spend_cap.budget, etag, exceptions, updated_by)."""
    row = raw_row if isinstance(raw_row, dict) else {}
    configured = row.get("configured") if isinstance(row.get("configured"), dict) else None
    iam = row.get("iam_deny_cap") if isinstance(row.get("iam_deny_cap"), dict) else None
    billing = row.get("cloud_billing_spend_cap") if isinstance(row.get("cloud_billing_spend_cap"), dict) else None

    amount = _float_or_none((configured or {}).get("amount"))
    if amount is None:
        amount = _float_or_none((configured or {}).get("monthly_usd"))
    if amount is None:
        amount = _float_or_none((iam or {}).get("amount"))
    if amount is None:
        amount = _float_or_none((billing or {}).get("amount"))

    has_cap = configured is not None or amount is not None
    drill = drilldown if isinstance(drilldown, dict) else {}
    drill_cost = _float_or_none(drill.get("cost")) or 0.0

    spent_raw = _float_or_none((iam or {}).get("current_spend"))
    if spent_raw is None:
        spent_raw = _float_or_none((iam or {}).get("current_spend_usd"))
    if is_custom_range:
        spent = round(drill_cost, 4)
    elif spent_raw is not None:
        spent = round(spent_raw, 4)
    else:
        spent = round(drill_cost, 4)

    util = None if is_custom_range else _float_or_none((iam or {}).get("utilization_pct"))
    if util is not None:
        util = round(util, 1)
    elif has_cap and amount is not None and amount > 0:
        util = round((spent / amount) * 100.0, 1)
    elif has_cap and amount == 0:
        util = 100.0
    else:
        util = None

    raw_state = str((billing or {}).get("state") or (iam or {}).get("state") or "").upper()
    enf_status = str((iam or {}).get("enforcement_status") or "").lower()
    policy_exists = bool((iam or {}).get("policy_exists"))
    # A cap lifted for the current period (Caps state AWAITING_NEXT_PERIOD) is not paused, even while its deny policy
    # is still being removed (enforcement_status propagating): the lift is the administrator's decision and the page
    # must show it at once, not "provisioning" or "paused". With the notify-only backend nothing is denied either.
    lifted = raw_state == "AWAITING_NEXT_PERIOD" or bool((iam or {}).get("lifted_period"))
    notify_only = str((iam or {}).get("enforcement_backend") or "").lower() == "notify_only"
    paused = not lifted and (policy_exists or (not notify_only and (raw_state == "ENFORCED" or
                                                                     enf_status == "enforced")))

    if not has_cap:
        state = "uncapped"
    elif enf_status == "propagating" and not lifted:
        state = "provisioning"
    elif paused:
        state = "paused"
    elif util is not None and util >= WARNING_THRESHOLD_PCT:
        state = "warning"
    else:
        state = "active"

    services = list((configured or {}).get("services") or (iam or {}).get("services") or [])
    updated_at = (configured or {}).get("updated_at") or None
    cur_raw = (
        (configured or {}).get("currency")
        or (iam or {}).get("currency")
        or (billing or {}).get("currency")
        or None
    )
    row_currency = str(cur_raw).strip().upper() if isinstance(cur_raw, str) and cur_raw.strip() else None

    return {
        "projectId": pid,
        "role": "hub" if pid == hub_project else "spoke",
        "hasCap": has_cap,
        "amount": (round(amount, 2) if amount >= 1 else float(f"{amount:.6g}")) if amount is not None else None,
        "currency": row_currency,
        "spent": spent,
        "tokens": to_int(drill.get("tokens")),
        "requests": to_int(drill.get("requests")),
        "utilizationPct": util,
        "state": state,
        "paused": paused,
        "action": ((configured or {}).get("effective_action") or (configured or {}).get("action") or ("hard_cap" if configured is not None else None))
        if has_cap else None,
        "lifted": bool(has_cap and lifted),
        # Lifted, but the deny policy is still being removed (access resumes within about a minute).
        "releasing": bool(has_cap and lifted and (policy_exists or enf_status == "propagating")),
        "services": services,
        "updatedAt": updated_at,
        "topModels": list(drill.get("topModels") or []),
        "users": list(drill.get("users") or []),
        "noIdentity": drill.get("noIdentity"),
        # Whether a hard cap stops service accounts too, and the identities it never stops with what they spent.
        "serviceAccounts": (configured or {}).get("service_accounts") if has_cap else None,
        "exemptIdentities": [
            {"uid": uid_for(str(e["email"]).lower()), "email": str(e["email"]).lower(),
             "principalType": caps_governance.principal_type(e["email"]), "reason": e.get("reason"),
             "spent": _float_or_none(e.get("current_spend")), "currency": e.get("currency") or row_currency}
            for e in row.get("exempt_identities") or () if isinstance(e, dict) and isinstance(e.get("email"), str)],
        "groups": list(drill.get("groups") or []),
        **caps_rules.unmetered(row),
    }


TREND_TOP_SERIES = 12
NO_IDENTITY_KEY = "(no identity)"   # calls whose logs name no caller, for example with an API key


def _fact_day(item, zone):
    raw = item.get("bucket_start") or item.get("date") or item.get("day")
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if len(text) == 10 and text[4] == "-" and text[7] == "-":
        try:
            return dt.date.fromisoformat(text)
        except ValueError:
            return None
    ts = parse_rfc3339(text)
    if ts is None:
        return None
    return ts.astimezone(zone).date()


def _build_governance_trends(facts_rows, start_date, end_date, zone, project_rows=None):
    """Builds dense daily time-series grouped simultaneously by project, user and model from already-fetched
    /v1/usage/facts rows (0 extra upstream RPCs)."""
    days = []
    cur = start_date
    while cur <= end_date and len(days) < 370:
        days.append(cur)
        cur += dt.timedelta(days=1)
    buckets = [d.isoformat() for d in days]
    idx_by_day = {d: i for i, d in enumerate(days)}
    n = len(buckets)

    def _empty_bucket():
        return {
            "cost": [0.0] * n,
            "tokens": [0] * n,
            "requests": [0] * n,
            "totalCost": 0.0,
            "totalTokens": 0,
            "totalRequests": 0,
        }

    dims = {"project": {}, "user": {}, "model": {}}
    total_cost = 0.0
    total_tokens = 0
    total_requests = 0

    for item in facts_rows or ():
        if not isinstance(item, dict):
            continue
        day = _fact_day(item, zone)
        if day is None or day not in idx_by_day:
            continue
        bi = idx_by_day[day]
        reqs = to_int(item.get("requests"))
        toks = to_int(item.get("total_tokens"))
        cost = caps_usage.fact_cost(item)
        if reqs == 0 and toks == 0 and cost == 0.0:
            continue
        total_cost += cost
        total_tokens += toks
        total_requests += reqs

        pid = str(item.get("project") or "").strip().lower()
        email = str(item.get("email") or "").strip().lower()
        model = str(item.get("model") or "").strip()

        for dim_name, key in (("project", pid), ("user", email or NO_IDENTITY_KEY), ("model", model)):
            if not key:
                continue
            rec = dims[dim_name].get(key)
            if rec is None:
                rec = dims[dim_name][key] = _empty_bucket()
            rec["cost"][bi] += cost
            rec["tokens"][bi] += toks
            rec["requests"][bi] += reqs
            rec["totalCost"] += cost
            rec["totalTokens"] += toks
            rec["totalRequests"] += reqs

    proj_meta = {p["projectId"]: p for p in (project_rows or ()) if isinstance(p, dict) and p.get("projectId")}

    def _finalize(dim_map, *, is_project=False):
        ranked = sorted(
            dim_map.items(),
            key=lambda kv: (-kv[1]["totalCost"], -kv[1]["totalTokens"], -kv[1]["totalRequests"], kv[0]),
        )
        top = ranked[:TREND_TOP_SERIES]
        rest = ranked[TREND_TOP_SERIES:]
        out = []
        for key, rec in top:
            entry = {
                "key": key,
                "name": key,
                "cost": [round(v, 4) for v in rec["cost"]],
                "tokens": list(rec["tokens"]),
                "requests": list(rec["requests"]),
                "totalCost": round(rec["totalCost"], 4),
                "totalTokens": rec["totalTokens"],
                "totalRequests": rec["totalRequests"],
            }
            if key == NO_IDENTITY_KEY:
                entry.update(name="", noIdentity=True)
            if is_project:
                pm = proj_meta.get(key) or {}
                entry["hasCap"] = bool(pm.get("hasCap"))
                entry["capAmount"] = pm.get("amount")
                entry["paused"] = bool(pm.get("paused"))
                entry["state"] = pm.get("state") or "uncapped"
            out.append(entry)
        if rest:
            o_cost = [0.0] * n
            o_tok = [0] * n
            o_req = [0] * n
            for _, rec in rest:
                for i in range(n):
                    o_cost[i] += rec["cost"][i]
                    o_tok[i] += rec["tokens"][i]
                    o_req[i] += rec["requests"][i]
            out.append({
                "key": "other",
                "name": "Other",
                "isOther": True,
                "cost": [round(v, 4) for v in o_cost],
                "tokens": o_tok,
                "requests": o_req,
                "totalCost": round(sum(o_cost), 4),
                "totalTokens": sum(o_tok),
                "totalRequests": sum(o_req),
            })
        return out

    return {
        "buckets": buckets,
        "granularity": "day",
        "totals": {
            "cost": round(total_cost, 4),
            "tokens": total_tokens,
            "requests": total_requests,
        },
        "counts": {
            "projects": len(dims["project"]),
            "users": sum(1 for key in dims["user"] if key != NO_IDENTITY_KEY),
            "models": len(dims["model"]),
        },
        "byProject": _finalize(dims["project"], is_project=True),
        "byUser": _finalize(dims["user"]),
        "byModel": _finalize(dims["model"]),
    }


def project_caps_viewer_view(data):
    """GET .../project-caps for viewers and guests (applied after the route cache): keeps only aggregate summary
    counts and totals. Project IDs, billing metadata, and per-project drill-down lists stay admin-only."""
    if not isinstance(data, dict):
        return data
    out = {
        "currency": data.get("currency"),
        "hubProject": None,
        "projects": [],
        "trends": None,
        "summary": data.get("summary"),
        "adminOnly": True,
    }
    if "range" in data:
        out["range"] = data.get("range")
    return out


def model_control_viewer_view(data):
    """GET .../model-control for viewers and guests: redacts project/folder/org scope IDs from orgPolicies,
    project IDs from violations, and raw upstream error paths from warnings."""
    if not isinstance(data, dict):
        return data
    out = dict(data)
    org_policies = []
    for p in data.get("orgPolicies") or ():
        if not isinstance(p, dict):
            continue
        row = dict(p)
        row["scopeId"] = None
        org_policies.append(row)
    out["orgPolicies"] = org_policies
    violations = []
    for v in data.get("violations") or ():
        if not isinstance(v, dict):
            continue
        row = dict(v)
        row["project"] = ""
        violations.append(row)
    out["violations"] = violations
    out["warnings"] = []
    out["adminOnly"] = True
    return out


# ---------------------------------------------------------------------------------------------------------------
# Project Caps handlers
# ---------------------------------------------------------------------------------------------------------------

def project_caps(ctx):
    """GET /api/v1/governance/antigravity/project-caps — returns per-project caps plus hierarchical
    (topModels, groups, users) drill-down for the current calendar month or optional ?start=YYYY-MM-DD&end=YYYY-MM-DD."""
    client = caps_governance._require_client(ctx)  # pylint: disable=protected-access
    fresh = caps_governance._fresh(client)  # pylint: disable=protected-access

    params = getattr(ctx, "params", None) or {}
    anchors = governance.period_anchor(ctx.settings)
    tz_name = anchors["tz"]
    zone = timeutil.get_zone(tz_name)
    now = governance.utcnow()
    today = now.astimezone(zone).date()

    has_custom = any(str(params.get(k) or "").strip() for k in ("start", "end", "month", "days"))
    if has_custom:
        _, start_date, end_date = caps_governance._resolve_history_dates(params, today)  # pylint: disable=protected-access
    else:
        start_date, end_date = today.replace(day=1), today
    start_iso, end_iso = caps_usage.utc_day_window(start_date, end_date, zone)

    def _iam_disc_safe():
        try:
            return caps_groups._discover_iam_groups_core(ctx, existing_groups=(), fresh=fresh)  # pylint: disable=protected-access
        except Exception:  # pylint: disable=broad-except
            return None

    outcomes = client.run_parallel({
        "projects": lambda: client.get(PROJECTS_PATH, {"fresh": True if fresh else None}, fresh=fresh),
        "policy": lambda: client.get(POLICY_PATH, fresh=fresh),
        "health": lambda: client.get(HEALTH_PATH, fresh=fresh),
        "groups": lambda: client.get_all(GROUPS_PATH, {"limit": 500}, max_pages=5, fresh=fresh),
        "facts": lambda: client.get_all(
            caps_usage.FACTS_PATH,
            {
                "start_time": start_iso,
                "end_time": end_iso,
                "granularity": "day",
                "group_by": "user,project,model",
                "include": "none",
                "limit": 1000,
            },
            max_pages=10,
            fresh=fresh,
        ),
        "iam_disc": _iam_disc_safe,
    })

    projects_data = {}
    ok, res = outcomes.get("projects", (False, None))
    if ok:
        caps_governance._note(ctx, PROJECTS_PATH, res)  # pylint: disable=protected-access
        projects_data = res.data if isinstance(res.data, dict) else {}
    elif res is not None:
        caps_governance._warn(ctx, PROJECTS_PATH, res)  # pylint: disable=protected-access

    policy_data = {}
    ok, res = outcomes.get("policy", (False, None))
    if ok:
        caps_governance._note(ctx, POLICY_PATH, res)  # pylint: disable=protected-access
        policy_data = res.data if isinstance(res.data, dict) else {}
    elif res is not None:
        caps_governance._warn(ctx, POLICY_PATH, res)  # pylint: disable=protected-access

    health_data = {}
    ok, res = outcomes.get("health", (False, None))
    if ok:
        caps_governance._note(ctx, HEALTH_PATH, res)  # pylint: disable=protected-access
        health_data = res.data if isinstance(res.data, dict) else {}
    elif res is not None:
        caps_governance._warn(ctx, HEALTH_PATH, res)  # pylint: disable=protected-access

    # Best-effort groups (Caps-managed + local fallback + inherited GCP IAM / Cloud Identity groups).
    raw_groups = []
    groups_mode = "caps_api"
    ok_g, g_res = outcomes.get("groups", (False, None))
    if ok_g and isinstance(getattr(g_res, "data", None), dict):
        caps_governance._note(ctx, GROUPS_PATH, g_res)  # pylint: disable=protected-access
        raw_groups = [g for g in (g_res.data.get("data") or ()) if isinstance(g, dict) and g.get("id")]
    elif isinstance(g_res, CapsApiError) and g_res.status == 404:
        groups_mode = "local_fanout"
        try:
            doc = caps_groups._local_load(ctx)  # pylint: disable=protected-access
            raw_groups = [g for g in (doc.get("groups") or {}).values() if isinstance(g, dict) and g.get("id")]
        except Exception:  # pylint: disable=broad-except
            raw_groups = []
    managed_groups = [
        caps_groups._public_group(g, policy=policy_data, mode=groups_mode)  # pylint: disable=protected-access
        for g in raw_groups
    ]
    ok_iam, iam_val = outcomes.get("iam_disc", (False, None))
    disc_in = iam_val if (ok_iam and isinstance(iam_val, dict)) else {"groups": []}
    unified_groups, _, _ = caps_groups._merge_inherited_groups(  # pylint: disable=protected-access
        ctx, managed_groups, policy=policy_data, disc=disc_in,
    )
    user_groups_map = {}
    for g in unified_groups:
        for email in g.get("effectiveMembers") or ():
            user_groups_map.setdefault(email, []).append(g)

    # Best-effort usage facts for exact per-project (model, user) drill-down, with fallback to /v1/usage/users.
    facts_rows = []
    facts_has_data_key = False
    ok_f, f_res = outcomes.get("facts", (False, None))
    if ok_f and isinstance(getattr(f_res, "data", None), dict):
        if "data" in f_res.data:
            facts_has_data_key = True
            caps_governance._note(ctx, caps_usage.FACTS_PATH, f_res)  # pylint: disable=protected-access
            facts_rows = [r for r in (f_res.data.get("data") or ()) if isinstance(r, dict)]

    hub_project = str(health_data.get("hub_project") or getattr(ctx, "project", "") or "").strip().lower()

    by_pid = {}
    any_reported_spend = False
    for row in projects_data.get("data") or ():
        if isinstance(row, dict) and row.get("project_id"):
            pid = str(row["project_id"]).strip().lower()
            if pid:
                by_pid[pid] = row
                iam_row = row.get("iam_deny_cap") if isinstance(row.get("iam_deny_cap"), dict) else {}
                sp = _float_or_none(iam_row.get("current_spend"))
                if sp is None:
                    sp = _float_or_none(iam_row.get("current_spend_usd"))
                if sp is not None and sp > 0:
                    any_reported_spend = True

    usage_rows = None
    cap_rows = None
    if not facts_rows and (not ok_f or not facts_has_data_key or any_reported_spend):
        fb_tasks = {
            "usage_users": lambda: client.get_all(
                caps_usage.USERS_PATH,
                {"start": start_date.isoformat(), "end": end_date.isoformat(), "limit": 1000},
                max_pages=5,
                fresh=fresh,
            ),
        }
        if not has_custom:
            fb_tasks["caps_users"] = lambda: client.get_all(
                caps_governance.USERS_PATH,
                {"limit": 500, "fresh": True if fresh else None},
                max_pages=5,
                fresh=fresh,
            )
        fb_out = client.run_parallel(fb_tasks)
        ok_uu, uu_res = fb_out.get("usage_users", (False, None))
        if ok_uu and isinstance(getattr(uu_res, "data", None), dict) and "data" in uu_res.data:
            caps_governance._note(ctx, caps_usage.USERS_PATH, uu_res)  # pylint: disable=protected-access
            usage_rows = uu_res.data.get("data") or []
        ok_cu, cu_res = fb_out.get("caps_users", (False, None))
        if ok_cu and isinstance(getattr(cu_res, "data", None), dict) and "data" in cu_res.data:
            caps_governance._note(ctx, caps_governance.USERS_PATH, cu_res)  # pylint: disable=protected-access
            cap_rows = cu_res.data.get("data") or []

    drilldown_by_pid = caps_usage.aggregate_project_drilldown(
        facts_rows=facts_rows,
        usage_rows=usage_rows,
        cap_rows=cap_rows,
    )

    all_pids = set(by_pid.keys()) | set(drilldown_by_pid.keys())
    for p in health_data.get("managed_projects") or ():
        if isinstance(p, str) and p.strip():
            all_pids.add(p.strip().lower())
    if hub_project:
        all_pids.add(hub_project)
    if not all_pids:
        for p in getattr(ctx, "all_projects", None) or ():
            if isinstance(p, str) and p.strip():
                all_pids.add(p.strip().lower())

    ordered_pids = sorted(all_pids, key=lambda p: (0 if p == hub_project else 1, p))
    protected = caps_identity.protected_accounts(ctx)
    projects = [
        _project_cap_row(
            pid,
            by_pid.get(pid),
            hub_project,
            drilldown=_build_project_drilldown(pid, drilldown_by_pid.get(pid), unified_groups, user_groups_map),
            is_custom_range=has_custom,
        )
        for pid in ordered_pids
    ]
    for project in projects:   # accounts that no cap stops are not listed as if one did
        spared = dict({e["email"]: e["reason"] for e in project["exemptIdentities"]
                       if e.get("reason") in caps_identity.REASONS}, **protected)
        for rows in [project["users"]] + [g["users"] for g in project["groups"]]:
            for row in rows:
                if row["email"] in spared:
                    row.update(protected=True, protectedReason=spared[row["email"]])

    currency, currency_summary = _summarize_project_currencies(
        ctx, projects, by_pid, projects_data, policy_data, has_custom,
    )
    trends = _build_governance_trends(facts_rows, start_date, end_date, zone, project_rows=projects)

    summary = {
        "total": len(projects),
        "capped": sum(1 for p in projects if p["hasCap"]),
        "paused": sum(1 for p in projects if p["paused"]),
        "warning": sum(1 for p in projects if p["state"] == "warning"),
    }
    summary.update(currency_summary)

    return {
        "currency": currency,
        "hubProject": hub_project,
        "accountChoice": caps_identity.PROJECT_ACCOUNTS in (caps_identity.health_capabilities(health_data) or ()),
        # False: the Caps API does not track service accounts, so a list of them would be incomplete, not empty.
        "accountsTracked": health_data.get("service_account_subjects") is not False,
        "range": {
            "start": start_date.isoformat(),
            "end": end_date.isoformat(),
            "custom": has_custom,
            "timezone": tz_name,
        },
        "projects": projects,
        "trends": trends,
        "summary": summary,
    }


def save_project_cap(ctx):
    """POST /api/v1/governance/antigravity/project-caps"""
    body = ctx.body if isinstance(getattr(ctx, "body", None), dict) else {}
    pid = _clean_project_id(body.get("projectId"))
    amount = _clean_positive_amount(body.get("amount"))
    currency = _clean_currency(body.get("currency"), default="USD")
    services = _clean_services(body.get("services"))
    action = str(body.get("action") or "hard_cap").strip().lower()
    if action not in VALID_CAP_ACTIONS:
        raise ApiError("bad_request", "Field 'action' must be 'hard_cap' or 'notify'.")
    # dryRun true: the Caps API evaluates the cap (would it pause the project now?) without saving or enforcing it.
    # It used to be ignored (always false), so a requested dry run saved and enforced a real cap (live QA).
    dry_run = body.get("dryRun", False)
    if not isinstance(dry_run, bool):
        raise ApiError("bad_request", "Field 'dryRun' must be true or false.")

    put_body = {
        "amount": amount,
        "currency": currency,
        "action": action,
        "apply": True,
        "dryRun": dry_run,
    }
    if currency == "USD":
        put_body["monthly_usd"] = amount
    if services is not None:
        put_body["services"] = services
    accounts = body.get("serviceAccounts")
    if accounts is not None and accounts not in ("block", "exempt"):
        raise ApiError("bad_request", "Field 'serviceAccounts' must be 'block' or 'exempt'.")
    if caps_identity.PROJECT_ACCOUNTS in caps_identity.features(ctx)["capabilities"]:
        if accounts is None and action == "hard_cap":
            raise ApiError("bad_request", "Choose whether the cap also stops the service accounts of the project.")
        if accounts is not None:
            put_body["service_accounts"] = accounts
    elif accounts == "exempt":
        raise ApiError("caps_upgrade_required", caps_identity.UPGRADE_MESSAGE)

    impact = None
    feats = caps_identity.features(ctx)
    if not dry_run and (not feats["known"] or caps_identity.POLICY_PREVIEW in feats["capabilities"]):
        from . import caps_budgets, caps_policy
        try:
            stored = caps_budgets._configured(caps_budgets.caps_projects(ctx, fresh=True)).get(pid)
        except CapsApiError as err:
            raise caps_client.api_error_for(err)
        old = stored or {}
        widens = old.get("action") != "hard_cap" or old.get("service_accounts") == "exempt" or \
            bool(set(put_body.get("services") or ()) - set(old.get("services") or ()))
        if action == "hard_cap" and accounts == "block" and feats["subjects"] is False and widens and \
                body.get("confirmServiceAccountImpact") is not True:
            # The Caps API does not track service accounts, so nobody can say which ones the cap would stop.
            raise ApiError("service_account_confirmation_required",
                           caps_client.PASSED_CODES["service_account_confirmation_required"],
                           details={"service_accounts": [], "telemetry": "unknown",
                                    "applies_to_future_service_accounts": True})
        impact = caps_policy.confirm_change(ctx, "project", pid, "PUT", put_body, stored)

    fw = caps_governance.Forwarder(ctx)
    try:
        data = _fw_call(fw, "PUT", PROJECT_PATH, project_id=pid, body=put_body)
    except CapsApiError as err:
        if dry_run:
            raise caps_client.api_error_for(err)
        raise fw.fail("project_cap_save", pid, err, {"amount": amount, "currency": currency})

    if not dry_run:
        fw.audit("project_cap_save", {
            "result": "success",
            "target": pid,
            "amount": amount,
            "currency": currency,
            "action": action,
            **({"impact": impact} if impact else {}),
        })
        caps_governance.after_write(ctx)

    configured = data.get("configured") if isinstance(data.get("configured"), dict) else {}
    return {
        "projectId": pid,
        "dryRun": dry_run,
        "amount": amount,
        "currency": currency,
        "action": configured.get("action") or action,
        "services": list(configured.get("services") or services or []),
        "enforcementMode": data.get("enforcement_mode"),
        "applyResult": data.get("apply_result"),
        "configured": configured,
        "raw": data,
    }


def delete_project_cap(ctx):
    """POST /api/v1/governance/antigravity/project-caps/delete"""
    body = ctx.body if isinstance(getattr(ctx, "body", None), dict) else {}
    pid = _clean_project_id(body.get("projectId"))

    fw = caps_governance.Forwarder(ctx)
    try:
        data = _fw_call(fw, "DELETE", PROJECT_PATH, project_id=pid)
    except CapsApiError as err:
        raise fw.fail("project_cap_delete", pid, err)

    fw.audit("project_cap_delete", {"result": "success", "target": pid})
    caps_governance.after_write(ctx)
    return {
        "projectId": pid,
        "deleted": bool(data.get("deleted", True)),
        "enforcement": data.get("enforcement"),
        "raw": data,
    }


def lift_project_cap(ctx):
    """POST /api/v1/governance/antigravity/project-caps/lift"""
    body = ctx.body if isinstance(getattr(ctx, "body", None), dict) else {}
    pid = _clean_project_id(body.get("projectId"))
    raw_reason = body.get("reason")
    if raw_reason is not None and not isinstance(raw_reason, str):
        raise ApiError("bad_request", "Field 'reason' must be a string.")
    reason = config.CONTROL_RE.sub("", raw_reason or "").strip()[:300]

    fw = caps_governance.Forwarder(ctx)
    lift_body = {"reason": reason} if reason else {}
    try:
        data = _fw_call(fw, "POST", PROJECT_LIFT_PATH, project_id=pid, body=lift_body)
    except CapsApiError as err:
        raise fw.fail("project_cap_lift", pid, err, {"reason": reason})

    fw.audit("project_cap_lift", {
        "result": "success",
        "target": pid,
        "status": data.get("status") or "lifted",
        "reason": reason,
    })
    caps_governance.after_write(ctx)
    return {
        "projectId": pid,
        "status": data.get("status") or "lifted",
        "state": data.get("state"),
        "message": data.get("message") or "",
        "reason": reason or None,
        "raw": data,
    }


# ---------------------------------------------------------------------------------------------------------------
# Model Control handlers
# ---------------------------------------------------------------------------------------------------------------

def model_control(ctx):
    """GET /api/v1/governance/antigravity/model-control"""
    client = caps_governance._require_client(ctx)  # pylint: disable=protected-access
    fresh = caps_governance._fresh(client)  # pylint: disable=protected-access

    def _iam_disc_safe():
        try:
            return caps_groups._discover_iam_groups_core(ctx, existing_groups=(), fresh=fresh)  # pylint: disable=protected-access
        except Exception:  # pylint: disable=broad-except
            return None

    outcomes = client.run_parallel({
        "models": lambda: client.get_all(MODELS_PATH, {"limit": 500}, max_pages=5, fresh=fresh),
        "model_access": lambda: client.get_all(MODEL_ACCESS_PATH, {"limit": 200}, max_pages=5, fresh=fresh),
        "default_rule": lambda: client.get(DEFAULT_MODEL_RULE_PATH, fresh=fresh),
        "groups": lambda: client.get_all(GROUPS_PATH, {"limit": 500}, max_pages=5, fresh=fresh),
        "violations": lambda: client.get_all(MODEL_VIOLATIONS_PATH, {"limit": 200}, max_pages=2, fresh=fresh),
        "iam_disc": _iam_disc_safe,
    })

    warnings = []

    def _consume(key, path):
        ok, res = outcomes.get(key, (False, None))
        if ok:
            caps_governance._note(ctx, path, res)  # pylint: disable=protected-access
            return res.data if isinstance(res.data, dict) else {}
        if res is not None:
            caps_governance._warn(ctx, path, res)  # pylint: disable=protected-access
            if isinstance(res, CapsApiError):
                warnings.append("%s: %s (HTTP %d)" % (path, res.message, res.status))
            else:
                warnings.append("%s: %s" % (path, type(res).__name__))
        return {}

    models_data = _consume("models", MODELS_PATH)
    access_data = _consume("model_access", MODEL_ACCESS_PATH)
    default_data = _consume("default_rule", DEFAULT_MODEL_RULE_PATH)
    groups_data = _consume("groups", GROUPS_PATH)
    violations_data = _consume("violations", MODEL_VIOLATIONS_PATH)

    models = []
    for m in models_data.get("data") or ():
        if not isinstance(m, dict) or not m.get("id"):
            continue
        lifecycle = m.get("lifecycle") if isinstance(m.get("lifecycle"), dict) else {}
        models.append({
            "id": str(m["id"]),
            "displayName": str(m.get("display_name") or m["id"]),
            "publisher": str(m.get("publisher") or m.get("owned_by") or "unknown"),
            "status": str(lifecycle.get("stage") or m.get("source") or "active"),
        })

    org_policies = []
    for p in access_data.get("data") or ():
        if not isinstance(p, dict):
            continue
        intent = p.get("intent") if isinstance(p.get("intent"), dict) else {}
        org_policies.append({
            "scopeType": str(p.get("scope_type") or ""),
            "scopeId": str(p.get("scope_id") or ""),
            "mode": str(p.get("mode") or "inherit"),
            "allowedModels": _extract_policy_models(p.get("allowed_values")),
            "restrictedModels": _extract_policy_models(p.get("denied_values")),
            "updatedAt": p.get("update_time") or intent.get("updated_at") or None,
        })

    default_rule = _normalize_rule(default_data.get("rule"))

    raw_groups = [g for g in (groups_data.get("data") or ()) if isinstance(g, dict) and g.get("id")]
    # Fetch per-group model rule only for groups that do not already embed `model_rule` from GET /v1/groups.
    missing_rule_gids = [str(g["id"]) for g in raw_groups if "model_rule" not in g]
    fetched_rules = {}
    if missing_rule_gids:
        rule_tasks = {
            gid: (lambda gid=gid: client.get(
                GROUP_MODEL_RULE_PATH.replace("{group_id}", CapsClient.quote(gid)),
                fresh=fresh,
            ))
            for gid in missing_rule_gids
        }
        for gid, (ok, res) in client.run_parallel(rule_tasks).items():
            if ok and isinstance(res.data, dict):
                fetched_rules[gid] = res.data.get("rule")
            elif isinstance(res, CapsApiError) and res.status not in (403, 404):
                caps_governance._warn(ctx, GROUP_MODEL_RULE_PATH, res)  # pylint: disable=protected-access
                warnings.append("%s (%s): %s" % (GROUP_MODEL_RULE_PATH, gid, res.message))

    group_rules = []
    seen_gids = set()
    for g in raw_groups:
        gid = str(g["id"])
        seen_gids.add(gid)
        raw_rule = g.get("model_rule") if "model_rule" in g else fetched_rules.get(gid)
        mcount = g.get("member_count")
        if mcount is None:
            mcount = len(g.get("effective_members") or g.get("members") or ())
        group_rules.append({
            "groupId": gid,
            "groupName": str(g.get("name") or gid),
            "memberCount": to_int(mcount),
            "source": "google_group" if g.get("google_group") else "manual",
            "rule": _normalize_rule(raw_rule),
        })

    # Include inherited GCP IAM / Cloud Identity groups (not yet materialized in /v1/groups)
    # without re-fetching /v1/caps/policy, /v1/caps/users, or /v1/usage/users.
    ok_iam, iam_val = outcomes.get("iam_disc", (False, None))
    disc_in = iam_val if (ok_iam and isinstance(iam_val, dict)) else {"groups": []}
    managed_stub = [
        {"id": str(g["id"]), "name": str(g.get("name") or g["id"]), "googleGroup": g.get("google_group") or None}
        for g in raw_groups
    ]
    try:
        merged_groups, _, _ = caps_groups._merge_inherited_groups(  # pylint: disable=protected-access
            ctx, managed_stub, policy=None, disc=disc_in,
        )
    except Exception:  # pylint: disable=broad-except
        merged_groups = ()
    for mg in merged_groups:
        if not isinstance(mg, dict):
            continue
        gid = str(mg.get("id") or "").strip()
        if not gid or gid in seen_gids:
            continue
        seen_gids.add(gid)
        group_rules.append({
            "groupId": gid,
            "groupName": str(mg.get("name") or gid),
            "memberCount": to_int(mg.get("memberCount") or len(mg.get("members") or ())),
            "source": "google_group" if (mg.get("googleGroup") or mg.get("inherited") or mg.get("source") == "iam_group") else "manual",
            "rule": None,
        })

    violations = []
    for v in violations_data.get("data") or ():
        if not isinstance(v, dict):
            continue
        projects_list = v.get("projects")
        proj = (
            str(projects_list[0])
            if isinstance(projects_list, list) and projects_list
            else str(v.get("project") or "")
        )
        raw_action = str(v.get("action") or "notify").strip().lower()
        violations.append({
            "time": v.get("detected_at") or v.get("timestamp") or None,
            "user": str(v.get("email") or v.get("user") or ""),
            "model": str(v.get("model") or ""),
            "project": proj,
            "action": "block" if raw_action == "block_service" else raw_action,
            "ruleSource": str(v.get("rule_source") or "default"),
        })

    return {
        "models": models,
        "orgPolicies": org_policies,
        "defaultRule": default_rule,
        "groupRules": group_rules,
        "violations": violations,
        "warnings": warnings,
    }


def save_group_model_rule(ctx):
    """POST /api/v1/governance/antigravity/model-rules/group"""
    body = ctx.body if isinstance(getattr(ctx, "body", None), dict) else {}
    gid = _clean_group_id(body.get("groupId"))
    delete = body.get("delete", False)
    if not isinstance(delete, bool):
        raise ApiError("bad_request", "Field 'delete' must be a boolean.")

    fw = caps_governance.Forwarder(ctx)
    if delete:
        try:
            data = _fw_call(fw, "DELETE", GROUP_MODEL_RULE_PATH, group_id=gid, ok_statuses=(404,))
        except CapsApiError as err:
            raise fw.fail("group_model_rule_delete", gid, err)
        fw.audit("group_model_rule_delete", {"result": "success", "target": gid, "existed": data is not None})
        caps_governance.after_write(ctx)
        return {"groupId": gid, "deleted": True, "existed": data is not None, "rule": None}

    payload = _build_model_rule_payload(body, is_default=False)
    try:
        data = _fw_call(fw, "PUT", GROUP_MODEL_RULE_PATH, group_id=gid, body=payload)
    except CapsApiError as err:
        if err.status == 404:
            # Materialize an inherited GCP IAM / Cloud Identity group in Caps API before saving its model rule.
            try:
                inherited_match = next(
                    (
                        mg for mg in (caps_groups.inherited_groups_overlay(ctx, []) or ())
                        if isinstance(mg, dict) and str(mg.get("id") or "").strip() == gid
                    ),
                    None,
                )
            except Exception:  # pylint: disable=broad-except
                inherited_match = None
            if inherited_match:
                create_body = {"id": gid, "name": str(inherited_match.get("name") or gid)}
                if inherited_match.get("googleGroup"):
                    create_body["google_group"] = str(inherited_match["googleGroup"])
                try:
                    _fw_call(fw, "POST", GROUPS_PATH, body=create_body, ok_statuses=(409,))
                    data = _fw_call(fw, "PUT", GROUP_MODEL_RULE_PATH, group_id=gid, body=payload)
                except CapsApiError as retry_err:
                    raise fw.fail("group_model_rule_save", gid, retry_err, {"mode": payload["mode"]})
            else:
                raise fw.fail("group_model_rule_save", gid, err, {"mode": payload["mode"]})
        else:
            raise fw.fail("group_model_rule_save", gid, err, {"mode": payload["mode"]})

    fw.audit("group_model_rule_save", {
        "result": "success",
        "target": gid,
        "mode": payload["mode"],
        "models": len(payload["models"]),
        "onViolation": payload["on_violation"],
    })
    caps_governance.after_write(ctx)
    return {
        "groupId": gid,
        "rule": _normalize_rule(data.get("rule") or payload),
        "raw": data,
    }


def save_default_model_rule(ctx):
    """POST /api/v1/governance/antigravity/model-rules/default"""
    body = ctx.body if isinstance(getattr(ctx, "body", None), dict) else {}
    delete = body.get("delete", False)
    if not isinstance(delete, bool):
        raise ApiError("bad_request", "Field 'delete' must be a boolean.")

    fw = caps_governance.Forwarder(ctx)
    if delete:
        try:
            data = _fw_call(fw, "DELETE", DEFAULT_MODEL_RULE_PATH, ok_statuses=(404,))
        except CapsApiError as err:
            raise fw.fail("default_model_rule_delete", "default", err)
        fw.audit("default_model_rule_delete", {"result": "success", "target": "default", "existed": data is not None})
        caps_governance.after_write(ctx)
        return {"deleted": True, "existed": data is not None, "rule": None}

    payload = _build_model_rule_payload(body, is_default=True)
    try:
        data = _fw_call(fw, "PUT", DEFAULT_MODEL_RULE_PATH, body=payload)
    except CapsApiError as err:
        raise fw.fail("default_model_rule_save", "default", err, {"mode": payload["mode"]})

    fw.audit("default_model_rule_save", {
        "result": "success",
        "target": "default",
        "mode": payload["mode"],
        "models": len(payload["models"]),
        "onViolation": payload["on_violation"],
    })
    caps_governance.after_write(ctx)
    return {
        "rule": _normalize_rule(data.get("rule") or payload),
        "raw": data,
    }


def evaluate_model_rules(ctx):
    """POST /api/v1/governance/antigravity/model-rules/evaluate"""
    body = ctx.body if isinstance(getattr(ctx, "body", None), dict) else {}
    dry_run = body.get("dryRun", body.get("dry_run", False))
    if not isinstance(dry_run, bool):
        raise ApiError("bad_request", "Field 'dryRun' must be a boolean.")

    fw = caps_governance.Forwarder(ctx)
    try:
        data = _fw_call(fw, "POST", MODEL_EVALUATE_PATH, body={"dryRun": dry_run})
    except CapsApiError as err:
        raise fw.fail("model_rules_evaluate", "all", err, {"dryRun": dry_run})

    fw.audit("model_rules_evaluate", {
        "result": "success",
        "target": "all",
        "dryRun": dry_run,
        "evaluated": to_int(data.get("evaluated")),
        "violations": len(data.get("violations") or ()),
        "blocked": len(data.get("blocked") or ()),
    })
    caps_governance.after_write(ctx)
    return {
        "evaluated": to_int(data.get("evaluated")),
        "violations": list(data.get("violations") or ()),
        "blocked": list(data.get("blocked") or ()),
        "deferred": list(data.get("deferred") or ()),
        "dryRun": bool(data.get("dry_run", dry_run)),
        "skipped": data.get("skipped"),
        "raw": data,
    }
