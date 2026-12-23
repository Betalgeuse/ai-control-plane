"""Caps API read adapters: per-user usage, usage facts and the price list, reshaped into the fields the control plane's
pages already read.

Used only when the Caps API client is configured (caps_client.client_for(ctx) is not None); every caller keeps its
local code path otherwise. What changes when it is used:

- Antigravity and Gemini Platform per-user requests, tokens, model rows and costs come from GET /v1/usage/users. The
  uid is recomputed with the control plane's own salt (security.uid_for), Caps field names are renamed
  (input_tokens -> promptTokens, output_tokens -> outputTokens, ...) and the surface id gemini_platform becomes
  agent_platform, the id the pages filter on. Per-user costs are Caps list-price (or contract-price) estimates, marked
  with costBasis.
- Daily series come from GET /v1/usage/facts at hour granularity over the workspace day boundaries (local midnight to
  local midnight) and are re-bucketed into the workspace time zone (Caps buckets are UTC). Facts allow 31 days per
  hourly call: up to 93 days are read in 31-day chunks, longer ranges at day granularity (UTC days, with a warning).
- Failures never fail a page: a warning per Caps path, and the value stays null. A degraded-mode copy (Caps
  unreachable, data at most 1 hour old) is used with a caps_api_stale warning. There is no local fallback.
"""

from __future__ import annotations

import datetime as dt
import logging
import math

from .. import caps_client, identity
from ..caps_client import CapsApiError, CapsClient
from ..security import uid_for
from .base import parse_rfc3339, to_int

LOG = logging.getLogger("controlplane.caps_usage")

USERS_PATH = "/v1/usage/users"
USER_USAGE_PATH = "/v1/usage/users/{email}"
USER_PROJECTS_PATH = "/v1/users/{email}/projects"
USER_GROUPS_PATH = "/v1/users/{email}/groups"
FACTS_PATH = "/v1/usage/facts"
PRICING_PATH = "/v1/pricing"

# Every Caps API operation this module (and services that call it) uses: checked against the Caps OpenAPI document by
# tests/unit/test_caps_contract.py.
ENDPOINTS = (
    ("GET", USERS_PATH),
    ("GET", USER_USAGE_PATH),
    ("GET", USER_PROJECTS_PATH),
    ("GET", USER_GROUPS_PATH),
    ("GET", FACTS_PATH),
    ("GET", PRICING_PATH),
)
# Caps surface id -> the surface id of the control plane's pages (users.js filters on agent_platform).
SURFACES = {"antigravity": "antigravity", "gemini_platform": "agent_platform", "vertex_ai": "agent_platform"}
USERS_PAGE = 1000
USERS_MAX_PAGES = 3          # 3,000 people (the local path lists at most 2,000)
FACTS_PAGE = 1000
FACTS_MAX_PAGES = 20
HOURLY_DAYS = 31             # Caps limit for granularity=hour
HOURLY_MAX_CHUNKS = 3        # up to 93 days in local-time buckets
UTC = dt.timezone.utc


NOT_CONFIGURED_SOURCE = "caps_api"
NOT_CONFIGURED_WARNING = ("Antigravity usage comes from the Caps API, which is not configured: set CAPS_API_BASE_URL "
                          "and the API key secret (CAPS_API_KEY). The other figures on this page are unaffected.")


def source_label(path):
    return "caps_api:%s" % path


def note_timezone(client, caps_tz):
    """Remembers the time zone the Caps API counts usage days in (its /v1/usage answers name it). The Caps API takes
    dates only (no exact instants), so a different workspace time zone shifts day boundaries a little; that is reported
    once, by the health check and the bootstrap (caps_governance.caps_api_status), not as a warning on every page."""
    text = str(caps_tz or "").strip()[:64]
    if text and client is not None:
        try:
            client.caps_timezone = text
        except AttributeError:   # pragma: no cover - a client without instance attributes
            pass


def warn_not_configured(ctx):
    """One caps_api_not_configured warning on a mixed page (Users, Overview, Models) whose Antigravity part needs the
    Caps API; the rest of the page still answers."""
    ctx.warn(NOT_CONFIGURED_SOURCE, "caps_api_not_configured", NOT_CONFIGURED_WARNING)


def _note(ctx, path, reply):
    ctx.add_source(source_label(path))
    if reply.stale:
        minutes = max(1, int(round(reply.age_seconds / 60.0)))
        ctx.warn(source_label(path), "caps_api_stale",
                 "The Caps API is unavailable; showing its last answer from %d minutes ago." % minutes)
    data = reply.data if isinstance(reply.data, dict) else {}
    if data.get("truncated"):
        ctx.warn(source_label(path), "truncated", "The Caps API returned more rows than are read; the list is cut.")
    telemetry = data.get("telemetry") or {}
    degraded = [str(s)[:80] for s in (telemetry.get("degraded_sources") or [])][:5]
    if degraded:
        ctx.warn(source_label(path), "partial_data",
                 "The Caps API could not read some of its log sources: %s." % ", ".join(degraded))
    if telemetry.get("truncated"):
        ctx.warn(source_label(path), "truncated", "The Caps API cut its log read for this window.")
    note_warnings(ctx, path, data)


def _failed(ctx, path, err):
    if isinstance(err, CapsApiError):
        code = "caps_api_unavailable" if err.unavailable else "caps_api_error"
        message = "The Caps API (%s) could not be read: %s" % (path, err.message)
    else:  # pragma: no cover - programming errors are logged, never shown in detail
        LOG.exception("caps adapter error path=%s", path)
        code, message = "internal_error", "The Caps API answer (%s) could not be processed." % path
    ctx.warn(source_label(path), code, message)


def _iso_z(value):
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------------------------------------------
# Per-user usage (GET /v1/usage/users)
# ---------------------------------------------------------------------------------------------------------------

def user_rows(ctx, rng, email=None):
    """{"rows": {email: Caps UserUsage row}, "currency": str|None, "timezone": str|None} for the range (dates in the
    workspace time zone), or None after a warning when the Caps API cannot be read."""
    client = caps_client.client_for(ctx)
    if client is None:
        return None
    params = {"start": rng.start.isoformat(), "end": rng.end.isoformat(), "limit": USERS_PAGE}
    if ctx.selected_project != "all":
        params["project"] = ctx.selected_project
    if email:
        params["email"] = email
    try:
        reply = client.get_all(USERS_PATH, params, max_pages=USERS_MAX_PAGES)
    except CapsApiError as err:
        _failed(ctx, USERS_PATH, err)
        return None
    _note(ctx, USERS_PATH, reply)
    data = reply.data
    caps_tz = ((data.get("range") or {}).get("timezone") or "").strip()
    note_timezone(client, caps_tz)
    rows = {}
    for row in data.get("data") or []:
        if not isinstance(row, dict):
            continue
        mail = str(row.get("email") or "").strip().lower()
        if mail and (email is None or mail == email):
            rows[mail] = row
    return {"rows": rows, "currency": data.get("currency"), "timezone": caps_tz or None,
            "noIdentity": unattributed_usage(data.get("summary"))}


def unattributed_usage(summary):
    """{"requests", "tokens", "cost"} of usage the logs name no caller for (API keys, for example), or None. No
    person or service account cap can stop it, so the pages show it next to the listed callers."""
    s = summary if isinstance(summary, dict) else {}
    out = {"requests": to_int(s.get("unattributed_requests")), "tokens": to_int(s.get("unattributed_tokens")),
           "cost": _num_or_none(s.get("unattributed_estimated_cost"))}
    return out if (out["requests"] or out["tokens"]) else None


def user_detail_row(ctx, rng, email, surface=None):
    """Single-user usage via GET /v1/usage/users/{email} (eliminates 20k-row full scans).
    Falls back cleanly to GET /v1/usage/users?email=... if a legacy Caps API returns 404, and strips `surface`
    on HTTP 400 if a legacy v1.4.12 Caps API rejects the query parameter."""
    client = caps_client.client_for(ctx)
    if client is None or not email:
        return None
    norm = str(email).strip().lower()
    path = USER_USAGE_PATH.replace("{email}", CapsClient.quote(norm))
    params = {"start": rng.start.isoformat(), "end": rng.end.isoformat()}
    if ctx.selected_project != "all":
        params["project"] = ctx.selected_project
    if surface and surface != "all":
        params["surface"] = surface
    try:
        reply = client.get(path, params)
    except CapsApiError as err:
        if err.status == 400 and "surface" in params:
            params.pop("surface", None)
            try:
                reply = client.get(path, params)
            except CapsApiError as err2:
                err = err2
                reply = None
        else:
            reply = None
        if reply is None:
            if err.status == 404:
                fb = user_rows(ctx, rng, email=norm)
                if fb is None:
                    return None
                return {
                    "row": fb["rows"].get(norm) or {},
                    "currentCap": None,
                    "timeseries": None,
                    "currency": fb.get("currency"),
                    "timezone": fb.get("timezone"),
                    "source": "list_fallback",
                }
            _failed(ctx, USER_USAGE_PATH, err)
            return None
    _note(ctx, USER_USAGE_PATH, reply)
    data = reply.data if isinstance(reply.data, dict) else {}
    user_obj = data.get("user") if isinstance(data.get("user"), dict) else {}
    caps_tz = ((data.get("range") or {}).get("timezone") or "").strip()
    note_timezone(client, caps_tz)
    currency = user_obj.get("currency") or data.get("currency")
    return {
        "row": user_obj,
        "currentCap": data.get("current_cap") if isinstance(data.get("current_cap"), dict) else None,
        "timeseries": data.get("timeseries") if isinstance(data.get("timeseries"), list) else None,
        "currency": currency,
        "timezone": caps_tz or None,
        "source": "single_user",
    }


def _normalize_project_cap_entry(raw_cap):
    if not isinstance(raw_cap, dict):
        return None
    limit_raw = raw_cap.get("limit") if isinstance(raw_cap.get("limit"), dict) else None
    limit = None
    if limit_raw is not None:
        limit = {
            "costCap": _num_or_none(limit_raw.get("cost_cap")),
            "tokenCap": to_int(limit_raw.get("token_cap")) if limit_raw.get("token_cap") is not None else None,
            "requestCap": to_int(limit_raw.get("request_cap")) if limit_raw.get("request_cap") is not None else None,
            "currency": limit_raw.get("currency"),
            "source": limit_raw.get("source"),
        }
    return {
        "status": raw_cap.get("status") or "active",
        "overCap": bool(raw_cap.get("over_cap")),
        "overCapReasons": [str(r) for r in (raw_cap.get("over_cap_reasons") or ()) if isinstance(r, str)],
        "utilizationPct": _num_or_none(raw_cap.get("utilization_pct")),
        "enforcementStatus": raw_cap.get("enforcement_status") or "none",
        "blockedServices": [str(s) for s in (raw_cap.get("blocked_services") or ()) if isinstance(s, str)],
        "limit": limit,
    }


def user_projects(ctx, rng, email, price_map=None):
    """Per-project breakdown for one user via GET /v1/users/{email}/projects.
    Returns None silently on HTTP 404/403 (legacy Caps API v1.4.12 or unsupported) so callers fall back cleanly."""
    client = caps_client.client_for(ctx)
    if client is None or not email:
        return None
    norm = str(email).strip().lower()
    path = USER_PROJECTS_PATH.replace("{email}", CapsClient.quote(norm))
    params = {"start": rng.start.isoformat(), "end": rng.end.isoformat()}
    selected = ctx.selected_project if ctx.selected_project != "all" else None
    if selected:
        params["project"] = selected
    try:
        reply = client.get(path, params)
    except CapsApiError as err:
        if err.status == 400 and "project" in params:
            params.pop("project", None)
            try:
                reply = client.get(path, params)
            except CapsApiError:
                return None
        else:
            return None
    _note(ctx, USER_PROJECTS_PATH, reply)
    data = reply.data if isinstance(reply.data, dict) else {}
    currency = data.get("currency")
    entries = []
    for item in data.get("data") or ():
        if not isinstance(item, dict):
            continue
        pid = str(item.get("project") or "").strip()
        if not pid:
            continue
        if selected and pid != selected:
            continue
        raw_models = [m for m in (item.get("models") or ()) if isinstance(m, dict)]
        item_qb = normalize_caps_quota_breakdown(item.get("quota_breakdown"), model_rows=usage_bases(raw_models))
        if item_qb is None and raw_models:
            # Legacy v1.4.12 fallback: derive quota breakdown from model traffic buckets if present.
            m_entries = model_entries({"by_model": raw_models}, (), currency, price_map=price_map)
            if m_entries:
                item_qb = summarize_quota(m_entries, fallback_cost=_num_or_none(item.get("estimated_cost")))
        cap = _normalize_project_cap_entry(item.get("cap"))
        entries.append({
            "project": pid,
            "managed": item.get("managed"),
            "used": bool(item.get("used")),
            "requests": to_int(item.get("requests")),
            "tokens": to_int(item.get("total_tokens")),
            "estimatedCost": _num_or_none(item.get("estimated_cost")),
            "quotaBreakdown": item_qb,
            "models": raw_models,
            **sum_metering(metering(m) for m in raw_models),
            "cap": cap,
            "limit": cap.get("limit") if cap else None,
            "status": (cap or {}).get("status") or "active",
            "overCap": bool((cap or {}).get("overCap")),
            "overCapReasons": list((cap or {}).get("overCapReasons") or []),
            "utilizationPct": (cap or {}).get("utilizationPct"),
            "enforcementStatus": (cap or {}).get("enforcementStatus") or "none",
            "blockedServices": list((cap or {}).get("blockedServices") or []),
        })
    top_qb = normalize_caps_quota_breakdown(data.get("quota_breakdown"), model_rows=usage_bases(
        m for item in data.get("data") or () if isinstance(item, dict) for m in item.get("models") or ()))
    if top_qb is None:
        item_qbs = [e["quotaBreakdown"] for e in entries if isinstance(e.get("quotaBreakdown"), dict)]
        if item_qbs:
            top_qb = merge_quota_breakdowns(item_qbs)
    return {
        "multiProject": bool(data.get("multi_project")) or len(entries) > 1,
        "currency": currency,
        "quotaBreakdown": top_qb,
        "projects": entries,
    }


def user_groups(ctx, email):
    """Group membership and policy source metadata for one user via GET /v1/users/{email}/groups.
    Returns None silently on HTTP 404/403 or upstream errors (legacy v1.4.12 compatibility)."""
    client = caps_client.client_for(ctx)
    if client is None or not email:
        return None
    norm = str(email).strip().lower()
    path = USER_GROUPS_PATH.replace("{email}", CapsClient.quote(norm))
    try:
        reply = client.get(path)
    except CapsApiError:
        return None
    _note(ctx, USER_GROUPS_PATH, reply)
    data = reply.data if isinstance(reply.data, dict) else {}
    groups = []
    for item in data.get("groups") or ():
        if isinstance(item, dict) and item.get("id"):
            cap_rule = item.get("cap_rule") if isinstance(item.get("cap_rule"), dict) else None
            groups.append({
                "id": str(item["id"]),
                "name": str(item.get("name") or item["id"]),
                "priority": to_int(item.get("priority")) if item.get("priority") is not None else 100,
                "hasRule": bool(cap_rule) or bool(item.get("has_rule")),
                "ruleType": (cap_rule or {}).get("type") or item.get("rule_type"),
                "pool": (cap_rule or {}).get("pool") or item.get("pool"),
                "blocked": bool(item.get("block") or item.get("blocked") or (cap_rule or {}).get("type") == "block"),
            })
        elif isinstance(item, str) and item.strip():
            gid = item.strip()
            groups.append({"id": gid, "name": gid, "priority": 100, "hasRule": False,
                           "ruleType": None, "pool": None, "blocked": False})
    groups.sort(key=lambda g: (g.get("priority", 100), g["id"]))
    eff_src = data.get("effective_source")
    if eff_src not in ("user", "group", "policy"):
        eff_src = None
    cmp_def = data.get("compared_to_default")
    if cmp_def not in ("raised", "lowered", "same", "exempt", "blocked", "mixed"):
        cmp_def = None
    return {
        "groups": groups,
        "excludedFrom": [str(g) for g in (data.get("excluded_from") or ()) if isinstance(g, str) and g],
        "sharedPools": [str(g) for g in (data.get("shared_pools") or ()) if isinstance(g, str) and g],
        "effectiveCapRuleSource": data.get("effective_cap_rule_source"),
        "effectiveBlockSource": data.get("effective_block_source"),
        "effectiveSource": eff_src,
        "matchedGroupId": data.get("matched_group_id"),
        "matchedGroupName": data.get("matched_group_name"),
        "matchedGroupPriority": to_int(data.get("matched_group_priority")) if data.get("matched_group_priority") is not None else None,
        "comparedToDefault": cmp_def,
    }


def surface_counts(row, surface):
    """{"requests", "tokens", "promptTokens", "outputTokens", "cachedTokens"} of one Caps surface in a user row."""
    by_surface = (row or {}).get("by_surface") or {}
    rec = by_surface.get(surface) or {}
    if surface == "gemini_platform" and not rec:
        rec = by_surface.get("vertex_ai") or {}
    return {"requests": to_int(rec.get("requests")), "tokens": to_int(rec.get("total_tokens")),
            "promptTokens": to_int(rec.get("input_tokens")), "outputTokens": to_int(rec.get("output_tokens")),
            "cachedTokens": to_int(rec.get("cached_tokens"))}


def last_active(row):
    return parse_rfc3339((row or {}).get("last_active"))


def metering(rec):
    """{"failedRequests", "providerMetering"} of a Caps usage row, model row or fact. failedRequests: calls that failed;
    they are in no request, token or cost figure. providerMetering: the calls whose consumed quota (WTU) and cost
    Google wrote in the usage log. None: the Caps API does not report it (older version), which is not zero."""
    rec = rec if isinstance(rec, dict) else {}
    failed, raw = _num_or_none(rec.get("failed_requests")), rec.get("provider_metering")
    return {"failedRequests": max(0, int(failed)) if failed is not None else None,
            "providerMetering": {"requests": to_int(raw.get("requests")), "tokens": to_int(raw.get("total_tokens")),
                                 "wtu": to_int(raw.get("wtu")),
                                 "costUsd": round(max(0.0, _num_or_none(raw.get("cost_usd")) or 0.0), 6)}
            if isinstance(raw, dict) else None}


def sum_metering(rows):
    """The metering() fields of several rows added up; None where no row has a value."""
    rows = [r for r in rows or () if isinstance(r, dict)]
    failed = [r["failedRequests"] for r in rows if r.get("failedRequests") is not None]
    parts = [r["providerMetering"] for r in rows if isinstance(r.get("providerMetering"), dict)]
    return {"failedRequests": sum(failed) if failed else None,
            "providerMetering": {k: round(sum(p[k] for p in parts), 6) for k in ("requests", "tokens", "wtu", "costUsd")}
            if parts else None}


def note_warnings(ctx, path, data):
    """Forwards structured warnings reported by the Caps API (sanitized) into ctx.warnings."""
    for item in (data.get("warnings") if isinstance(data, dict) else None) or ():
        if isinstance(item, dict):
            code = str(item.get("code") or "").strip()[:64]
            if not code:
                continue
            msg = caps_client.sanitize_message(item.get("message") or code)
            ctx.warn(source_label(path), code, msg)


def cost_basis(caps_basis):
    """costBasis shown next to a per-user cost: Caps prices log tokens at list price unless a contract price
    (override) or the seat-included quota applies; it never reads the billing export."""
    if caps_basis == "override":
        return "contract_price"
    if caps_basis == "included_quota":
        return "included_quota"
    if caps_basis in ("mixed", "server_reported"):   # server_reported: Google wrote the cost in the usage log
        return caps_basis
    if caps_basis in ("unpriced", "not_token_priced", "no_tokens"):
        return "unpriced"
    return "list_price"


def usage_bases(raw_rows):
    """[{"costBasis"}] of the raw Caps model rows that have priced usage: the model_rows of
    normalize_caps_quota_breakdown when only the raw rows are at hand. Rows of failed calls alone say nothing."""
    return [{"costBasis": cost_basis(r["cost_basis"])} for r in raw_rows or ()
            if isinstance(r, dict) and r.get("cost_basis") and (to_int(r.get("requests")) or to_int(r.get("total_tokens")))
            and _num_or_none(r.get("estimated_cost")) is not None]


def _num_or_none(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        f = float(value)
        return f if math.isfinite(f) else None
    return None


def price_index(pricing_payload):
    """Normalized model price map {key: {input, output, cached, cache_write, source}} from a Caps GET /v1/pricing
    payload (unit prices per 1M tokens in the Caps currency). Used to estimate the list-price equivalent value saved by
    seat-included quota calls (REGULAR_QUOTA) without fabricating prices for models missing from the catalog."""
    if not isinstance(pricing_payload, dict):
        return {}
    from . import models as models_service
    index = {}
    for item in pricing_payload.get("data") or ():
        if not isinstance(item, dict):
            continue
        inp = _num_or_none(item.get("input"))
        out = _num_or_none(item.get("output"))
        if inp is None or out is None:
            continue
        entry = {
            "input": inp,
            "output": out,
            "cached": _num_or_none(item.get("cached")),
            "cache_write": _num_or_none(item.get("cache_write")),
            "source": item.get("source") or "official_sku",
        }
        names = [item.get("model"), item.get("model_key")] + list(item.get("model_ids") or ())
        for raw in names:
            text = str(raw or "").strip().lower()
            if not text:
                continue
            index.setdefault(text, entry)
            norm = models_service.normalize_model_id(text)
            if norm:
                index.setdefault(norm, entry)
    return index


def price_map(ctx):
    """Normalized Caps price index from GET /v1/pricing (cached by CapsClient), or {} when unavailable."""
    client = caps_client.client_for(ctx)
    if client is None:
        return {}
    try:
        reply = client.get(PRICING_PATH)
    except CapsApiError:
        return {}
    return price_index(reply.data if isinstance(reply.data, dict) else {})


def estimate_traffic_value(model, bucket, price_map):
    """List-price equivalent value (in Caps currency) of a TrafficUsage bucket using the Caps price index, or None when
    no unit price exists for `model`."""
    if not price_map or not isinstance(bucket, dict):
        return None
    from . import models as models_service
    raw = str(model or "").strip().lower()
    price = price_map.get(raw) or price_map.get(models_service.normalize_model_id(raw))
    if not price:
        return None
    inp = to_int(bucket.get("input_tokens"))
    out = to_int(bucket.get("output_tokens"))
    cached = to_int(bucket.get("cached_tokens"))
    cwrite = to_int(bucket.get("cache_write_tokens"))
    uncached = max(0, inp - cached - cwrite)
    cached_rate = price["cached"] if price.get("cached") is not None else price["input"]
    cwrite_rate = price["cache_write"] if price.get("cache_write") is not None else price["input"]
    total = (uncached * price["input"] + cached * cached_rate + cwrite * cwrite_rate + out * price["output"]) / 1e6
    return round(total, 6)


def _extract_quota_split(m, price_map):
    """Splits a Caps UserUsage.by_model row into seat-included quota (included_quota / REGULAR_QUOTA) vs billable
    overage / on-demand counters and estimates the list-price value for both buckets."""
    by_traffic = m.get("by_traffic") if isinstance(m.get("by_traffic"), dict) else {}
    raw_basis = str(m.get("cost_basis") or "").strip().lower()
    total_reqs = to_int(m.get("requests"))
    total_in = to_int(m.get("input_tokens"))
    total_out = to_int(m.get("output_tokens"))
    total_cached = to_int(m.get("cached_tokens"))
    total_toks = to_int(m.get("total_tokens"))
    inc_bucket = by_traffic.get("included_quota") if isinstance(by_traffic.get("included_quota"), dict) else None
    if inc_bucket is None and raw_basis == "included_quota":
        inc_bucket = {
            "requests": total_reqs,
            "input_tokens": total_in,
            "output_tokens": total_out,
            "cached_tokens": total_cached,
            "cache_write_tokens": to_int(m.get("cache_write_tokens")),
            "total_tokens": total_toks,
        }
    inc_reqs = to_int((inc_bucket or {}).get("requests"))
    inc_in = to_int((inc_bucket or {}).get("input_tokens"))
    inc_out = to_int((inc_bucket or {}).get("output_tokens"))
    inc_cached = to_int((inc_bucket or {}).get("cached_tokens"))
    inc_toks = to_int((inc_bucket or {}).get("total_tokens"))
    if inc_bucket is not None and inc_toks == 0:
        inc_toks = inc_in + inc_out
    other_buckets = [v for k, v in by_traffic.items() if k != "included_quota" and isinstance(v, dict)]
    if other_buckets:
        ov_reqs = sum(to_int(b.get("requests")) for b in other_buckets)
        ov_in = sum(to_int(b.get("input_tokens")) for b in other_buckets)
        ov_out = sum(to_int(b.get("output_tokens")) for b in other_buckets)
        ov_cached = sum(to_int(b.get("cached_tokens")) for b in other_buckets)
        ov_toks = sum(to_int(b.get("total_tokens")) or (to_int(b.get("input_tokens")) + to_int(b.get("output_tokens")))
                      for b in other_buckets)
    elif inc_bucket is not None and (raw_basis == "included_quota" or total_toks <= inc_toks):
        # Only included_quota traffic exists; any remaining requests have 0 tokens (e.g. failed/cancelled calls).
        ov_reqs = 0
        ov_in = ov_out = ov_cached = 0
        ov_toks = max(0, total_toks - inc_toks)
    else:
        ov_reqs = max(0, total_reqs - inc_reqs)
        ov_in = max(0, total_in - inc_in)
        ov_out = max(0, total_out - inc_out)
        ov_cached = max(0, total_cached - inc_cached)
        ov_toks = max(0, total_toks - inc_toks)
    inc_val = None
    if inc_toks > 0:
        inc_val = estimate_traffic_value(m.get("model"), inc_bucket, price_map) if price_map else None
    elif inc_reqs == 0:
        inc_val = 0.0
    ov_val = None
    if ov_toks > 0 and price_map:
        if other_buckets:
            vals = [estimate_traffic_value(m.get("model"), b, price_map) for b in other_buckets]
            if all(v is not None for v in vals):
                ov_val = round(sum(vals), 6)
        else:
            ov_val = estimate_traffic_value(
                m.get("model"),
                {"input_tokens": ov_in, "output_tokens": ov_out, "cached_tokens": ov_cached, "cache_write_tokens": 0},
                price_map,
            )
    elif ov_toks == 0:
        ov_val = 0.0
    return {
        "includedRequests": inc_reqs,
        "includedInputTokens": inc_in,
        "includedOutputTokens": inc_out,
        "includedCachedTokens": inc_cached,
        "includedTokens": inc_toks,
        "includedListValue": inc_val,
        "overageRequests": ov_reqs,
        "overageInputTokens": ov_in,
        "overageOutputTokens": ov_out,
        "overageCachedTokens": ov_cached,
        "overageTokens": ov_toks,
        "overageListValue": ov_val,
    }


def _model_sort_key(row):
    return (-(row["cost"] if row.get("cost") is not None else -1.0),
            -(row.get("tokens") or 0), -(row.get("requests") or 0),
            row.get("email") or "", row.get("model") or "")


def model_entries(row, prefixes, currency, email=None, price_map=None, exclude_included_quota=None):
    """The Antigravity and Gemini Platform model rows of one Caps user row, in the users page row shape (the shape of
    users._agy_model_entries / _ap_model_entries), cost-sorted, with costShare, costBasis and included_quota vs overage
    breakdown."""
    from . import credit_ledger
    row = row if isinstance(row, dict) else {}
    if exclude_included_quota is None and isinstance(row.get("quota_breakdown"), dict):
        if isinstance(row["quota_breakdown"].get("exclude_included_quota"), bool):
            exclude_included_quota = row["quota_breakdown"]["exclude_included_quota"]
    out = []
    for m in row.get("by_model") or []:
        if not isinstance(m, dict):
            continue
        surface = SURFACES.get(str(m.get("surface") or "antigravity"))
        model = str(m.get("model") or "").strip()
        if surface is None or not model:
            continue
        prompt = to_int(m.get("input_tokens"))
        output = to_int(m.get("output_tokens"))
        tokens = to_int(m.get("total_tokens"))
        cost = m.get("estimated_cost")
        cost = round(float(cost), 6) if isinstance(cost, (int, float)) and not isinstance(cost, bool) else None
        qsplit = _extract_quota_split(m, price_map)
        raw_basis = str(m.get("cost_basis") or "").strip().lower()
        if exclude_included_quota is True:
            waived = True
        elif exclude_included_quota is False:
            waived = False
        else:
            waived = (raw_basis in ("included_quota", "mixed")) or (
                qsplit["includedTokens"] > 0 and qsplit["overageTokens"] == 0 and cost == 0.0
            )
        if waived and qsplit["includedTokens"] > 0 and qsplit["overageTokens"] > 0:
            basis = "mixed"
        elif waived and qsplit["includedTokens"] > 0 and qsplit["overageTokens"] == 0:
            basis = "included_quota"
        elif not tokens and not to_int(m.get("requests")) and not cost:
            basis = None    # failed calls only: nothing was priced, so it must not make a person's total "mixed"
        elif cost is not None:
            basis = cost_basis(m.get("cost_basis"))
        else:
            basis = "unpriced" if tokens > 0 else None

        inc_list = qsplit["includedListValue"]
        ov_list = qsplit["overageListValue"]
        if waived:
            inc_billed = 0.0
            inc_waived = inc_list if inc_list is not None else 0.0
            ov_cost = cost
        else:
            inc_waived = 0.0
            if qsplit["includedTokens"] > 0:
                if qsplit["overageTokens"] == 0:
                    inc_billed = cost
                    if inc_list is None and cost is not None:
                        inc_list = cost
                    ov_cost = 0.0
                elif inc_list is not None and cost is not None:
                    inc_billed = round(min(cost, inc_list), 6)
                    ov_cost = round(max(0.0, cost - inc_billed), 6)
                elif ov_list is not None and cost is not None:
                    ov_cost = round(min(cost, ov_list), 6)
                    inc_billed = round(max(0.0, cost - ov_cost), 6)
                else:
                    inc_billed = inc_list
                    ov_cost = ov_list
            else:
                inc_billed = 0.0
                ov_cost = cost

        entry = {"model": model, "surface": surface, "requests": to_int(m.get("requests")),
                 "tokens": tokens, "promptTokens": prompt, "candidateTokens": output,
                 "cachedTokens": to_int(m.get("cached_tokens")), "outputTokens": output,
                 "cost": cost, "overageCost": ov_cost, "costPartial": bool(m.get("cost_partial")),
                 "currency": currency if cost is not None else None,
                 "credit": credit_ledger.credit_eligible(model, prefixes) if surface == "antigravity" else None,
                 "lastUsed": None, "costBasis": basis,
                 "quotaWaived": waived,
                 "includedRequests": qsplit["includedRequests"],
                 "includedInputTokens": qsplit["includedInputTokens"],
                 "includedOutputTokens": qsplit["includedOutputTokens"],
                 "includedCachedTokens": qsplit["includedCachedTokens"],
                 "includedTokens": qsplit["includedTokens"],
                 "includedListValue": inc_list,
                 "includedBilledCost": inc_billed,
                 "includedWaivedCost": inc_waived,
                 "overageRequests": qsplit["overageRequests"],
                 "overageInputTokens": qsplit["overageInputTokens"],
                 "overageOutputTokens": qsplit["overageOutputTokens"],
                 "overageCachedTokens": qsplit["overageCachedTokens"],
                 "overageTokens": qsplit["overageTokens"],
                 "overageListValue": ov_list, **metering(m)}
        if email is not None:
            entry["uid"] = uid_for(email)
            entry["email"] = email
        out.append(entry)
    total = sum(r["cost"] for r in out if r["cost"] is not None)
    for r in out:
        r["costShare"] = round(r["cost"] / total, 4) if (r["cost"] is not None and total > 0) else None
    out.sort(key=_model_sort_key)
    return out


def _build_quota_breakdown(mode, excl, inc, ov, basis, inc_partial=False):
    inc_list = inc.get("listValue")
    inc_billed = inc.get("billedCost")
    inc_waived = inc.get("waivedCost")
    ov_list = ov.get("listValue")
    ov_billed = ov.get("billedCost")
    has_inc = inc["tokens"] > 0 or inc["requests"] > 0
    has_ov = ov["tokens"] > 0 or ov["requests"] > 0 or (isinstance(ov_billed, (int, float)) and ov_billed > 0)
    if inc_list is not None and ov_list is not None:
        tot_list = round(inc_list + ov_list, 6)
    elif inc_list is not None and not has_ov:
        tot_list = round(inc_list, 6)
    elif ov_list is not None and not has_inc:
        tot_list = round(ov_list, 6)
    else:
        tot_list = None
    if inc_billed is not None and ov_billed is not None:
        tot_billed = round(inc_billed + ov_billed, 6)
    elif inc_billed is not None and not has_ov:
        tot_billed = round(inc_billed, 6)
    elif ov_billed is not None and not has_inc:
        tot_billed = round(ov_billed, 6)
    else:
        tot_billed = None
    return {
        "mode": mode,
        "excludeIncludedQuota": bool(excl),
        "includedRequests": inc["requests"],
        "includedTokens": inc["tokens"],
        "includedListValue": inc_list,
        "includedListPartial": bool(inc_partial),
        "includedBilledCost": inc_billed,
        "includedWaivedCost": round(float(inc_waived), 6) if isinstance(inc_waived, (int, float)) else 0.0,
        "overageRequests": ov["requests"],
        "overageTokens": ov["tokens"],
        "overageCost": ov_billed,
        "totalListValue": tot_list,
        "totalBilledCost": tot_billed,
        "hasIncluded": has_inc,
        "hasOverage": has_ov,
        "costBasis": basis,
        "included": {
            "requests": inc["requests"],
            "inputTokens": inc["inputTokens"],
            "outputTokens": inc["outputTokens"],
            "cachedTokens": inc["cachedTokens"],
            "tokens": inc["tokens"],
            "listValue": inc_list,
            "billedCost": inc_billed,
            "waivedCost": round(float(inc_waived), 6) if isinstance(inc_waived, (int, float)) else 0.0,
        },
        "overage": {
            "requests": ov["requests"],
            "inputTokens": ov["inputTokens"],
            "outputTokens": ov["outputTokens"],
            "cachedTokens": ov["cachedTokens"],
            "tokens": ov["tokens"],
            "listValue": ov_list,
            "billedCost": ov_billed,
        },
    }


def normalize_caps_quota_breakdown(caps_qb, model_rows=None):
    """Converts Caps API v1.5.0 `quota_breakdown` dict into the unified ACP camelCase `quotaBreakdown` shape."""
    if not isinstance(caps_qb, dict):
        return None
    inc_raw = caps_qb.get("included_quota")
    ov_raw = caps_qb.get("overage")
    if not isinstance(inc_raw, dict) and not isinstance(ov_raw, dict):
        return None
    inc_raw = inc_raw if isinstance(inc_raw, dict) else {}
    ov_raw = ov_raw if isinstance(ov_raw, dict) else {}
    excl = bool(caps_qb.get("exclude_included_quota")) if isinstance(caps_qb.get("exclude_included_quota"), bool) else (
        str(caps_qb.get("mode") or "") == "overage_only"
    )
    mode = str(caps_qb.get("mode") or ("overage_only" if excl else "bill_all"))
    if mode not in ("bill_all", "overage_only"):
        mode = "overage_only" if excl else "bill_all"

    inc_toks = to_int(inc_raw.get("total_tokens"))
    inc_reqs = to_int(inc_raw.get("requests"))
    inc_list = _num_or_none(inc_raw.get("list_cost"))
    inc_billed = _num_or_none(inc_raw.get("billed_cost"))
    inc_waived = _num_or_none(inc_raw.get("waived_cost"))
    if inc_waived is None:
        inc_waived = (inc_list if (excl and inc_list is not None) else 0.0)
    inc_partial = bool(inc_toks > 0 and inc_list is None)

    ov_toks = to_int(ov_raw.get("total_tokens"))
    ov_reqs = to_int(ov_raw.get("requests"))
    ov_list = _num_or_none(ov_raw.get("list_cost"))
    ov_billed = _num_or_none(ov_raw.get("billed_cost"))

    inc = {
        "requests": inc_reqs,
        "inputTokens": to_int(inc_raw.get("input_tokens")),
        "outputTokens": to_int(inc_raw.get("output_tokens")),
        "cachedTokens": to_int(inc_raw.get("cached_tokens")),
        "tokens": inc_toks,
        "listValue": round(inc_list, 6) if inc_list is not None else (0.0 if inc_toks == 0 else None),
        "billedCost": round(inc_billed, 6) if inc_billed is not None else (0.0 if (excl or inc_toks == 0) else None),
        "waivedCost": round(inc_waived, 6),
    }
    ov = {
        "requests": ov_reqs,
        "inputTokens": to_int(ov_raw.get("input_tokens")),
        "outputTokens": to_int(ov_raw.get("output_tokens")),
        "cachedTokens": to_int(ov_raw.get("cached_tokens")),
        "tokens": ov_toks,
        "listValue": round(ov_list, 6) if ov_list is not None else (0.0 if ov_toks == 0 else None),
        "billedCost": round(ov_billed, 6) if ov_billed is not None else (0.0 if ov_toks == 0 else None),
    }
    rows = [r for r in (model_rows or ()) if isinstance(r, dict)]
    bases = {r.get("costBasis") for r in rows if r.get("costBasis")}
    has_inc = inc["tokens"] > 0 or inc["requests"] > 0
    has_ov = ov["tokens"] > 0 or ov["requests"] > 0 or (isinstance(ov["billedCost"], (int, float)) and ov["billedCost"] > 0)
    if rows and not (bases or has_inc or has_ov):
        basis = None    # only failed calls: nothing was priced
    elif excl:
        if has_inc and has_ov:
            basis = "mixed"
        elif has_inc:
            basis = "included_quota"
        elif len(bases) == 1:
            basis = next(iter(bases))
        elif bases:
            basis = "mixed"
        else:
            basis = "list_price"
    else:
        non_inc = {b for b in bases if b != "included_quota"}
        if len(non_inc) == 1:
            basis = next(iter(non_inc))
        elif non_inc:
            basis = "mixed"
        else:
            basis = "list_price"
    return _build_quota_breakdown(mode, excl, inc, ov, basis, inc_partial=inc_partial)


def summarize_quota(model_rows, fallback_cost=None, caps_qb=None, exclude_included_quota=None):
    """Aggregates regular (included_quota) vs billable overage metrics across model_entries rows, preferring
    Caps API v1.5.0 `quota_breakdown` when present and falling back cleanly to `by_traffic` + `price_map` on legacy
    Caps API v1.4.12."""
    if isinstance(caps_qb, dict):
        normalized = normalize_caps_quota_breakdown(caps_qb, model_rows=model_rows)
        if normalized is not None:
            return normalized
    rows = [r for r in (model_rows or ()) if isinstance(r, dict)]
    inc_reqs = sum(to_int(r.get("includedRequests")) for r in rows)
    inc_in = sum(to_int(r.get("includedInputTokens")) for r in rows)
    inc_out = sum(to_int(r.get("includedOutputTokens")) for r in rows)
    inc_cached = sum(to_int(r.get("includedCachedTokens")) for r in rows)
    inc_toks = sum(to_int(r.get("includedTokens")) for r in rows)
    ov_reqs = sum(to_int(r.get("overageRequests")) for r in rows)
    ov_in = sum(to_int(r.get("overageInputTokens")) for r in rows)
    ov_out = sum(to_int(r.get("overageOutputTokens")) for r in rows)
    ov_cached = sum(to_int(r.get("overageCachedTokens")) for r in rows)
    ov_toks = sum(to_int(r.get("overageTokens")) for r in rows)

    if exclude_included_quota is not None:
        excl = bool(exclude_included_quota)
    else:
        waived_flags = [r.get("quotaWaived") for r in rows if isinstance(r.get("quotaWaived"), bool)]
        if waived_flags:
            excl = any(waived_flags)
        else:
            excl = any(r.get("costBasis") in ("included_quota", "mixed") for r in rows)
    mode = "overage_only" if excl else "bill_all"

    inc_vals = [r.get("includedListValue") for r in rows if to_int(r.get("includedTokens")) > 0]
    inc_known = [v for v in inc_vals if isinstance(v, (int, float)) and not isinstance(v, bool)]
    if inc_toks == 0:
        inc_list_value = 0.0
        inc_list_partial = False
    elif inc_known:
        inc_list_value = round(sum(inc_known), 6)
        inc_list_partial = len(inc_known) < len(inc_vals)
    else:
        inc_list_value = None
        inc_list_partial = True

    ov_costs = [r.get("overageCost") for r in rows if to_int(r.get("overageTokens")) > 0
                and isinstance(r.get("overageCost"), (int, float))
                and not isinstance(r.get("overageCost"), bool)]
    priced_all = [r.get("cost") for r in rows if isinstance(r.get("cost"), (int, float))
                  and not isinstance(r.get("cost"), bool)]
    if excl:
        inc_billed = 0.0
        inc_waived = inc_list_value if inc_list_value is not None else 0.0
        if priced_all:
            ov_cost = round(sum(priced_all), 6)
        elif isinstance(fallback_cost, (int, float)) and not isinstance(fallback_cost, bool):
            ov_cost = round(float(fallback_cost), 6)
        elif not rows:
            ov_cost = 0.0
        else:
            ov_cost = None
        ov_list_value = ov_cost
    else:
        inc_waived = 0.0
        inc_billed_vals = [r.get("includedBilledCost") for r in rows if to_int(r.get("includedTokens")) > 0]
        inc_billed_known = [v for v in inc_billed_vals if isinstance(v, (int, float)) and not isinstance(v, bool)]
        if inc_toks == 0:
            inc_billed = 0.0
        elif inc_billed_known:
            inc_billed = round(sum(inc_billed_known), 6)
        else:
            inc_billed = inc_list_value
        if ov_toks == 0:
            ov_cost = 0.0
        elif ov_costs:
            ov_cost = round(sum(ov_costs), 6)
        elif priced_all and inc_billed is not None:
            ov_cost = round(max(0.0, sum(priced_all) - inc_billed), 6)
        elif isinstance(fallback_cost, (int, float)) and not isinstance(fallback_cost, bool) and inc_billed is not None:
            ov_cost = round(max(0.0, float(fallback_cost) - inc_billed), 6)
        else:
            ov_cost = None
        ov_list_vals = [r.get("overageListValue") for r in rows if to_int(r.get("overageTokens")) > 0]
        ov_list_known = [v for v in ov_list_vals if isinstance(v, (int, float)) and not isinstance(v, bool)]
        ov_list_value = 0.0 if ov_toks == 0 else (round(sum(ov_list_known), 6) if ov_list_known else ov_cost)

    has_inc = inc_toks > 0 or inc_reqs > 0
    has_ov = ov_toks > 0 or ov_reqs > 0 or (isinstance(ov_cost, (int, float)) and ov_cost > 0)
    bases = {r.get("costBasis") for r in rows if r.get("costBasis")}
    if rows and not (bases or has_inc or has_ov):
        basis = None    # only failed calls: nothing was priced
    elif excl:
        if has_inc and has_ov:
            basis = "mixed"
        elif has_inc:
            basis = "included_quota"
        elif len(bases) == 1:
            basis = next(iter(bases))
        elif bases:
            basis = "mixed"
        else:
            basis = "list_price"
    else:
        non_inc = {b for b in bases if b != "included_quota"}
        if len(non_inc) == 1:
            basis = next(iter(non_inc))
        elif non_inc:
            basis = "mixed"
        else:
            basis = "list_price"
    inc = {"requests": inc_reqs, "inputTokens": inc_in, "outputTokens": inc_out, "cachedTokens": inc_cached,
           "tokens": inc_toks, "listValue": inc_list_value, "billedCost": inc_billed, "waivedCost": inc_waived}
    ov = {"requests": ov_reqs, "inputTokens": ov_in, "outputTokens": ov_out, "cachedTokens": ov_cached,
          "tokens": ov_toks, "listValue": ov_list_value, "billedCost": ov_cost}
    return _build_quota_breakdown(mode, excl, inc, ov, basis, inc_partial=inc_list_partial)


def merge_quota_breakdowns(items, exclude_included_quota=None):
    """Sums multiple normalized ACP quotaBreakdown dicts into a single totals quotaBreakdown."""
    valid = [q for q in (items or ()) if isinstance(q, dict)]
    if not valid:
        excl = bool(exclude_included_quota) if exclude_included_quota is not None else False
        return _build_quota_breakdown(
            "overage_only" if excl else "bill_all", excl,
            {"requests": 0, "inputTokens": 0, "outputTokens": 0, "cachedTokens": 0, "tokens": 0,
             "listValue": 0.0, "billedCost": 0.0, "waivedCost": 0.0},
            {"requests": 0, "inputTokens": 0, "outputTokens": 0, "cachedTokens": 0, "tokens": 0,
             "listValue": 0.0, "billedCost": 0.0},
            "list_price",
        )
    excl = bool(exclude_included_quota) if exclude_included_quota is not None else any(
        bool(q.get("excludeIncludedQuota")) for q in valid
    )
    mode = "overage_only" if excl else "bill_all"

    def sum_int(section, key, flat_key):
        return sum(to_int((q.get(section) or {}).get(key) if isinstance(q.get(section), dict) else q.get(flat_key))
                   for q in valid)

    def sum_opt(section, key, flat_key, has_tokens):
        if not has_tokens:
            return 0.0, False
        vals = []
        missing = False
        for q in valid:
            sec = q.get(section) if isinstance(q.get(section), dict) else {}
            toks = to_int(sec.get("tokens") if sec else q.get("includedTokens" if section == "included" else "overageTokens"))
            if toks <= 0:
                continue
            v = sec.get(key) if key in sec else q.get(flat_key)
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                vals.append(float(v))
            else:
                missing = True
        if not vals and missing:
            return None, True
        return round(sum(vals), 6), missing

    inc_toks = sum_int("included", "tokens", "includedTokens")
    ov_toks = sum_int("overage", "tokens", "overageTokens")
    inc_list, inc_part = sum_opt("included", "listValue", "includedListValue", inc_toks > 0)
    inc_part = inc_part or any(bool(q.get("includedListPartial")) for q in valid)
    inc_billed, _ = sum_opt("included", "billedCost", "includedBilledCost", inc_toks > 0)
    if excl and inc_billed is None:
        inc_billed = 0.0
    inc_waived = round(sum(float(q.get("includedWaivedCost") or 0.0) for q in valid), 6)
    ov_list, _ = sum_opt("overage", "listValue", "overageCost", ov_toks > 0)
    ov_billed, _ = sum_opt("overage", "billedCost", "overageCost", ov_toks > 0)
    inc = {
        "requests": sum_int("included", "requests", "includedRequests"),
        "inputTokens": sum_int("included", "inputTokens", "includedInputTokens"),
        "outputTokens": sum_int("included", "outputTokens", "includedOutputTokens"),
        "cachedTokens": sum_int("included", "cachedTokens", "includedCachedTokens"),
        "tokens": inc_toks, "listValue": inc_list, "billedCost": inc_billed, "waivedCost": inc_waived,
    }
    ov = {
        "requests": sum_int("overage", "requests", "overageRequests"),
        "inputTokens": sum_int("overage", "inputTokens", "overageInputTokens"),
        "outputTokens": sum_int("overage", "outputTokens", "overageOutputTokens"),
        "cachedTokens": sum_int("overage", "cachedTokens", "overageCachedTokens"),
        "tokens": ov_toks, "listValue": ov_list, "billedCost": ov_billed,
    }
    # Someone without usage has the default basis; it must not make the total "mixed".
    used = [q for q in valid if q.get("hasIncluded") or q.get("hasOverage")] or valid
    bases = {q.get("costBasis") for q in used if q.get("costBasis")}
    has_inc = inc["tokens"] > 0 or inc["requests"] > 0
    has_ov = ov["tokens"] > 0 or ov["requests"] > 0 or (isinstance(ov_billed, (int, float)) and ov_billed > 0)
    if excl:
        basis = "mixed" if (has_inc and has_ov) else ("included_quota" if has_inc else (
            next(iter(bases)) if len(bases) == 1 else ("mixed" if bases else "list_price")))
    else:
        non_inc = {b for b in bases if b != "included_quota"}
        basis = next(iter(non_inc)) if len(non_inc) == 1 else ("mixed" if non_inc else "list_price")
    return _build_quota_breakdown(mode, excl, inc, ov, basis, inc_partial=inc_part)


def usage_object(ctx, rng, surface="antigravity"):
    """A usage object (governance.Usage) built from Caps per-user rows of one surface (the object overview.summary reads: .ok,
    .users[email]["requests" / "tokens" / "last"]). ok=False after a warning when the Caps API cannot be read."""
    from .governance import Usage
    usage = Usage("caps_api")
    caps = user_rows(ctx, rng)
    if caps is None:
        return usage
    usage.ok = True
    for email, row in caps["rows"].items():
        low_email = email.lower()
        parsed_id = identity.parse(email)
        is_person = identity.is_person_key(email) or identity.is_person_key(low_email) or bool(
            parsed_id is not None and parsed_id.is_person
        )
        if "@" not in email and not low_email.startswith("principal://agents.") and not is_person:
            continue
        counts = surface_counts(row, surface)
        if not counts["requests"] and not counts["tokens"]:
            continue
        rec = usage.user(email)
        rec["person"] = is_person   # a service account's tokens count, but it is not a user
        rec["requests"] += counts["requests"]
        rec["tokens"] += counts["tokens"]
        rec["promptTokens"] += counts["promptTokens"]
        rec["candidateTokens"] += counts["outputTokens"]
        rec["cachedTokens"] += counts["cachedTokens"]
        rec["last"] = last_active(row)
        usage.records += counts["requests"]
    return usage


# ---------------------------------------------------------------------------------------------------------------
# Usage facts (GET /v1/usage/facts), re-bucketed into the workspace time zone
# ---------------------------------------------------------------------------------------------------------------

def fact_cost(item):
    """Returns finite billed cost (float) of a Caps API UsageFact dict, honoring quota_breakdown when present."""
    if not isinstance(item, dict):
        return 0.0
    qb = item.get("quota_breakdown")
    if isinstance(qb, dict):
        inc = qb.get("included_quota") if isinstance(qb.get("included_quota"), dict) else {}
        ov = qb.get("overage") if isinstance(qb.get("overage"), dict) else {}
        inc_b = _num_or_none(inc.get("billed_cost"))
        ov_b = _num_or_none(ov.get("billed_cost"))
        if inc_b is not None or ov_b is not None:
            return max(0.0, (inc_b or 0.0) + (ov_b or 0.0))
    val = _num_or_none(item.get("list_cost"))
    if val is None:
        val = _num_or_none(item.get("estimated_cost"))
    return max(0.0, val) if val is not None else 0.0


def utc_day_window(start_date, end_date, tz=UTC):
    """(start_time_iso, end_time_iso) covering inclusive local dates [start_date, end_date] for /v1/usage/facts."""
    zone = tz or UTC
    start_dt = dt.datetime.combine(start_date, dt.time.min, tzinfo=zone).astimezone(UTC)
    end_dt = dt.datetime.combine(end_date + dt.timedelta(days=1), dt.time.min, tzinfo=zone).astimezone(UTC)
    return _iso_z(start_dt), _iso_z(end_dt)


def aggregate_project_drilldown(facts_rows=None, usage_rows=None, cap_rows=None,
                                project_filter=None, surface_filter=None):
    """Builds exact per-project (tokens, requests, cost, models, users) aggregates from Caps API rows.

    Prefers /v1/usage/facts (group_by=user,project,model) for 100% exact cross-project model attribution, and falls
    back cleanly to /v1/usage/users (by_project + by_model) or /v1/caps/users (projects[]) when facts are absent.
    Returns {project_id: {"tokens", "requests", "cost", "models": {model: ...}, "users": {email: ...}, "meters"}}.
    "meters": the metering() of the rows (for sum_metering). Without facts, a person's failed calls and logged quota
    are known per project only for someone who used one project: the per-project rows of /v1/usage/users have none."""
    proj_filter = str(project_filter).strip().lower() if (project_filter and project_filter != "all") else None
    surf_filter = str(surface_filter).strip().lower() if (surface_filter and surface_filter != "all") else None

    projects = {}

    def _touch_proj(pid):
        return projects.setdefault(pid, {
            "tokens": 0,
            "requests": 0,
            "cost": 0.0,
            "models": {},
            "users": {},
            "noIdentity": {"tokens": 0, "requests": 0, "cost": 0.0},
            "meters": [],
        })

    def _add_slice(pid, email, model, reqs, toks, cost, meter=None):
        if not pid:
            return
        if proj_filter and pid != proj_filter:
            return
        meter = meter or metering(None)
        if reqs == 0 and toks == 0 and cost == 0.0 and not meter["failedRequests"]:
            return
        prec = _touch_proj(pid)
        prec["meters"].append(meter)
        prec["tokens"] += toks
        prec["requests"] += reqs
        prec["cost"] += cost
        if model:
            mrec = prec["models"].setdefault(model, {"model": model, "tokens": 0, "requests": 0, "cost": 0.0,
                                                     "meters": []})
            mrec["meters"].append(meter)
            mrec["tokens"] += toks
            mrec["requests"] += reqs
            mrec["cost"] += cost
        if not email:
            loose = prec["noIdentity"]
            loose["tokens"] += toks
            loose["requests"] += reqs
            loose["cost"] += cost
        if email:
            urec = prec["users"].setdefault(email, {
                "email": email,
                "tokens": 0,
                "requests": 0,
                "cost": 0.0,
                "models": {},
                "meters": [],
            })
            urec["meters"].append(meter)
            urec["tokens"] += toks
            urec["requests"] += reqs
            urec["cost"] += cost
            if model:
                um = urec["models"].setdefault(model, {"model": model, "tokens": 0, "requests": 0, "cost": 0.0,
                                                       "meters": []})
                um["meters"].append(meter)
                um["tokens"] += toks
                um["requests"] += reqs
                um["cost"] += cost

    used_facts = False
    for item in facts_rows or ():
        if not isinstance(item, dict):
            continue
        if surf_filter:
            row_surf = str(item.get("surface") or "").strip().lower()
            if row_surf and row_surf != surf_filter:
                continue
        pid = str(item.get("project") or "").strip().lower()
        if not pid:
            continue
        used_facts = True
        email = str(item.get("email") or "").strip().lower()
        model = str(item.get("model") or "").strip()
        reqs = to_int(item.get("requests"))
        toks = to_int(item.get("total_tokens"))
        cost = fact_cost(item)
        _add_slice(pid, email, model, reqs, toks, cost, metering(item))

    if not used_facts and usage_rows:
        iter_rows = usage_rows.values() if isinstance(usage_rows, dict) else usage_rows
        for row in iter_rows or ():
            if not isinstance(row, dict):
                continue
            email = str(row.get("email") or "").strip().lower()
            raw_models = [
                m for m in (row.get("by_model") or ())
                if isinstance(m, dict)
                and (not surf_filter or str(m.get("surface") or "antigravity").strip().lower() == surf_filter)
            ]
            by_proj = [p for p in (row.get("by_project") or ()) if isinstance(p, dict) and p.get("project")]
            if not by_proj:
                projs = [str(p).strip().lower() for p in (row.get("projects") or ()) if isinstance(p, str) and p.strip()]
                if len(projs) == 1:
                    pid = projs[0]
                    if raw_models:
                        for m in raw_models:
                            mname = str(m.get("model") or "").strip()
                            mcost = _num_or_none(m.get("estimated_cost")) or 0.0
                            _add_slice(pid, email, mname, to_int(m.get("requests")), to_int(m.get("total_tokens")), mcost,
                                       metering(m))
                    else:
                        sc = surface_counts(row, surf_filter) if surf_filter else {
                            "requests": to_int(row.get("requests")),
                            "tokens": to_int(row.get("total_tokens")),
                        }
                        rcost = _num_or_none(row.get("estimated_cost")) or 0.0
                        _add_slice(pid, email, "", sc["requests"], sc["tokens"], rcost, metering(row))
                continue

            if len(by_proj) == 1:
                pr = by_proj[0]
                pid = str(pr.get("project") or "").strip().lower()
                pr_models = [m for m in (pr.get("models") or pr.get("by_model") or ()) if isinstance(m, dict)] or raw_models
                if pr_models:
                    for m in pr_models:
                        mname = str(m.get("model") or "").strip()
                        mcost = _num_or_none(m.get("estimated_cost")) or 0.0
                        _add_slice(pid, email, mname, to_int(m.get("requests")), to_int(m.get("total_tokens")), mcost,
                                   metering(m))
                else:
                    _add_slice(pid, email, "", to_int(pr.get("requests")), to_int(pr.get("total_tokens")),
                               _num_or_none(pr.get("estimated_cost")) or 0.0)
                continue

            tot_ptoks = sum(to_int(pr.get("total_tokens")) for pr in by_proj)
            tot_preqs = sum(to_int(pr.get("requests")) for pr in by_proj)
            tot_pcost = sum(_num_or_none(pr.get("estimated_cost")) or 0.0 for pr in by_proj)
            for pr in by_proj:
                pid = str(pr.get("project") or "").strip().lower()
                if not pid:
                    continue
                raw_pr_models = [m for m in (pr.get("models") or pr.get("by_model") or ()) if isinstance(m, dict)]
                if raw_pr_models:
                    pr_models = [
                        m for m in raw_pr_models
                        if not surf_filter or str(m.get("surface") or "antigravity").strip().lower() == surf_filter
                    ]
                    for m in pr_models:
                        mname = str(m.get("model") or "").strip()
                        mcost = _num_or_none(m.get("estimated_cost")) or 0.0
                        _add_slice(pid, email, mname, to_int(m.get("requests")), to_int(m.get("total_tokens")), mcost,
                                   metering(m))
                    continue
                ptoks = to_int(pr.get("total_tokens"))
                preqs = to_int(pr.get("requests"))
                pcost = _num_or_none(pr.get("estimated_cost")) or 0.0
                if raw_models and (tot_ptoks > 0 or tot_pcost > 0 or tot_preqs > 0):
                    share = (pcost / tot_pcost) if tot_pcost > 0 else (
                        (ptoks / tot_ptoks) if tot_ptoks > 0 else (preqs / tot_preqs)
                    )
                    for m in raw_models:
                        mname = str(m.get("model") or "").strip()
                        mcost = (_num_or_none(m.get("estimated_cost")) or 0.0) * share
                        mtoks = int(round(to_int(m.get("total_tokens")) * share))
                        mreqs = int(round(to_int(m.get("requests")) * share))
                        _add_slice(pid, email, mname, mreqs, mtoks, mcost)
                else:
                    _add_slice(pid, email, "", preqs, ptoks, pcost)

    if not projects and cap_rows:
        iter_caps = cap_rows.values() if isinstance(cap_rows, dict) else cap_rows
        for row in iter_caps or ():
            if not isinstance(row, dict):
                continue
            email = str(row.get("email") or "").strip().lower()
            for pr in row.get("projects") or ():
                if not isinstance(pr, dict):
                    continue
                pid = str(pr.get("project") or "").strip().lower()
                u = pr.get("usage") if isinstance(pr.get("usage"), dict) else pr
                reqs = to_int(u.get("requests"))
                toks = to_int(u.get("total_tokens"))
                cost = _num_or_none(u.get("estimated_cost")) or 0.0
                _add_slice(pid, email, "", reqs, toks, cost)

    return projects


def fact_windows(rng):
    """[(start_utc, end_utc, granularity)] covering the range's local days: hour windows of at most 31 days (local
    midnight to local midnight) for up to 93 days, else one day-granularity window (UTC days)."""
    days = rng.days
    if days <= HOURLY_DAYS * HOURLY_MAX_CHUNKS:
        out = []
        cur = rng.start
        while cur <= rng.end:
            last = min(rng.end, cur + dt.timedelta(days=HOURLY_DAYS - 1))
            out.append((_local_midnight(cur, rng), _local_midnight(last + dt.timedelta(days=1), rng), "hour"))
            cur = last + dt.timedelta(days=1)
        return out
    return [(dt.datetime.combine(rng.start, dt.time.min, tzinfo=UTC),
             dt.datetime.combine(rng.end + dt.timedelta(days=1), dt.time.min, tzinfo=UTC), "day")]


def _local_midnight(day, rng):
    return dt.datetime.combine(day, dt.time.min, tzinfo=rng.tz).astimezone(UTC)


_UNSET = object()


def facts(ctx, rng, group_by, email=None, surface=None, *, fresh=False, max_pages=None, project=_UNSET,
          warn_not_found=True):
    """{"rows": [(date of the bucket, fact)], "tokenSources": {surface: logs|requests_only|unavailable},
    "currency": str|None, "truncated": bool, "granularity": "hour"|"day", "hasData": bool} for the range,
    or None after a warning when the Caps API cannot be read."""
    client = caps_client.client_for(ctx)
    if client is None:
        return None
    windows = fact_windows(rng)
    granularity = windows[0][2]
    if granularity == "day":
        ctx.warn(source_label(FACTS_PATH), "caps_api_utc_days",
                 "Ranges longer than %d days are read from the Caps API by UTC day, so daily values follow UTC days."
                 % (HOURLY_DAYS * HOURLY_MAX_CHUNKS))

    sel_project = ctx.selected_project if project is _UNSET else project
    pages = FACTS_MAX_PAGES if max_pages is None else int(max_pages)

    def read(window):
        start, end, win_gran = window
        params = {"start_time": _iso_z(start), "end_time": _iso_z(end), "granularity": win_gran,
                  "group_by": group_by, "include": "none", "limit": FACTS_PAGE}
        if email:
            params["email"] = email
        if surface:
            params["surface"] = surface
        if sel_project and sel_project != "all":
            params["project"] = sel_project
        kwargs = {"max_pages": pages}
        if fresh:
            kwargs["fresh"] = True
        return client.get_all(FACTS_PATH, params, **kwargs)

    def _note_fail(err):
        if warn_not_found or not (isinstance(err, CapsApiError) and err.status == 404):
            _failed(ctx, FACTS_PATH, err)

    if len(windows) == 1:
        try:
            replies = [read(windows[0])]
        except CapsApiError as err:
            _note_fail(err)
            return None
    else:
        res = client.run_parallel({i: (lambda w=w: read(w)) for i, w in enumerate(windows)})
        replies = []
        for i in range(len(windows)):
            ok, value = res[i]
            if not ok:
                if isinstance(value, CapsApiError):
                    _note_fail(value)
                    return None
                raise value
            replies.append(value)
    rows = []
    token_sources = {}
    currency = None
    truncated = False
    has_data = False
    for window, reply in zip(windows, replies):
        _note(ctx, FACTS_PATH, reply)
        data = reply.data if isinstance(reply.data, dict) else {}
        if "data" in data:
            has_data = True
        if data.get("truncated") or ((data.get("telemetry") or {}).get("truncated")):
            truncated = True
        if currency is None and isinstance(data.get("currency"), str) and data["currency"].strip():
            currency = data["currency"].strip().upper()
        token_sources.update((data.get("telemetry") or {}).get("token_sources") or {})
        win_gran = window[2]
        for item in data.get("data") or []:
            if not isinstance(item, dict):
                continue
            ts = parse_rfc3339(item.get("bucket_start"))
            if ts is None:
                continue
            # Day-granularity buckets are aligned to UTC days by the Caps API; shifting them to a negative UTC offset
            # would move every bucket back by one day.
            day = ts.astimezone(UTC).date() if win_gran == "day" else ts.astimezone(rng.tz).date()
            if rng.contains(day):
                rows.append((day, item))
    return {"rows": rows, "tokenSources": token_sources, "currency": currency,
            "truncated": truncated, "granularity": granularity, "hasData": has_data}


def client_facts(ctx, rng, email):
    """Antigravity usage of one person by client: ({"byClient": [{client, requests, tokens}], "series": [requests per
    range bucket]}) or None after a warning."""
    got = facts(ctx, rng, "client", email=email, surface="antigravity")
    if got is None:
        return None
    by_client, meters = {}, {}
    series = [0] * len(rng.buckets())
    for day, item in got["rows"]:
        name = str(item.get("client") or "unknown")
        agg = by_client.setdefault(name, {"client": name, "requests": 0, "tokens": 0})
        agg["requests"] += to_int(item.get("requests"))
        agg["tokens"] += to_int(item.get("total_tokens"))
        meters.setdefault(name, []).append(metering(item))
        idx = rng.bucket_index(day)
        if idx is not None:
            series[idx] += to_int(item.get("requests"))
    for name, agg in by_client.items():
        agg.update({k: v for k, v in sum_metering(meters[name]).items() if v is not None})
    return {"byClient": sorted(by_client.values(), key=lambda x: (-x["tokens"], x["client"])), "series": series}


def model_facts(ctx, rng):
    """Per model and surface daily tokens: {"rows": [{model, surface, day, requests, input, output, cached, total,
    cost, cost_partial, cost_basis, quota_type, quota_breakdown}], "platformTokens": True when Caps has Gemini Platform tokens
    from inference logs, "currency": str|None} or None."""
    got = facts(ctx, rng, "model,surface")
    if got is None:
        return None
    rows = []
    for day, item in got["rows"]:
        model = str(item.get("model") or "").strip()
        surface = str(item.get("surface") or "")
        if not model or surface not in ("antigravity", "gemini_platform", "vertex_ai"):
            continue
        rows.append({"model": model, "surface": "gemini_platform" if surface == "vertex_ai" else surface, "day": day,
                     "requests": to_int(item.get("requests")), "input": to_int(item.get("input_tokens")),
                     "output": to_int(item.get("output_tokens")), "cached": to_int(item.get("cached_tokens")),
                     "total": to_int(item.get("total_tokens")), "cost": item.get("list_cost"),
                     "cost_partial": bool(item.get("cost_partial")),
                     "quota_type": item.get("quota_type"),
                     "quota_breakdown": item.get("quota_breakdown") if isinstance(item.get("quota_breakdown"), dict) else None,
                     "cost_basis": item.get("cost_basis"), **metering(item)})
    sources = got["tokenSources"]
    platform = sources.get("gemini_platform") or sources.get("vertex_ai")
    return {"rows": rows, "platformTokens": platform == "logs", "currency": got.get("currency")}


# ---------------------------------------------------------------------------------------------------------------
# Price list (GET /v1/pricing)
# ---------------------------------------------------------------------------------------------------------------

def price_rows(ctx, display_rate):
    """The /api/v1/finops/pricing models[] rows ({key, label, vendor, source, usdPerMillion, localPerMillion}) from
    the Caps price table, or None after a warning. Caps prices are in the Caps currency; USD values divide by the Caps
    exchange rate, and local values multiply USD by the control plane's display rate."""
    from . import models as models_service
    client = caps_client.client_for(ctx)
    if client is None:
        return None
    try:
        reply = client.get(PRICING_PATH)
    except CapsApiError as err:
        _failed(ctx, PRICING_PATH, err)
        return None
    _note(ctx, PRICING_PATH, reply)
    data = reply.data if isinstance(reply.data, dict) else {}
    currency = str(data.get("currency") or "USD").upper()
    fx = data.get("fx") if isinstance(data.get("fx"), dict) else {}
    rate = 1.0
    if currency != "USD":
        try:
            rate = float(fx.get("rate"))
        except (TypeError, ValueError):
            rate = 0.0
        if not (math.isfinite(rate) and rate > 0):
            rate = 0.0
            ctx.warn(source_label(PRICING_PATH), "fx_unavailable",
                     "The Caps API price table is in %s without an exchange rate, so USD prices are not shown."
                     % currency[:3])
    out = []
    seen = set()
    for item in data.get("data") or []:
        if not isinstance(item, dict):
            continue
        key = models_service.normalize_model_id(str(item.get("model_key") or item.get("model") or ""))
        if not key or key in seen:
            continue
        seen.add(key)
        usd = {}
        for slot in ("input", "output", "cached"):
            value = item.get(slot)
            ok = isinstance(value, (int, float)) and not isinstance(value, bool) and rate > 0
            usd[slot] = round(float(value) / rate, 6) if ok else None
        local = {k: (round(v * display_rate, 4) if (v is not None and display_rate) else None) for k, v in usd.items()}
        source = item.get("source")
        label = models_service.display_from_key(key)
        out.append({"key": key, "label": label, "vendor": models_service.vendor_for(label),
                    "source": "cloud_billing_catalog" if source in (None, "official_sku") else source,
                    "usdPerMillion": usd, "localPerMillion": local})
    out.sort(key=lambda r: r["key"])
    return out
