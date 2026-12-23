"""Chargeback figures from the Caps API (S7): GET /v1/billing/users (Caps API v1.4.9) as the monthly billing report of
chargeback.build.

Used only when the Caps API client is configured; chargeback.py keeps governance.billing_report otherwise. What
changes:

- Per-person cost, credit and chargeable amounts are the Caps figures: log tokens x list price (or contract price),
  in the Caps currency. The license credit is the Caps one (v1.4.9: it offsets Gemini model cost in Antigravity only,
  never Gemini Platform or Gemini Enterprise usage, and is 0 for a person whose seat-included quota traffic is in the
  logs). The control plane's own credit ledger is not applied on top.
- Scope: the control plane charges Antigravity only. When the Caps rows also hold other surfaces (the Caps policy
  meters more than Antigravity), their model cost is taken out of each person's cost (by_model surface) and a warning
  says so; the credit is Antigravity-only already.
- Pages of 500 rows (the Caps maximum) are read until has_more is false.
- Organization units, seats and licenses, the month close and the BigQuery copy stay in chargeback.py.
"""

from __future__ import annotations

import calendar
import datetime as dt
import logging
import math

from .. import caps_client, identity, timeutil
from ..caps_client import CapsApiError
from ..security import uid_for
from . import caps_governance, caps_usage, credit_ledger, governance
from .base import iso, to_int

LOG = logging.getLogger("controlplane.caps_chargeback")

BILLING_PATH = "/v1/billing/users"
ENDPOINTS = (("GET", BILLING_PATH),)
PAGE = 500
MAX_PAGES = 40          # 20,000 people
SURFACE = "antigravity"


def _num(value):
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _apportion_int(total, weights):
    """Largest-remainder integer allocation summing to `total` (>= 0)."""
    count = len(weights)
    if count == 0:
        return []
    total = max(0, int(total or 0))
    if total == 0:
        return [0] * count
    clean = [max(0.0, float(w or 0.0)) for w in weights]
    whole = sum(clean)
    if whole <= 0:
        return [total] + [0] * (count - 1)
    raw = [total * w / whole for w in clean]
    parts = [int(math.floor(r)) for r in raw]
    order = sorted(range(count), key=lambda i: (-(raw[i] - parts[i]), i))
    for i in order[:total - sum(parts)]:
        parts[i] += 1
    return parts


def _apportion_money(total, weights):
    """Allocates float currency `total` across `weights` in integer cents so parts sum to `round(total, 2)`."""
    if total is None:
        return [None] * len(weights)
    cents = int(round(max(0.0, float(total)) * 100.0))
    return [round(c / 100.0, 2) for c in _apportion_int(cents, weights)]


def _month_bounds(month):
    """Returns (start_iso, end_iso) for YYYY-MM, or (None, None) when unparseable."""
    try:
        year, mon = int(month[:4]), int(month[5:7])
        last = calendar.monthrange(year, mon)[1]
        return "%04d-%02d-01" % (year, mon), "%04d-%02d-%02d" % (year, mon, last)
    except (TypeError, ValueError, IndexError):
        return None, None


def _legacy_agy_project_usage(client, month, project=None):
    """Best-effort Antigravity-only per-user project usage from GET /v1/usage/users?surface=antigravity for legacy
    Caps API v1.4.12 (where /v1/billing/users ignores ?surface= and omits per-project by_surface). Never raises."""
    start, end = _month_bounds(month)
    if not start or not end:
        return {}
    params = {"start": start, "end": end, "surface": SURFACE, "limit": 1000}
    if project and project != "all":
        params["project"] = project
    try:
        reply = client.get_all(caps_usage.USERS_PATH, params, max_pages=10)
    except CapsApiError:
        return {}
    out = {}
    for row in (reply.data or {}).get("data") or []:
        if isinstance(row, dict):
            email = str(row.get("email") or "").strip().lower()
            if email:
                out[email] = row
    return out


def _project_rows_for_user(raw_projects, agy_usage_row, requests, tokens, cost, credit, chargeable,
                           server_scoped, has_other_models, selected_project=None):
    """Builds Antigravity-only `byProject` rows so non-Antigravity surface costs/tokens never pollute Antigravity
    chargeback project totals (works on both Caps API v1.5.0 and legacy v1.4.12)."""
    parts = [p for p in (raw_projects or ()) if isinstance(p, dict)]
    if server_scoped and not has_other_models:
        return [{"project": str(part.get("project") or "unknown"),
                 "requests": to_int(part.get("requests")), "tokens": to_int(part.get("total_tokens")),
                 "cost": _num(part.get("cost")), "chargeable": _num(part.get("chargeable")),
                 "credit": _num(part.get("credit"))} for part in parts]

    # 1. Caps API v1.5.0+ per-project by_surface map (present even if server returned all surfaces).
    if any(isinstance(part.get("by_surface"), dict) for part in parts):
        scoped = []
        for part in parts:
            bs = part.get("by_surface") if isinstance(part.get("by_surface"), dict) else {}
            srec = bs.get(SURFACE) if isinstance(bs.get(SURFACE), dict) else None
            if not srec:
                continue
            preq = to_int(srec.get("requests"))
            ptok = to_int(srec.get("total_tokens"))
            pcost = _num(srec.get("cost"))
            if preq == 0 and ptok == 0 and not (pcost and pcost > 0):
                continue
            scoped.append({"project": str(part.get("project") or "unknown"),
                           "requests": preq, "tokens": ptok, "cost": pcost})
        if scoped:
            weights = [(p["cost"] if (p["cost"] is not None and p["cost"] > 0) else 0.0) for p in scoped]
            if sum(weights) <= 0:
                weights = [float(p["tokens"] or p["requests"] or 1) for p in scoped]
            costs = _apportion_money(cost, weights) if cost is not None else [p["cost"] for p in scoped]
            credits = _apportion_money(credit, weights)
            charges = _apportion_money(chargeable, weights)
            for i, p in enumerate(scoped):
                p["cost"] = costs[i]
                p["credit"] = credits[i]
                p["chargeable"] = charges[i]
            return scoped
        return []

    if not has_other_models:
        return [{"project": str(part.get("project") or "unknown"),
                 "requests": to_int(part.get("requests")), "tokens": to_int(part.get("total_tokens")),
                 "cost": _num(part.get("cost")), "chargeable": _num(part.get("chargeable")),
                 "credit": _num(part.get("credit"))} for part in parts]

    # 2. Legacy Caps API v1.4.12 with multi-surface user: prefer Antigravity-only /v1/usage/users project breakdown.
    if isinstance(agy_usage_row, dict):
        u_by_proj = [p for p in (agy_usage_row.get("by_project") or ()) if isinstance(p, dict) and p.get("project")]
        if selected_project and selected_project != "all":
            u_by_proj = [p for p in u_by_proj if str(p.get("project")) == selected_project]
        if u_by_proj:
            scoped = []
            for pr in u_by_proj:
                preq = to_int(pr.get("requests"))
                ptok = to_int(pr.get("total_tokens"))
                pcost = _num(pr.get("estimated_cost"))
                if preq == 0 and ptok == 0 and not (pcost and pcost > 0):
                    continue
                scoped.append({"project": str(pr.get("project") or "unknown"),
                               "requests": preq, "tokens": ptok, "cost": pcost})
            if scoped:
                weights = [(p["cost"] if (p["cost"] is not None and p["cost"] > 0) else 0.0) for p in scoped]
                if sum(weights) <= 0:
                    weights = [float(p["tokens"] or p["requests"] or 1) for p in scoped]
                req_parts = _apportion_int(requests, [p["requests"] for p in scoped])
                tok_parts = _apportion_int(tokens, [p["tokens"] for p in scoped])
                costs = _apportion_money(cost, weights)
                credits = _apportion_money(credit, weights)
                charges = _apportion_money(chargeable, weights)
                for i, p in enumerate(scoped):
                    p["requests"] = req_parts[i]
                    p["tokens"] = tok_parts[i]
                    p["cost"] = costs[i]
                    p["credit"] = credits[i]
                    p["chargeable"] = charges[i]
                return scoped
        agy_projs = {str(p) for p in (agy_usage_row.get("projects") or ()) if isinstance(p, str) and p}
        if agy_projs:
            filtered = [p for p in parts if str(p.get("project") or "") in agy_projs]
            if filtered:
                parts = filtered

    # 3. Final fallback: rescale remaining projects so sums match exact Antigravity requests/tokens/cost/chargeable.
    if not parts:
        return []
    weights = [(_num(p.get("cost")) or 0.0) for p in parts]
    if sum(weights) <= 0:
        weights = [float(to_int(p.get("total_tokens")) or to_int(p.get("requests")) or 1) for p in parts]
    req_parts = _apportion_int(requests, [to_int(p.get("requests")) or w for p, w in zip(parts, weights)])
    tok_parts = _apportion_int(tokens, [to_int(p.get("total_tokens")) or w for p, w in zip(parts, weights)])
    costs = _apportion_money(cost, weights)
    credits = _apportion_money(credit, weights)
    charges = _apportion_money(chargeable, weights)
    return [{"project": str(part.get("project") or "unknown"),
             "requests": req_parts[i], "tokens": tok_parts[i],
             "cost": costs[i], "chargeable": charges[i], "credit": credits[i]}
            for i, part in enumerate(parts)]


def billing_report(ctx, month, project=None):
    """The billing report of `month` ({"month", "currency", "complete", "usageSource", "users": [...], "totals"}) in
    the shape chargeback.build reads, from GET /v1/billing/users. Requests `?surface=antigravity` when supported by
    Caps API v1.5.0+, and falls back cleanly on legacy Caps API v1.4.12 without leaking non-Antigravity project costs."""
    client = caps_client.client_for(ctx)
    params = {"month": month, "limit": PAGE, "project": project, "surface": SURFACE}
    try:
        reply = client.get_all(BILLING_PATH, params, max_pages=MAX_PAGES)
    except CapsApiError as err:
        if err.status == 400:
            # Legacy Caps API v1.4.12 rejected unknown `surface` query parameter: retry cleanly without it.
            try:
                reply = client.get_all(BILLING_PATH, {"month": month, "limit": PAGE, "project": project},
                                       max_pages=MAX_PAGES)
            except CapsApiError as retry_err:
                caps_governance._warn(ctx, BILLING_PATH, retry_err)  # pylint: disable=protected-access
                raise caps_client.api_error_for(retry_err)
        else:
            caps_governance._warn(ctx, BILLING_PATH, err)  # pylint: disable=protected-access
            raise caps_client.api_error_for(err)
    caps_governance._note(ctx, BILLING_PATH, reply)  # pylint: disable=protected-access
    data = reply.data if isinstance(reply.data, dict) else {}
    server_scoped = str(data.get("surface") or "").strip().lower() == SURFACE
    currency = str(data.get("currency") or "USD").upper()
    raw_items = [item for item in (data.get("data") or []) if isinstance(item, dict)]

    # If running against legacy Caps API v1.4.12 and any user has non-Antigravity models without per-project
    # by_surface data, fetch Antigravity-only per-user projects once so non-Antigravity projects are cleanly removed.
    need_legacy_proj = False
    if not server_scoped:
        for item in raw_items:
            models = [m for m in item.get("by_model") or [] if isinstance(m, dict)]
            has_other = any(str(m.get("surface") or SURFACE) != SURFACE for m in models)
            has_agy = any(str(m.get("surface") or SURFACE) == SURFACE for m in models)
            if has_other and has_agy:
                projs = [p for p in item.get("projects") or [] if isinstance(p, dict)]
                if projs and not any(isinstance(p.get("by_surface"), dict) for p in projs):
                    need_legacy_proj = True
                    break
    legacy_agy_usage = _legacy_agy_project_usage(client, month, project=project) if need_legacy_proj else {}

    # On legacy Caps API v1.4.12 (no item["quota_breakdown"]), fetch cached unit prices only if needed to estimate
    # includedListValue from by_traffic/cost_basis.
    need_pmap = any(
        not isinstance(item.get("quota_breakdown"), dict)
        and any(
            isinstance(m, dict)
            and str(m.get("surface") or SURFACE) == SURFACE
            and (
                isinstance((m.get("by_traffic") or {}).get("included_quota"), dict)
                or str(m.get("cost_basis") or "").strip().lower() in ("included_quota", "mixed")
            )
            for m in (item.get("by_model") or ())
        )
        for item in raw_items
    )
    pmap = caps_usage.price_map(ctx) if need_pmap else {}

    rows, other_people, charged_elsewhere = [], 0, 0
    totals = {"requests": 0, "tokens": 0, "promptTokens": 0, "cachedTokens": 0, "outputTokens": 0, "cost": 0.0,
              "chargeable": 0.0}
    cost_known = charge_known = True
    user_qbs = []
    for item in raw_items:
        email = str(item.get("email") or "").strip().lower()
        if not identity.is_person_key(email):
            continue
        models = [m for m in item.get("by_model") or [] if isinstance(m, dict)]
        agy = [m for m in models if str(m.get("surface") or SURFACE) == SURFACE]
        other_models = [m for m in models if str(m.get("surface") or SURFACE) != SURFACE]
        other_cost = sum(_num(m.get("estimated_cost")) or 0.0 for m in other_models)
        if not agy and (other_models or to_int(item.get("total_tokens")) == 0):
            other_people += 1
            if other_cost > 0:
                charged_elsewhere += 1
            continue
        cost = _num(item.get("cost"))
        credit = _num(item.get("credit_applied"))
        chargeable = _num(item.get("chargeable"))
        if other_models:
            other_people += 1
            if other_cost > 0:
                charged_elsewhere += 1
            if other_cost > 0 and cost is not None:
                cost = round(max(0.0, cost - other_cost), 2)
                chargeable = round(max(0.0, cost - (credit or 0.0)), 2) if chargeable is not None else None
        requests = sum(to_int(m.get("requests")) for m in agy) if models else to_int(item.get("requests"))
        tokens = sum(to_int(m.get("total_tokens")) for m in agy) if models else to_int(item.get("total_tokens"))
        prompt = sum(to_int(m.get("input_tokens")) for m in agy) if models else to_int(item.get("input_tokens"))
        cached = sum(to_int(m.get("cached_tokens")) for m in agy) if models else to_int(item.get("cached_tokens"))
        output = sum(to_int(m.get("output_tokens")) for m in agy) if models else to_int(item.get("output_tokens"))
        by_project = _project_rows_for_user(
            item.get("projects"), legacy_agy_usage.get(email),
            requests, tokens, cost, credit, chargeable,
            server_scoped=server_scoped, has_other_models=bool(other_models), selected_project=project,
        )
        by_model = [{"model": str(m.get("model") or ""), "requests": to_int(m.get("requests")),
                     "tokens": to_int(m.get("total_tokens")), "promptTokens": to_int(m.get("input_tokens")),
                     "cachedTokens": to_int(m.get("cached_tokens")), "outputTokens": to_int(m.get("output_tokens")),
                     "cost": _num(m.get("estimated_cost")), "costPartial": bool(m.get("cost_partial")),
                     "costBasis": caps_usage.cost_basis(m.get("cost_basis"))
                     if to_int(m.get("requests")) or to_int(m.get("total_tokens")) or _num(m.get("estimated_cost")) else None,
                     **caps_usage.metering(m)} for m in agy]
        raw_qb = item.get("quota_breakdown")
        if isinstance(raw_qb, dict):
            qb = caps_usage.normalize_caps_quota_breakdown(raw_qb, model_rows=by_model)
        elif agy:
            enriched = caps_usage.model_entries({"by_model": agy}, (), currency, price_map=pmap)
            qb = caps_usage.summarize_quota(enriched, fallback_cost=cost)
        else:
            qb = None
        if qb is not None:
            user_qbs.append(qb)
        has_usage = bool(requests or tokens or (cost is not None and cost > 0))
        row_basis = (qb["costBasis"] if (qb is not None and qb.get("costBasis") and has_usage)
                     else ("list_price" if has_usage else None))
        rows.append({"uid": uid_for(email), "email": email, "requests": requests, "tokens": tokens,
                     "promptTokens": prompt, "cachedTokens": cached, "outputTokens": output,
                     "cost": cost, "costPartial": bool(item.get("cost_partial")), "credit": credit,
                     "chargeable": chargeable, "byModel": by_model, "byProject": by_project, "last": None,
                     "creditSource": "caps_api", "tier": None, "costBasis": row_basis,
                     "quotaBreakdown": qb, **caps_usage.sum_metering(by_model)})
        for key, value in (("requests", requests), ("tokens", tokens), ("promptTokens", prompt),
                           ("cachedTokens", cached), ("outputTokens", output)):
            totals[key] += value
        if cost is None:
            cost_known = False
        else:
            totals["cost"] += cost
        if chargeable is None:
            charge_known = False
        else:
            totals["chargeable"] += chargeable
    totals["cost"] = round(totals["cost"], 6) if cost_known else None
    totals["chargeable"] = round(totals["chargeable"], 6) if charge_known else None
    top_qb = None
    raw_tot_qb = (data.get("totals") or {}).get("quota_breakdown") if isinstance(data.get("totals"), dict) else None
    if isinstance(raw_tot_qb, dict):
        # The totals say how much was included quota, not what the rest was priced at: the model rows do.
        top_qb = caps_usage.normalize_caps_quota_breakdown(raw_tot_qb, model_rows=[m for u in rows for m in u["byModel"]])
    elif user_qbs:
        top_qb = caps_usage.merge_quota_breakdowns(user_qbs)
    if top_qb is not None:
        totals["quotaBreakdown"] = top_qb
    totals.update(caps_usage.sum_metering(rows))
    if charged_elsewhere:
        # Only priced usage on other surfaces makes the Caps credit / chargeable differ from this Antigravity view.
        ctx.warn(caps_usage.source_label(BILLING_PATH), "scope_filtered",
                 "Chargeback covers Antigravity only. The Caps API also prices Gemini Platform or Gemini Enterprise "
                 "usage of %d person(s); that cost is left out here. To make the Caps credit cover Antigravity only, "
                 "set the Caps policy metered_surfaces to antigravity." % charged_elsewhere)
    elif other_people:
        ctx.warn(caps_usage.source_label(BILLING_PATH), "scope_filtered",
                 "Chargeback covers Antigravity only; Gemini Platform or Gemini Enterprise usage of %d person(s) is "
                 "not included." % other_people)
    top_has_usage = bool(totals["requests"] or totals["tokens"] or any(r.get("costBasis") is not None for r in rows))
    top_basis = (top_qb["costBasis"] if (top_qb is not None and top_qb.get("costBasis") and top_has_usage)
                 else ("list_price" if top_has_usage else None))
    return {"month": data.get("month") or month, "complete": bool(data.get("complete")), "currency": currency,
            "usageSource": caps_governance.SOURCE, "allocationMode": data.get("allocation_mode"),
            "costBasis": top_basis, "users": rows, "totals": totals}


def governance_billing_report(ctx):
    """GET /api/v1/governance/antigravity/billing-report in Caps mode: the same Caps ledger as the chargeback pages
    (GET /v1/billing/users, Antigravity scope, Caps credit), in the local report's shape (the union of the period and
    credit report fields, so both page variants render). month= selects the month (default: the running month in the
    reset time zone); project= narrows the report to one project."""
    ag = ctx.settings["governance"]["antigravity"]
    # The month boundaries follow the Caps policy's reset time zone (the Caps API is the source of truth).
    anchor = governance.period_anchor(caps_governance.policy_settings(ctx))
    tz = timeutil.get_zone(anchor["tz"])
    now = governance.utcnow()
    start_local, end_local = governance._report_month(ctx, tz, now)  # pylint: disable=protected-access
    month = start_local.strftime("%Y-%m")
    project = getattr(ctx, "selected_project", "all")
    report = billing_report(ctx, month, project=None if project == "all" else project)
    prefixes = governance.credit_prefixes(ag)
    basis = report.get("costBasis")
    totals = dict(report["totals"], gemini=0.0, other=0.0, credit=0.0)
    known = True
    for row in report["users"]:
        # "other" (Claude and other models outside the credit) is the sum of those models' costs; "gemini" is the
        # rest of the person's cost. The Caps person cost is rounded to cents while model costs are not, so
        # cost - sum(gemini models) would show a few tenths of a cent of "other" for Gemini-only users.
        other_models = sum(m["cost"] or 0.0 for m in row["byModel"]
                           if not credit_ledger.credit_eligible(m["model"], prefixes))
        cost = row.get("cost")
        row.update(gemini=round(max(0.0, cost - other_models), 6) if cost is not None else None,
                   other=round(min(other_models, cost), 6) if cost is not None else None,
                   budget=None, creditWeek=None, weeks=None, creditMonth=None)
        total = sum(m["cost"] or 0.0 for m in row["byModel"])
        for m in row["byModel"]:
            m["credit"] = credit_ledger.credit_eligible(m["model"], prefixes)
            m["costShare"] = round(m["cost"] / total, 4) if (m["cost"] is not None and total > 0) else None
        if cost is None or row.get("credit") is None:
            known = False
            continue
        totals["gemini"] += row["gemini"]
        totals["other"] += row["other"]
        totals["credit"] += row["credit"]
    for key in ("gemini", "other", "credit"):
        totals[key] = round(totals[key], 6) if known else None
    credit_usd = float(ag.get("credit_per_user_month") or 0)
    credit_user, credit_user_source = caps_credit_per_user(ag, report["users"], ctx=ctx, currency=report["currency"])
    return {"month": month, "start": iso(start_local.astimezone(dt.timezone.utc)),
            "end": iso(end_local.astimezone(dt.timezone.utc)), "complete": report["complete"],
            "timezone": anchor["tz"], "currency": report["currency"],
            "pricing": {"configured": True, "currency": report["currency"], "source": caps_governance.SOURCE,
                        "inputPerMillion": 0.0, "outputPerMillion": 0.0, "models": [], "fx": None, "counts": None,
                        "used": [], "costBasis": basis},
            "capModel": governance.PERIOD_MODEL, "creditPerUserMonthUsd": credit_usd, "creditPerUser": credit_user,
            "creditPerUserSource": credit_user_source,
            "creditPerWeek": None, "paidBudgetMonth": None, "creditModels": list(prefixes),
            "usageSource": caps_governance.SOURCE, "costBasis": basis, "creditSource": "caps_api",
            "users": report["users"], "totals": totals}


def _tier_credit(ag):
    """The single non-zero monthly license credit of governance.antigravity.credit_by_tier ("TIER=USD" items), or
    None when there is none or the tiers differ (a per-person tier is not known here)."""
    values = set()
    for item in ag.get("credit_by_tier") or ():
        _, _, raw = str(item).partition("=")
        try:
            value = round(float(raw), 2)
        except ValueError:
            continue
        if value > 0:
            values.add(value)
    return next(iter(values)) if len(values) == 1 else None


def _convert_usd_credit(amount_usd, ctx, currency):
    ccy = str(currency or "USD").strip().upper()
    if ccy == "USD":
        return round(float(amount_usd), 2)
    if ctx is None:
        return None
    from . import caps_budgets
    return caps_budgets._convert_usd_to_ccy(ctx, amount_usd, ccy)  # pylint: disable=protected-access


def caps_credit_per_user(ag, users, ctx=None, currency="USD"):
    """(monthly credit per person, source) for the Caps-mode billing report footnote, in `currency`.

    The Caps API applies its own server-side `caps.credit_per_user_month` (not exposed by GET /v1/caps/policy) as
    credit_applied = min(Antigravity Gemini cost, credit) per person and month (allocation_mode credit_share). Note the
    semantic difference: Gemini Enterprise enforces the license credit per seven-day cycle (monthly / 4, no roll-over;
    see credit_ledger), while the Caps ledger applies the whole monthly amount at once. This view only reports the Caps
    figures; it does not change them.

    Order: the control plane setting when set (> 0), converted from USD to `currency`; else the amount the Caps ledger
    visibly caps people at (already in `currency`); else the license tier credit (converted from USD) when all non-zero
    tiers agree; else (None, None)."""
    configured = float(ag.get("credit_per_user_month") or 0)
    if configured > 0:
        converted = _convert_usd_credit(configured, ctx, currency)
        return (converted, "settings") if converted is not None else (None, None)
    capped = {round(float(u["credit"]), 2) for u in users or ()
              if isinstance(u.get("credit"), (int, float)) and isinstance(u.get("gemini"), (int, float))
              and u["credit"] > 0 and u["gemini"] - u["credit"] > 0.01}
    if len(capped) == 1:
        return next(iter(capped)), "caps_observed"
    if str(ag.get("credit_source") or "") == "license":
        tier = _tier_credit(ag)
        if tier is not None:
            converted = _convert_usd_credit(tier, ctx, currency)
            return (converted, "license_tier") if converted is not None else (None, None)
    return None, None
