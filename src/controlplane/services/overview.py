"""Overview: cross-module KPIs with previous-period deltas."""

from __future__ import annotations

import logging

from .. import caps_client, timeutil
from ..gcp import GcpError
from ..security import uid_for
from .base import (ARMOR_OPS, AUDIT_DATA_ACCESS, bucket_values, iso, parse_rfc3339, to_float, to_int)
from . import agents as agents_service
from . import billing as billing_service
from . import caps_usage
from . import finops as finops_service
from . import gemini_enterprise as ge_service
from . import governance
from . import model_armor as armor_service
from . import models as models_service
from . import monitoring
from . import notebooklm as nb_service

LOG = logging.getLogger("controlplane.overview")


def _kpi(value=None, previous=None, disabled=False, **extra):
    item = {"value": None if disabled else value, "previous": None if disabled else previous, "disabled": disabled}
    item.update({k: (None if disabled else v) for k, v in extra.items()})
    return item


def _prev_caps_facts(ctx, prev):
    """Single deduplicated Caps API /v1/usage/facts read for the previous period.

    Uses day granularity when `prev` exceeds 31 days (1 RPC instead of 3 hourly chunks) and hour granularity for
    <=31-day ranges (matching caps_usage.model_facts cache keys). Shared between modelTokens.previous and
    antigravityTokens.previous so Overview never issues a second /v1/usage/users full-user scan for `prev`.
    """
    client = caps_client.client_for(ctx)
    if client is None:
        return None
    gran = "day" if prev.days > caps_usage.HOURLY_DAYS else "hour"
    params = {
        "start_time": caps_usage._iso_z(prev.start_ts()),
        "end_time": caps_usage._iso_z(prev.end_ts()),
        "granularity": gran,
        "group_by": "model,surface,project",
        "include": "none",
        "limit": caps_usage.FACTS_PAGE,
    }
    if ctx.selected_project != "all":
        params["project"] = ctx.selected_project
    try:
        reply = client.get_all(caps_usage.FACTS_PATH, params, max_pages=caps_usage.FACTS_MAX_PAGES)
    except caps_client.CapsApiError as err:
        caps_usage._failed(ctx, caps_usage.FACTS_PATH, err)
        return None
    caps_usage._note(ctx, caps_usage.FACTS_PATH, reply)
    data = reply.data if isinstance(reply.data, dict) else {}
    sources = (data.get("telemetry") or {}).get("token_sources") or {}
    platform = sources.get("gemini_platform") or sources.get("vertex_ai")
    rows = []
    has_row_attribution = False
    for item in data.get("data") or ():
        if not isinstance(item, dict):
            continue
        ts = parse_rfc3339(item.get("bucket_start"))
        if ts is None:
            continue
        day = ts.date() if gran == "day" else ts.astimezone(prev.tz).date()
        if not prev.contains(day):
            continue
        model = str(item.get("model") or "").strip()
        surface = str(item.get("surface") or "")
        if not model or surface not in ("antigravity", "gemini_platform", "vertex_ai"):
            continue
        total = to_int(item.get("total_tokens"))
        if "email" in item or "user" in item:
            has_row_attribution = True
            principal = item.get("email") if "email" in item else item.get("user")
            attr_total = total if principal else 0
        elif str(item.get("attribution") or "").strip().lower() == "unattributed":
            has_row_attribution = True
            attr_total = 0
        elif "unattributed_tokens" in item:
            has_row_attribution = True
            attr_total = max(0, total - to_int(item.get("unattributed_tokens")))
        else:
            attr_total = total
        rows.append({
            "model": model,
            "surface": "gemini_platform" if surface == "vertex_ai" else surface,
            "project": str(item.get("project") or "").strip().lower(),
            "total": total,
            "attributedTotal": attr_total,
        })
    # Caps API /v1/usage/facts drops person-less Antigravity rows upstream; only fall back to /v1/usage/users when
    # the response itself signals unattributed tokens in summary without per-row attribution fields (avoiding a
    # second full-user scan on every 90-day Overview load).
    summary_obj = data.get("summary") if isinstance(data.get("summary"), dict) else {}
    has_attribution = has_row_attribution or to_int(summary_obj.get("unattributed_tokens")) <= 0
    return {"rows": rows, "platformTokens": platform == "logs", "hasAttribution": has_attribution}


def people_with_requests(usage):
    """People with at least one request. Service accounts use tokens, but they are not users."""
    return sum(1 for u in usage.users.values() if u["requests"] > 0 and u.get("person", True))


def _prev_totals_from_cached_models(ctx, cached_data, need_models, need_agy):
    entries = cached_data.get("models") or {}
    status = cached_data.get("status") or {}
    disabled = set((ctx.settings.get("model_catalog") or {}).get("disabled_models") or ())
    any_tokens = bool(status.get("monitoring") or status.get("billing") or status.get("agy") or status.get("logs"))
    model_total = None
    if need_models and any_tokens:
        model_total = 0
        for key, entry in entries.items():
            if key in disabled:
                continue
            toks, _ = models_service._model_tokens(entry)
            model_total += int(toks.get("total") or 0)
    agy_total = None
    if need_agy and cached_data.get("capsApi"):
        agy_total = sum(int(v.get("tokens") or 0) for entry in entries.values()
                        for v in (entry.get("agy") or {}).values())
    return {"modelTokens": model_total, "agyTokens": agy_total}


def _prev_period_totals(ctx, prev, need_models, need_agy):
    """Computes only the scalar previous-period totals Overview needs (`modelTokens` and `antigravityTokens`).

    Skips unused `monitoring.invocation_counts(prev)`, `models.build_usage(prev)` (`model_flags`, `pricing_sync`,
    daily series), and the second `/v1/usage/users` scan for `prev`, while deduplicating the single `/v1/usage/facts`
    call across both KPIs.
    """
    has_caps = caps_client.client_for(ctx) is not None
    need_caps_agy = bool(need_agy and has_caps)
    if not need_models and not need_caps_agy:
        return {"modelTokens": None, "agyTokens": None}

    cache = getattr(getattr(ctx, "app", None), "cache", None)
    if cache is not None and hasattr(cache, "get"):
        m_key = ("memo", "models_usage", ctx.version, ctx.selected_project, prev)
        hit, cached = cache.get(m_key)
        if hit and isinstance(cached, tuple) and cached and isinstance(cached[0], dict):
            if not need_caps_agy or cached[0].get("capsApi"):
                return _prev_totals_from_cached_models(ctx, cached[0], need_models, need_caps_agy)

    def compute(c):
        bsrc = c.billing_source() if need_models else None
        sub_tasks = {}
        if has_caps and (need_models or need_caps_agy):
            sub_tasks["caps"] = lambda: _prev_caps_facts(c, prev)
        if need_models:
            if bsrc is not None:
                sub_tasks["billing"] = lambda: models_service.billing_rows(c, bsrc, prev, per_bucket=False,
                                                                           include_project=True)
            if not has_caps:
                sub_tasks["tokens"] = lambda: monitoring.token_counts(c, prev.start_ts(), prev.end_ts())
        sub = c.run(sub_tasks)

        caps_data = None
        if "caps" in sub:
            ok_c, val_c = sub["caps"]
            if ok_c:
                caps_data = val_c
            else:
                raise val_c

        agy_total = None
        if need_caps_agy and caps_data is not None:
            # Align previous-period Antigravity total with current-period usage_object (attributed rows only).
            # /v1/usage/facts grouped by model,surface,project lacks attribution fields; read usage_object when
            # non-zero Antigravity rows have no attribution metadata.
            if caps_data.get("hasAttribution", True):
                agy_total = sum(r.get("attributedTotal", r["total"]) for r in caps_data["rows"]
                                if r["surface"] == "antigravity")
            else:
                raw_agy = sum(r["total"] for r in caps_data["rows"] if r["surface"] == "antigravity")
                if raw_agy == 0:
                    agy_total = 0
                else:
                    prev_agy = caps_usage.usage_object(c, prev)
                    if prev_agy is not None and prev_agy.ok:
                        agy_total = sum(u["tokens"] for u in prev_agy.users.values())
                    else:
                        agy_total = None

        if not need_models:
            return {"modelTokens": None, "agyTokens": agy_total}

        caps_platform = bool(caps_data and caps_data.get("platformTokens"))
        if has_caps and not caps_platform:
            sub["tokens"] = c.run({"tokens": lambda: monitoring.token_counts(c, prev.start_ts(), prev.end_ts())})["tokens"]
        status = {"billing": bsrc is not None, "monitoring": False, "agy": False, "logs": False}
        per_model = {}

        def bucket(key):
            return per_model.setdefault(key, {"mon": None, "logs": 0, "billing": 0.0, "unmonitored": 0.0, "agy": 0,
                                              "monitored_by_project": {}, "logged_projects": set()})

        if "billing" in sub:
            ok_b, rows = sub["billing"]
            if ok_b and rows is not None:
                c.add_source(bsrc.label)
                for row in rows:
                    sku = row.get("sku") or ""
                    service = row.get("service") or ""
                    if billing_service.is_excluded(sku, c.excluded_patterns) or billing_service.is_excluded(service, c.excluded_patterns):
                        continue
                    info = models_service.parse_sku(sku, service)
                    if info is None or info["product"]:
                        continue
                    measure = models_service.classify_measure(sku, row.get("unit"), row.get("pricing_unit"))
                    if not measure.endswith("tokens"):
                        continue
                    amount = to_float(row.get("amount")) or 0.0
                    entry = bucket(info["key"])
                    entry["billing"] += amount
                    if not models_service._monitored_service(service):
                        entry["unmonitored"] += amount
                    elif row.get("project"):
                        pid = str(row["project"]).strip().lower()
                        entry["monitored_by_project"][pid] = entry["monitored_by_project"].get(pid, 0.0) + amount
            else:
                status["billing"] = False
                if not ok_b:
                    c.warn_error(bsrc.label, rows, "The billing export table")

        if "tokens" in sub:
            ok_t, val_t = sub["tokens"]
            if ok_t and not caps_platform:
                status["monitoring"] = True
                counts, _split = val_t
                if counts:
                    c.add_source("monitoring:%s" % monitoring.TOKEN_METRIC)
                for raw_id, entry_counts in (counts or {}).items():
                    key = models_service.normalize_model_id(raw_id)
                    if not key:
                        continue
                    entry = bucket(key)
                    entry["mon"] = (entry["mon"] or 0) + sum((entry_counts.get("total") or {}).values())
            elif not ok_t:
                c.warn_error("monitoring:%s" % monitoring.TOKEN_METRIC, val_t, "Cloud Monitoring token metrics")

        if caps_data is not None:
            status["agy"] = True
            if caps_platform:
                status["logs"] = True
            for row in caps_data["rows"]:
                key = models_service.normalize_model_id(row["model"])
                if not key:
                    continue
                if row["surface"] == "antigravity":
                    bucket(key)["agy"] += row["total"]
                elif caps_platform:
                    entry = bucket(key)
                    entry["logs"] += row["total"]
                    entry["logged_projects"].add(str(row.get("project") or "").strip().lower())

        any_tokens = bool(status["monitoring"] or status["billing"] or status["agy"] or status["logs"])
        if not any_tokens:
            return {"modelTokens": None, "agyTokens": agy_total}

        disabled = set((c.settings.get("model_catalog") or {}).get("disabled_models") or ())
        model_total = 0
        for key, entry in per_model.items():
            if key in disabled or billing_service.is_excluded(key.replace("-", " "), c.excluded_patterns):
                continue
            if entry["mon"] is not None:
                model_total += int(entry["mon"] + entry["unmonitored"]) + entry["agy"]
            elif entry["logs"]:
                logged = entry["logged_projects"]
                unlogged = 0
                if "" not in logged:
                    unlogged = sum(int(round(float(amt or 0))) for pid, amt in entry["monitored_by_project"].items()
                                   if pid not in logged)
                model_total += int(entry["logs"] + entry["unmonitored"]) + unlogged + entry["agy"]
            else:
                model_total += int(entry["billing"]) + entry["agy"]
        return {"modelTokens": model_total, "agyTokens": agy_total}

    return ctx.memo("overview_prev_totals", (prev, bool(need_models), bool(need_caps_agy)), compute)


def summary(ctx):
    rng = ctx.range
    prev = rng.previous()
    mods = ctx.settings["modules"]
    has_caps = caps_client.client_for(ctx) is not None
    need_models = bool(mods.get("model_usage"))
    need_agy = bool(mods.get("antigravity"))
    tasks = {}
    if mods.get("gemini_enterprise"):
        def ge_part():
            msrc, asrc = ge_service.ge_sources(ctx)
            if not msrc and not asrc:
                return None
            sub = ctx.run({
                "kpi": lambda: ge_service.ge_kpis(ctx, msrc, asrc, rng),
                "top": lambda: ge_service._top_users(ctx, msrc, asrc, rng),
            })
            ok_k, kpi = sub["kpi"]
            if not ok_k:
                raise kpi
            ok_t, top = sub["top"]
            if not ok_t:
                raise top
            return {"kpi": kpi, "top": top, "msrc": msrc, "asrc": asrc}
        tasks["ge"] = ge_part
        tasks["licenses"] = lambda: ctx.memo("licenses", "global", lambda c: ge_service.licenses(c), ttl=300)
    if need_models:
        tasks["models"] = lambda: models_service.build_usage(
            ctx, rng, ctx.memo("models_usage", rng, lambda c: models_service.usage_data(c, rng)))
    if need_models or (need_agy and has_caps):
        tasks["prev_totals"] = lambda: _prev_period_totals(ctx, prev, need_models, need_agy)
    if mods.get("finops"):
        tasks["spend"] = lambda: finops_service.ai_spend(ctx, rng)
    if mods.get("model_armor"):
        def armor_part():
            src = ctx.audit_source(ARMOR_OPS)
            return armor_service.armor_totals(ctx, src, rng) if src else None
        tasks["armor"] = armor_part
    if mods.get("agent_registry"):
        tasks["agents"] = lambda: ctx.memo("registry_data", rng, lambda c: agents_service.registry_data(c, rng))
    if mods.get("notebooklm"):
        def nb_part():
            src = ctx.audit_source(AUDIT_DATA_ACCESS)
            return nb_service.nb_totals(ctx, src, rng) if src else None
        tasks["nb"] = nb_part
    if need_agy:
        if has_caps:
            # Antigravity tokens per person from the Caps API (Usage-shaped, so the KPI code below is unchanged).
            tasks["agy"] = lambda: caps_usage.usage_object(ctx, rng)
        else:
            caps_usage.warn_not_configured(ctx)   # Antigravity usage comes only from the Caps API
        tasks["actions"] = lambda: governance.audit_entries(ctx, 10)
    res = ctx.run_composite(tasks)

    labels = {
        "ge": ("bigquery:%s.%s" % (ctx.audit_dataset, ge_service.GE_MESSAGE), "Gemini Enterprise activity"),
        "licenses": ("api:discoveryengine.licenseConfigs", "The Discovery Engine license API"),
        "models": ("model_usage", "Model usage"), "prev_totals": ("model_usage", "Previous period usage"),
        "spend": ("bigquery:%s" % ctx.ws["billing"].get("dataset"), "The billing export table"),
        "armor": ("bigquery:%s.%s" % (ctx.audit_dataset, ARMOR_OPS), "Model Armor logs"),
        "agents": ("api:aiplatform.reasoningEngines", "The agent registry"),
        "nb": ("bigquery:%s.%s" % (ctx.audit_dataset, AUDIT_DATA_ACCESS), "Gemini Notebook audit logs"),
        "agy": ("antigravity", "Antigravity usage"),
        "actions": ("logging:governance-audit", "The governance audit log"),
    }

    def get(name):
        if name not in res:
            return None
        ok, value = res[name]
        if ok:
            return value
        source, what = labels.get(name, (name, name))
        ctx.warn_error(source, value, what)
        return None

    ge = get("ge")
    lic = get("licenses")
    models = get("models")
    prev_totals = get("prev_totals") or {}
    spend = get("spend")
    armor = get("armor")
    reg = get("agents")
    nb = get("nb")
    agy = get("agy")
    actions = get("actions")

    kpis = {}
    ge_disabled = not mods.get("gemini_enterprise")
    dataset_ready = False
    if (ge is None and not ge_disabled) or (armor is None and mods.get("model_armor")) or (nb is None and mods.get("notebooklm")):
        dataset_ready = bool(ctx.audit_dataset_ready() and not ctx.has_transient_warning())
        if dataset_ready:
            ctx.add_source("bigquery:%s" % ctx.audit_dataset)
    zeros = [0] * len(rng.buckets())
    if ge and ge["kpi"]:
        cur = ge["kpi"]["totals"].get("cur", {})
        before = ge["kpi"]["totals"].get("prev", {})
        caps_m = ge["kpi"]["caps_m"] or {}
        kpis["activeUsers"] = _kpi(to_int(cur.get("users")), to_int(before.get("users")))
        if ge_service.prompt_caps(caps_m, ge["kpi"]["caps_a"])[0]:
            kpis["prompts"] = _kpi(to_int(cur.get("prompts")), to_int(before.get("prompts")))
        else:
            kpis["prompts"] = _kpi()
    elif not ge_disabled and dataset_ready and "ge" in res and res["ge"][0]:
        kpis["activeUsers"] = _kpi(0, 0)
        kpis["prompts"] = _kpi(0, 0)
    else:
        kpis["activeUsers"] = _kpi(disabled=ge_disabled)
        kpis["prompts"] = _kpi(disabled=ge_disabled)
    kpis["licenses"] = {"purchased": lic["purchased"] if lic else None, "assigned": lic["assigned"] if lic else None,
                        "activeUsers": kpis["activeUsers"]["value"], "disabled": ge_disabled}
    if models is not None:
        kpis["modelTokens"] = _kpi(models["totals"]["tokens"]["total"],
                                   prev_totals.get("modelTokens"),
                                   source=models["tokenSource"])
        if models["tokenSource"] == "mixed":
            kpis["modelTokens"]["source"] = "monitoring"
    else:
        kpis["modelTokens"] = _kpi(disabled=not mods.get("model_usage"), source=None)
    if spend is not None:
        kpis["aiSpend"] = {"gross": spend["gross"], "credits": spend["credits"], "net": spend["net"],
                           "previousNet": spend["previousNet"], "currency": spend["currency"],
                           "hasCredits": spend["hasCredits"], "costSource": spend.get("costSource") or "billing_export",
                           "estimated": spend.get("costSource") == "token_estimate", "disabled": False}
    else:
        kpis["aiSpend"] = {"gross": None, "credits": None, "net": None, "previousNet": None, "currency": "USD",
                           "hasCredits": None, "costSource": None, "estimated": False,
                           "disabled": not mods.get("finops")}
    if armor is not None:
        cur = armor["totals"].get("cur", {})
        before = armor["totals"].get("prev", {})
        verdict = armor["caps"]["verdict"]
        kpis["armorBlocks"] = _kpi(to_int(cur.get("blocked")) if verdict else None,
                                   to_int(before.get("blocked")) if verdict else None,
                                   operations=to_int(cur.get("ops")))
    elif mods.get("model_armor") and dataset_ready and "armor" in res and res["armor"][0]:
        kpis["armorBlocks"] = _kpi(0, 0, operations=0)
    else:
        kpis["armorBlocks"] = _kpi(disabled=not mods.get("model_armor"), operations=None)
    if reg is not None and reg.get("available"):
        items = reg["agents"]
        kpis["agents"] = {"total": len(items), "active": sum(1 for a in items if a["status"] == "active"),
                          "idle": sum(1 for a in items if a["status"] == "idle"),
                          "deprecationCandidates": sum(1 for a in items if a["status"] == "deprecation_candidate"),
                          "disabled": False}
    else:
        kpis["agents"] = {"total": None, "active": None, "idle": None, "deprecationCandidates": None,
                          "disabled": not mods.get("agent_registry")}
    if nb is not None:
        totals, _ = nb
        kpis["notebooklmPrompts"] = _kpi(to_int(totals.get("cur", {}).get("prompts")),
                                         to_int(totals.get("prev", {}).get("prompts")))
    elif mods.get("notebooklm") and dataset_ready and "nb" in res and res["nb"][0]:
        kpis["notebooklmPrompts"] = _kpi(0, 0)
    else:
        kpis["notebooklmPrompts"] = _kpi(disabled=not mods.get("notebooklm"))
    if agy is not None and agy.ok:
        prev_tokens = prev_totals.get("agyTokens")
        kpis["antigravityTokens"] = _kpi(sum(u["tokens"] for u in agy.users.values()), prev_tokens,
                                         users=people_with_requests(agy))
    else:
        kpis["antigravityTokens"] = _kpi(disabled=not mods.get("antigravity"), users=None)

    # Timelines and lists are null unless their source succeeded.
    spend_trend = None
    if spend is not None:
        series = [timeutil.series("gross", "Gross", spend["grossSeries"])]
        if spend.get("hasCredits") or spend.get("costSource") != "token_estimate":
            series.append(timeutil.series("net", "Net", spend["netSeries"]))
        spend_trend = timeutil.timeline(rng, series)
    token_trend = None
    if models is not None and models.get("tokenTrend") is not None:
        series = models["tokenTrend"]["series"]
        ranked = sorted(series, key=lambda s: -sum(s["values"]))
        top, rest = ranked[:6], ranked[6:]
        out_series = [dict(s) for s in top]
        if rest:
            out_series.append(timeutil.series("other", "Other",
                                              [sum(s["values"][i] for s in rest) for i in range(len(rng.buckets()))]))
        token_trend = timeutil.timeline(rng, out_series)
    armor_trend = None
    if armor is not None:
        armor_series = [timeutil.series("operations", "Operations", bucket_values(rng, armor["buckets"], "ops"))]
        if armor["caps"]["verdict"]:
            armor_series.append(timeutil.series("blocked", "Blocked", bucket_values(rng, armor["buckets"], "blocked")))
        armor_trend = timeutil.timeline(rng, armor_series)
    elif mods.get("model_armor") and dataset_ready and "armor" in res and res["armor"][0]:
        armor_trend = timeutil.timeline(rng, [
            timeutil.series("operations", "Operations", list(zeros)),
            timeutil.series("blocked", "Blocked", list(zeros)),
        ])
    top_users = None
    if ge and ge["top"] is not None:
        top_users = []
        agy_users = agy.users if (agy is not None and agy.ok) else {}
        for item in ge["top"][:10]:
            top_users.append({"uid": item["uid"], "email": item["email"], "prompts": item["prompts"],
                              "agentCalls": item["agentCalls"],
                              "antigravityTokens": (agy_users.get(item["email"]) or {}).get("tokens", 0)
                              if agy is not None and agy.ok else None})
    elif not ge_disabled and dataset_ready and "ge" in res and res["ge"][0]:
        top_users = []
    recent = None if actions is None else []
    for item in (actions or [])[:10]:
        recent.append({"time": item["time"], "actor": item["actor"], "action": item["action"],
                       "target": item["target"], "result": item["result"]})
    return {"kpis": kpis, "spendTrend": spend_trend, "tokenTrend": token_trend, "armorTrend": armor_trend,
            "topUsers": top_users, "recentActions": recent}


def summary_viewer_view(data):
    """GET /api/v1/overview/summary for viewers and guests: drops recentActions (governance audit log is
    admin-only) without mutating the cached payload."""
    if not isinstance(data, dict):
        return data
    out = dict(data)
    out["recentActions"] = None
    return out
