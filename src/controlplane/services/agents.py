"""Agent Registry and Agent Deployments."""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import logging
import re

from .. import config, identity as _identity, timeutil
from ..gcp import GcpError
from ..security import uid_for
from . import base as _base
from .base import (AUDIT_ACTIVITY, AUDIT_DATA_ACCESS, GE_ACTIVITY, discovery_host, iso, money, parse_rfc3339,
                   range_params, to_float, to_int)
from .billing import billing_fields
from .gemini_enterprise import AGENT_NAMES_CTE, act_ctes, agent_label
from .notebooklm import audit_fields

LOG = logging.getLogger("controlplane.agents")

_NO_SOURCE = object()
_SRC_ERR = object()

ENGINE_NAME_RE = re.compile(r"^projects/[A-Za-z0-9\-]+/locations/[a-z0-9\-]+/collections/[A-Za-z0-9_\-]+/engines/"
                            r"[A-Za-z0-9_\-]+$")
ASSISTANT_NAME_RE = re.compile(r"^projects/[A-Za-z0-9\-]+/locations/[a-z0-9\-]+/collections/[A-Za-z0-9_\-]+/engines/"
                               r"[A-Za-z0-9_\-]+/assistants/[A-Za-z0-9_\-]+$")
MAX_ENGINES = 25
MAX_REASONING_REST_CALLS = 20
MAX_DISCOVERY_REST_CALLS = 20
ATTRIBUTION_NOTE = ("Model calls per identity are exact (Cloud Audit Logs). Tokens and cost are allocated "
                    "proportionally by call share of each model.")
MODEL_METHOD_RE = r"(GenerateContent|StreamGenerateContent|Predict|RawPredict|StreamRawPredict|ChatCompletions)"


de_host = discovery_host


def _short_after(name, marker):
    if not name or marker not in name:
        return None
    return name[name.index(marker):]


def _agent_type_de(agent):
    keys = " ".join(k.lower() for k in agent.keys())
    if "adkagent" in keys or "adk_agent" in keys:
        return "ADK"
    if "a2aagent" in keys or "a2a_agent" in keys:
        return "A2A"
    if "dialogflow" in keys:
        return "Dialogflow"
    if "managedagent" in keys or "managed_agent" in keys:
        return "Built-in"
    if "lowcode" in keys or "nocode" in keys or "low_code" in keys:
        return "No-code"
    return None


# ---------------------------------------------------------------------------
# API inventory
# ---------------------------------------------------------------------------

def reasoning_engines(ctx):
    regions = [r for r in (ctx.ws.get("agent_engine_regions") or []) if config.LOCATION_RE.match(r or "")]
    proj_limit = _base.rest_fanout_limit(MAX_REASONING_REST_CALLS, len(regions))
    projects, total_projects, truncated_projects = _base.rest_fanout_projects(ctx, limit=proj_limit)
    if truncated_projects:
        _base.warn_rest_truncated(ctx, "api:aiplatform.reasoningEngines", len(projects), total_projects,
                                  "Agent Engine inventory")
    tasks = {}
    for project in projects:
        for region in regions:
            url = "https://%s-aiplatform.googleapis.com/v1/projects/%s/locations/%s/reasoningEngines" % (
                region, project, region)
            tasks[(project, region)] = (lambda u=url: _base.paginate(
                ctx, u, items_key="reasoningEngines", page_size=100, max_pages=10))
    engines = []
    ok_count = 0
    res = ctx.run(tasks)
    for (project, region), (ok, value) in res.items():
        if not ok:
            if project == ctx.project:
                ctx.warn_error("api:aiplatform.reasoningEngines", value, "Agent Engine (Gemini Platform) in %s" % region)
            continue
        ok_count += 1
        ctx.add_source("api:aiplatform.reasoningEngines")
        items, truncated = value
        if truncated and project == ctx.project:
            ctx.warn("api:aiplatform.reasoningEngines", "truncated", "Only the first 1000 reasoning engines per "
                                                                     "region are listed.")
        for item in items:
            if isinstance(item, dict) and item.get("name"):
                enriched = dict(item, _project=project)
                engines.append((region, enriched))
    return engines, ok_count


def _engine_agents(ctx, location, engine_name, warn=True):
    host = de_host(location)
    out = []
    assistants, _ = _base.paginate(ctx, "%s/v1alpha/%s/assistants" % (host, engine_name),
                                   items_key="assistants", max_pages=3)
    valid = []
    for assistant in assistants:
        name = (assistant or {}).get("name") or ""
        if not ASSISTANT_NAME_RE.match(name):
            continue
        valid.append((name, assistant))
    if len(valid) <= 1:
        for name, assistant in valid:
            out.append(("assistant", assistant))
            try:
                agents, _ = _base.paginate(ctx, "%s/v1alpha/%s/agents" % (host, name),
                                           items_key="agents", page_size=100, max_pages=5)
            except GcpError as err:
                if warn:
                    ctx.warn_error("api:discoveryengine.agents", err, "Discovery Engine agents")
                continue
            for agent in agents:
                if isinstance(agent, dict) and agent.get("name"):
                    out.append(("agent", agent))
        return out

    def _fetch_one(asst_name):
        return _base.paginate(ctx, "%s/v1alpha/%s/agents" % (host, asst_name),
                              items_key="agents", page_size=100, max_pages=5)

    fetched = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(valid)), thread_name_prefix="cp-de-asst") as pool:
        futs = {pool.submit(_fetch_one, name): name for name, _ in valid}
        for fut in concurrent.futures.as_completed(futs):
            name = futs[fut]
            try:
                fetched[name] = (True, fut.result()[0])
            except GcpError as err:
                fetched[name] = (False, err)
    for name, assistant in valid:
        out.append(("assistant", assistant))
        ok, payload = fetched.get(name, (False, None))
        if not ok:
            if warn and isinstance(payload, GcpError):
                ctx.warn_error("api:discoveryengine.agents", payload, "Discovery Engine agents")
            continue
        for agent in payload or ():
            if isinstance(agent, dict) and agent.get("name"):
                out.append(("agent", agent))
    return out


def discovery_agents(ctx):
    from . import ge_features
    locations = [l for l in (ctx.ws.get("discovery_engine_locations") or []) if config.LOCATION_RE.match(l or "")]
    proj_limit = _base.rest_fanout_limit(MAX_DISCOVERY_REST_CALLS, len(locations))
    projects, total_projects, truncated_projects = _base.rest_fanout_projects(ctx, limit=proj_limit)
    if truncated_projects:
        _base.warn_rest_truncated(ctx, "api:discoveryengine.engines", len(projects), total_projects,
                                  "Discovery Engine agent inventory")
    found = []
    ok_count = 0
    loc_tasks = {}
    for project in projects:
        for location in locations:
            if ge_features._is_de_disabled(ctx, project, location):
                continue
            url = "%s/v1alpha/projects/%s/locations/%s/collections/default_collection/engines" % (
                de_host(location), project, location)
            loc_tasks[(project, location)] = (lambda u=url: _base.paginate(
                ctx, u, items_key="engines", page_size=100, max_pages=3))
    loc_res = ctx.run(loc_tasks)
    engine_tasks = {}
    engine_meta = {}
    ordered_items = sorted(loc_res.items(), key=lambda kv: (kv[0][0] != ctx.project, kv[0][0], kv[0][1]))
    for (project, location), (ok, value) in ordered_items:
        is_primary = project == ctx.project
        if not ok:
            if isinstance(value, GcpError) and ge_features._api_disabled(value):
                ge_features._mark_de_disabled(ctx, project, location)
            if is_primary:
                ctx.warn_error("api:discoveryengine.engines", value, "Discovery Engine in %s" % location)
            continue
        ctx.add_source("api:discoveryengine.engines")
        ok_count += 1
        engines, _ = value
        engine_by_name = {e.get("name"): e for e in engines if isinstance(e, dict) and ENGINE_NAME_RE.match(e.get("name") or "")}
        names = list(engine_by_name.keys())
        if len(names) > MAX_ENGINES and is_primary:
            ctx.warn("api:discoveryengine.engines", "truncated", "Only the first %d engines are inspected." % MAX_ENGINES)
        for name in names[:MAX_ENGINES]:
            if len(engine_tasks) >= MAX_ENGINES:
                break
            key = (project, location, name)
            engine_meta[key] = engine_by_name[name]
            engine_tasks[key] = (lambda n=name, loc=location, w=is_primary: _engine_agents(ctx, loc, n, warn=w))
    for (project, location, name), (ok, value) in ctx.run(engine_tasks).items():
        is_primary = project == ctx.project
        eng = engine_meta[(project, location, name)]
        if not ok:
            if eng.get("solutionType") == "SOLUTION_TYPE_SEARCH":
                found.append((location, "search_engine", dict(eng, _project=project)))
            elif is_primary:
                ctx.warn_error("api:discoveryengine.agents", value, "Discovery Engine assistants")
            continue
        ctx.add_source("api:discoveryengine.agents")
        if not value and eng.get("solutionType") == "SOLUTION_TYPE_SEARCH":
            found.append((location, "search_engine", dict(eng, _project=project)))
        for kind, item in value:
            found.append((location, kind, dict(item, _project=project)))
    return found, ok_count


# ---------------------------------------------------------------------------
# Activity enrichment
# ---------------------------------------------------------------------------

def _lookback_start(ctx, rng):
    dep = int(ctx.settings["agent_lifecycle"]["deprecation_days"])
    look = max(dep, 90) + 1
    start = min(rng.start_ts(), rng.end_ts() - dt.timedelta(days=look))
    return start


def activity_calls(ctx, rng, asrc):
    ctes, caps = act_ctes(asrc, start_param="look_start_ts")
    if not caps["agent"]:
        return {}
    sql = ("WITH %s,\n%s\nSELECT c.agent_id, ANY_VALUE(n.agent_name) AS agent_name, "
           "COUNTIF(c.ts >= @start_ts AND c.ts < @end_ts) AS calls, MAX(c.ts) AS last_call "
           "FROM act c LEFT JOIN act_names n ON n.agent_ref = c.agent_id WHERE c.agent_id IS NOT NULL "
           "GROUP BY c.agent_id" % (",\n".join(ctes), AGENT_NAMES_CTE))
    params = range_params(rng, with_prev=False)
    params["look_start_ts"] = _lookback_start(ctx, rng)
    params["sfx_start"] = (params["look_start_ts"] - dt.timedelta(days=1)).strftime("%Y%m%d")
    rows = ctx.query(sql, params, "agent_registry")
    return {r["agent_id"]: dict(r, agent_name=agent_label(r["agent_id"], r.get("agent_name")))
            for r in rows if r.get("agent_id")}


def agent_directory(ctx):
    """{agent id: display name} for Gemini Enterprise agents in the configured locations.

    Best effort and silent: it only names agents seen in activity logs; the registry page reports listing errors.
    Uses ctx.run internally, so call it from a request thread or a run_composite task, never from ctx.run tasks."""
    def load(child):
        names = {}
        try:
            found, _ = child.memo("discovery_agents", "all", discovery_agents, ttl=300)
        except Exception:  # pylint: disable=broad-except
            found = []
        for _location, kind, obj in found:
            if kind == "agent" and obj.get("displayName"):
                names[(obj.get("name") or "").rsplit("/", 1)[-1]] = obj["displayName"]
        del child.warnings[:]
        child.sources.clear()
        return names
    return ctx.memo("agent_directory", (), load)


def engine_calls(ctx, rng, dsrc):
    f = audit_fields(dsrc)
    if not (f["method"] and f["resource"]):
        return {}
    sql = ("WITH %s\nSELECT REGEXP_EXTRACT(%s, r'reasoningEngines/([^/:]+)') AS engine, "
           "COUNTIF(%s >= @start_ts) AS calls, COUNTIF(%s >= @prev_start_ts AND %s < @start_ts) AS prev_calls, "
           "COUNT(DISTINCT IF(%s >= @start_ts, %s, NULL)) AS callers, "
           "COUNTIF(%s >= @start_ts AND IFNULL(%s, 0) != 0) AS errors, MAX(%s) AS last_call\n"
           "FROM da_src t WHERE %s LIKE '%%ReasoningEngineExecutionService%%' GROUP BY engine"
           % (dsrc.cte("da_src", start="look_start_ts"), f["resource"], f["ts"], f["ts"], f["ts"], f["ts"],
              f["principal"] or "CAST(NULL AS STRING)", f["ts"], f["code"] or "0", f["ts"], f["method"]))
    params = range_params(rng)
    params["look_start_ts"] = min(_lookback_start(ctx, rng), params["prev_start_ts"])
    params["sfx_start"] = (params["look_start_ts"] - dt.timedelta(days=1)).strftime("%Y%m%d")
    rows = ctx.query(sql, params, "agent_registry")
    return {r["engine"]: r for r in rows if r.get("engine")}


def creation_events(ctx, rng, asrc):
    f = audit_fields(asrc)
    if not (f["method"] and f["resource"]):
        return []
    resource = "IFNULL(%s, '')" % f["resource"]
    response = "IFNULL(%s, '')" % f["response"] if f["response"] else "''"
    sql = ("WITH %s\nSELECT %s AS ts, LOWER(%s) AS principal, "
           "COALESCE(REGEXP_EXTRACT(%s, r'reasoningEngines/([^/:]+)'), REGEXP_EXTRACT(%s, r'reasoningEngines/([^/\"]+)')) "
           "AS engine, COALESCE(REGEXP_EXTRACT(%s, r'/agents/([^/:]+)'), REGEXP_EXTRACT(%s, r'/agents/([^/\"]+)')) AS agent\n"
           "FROM ac_src t WHERE %s LIKE '%%CreateReasoningEngine%%' OR %s LIKE '%%AgentService.CreateAgent%%' "
           "OR %s LIKE '%%CreateAgent%%'\nORDER BY ts DESC LIMIT 5000"
           % (asrc.cte("ac_src", start="create_start_ts"), f["ts"], f["principal"] or "CAST(NULL AS STRING)",
              resource, response, resource, response, f["method"], f["method"], f["method"]))
    params = range_params(rng, with_prev=False)
    params["create_start_ts"] = min(rng.start_ts(), rng.end_ts() - dt.timedelta(days=400))
    params["sfx_start"] = (params["create_start_ts"] - dt.timedelta(days=1)).strftime("%Y%m%d")
    return ctx.query(sql, params, "agent_registry")


# ---------------------------------------------------------------------------
# GET /api/v1/agent-platform/registry
# ---------------------------------------------------------------------------

def _status(days_idle, thresholds):
    if days_idle is None:
        return "idle"
    if days_idle >= thresholds["deprecationDays"]:
        return "deprecation_candidate"
    if days_idle >= thresholds["idleDays"]:
        return "idle"
    return "active"


def _run_audit_task(ctx, logical, fn):
    src = ctx.audit_source(logical)
    if not src:
        return _NO_SOURCE, None
    try:
        return fn(src), src.label
    except Exception as err:  # pylint: disable=broad-except
        return (_SRC_ERR, err), src.label


def registry_data(ctx, rng):
    lifecycle = ctx.settings["agent_lifecycle"]
    thresholds = {"idleDays": int(lifecycle["idle_days"]), "deprecationDays": int(lifecycle["deprecation_days"])}
    tasks = {
        "engines": lambda: ctx.memo("reasoning_engines", "all", reasoning_engines, ttl=300),
        "de": lambda: ctx.memo("discovery_agents", "all", discovery_agents, ttl=300),
        "activity": lambda: _run_audit_task(ctx, GE_ACTIVITY, lambda s: activity_calls(ctx, rng, s)),
        "engine_calls": lambda: _run_audit_task(ctx, AUDIT_DATA_ACCESS, lambda s: engine_calls(ctx, rng, s)),
        "created": lambda: _run_audit_task(ctx, AUDIT_ACTIVITY, lambda s: creation_events(ctx, rng, s)),
    }
    res = ctx.run(tasks)

    succeeded = set()

    def take(name, default, what):
        if name not in res:
            return default
        ok, value = res[name]
        if ok:
            succeeded.add(name)
            return value
        ctx.warn_error("api", value, what)
        return default

    def take_audit(name, default, what):
        if name not in res:
            return default
        ok, value = res[name]
        if not ok:
            ctx.warn_error("api", value, what)
            return default
        payload, label = value
        if payload is _NO_SOURCE:
            return default
        if isinstance(payload, tuple) and len(payload) == 2 and payload[0] is _SRC_ERR:
            ctx.warn_error(label or "api", payload[1], what)
            return default
        succeeded.add(name)
        if label:
            ctx.add_source(label)
        return payload

    engines, engine_ok = take("engines", ([], 0), "Agent Engine (Gemini Platform)")
    de_items, de_ok = take("de", ([], 0), "Discovery Engine")
    activity = take_audit("activity", {}, "Gemini Enterprise activity logs")
    ecalls = take_audit("engine_calls", {}, "Cloud Audit data access logs")
    created = take_audit("created", [], "Cloud Audit activity logs")
    available = bool(engine_ok or de_ok or "activity" in succeeded)
    creation_available = "created" in succeeded
    activity_ok = "activity" in succeeded
    engine_calls_ok = "engine_calls" in succeeded

    owners = {}
    for row in sorted(created, key=lambda r: r.get("ts") or dt.datetime.min.replace(tzinfo=dt.timezone.utc)):
        for key in (("engine", row.get("engine")), ("agent", row.get("agent"))):
            if key[1] and key not in owners:
                owners[key] = row.get("principal")
    today = timeutil.today_in(ctx.tz_name)
    tz = timeutil.get_zone(ctx.tz_name)
    agents = []
    matched_activity = set()

    def finish(item, last_call):
        update = parse_rfc3339(item.get("updateTime")) or parse_rfc3339(item.get("createTime"))
        candidates = [t for t in (update, last_call) if t is not None]
        last = max(candidates) if candidates else None
        item["lastActivity"] = iso(last)
        item["daysIdle"] = (today - last.astimezone(tz).date()).days if last else None
        item["status"] = _status(item["daysIdle"], thresholds)
        agents.append(item)

    for region, engine in engines:
        name = engine.get("name")
        engine_id = name.rsplit("/", 1)[-1]
        spec = engine.get("spec") or {}
        framework = (spec.get("agentFramework") or "").lower()
        atype = "ADK" if "adk" in framework else ("A2A" if "a2a" in framework else "Reasoning Engine")
        calls = ecalls.get(engine_id) or {}
        proj = engine.get("_project") or ctx.project
        item = {"id": "reasoningEngines/%s" % engine_id, "name": engine.get("displayName") or engine_id,
                "description": engine.get("description") or "", "platform": "agent_engine", "type": atype,
                "project": proj, "region": region, "owner": owners.get(("engine", engine_id)),
                "identity": spec.get("effectiveIdentity") or spec.get("serviceAccount") or None,
                "createTime": iso(parse_rfc3339(engine.get("createTime"))),
                "updateTime": iso(parse_rfc3339(engine.get("updateTime"))),
                "calls": to_int(calls.get("calls")) if engine_calls_ok else None, "resourceName": name}
        finish(item, calls.get("last_call"))
    for location, kind, obj in de_items:
        name = obj.get("name") or ""
        short = _short_after(name, "engines/") or name
        if kind == "assistant":
            atype = "Assistant"
            calls = {}
        else:
            atype = _agent_type_de(obj)
            agent_id = name.rsplit("/", 1)[-1]
            calls = activity.get(agent_id) or {}
            if calls:
                matched_activity.add(agent_id)
        proj = obj.get("_project") or ctx.project
        item = {"id": short, "name": obj.get("displayName") or name.rsplit("/", 1)[-1],
                "description": obj.get("description") or "", "platform": "gemini_enterprise", "type": atype,
                "project": proj, "region": location,
                "owner": owners.get(("agent", name.rsplit("/", 1)[-1])) if kind == "agent" else None,
                "identity": None, "createTime": iso(parse_rfc3339(obj.get("createTime"))),
                "updateTime": iso(parse_rfc3339(obj.get("updateTime"))),
                "calls": to_int(calls.get("calls")) if (kind != "assistant" and activity_ok) else None,
                "resourceName": name}
        finish(item, calls.get("last_call"))
    for agent_id, row in activity.items():
        if agent_id in matched_activity:
            continue
        item = {"id": "observed/%s" % agent_id, "name": row.get("agent_name") or agent_id, "description": "",
                "platform": "gemini_enterprise_observed", "type": None, "project": ctx.project, "region": None,
                "owner": owners.get(("agent", agent_id)), "identity": None, "createTime": None, "updateTime": None,
                "calls": to_int(row.get("calls")), "resourceName": None}
        finish(item, row.get("last_call"))
    agents.sort(key=lambda a: (-(a["calls"] or 0), a["name"] or ""))

    created_in_range = [r for r in created if r.get("ts") and rng.start_ts() <= r["ts"] < rng.end_ts()]
    trend_pairs = [(r["ts"].astimezone(tz).date(), 1) for r in created_in_range]
    creators = {}
    for row in created_in_range:
        principal = row.get("principal")
        if not principal:
            continue
        entry = creators.setdefault(principal, {"uid": uid_for(principal), "email": principal, "created": 0,
                                                "lastCreated": None, "agents": []})
        entry["created"] += 1
        when = iso(row.get("ts"))
        entry["lastCreated"] = max(entry["lastCreated"] or when, when)
        agent_ref = ("reasoningEngines/%s" % row["engine"]) if row.get("engine") else (
            ("agents/%s" % row["agent"]) if row.get("agent") else None)
        if agent_ref and agent_ref not in entry["agents"]:
            entry["agents"].append(agent_ref)
    return {"agents": agents, "thresholds": thresholds,
            "createdInRange": len(created_in_range) if creation_available else None,
            "trend": timeutil.fold(rng, trend_pairs, int) if creation_available else None,
            "creators": creators if creation_available else None,
            "engines": engines, "engineCalls": ecalls, "available": available, "enginesAvailable": bool(engine_ok),
            "engineCallsAvailable": "engine_calls" in succeeded}


def registry(ctx):
    rng = ctx.range
    data = ctx.memo("registry_data", rng, lambda c: registry_data(c, rng))
    agents = data["agents"]
    avail = data["available"]
    return {"kpis": {"total": len(agents) if avail else None,
                     "active": sum(1 for a in agents if a["status"] == "active") if avail else None,
                     "idle": sum(1 for a in agents if a["status"] == "idle") if avail else None,
                     "deprecationCandidates": sum(1 for a in agents if a["status"] == "deprecation_candidate")
                     if avail else None,
                     "createdInRange": data["createdInRange"]},
            "agents": agents if avail else None,
            "creationTrend": timeutil.timeline(rng, [timeutil.series("created", "Created", data["trend"])])
            if data["trend"] is not None else None,
            "creators": sorted(data["creators"].values(), key=lambda c: (-c["created"], c["email"]))
            if data["creators"] is not None else None,
            "thresholds": data["thresholds"]}


# ---------------------------------------------------------------------------
# GET /api/v1/agent-platform/deployments
# ---------------------------------------------------------------------------

def runtime_costs(ctx, rng):
    bsrc = ctx.billing_source()
    if bsrc is None:
        return None
    f = billing_fields(bsrc)
    parts = [p for p in (f["resource_global"], f["resource_name"]) if p]
    if not parts:
        ctx.warn(bsrc.label, "unsupported_schema", "Runtime cost requires the detailed (resource-level) billing export.")
        return None
    text = "CONCAT(%s)" % ", ' ', ".join("IFNULL(%s, '')" % p for p in parts)
    engine = "REGEXP_EXTRACT(%s, r'reasoningEngines/([^/\\s]+)')" % text
    sel_proj = getattr(ctx, "selected_project", "all") or "all"
    proj_clause = (" AND %s = @project" % f["project"]) if (sel_proj != "all" and f.get("project")) else ""
    sql = ("WITH %s\nSELECT %s AS engine, SUM(IFNULL(%s, 0)) AS cost, %s AS currency FROM bil b "
           "WHERE %s IS NOT NULL%s GROUP BY engine, currency"
           % (bsrc.cte("bil", start="start_ts"), engine, f["cost"],
              f["currency"] or "CAST(NULL AS STRING)", engine, proj_clause))
    params = range_params(rng, with_prev=False)
    if sel_proj != "all" and f.get("project"):
        params["project"] = sel_proj
    rows = ctx.query(sql, params, "agent_deployments")
    ctx.add_source(bsrc.label)
    from . import finops as finops_service
    norm_rows, primary_ccy = finops_service.normalize_currency_rows(
        ctx, rows, ("cost",), source_label=bsrc.label)
    out = {}
    for r in norm_rows:
        eng = r.get("engine")
        if not eng:
            continue
        rec = out.setdefault(eng, {"engine": eng, "cost": 0.0, "currency": primary_ccy or r.get("currency")})
        rec["cost"] += to_float(r.get("cost")) or 0.0
    return out


def identity_usage(ctx, rng):
    dsrc = ctx.audit_source(AUDIT_DATA_ACCESS)
    if dsrc is None:
        return None
    f = audit_fields(dsrc)
    if not (f["service"] and f["method"] and f["resource"] and f["principal"]):
        ctx.warn(dsrc.label, "unsupported_schema", "Audit log fields were not found in the table schema.")
        return None
    sql = ("WITH %s,\nm AS (SELECT LOWER(%s) AS principal, REGEXP_EXTRACT(%s, r'models/([^/:@]+)') AS model "
           "FROM da_src t WHERE %s = 'aiplatform.googleapis.com' AND REGEXP_CONTAINS(%s, r'%s'))\n"
           "SELECT principal, model, COUNT(*) AS calls, SUM(COUNT(*)) OVER (PARTITION BY model) AS model_calls "
           "FROM m WHERE model IS NOT NULL AND principal IS NOT NULL GROUP BY principal, model "
           "ORDER BY calls DESC, principal LIMIT 100"
           % (dsrc.cte("da_src", start="start_ts"), f["principal"], f["resource"], f["service"], f["method"],
              MODEL_METHOD_RE))
    rows = ctx.query(sql, range_params(rng, with_prev=False), "agent_deployments")
    ctx.add_source(dsrc.label)
    return rows


def _deployments_engine_info(ctx, rng):
    """Returns only the reasoning engines + engine_calls subset deployments() needs, avoiding Discovery Engine,
    GE activity, and 400-day creation_events scans unless registry_data(rng) is already warm in cache."""
    cache = getattr(getattr(ctx, "app", None), "cache", None)
    if cache is not None and hasattr(cache, "get"):
        m_key = ("memo", "registry_data", ctx.version, ctx.selected_project, rng)
        hit, cached = cache.get(m_key)
        if hit and isinstance(cached, tuple) and cached and isinstance(cached[0], dict):
            reg = cached[0]
            for s in (cached[2] if len(cached) > 2 and cached[2] else ()):
                if s.startswith("api:aiplatform") or AUDIT_DATA_ACCESS in s:
                    ctx.add_source(s)
            return reg
    sub = ctx.run({
        "engines": lambda: ctx.memo("reasoning_engines", "all", reasoning_engines, ttl=300),
        "engine_calls": lambda: _run_audit_task(ctx, AUDIT_DATA_ACCESS, lambda s: engine_calls(ctx, rng, s)),
    })
    ok_e, val_e = sub["engines"]
    if ok_e:
        engines, engine_ok = val_e
    else:
        ctx.warn_error("api:aiplatform.reasoningEngines", val_e, "Agent Engine (Gemini Platform)")
        engines, engine_ok = [], 0
    ecalls, calls_ok = {}, False
    ok_c, val_c = sub["engine_calls"]
    if ok_c:
        payload, label = val_c
        if payload is _NO_SOURCE:
            pass
        elif isinstance(payload, tuple) and len(payload) == 2 and payload[0] is _SRC_ERR:
            ctx.warn_error(label or "bigquery:%s.%s" % (ctx.audit_dataset, AUDIT_DATA_ACCESS), payload[1],
                           "Cloud Audit data access logs")
        else:
            ecalls = payload
            calls_ok = True
            if label:
                ctx.add_source(label)
    else:
        ctx.warn_error("bigquery:%s.%s" % (ctx.audit_dataset, AUDIT_DATA_ACCESS), val_c, "Cloud Audit data access logs")
    return {"engines": engines, "engineCalls": ecalls, "enginesAvailable": bool(engine_ok),
            "engineCallsAvailable": calls_ok}


def deployments(ctx):
    rng = ctx.range
    from . import models as models_service
    out = {"kpis": {"deployments": None, "regions": None, "identities": None,
                    "invocations": {"value": None, "previous": None}, "runtimeCost": None},
           "deployments": None, "identityUsage": None, "attributionNote": ATTRIBUTION_NOTE}
    res = ctx.run_composite({
        "registry": lambda: _deployments_engine_info(ctx, rng),
        "costs": lambda: runtime_costs(ctx, rng),
        "identity": lambda: identity_usage(ctx, rng),
        "models": lambda: ctx.memo("models_usage", rng, lambda c: models_service.usage_data(c, rng))})
    ok, reg = res["registry"]
    if not ok:
        ctx.warn_error("api:aiplatform.reasoningEngines", reg, "Agent Engine (Gemini Platform)")
        reg = {"engines": [], "engineCalls": {}, "enginesAvailable": False, "engineCallsAvailable": False}
    ok, costs = res["costs"]
    if not ok:
        ctx.warn_error("bigquery:billing", costs, "The billing export table")
        costs = None
    rows = []
    total_inv = total_prev = 0
    cost_total = 0.0 if costs is not None else None
    for region, engine in reg["engines"]:
        engine_id = engine["name"].rsplit("/", 1)[-1]
        spec = engine.get("spec") or {}
        dep_spec = spec.get("deploymentSpec") or {}
        pkg = spec.get("packageSpec") or {}
        calls = reg["engineCalls"].get(engine_id) or {}
        inv = to_int(calls.get("calls"))
        total_inv += inv
        total_prev += to_int(calls.get("prev_calls"))
        cost_row = (costs or {}).get(engine_id)
        cost = money(cost_row.get("cost")) if cost_row else (0.0 if costs is not None else None)
        if cost is not None and cost_total is not None:
            cost_total += cost
        proj = engine.get("_project") or ctx.project
        rows.append({"id": "reasoningEngines/%s" % engine_id, "name": engine.get("displayName") or engine_id,
                     "project": proj, "region": region, "framework": spec.get("agentFramework") or None,
                     "pythonVersion": pkg.get("pythonVersion") or None,
                     "identity": spec.get("effectiveIdentity") or spec.get("serviceAccount") or None,
                     "minInstances": dep_spec.get("minInstances") if isinstance(dep_spec.get("minInstances"), int)
                     else None,
                     "maxInstances": dep_spec.get("maxInstances") if isinstance(dep_spec.get("maxInstances"), int)
                     else None,
                     "createTime": iso(parse_rfc3339(engine.get("createTime"))),
                     "updateTime": iso(parse_rfc3339(engine.get("updateTime"))),
                     "invocations": inv, "callers": to_int(calls.get("callers")), "errors": to_int(calls.get("errors")),
                     "runtimeCost": cost, "currency": (cost_row or {}).get("currency") or "USD"})
    rows.sort(key=lambda r: (-(r["invocations"] or 0), r["name"]))
    has_calls = bool(reg.get("engineCallsAvailable"))
    engines_ok = bool(reg.get("enginesAvailable"))
    if not has_calls:
        for row in rows:
            row["invocations"] = None
            row["callers"] = None
            row["errors"] = None
    out["deployments"] = rows if engines_ok else None
    out["kpis"] = {"deployments": len(rows) if engines_ok else None,
                   "regions": len({r["region"] for r in rows}) if engines_ok else None,
                   "identities": len({r["identity"] for r in rows if r["identity"]}) if engines_ok else None,
                   "invocations": {"value": total_inv if has_calls else None,
                                   "previous": total_prev if has_calls else None},
                   "runtimeCost": money(cost_total) if cost_total is not None else None}
    ok, id_rows = res["identity"]
    ok_m, mdata = res["models"]
    model_totals = {}
    if ok_m:
        for key, entry in mdata["models"].items():
            tokens, tsource = models_service._model_tokens(entry)
            # Unknown token or cost figures stay null (never allocated as zero).
            model_totals[key] = (tokens["total"] if tsource or entry["agy"] else None,
                                 entry["cost"] if mdata["status"]["billing"] else None)
    if ok and id_rows is not None:
        # Aggregate normalized model IDs before computing shares so raw aliases (e.g. versioned suffixes)
        # neither emit duplicate (principal, model) rows nor double-count model_calls above 100%.
        by_pair = {}
        observed_by_model = {}
        raw_totals_by_model = {}
        for row in id_rows:
            principal = row.get("principal")
            if not principal:
                continue
            raw_model = str(row.get("model") or "")
            key = models_service.normalize_model_id(raw_model)
            if not key:
                continue
            calls = to_int(row.get("calls"))
            if calls <= 0:
                continue
            pair = (principal, key)
            by_pair[pair] = by_pair.get(pair, 0) + calls
            observed_by_model[key] = observed_by_model.get(key, 0) + calls
            raw_tot = to_int(row.get("model_calls")) or calls
            bucket = raw_totals_by_model.setdefault(key, {})
            if raw_tot > bucket.get(raw_model, 0):
                bucket[raw_model] = raw_tot
        usage = []
        for (principal, key), calls in sorted(by_pair.items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1])):
            model_calls = max(observed_by_model[key], sum(raw_totals_by_model.get(key, {}).values()))
            share = min(1.0, calls / model_calls) if model_calls else 0.0
            tokens, cost = model_totals.get(key, (None, None))
            parsed = _identity.parse(principal)
            if parsed is not None and parsed.kind == _identity.WORKFORCE:
                ptype = "workforce"
            elif parsed is not None and parsed.kind == _identity.GOOGLE_USER:
                ptype = "user"
            elif isinstance(principal, str) and principal.lower().startswith("principal://agents."):
                ptype = "agent_identity"
            else:
                ptype = "service_account"
            usage.append({"principal": principal, "type": ptype, "model": key,
                          "calls": calls,
                          "allocatedTokens": int(round(tokens * share)) if tokens is not None else None,
                          "allocatedCost": round(cost * share, 4) if cost is not None else None,
                          "attribution": "proportional_by_calls"})
        out["identityUsage"] = usage
    elif not ok:
        ctx.warn_error("bigquery:%s.%s" % (ctx.audit_dataset, AUDIT_DATA_ACCESS), id_rows, "Cloud Audit data access logs")
    return out
