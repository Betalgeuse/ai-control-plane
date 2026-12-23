"""Users: per-user activity across surfaces with IAM state."""

from __future__ import annotations

import logging

from .. import config, identity, timeutil
from ..gcp import GcpError
from ..httpkit import ApiError
from ..schema import quote_ident
from ..security import is_admin_email, uid_for
from .base import (ARMOR_OPS, AUDIT_DATA_ACCESS, bucket_sql, human_sql, iso, range_params, to_int)
from .gemini_enterprise import (ACTIVITY_UPLOAD_NOTE, AGENT_NAMES_CTE, act_ctes, activity_upload_sql, agent_label,
                                directory_for, ev_cte, file_items_sql, file_rows_to_items, msg_ctes, prompt_caps)
from .model_armor import armor_ctes, attribution_ctes, events_query
from .notebooklm import audit_fields, nb_ctes
from .. import caps_client
from . import caps_identity, caps_rules, caps_usage, credit_ledger

LOG = logging.getLogger("controlplane.users")

METRICS = ("gePrompts", "agentCalls", "notebooklmPrompts", "antigravityRequests", "antigravityTokens",
           "agentPlatformCalls", "armorBlocks", "fileUploads")
ACTIVITY_METRICS = ("geActivity", "notebooklmActivity")
# Long-format metric for scheduled agent runs: summed into agentCalls, ignored for last activity.
AUTO_METRIC = "agentCallsScheduled"
MAX_USERS = 2000
MODEL_CALL_METHODS = r"(GenerateContent|StreamGenerateContent|Predict|RawPredict|StreamRawPredict|ChatCompletions)"


def _long_ctes_with_sources(ctx, start_param="start_ts", caps_api=False):
    """Builds CTEs and the long-format union, also returning resolved audit sources so detail() avoids re-resolving."""
    ctes = []
    parts = []
    labels = []
    available = set()
    from .gemini_enterprise import GE_ACTIVITY, GE_MESSAGE
    msrc = ctx.audit_source(GE_MESSAGE)
    asrc = ctx.audit_source(GE_ACTIVITY)
    dsrc = ctx.audit_source(AUDIT_DATA_ACCESS)
    osrc = ctx.audit_source(ARMOR_OPS)
    sources = {"msrc": msrc, "asrc": asrc, "dsrc": dsrc, "osrc": osrc}
    act_ok = False
    caps_m = caps_a = None
    if msrc:
        c, caps_m = msg_ctes(msrc, start_param)
        ctes += c
        labels.append(msrc.label)
        parts.append("SELECT email AS email, 'geActivity' AS metric, 1 AS value, ts AS ts FROM msg WHERE NOT is_auto")
        available.add("geActivity")
    if asrc:
        c, caps_a = act_ctes(asrc, start_param)
        ctes += c
        labels.append(asrc.label)
        act_ok = caps_a["user"]
        parts.append("SELECT email AS email, 'geActivity' AS metric, 1 AS value, ts AS ts FROM act WHERE NOT is_auto")
        available.add("geActivity")
        if caps_a["agent"]:
            # Scheduled runs are the owner's agent calls but not activity of the person (AUTO_METRIC, see pivot_sql).
            parts.append("SELECT email AS email, IF(is_auto, '%s', 'agentCalls') AS metric, 1 AS value, ts AS ts "
                         "FROM act WHERE agent_id IS NOT NULL" % AUTO_METRIC)
        if caps_a["method"]:
            # Without the agent id column (no agent call logged yet, see act_ctes) agent calls are 0, not unknown.
            available.add("agentCalls")
    has_prompts, has_uploads = prompt_caps(caps_m, caps_a)
    if has_prompts or has_uploads:
        # Prompts and uploads: message log when populated in the window, otherwise activity log calls.
        ctes.append(ev_cte(bool(msrc), bool(asrc)))
        if has_prompts:
            parts.append("SELECT email AS email, 'gePrompts' AS metric, 1 AS value, ts AS ts FROM ev WHERE prompt = 1")
            available.add("gePrompts")
        if has_uploads:
            parts.append("SELECT email AS email, 'fileUploads' AS metric, 1 AS value, ts AS ts FROM ev WHERE upload = 1")
            available.add("fileUploads")
    if dsrc:
        nb = nb_ctes(dsrc, start_param)
        f = audit_fields(dsrc)
        if nb is not None:
            ctes += nb
            labels.append(dsrc.label)
            parts.append("SELECT email AS email, 'notebooklmActivity' AS metric, 1 AS value, ts AS ts FROM nb")
            parts.append("SELECT email AS email, 'notebooklmPrompts' AS metric, 1 AS value, MIN(ts) AS ts FROM nb "
                         "WHERE prompt_key IS NOT NULL GROUP BY email, prompt_key")
            available.update({"notebooklmActivity", "notebooklmPrompts"})
            if not caps_api:
                ctes.append("apc AS (SELECT %s AS ts, LOWER(%s) AS email FROM da_src t WHERE %s = "
                            "'aiplatform.googleapis.com' AND REGEXP_CONTAINS(%s, r'%s'))"
                            % (f["ts"], f["principal"], f["service"], f["method"], MODEL_CALL_METHODS))
                parts.append("SELECT email AS email, 'agentPlatformCalls' AS metric, 1 AS value, ts AS ts FROM apc")
                available.add("agentPlatformCalls")
    if osrc and act_ok:
        c, caps = armor_ctes(osrc, start_param)
        if caps["verdict"] and caps["corr"]:
            if caps_a["token"]:
                ctes += c
                ctes.append("act_tok AS (SELECT token, ANY_VALUE(email) AS email FROM act WHERE token IS NOT NULL "
                            "AND email IS NOT NULL AND NOT is_auto GROUP BY token)")
                labels.append(osrc.label)
                parts.append("SELECT t.email AS email, 'armorBlocks' AS metric, 1 AS value, o.ts AS ts "
                             "FROM ops o JOIN act_tok t ON t.token = o.token WHERE o.blocked")
            # Without the assist token column (no assist response logged yet) no block can be attributed: 0 per user.
            available.add("armorBlocks")
    return ctes, parts, labels, available, sources


def long_ctes(ctx, start_param="start_ts", caps_api=False):
    """Builds CTEs and the long-format union.

    Returns (ctes, parts, labels, available) where `available` is the set of metric keys that have a source in this
    workspace. Antigravity requests and tokens are never read here: they come from the Caps API (the caller). With
    caps_api=True Gemini Platform calls also come from the Caps API; otherwise from the Cloud Audit Data Access logs."""
    ctes, parts, labels, available, _sources = _long_ctes_with_sources(ctx, start_param=start_param, caps_api=caps_api)
    return ctes, parts, labels, available


def pivot_sql(ctes, parts, email_filter=False, per_bucket=False):
    metrics = METRICS + ACTIVITY_METRICS
    cols = ", ".join(("SUM(IF(metric IN ('%s', '%s'), value, 0)) AS %s" % (m, AUTO_METRIC, m)) if m == "agentCalls"
                     else ("SUM(IF(metric = '%s', value, 0)) AS %s" % (m, m)) for m in metrics)
    last = "MAX(IF(metric != '%s', ts, NULL)) AS last_active" % AUTO_METRIC
    where = "email IS NOT NULL AND %s" % human_sql("email")
    if email_filter:
        where += " AND email = @email"
    long_cte = "long AS (%s)" % "\nUNION ALL ".join(parts)
    if per_bucket:
        return ("WITH %s,\n%s\nSELECT %s AS bucket, %s, %s FROM long WHERE %s GROUP BY bucket"
                % (",\n".join(ctes), long_cte, bucket_sql("ts"), cols, last, where))
    order = " + ".join(m for m in METRICS if m != "antigravityTokens")
    return ("WITH %s,\n%s\nSELECT * FROM (SELECT email, %s, %s FROM long WHERE %s GROUP BY email)\n"
            "ORDER BY (%s + geActivity + notebooklmActivity) DESC, email LIMIT %d"
            % (",\n".join(ctes), long_cte, cols, last, where, order, MAX_USERS))


def surfaces_of(m):
    out = []
    if m.get("gePrompts") or m.get("agentCalls") or m.get("fileUploads") or m.get("geActivity"):
        out.append("gemini_enterprise")
    if m.get("notebooklmPrompts") or m.get("notebooklmActivity"):
        out.append("notebooklm")
    if m.get("antigravityRequests"):
        out.append("antigravity")
    if m.get("agentPlatformCalls"):
        out.append("agent_platform")
    return out


def user_table(ctx, rng):
    """Per-user metrics for a range.

    Returns {"users": {email: metrics}, "available": [metric keys with a readable source],
    "sourced": bool}. `sourced` is False when no contributing source could be read; the
    user list is then unknown (null in responses), never an empty list."""
    caps = caps_client.client_for(ctx) is not None

    def _bq_part():
        ctes, parts, labels, available = long_ctes(ctx, caps_api=caps)
        if not parts:
            return None, [], [], set()
        rows = ctx.query(pivot_sql(ctes, parts), range_params(rng, with_prev=False), "users")
        return rows, parts, labels, available

    sub_tasks = {"bq": _bq_part}
    if caps:
        sub_tasks["caps"] = lambda: caps_usage.user_rows(ctx, rng)
    sub = ctx.run(sub_tasks)

    users = {}
    sourced = False
    parts = []
    available = set()
    ok_bq, bq_val = sub["bq"]
    if ok_bq:
        rows, parts, labels, available = bq_val
        if parts and rows is not None:
            sourced = True
            for lbl in labels:
                ctx.add_source(lbl)
            for row in rows:
                email = row.get("email")
                if not email:
                    continue
                m = {k: to_int(row.get(k)) for k in METRICS + ACTIVITY_METRICS}
                m["lastActive"] = row.get("last_active")
                users[email] = m
            if len(rows) >= MAX_USERS:
                ctx.warn(labels[0] if labels else "bigquery", "truncated",
                         "Only the %d most active users are listed." % MAX_USERS)
        else:
            available = set()
    else:
        if isinstance(bq_val, GcpError):
            ctx.warn_error("bigquery:%s" % ctx.audit_dataset, bq_val, "User activity")
            available = set()
        else:
            raise bq_val

    if caps:
        ok_c, caps_val = sub["caps"]
        if not ok_c:
            raise caps_val
        _merge_caps_users(ctx, rng, users, available, caps_rows=caps_val)
        sourced = sourced or bool(available & {"antigravityRequests", "agentPlatformCalls"})
    elif ctx.settings["modules"].get("antigravity", True):
        caps_usage.warn_not_configured(ctx)   # Antigravity usage comes only from the Caps API
    if not sourced and not parts and ctx.audit_dataset_ready() and not ctx.has_transient_warning():
        sourced = True
        ctx.add_source("bigquery:%s" % ctx.audit_dataset)
    return {"users": users, "available": sorted(available), "sourced": sourced}


def _merge_caps_users(ctx, rng, users, available, caps_rows=None):
    """Adds the Caps API per-person Antigravity requests / tokens and Gemini Platform calls to user_table rows (in
    place). Nothing is added (and the metrics stay unavailable) when the Caps API cannot be read."""
    caps = caps_rows if caps_rows is not None else caps_usage.user_rows(ctx, rng)
    if caps is None:
        return
    with_agy = ctx.settings["modules"].get("antigravity", True)
    available.add("agentPlatformCalls")
    if with_agy:
        available.update({"antigravityRequests", "antigravityTokens"})
    for email, row in caps["rows"].items():
        if not _identity(email):
            continue
        agy = caps_usage.surface_counts(row, "antigravity") if with_agy else {"requests": 0, "tokens": 0}
        gp = caps_usage.surface_counts(row, "gemini_platform")
        if not (agy["requests"] or agy["tokens"] or gp["requests"] or _failed_calls(row, with_agy)):
            continue
        m = users.setdefault(email, {k: 0 for k in METRICS + ACTIVITY_METRICS})
        m.setdefault("lastActive", None)
        m["antigravityRequests"] += agy["requests"]
        m["antigravityTokens"] += agy["tokens"]
        m["agentPlatformCalls"] += gp["requests"]
        last = caps_usage.last_active(row)
        if last is not None and (m.get("lastActive") is None or last > m["lastActive"]):
            m["lastActive"] = last


def _failed_calls(row, with_agy=True):
    """Failed Antigravity calls of a Caps user row. Someone with only failed calls is listed (that is what an
    administrator has to look into), but is not an active user."""
    if not with_agy:
        return 0
    models = [m for m in row.get("by_model") or () if isinstance(m, dict)]
    rows = [m for m in models if str(m.get("surface") or "antigravity") == "antigravity"] if models else [row]
    return caps_usage.sum_metering(caps_usage.metering(m) for m in rows)["failedRequests"] or 0


def _metric(m, key, available):
    return m.get(key) if key in available else None


def iam_context(ctx):
    """Cap state of every person from the Caps API (the same status as the Antigravity page). Returns (payload,
    internal), or (None, None) without the Caps API or with the Antigravity module off."""
    if not ctx.settings["modules"].get("antigravity", True) or caps_client.client_for(ctx) is None:
        return None, None
    try:
        from . import caps_governance
        return ctx.memo("gov_default_status", "caps", lambda c: caps_governance.default_status(c), ttl=60)
    except GcpError as err:
        ctx.warn_error("api:cloudresourcemanager.projects.getIamPolicy", err, "The project IAM policy")
        return None, None


# Why a service account has no buttons in the drawer (iam.serviceAccountNote -> caps_identity.account_controls).
SERVICE_ACCOUNT_NOTE = ("Service accounts are capped and suspended by the Caps API too. Their Caps state is shown "
                        "read-only here; change their caps or blocks in the Caps API.")
ACCOUNT_NOTES = {"upgrade": "Caps and blocks of service accounts need Caps API 1.9.0 or newer. " + SERVICE_ACCOUNT_NOTE,
                 "subjects_off": caps_identity.SUBJECTS_OFF_MESSAGE,
                 "unknown": SERVICE_ACCOUNT_NOTE}


def caps_access_state(email, internal, ctx=None):
    """Access state of a person or service account outside the status population, from the Caps API rows
    (/v1/caps/users: active / over_cap / suspended / blocked mapped onto the page's states; no row = allowed). When the
    Caps API could not be read: UNKNOWN with reason CAPS_API_UNAVAILABLE. The project allow policy is not read."""
    from . import caps_governance
    if not (internal and internal.get("readable")):
        out = {"state": "UNKNOWN", "reason": "CAPS_API_UNAVAILABLE"}
    else:
        row = (internal.get("capsRows") or {}).get(email) or (internal.get("capsServiceRows") or {}).get(email)
        view = caps_governance.caps_row_view(row)
        out = {"state": view["state"], "reason": None, "capsStatus": view["capsStatus"],
               "restoreAt": view["restoreAt"], "blockedServices": view["blockedServices"],
               "enforcementStatus": view["enforcementStatus"], **caps_rules.unmetered(row)}
    if caps_governance.is_service_account(email):
        out["serviceAccount"] = True
        if ctx is not None:
            rows = (internal or {}).get("capsServiceRows") or {}
            out.update(caps_governance.account_state(ctx, email, rows.get(email)))
    return out


def _identity(key):
    """Whether a usage key names someone: a person key (email or WIF subject), a principal with an @, or an agent that
    runs with its own identity."""
    if not isinstance(key, str) or not key:
        return False
    from . import caps_governance
    return identity.is_person_key(key) or "@" in key or caps_governance.principal_type(key) == "agent_identity"


ACCOUNT_FIELDS = ("protected", "protectedReason", "onLimit", "meteredServices", "unappliedServices",
                  "confirmationPending", "heldProjects")
CAP_FIELDS = ("exception", "suspension", "restoreAt", "overCap", "overCapReasons", "capUsage", "estimatedCost",
              "caps", "credit", "ruleSource", "blockSource",
              "effectiveSource", "matchedGroupId", "matchedGroupName", "matchedGroupPriority", "comparedToDefault",
              "groups", "groupPools", "capScope", "multiProject",
              "projects", "quotaBreakdown", "licensed", "tier", "assignedProjects")


def _blocked_map(ctx):
    mgr = getattr(ctx.app, "settings", None)
    return mgr.blocked_accounts() if mgr is not None else {}


def _ai_block_status(email, blocked_map):
    """The control plane's "block all AI access" record of one person. The Caps API blocks every AI surface with an IAM
    deny policy, so no project role is left that still grants access (remainingRoles stays empty)."""
    rec = (blocked_map or {}).get(email)
    if not rec:
        return None
    return {
        "active": True,
        "dashboardBlocked": True,
        "at": rec.get("at") or None,
        "by": rec.get("by") or None,
        "note": rec.get("note") or None,
        "removedRoles": list(rec.get("removedRoles") or []),
        "restoreRoles": list(rec.get("restoreRoles") or []),
        "remainingRoles": [],
    }


def iam_for(email, status_payload, internal, ctx=None, blocked_map=None, *,
            users_by_email=None, exceptions_by_email=None):
    ai_block = _ai_block_status(email, blocked_map) if ctx is not None else None
    if status_payload is None or internal is None:
        out = {"state": "UNKNOWN", "reason": None}
        if ai_block is not None:
            out["aiBlocked"] = ai_block
        return out
    u = users_by_email.get(email) if users_by_email is not None else next(
        (row for row in (status_payload["users"] or []) + (status_payload.get("serviceAccounts") or [])
         if row["email"] == email), None
    )
    if u is not None:
        out = {"state": u["state"], "reason": u["reason"]}
        out.update({k: u.get(k) for k in CAP_FIELDS})
        if u.get("unmeteredRequests"):
            out["unmeteredRequests"] = u["unmeteredRequests"]
        if u.get("principalType") == "service_account":
            out["serviceAccount"] = True
            out.update({k: u.get(k) for k in ACCOUNT_FIELDS})
        if ai_block is not None:
            out["aiBlocked"] = ai_block
        return out
    out = caps_access_state(email, internal, ctx)
    if exceptions_by_email is not None:
        row = exceptions_by_email.get(email)
        if row is not None:
            out["exception"] = {k: v for k, v in row.items() if k not in ("email", "uid", "state")}
    else:
        for row in status_payload.get("exceptions") or []:
            if row.get("email") == email:
                out["exception"] = {k: v for k, v in row.items() if k not in ("email", "uid", "state")}
    if ai_block is not None:
        out["aiBlocked"] = ai_block
    return out


def _agent_platform_models(ctx, rng, email=None):
    """Per-user Gemini Platform model call counts from Cloud Audit Data Access logs."""
    dsrc = ctx.audit_source(AUDIT_DATA_ACCESS)
    if dsrc is None:
        return []
    f = audit_fields(dsrc)
    if not (f["service"] and f["method"] and f["resource"] and f["principal"]):
        return []
    where = "model IS NOT NULL AND email IS NOT NULL AND %s" % human_sql("email")
    params = range_params(rng, with_prev=False)
    if email:
        where += " AND email = @email"
        params["email"] = email
    sql = ("WITH %s,\nm AS (SELECT LOWER(%s) AS email, REGEXP_EXTRACT(%s, r'models/([^/:@]+)') AS model, %s AS ts "
           "FROM da_src t WHERE %s = 'aiplatform.googleapis.com' AND REGEXP_CONTAINS(%s, r'%s'))\n"
           "SELECT email, model, COUNT(*) AS requests, MAX(ts) AS last_used FROM m WHERE %s "
           "GROUP BY email, model ORDER BY requests DESC, email, model LIMIT 500"
           % (dsrc.cte("da_src", start="start_ts"), f["principal"], f["resource"], f["ts"],
              f["service"], f["method"], MODEL_CALL_METHODS, where))
    rows = ctx.query(sql, params, "users")
    ctx.add_source(dsrc.label)
    return [{"email": r.get("email"), "model": r.get("model"), "requests": to_int(r.get("requests")),
             "lastUsed": iso(r.get("last_used"))} for r in rows if r.get("email") and r.get("model")]


def _ap_model_entries(ap_rows, include_user=False):
    out = []
    for r in ap_rows or ():
        row = {"model": r["model"], "surface": "agent_platform", "requests": r["requests"],
               "tokens": None, "promptTokens": None, "candidateTokens": None,
               "cachedTokens": None, "outputTokens": None,
               "cost": None, "costPartial": False, "costShare": None, "currency": None, "credit": None,
               "lastUsed": r.get("lastUsed")}
        if include_user:
            row["uid"] = uid_for(r["email"])
            row["email"] = r["email"]
        out.append(row)
    return out


def _model_sort_key(row):
    return (-(row["cost"] if row.get("cost") is not None else -1.0),
            -(row.get("tokens") or 0), -(row.get("requests") or 0),
            row.get("email") or "", row.get("model") or "")


def _cost_basis(model_rows):
    """costBasis of a per-person total from its Caps model rows: one shared basis, else "mixed"."""
    bases = {r.get("costBasis") for r in model_rows if r.get("cost") is not None and r.get("costBasis")}
    if not bases:
        return "list_price"
    return bases.pop() if len(bases) == 1 else "mixed"


def list_users(ctx):
    from . import caps_governance
    rng = ctx.range
    out = {"kpis": {"activeUsers": None, "antigravityUsers": None, "overCap": None, "manualActionRequired": None,
                    "enforceableCoverage": None, "estimatedCost": None},
           "currency": None, "users": None, "serviceAccounts": None, "noIdentity": None, "userModels": [],
           "iamAvailable": False}
    caps = caps_client.client_for(ctx) is not None
    tasks = {"rows": lambda: ctx.memo("user_table", rng, lambda c: user_table(c, rng)),
             "iam": lambda: iam_context(ctx)}
    if caps:
        # Per-person Antigravity and Gemini Platform model rows and list-price costs (the same cached Caps answer
        # user_table reads), plus cached Caps unit prices for included_quota list-value estimation.
        tasks["caps"] = lambda: caps_usage.user_rows(ctx, rng)
        tasks["caps_pricing"] = lambda: caps_usage.price_map(ctx)
    else:
        # Without the Caps API: Gemini Platform model calls from the audit logs; no Antigravity usage or costs.
        tasks["ap_models"] = lambda: _agent_platform_models(ctx, rng)
    res = ctx.run_composite(tasks)
    ok, table = res["rows"]
    if not ok:
        ctx.warn_error("bigquery:%s" % ctx.audit_dataset, table, "User activity")
        table = {"users": {}, "available": [], "sourced": False}
    ok, iam = res["iam"]
    status_payload, internal = iam if ok else (None, None)
    readable = bool(internal and internal.get("readable"))
    usage_ok = bool(status_payload is not None and status_payload.get("usageSource") != "unavailable")
    out["iamAvailable"] = readable
    if status_payload is not None:
        if usage_ok:
            out["kpis"]["overCap"] = sum(1 for u in status_payload["users"] or [] if u["overCap"])
        if usage_ok and readable:
            out["kpis"]["manualActionRequired"] = len(status_payload["manualActions"] or [])
        out["kpis"]["enforceableCoverage"] = status_payload["population"]["enforceableCoverage"]
    if not table["sourced"]:
        return out
    available = set(table["available"])
    blocked_map = _blocked_map(ctx)
    ag = (ctx.settings.get("governance") or {}).get("antigravity") or {}
    prefixes = credit_ledger.credit_prefixes(ag)
    ccy = None
    caps_rows = res["caps"][1] if ("caps" in res and res["caps"][0]) else None
    pmap = res["caps_pricing"][1] if ("caps_pricing" in res and res["caps_pricing"][0] and isinstance(res["caps_pricing"][1], dict)) else {}
    if caps_rows is not None:
        ccy = caps_rows.get("currency") or None
    out["currency"] = ccy
    user_models = []
    models_by_email = {}
    entries_by_email = {}
    if caps_rows is not None:
        for email, crow in caps_rows["rows"].items():
            if not _identity(email):
                continue
            entries = caps_usage.model_entries(crow, prefixes, ccy, email=email, price_map=pmap)
            if not ctx.settings["modules"].get("antigravity", True):
                entries = [e for e in entries if e["surface"] != "antigravity"]
            user_models.extend(entries)
            models_by_email.setdefault(email, set()).update(e["model"] for e in entries)
            entries_by_email.setdefault(email, []).extend(entries)
    if "ap_models" in res and res["ap_models"][0]:
        ap_entries = _ap_model_entries(res["ap_models"][1], include_user=True)
        user_models.extend(ap_entries)
        for e in ap_entries:
            models_by_email.setdefault(e["email"], set()).add(e["model"])
            entries_by_email.setdefault(e["email"], []).append(e)
    user_models.sort(key=_model_sort_key)
    rows, accounts = [], []
    total_cost = account_cost = 0.0
    any_cost = any_account_cost = False
    status_users_by_email = None
    status_exc_by_email = None
    if status_payload is not None and internal is not None:
        status_users_by_email = {u["email"]: u for u in (status_payload.get("users") or []) +
                                 (status_payload.get("serviceAccounts") or []) if isinstance(u, dict) and u.get("email")}
        status_exc_by_email = {r["email"]: r for r in (status_payload.get("exceptions") or []) if isinstance(r, dict) and r.get("email")}
    for email, m in table["users"].items():
        u_models = sorted(entries_by_email.get(email) or (), key=_model_sort_key)
        priced = [e["cost"] for e in u_models if e.get("cost") is not None]
        est_cost = round(sum(priced), 6) if priced else None
        cost_partial = any(bool(e.get("costPartial")) for e in u_models)
        is_account = caps_governance.is_service_account(email)
        ptype = caps_governance.principal_type(email)
        if est_cost is not None and is_account:
            account_cost += est_cost
            any_account_cost = True
        elif est_cost is not None and ptype != "agent_identity":
            total_cost += est_cost
            any_cost = True
        row = {"uid": uid_for(email), "email": email, "principalType": caps_governance.principal_type(email),
               "surfaces": surfaces_of(m),
               "models": sorted(models_by_email.get(email) or ()),
               "byModel": u_models,
               "estimatedCost": est_cost, "costPartial": cost_partial,
               "currency": ccy if est_cost is not None else None,
               "gePrompts": _metric(m, "gePrompts", available),
               "agentCalls": _metric(m, "agentCalls", available),
               "notebooklmPrompts": _metric(m, "notebooklmPrompts", available),
               "antigravityRequests": _metric(m, "antigravityRequests", available),
               "antigravityTokens": _metric(m, "antigravityTokens", available),
               "agentPlatformCalls": _metric(m, "agentPlatformCalls", available),
               "armorBlocks": _metric(m, "armorBlocks", available),
               "fileUploads": _metric(m, "fileUploads", available),
               "lastActive": iso(m.get("lastActive")),
               "iam": iam_for(email, status_payload, internal, ctx=ctx, blocked_map=blocked_map,
                              users_by_email=status_users_by_email, exceptions_by_email=status_exc_by_email)}
        if caps:
            # Caps API costs are estimates at list (or contract) price, not billed amounts (FinOps shows those).
            crow = (caps_rows["rows"].get(email) if caps_rows is not None else None) or {}
            qb = caps_usage.summarize_quota(u_models, fallback_cost=est_cost, caps_qb=crow.get("quota_breakdown"))
            row["quotaBreakdown"] = qb
            row.update(caps_usage.sum_metering(u_models))
            row["costBasis"] = qb["costBasis"] if (est_cost is not None or qb["hasIncluded"]) else None
        (accounts if is_account or row["principalType"] == "agent_identity" else rows).append(row)
    for listed in (rows, accounts):
        listed.sort(key=lambda r: (-(r["estimatedCost"] if r["estimatedCost"] is not None else -1.0),
                                   -sum(r[k] or 0 for k in ("gePrompts", "agentCalls", "notebooklmPrompts",
                                                            "antigravityRequests", "agentPlatformCalls")), r["email"]))
    out["users"] = rows
    # Service accounts are listed, but no people figure of this page counts them.
    out["serviceAccounts"] = accounts
    out["noIdentity"] = caps_rows.get("noIdentity") if caps_rows is not None else None
    out["kpis"]["serviceAccounts"] = sum(1 for r in accounts if r["principalType"] == "service_account")
    out["kpis"]["serviceAccountCost"] = round(account_cost, 6) if any_account_cost else None
    out["userModels"] = user_models
    active = {e for e, m in table["users"].items() if any(m.get(k) for k in METRICS + ACTIVITY_METRICS)}
    out["kpis"]["activeUsers"] = sum(1 for r in rows if r["email"] in active or not r.get("failedRequests"))
    out["kpis"]["estimatedCost"] = round(total_cost, 6) if any_cost else None
    if "antigravityRequests" in available:
        out["kpis"]["antigravityUsers"] = sum(1 for r in rows if (r["antigravityRequests"] or 0) > 0)
    return out


def find_email(ctx, uid, rng):
    table = ctx.memo("user_table", rng, lambda c: user_table(c, rng))
    for email in table["users"]:
        if uid_for(email) == uid:
            return email
    for email in _blocked_map(ctx):
        if uid_for(email) == uid:
            return email
    status_payload, internal = iam_context(ctx)
    if status_payload is not None:
        for u in (status_payload["users"] or []) + (status_payload.get("serviceAccounts") or []):
            if u["uid"] == uid:
                return u["email"]
    return None


def _hinted_email(ctx, uid):
    """The email the page sent with the uid (the row that was opened) when it is a valid address of exactly that uid.
    Ignored for non-admin callers (viewers and guests) to prevent an email-existence oracle.
    It saves resolving the uid against every user's activity of the range (find_email), which used to run before any
    of this person's queries; detail() still answers 404 when the address has no trace at all."""
    ident = getattr(ctx, "identity", None)
    if ident is not None and not getattr(ident, "can_write", False):
        return None
    raw = ctx.params.get("email")
    if not isinstance(raw, str):
        return None
    email = raw.strip().lower()
    if not email:
        return None
    is_email = len(email) <= 320 and bool(config.EMAIL_RE.match(email))
    is_wif = len(email) <= 700 and identity.is_workforce_key(email) and identity.is_person_key(email)
    if not (is_email or is_wif) or uid_for(email) != uid:
        return None
    return email


DETAIL_PARTS = ("core", "activity")


def detail(ctx):
    """GET /api/v1/users/detail?uid=&email=&part=. part=core: Antigravity usage, models and costs, Gemini Platform models
    and the access state. part=activity: Gemini Enterprise, Gemini Notebook, Gemini Platform and Model Armor activity over
    time, agents and files (the slowest query). Without part, both: the drawer asks for the two parts at once and shows
    each as soon as it arrives."""
    rng = ctx.range
    uid = (ctx.params.get("uid") or "").strip().lower()
    if len(uid) != 16 or any(c not in "0123456789abcdef" for c in uid):
        raise ApiError("bad_request", "Parameter 'uid' is invalid.")
    part = ctx.params.get("part")
    part = part if part in DETAIL_PARTS else None
    want_core, want_activity = part in (None, "core"), part in (None, "activity")
    hinted = _hinted_email(ctx, uid)
    email = hinted or find_email(ctx, uid, rng)
    if not email:
        raise ApiError("not_found", "User not found.")
    params = dict(range_params(rng, with_prev=False), email=email)
    tasks = {}
    no_agent_column = False
    msrc = asrc = osrc = None
    caps = caps_client.client_for(ctx) is not None
    if want_activity:
        ctes, parts, labels, available, resolved_src = _long_ctes_with_sources(ctx, caps_api=caps)
        from .gemini_enterprise import GE_INFERENCE
        msrc = resolved_src["msrc"]
        asrc = resolved_src["asrc"]
        isrc = ctx.audit_source(GE_INFERENCE, optional=True)
        osrc = resolved_src["osrc"]
        if parts:
            tasks["buckets"] = lambda: ctx.query(pivot_sql(ctes, parts, email_filter=True, per_bucket=True), params,
                                                 "users")
        if asrc:
            a_ctes, act_caps = act_ctes(asrc, "start_ts")
            if act_caps["agent"]:
                sql = ("WITH %s,\n%s\nSELECT c.agent_id, ANY_VALUE(n.agent_name) AS agent_name, COUNT(*) AS calls, "
                       "MAX(c.ts) AS last_used FROM act c LEFT JOIN act_names n ON n.agent_ref = c.agent_id "
                       "WHERE c.email = @email AND c.agent_id IS NOT NULL GROUP BY c.agent_id ORDER BY calls DESC "
                       "LIMIT 50" % (",\n".join(a_ctes), AGENT_NAMES_CTE))
                tasks["agents"] = lambda: ctx.query(sql, params, "users")
            no_agent_column = act_caps["method"] and not act_caps["agent"]
        if msrc:
            fsql = file_items_sql(msrc, asrc, email_filter=True, limit=200)
            if fsql:
                tasks["files"] = lambda: ctx.query(fsql, params, "users")
        if asrc:
            asql = activity_upload_sql(asrc, email_filter=True, limit=200, isrc=isrc)
            if asql:
                tasks["files_act"] = lambda: ctx.query(asql, params, "users")
        if osrc and attribution_ctes(asrc):
            tasks["armor"] = lambda: events_query(ctx, osrc, asrc, rng, verdict="blocked", limit=50, email=email)
    else:
        parts, labels, available = [], [], set()
    if caps:
        # Single-user Caps API endpoints (ZERO 20k-row full scans on /v1/usage/users or /v1/caps/users).
        # Each falls back cleanly on legacy Caps API v1.4.12 (HTTP 404 or unknown query params).
        tasks["caps_user"] = lambda: caps_usage.user_detail_row(ctx, rng, email)
        tasks["caps_clients"] = lambda: caps_usage.client_facts(ctx, rng, email)
        if want_core:
            tasks["caps_pricing"] = lambda: caps_usage.price_map(ctx)
            tasks["caps_projects"] = lambda: caps_usage.user_projects(ctx, rng, email)
            tasks["caps_groups"] = lambda: caps_usage.user_groups(ctx, email)
            if ctx.settings["modules"].get("antigravity", True):
                from . import caps_governance
                tasks["single_iam"] = lambda: caps_governance.single_user_iam(ctx, email)
    elif ctx.settings["modules"].get("antigravity", True):
        caps_usage.warn_not_configured(ctx)   # Antigravity usage comes only from the Caps API
    if want_core and not caps:
        tasks["ap_models"] = lambda: _agent_platform_models(ctx, rng, email=email)
        tasks["iam"] = lambda: iam_context(ctx)
    res = ctx.run_composite(tasks)
    metrics = {k: 0 for k in METRICS}
    activity_totals = {k: 0 for k in ACTIVITY_METRICS}
    series = {k: [0] * len(rng.buckets()) for k in ("gePrompts", "agentCalls", "notebooklmPrompts",
                                                     "antigravityRequests")}
    last_active = None
    sql_ok = False
    if "buckets" in res:
        ok, rows = res["buckets"]
        if ok:
            sql_ok = True
            for lbl in labels:
                ctx.add_source(lbl)
            for row in rows:
                idx = rng.bucket_index(row.get("bucket"))
                for k in METRICS:
                    metrics[k] += to_int(row.get(k))
                for k in ACTIVITY_METRICS:
                    activity_totals[k] += to_int(row.get(k))
                if idx is not None:
                    for k in series:
                        series[k][idx] += to_int(row.get(k))
                lr = row.get("last_active")
                if lr is not None and (last_active is None or lr > last_active):
                    last_active = lr
        else:
            ctx.warn_error(labels[0] if labels else "bigquery", rows, "User activity")
    if not sql_ok:
        available = set()
    ag = (ctx.settings.get("governance") or {}).get("antigravity") or {}
    prefixes = credit_ledger.credit_prefixes(ag)
    by_model = by_client = None
    models_all = []
    if "ap_models" in res and res["ap_models"][0]:
        models_all.extend(_ap_model_entries(res["ap_models"][1], include_user=False))
    caps_ccy = None
    caps_row_detail = {}
    pmap = {}
    caps_projects_val = None
    caps_groups_val = None
    if caps:
        pmap = res["caps_pricing"][1] if ("caps_pricing" in res and res["caps_pricing"][0] and isinstance(res["caps_pricing"][1], dict)) else {}
        if "caps_projects" in res and res["caps_projects"][0] and isinstance(res["caps_projects"][1], dict):
            caps_projects_val = res["caps_projects"][1]
        if "caps_groups" in res and res["caps_groups"][0] and isinstance(res["caps_groups"][1], dict):
            caps_groups_val = res["caps_groups"][1]
        ok, got = res.get("caps_user") or (False, None)
        if ok and got is not None:
            caps_ccy = got.get("currency") or None
            row = got.get("row") if isinstance(got.get("row"), dict) else {}
            caps_row_detail = row
            with_agy = ctx.settings["modules"].get("antigravity", True)
            agy = caps_usage.surface_counts(row, "antigravity")
            gp = caps_usage.surface_counts(row, "gemini_platform")
            if with_agy:
                metrics["antigravityRequests"] = agy["requests"]
                metrics["antigravityTokens"] = agy["tokens"]
                available |= {"antigravityRequests", "antigravityTokens"}
            metrics["agentPlatformCalls"] = gp["requests"]
            available.add("agentPlatformCalls")
            last = caps_usage.last_active(row)
            if last is not None and (last_active is None or last > last_active):
                last_active = last
            if want_core:
                models_all = caps_usage.model_entries(row, prefixes, caps_ccy, price_map=pmap)
                if not with_agy:
                    models_all = [m for m in models_all if m["surface"] != "antigravity"]
                by_model = [m for m in models_all if m["surface"] == "antigravity"] if with_agy else None
        ok, got = res.get("caps_clients") or (False, None)
        if ok and got is not None and ctx.settings["modules"].get("antigravity", True):
            series["antigravityRequests"] = list(got["series"])
            if want_core:
                by_client = got["byClient"]
    models_all.sort(key=_model_sort_key)
    model_totals = None
    if want_core:
        priced_models = [r["cost"] for r in models_all if r.get("cost") is not None]
        total_ccy = caps_ccy
        model_totals = {
            "models": len({r["model"] for r in models_all if r.get("model")}),
            "cost": round(sum(priced_models), 6) if priced_models else None,
            "costPartial": any(bool(r.get("costPartial")) for r in models_all),
            "currency": total_ccy if priced_models else None,
        }
        if caps:
            qb = caps_usage.summarize_quota(models_all, fallback_cost=model_totals["cost"],
                                            caps_qb=caps_row_detail.get("quota_breakdown"))
            model_totals["quotaBreakdown"] = qb
            model_totals.update(caps_usage.sum_metering(models_all))
            model_totals["costBasis"] = qb["costBasis"] if (priced_models or qb["hasIncluded"]) else None
    # Lists stay null unless their source query succeeded.
    agents = None
    if "agents" in res:
        ok, rows = res["agents"]
        if ok:
            directory = directory_for(ctx, rows)
            agents = [{"agent": agent_label(r.get("agent_id"), r.get("agent_name"), directory),
                       "calls": to_int(r.get("calls")), "lastUsed": iso(r.get("last_used"))} for r in rows]
        else:
            ctx.warn_error(asrc.label, rows, "Gemini Enterprise activity logs")
    elif no_agent_column and sql_ok:
        agents = []  # no agent call logged yet: the agent id column appears with the first one
    files = None
    if "files" in res:
        ok, rows = res["files"]
        if ok:
            files = file_rows_to_items(rows)
        else:
            ctx.warn_error(msrc.label, rows, "Gemini Enterprise file uploads")
    # Activity-log upload calls are listed only when the upload count is based on them (the message log recorded
    # no uploads in the window), so the list and the count shown next to it always agree.
    act_counted = not sql_ok or "fileUploads" not in available or metrics["fileUploads"] > 0
    if not files and "files_act" in res:
        ok, rows = res["files_act"]
        if ok:
            if rows and act_counted:
                files = file_rows_to_items(rows)
            elif files is None:
                files = []
        else:
            ctx.warn_error(asrc.label, rows, "Gemini Enterprise activity logs")
    armor = None
    if "armor" in res:
        ok, value = res["armor"]
        if ok:
            armor = value[0]
        else:
            ctx.warn_error(osrc.label, value, "Model Armor logs")
    iam_out = status_payload = blocked_map = bindings = None
    single_traced = False
    projects_breakdown = None
    groups_info = None
    if want_core:
        if "single_iam" in res:
            ok_si, si_val = res["single_iam"]
            if ok_si and isinstance(si_val, dict):
                iam_out, blocked_map, bindings, single_traced = _detail_iam_from_single(
                    ctx, email, si_val, groups_info=caps_groups_val, models_all=models_all,
                    caps_row_detail=caps_row_detail,
                )
            else:
                # Legacy Caps API v1.4.12 (404 on GET /v1/caps/users/{email}) or credit mode: fall back cleanly.
                try:
                    fallback_iam = (True, iam_context(ctx))
                except Exception as err:  # pylint: disable=broad-except
                    LOG.warning("users detail iam_context fallback failed: %s", type(err).__name__)
                    fallback_iam = (False, err)
                iam_out, status_payload, blocked_map, bindings = _detail_iam(ctx, email, fallback_iam)
        else:
            iam_out, status_payload, blocked_map, bindings = _detail_iam(ctx, email, res.get("iam"))
        if caps:
            projects_breakdown = _projects_breakdown(caps_projects_val, iam_out, pmap, caps_ccy)
            groups_info = _groups_info(caps_groups_val, iam_out)
    combined = dict(metrics, **activity_totals)
    out_metrics = {k: (metrics[k] if k in available else None) for k in METRICS}
    series_names = (("gePrompts", "Gemini Enterprise prompts"), ("agentCalls", "Agent calls"),
                    ("notebooklmPrompts", "Gemini Notebook prompts"), ("antigravityRequests", "Antigravity requests"))
    activity_series = ([timeutil.series(k, name, series[k]) for k, name in series_names if k in available]
                       if want_activity else [])
    if hinted:
        # Same answer as find_email: an address with no activity, usage, rule, IAM binding or block record is unknown.
        # Only fall back to find_email lazily when the requested part itself produced no trace (avoids 20k-row scans
        # on normal User Drawer loads).
        listed = single_traced or (status_payload is not None and (
            any(u.get("email") == email for u in (status_payload.get("users") or []) +
                (status_payload.get("serviceAccounts") or [])) or
            any(r.get("email") == email for r in status_payload.get("exceptions") or [])))
        traced = (listed or email in (blocked_map or {}) or bool(bindings) or last_active is not None or
                  any(metrics.get(k) for k in METRICS) or any(activity_totals.values()) or bool(models_all) or
                  bool(agents) or bool(files) or bool(armor) or
                  bool(projects_breakdown and projects_breakdown.get("projects")) or
                  bool(groups_info and groups_info.get("groups")))
        if not traced and part is not None:
            found = find_email(ctx, uid, rng)
            traced = bool(found == email)
        if not traced:
            raise ApiError("not_found", "User not found.")
    out = {"user": {"uid": uid, "email": email, "lastActive": iso(last_active), "surfaces": surfaces_of(combined)},
           "metrics": out_metrics,
           "activity": timeutil.timeline(rng, activity_series) if activity_series else None,
           "antigravity": {"byModel": by_model, "byClient": by_client} if want_core else None,
           "models": models_all if want_core else None,
           "modelTotals": model_totals,
           "projectsBreakdown": projects_breakdown,
           "groupsInfo": groups_info,
           "agents": agents, "files": files, "armorEvents": armor,
           "iam": iam_out}
    if part:
        out["part"] = part
    return out


def detail_viewer_view(data):
    """GET /api/v1/users/detail for viewers and guests (the route's viewer_view, applied after the cache, which does not
    know the caller): the access actions and isAdminTarget flag are dropped. Only administrators can act on them,
    and they would tell who is an administrator (blockAll is never offered for one)."""
    iam = data.get("iam") if isinstance(data, dict) else None
    if not isinstance(iam, dict) or ("actions" not in iam and "isAdminTarget" not in iam):
        return data
    cleaned = dict(iam)
    if "actions" in cleaned:
        cleaned["actions"] = None
    cleaned.pop("isAdminTarget", None)
    return dict(data, iam=cleaned)


def _service_account_iam(ctx, iam_out, iam_state, readable):
    """The drawer of a service account: caps and the Caps block only (no license, no dashboard sign-in). None of the
    buttons for a protected account, or when the Caps API cannot manage service accounts."""
    feats = caps_identity.features(ctx)
    why = caps_identity.account_controls(feats)
    iam_out.update(serviceAccount=True, serviceAccountNote=why, note=ACCOUNT_NOTES.get(why))
    iam_out.update({k: iam_state.get(k) for k in ACCOUNT_FIELDS})
    if why is not None:
        return
    blocked = iam_state["state"] == "BLOCKED_BY_ADMIN"
    on = readable and iam_state["state"] != "UNKNOWN" and not iam_state.get("protected")
    iam_out["actions"].update(allow=on and iam_state["state"] == "CAPPED_BY_TOOL", setCap=on,
                              blockServices=on and not blocked, unblockServices=on and blocked)


def _build_detail_iam(ctx, email, iam_state, readable, policy, blocked_map):
    """Formats the drawer's iam object identically for both single-user and full-status paths."""
    # The Caps API denies with IAM deny policies, so the person's project role bindings are not read or changed here.
    bindings = [] if readable else None
    state = iam_state["state"]
    service_account = bool(iam_state.get("serviceAccount"))
    enforceable = state != "UNKNOWN" and readable and not service_account
    ai_block = iam_state.get("aiBlocked")
    is_ai_blocked = bool(ai_block and ai_block.get("active"))
    # GET /api/v1/users/detail is stored in the identity-blind route cache, so action flags must never depend on
    # ctx.identity.email (otherwise a caller viewing their own drawer poisons cached flags for other callers).
    # Self-lockout is enforced server-side on POST /api/v1/users/access-action.
    is_admin_target = bool(is_admin_email(email, (ctx.settings.get("security") or {}).get("admins")))
    iam_out = {"state": state, "reason": iam_state.get("reason"), "bindings": bindings,
               "aiBlocked": ai_block,
               "isAdminTarget": is_admin_target,
               "actions": {
                   "allow": enforceable and state in ("BLOCKED_BY_ADMIN", "CAPPED_BY_TOOL", "NO_ACCESS"),
                   "disallow": enforceable and state in ("ENFORCEABLE_ALLOWED", "CAPPED_BY_TOOL"),
                   "blockAll": readable and not is_admin_target and not is_ai_blocked and not service_account,
                   "unblockAll": readable and not is_admin_target and bool(ai_block) and not service_account,
               },
               "remediation": None}
    if service_account:
        _service_account_iam(ctx, iam_out, iam_state, readable)
    elif readable and caps_client.client_for(ctx) is not None:
        feats = caps_identity.features(ctx)
        if caps_identity.RULE_ACTIONS in feats["capabilities"]:
            iam_out["actions"]["setCap"] = True
            if policy and policy.get("meteredServices"):
                iam_out["meteredServices"] = list(policy["meteredServices"])
    for key in ("capsStatus", "blockedServices", "enforcementStatus", "restorePropagation", "unmeteredRequests"):
        if key in iam_state:
            iam_out[key] = iam_state[key]
    iam_out.update({k: iam_state.get(k) for k in CAP_FIELDS})
    policy = policy or {}
    iam_out["currency"] = policy.get("currency")
    iam_out["services"] = policy.get("defaultBlockServices")   # what allow / disallow and a reached cap change
    # The current cap period with explicit dates (an "allow until" rule ends at `end`) and what happens to someone over
    # the cap once a rule is revoked (manual review queue or automatic suspension).
    iam_out["capPeriod"] = {"start": policy.get("windowStart"), "end": policy.get("periodEnd"),
                            "nextReset": policy.get("nextReset"), "period": policy.get("period"),
                            "window": policy.get("window"), "timezone": policy.get("resetTimezone"),
                            "mode": policy.get("enforcementMode")} if policy else None
    return iam_out, blocked_map, bindings


def _detail_iam(ctx, email, iam_result):
    """Access state and actions of one person for the drawer. Returns (iam, status_payload, blocked_map, bindings)."""
    ok, iam = iam_result if iam_result is not None else (False, None)
    status_payload, internal = iam if ok else (None, None)
    blocked_map = _blocked_map(ctx)
    iam_state = iam_for(email, status_payload, internal, ctx=ctx, blocked_map=blocked_map)
    readable = bool(internal and internal.get("readable"))
    policy = (status_payload or {}).get("policy") or {}
    iam_out, blocked_map, bindings = _build_detail_iam(ctx, email, iam_state, readable, policy, blocked_map)
    return iam_out, status_payload, blocked_map, bindings


def _detail_iam_from_single(ctx, email, single, groups_info=None, models_all=None, caps_row_detail=None):
    """Formats the drawer's iam object from caps_governance.single_user_iam without scanning all users."""
    from . import caps_governance
    blocked_map = _blocked_map(ctx)
    iam_state = dict(single.get("iamState") or {"state": "UNKNOWN", "reason": None})
    ai_block = _ai_block_status(email, blocked_map)
    if ai_block is not None:
        iam_state["aiBlocked"] = ai_block
    if isinstance(groups_info, dict):
        if groups_info.get("groups"):
            iam_state["groups"] = list(groups_info["groups"])
        if groups_info.get("sharedPools") and not iam_state.get("groupPools"):
            iam_state["groupPools"] = list(groups_info["sharedPools"])
        # On real legacy Caps API v1.4.12 (HTTP 200 without v1.5.0 fields), single_user_iam ran in parallel
        # with placeholder group stubs; re-derive policy metadata now using the rich groups_info["groups"].
        cap_row = single.get("capRow") if isinstance(single.get("capRow"), dict) else {}
        lacks_native = (
            cap_row.get("effective_source") not in ("user", "group", "policy")
            or not cap_row.get("matched_group_name")
            or cap_row.get("matched_group_priority") is None
            or cap_row.get("compared_to_default") not in ("raised", "lowered", "same", "exempt", "blocked", "mixed")
        )
        if lacks_native and groups_info.get("groups"):
            groups_by_id = {g["id"]: g for g in groups_info["groups"] if isinstance(g, dict) and g.get("id")}
            derived = caps_governance.derive_policy_source_meta(
                cap_row,
                groups_by_id=groups_by_id,
                policy=single.get("capsPolicy") or {},
                exc=iam_state.get("exception"),
                state=iam_state.get("state"),
                rule_source=iam_state.get("ruleSource"),
                block_source=iam_state.get("blockSource"),
                cap_limits=iam_state.get("caps"),
                credit=False,
            )
            iam_state.update(derived)
        for k in ("effectiveSource", "matchedGroupId", "matchedGroupName", "matchedGroupPriority", "comparedToDefault"):
            if groups_info.get(k) is not None:
                iam_state[k] = groups_info[k]
    agy_models = [m for m in models_all or () if m.get("surface") == "antigravity"]
    if isinstance(single.get("capQuota"), dict):
        # The cap row has the quota split of the cap period but not what the usage was priced at.
        iam_state["quotaBreakdown"] = caps_usage.normalize_caps_quota_breakdown(single["capQuota"], model_rows=agy_models)
    if iam_state.get("quotaBreakdown") is None and models_all:
        if agy_models or (isinstance(caps_row_detail, dict) and caps_row_detail.get("quota_breakdown")):
            iam_state["quotaBreakdown"] = caps_usage.summarize_quota(
                agy_models,
                fallback_cost=iam_state.get("estimatedCost"),
                caps_qb=(caps_row_detail or {}).get("quota_breakdown") if isinstance(caps_row_detail, dict) else None,
            )
    readable = bool(single.get("readable"))
    policy = single.get("policy") or {}
    iam_out, blocked_map, bindings = _build_detail_iam(ctx, email, iam_state, readable, policy, blocked_map)
    return iam_out, blocked_map, bindings, bool(single.get("traced"))


def _needs_price_enrichment(qb):
    if qb is None:
        return True
    return isinstance(qb, dict) and to_int(qb.get("includedTokens")) > 0 and qb.get("includedListValue") is None


def _projects_breakdown(caps_projects, iam_out, price_map, currency):
    """Normalizes per-project breakdown for User Drawer, falling back to iam.projects on legacy Caps API v1.4.12."""
    if isinstance(caps_projects, dict):
        out = dict(caps_projects)
        out["source"] = "caps_api"
        if price_map and isinstance(out.get("projects"), list):
            enriched = []
            any_enriched = False
            for entry in out["projects"]:
                if isinstance(entry, dict) and _needs_price_enrichment(entry.get("quotaBreakdown")) and entry.get("models"):
                    m_entries = caps_usage.model_entries(
                        {"by_model": entry["models"]}, (), out.get("currency") or currency, price_map=price_map,
                    )
                    if m_entries:
                        entry = dict(entry, quotaBreakdown=caps_usage.summarize_quota(
                            m_entries, fallback_cost=entry.get("estimatedCost"),
                        ))
                        any_enriched = True
                enriched.append(entry)
            out["projects"] = enriched
            if any_enriched or _needs_price_enrichment(out.get("quotaBreakdown")):
                qbs = [e["quotaBreakdown"] for e in enriched if isinstance(e, dict) and isinstance(e.get("quotaBreakdown"), dict)]
                if qbs:
                    out["quotaBreakdown"] = caps_usage.merge_quota_breakdowns(qbs)
        return out
    # Legacy Caps API v1.4.12 fallback (GET /v1/users/{email}/projects returned 404).
    raw_projects = (iam_out or {}).get("projects") if isinstance(iam_out, dict) else None
    ccy = currency or (iam_out or {}).get("currency")
    entries = []
    for pr in raw_projects or ():
        if not isinstance(pr, dict) or not pr.get("project"):
            continue
        usage = pr.get("usage") if isinstance(pr.get("usage"), dict) else {}
        cap = caps_usage._normalize_project_cap_entry(pr)
        req = to_int(usage.get("requests"))
        tok = to_int(usage.get("total_tokens"))
        est = usage.get("estimated_cost")
        est = float(est) if isinstance(est, (int, float)) and not isinstance(est, bool) else None
        # GET /v1/caps/users names no model per project, so only the person's own basis is known here.
        qb = caps_usage.normalize_caps_quota_breakdown(
            pr.get("quota_breakdown"), model_rows=[((iam_out or {}).get("quotaBreakdown") or {})])
        entries.append({
            "project": str(pr["project"]),
            "managed": True,
            "used": bool(req or tok),
            "requests": req,
            "tokens": tok,
            "estimatedCost": est,
            "quotaBreakdown": qb,
            "models": [],
            "cap": cap,
            "limit": (cap or {}).get("limit"),
            "status": (cap or {}).get("status") or "active",
            "overCap": bool((cap or {}).get("overCap")),
            "overCapReasons": list((cap or {}).get("overCapReasons") or []),
            "utilizationPct": (cap or {}).get("utilizationPct"),
            "enforcementStatus": (cap or {}).get("enforcementStatus") or "none",
            "blockedServices": list((cap or {}).get("blockedServices") or []),
        })
    return {
        "multiProject": bool((iam_out or {}).get("multiProject")) or len(entries) > 1,
        "currency": ccy,
        "quotaBreakdown": (iam_out or {}).get("quotaBreakdown") if isinstance(iam_out, dict) else None,
        "projects": entries,
        "source": "fallback",
    }


def _groups_info(caps_groups, iam_out):
    """Normalizes group membership and effective policy source for User Drawer, with v1.4.12 fallback."""
    if isinstance(caps_groups, dict):
        out = dict(caps_groups)
        out["source"] = "caps_api"
        if isinstance(iam_out, dict):
            for k in ("effectiveSource", "matchedGroupId", "matchedGroupName", "matchedGroupPriority", "comparedToDefault"):
                if out.get(k) is None and iam_out.get(k) is not None:
                    out[k] = iam_out[k]
        return out
    iam_out = iam_out if isinstance(iam_out, dict) else {}
    return {
        "groups": list(iam_out.get("groups") or []),
        "excludedFrom": [],
        "sharedPools": list(iam_out.get("groupPools") or []),
        "effectiveCapRuleSource": iam_out.get("ruleSource"),
        "effectiveBlockSource": iam_out.get("blockSource"),
        "effectiveSource": iam_out.get("effectiveSource") or "policy",
        "matchedGroupId": iam_out.get("matchedGroupId"),
        "matchedGroupName": iam_out.get("matchedGroupName"),
        "matchedGroupPriority": iam_out.get("matchedGroupPriority"),
        "comparedToDefault": iam_out.get("comparedToDefault") or "same",
        "source": "fallback",
    }


def access_action(ctx):
    """POST /api/v1/users/access-action {uid, email?, action: block_all | unblock_all, note?}."""
    uid = ctx.body.get("uid")
    email = ctx.body.get("email")
    action = ctx.body.get("action")
    if action not in ("block_all", "unblock_all"):
        raise ApiError("bad_request", "Field 'action' must be 'block_all' or 'unblock_all'.")
    if uid is not None and (not isinstance(uid, str) or len(uid) != 16 or any(c not in "0123456789abcdef" for c in uid)):
        raise ApiError("bad_request", "Field 'uid' is invalid.")
    if uid is None and (not isinstance(email, str) or not email.strip()):
        raise ApiError("bad_request", "Field 'uid' or 'email' is required.")
    if email is not None and not isinstance(email, str):
        raise ApiError("bad_request", "Field 'email' must be a string.")
    if isinstance(email, str):
        email = email.strip() or None
    from . import caps_governance
    if caps_client.client_for(ctx) is None:
        raise caps_governance.not_configured_error()
    return caps_governance.access_action(ctx, action, uid=uid, email=email, note=ctx.body.get("note"),
                                         services=ctx.body.get("services"))
