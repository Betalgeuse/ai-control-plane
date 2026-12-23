"""Discovers calendar months (YYYY-MM) that actually have accumulated telemetry or billing data.

Uses metadata-only queries (BigQuery INFORMATION_SCHEMA.PARTITIONS and cached sharded table suffixes, plus
lightweight Caps API day-granularity surface facts and aggregated Monitoring series when needed) so period
dropdowns show only months with real records instead of empty placeholder months.
"""

from __future__ import annotations

import datetime as dt
import logging
import re

from .. import caps_client, config, timeutil
from . import base as _base
from . import caps_usage, monitoring

LOG = logging.getLogger("controlplane.activity_months")

YM_COMPACT_RE = re.compile(r"^(20\d{2})(0[1-9]|1[0-2])\Z")
YM_RE = re.compile(r"^(20\d{2})-(0[1-9]|1[0-2])\Z")
SHARD_DATE_RE = re.compile(r"^(20\d{2})(0[1-9]|1[0-2])\d{2}\Z")

_AGY_PREFIXES = ("businessaicode_",)
_MODEL_TABLE_PREFIXES = ("businessaicode_", "aiplatform_googleapis_com_inference")
_USER_TABLE_PREFIXES = (
    "businessaicode_", "cloudaudit_", "discoveryengine_", "modelarmor_",
    "gen_ai_", "notebooklm_", "aiplatform_",
)


def _norm_ym(raw):
    text = str(raw or "").strip()
    m = YM_COMPACT_RE.match(text)
    if m:
        return "%s-%s" % (m.group(1), m.group(2))
    m = YM_RE.match(text)
    if m:
        return "%s-%s" % (m.group(1), m.group(2))
    return None


def _classify_audit_table(name, ym, buckets):
    low = (name or "").lower()
    buckets["all"].add(ym)
    if low.startswith(_AGY_PREFIXES):
        buckets["antigravity"].add(ym)
    if low.startswith(_MODEL_TABLE_PREFIXES):
        buckets["models"].add(ym)
    if low.startswith(_USER_TABLE_PREFIXES):
        buckets["users"].add(ym)


def _partitions_ref(project, dataset):
    if not (config.valid_project(project) and config.valid_dataset(dataset)):
        raise ValueError("invalid dataset reference")
    return "`%s.%s.INFORMATION_SCHEMA.PARTITIONS`" % (project, dataset)


def _audit_months(ctx, errors=None):
    """Months discovered from audit dataset daily partitions and date-sharded tables (metadata only)."""
    buckets = {"all": set(), "models": set(), "users": set(), "antigravity": set()}
    if not config.workspace_configured(ctx.settings):
        return buckets
    project = getattr(ctx, "central_audit_project", "") or ctx.project
    dataset = ctx.audit_dataset
    if not (config.valid_project(project) and config.valid_dataset(dataset)):
        return buckets
    try:
        parts_ref = _partitions_ref(project, dataset)
        sql = (
            "SELECT REGEXP_REPLACE(table_name, r'_[0-9]{8}$', '') AS table_name, "
            "CASE "
            "  WHEN REGEXP_CONTAINS(partition_id, r'^[0-9]{8}$') THEN SUBSTR(partition_id, 1, 6) "
            "  WHEN REGEXP_CONTAINS(table_name, r'_20[0-9]{6}$') THEN SUBSTR(RIGHT(table_name, 8), 1, 6) "
            "  ELSE NULL "
            "END AS ym "
            "FROM %s "
            "WHERE total_rows > 0 "
            "  AND (REGEXP_CONTAINS(partition_id, r'^[0-9]{8}$') OR REGEXP_CONTAINS(table_name, r'_20[0-9]{6}$')) "
            "GROUP BY 1, 2"
            % parts_ref
        )
        rows = ctx.query(sql, {}, "system")
        for row in rows or ():
            ym = _norm_ym(row.get("ym"))
            if ym:
                _classify_audit_table(row.get("table_name") or "", ym, buckets)
    except Exception as err:  # pylint: disable=broad-except
        LOG.info("audit partition month discovery unavailable: %s", type(err).__name__)
        if errors is not None:
            errors.append("audit")
    return buckets


def _billing_months(ctx, errors=None):
    """Months discovered from the configured billing export table's partitions (metadata only)."""
    months = set()
    if not config.billing_configured(ctx.settings):
        return months
    b = ctx.settings["workspace"]["billing"]
    bproj = config.billing_project(ctx.settings)
    bds = b.get("dataset") or ""
    btbl = b.get("table") or ""
    if not (config.valid_project(bproj) and config.valid_dataset(bds) and config.valid_table(btbl)):
        return months
    try:
        parts_ref = _partitions_ref(bproj, bds)
        sql = (
            "SELECT SUBSTR(partition_id, 1, 6) AS ym "
            "FROM %s "
            "WHERE table_name = @table AND total_rows > 0 AND REGEXP_CONTAINS(partition_id, r'^[0-9]{8}$') "
            "GROUP BY ym"
            % parts_ref
        )
        rows = ctx.query(sql, {"table": btbl}, "system")
        for row in rows or ():
            ym = _norm_ym(row.get("ym"))
            if ym:
                months.add(ym)
    except Exception as err:  # pylint: disable=broad-except
        LOG.info("billing partition month discovery unavailable: %s", type(err).__name__)
        if errors is not None:
            errors.append("billing")
    return months


def _caps_months(ctx, today, errors=None):
    """Months with Antigravity or Gemini Platform activity reported by the Caps API (1 day-granularity call)."""
    buckets = {"all": set(), "models": set(), "users": set(), "antigravity": set()}
    if caps_client.client_for(ctx) is None:
        return buckets
    start = today - dt.timedelta(days=364)
    rng = timeutil.DateRange(start, today, "day", ctx.tz_name)
    sub = ctx.child() if hasattr(ctx, "child") else ctx
    try:
        got = caps_usage.facts(sub, rng, "surface")
    except Exception as err:  # pylint: disable=broad-except
        LOG.info("caps month discovery unavailable: %s", type(err).__name__)
        if errors is not None:
            errors.append("caps")
        return buckets
    if not got:
        if errors is not None and any(w.get("code") in _base.TRANSIENT_CODES for w in getattr(sub, "warnings", ())):
            errors.append("caps")
        return buckets
    for day, item in got.get("rows") or ():
        if not (item.get("requests") or item.get("total_tokens")):
            continue
        ym = day.strftime("%Y-%m")
        surface = str(item.get("surface") or "")
        buckets["all"].add(ym)
        buckets["users"].add(ym)
        buckets["models"].add(ym)
        if surface == "antigravity":
            buckets["antigravity"].add(ym)
    return buckets


def _monitoring_months(ctx, errors=None):
    """Months with Gemini Platform token metrics in Cloud Monitoring (fallback when Billing Export is off)."""
    try:
        return monitoring.active_months(ctx, days=180)
    except Exception as err:  # pylint: disable=broad-except
        LOG.info("monitoring month discovery unavailable: %s", type(err).__name__)
        if errors is not None:
            errors.append("monitoring")
        return set()


def _finalize(raw_set, cur_ym):
    valid = sorted({m for m in raw_set if m and YM_RE.match(m) and m <= cur_ym}, reverse=True)
    return valid or [cur_ym]


def discover(ctx):
    """Returns {"all", "models", "users", "antigravity", "today"} of accumulated YYYY-MM months (newest first)."""
    today = timeutil.today_in(ctx.tz_name)
    cur_ym = today.strftime("%Y-%m")

    def compute(c):
        errors = []
        tasks = {"audit": lambda: _audit_months(c, errors)}
        has_billing = config.billing_configured(c.settings)
        if has_billing:
            tasks["billing"] = lambda: _billing_months(c, errors)
        if caps_client.client_for(c) is not None:
            tasks["caps"] = lambda: _caps_months(c, today, errors)
        if not has_billing and config.workspace_configured(c.settings):
            tasks["monitoring"] = lambda: _monitoring_months(c, errors)

        runner = getattr(c, "run_composite", None) or c.run
        res = runner(tasks)
        merged = {"all": set(), "models": set(), "users": set(), "antigravity": set()}
        for name in ("audit", "caps"):
            if name not in tasks:
                continue
            ok, val = res.get(name, (False, None))
            if not ok:
                errors.append(name)
            elif isinstance(val, dict):
                for key in merged:
                    merged[key].update(val.get(key) or ())
        ok_b, b_months = res.get("billing", (True, None))
        if not ok_b:
            errors.append("billing")
        elif b_months:
            merged["models"].update(b_months)
            merged["all"].update(b_months)
        ok_m, m_months = res.get("monitoring", (True, None))
        if not ok_m:
            errors.append("monitoring")
        elif m_months:
            merged["models"].update(m_months)
            merged["all"].update(m_months)
        # Union models + users + antigravity into `all` so global picker covers every module's accumulated months.
        merged["all"].update(merged["models"], merged["users"], merged["antigravity"])
        result = {
            "all": _finalize(merged["all"], cur_ym),
            "models": _finalize(merged["models"], cur_ym),
            "users": _finalize(merged["users"], cur_ym),
            "antigravity": _finalize(merged["antigravity"], cur_ym),
            "today": today.isoformat(),
        }
        return result, bool(errors)

    cache = getattr(getattr(ctx, "app", None), "cache", None)
    if cache is not None and hasattr(cache, "get_or_compute"):
        cache_key = ("memo", "activity_months", getattr(ctx, "version", 0),
                     getattr(ctx, "selected_project", "all"), cur_ym)
        want_fresh = _base._is_refresh_requested(ctx)  # pylint: disable=protected-access
        kwargs = {"cacheable": lambda pair: not pair[1]}
        if want_fresh:
            kwargs["fresh"] = True
        result, _ = cache.get_or_compute(cache_key, 1800, lambda: compute(ctx), **kwargs)
        return result[0]
    return compute(ctx)[0]
