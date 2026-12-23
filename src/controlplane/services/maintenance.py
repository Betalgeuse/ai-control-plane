"""Maintenance tick: scheduled work, run from Cloud Scheduler (POST /api/v1/system/maintenance every few minutes,
MAINTENANCE_SCHEDULE in scripts/deploy.sh) and from an in-process monitor, always idempotently:

- the daily official price and exchange-rate check at pricing.sync_time in pricing.sync_timezone (default: the
  workspace timezone), so the schedule is changed in Settings without touching Cloud Scheduler;
- the telemetry route budget guard on every tick (pause routes over budget, resume them at the next local day);
- once a day, after the price check: retention re-application and group following for telemetry routes;
- with the Caps API: the hand-over of marker roles left by the retired allow-policy swap (governance.release_markers),
  so that the move to the Caps API never leaves anyone suspended by a leftover marker role. This cleanup path stays for
  one more release and is then removed together with the runtime's project IAM write role;
- with the Caps API and credit caps in automatic mode: the credit cap run (caps_governance.credit_run, D1) every
  CAPS_CREDIT_SECONDS, because the Caps API does not evaluate the control plane's credit budgets itself;
- with the Caps API: organization unit and project budget threshold alerts (budget_alerts.run, D4) every
  BUDGET_ALERT_SECONDS, and on every tick while the last delivery failed.

Each task is claimed in the maintenance document before it runs, so several instances and the in-process monitor
never run the same task at the same time; a failed run is retried on a later tick.
"""

from __future__ import annotations

import datetime as dt
import logging
import os
import threading
import time

from ..httpkit import now_iso
from ..settings_store import aux_docs
from . import caps_identity, route_snapshots
from .base import parse_rfc3339, require_identity_admin

LOG = logging.getLogger("controlplane.maintenance")

DOC = "maintenance"
# A claimed task whose run did not finish is retried after this long (a crashed instance must not block it).
STALE_RUN_SECONDS = 900
# Ticks closer together than this skip the route budget guard (the scheduler and the in-process monitor overlap).
GUARD_MIN_SECONDS = 300
MONITOR_SECONDS = 300
# Marker roles left by iam_allow_swap (governance.release_markers): checked hourly, and every 10 minutes while
# someone is waiting for the current enforcement method or the last check failed.
MARKERS_IDLE_SECONDS = 3600
MARKERS_PENDING_SECONDS = 600
# Credit caps with the Caps API (caps_governance.credit_run): how often the maintenance tick runs them.
CAPS_CREDIT_SECONDS = 900
# Budget threshold alerts (budget_alerts.run): how often they are checked when the last check succeeded.
BUDGET_ALERT_SECONDS = 900
# Non-blocking background cache warm-up for hot routes (/available-months, /overview/summary).
WARMUP_MIN_SECONDS = 240
_WARMUP_LOCK = threading.Lock()
_WARMUP_STATE = {}  # id(app) -> {"running": bool, "lastAt": float}


def _now():
    return dt.datetime.now(dt.timezone.utc)


def cloud_run_scheduler_managed(app, environ=None):
    """True on Cloud Run when Cloud Scheduler drives maintenance (non-IAP mode).
    Cloud Run throttles CPU outside active HTTP requests, so daemon threads freeze mid-RPC and cause socket errors."""
    env = os.environ if environ is None else environ
    if not env.get("K_SERVICE"):
        return False
    configured = "auto"
    if app is not None and getattr(app, "settings", None) is not None:
        try:
            settings, _ = app.settings.snapshot()
            configured = ((settings.get("security") or {}).get("auth_mode") or "auto").strip().lower()
        except Exception:  # pylint: disable=broad-except
            configured = "auto"
    from ..security import resolve_auth_mode
    try:
        return resolve_auth_mode(configured, env) != "iap"
    except ValueError:
        return False


def _claim(app, task, due):
    """Marks `task` as running when due(record) says so and no other run is in progress. True when claimed."""
    def apply(doc):
        runs = doc.setdefault("runs", {})
        rec = dict(runs.get(task) or {})
        if not due(rec):
            return False
        started = parse_rfc3339(rec.get("startedAt"))
        if rec.get("status") == "running" and started and (_now() - started).total_seconds() < STALE_RUN_SECONDS:
            return False
        rec.update({"status": "running", "startedAt": now_iso()})
        runs[task] = rec
        return True
    try:
        return bool(aux_docs(app).mutate(DOC, apply))
    except Exception as err:  # pylint: disable=broad-except
        LOG.warning("maintenance claim failed task=%s: %s", task, type(err).__name__)
        return False


def _finish(app, task, ok, summary=None, error=None):
    def apply(doc):
        rec = dict((doc.setdefault("runs", {})).get(task) or {})
        rec.update({"status": "ok" if ok else "error", "finishedAt": now_iso(), "summary": summary,
                    "error": (str(error)[:200] if error else None)})
        if ok:
            rec["lastSuccess"] = rec["finishedAt"]
        doc["runs"][task] = rec
        return True
    try:
        aux_docs(app).mutate(DOC, apply)
    except Exception as err:  # pylint: disable=broad-except
        LOG.warning("maintenance record failed task=%s: %s", task, type(err).__name__)


def status(app):
    doc, _ = aux_docs(app).load(DOC)
    return doc.get("runs") or {}


def _system_ctx(app, actor):
    from .base import Ctx
    from ..security import Identity
    settings, version = app.settings.snapshot()
    return Ctx(app, settings, version, Identity(actor, "admin", "scheduler", "maintenance:%s" % actor))


def _caps_mode(app):
    client = getattr(app, "caps_client", None)
    return bool(client is not None and getattr(client, "configured", False))


def _release_markers(app, settings, actor, trigger, out):
    """Task antigravity_markers (governance.release_markers): marker roles left by the retired allow-policy swap,
    released against the Caps API status (skipped without the Caps API, which decides who stays suspended)."""
    from . import governance
    if not (settings.get("modules") or {}).get("antigravity", True) or not _caps_mode(app):
        return

    def due(rec):
        if trigger == "manual":
            return True
        last = parse_rfc3339(rec.get("finishedAt"))
        pending = rec.get("status") == "error" or bool((rec.get("summary") or {}).get("waiting"))
        return last is None or (_now() - last).total_seconds() >= (MARKERS_PENDING_SECONDS if pending
                                                                      else MARKERS_IDLE_SECONDS)

    if not _claim(app, "antigravity_markers", due):
        return
    try:
        res = governance.release_markers(_system_ctx(app, actor), trigger=trigger) or {}
        summary = {key: res.get(key) for key in ("holders", "released", "waiting", "manual", "error")}
        out["antigravity_markers"] = summary
        _finish(app, "antigravity_markers", res.get("error") is None, summary, error=res.get("error"))
    except Exception as err:  # pylint: disable=broad-except
        LOG.warning("marker role release failed: %s", type(err).__name__)
        out["antigravity_markers"] = {"error": type(err).__name__}
        _finish(app, "antigravity_markers", False, error=type(err).__name__)


def _caps_credit(app, settings, actor, trigger, out):
    """Task caps_credit: credit caps (cap_model credit_budget) in automatic mode with the Caps API (D1)."""
    from . import caps_governance, governance
    ag = (settings.get("governance") or {}).get("antigravity") or {}
    if not (settings.get("modules") or {}).get("antigravity", True) or not governance.credit_mode(ag) or \
            (ag.get("enforcement_mode") or "manual") != "auto" or not _caps_mode(app):
        return

    def due(rec):
        if trigger == "manual":
            return True
        last = parse_rfc3339(rec.get("finishedAt"))
        return last is None or (_now() - last).total_seconds() >= CAPS_CREDIT_SECONDS

    if not _claim(app, "caps_credit", due):
        return
    try:
        res = caps_governance.credit_run(_system_ctx(app, actor), dry_run=False, trigger="scheduled")
        changes = res.get("changes") or []
        summary = {"suspended": sum(1 for c in changes if c.get("action") == "block"),
                   "restored": sum(1 for c in changes if c.get("action") == "restore"), "result": res.get("result")}
        out["caps_credit"] = summary
        _finish(app, "caps_credit", True, summary)
    except Exception as err:  # pylint: disable=broad-except
        LOG.warning("credit cap run failed: %s", type(err).__name__)
        out["caps_credit"] = {"error": type(err).__name__}
        _finish(app, "caps_credit", False, error=type(err).__name__)


def _budget_alerts(app, settings, actor, trigger, out):
    """Task budget_alerts: thresholds of organization unit and project budgets announced once per month (D4). The
    summary notes why it was skipped (no Caps API, no webhook, no budgets); a failed delivery is retried next tick."""
    from . import budget_alerts
    if not (settings.get("modules") or {}).get("chargeback", True):
        return

    def due(rec):
        if trigger == "manual" or rec.get("status") == "error":
            return True
        last = parse_rfc3339(rec.get("finishedAt"))
        return last is None or (_now() - last).total_seconds() >= BUDGET_ALERT_SECONDS

    if not _claim(app, "budget_alerts", due):
        return
    try:
        res = budget_alerts.run(_system_ctx(app, actor)) or {}
        out["budget_alerts"] = res
        _finish(app, "budget_alerts", "error" not in res, res, error=res.get("error"))
    except Exception as err:  # pylint: disable=broad-except
        LOG.warning("budget alerts failed: %s", type(err).__name__)
        out["budget_alerts"] = {"error": type(err).__name__}
        _finish(app, "budget_alerts", False, error=type(err).__name__)


def _warm_hot_caches(app, settings, version, actor):
    """Best-effort warm-up of hot summary route caches (/available-months, /overview/summary). Never raises."""
    from .. import timeutil
    from ..security import Identity
    from . import activity_months, overview
    from .base import Ctx, TRANSIENT_CODES

    cache = getattr(app, "cache", None)
    if cache is None or not hasattr(cache, "set"):
        return
    identity = Identity(actor, "admin", "scheduler", "warmup:%s" % actor)

    # 1. Warm /api/v1/system/available-months (ttl=1800)
    try:
        m_key = ("route", "/api/v1/system/available-months", None, (), version)
        hit, _ = cache.get(m_key)
        if not hit:
            m_ctx = Ctx(app, settings, version, identity, params={}, body={})
            m_data = activity_months.discover(m_ctx)
            if not any(w["code"] in TRANSIENT_CODES for w in m_ctx.warnings):
                cache.set(m_key, {"data": m_data, "warnings": list(m_ctx.warnings),
                                  "sources": sorted(m_ctx.sources), "generatedAt": now_iso()}, 1800)
    except Exception as err:  # pylint: disable=broad-except
        LOG.debug("cache warm-up skipped for available-months: %s", type(err).__name__)

    # 2. Warm default-range /api/v1/overview/summary (also warms models_usage, licenses, registry, CapsClient)
    if (settings.get("modules") or {}).get("overview", True):
        try:
            ws = settings.get("workspace") or {}
            rng = timeutil.parse_range({}, ws.get("timezone") or "UTC", ws.get("default_range_days") or 14)
            window = (rng.start.isoformat(), rng.end.isoformat(), rng.granularity, rng.tz_name)
            o_key = ("route", "/api/v1/overview/summary", window, (), version)
            hit, _ = cache.get(o_key)
            if not hit:
                ttl = int((settings.get("server") or {}).get("cache_ttl_seconds") or 120)
                if ttl > 0:
                    o_ctx = Ctx(app, settings, version, identity, params={}, body={}, rng=rng)
                    o_data = overview.summary(o_ctx)
                    if not any(w["code"] in TRANSIENT_CODES for w in o_ctx.warnings):
                        cache.set(o_key, {"data": o_data, "warnings": list(o_ctx.warnings),
                                          "sources": sorted(o_ctx.sources), "generatedAt": now_iso()}, ttl)
        except Exception as err:  # pylint: disable=broad-except
            LOG.debug("cache warm-up skipped for overview/summary: %s", type(err).__name__)


def _trigger_cache_warmup(app, settings, version, actor):
    """Spawns a single-flight non-blocking daemon thread to warm hot caches when running on a live app."""
    gcp = getattr(app, "gcp", None)
    if (gcp is None or not hasattr(gcp, "run_parallel") or getattr(app, "registry", None) is None
            or getattr(app, "cache", None) is None):
        return False
    now = time.monotonic()
    app_key = id(app)
    with _WARMUP_LOCK:
        state = _WARMUP_STATE.get(app_key)
        if state and (state.get("running") or (now - state.get("lastAt", 0.0)) < WARMUP_MIN_SECONDS):
            return False
        if len(_WARMUP_STATE) > 64:
            _WARMUP_STATE.clear()
        _WARMUP_STATE[app_key] = {"running": True, "lastAt": now}

    def _run():
        try:
            _warm_hot_caches(app, settings, version, actor)
        except Exception as err:  # pylint: disable=broad-except
            LOG.debug("cache warm-up failed: %s", type(err).__name__)
        finally:
            with _WARMUP_LOCK:
                rec = _WARMUP_STATE.get(app_key)
                if rec is not None:
                    rec["running"] = False
                    rec["lastAt"] = time.monotonic()

    threading.Thread(target=_run, name="cp-cache-warmup", daemon=True).start()
    return True


def tick(app, actor="system:maintenance", trigger="scheduled"):
    """Runs every task that is due. Returns {task: summary or error}."""
    from . import pricing_sync, telemetry, telemetry_routing
    from .. import config
    settings, version = app.settings.snapshot()
    out = {}
    if not config.workspace_configured(settings):
        return {"skipped": "workspace not configured"}

    # 1. Daily official price and exchange-rate check (a manual sync since the scheduled time also counts).
    synced_at = (app.settings.pricing_state() or {}).get("syncedAt")
    if _claim(app, "pricing_sync", lambda rec: pricing_sync.is_due(settings, synced_at)):
        try:
            res = pricing_sync.sync_pricing(app, actor=actor, trigger=trigger)
            out["pricing_sync"] = {"models": len(res.get("models") or []), "newAlerts": res.get("newAlertsCount")}
            _finish(app, "pricing_sync", True, out["pricing_sync"])
        except Exception as err:  # pylint: disable=broad-except
            LOG.warning("scheduled price sync failed: %s", type(err).__name__)
            out["pricing_sync"] = {"error": type(err).__name__}
            _finish(app, "pricing_sync", False, error=type(err).__name__)

    # 1a. The control plane's own service account stays registered as protected with the Caps API (caps_identity).
    out["self_protection"] = caps_identity.ensure_self_protected(app)["status"]

    # 1b. Marker roles left by the allow-policy method after a switch to the deny policy or notify only: hourly, every
    #     tick while someone is waiting, and on every manual run (governance.release_markers).
    _release_markers(app, settings, actor, trigger, out)
    # 1c. Credit caps with the Caps API in automatic mode (caps_governance.credit_run).
    _caps_credit(app, settings, actor, trigger, out)
    # 1d. Budget threshold alerts (organization units and projects, on the Caps chargeback figures).
    _budget_alerts(app, settings, actor, trigger, out)

    if not (settings.get("modules") or {}).get("telemetry", True):
        _trigger_cache_warmup(app, settings, version, actor)
        return out

    # 2. Periodic telemetry discovery snapshot (all projects + Gemini source profiling) so opening Telemetry Extensions
    #    is always instant even on cold Cloud Run instances.
    if getattr(app, "gcp", None) is not None:
        snap_doc, _ = aux_docs(app).load(telemetry.DISCOVERY_DOC)
        snap_project = snap_doc.get("project") if isinstance(snap_doc, dict) else None
        snap_updated = parse_rfc3339(snap_doc.get("updatedAt")) if isinstance(snap_doc, dict) else None
        snap_pending = bool((((snap_doc or {}).get("data") or {}).get("aiGrouping") or {}).get("pending")) \
            if isinstance(snap_doc, dict) else False
        snap_cfg_changed = bool(snap_doc.get("configFp")
                                and snap_doc.get("configFp") != telemetry._discovery_config_fp(settings)) \
            if isinstance(snap_doc, dict) else False

        def discovery_due(_rec):
            if snap_project != settings["workspace"]["project_id"] or snap_updated is None:
                return True
            if snap_pending or snap_cfg_changed:
                return True
            return (_now() - snap_updated).total_seconds() >= telemetry.DISCOVERY_REFRESH_SECONDS

        if _claim(app, "telemetry_discovery", discovery_due):
            try:
                snap = telemetry.refresh_discovery_snapshot(app, actor=actor, allow_uncached_ai=True)
                data = (snap or {}).get("data") or {}
                disc_summary = {
                    "projects": len((snap or {}).get("projects") or []),
                    "tables": len(data.get("tables") or []),
                    "logs": len(data.get("logs") or []),
                    "profiled": ((data.get("aiGrouping") or {}).get("profiled")) or 0,
                }
                out["telemetry_discovery"] = disc_summary
                _finish(app, "telemetry_discovery", True, disc_summary)
            except Exception as err:  # pylint: disable=broad-except
                LOG.warning("scheduled telemetry discovery failed: %s", type(err).__name__)
                out["telemetry_discovery"] = {"error": type(err).__name__}
                _finish(app, "telemetry_discovery", False, error=type(err).__name__)

    state, _ = aux_docs(app).load(telemetry_routing.STATE_DOC)
    if not state.get("routes"):
        _trigger_cache_warmup(app, settings, version, actor)
        return out

    # 3. Daily route upkeep after the price check: retention and group following.
    def daily_due(rec):
        return pricing_sync.is_due(settings, rec.get("lastSuccess"))

    daily = _claim(app, "telemetry_daily", daily_due)

    # 4. Route budget guard on every tick (at most every GUARD_MIN_SECONDS), always when the daily upkeep runs.
    def guard_due(rec):
        last = parse_rfc3339(rec.get("lastSuccess"))
        return last is None or (_now() - last).total_seconds() >= GUARD_MIN_SECONDS

    if daily or _claim(app, "telemetry_guard", guard_due):
        task = "telemetry_daily" if daily else "telemetry_guard"
        try:
            ctx = _system_ctx(app, actor)
            summary = telemetry_routing.run_enforcement(ctx, trigger="daily" if daily else trigger, follow=daily)
            route_snapshots.purge(app)
            out[task] = summary
            _finish(app, task, True, {k: summary.get(k) for k in ("paused", "resumed", "followed", "retention",
                                                                  "errors", "gbToday")})
            if daily:
                _finish(app, "telemetry_guard", True, {"via": "telemetry_daily"})
        except Exception as err:  # pylint: disable=broad-except
            LOG.warning("telemetry route enforcement failed: %s", type(err).__name__)
            out[task] = {"error": type(err).__name__}
            _finish(app, task, False, error=type(err).__name__)
    _trigger_cache_warmup(app, settings, version, actor)
    return out


def run(ctx):
    """POST /api/v1/system/maintenance: the scheduler tick (administrators may run it too)."""
    if getattr(ctx.identity, "auth_mode", "") != "scheduler":
        require_identity_admin(ctx)
    trigger = "scheduled" if ctx.identity.auth_mode == "scheduler" else "manual"
    results = tick(ctx.app, actor=ctx.identity.email or "admin", trigger=trigger)
    return {"results": results, "runs": status(ctx.app)}


MONITOR_OPT_IN_ENV = "MAINTENANCE_MONITOR"


def local_monitor_allowed(app, environ=None):
    """False for a local development run (auth mode local) unless MAINTENANCE_MONITOR=1: a local run pointed at a
    live SETTINGS_BUCKET and project would otherwise claim and run the live deployment's maintenance tasks (price
    sync, marker release, credit caps)."""
    env = os.environ if environ is None else environ
    from ..security import resolve_auth_mode
    configured = "auto"
    if app is not None and getattr(app, "settings", None) is not None:
        try:
            settings, _ = app.settings.snapshot()
            configured = ((settings.get("security") or {}).get("auth_mode") or "auto").strip().lower()
        except Exception:  # pylint: disable=broad-except
            configured = "auto"
    try:
        mode = resolve_auth_mode(configured, env)
    except ValueError:
        mode = configured
    if mode != "local":
        return True
    return str(env.get(MONITOR_OPT_IN_ENV) or "").strip().lower() in ("1", "true", "yes")


class MaintenanceMonitor:
    """In-process fallback for the scheduler tick (local runs, or IAP instances where Cloud Scheduler cannot call in).
    On standard Cloud Run deployments, Cloud Scheduler invokes POST /api/v1/system/maintenance with dedicated CPU.
    A local run (AUTH_MODE=local) starts it only with MAINTENANCE_MONITOR=1 (local_monitor_allowed)."""

    def __init__(self, app, interval=MONITOR_SECONDS, environ=None):
        self.app = app
        self.interval = interval
        self.environ = environ
        self._stop = threading.Event()
        self._thread = None

    def start(self):
        if cloud_run_scheduler_managed(self.app, self.environ):
            LOG.info("Cloud Run scheduler mode: skipping in-process maintenance thread (driven by Cloud Scheduler)")
            return False
        if not local_monitor_allowed(self.app, self.environ):
            LOG.info("auth_mode=local: in-process maintenance thread not started (set %s=1 to run scheduled work "
                     "against the configured project and settings bucket)", MONITOR_OPT_IN_ENV)
            return False
        if self._thread is None:
            self._thread = threading.Thread(target=self._loop, name="maintenance-monitor", daemon=True)
            self._thread.start()
        return True

    def stop(self):
        self._stop.set()

    def _loop(self):
        if self._stop.wait(3.0):
            return
        while True:
            try:
                tick(self.app, actor="system:monitor", trigger="scheduled")
            except Exception as err:  # pylint: disable=broad-except
                LOG.warning("maintenance tick failed: %s", type(err).__name__)
            if self._stop.wait(self.interval):
                return
