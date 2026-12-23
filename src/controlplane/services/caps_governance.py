"""Antigravity controls through the Caps API: the status adapter and every write path.

The Caps API is the only enforcement engine: the control plane has no local cap evaluation, deny policy writer,
enforcement job or usage-event receiver any more. Without the Caps API client (CAPS_API_BASE_URL and CAPS_API_KEY),
every route here answers HTTP 503 caps_api_not_configured with a remediation message (app.py wraps each handler with
require()). The control plane stays a backend-for-frontend: its own administrator sign-in, CSRF check, viewer and
guest redaction run in front of every handler here, and the browser never talks to the Caps API.

Write mapping (Caps API v1.4.9):
- policy (POST /api/v1/settings, section governance)    -> PUT /v1/caps/policy (sync_policy, from system.py)
- exception allow / limit                                -> PUT /v1/caps/users/{email}  (+ unblock for allow)
- exception block, drawer disallow                       -> PUT /v1/caps/users/{email} type=block + POST .../block
- exception delete                                       -> DELETE /v1/caps/users/{email} and/or POST .../unblock
- drawer allow                                           -> PUT allow rule until the period end + POST .../unblock
- review suspend (D3)                                    -> POST /v1/users/{email}/block {until: next reset}
- review allow                                           -> PUT allow rule until the period end (+ unblock)
- Run now                                                -> POST /v1/caps/enforce {"dryRun": false} (always explicit:
                                                            the Caps API defaults to a dry run)
- credit caps (D1, cap_model credit_budget)              -> computed here from Caps usage, applied with POST
                                                            .../block {until: restore time} and .../unblock
- organization unit budgets (D4)                         -> rolled up here from the Caps chargeback figures; their
                                                            suspend / review actions use the same block / review path
Every forwarded write is recorded in the control plane's own audit log with the signed-in administrator as the actor
and the Caps request id of each call (D5). After a write the Caps client cache and the control plane's route caches are
dropped, and status reads during the next minute ask the Caps API for fresh data.

Retired (410 Gone): the scheduler / Pub/Sub enforcement entry points (POST .../enforce with a scheduler OIDC token,
POST .../usage-event), the ad hoc cap run and the marker role setup of the allow-policy swap (D2). Old deployments may
still call them until scripts/acp_freeze_enforcement.sh --delete removes the scheduler and the push subscription.
"""

from __future__ import annotations

# This module reuses governance helpers (rule validation, ledgers, evaluation) that are private to the local path.
# pylint: disable=protected-access

import calendar
import concurrent.futures
import contextvars
import copy
import datetime as dt
import logging
import math
import re
import shlex
import threading
import types
import urllib.parse

from .. import caps_client, config, identity, timeutil
from ..caps_client import CapsApiError, CapsClient
from ..gcp import GcpError
from ..httpkit import ApiError
from ..security import uid_for
from . import base as _base, caps_identity, caps_rules, caps_usage, credit_ledger, governance
from .base import iso, parse_rfc3339, to_int
from .governance import BLOCKED, CAPPED, EA, STATES

LOG = logging.getLogger("controlplane.caps_governance")

POLICY_PATH = "/v1/caps/policy"
USERS_PATH = "/v1/caps/users"
USER_RULE_PATH = "/v1/caps/users/{email}"
BLOCK_PATH = "/v1/users/{email}/block"
UNBLOCK_PATH = "/v1/users/{email}/unblock"
ENFORCE_PATH = "/v1/caps/enforce"
AUDIT_PATH = "/v1/audit-logs"
USAGE_USERS_PATH = caps_usage.USERS_PATH
CAPABILITIES_PATH = "/v1/projects/{project_id}/capabilities"
VERTEX_LOGGING_PATH = "/v1/projects/{project_id}/vertex-logging"
VERTEX_LOGGING_ENABLE_PATH = "/v1/projects/{project_id}/vertex-logging/enable"
VERTEX_LOGGING_V1BETA1 = "https://aiplatform.googleapis.com/v1beta1"

# Every Caps API operation this module uses (checked against the Caps OpenAPI document by test_caps_contract.py).
ENDPOINTS = (("GET", POLICY_PATH), ("PUT", POLICY_PATH), ("GET", USERS_PATH), ("GET", USER_RULE_PATH),
             ("PUT", USER_RULE_PATH), ("DELETE", USER_RULE_PATH), ("POST", BLOCK_PATH), ("POST", UNBLOCK_PATH),
             ("POST", ENFORCE_PATH), ("GET", AUDIT_PATH), ("GET", USAGE_USERS_PATH), ("GET", caps_usage.PRICING_PATH),
             ("GET", "/v1/health"), ("GET", CAPABILITIES_PATH), ("GET", VERTEX_LOGGING_PATH),
             ("POST", VERTEX_LOGGING_ENABLE_PATH))

USERS_PAGE = 500            # Caps maximum page size of /v1/caps/users
USERS_MAX_PAGES = 20        # 10,000 people
USAGE_PAGE = 1000
USAGE_MAX_PAGES = 10
# Seconds after a write during which status reads pass fresh=true, so a Caps API instance other than the one that
# took the write (each keeps its status 60 s) cannot answer with the pre-write state (live QA: an exception still listed
# right after its delete). Kept short: fresh=true re-reads the deny policies live. It used to be 60 s while the Caps API
# waited out IAM 429s (~34 s per read); since the Caps API answers 429s with its last good read, a fresh read takes
# 1-2 s, and caps_client gives it one attempt and falls back to a regular read. Writes decide from regular reads.
FRESH_AFTER_WRITE = 30
ELIGIBLE_USERS_TTL = 300    # seconds: cache discovered licensed + IAM eligible users
IAM_POLICY_TTL = 300        # seconds: shared per-project getIamPolicy cache across eligible + group discovery
PROJECT_COVERAGE_TTL = 180  # seconds: cache per-project Caps capabilities + vertex-logging coverage probes
MAX_ELIGIBLE_PROJECTS = 12
MAX_COVERAGE_PROJECTS = 20
MAX_AUDIT_CALLS = 120
MAX_BYMODEL_DAYS = 92
TELEMETRY_LOOKBACK_DAYS = 30
DEFAULT_INFERENCE_LOG = "businessaicode.googleapis.com/inference_response"
MONTH_RE = re.compile(r"^(\d{4})-(0[1-9]|1[0-2])\Z")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}\Z")
_CLOUD_RUN_SVC_RE = re.compile(r"^[a-z][a-z0-9-]{1,61}[a-z0-9]\Z")
_RUN_APP_REGION_RE = re.compile(r"\.([a-z]+-[a-z]+[0-9]+)\.run\.app(?:/|\Z)")
SURFACE = "antigravity"     # the control plane meters and caps Antigravity only (plan section 3)
SOURCE = "caps_api"
GROUP_RESOLUTIONS = ("priority", "strictest")
USAGE_SOURCES = ("auto", "bigquery", "logging")

GONE_SCHEDULED = ("Scheduled enforcement runs in the Caps API now. This control plane no longer enforces caps on a "
                  "schedule, so the call was refused to avoid enforcing twice. Delete this Cloud Scheduler job "
                  "(scripts/acp_freeze_enforcement.sh).")
GONE_USAGE_EVENT = ("Real-time enforcement runs in the Caps API now (POST /v1/internal/usage-event). This control "
                    "plane no longer reads usage events, so the push was refused to avoid enforcing twice. Delete "
                    "this Pub/Sub push subscription and its log sink (scripts/acp_freeze_enforcement.sh).")
GONE_CAP = ("Ad hoc cap runs are not available with the Caps API. Save the caps in the policy and run enforcement "
            "now instead.")
GONE_SETUP = ("The allow-policy swap is retired with the Caps API, which enforces with IAM deny policies only, so no "
              "marker roles are created. Marker roles left from earlier are released by the maintenance tick.")
GONE_MODEL_CONTROL = ("Post-hoc model-rule blocking has been retired from the AI Control Plane. GCP IAM Deny cannot "
                      "target individual models without blocking the entire service; configure allowed models per "
                      "project in Google Cloud Console (DevToolsConfig) instead.")
NOT_CONFIGURED = ("This page needs the Caps API, which now runs every usage cap, block and enforcement for the AI "
                  "Control Plane, and it is not configured. Install the Caps API first, then deploy the control "
                  "plane with CAPS_API_BASE_URL and the API key secret (CAPS_API_KEY), see README section 8.")
# The retired Pub/Sub push endpoint of the local real-time enforcement (old push subscriptions get 410).
USAGE_EVENT_ROUTE = "/api/v1/governance/antigravity/usage-event"
HEALTH_PATH = "/v1/health"
HEALTH_TTL = 30
ALLOW_SWAP_REFUSED = ("The allow-policy swap is not available with the Caps API. Choose the IAM deny policy or "
                      "notify only.")


# ---------------------------------------------------------------------------------------------------------------
# Feature flag and route dispatch
# ---------------------------------------------------------------------------------------------------------------

def configured(ctx):
    return caps_client.client_for(ctx) is not None


def not_configured_error():
    return ApiError("caps_api_not_configured", NOT_CONFIGURED)


def require(caps_fn):
    """A route handler that runs caps_fn, or answers 503 caps_api_not_configured when the Caps API client is not
    configured (the control plane has no local fallback for caps, usage and enforcement)."""
    def route(ctx, *args):
        if caps_client.client_for(ctx) is None:
            # A Cloud Scheduler call left by an older deployment is retired (410) whether or not Caps is configured.
            if caps_fn is enforce and getattr(getattr(ctx, "identity", None), "auth_mode", "") == "scheduler":
                raise ApiError("gone", GONE_SCHEDULED)
            raise not_configured_error()
        return caps_fn(ctx, *args)
    route.__name__ = getattr(caps_fn, "__name__", "route")
    route.__doc__ = getattr(caps_fn, "__doc__", None)
    route.caps = caps_fn
    return route


def _require_client(ctx):
    client = caps_client.client_for(ctx)
    if client is None:
        raise not_configured_error()
    return client


def caps_api_status(ctx, probe=True, fresh=False, probe_usage_tz=True):
    """{"configured", "reachable", "version", "error", "managedProjects", "scanAllProjects", ...} of the Caps API for
    /api/v1/health, /api/v1/scope/projects, onboarding and bootstrap. The GET /v1/health probe is cached for HEALTH_TTL
    seconds (probe=False reads only the last probe; fresh=True bypasses both local and Caps API discovery caches). Never raises."""
    client = caps_client.client_for(ctx)
    workspace_tz = ((getattr(ctx, "settings", None) or {}).get("workspace") or {}).get("timezone")
    out = {"configured": client is not None, "reachable": None, "version": None, "error": None,
           "timezone": None, "timezoneMismatch": False, "workspaceTimezone": workspace_tz,
           "managedProjects": None, "scanAllProjects": None,
           "hubProject": None, "hubRegion": None, "serviceName": None, "orgId": None,
           "runtimeServiceAccount": None, "enforcerServiceAccount": None,
           "auditProject": None, "auditDataset": None, "denyAttachment": None, "denyPolicyId": None,
           "capabilities": None, "serviceAccountSubjects": None, "enforcer": None, "usageSource": None}
    if client is None:
        out["error"] = "caps_api_not_configured"
        return out
    caps_tz = getattr(client, "caps_timezone", None)
    if not (isinstance(caps_tz, str) and caps_tz):
        # A new instance has seen no /v1/usage answer yet (they name the time zone): use what the health probe or
        # the policy said, so the time zone check works right after a deployment or restart too.
        caps_tz = getattr(client, "caps_timezone_hint", None)

    def _set_tz(tz):
        if isinstance(tz, str) and tz:
            out["timezone"] = tz
            out["timezoneMismatch"] = bool(workspace_tz) and tz != workspace_tz

    _set_tz(caps_tz)
    cache = getattr(getattr(ctx, "app", None), "cache", None)
    key = ("caps_api_health",)
    if fresh and cache is not None and hasattr(cache, "delete"):
        cache.delete(key)

    def _str_or_none(v):
        return v.strip() if isinstance(v, str) and v.strip() else None

    def load():
        try:
            params = {"fresh": "true"} if fresh else None
            reply = client.get(HEALTH_PATH, params, fresh=True) if params else client.get(HEALTH_PATH, fresh=True)
        except CapsApiError as err:
            return {"reachable": False, "version": None, "error": err.code or "caps_api_unavailable",
                    "managedProjects": None, "scanAllProjects": None}
        data = reply.data if isinstance(reply.data, dict) else {}
        version = data.get("version")
        ok = str(data.get("status") or "ok").lower() in ("ok", "healthy", "pass") and not reply.stale
        raw_mp = data.get("managed_projects")
        managed = [str(p).strip().lower() for p in raw_mp if isinstance(p, str) and p.strip()] \
            if isinstance(raw_mp, list) else None
        scan_all = bool(data["scan_all_projects"]) if isinstance(data.get("scan_all_projects"), bool) else None
        ap = _str_or_none(data.get("audit_project"))
        usrc = _str_or_none(data.get("usage_source"))
        try:
            client.usage_source = usrc
            if usrc == "logging":
                client.audit_project = ""
            elif ap and config.valid_project(ap):
                client.audit_project = ap
        except Exception:  # pylint: disable=broad-except
            pass
        return {"reachable": ok, "version": version if isinstance(version, str) else None,
                "error": None if ok else "caps_api_unavailable",
                "managedProjects": managed, "scanAllProjects": scan_all,
                "hubProject": _str_or_none(data.get("hub_project")),
                "hubRegion": _str_or_none(data.get("hub_region")),
                "serviceName": _str_or_none(data.get("service_name")),
                "orgId": _str_or_none(data.get("org_id")),
                "runtimeServiceAccount": _str_or_none(data.get("runtime_service_account")),
                "enforcerServiceAccount": _str_or_none(data.get("enforcer_service_account")),
                "auditProject": ap,
                "auditDataset": _str_or_none(data.get("audit_dataset")),
                "usageSource": usrc,
                "denyAttachment": _str_or_none((data.get("enforcement") or {}).get("deny_attachment")
                                               if isinstance(data.get("enforcement"), dict) else None),
                "denyPolicyId": _str_or_none((data.get("enforcement") or {}).get("deny_policy_id")
                                             if isinstance(data.get("enforcement"), dict) else None),
                "capabilities": caps_identity.health_capabilities(data),
                "serviceAccountSubjects": data.get("service_account_subjects")
                if isinstance(data.get("service_account_subjects"), bool) else None,
                "enforcer": _enforcer_view(data.get("enforcer")),
                "usageSource": data.get("usage_source") if data.get("usage_source") in USAGE_SOURCES else None,
                "batchPredictionBlock": {k: data["batch_prediction_block"].get(k) for k in ("setting", "complete")}
                if isinstance(data.get("batch_prediction_block"), dict) else None,
                "_timezone": _str_or_none(data.get("workspace_timezone") or data.get("timezone")),
                "_healthWorkspaceTz": _str_or_none(data.get("workspace_timezone"))}
    if cache is None:
        got = load() if probe else None
    elif fresh:
        got = load()
        cache.set(key, got, HEALTH_TTL)
    elif probe:
        got, _ = cache.get_or_compute(key, HEALTH_TTL, load)
    else:
        _found, got = cache.get(key)
    if isinstance(got, dict):
        out.update({k: v for k, v in got.items() if k not in ("_timezone", "_healthWorkspaceTz")})
        if got.get("reachable"):
            health_ws_tz = _str_or_none(got.get("_healthWorkspaceTz"))
            try:
                client.caps_supports_runtime_tz = bool(health_ws_tz and timeutil.valid_timezone(health_ws_tz))
            except AttributeError:  # pragma: no cover
                pass
            health_tz = _str_or_none(got.get("_timezone"))
            if health_tz and timeutil.valid_timezone(health_tz):
                try:
                    client.caps_timezone = health_tz
                    client.caps_timezone_hint = health_tz
                except AttributeError:  # pragma: no cover - a client without instance attributes
                    pass
                _set_tz(health_tz)
            elif fresh and probe and probe_usage_tz:
                usage_tz = _probe_usage_timezone(client, workspace_tz)
                if usage_tz:
                    try:
                        client.caps_timezone = usage_tz
                        client.caps_timezone_hint = usage_tz
                    except AttributeError:  # pragma: no cover
                        pass
                    _set_tz(usage_tz)
                elif out["timezone"] is None:
                    _set_tz(_timezone_hint(client, None, probe))
            elif out["timezone"] is None:
                _set_tz(_timezone_hint(client, None, probe))
    return out


def _enforcer_view(raw):
    """{"ready", "version", "lastRunAt", "reason"} of the Caps enforcer job (1.9.0+), or None. ready false: the job is
    older than the API or has not run since the upgrade, so new protections are stored but not enforced yet."""
    if not isinstance(raw, dict) or not isinstance(raw.get("ready"), bool):
        return None
    return {"ready": raw["ready"], "version": raw.get("version"), "lastRunAt": raw.get("last_run_at"),
            "reason": raw.get("reason")}


def _probe_usage_timezone(client, workspace_tz=None):
    """Reads live range.timezone from GET /v1/usage/users (1-day, limit=1) for legacy Caps APIs (< 1.7.2) whose
    /v1/health does not expose workspace_timezone. Returns valid IANA tz or None; never raises."""
    try:
        today = timeutil.today_in(workspace_tz or "UTC").isoformat()
        reply = client.get(USAGE_USERS_PATH, {"start": today, "end": today, "limit": 1}, fresh=True)
        data = reply.data if isinstance(reply.data, dict) else {}
        rng = data.get("range") if isinstance(data.get("range"), dict) else {}
        tz = str(rng.get("timezone") or "").strip()[:64] or None
        if tz and timeutil.valid_timezone(tz):
            return tz
    except Exception:  # pylint: disable=broad-except
        return None
    return None


def _timezone_hint(client, health_tz, probe):
    """The time zone the Caps API counts usage days in, before any /v1/usage answer named it: the health probe's
    workspace time zone, else the policy's (the Caps API answers reset_timezone with its workspace time zone unless a
    reset time zone was set). Remembered on the client; None when unknown. Never raises."""
    tz = health_tz
    if not tz and probe:
        try:
            reply = client.get(POLICY_PATH)
            data = reply.data if isinstance(reply.data, dict) else {}
            data = data.get("policy") if isinstance(data.get("policy"), dict) else data
            for key in ("usage_timezone", "workspace_timezone", "timezone", "reset_timezone"):
                if isinstance(data.get(key), str) and data[key].strip():
                    tz = data[key].strip()
                    break
        except Exception:  # pylint: disable=broad-except
            tz = None
    tz = str(tz or "").strip()[:64] or None
    if tz and timeutil.valid_timezone(tz):
        try:
            client.caps_timezone_hint = tz
        except AttributeError:   # pragma: no cover - a client without instance attributes
            pass
        return tz
    return None


def gone(message):
    def handler(ctx):  # pylint: disable=unused-argument
        raise ApiError("gone", message)
    return handler


def usage_event(ctx):
    raise ApiError("gone", GONE_USAGE_EVENT)


def after_write(ctx):
    """Drops the cached Caps answers (the client already did for its own cache) and every cached route of the control
    plane, so the pages show the change at once."""
    client = caps_client.client_for(ctx)
    if client is not None:
        client.invalidate()
    invalidate = getattr(getattr(ctx, "app", None), "invalidate_governance", None)
    if callable(invalidate):
        invalidate()


def _fresh(client):
    return bool(FRESH_AFTER_WRITE and client.written_within(FRESH_AFTER_WRITE))


# ---------------------------------------------------------------------------------------------------------------
# Forwarded writes with the control plane's own audit entry (D5)
# ---------------------------------------------------------------------------------------------------------------

class Forwarder:
    """Forwards writes to the Caps API for one request and records each call ({method, path template, target, status,
    requestId}) for the control plane's audit entry. Writes are never retried; a failure raises CapsApiError (callers
    turn it into HTTP 503, fail closed) after it was recorded."""

    def __init__(self, ctx):
        self.ctx = ctx
        self.client = _require_client(ctx)
        self.calls = []

    def _sa_confirmed(self):
        given = self.ctx.body if isinstance(getattr(self.ctx, "body", None), dict) else {}
        return given.get("confirmServiceAccountImpact") is True

    def confirmed(self, body):
        """The write body, with the confirmation the Caps API asks for (HTTP 409 service_account_confirmation_required)
        before it lets a service account be blocked, once the administrator gave it in this request."""
        if self._sa_confirmed() and (body is None or isinstance(body, dict)):
            return dict(body or {}, confirm_service_account_impact=True)
        return body

    def write_params(self, method):
        """For DELETE calls, also pass confirm_service_account_impact=true as a query parameter so proxies/WAFs/IAP
        that strip DELETE request bodies can never cause an infinite 409 loop."""
        if str(method).upper() == "DELETE" and self._sa_confirmed():
            return {"confirm_service_account_impact": True}
        return None

    def call(self, method, template, email=None, body=None, ok_statuses=(), *, invalidate=True):
        body = self.confirmed(body)
        params = self.write_params(method)
        path = template.replace("{email}", CapsClient.quote(email)) if email is not None else template
        rec = {"method": method, "path": template, "target": email}
        try:
            kwargs = {}
            if params:
                kwargs["params"] = params
            if not invalidate:
                kwargs["invalidate"] = False
            data, request_id = self.client.write_ex(method, path, body, **kwargs)
        except CapsApiError as err:
            rec.update(status=err.status, code=err.code, requestId=err.request_id)
            self.calls.append(rec)
            if err.status in ok_statuses:
                return None
            raise
        if request_id is None and isinstance(data, dict) and isinstance(data.get("id"), str):
            request_id = data["id"][:80]
        rec.update(status=200, requestId=request_id)
        self.calls.append(rec)
        return data if isinstance(data, dict) else {}

    @property
    def request_ids(self):
        return [c.get("requestId") for c in self.calls]

    def audit(self, action, payload):
        entry = dict(payload or {})
        entry["via"] = SOURCE
        entry["capsCalls"] = self.calls[:MAX_AUDIT_CALLS]
        if len(self.calls) > MAX_AUDIT_CALLS:
            entry["capsCallsOmitted"] = len(self.calls) - MAX_AUDIT_CALLS
        try:
            return bool(governance.write_audit(self.ctx, action, entry))
        except Exception:  # pylint: disable=broad-except
            LOG.exception("audit entry failed action=%s", action)
            return False

    def fail(self, action, target, err, extra=None):
        """Audits a failed forwarded write and returns the ACP error to raise (503 unless the caller made a mistake)."""
        payload = {"result": "failed", "target": target, "error": getattr(err, "code", "error")}
        payload.update(extra or {})
        self.audit(action, payload)
        after_write(self.ctx)
        return caps_client.api_error_for(err, saving=True)


# ---------------------------------------------------------------------------------------------------------------
# Reading the Caps state
# ---------------------------------------------------------------------------------------------------------------

def _warn(ctx, path, err):
    if isinstance(err, CapsApiError):
        code = "caps_api_unavailable" if err.unavailable else "caps_api_error"
        ctx.warn(caps_usage.source_label(path), code, "The Caps API (%s) could not be read: %s" % (path, err.message))
    else:   # pragma: no cover - programming errors are logged, never shown in detail
        LOG.error("caps read failed path=%s: %s", path, type(err).__name__)
        ctx.warn(caps_usage.source_label(path), "internal_error", "The Caps API answer (%s) could not be processed."
                 % path)


def _unavailable_reason(err):
    """caps_api_timeout | caps_api_unavailable | caps_api_permission | caps_api_error for a failed Caps read."""
    if isinstance(err, CapsApiError):
        if err.code == "caps_api_timeout":
            return "caps_api_timeout"
        if err.status in (401, 403):
            return "caps_api_permission"
        if err.unavailable:
            return "caps_api_unavailable"
    return "caps_api_error"


def _note(ctx, path, reply):
    ctx.add_source(caps_usage.source_label(path))
    if reply.stale:
        minutes = max(1, int(round(reply.age_seconds / 60.0)))
        ctx.warn(caps_usage.source_label(path), "caps_api_stale",
                 "The Caps API is unavailable; showing its last answer from %d minutes ago." % minutes)
    data = reply.data if isinstance(reply.data, dict) else {}
    if data.get("truncated"):
        ctx.warn(caps_usage.source_label(path), "truncated", "The Caps API returned more rows than are read.")
    caps_usage.note_warnings(ctx, path, data)


def caps_policy(ctx, client=None, fresh=False):
    client = client or _require_client(ctx)
    reply = client.get(POLICY_PATH, fresh=fresh)
    _note(ctx, POLICY_PATH, reply)
    return reply.data if isinstance(reply.data, dict) else {}


def caps_rows(ctx, client=None, fresh=False):
    """{person: Caps UserCap row} (every page)."""
    client = client or _require_client(ctx)
    reply = client.get_all(USERS_PATH, {"limit": USERS_PAGE, "fresh": True if fresh else None},
                           max_pages=USERS_MAX_PAGES, fresh=fresh)
    _note(ctx, USERS_PATH, reply)
    out = {}
    for row in (reply.data or {}).get("data") or []:
        if not isinstance(row, dict):
            continue
        email = str(row.get("email") or "").strip().lower()
        if identity.is_person_key(email):
            out[email] = row
    return out


def _usage_rows(client, start, end, project=None, every_service=False, accounts=False):
    """{person: Caps UserUsage row} for local dates start..end (CapsReply, rows): the Antigravity surface, or every
    service with every_service. accounts=True returns the service accounts instead of the people."""
    params = {"start": start.isoformat(), "end": end.isoformat(), "limit": USAGE_PAGE}
    if not every_service:
        params["surface"] = SURFACE
    if project and project != "all":
        params["project"] = project
    reply = client.get_all(USAGE_USERS_PATH, params, max_pages=USAGE_MAX_PAGES)
    wanted = is_service_account if accounts else identity.is_person_key
    rows = {}
    for row in (reply.data or {}).get("data") or []:
        if isinstance(row, dict):
            email = str(row.get("email") or "").strip().lower()
            if wanted(email):
                rows[email] = row
    return reply, rows


# Page surface names of the metered services (caps_usage.SURFACES): model rows call Gemini Platform agent_platform.
_MODEL_SURFACES = {"antigravity": "antigravity", "gemini_platform": "agent_platform",
                   "gemini_enterprise": "gemini_enterprise"}


def _metered(policy):
    got = [str(s) for s in (policy or {}).get("metered_surfaces") or () if isinstance(s, str)]
    return [s for s in caps_rules.SERVICES if s in got] or [SURFACE]


def _service_counts(row, services):
    """caps_usage.surface_counts summed over the metered services."""
    out = {}
    for service in services:
        for key, value in caps_usage.surface_counts(row, service).items():
            out[key] = out.get(key, 0) + value
    return out


def _parse_enforce_run(entry):
    """Maps a Caps API caps.enforce audit entry into the control plane's lastRun summary shape, or None."""
    if not isinstance(entry, dict) or entry.get("action") != "caps.enforce":
        return None
    details = entry.get("details") if isinstance(entry.get("details"), dict) else {}
    at = iso(parse_rfc3339(details.get("at") or entry.get("timestamp"))) or entry.get("timestamp")
    if not isinstance(at, str) or not at:
        return None
    raw_result = str(details.get("result") or details.get("status") or "success").lower()
    result = governance._RESULT_MAP.get(raw_result, raw_result or "success")
    actor = entry.get("actor") if isinstance(entry.get("actor"), str) else None
    is_job = entry.get("auth_type") == "job" or actor == "enforcement-job"
    trigger = str(details.get("trigger") or "").strip() or ("scheduler" if is_job else "admin")
    return {
        "at": at,
        "result": result,
        "trigger": trigger,
        "mode": details.get("mode") or "apply",
        "blocked": to_int(details.get("suspended")),
        "restored": to_int(details.get("restored")),
        "disallowed": to_int(details.get("blocked")),
        "review": to_int(details.get("review")),
        "actor": actor,
    }


RUNS_READ = 100                # enforcement runs with a change or a finding; scheduled runs without one are not logged
EXTERNAL_CHANGE_HOURS = 24


def external_deny_changes(audit_data, now=None):
    """{"people", "attachments", "firstSeenAt", "lastSeenAt"} when enforcement runs of the last 24 hours found denials
    that an earlier run had applied missing from the deny policy, which means that something else changed it (usually a
    second Caps API with the same deny policy id on the same project). None: not seen, or an older Caps API that does not
    look. people is a number: who is suspended is on the page already."""
    since = (now or governance.utcnow()) - dt.timedelta(hours=EXTERNAL_CHANGE_HOURS)
    people, points, first, last = set(), set(), None, None
    for entry in (audit_data or {}).get("data") or []:
        details = entry.get("details") if isinstance(entry, dict) and entry.get("action") == "caps.enforce" else None
        found = details.get("external_deny_changes") if isinstance(details, dict) else None
        seen = parse_rfc3339(found.get("last_seen_at")) if isinstance(found, dict) else None
        if seen is None or seen <= since:
            continue
        people.update(p for p in found.get("people") or () if isinstance(p, str))
        points.update(a for a in found.get("attachments") or () if isinstance(a, str))
        began = parse_rfc3339(found.get("first_seen_at")) or seen
        first, last = min(first or began, began), max(last or seen, seen)
    return {"people": len(people), "attachments": sorted(points), "firstSeenAt": iso(first),
            "lastSeenAt": iso(last)} if (last and (people or points)) else None


def _extract_last_runs(audit_data):
    """Returns (latest_run, latest_scheduler_run) from a Caps /v1/audit-logs payload."""
    last_run = None
    sched_run = None
    for entry in (audit_data or {}).get("data") or []:
        parsed = _parse_enforce_run(entry)
        if parsed is None:
            continue
        if last_run is None:
            last_run = parsed
        if sched_run is None and (parsed["trigger"] == "scheduler" or parsed.get("actor") == "enforcement-job"):
            sched_run = parsed
        if last_run is not None and sched_run is not None:
            break
    return last_run, sched_run


UNRESOLVABLE_ACTION = "caps.enforce.principal_not_found"


def unresolvable_principals(audit_data):
    """{person key: timestamp} from the latest Caps caps.enforce.principal_not_found audit entry: the principals IAM
    could not resolve, for which the Enforcer wrote no deny entry. Empty when there is none."""
    for entry in (audit_data or {}).get("data") or []:
        if not isinstance(entry, dict) or entry.get("action") != UNRESOLVABLE_ACTION:
            continue
        details = entry.get("details") if isinstance(entry.get("details"), dict) else {}
        at = entry.get("timestamp") or details.get("at")
        out = {}
        for raw in details.get("principals") or ():
            key = identity.person_key(raw) if isinstance(raw, str) else None
            if key:
                out[key] = at
        return out
    return {}


def _latest_active_iso(*row_maps):
    """Newest normalized RFC3339 last_active timestamp across Caps cap-row or usage-row dicts."""
    best_dt = None
    for rmap in row_maps:
        if not isinstance(rmap, dict):
            continue
        for row in rmap.values():
            if not isinstance(row, dict):
                continue
            cand = row.get("last_active")
            if not cand and isinstance(row.get("usage"), dict):
                cand = row["usage"].get("last_active")
            parsed = parse_rfc3339(cand)
            if parsed is not None and (best_dt is None or parsed > best_dt):
                best_dt = parsed
    return iso(best_dt) if best_dt is not None else None


def caps_state(row):
    """The control plane's state of a Caps row: suspended -> CAPPED_BY_TOOL; a time-limited manual block (a suspension
    approved in the review queue or a credit cap suspension made by this control plane) -> CAPPED_BY_TOOL; any other
    block (block rule, permanent manual block, group or model policy) -> BLOCKED_BY_ADMIN; active / over_cap ->
    ENFORCEABLE_ALLOWED."""
    status = (row or {}).get("status")
    if status == "suspended":
        return CAPPED
    if status == "blocked":
        rule = row.get("rule") if isinstance(row.get("rule"), dict) else {}
        if row.get("block_source") == "manual" and row.get("restore_at") and rule.get("type") != "block":
            return CAPPED
        return BLOCKED
    return EA


def _clamped_restore_at(row, cw, next_reset):
    """Clamps a suspended row's restore_at to the active period's next_reset so UI views never show a stale restore
    date beyond the current settlement period."""
    raw_until = (row or {}).get("restore_at")
    if (row or {}).get("status") == "suspended" and next_reset is not None:
        dt_u = parse_rfc3339(raw_until) if raw_until else None
        if dt_u is None or dt_u > next_reset:
            return (cw or {}).get("next_reset") or iso(next_reset)
    return raw_until


def _temporary_block(row):
    return (row or {}).get("status") == "blocked" and caps_state(row) == CAPPED


def _mirror(ctx, now):
    """Active exception rules mirrored in the control plane's governance state: credit terms (paidBudget,
    creditMonth) the Caps API has no field for, and the administrator who made the rule."""
    return governance.active_exceptions(governance.governance_state(ctx), now)


def exception_of(email, row, mirror):
    """The exception rule of one person in the control plane's shape (governance.public_exception input), or None."""
    mine = mirror.get(email)
    rule = caps_rules.decoded((row or {}).get("rule"))
    if isinstance(rule, dict) and rule.get("type") in governance.EXCEPTION_TYPES:
        same = mine if (mine and mine.get("type") == rule["type"]) else None
        return {"email": email, "type": rule["type"], "until": rule.get("until"),
                "tokenCap": rule.get("token_cap"), "requestCap": rule.get("request_cap"),
                "costCap": rule.get("cost_cap"),
                "fine": dict(caps_rules.public(rule), projectCaps=caps_rules.public_project_caps(rule.get("project_caps")),
                             capScope=rule.get("scope") if rule.get("scope") in ("total", "per_project") else None),
                "paidBudget": (same or {}).get("paidBudget"), "creditMonth": (same or {}).get("creditMonth"),
                "note": rule.get("note") or (same or {}).get("note") or "",
                "createdBy": (same or {}).get("createdBy"), "createdAt": rule.get("updated_at") or (same or {}).get(
                    "createdAt")}
    if row and row.get("status") == "blocked" and row.get("block_source") == "manual" and not row.get("restore_at"):
        same = mine if (mine and mine.get("type") == "block") else {}
        return {"email": email, "type": "block", "until": None, "tokenCap": None, "requestCap": None,
                "costCap": None, "paidBudget": None, "creditMonth": None, "note": same.get("note") or "",
                "createdBy": same.get("createdBy"), "createdAt": same.get("createdAt")}
    if mine and mine.get("type") == "limit" and mine.get("tokenCap") is None and mine.get("requestCap") is None \
            and mine.get("costCap") is None:
        return mine   # a credit-only limit (paid budget or monthly credit) lives in the control plane only
    return None


def _usd_rate(pricing):
    """Caps currency units per USD from the Caps price table (1.0 for USD), or None when unknown."""
    currency = str((pricing or {}).get("currency") or "USD").upper()
    if currency == "USD":
        return 1.0
    fx = (pricing or {}).get("fx") if isinstance((pricing or {}).get("fx"), dict) else {}
    try:
        rate = float(fx.get("rate"))
    except (TypeError, ValueError):
        return None
    return rate if (math.isfinite(rate) and rate > 0) else None


def _agy_models(row):
    return [m for m in (row or {}).get("by_model") or []
            if isinstance(m, dict) and str(m.get("surface") or SURFACE) == SURFACE]


def split_cost_usd(row, prefixes, rate):
    """(gemini_usd, other_usd, known, partial) of a Caps usage row (Antigravity models only): Gemini models draw on the
    included credit, every other model is paid. Costs are Caps list-price (or contract-price) estimates."""
    gemini = other = 0.0
    known, partial = True, False
    for m in _agy_models(row):
        cost = m.get("estimated_cost")
        if m.get("cost_partial"):
            partial = True
        if not isinstance(cost, (int, float)) or isinstance(cost, bool):
            if to_int(m.get("total_tokens")) > 0:
                known = False
            continue
        if rate is None:
            known = False
            continue
        usd = float(cost) / rate
        if credit_ledger.credit_eligible(m.get("model"), prefixes):
            gemini += usd
        else:
            other += usd
    return gemini, other, known, partial


def included_waived_at_source(rows, exclude_included_quota=None):
    """True when the Caps API already priced seat-included quota tokens (`REGULAR_QUOTA`) at $0 for any Antigravity
    row in `rows` (so `credit_ledger` must NOT subtract free weekly credit a second time).

    - Caps API v1.5.0+: checks `row["quota_breakdown"]` (`exclude_included_quota is True` with included tokens or
      waived_cost > 0). In `bill_all` mode (`exclude_included_quota is False`), returns False.
    - Legacy Caps API v1.4.12 (no `quota_breakdown`): detects `cost_basis` in ("included_quota", "mixed") or
      `by_traffic.included_quota` tokens > 0 (unless `exclude_included_quota is False`)."""
    for row in rows or ():
        if not isinstance(row, dict):
            continue
        qb = row.get("quota_breakdown")
        if isinstance(qb, dict):
            excl = qb.get("exclude_included_quota")
            if isinstance(excl, bool):
                if not excl:
                    continue
                inc = qb.get("included_quota") if isinstance(qb.get("included_quota"), dict) else {}
                waived_cost = inc.get("waived_cost")
                if to_int(inc.get("total_tokens")) > 0 or (
                    isinstance(waived_cost, (int, float)) and not isinstance(waived_cost, bool) and waived_cost > 0
                ):
                    return True
                continue
        if exclude_included_quota is False:
            continue
        for m in _agy_models(row):
            raw_basis = str(m.get("cost_basis") or "").strip().lower()
            if raw_basis in ("included_quota", "mixed"):
                return True
            bt = m.get("by_traffic") if isinstance(m.get("by_traffic"), dict) else {}
            inc_b = bt.get("included_quota") if isinstance(bt.get("included_quota"), dict) else None
            if inc_b is not None and (
                to_int(inc_b.get("total_tokens")) > 0
                or to_int(inc_b.get("input_tokens")) + to_int(inc_b.get("output_tokens")) > 0
            ):
                return True
    return False


def _local_dates(a, b, zone, today):
    """Local dates [start, end] whose days belong to the segment [a, b): a day belongs to the segment its local
    midnight start falls in. None when the segment holds no whole day boundary."""
    la, lb = a.astimezone(zone), b.astimezone(zone)
    start = la.date() if (la.hour, la.minute, la.second) == (0, 0, 0) else la.date() + dt.timedelta(days=1)
    end = (lb - dt.timedelta(microseconds=1)).date() if (lb.hour, lb.minute, lb.second) == (0, 0, 0) else lb.date()
    end = min(end, today)
    return (start, end) if start <= end else None


# ---------------------------------------------------------------------------------------------------------------
# Status adapter: GET /api/v1/governance/antigravity/status in the local payload shape
# ---------------------------------------------------------------------------------------------------------------

def _policy_view(ctx, p, ag, credit, cw, budget_n, pricing_public, mode, anchors):
    tz = p.get("reset_timezone") or anchors["tz"]
    cap_scope = p.get("cap_scope") if p.get("cap_scope") in ("total", "per_project") else (
        ag.get("cap_scope") if ag.get("cap_scope") in ("total", "per_project") else "total"
    )
    quota_toggle_supported = isinstance(p.get("exclude_included_quota"), bool)
    exclude_inc = bool(p["exclude_included_quota"]) if quota_toggle_supported else bool(
        ag.get("exclude_included_quota", False)
    )
    inc_values = [str(v) for v in (p.get("antigravity_included_quota_values") or ("REGULAR_QUOTA",))
                  if isinstance(v, str) and v.strip()]
    out = {"tokenCap": to_int(p.get("token_cap")), "requestCap": to_int(p.get("request_cap")),
           "costCap": 0.0 if credit else float(p.get("cost_cap") or 0.0),
           "currency": str(p.get("currency") or ag.get("currency") or "USD").upper(),
           "currencySetting": str(p.get("currency") or ag.get("currency") or "").upper(),
           "period": "weekly" if credit else (p.get("period") or ag.get("period") or "monthly"),
           "window": "calendar" if credit else (p.get("window") or ag.get("window") or "calendar"),
           "periodSetting": (ag.get("period") if credit else p.get("period")) or ag.get("period") or "monthly",
           "windowSetting": (ag.get("window") if credit else p.get("window")) or ag.get("window") or "calendar",
           "windowStart": cw["start"], "windowEnd": cw["now"], "nextReset": cw["next_reset"], "periodEnd": cw["end"],
           "resetTimezone": tz, "resetWeekday": to_int(p.get("reset_weekday", anchors["weekday"])),
           "resetTime": str(p.get("reset_time") or anchors["at"]),
           "resetDay": to_int(p.get("reset_day") or anchors["day"]) or 1,
           "cycleDays": to_int(p.get("cycle_days") or anchors["cycle_days"]) or 30,
           "cycleStart": timeutil.cycle_start_date(
               str(p.get("cycle_start") or anchors["cycle_start"] or "")).isoformat(),
           "creditPerUserMonth": float(ag.get("credit_per_user_month") or 0), "changeBudget": budget_n,
           "enforcementMode": mode, "capModel": governance.CREDIT_MODEL if credit else governance.PERIOD_MODEL,
           "capScope": cap_scope, "projectDefaults": dict(p.get("project_defaults") or {}),
           "excludeIncludedQuota": exclude_inc,
           "quotaToggleSupported": quota_toggle_supported,
           "includedQuotaMode": "overage_only" if exclude_inc else "bill_all",
           "includedQuotaValues": inc_values or ["REGULAR_QUOTA"],
           "pricing": pricing_public, "enforcementBackend": p.get("enforcement_backend") or "iam_deny",
           "wtuAnchorProject": str(p.get("wtu_anchor_project") or ag.get("wtu_anchor_project") or ""),
           "wtuEdition": str(p.get("wtu_edition") or ag.get("wtu_edition") or "auto"),
           "windowSource": (p.get("current_window") or {}).get("source") if isinstance(p.get("current_window"), dict)
           else None,
           "wtuAnchorResolved": (p.get("current_window") or {}).get("anchor_project")
           if isinstance(p.get("current_window"), dict) else None,
           "defaultBlockServices": [str(s) for s in (p.get("default_block_services") or ()) if isinstance(s, str)],
           "meteredServices": _metered(p),
           "serviceAccountCaps": p.get("service_account_caps") if p.get("service_account_caps") in (
               "explicit_only", "inherit") else None,
           # False: suspended identities can still start Gemini Platform batch jobs. None: the Caps API has no setting.
           "blockBatchPrediction": p.get("block_batch_prediction")
           if isinstance(p.get("block_batch_prediction"), bool) else None,
           "source": SOURCE}
    if p.get("group_resolution") in GROUP_RESOLUTIONS:
        out["groupResolution"] = p["group_resolution"]
    if isinstance(p.get("user_warning_thresholds"), list):
        out["userWarningThresholds"] = [to_int(v) for v in p["user_warning_thresholds"]]
    return out


def _pricing_public(pricing, used_models):
    data = pricing if isinstance(pricing, dict) else {}
    table = [m for m in data.get("data") or [] if isinstance(m, dict)]
    by_key = {str(m.get("model_key") or m.get("model") or "").lower(): m for m in table}
    used = []
    for model in sorted({str(m) for m in used_models if m and m != "unknown"}):
        hit = by_key.get(model.lower())
        price = None
        if hit:
            price = {"input": hit.get("input"), "output": hit.get("output"), "source": hit.get("source") or "catalog",
                     "complete": hit.get("input") is not None and hit.get("output") is not None}
            if hit.get("cached") is not None:
                price["cached"] = hit.get("cached")
        used.append({"model": model, "price": price})
    fx = data.get("fx") if isinstance(data.get("fx"), dict) else None
    return {"configured": bool(table), "currency": str(data.get("currency") or "USD").upper(), "source": SOURCE,
            "inputPerMillion": 0.0, "outputPerMillion": 0.0, "models": [], "fx": fx,
            "counts": {"billing": 0, "catalog": len(table)}, "used": used, "costBasis": "list_price"}


def _window(p, credit, settings, now):
    """{"start", "end", "next_reset", "now"} ISO strings and (segments, month bounds) for credit caps."""
    if credit:
        segs, (ms, me), (ws, we) = credit_ledger.segments(governance.credit_cycle(settings), now)
        return {"start": iso(ws), "end": iso(we), "next_reset": iso(we),
                "now": iso(now.replace(second=0, microsecond=0))}, segs, (ms, me)
    cw = p.get("current_window") if isinstance(p.get("current_window"), dict) else {}
    return {"start": cw.get("start"), "end": cw.get("end"), "next_reset": cw.get("next_reset"),
            "now": iso(now.replace(second=0, microsecond=0))}, None, (None, None)


def _row_usage(row):
    u = (row or {}).get("usage") if isinstance((row or {}).get("usage"), dict) else {}
    return {"requests": to_int(u.get("requests")), "tokens": to_int(u.get("total_tokens")),
            "promptTokens": to_int(u.get("input_tokens")), "candidateTokens": to_int(u.get("output_tokens")),
            "cachedTokens": to_int(u.get("cached_tokens")), "estimatedCost": u.get("estimated_cost"),
            "costPartial": bool(u.get("cost_partial"))}


def _window_usage(window_row, prefixes, currency, price_map=None, services=(SURFACE,)):
    """_row_usage's shape for a person without a Caps cap row, from their Antigravity usage row of the window."""
    if not window_row:
        return {"requests": 0, "tokens": 0, "promptTokens": 0, "candidateTokens": 0, "cachedTokens": 0,
                "estimatedCost": 0.0, "costPartial": False}
    sc = _service_counts(window_row, services)
    models = [m for m in caps_usage.model_entries(window_row or {}, prefixes, currency, price_map=price_map)
              if m.get("surface") in {_MODEL_SURFACES[s] for s in services}]
    priced = [m["cost"] for m in models if m.get("cost") is not None]
    return {"requests": sc["requests"], "tokens": sc["tokens"], "promptTokens": sc["promptTokens"],
            "candidateTokens": sc["outputTokens"], "cachedTokens": sc["cachedTokens"],
            "estimatedCost": round(sum(priced), 6) if priced else (0.0 if sc["tokens"] == 0 else None),
            "costPartial": any(bool(m.get("costPartial")) for m in models)}


def is_service_account(email):
    """A workforce subject that merely ends like a service account address is a person (identity.parse decides)."""
    found = identity.parse(email)
    return found is not None and found.kind == identity.SERVICE_ACCOUNT


def principal_type(email):
    """"user" | "service_account" | "workforce", the names the Caps API uses, or "agent_identity": an agent with its own
    identity (principal://agents.global.org-...), which is not a person and cannot be capped yet."""
    if isinstance(email, str) and email.lower().startswith("principal://agents."):
        return "agent_identity"
    found = identity.parse(email)
    kind = found.kind if found is not None else None
    return {identity.SERVICE_ACCOUNT: "service_account", identity.WORKFORCE: "workforce"}.get(kind, "user")


def _all_blocked_services(row):
    """Union of global blocked_services, project-scoped blocked_projects values, and effective_blocked_services."""
    seen = []
    for s in (row.get("blocked_services") or ()):
        if isinstance(s, str) and s not in seen:
            seen.append(s)
    bp = row.get("blocked_projects")
    if isinstance(bp, dict):
        for proj in sorted(bp):
            for s in (bp.get(proj) or ()):
                if isinstance(s, str) and s not in seen:
                    seen.append(s)
    for s in (row.get("effective_blocked_services") or ()):
        if isinstance(s, str) and s not in seen:
            seen.append(s)
    return seen


def caps_row_view(row):
    """The Caps state of one /v1/caps/users row for the Users pages: {"state", "capsStatus", "restoreAt",
    "blockedServices", "blockedProjects", "enforcementStatus"}; state follows caps_state (no row: allowed, nothing
    caps the person)."""
    row = row if isinstance(row, dict) else {}
    bp = row.get("blocked_projects")
    blocked_projects = {
        str(p): [s for s in svcs if isinstance(s, str)]
        for p, svcs in bp.items()
        if isinstance(p, str) and isinstance(svcs, list) and any(isinstance(s, str) for s in svcs)
    } if isinstance(bp, dict) else {}
    return {"state": caps_state(row) if row else EA, "capsStatus": row.get("status") or ("active" if not row else None),
            "restoreAt": row.get("restore_at"),
            "blockedServices": _all_blocked_services(row),
            "blockedProjects": blocked_projects,
            "enforcementStatus": row.get("enforcement_status"), "restorePropagation": _restore_propagation(row)}


def _restore_propagation(row):
    """{state, expectedEffectiveBy, maxEffectiveBy} of a Caps row whose access is being restored (enforcement_status
    "restoring", Caps API v1.6.2+), else None."""
    rp = (row or {}).get("restore_propagation") if isinstance(row, dict) else None
    if not isinstance(rp, dict):
        return None
    return {"state": rp.get("state"), "expectedEffectiveBy": rp.get("expected_effective_by"),
            "maxEffectiveBy": rp.get("max_effective_by")}


def _sum_usage(rows_by_seg, email, segs, pick):
    out = {"requests": 0, "tokens": 0, "promptTokens": 0, "candidateTokens": 0, "cachedTokens": 0}
    for seg, rows in zip(segs, rows_by_seg):
        if not pick(seg):
            continue
        r = rows.get(email)
        for m in _agy_models(r):
            out["requests"] += to_int(m.get("requests"))
            out["tokens"] += to_int(m.get("total_tokens"))
            out["promptTokens"] += to_int(m.get("input_tokens"))
            out["candidateTokens"] += to_int(m.get("output_tokens"))
            out["cachedTokens"] += to_int(m.get("cached_tokens"))
    return out


def _merged_models(rows):
    """Caps usage rows of several segments merged into one row (by_model and by_traffic summed per model)."""
    models = {}
    for r in rows:
        for m in _agy_models(r):
            key = str(m.get("model") or "")
            cur = models.setdefault(key, {"model": key, "surface": SURFACE, "requests": 0, "input_tokens": 0,
                                          "output_tokens": 0, "cached_tokens": 0, "total_tokens": 0,
                                          "estimated_cost": 0.0, "cost_partial": False,
                                          "cost_basis": m.get("cost_basis"), "by_traffic": {}})
            for k in ("requests", "input_tokens", "output_tokens", "cached_tokens", "total_tokens"):
                cur[k] += to_int(m.get(k))
            if isinstance(m.get("failed_requests"), int):
                cur["failed_requests"] = cur.get("failed_requests", 0) + m["failed_requests"]
            if isinstance(m.get("provider_metering"), dict):
                total = cur.setdefault("provider_metering", {})
                for k, v in m["provider_metering"].items():
                    if isinstance(v, (int, float)) and not isinstance(v, bool):
                        total[k] = round(total.get(k, 0) + v, 6)
            for tkey, tval in (m.get("by_traffic") or {}).items():
                if not isinstance(tval, dict):
                    continue
                tb = cur["by_traffic"].setdefault(tkey, {"requests": 0, "input_tokens": 0, "output_tokens": 0,
                                                         "cached_tokens": 0, "cache_write_tokens": 0, "total_tokens": 0})
                for k in ("requests", "input_tokens", "output_tokens", "cached_tokens", "cache_write_tokens", "total_tokens"):
                    tb[k] += to_int(tval.get(k))
            cost = m.get("estimated_cost")
            if isinstance(cost, (int, float)) and not isinstance(cost, bool) and cur["estimated_cost"] is not None:
                cur["estimated_cost"] = round(cur["estimated_cost"] + float(cost), 6)
            elif to_int(m.get("total_tokens")) > 0:
                cur["estimated_cost"] = None
            cur["cost_partial"] = cur["cost_partial"] or bool(m.get("cost_partial"))
            if m.get("cost_basis") and cur.get("cost_basis") and m.get("cost_basis") != cur.get("cost_basis"):
                cur["cost_basis"] = "mixed"
    return {"by_model": list(models.values())}


# ---------------------------------------------------------------------------------------------------------------
# Eligible unused user discovery (licenses + direct IAM bindings) and multi-project coverage
# ---------------------------------------------------------------------------------------------------------------

def _run_concurrent(tasks, max_workers=10):
    """Runs {name: fn} concurrently on a bounded thread pool, copying contextvars into each worker.
    Returns {name: (True, value) | (False, exception)}."""
    results = {}
    if not tasks:
        return results
    if len(tasks) == 1:
        name, fn = next(iter(tasks.items()))
        try:
            results[name] = (True, fn())
        except Exception as err:  # pylint: disable=broad-except
            results[name] = (False, err)
        return results
    workers = max(1, min(int(max_workers), len(tasks)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="acp-gov") as pool:
        futures = {}
        for name, fn in tasks.items():
            cctx = contextvars.copy_context()
            futures[pool.submit(cctx.run, fn)] = name
        for fut in concurrent.futures.as_completed(futures):
            name = futures[fut]
            try:
                results[name] = (True, fut.result())
            except Exception as err:  # pylint: disable=broad-except
                results[name] = (False, err)
    return results


def _gcp_eligible_ready(ctx):
    """True when the real Google Cloud client (or an explicit test stub opting in) is attached."""
    gcp = getattr(getattr(ctx, "app", None), "gcp", None)
    if gcp is None:
        return False
    return type(gcp).__name__ == "Gcp" or bool(getattr(gcp, "eligible_discovery_enabled", False))


def _iam_policy_direct(ctx, project):
    """Reads project IAM policy via app.gcp directly (never raises; returns None if unreadable)."""
    gcp = getattr(getattr(ctx, "app", None), "gcp", None)
    if gcp is None or not hasattr(gcp, "request"):
        return None
    url = "https://cloudresourcemanager.googleapis.com/v1/projects/%s:getIamPolicy" % project
    try:
        data, _ = gcp.request("POST", url, json_body={"options": {"requestedPolicyVersion": 3}},
                              quota_project=getattr(ctx, "quota_project", None))
        return data if isinstance(data, dict) else None
    except Exception as err:  # pylint: disable=broad-except
        LOG.debug("eligible iam policy read skipped project=%s: %s", project, type(err).__name__)
        return None


def cached_project_iam_policy(ctx, project):
    """Shared single-flight cached getIamPolicy(project) used by both eligible_users and IAM group discovery
    so concurrent status/groups requests never duplicate CRM IAM calls for the same project."""
    gcp = getattr(getattr(ctx, "app", None), "gcp", None)
    if gcp is None or not hasattr(gcp, "request"):
        return None
    cache = getattr(getattr(ctx, "app", None), "cache", None)
    use_cache = cache is not None and hasattr(cache, "get_or_compute") and type(gcp).__name__ == "Gcp"
    if not use_cache:
        return _iam_policy_direct(ctx, project)
    key = ("agy_project_iam_v3", str(project))
    got, _ = cache.get_or_compute(key, IAM_POLICY_TTL, lambda: _iam_policy_direct(ctx, project))
    return got


def eligible_users(ctx, cfg=None):
    """Discovers licensed and IAM-authorized Antigravity/GE users across workspace projects so zero-usage users appear
    in Antigravity Controls and can be pre-grouped or pre-capped. Also extracts IAM Google Groups granted access roles.
    Never raises and never emits page warnings when optional APIs are not available."""
    from . import gemini_enterprise, org_model
    cfg = cfg or governance.gov_config(ctx.settings)
    raw_projects = [p for p in (getattr(ctx, "all_projects", None) or getattr(ctx, "projects", None) or [ctx.project])
                    if isinstance(p, str) and p]
    ws_projects, _elig_total, _elig_trunc = _base.rest_fanout_projects(
        ctx, limit=MAX_ELIGIBLE_PROJECTS, projects=raw_projects
    )
    live = _gcp_eligible_ready(ctx)

    def compute():
        people = {}
        iam_groups = set()
        sources_checked = {"license": False, "iam": False, "org": False}

        def touch(email):
            return people.setdefault(email, {"licensed": False, "tiers": set(), "projects": set(), "sources": set()})

        # Run license index, per-project IAM policy reads, and org_model load concurrently in one batch.
        sub_tasks = {"org": lambda: org_model.load(ctx)}
        if live:
            sub_tasks["license"] = lambda: gemini_enterprise.license_index(ctx, projects=ws_projects)
            for p in ws_projects:
                sub_tasks[("iam", p)] = lambda proj=p: cached_project_iam_policy(ctx, proj)
        sub_res = _run_concurrent(sub_tasks, max_workers=min(12, max(2, len(sub_tasks))))

        if live:
            lic_ok, lic = sub_res.get("license", (False, None))
            if lic_ok and lic is not None:
                sources_checked["license"] = bool(getattr(lic, "ok", False))
                for email, assigns in (getattr(lic, "people", None) or {}).items():
                    if not identity.is_person_key(email):
                        continue
                    rec = touch(email)
                    rec["licensed"] = True
                    rec["sources"].add("license")
                    for a in assigns or ():
                        if a.get("tier"):
                            rec["tiers"].add(str(a["tier"]))
                        if a.get("project"):
                            rec["projects"].add(str(a["project"]))
            elif lic is not None:
                LOG.debug("eligible license discovery skipped: %s", type(lic).__name__)

            access_roles = set(cfg.replaceable_roles) | set(governance.EQUIVALENT_ACCESS_ROLES) | \
                set(governance.SUBSET_ACCESS_ROLES) | set(cfg.all_extra_access_roles)
            for proj in ws_projects:
                ok, policy = sub_res.get(("iam", proj), (False, None))
                if not ok or not isinstance(policy, dict):
                    continue
                sources_checked["iam"] = True
                for b in policy.get("bindings") or ():
                    if not isinstance(b, dict) or b.get("role") not in access_roles:
                        continue
                    for member in b.get("members") or ():
                        if not isinstance(member, str):
                            continue
                        low = member.strip().lower()
                        if low.startswith("user:"):
                            addr = low[5:]
                            if identity.is_person_key(addr):
                                rec = touch(addr)
                                rec["sources"].add("iam")
                                rec["projects"].add(proj)
                        elif low.startswith("group:"):
                            gaddr = low[6:]
                            if "@" in gaddr:
                                iam_groups.add(gaddr)

        org_units = {}
        org_ok, tree = sub_res.get("org", (False, None))
        if org_ok and tree and getattr(tree, "members", None):
            sources_checked["org"] = True
            for email, unit_id in tree.members.items():
                unit = tree.units.get(unit_id) if hasattr(tree, "units") else None
                org_units[email] = {
                    "id": unit_id,
                    "name": getattr(unit, "name", None) or (unit.get("name") if isinstance(unit, dict) else unit_id),
                }
        elif not org_ok and tree is not None:
            LOG.debug("eligible org lookup skipped: %s", type(tree).__name__)

        final_people = {
            email: {
                "licensed": rec["licensed"],
                "tiers": sorted(rec["tiers"]),
                "projects": sorted(rec["projects"]),
                "sources": sorted(rec["sources"]),
            }
            for email, rec in people.items()
        }
        return {
            "people": final_people,
            "iamGroups": sorted(iam_groups),
            "orgUnits": org_units,
            "sourcesChecked": sources_checked,
        }

    cache = getattr(getattr(ctx, "app", None), "cache", None)
    if cache is None or not hasattr(cache, "get_or_compute") or not live:
        return compute()
    key = ("agy_eligible_users", tuple(ws_projects), cfg.access_role)
    got, _ = cache.get_or_compute(key, ELIGIBLE_USERS_TTL, compute)
    return got


def vertex_logging_status(ctx, project_id, client=None):
    """Reads GET /v1/projects/{project_id}/vertex-logging (uses usage:read scope).
    Gracefully returns None on HTTP 403/404 or upstream errors (legacy v1.4.12 / unmanaged project)."""
    client = client or caps_client.client_for(ctx)
    if client is None or not project_id:
        return None
    path = VERTEX_LOGGING_PATH.replace("{project_id}", CapsClient.quote(str(project_id)))
    try:
        reply = client.get(path)
    except CapsApiError:
        return None
    _note(ctx, VERTEX_LOGGING_PATH, reply)
    d = reply.data if isinstance(reply.data, dict) else {}
    return {
        "project": str(d.get("project") or project_id),
        "enabled": d.get("enabled") if isinstance(d.get("enabled"), bool) else None,
        "state": d.get("state") if isinstance(d.get("state"), str) else None,
        "readable": bool(d.get("readable")),
        "apiDisabled": bool(d.get("api_disabled") or d.get("error") == "api_disabled"),
        "error": d.get("error") if isinstance(d.get("error"), str) else None,
        "note": str(d.get("note") or ""),
    }


def project_coverage(ctx, client=None, policy=None, fresh=False):
    """Cross-checks workspace projects scanned by AI Control Plane against the projects managed by the Caps API via
    GET /v1/projects/{project_id}/capabilities and GET /v1/projects/{project_id}/vertex-logging. Cached in app.cache."""
    client = client or _require_client(ctx)
    raw_ws = list(getattr(ctx, "all_projects", None) or getattr(ctx, "projects", None) or [ctx.project])
    all_ws = [p for p in dict.fromkeys(raw_ws) if isinstance(p, str) and p]
    ws_projects, total_ws, truncated = _base.rest_fanout_projects(
        ctx, limit=MAX_COVERAGE_PROJECTS, projects=all_ws
    )
    cap_scope = (policy or {}).get("cap_scope") or ctx.settings["governance"]["antigravity"].get("cap_scope") or "total"
    if not ws_projects:
        return {"capScope": cap_scope, "workspaceProjects": [], "covered": [], "uncovered": [], "unknown": [],
                "coveredCount": 0, "uncoveredCount": 0, "unknownCount": 0, "totalProjects": 0,
                "workspaceTotalProjects": 0, "truncated": False, "allCovered": True}

    health_info = caps_api_status(ctx, probe=True, fresh=fresh)
    raw_managed = health_info.get("managedProjects")
    managed_set = {str(p).strip().lower() for p in raw_managed if isinstance(p, str) and p.strip()} \
        if isinstance(raw_managed, list) else None
    probe_projects = [pid for pid in ws_projects if managed_set is None or pid.lower() in managed_set]

    def compute():
        def probe_cap(pid):
            path = CAPABILITIES_PATH.replace("{project_id}", CapsClient.quote(pid))
            return client.get(path)

        tasks = {}
        for pid in probe_projects:
            tasks[("cap", pid)] = lambda p=pid: probe_cap(p)
            tasks[("vl", pid)] = lambda p=pid: vertex_logging_status(ctx, p, client=client)
        res = client.run_parallel(tasks) if tasks else {}
        covered, uncovered, unknown = [], [], []
        any_ok = False
        for pid in ws_projects:
            if managed_set is not None and pid.lower() not in managed_set:
                uncovered.append(pid)
                continue
            ok, val = res[("cap", pid)]
            vl_ok, vl_val = res[("vl", pid)]
            vl_info = vl_val if (vl_ok and isinstance(vl_val, dict)) else None
            if ok:
                any_ok = True
                _note(ctx, CAPABILITIES_PATH, val)
                d = val.data if isinstance(val.data, dict) else {}
                agy = d.get("antigravity") if isinstance(d.get("antigravity"), dict) else {}
                covered.append({
                    "project": pid,
                    "role": d.get("role") or "managed",
                    "antigravityAvailable": agy.get("available"),
                    "antigravityLocations": list(agy.get("locations") or []),
                    "inferenceLogsRecent": agy.get("inference_logs_recent"),
                    "denyWritable": d.get("deny_writable"),
                    "reason": agy.get("reason"),
                    "vertexLogging": vl_info,
                })
            elif isinstance(val, CapsApiError) and val.status in (403, 404):
                uncovered.append(pid)
            else:
                unknown.append(pid)
        return {
            "capsScanAllProjects": health_info.get("scanAllProjects"),
            "workspaceProjects": ws_projects,
            "covered": covered,
            "uncovered": uncovered,
            "unknown": unknown,
            "coveredCount": len(covered),
            "uncoveredCount": len(uncovered),
            "unknownCount": len(unknown),
            "totalProjects": len(ws_projects),
            "workspaceTotalProjects": len(all_ws),
            "truncated": truncated,
            "allCovered": bool(ws_projects) and not uncovered and not unknown and any_ok,
        }

    cache = getattr(getattr(ctx, "app", None), "cache", None)
    gen = getattr(client, "_generation", 0)
    if cache is not None and hasattr(cache, "get_or_compute") and not fresh:
        key = ("agy_project_coverage", tuple(ws_projects),
               tuple(sorted(managed_set)) if managed_set is not None else None,
               health_info.get("scanAllProjects"), gen)
        got, cached = cache.get_or_compute(
            key, PROJECT_COVERAGE_TTL, compute,
            cacheable=lambda r: not r.get("unknown"),
        )
        if cached:
            ctx.add_source(caps_usage.source_label(CAPABILITIES_PATH))
        out = dict(got)
        out["capScope"] = cap_scope
        out["workspaceTotalProjects"] = len(all_ws)
        out["truncated"] = truncated
        return out
    out = compute()
    out["capScope"] = cap_scope
    return out


CAPS_API_MANAGED_ROLES = (
    "roles/browser",
    "roles/logging.viewer",
    "roles/logging.privateLogViewer",
    "roles/monitoring.viewer",
    "roles/cloudquotas.admin",
    "roles/discoveryengine.editor",
    "roles/aiplatform.admin",
    "roles/serviceusage.serviceUsageConsumer",
    "roles/bigquery.dataViewer",
)
CAPS_ENFORCER_MANAGED_ROLES = (
    "roles/browser",
    "roles/logging.viewer",
    "roles/logging.privateLogViewer",
    "roles/cloudquotas.viewer",
    "roles/monitoring.viewer",
    "roles/bigquery.dataViewer",
)
_SA_EMAIL_RE = re.compile(r"^[a-z0-9._%+\-]{1,128}@[a-z0-9.\-]{1,128}\.iam\.gserviceaccount\.com\Z")
_SAFE_REGION_RE = re.compile(r"^[a-z][a-z0-9-]{2,40}\Z")
_SAFE_SVC_RE = re.compile(r"^[a-z][a-z0-9-]{1,62}\Z")
_ORG_PARENT_RE = re.compile(r"^organizations/([0-9]{1,30})\Z")


def _caps_hub_metadata(ctx, health_info=None):
    """Resolves verified Caps API hub metadata (hub project, region, service name, org ID, runtime/enforcer SAs)."""
    from . import scope
    h = health_info if isinstance(health_info, dict) else caps_api_status(ctx, probe=True)
    hub_proj = h.get("hubProject") if config.valid_project(h.get("hubProject") or "") else ctx.project
    region = h.get("hubRegion") if _SAFE_REGION_RE.match(h.get("hubRegion") or "") else "asia-northeast3"
    svc = h.get("serviceName") if _SAFE_SVC_RE.match(h.get("serviceName") or "") else "gcp-ai-usage-caps-api"
    api_sa = h.get("runtimeServiceAccount") or ""
    enf_sa = h.get("enforcerServiceAccount") or ""
    inferred = False
    if not _SA_EMAIL_RE.match(api_sa):
        api_sa = "ai-usage-caps-api@%s.iam.gserviceaccount.com" % hub_proj if config.valid_project(hub_proj or "") else ""
        inferred = True
    if not _SA_EMAIL_RE.match(enf_sa):
        enf_sa = "ai-usage-caps-enforcer@%s.iam.gserviceaccount.com" % hub_proj if config.valid_project(hub_proj or "") else ""
        inferred = True
    org_id = h.get("orgId") if config.SCOPE_ID_RE.match(str(h.get("orgId") or "")) else ""
    if not org_id and hub_proj:
        meta = scope.project_metadata(ctx, projects=[hub_proj])
        parent = (meta.get(hub_proj) or {}).get("parent") or ""
        m = _ORG_PARENT_RE.match(parent)
        if m:
            org_id = m.group(1)
    audit_project = h.get("auditProject") if config.valid_project(h.get("auditProject") or "") else (ctx.central_audit_project or hub_proj)
    audit_dataset = h.get("auditDataset") if config.valid_dataset(h.get("auditDataset") or "") else (ctx.audit_dataset or "ge_analytics")
    return {
        "projectId": hub_proj,
        "region": region,
        "serviceName": svc,
        "enforcerJob": "%s-enforcer" % svc,
        "orgId": org_id or None,
        "runtimeServiceAccount": api_sa or None,
        "enforcerServiceAccount": enf_sa or None,
        "auditProject": audit_project or None,
        "auditDataset": audit_dataset or None,
        "inferred": inferred,
    }


def _test_iam_perm(ctx, resource_path, perm):
    """Best-effort CRM v3 testIamPermissions returning True/False/None (None when offline or unreadable)."""
    from . import scope
    if not scope._live(ctx):
        return False
    url = "%s/%s:testIamPermissions" % (governance.CRM_V3, resource_path)
    try:
        res = ctx.rest("POST", url, json_body={"permissions": [perm]}, timeout=10)
        return perm in set((res or {}).get("permissions") or ())
    except GcpError:
        return False


def _merge_iam_roles(ctx, resource_path, role_members):
    """ETag-guarded CRM v3 getIamPolicy -> merge unconditional bindings -> setIamPolicy (retries once on 409)."""
    get_url = "%s/%s:getIamPolicy" % (governance.CRM_V3, resource_path)
    set_url = "%s/%s:setIamPolicy" % (governance.CRM_V3, resource_path)
    for attempt in range(2):
        policy = ctx.rest("POST", get_url, json_body={"options": {"requestedPolicyVersion": 3}}, timeout=15) or {}
        bindings = list(policy.get("bindings") or [])
        added = 0
        for member, roles in role_members:
            if not member:
                continue
            for role in roles:
                target = None
                for b in bindings:
                    if isinstance(b, dict) and b.get("role") == role and not b.get("condition"):
                        target = b
                        break
                if target is None:
                    bindings.append({"role": role, "members": [member]})
                    added += 1
                else:
                    members = list(target.get("members") or [])
                    if member not in members:
                        members.append(member)
                        target["members"] = members
                        added += 1
        if added == 0:
            return "already_granted", 0
        next_policy = {"bindings": bindings, "etag": policy.get("etag"), "version": max(3, int(policy.get("version") or 1))}
        try:
            ctx.rest("POST", set_url, json_body={"policy": next_policy, "updateMask": "bindings,etag"}, timeout=15)
            return "applied", added
        except GcpError as err:
            if err.status == 409 and attempt == 0:
                continue
            raise
    return "error", 0


def _build_onboarding_commands(hub, uncovered, managed_projects, scan_all):
    """Builds strictly validated, copy-ready gcloud and prepare.sh commands for onboarding uncovered projects."""
    api_sa = hub.get("runtimeServiceAccount") or "ai-usage-caps-api@HUB_PROJECT.iam.gserviceaccount.com"
    enf_sa = hub.get("enforcerServiceAccount") or "ai-usage-caps-enforcer@HUB_PROJECT.iam.gserviceaccount.com"
    hub_proj = hub.get("projectId") or "HUB_PROJECT"
    region = hub.get("region") or "asia-northeast3"
    svc = hub.get("serviceName") or "gcp-ai-usage-caps-api"
    job = hub.get("enforcerJob") or "gcp-ai-usage-caps-api-enforcer"
    org_id = hub.get("orgId") or ""

    safe_uncovered = [p for p in uncovered if config.valid_project(p)]
    proj_list_str = " ".join(safe_uncovered) if safe_uncovered else "PROJECT_ID"
    api_roles_str = " ".join(CAPS_API_MANAGED_ROLES)
    enf_roles_str = " ".join(CAPS_ENFORCER_MANAGED_ROLES)

    proj_lines = [
        "# 1. Grant Caps API & Enforcer IAM roles (quiet, no policy YAML spam) + enable Vertex inference logging",
        "for P in %s; do" % proj_list_str,
        "  echo \"==> [$P] Granting Caps API & Enforcer IAM roles...\"",
        "  for R in %s; do" % api_roles_str,
        "    gcloud projects add-iam-policy-binding \"$P\" --member=\"serviceAccount:%s\" --role=\"$R\" --condition=None --quiet --format=none >/dev/null" % api_sa,
        "  done",
        "  for R in %s; do" % enf_roles_str,
        "    gcloud projects add-iam-policy-binding \"$P\" --member=\"serviceAccount:%s\" --role=\"$R\" --condition=None --quiet --format=none >/dev/null" % enf_sa,
        "  done",
        "  curl -sS -o /dev/null -X POST -H \"Authorization: Bearer $(gcloud auth print-access-token)\" -H \"x-goog-user-project: $P\" -H \"Content-Type: application/json\" \"https://aiplatform.googleapis.com/v1beta1/projects/$P:setPublisherModelConfig\" -d '{\"publisherModelConfig\":{\"inferenceEventLoggingConfig\":{\"state\":\"ENABLED\"}}}' || true",
        "  echo \"    ✓ $P done\"",
        "done",
    ]
    if scan_all is not True:
        proj_lines += [
            "",
            "# 2. Enable automatic project scanning on Caps API (or add to SCAN_PROJECTS)",
            "gcloud run services update %s --project=%s --region=%s --update-env-vars=SCAN_ALL_PROJECTS=true" % (svc, hub_proj, region),
            "gcloud run jobs update %s --project=%s --region=%s --update-env-vars=SCAN_ALL_PROJECTS=true" % (job, hub_proj, region),
        ]

    org_cmd = None
    if org_id and config.SCOPE_ID_RE.match(org_id):
        org_lines = [
            "# Grant IAM roles ONCE at organization level (quiet) so all current & future projects are auto-covered",
            "echo \"==> [org:%s] Granting Caps API & Enforcer IAM roles...\"" % org_id,
            "for R in %s; do" % api_roles_str,
            "  gcloud organizations add-iam-policy-binding %s --member=\"serviceAccount:%s\" --role=\"$R\" --condition=None --quiet --format=none >/dev/null" % (org_id, api_sa),
            "done",
            "for R in %s; do" % enf_roles_str,
            "  gcloud organizations add-iam-policy-binding %s --member=\"serviceAccount:%s\" --role=\"$R\" --condition=None --quiet --format=none >/dev/null" % (org_id, enf_sa),
            "done",
            "echo \"    ✓ Organization %s IAM complete\"" % org_id,
        ]
        if scan_all is not True:
            org_lines += [
                "",
                "gcloud run services update %s --project=%s --region=%s --update-env-vars=SCAN_ALL_PROJECTS=true" % (svc, hub_proj, region),
                "gcloud run jobs update %s --project=%s --region=%s --update-env-vars=SCAN_ALL_PROJECTS=true" % (job, hub_proj, region),
            ]
        org_cmd = "\n".join(org_lines)

    new_spokes = [p for p in safe_uncovered if p != hub_proj]
    managed_csv = ",".join(new_spokes)
    prep_lines = [
        "# Run from the gcp-ai-usage-caps-api directory (no Cloud Run redeploy needed when SCAN_ALL_PROJECTS=true)",
        "./scripts/prepare.sh --project %s%s" % (hub_proj, (" --managed-projects %s" % managed_csv) if managed_csv else ""),
    ]
    if scan_all is not True:
        prep_lines += [
            "gcloud run services update %s --project=%s --region=%s --update-env-vars=SCAN_ALL_PROJECTS=true" % (svc, hub_proj, region),
            "gcloud run jobs update %s --project=%s --region=%s --update-env-vars=SCAN_ALL_PROJECTS=true" % (job, hub_proj, region),
        ]
    return {
        "gcloudProjects": "\n".join(proj_lines),
        "gcloudOrg": org_cmd,
        "prepareScript": "\n".join(prep_lines),
    }


def caps_onboarding_plan(ctx):
    """GET /api/v1/governance/antigravity/caps-onboarding — diagnoses uncovered workspace projects, checks whether the
    Control Plane SA can apply IAM directly on each project/org, and returns copy-ready gcloud/prepare.sh commands."""
    from . import scope
    client = _require_client(ctx)
    refresh = str((ctx.params or {}).get("refresh") or (ctx.params or {}).get("fresh") or "").strip().lower() in ("1", "true", "yes")
    if refresh:
        client.invalidate()
        invalidate = getattr(getattr(ctx, "app", None), "invalidate_governance", None)
        if callable(invalidate):
            invalidate()
    health_info = caps_api_status(ctx, probe=True, fresh=refresh)
    cov = project_coverage(ctx, client=client, fresh=refresh)
    raw_projects = (ctx.params or {}).get("projects")
    if isinstance(raw_projects, str) and raw_projects.strip():
        requested = [p.strip().lower() for p in raw_projects.split(",") if config.valid_project(p.strip().lower())]
        allowed_set = set(cov.get("workspaceProjects") or []) | set(cov.get("uncovered") or [])
        target_projects = [p for p in dict.fromkeys(requested) if p in allowed_set][:MAX_COVERAGE_PROJECTS]
    else:
        target_projects = list(cov.get("uncovered") or [])[:MAX_COVERAGE_PROJECTS]

    hub = _caps_hub_metadata(ctx, health_info=health_info)
    scan_all = health_info.get("scanAllProjects")
    meta = scope.project_metadata(ctx, projects=target_projects) if target_projects else {}

    perm_tasks = {("proj", pid): (lambda p=pid: _test_iam_perm(ctx, "projects/%s" % p, "resourcemanager.projects.setIamPolicy"))
                  for pid in target_projects}
    if hub.get("orgId"):
        oid = hub["orgId"]
        perm_tasks[("org", oid)] = lambda o=oid: _test_iam_perm(ctx, "organizations/%s" % o, "resourcemanager.organizations.setIamPolicy")
    perm_res = ctx.run(perm_tasks) if perm_tasks else {}

    project_rows = []
    for pid in target_projects:
        ok, can_iam = perm_res.get(("proj", pid), (False, False))
        m = meta.get(pid) or {}
        dname = m.get("displayName") or m.get("name") or pid
        project_rows.append({
            "id": pid,
            "displayName": dname,
            "parent": m.get("parent"),
            "canApplyIam": bool(ok and can_iam),
        })
    org_ok, org_can_iam = perm_res.get(("org", hub.get("orgId")), (False, False)) if hub.get("orgId") else (False, False)

    if cov.get("allCovered"):
        cause = "none"  # every workspace project is already covered; no onboarding needed
    else:
        cause = "iam_missing" if scan_all is True else "scan_projects_and_iam"
    commands = _build_onboarding_commands(hub, target_projects, health_info.get("managedProjects"), scan_all)
    return {
        "hub": hub,
        "capsScanAllProjects": scan_all,
        "capsVersion": health_info.get("version"),
        "cause": cause,
        "canApplyAnyProject": any(r["canApplyIam"] for r in project_rows),
        "canApplyOrg": bool(org_ok and org_can_iam),
        "coveredCount": cov.get("coveredCount", 0),
        "uncoveredCount": cov.get("uncoveredCount", 0),
        "totalProjects": cov.get("totalProjects", 0),
        "workspaceTotalProjects": cov.get("workspaceTotalProjects", cov.get("totalProjects", 0)),
        "truncated": bool(cov.get("truncated")),
        "allCovered": bool(cov.get("allCovered")),
        "projects": project_rows,
        "roles": {
            "api": list(CAPS_API_MANAGED_ROLES),
            "enforcer": list(CAPS_ENFORCER_MANAGED_ROLES),
        },
        "commands": commands,
    }


def _require_workspace_projects(ctx, client, targets):
    """Refuses project IDs that are not part of this workspace (its configured or discovered projects, including the
    ones the Caps API does not cover yet). A well-formed ID alone is not enough for an action that changes a project
    with the dashboard's own service account."""
    cov = project_coverage(ctx, client=client)
    in_scope = set(cov.get("workspaceProjects") or []) | set(cov.get("uncovered") or []) | set(ctx.all_projects)
    outside = [pid for pid in targets if pid not in in_scope]
    if outside:
        raise ApiError("bad_request", "Not a project of this workspace: %s" % ", ".join(outside[:5]))


def caps_onboarding_apply(ctx):
    """POST /api/v1/governance/antigravity/caps-onboarding/apply — grants Caps API & Enforcer managed IAM roles directly
    from the Control Plane SA on authorized projects (or org), then refreshes Caps API project discovery."""
    client = _require_client(ctx)
    body = ctx.body or {}
    target_scope = str(body.get("scope") or "projects").strip().lower()
    if target_scope not in ("projects", "organization"):
        raise ApiError("bad_request", "Field 'scope' must be 'projects' or 'organization'.")

    health_info = caps_api_status(ctx, probe=True)
    hub = _caps_hub_metadata(ctx, health_info=health_info)
    api_sa = hub.get("runtimeServiceAccount")
    enf_sa = hub.get("enforcerServiceAccount")
    if not api_sa or not enf_sa:
        raise ApiError("bad_request", "Caps API runtime and enforcer service accounts could not be resolved.")

    role_members = [
        ("serviceAccount:%s" % api_sa, CAPS_API_MANAGED_ROLES),
        ("serviceAccount:%s" % enf_sa, CAPS_ENFORCER_MANAGED_ROLES),
    ]
    results = []
    applied_any = False

    if target_scope == "organization":
        org_id = hub.get("orgId")
        if not org_id or not config.SCOPE_ID_RE.match(org_id):
            raise ApiError("bad_request", "No GCP organization ID is associated with this workspace.")
        try:
            st, added = _merge_iam_roles(ctx, "organizations/%s" % org_id, role_members)
            if st == "applied":
                applied_any = True
            results.append({"target": "organizations/%s" % org_id, "status": st, "rolesAdded": added})
        except GcpError as err:
            status = "permission_denied" if err.status in (401, 403) else "error"
            results.append({"target": "organizations/%s" % org_id, "status": status, "rolesAdded": 0,
                            "error": err.kind or "iam_error"})
    else:
        raw_list = body.get("projects")
        if not isinstance(raw_list, list) or not raw_list:
            raise ApiError("bad_request", "Provide a non-empty list of project IDs to onboard.")
        if len(raw_list) > 50:
            raise ApiError("bad_request", "At most 50 projects can be onboarded at once.")
        targets = []
        for item in raw_list:
            pid = str(item or "").strip().lower()
            if not config.valid_project(pid):
                raise ApiError("bad_request", "Invalid project ID: %s" % pid)
            if pid not in targets:
                targets.append(pid)
        # Only projects of this workspace (the ones the onboarding plan offers): the service account's IAM rights
        # are not a way to change the policy of any other project it happens to administer.
        _require_workspace_projects(ctx, client, targets)

        def _apply_one(pid):
            try:
                st, added = _merge_iam_roles(ctx, "projects/%s" % pid, role_members)
                return {"project": pid, "status": st, "rolesAdded": added}
            except GcpError as err:
                status = "permission_denied" if err.status in (401, 403) else "error"
                return {"project": pid, "status": status, "rolesAdded": 0, "error": err.kind or "iam_error"}

        if len(targets) > 1 and hasattr(ctx, "run"):
            outcomes = ctx.run({pid: (lambda p=pid: _apply_one(p)) for pid in targets})
            for pid in targets:
                ok, val = outcomes.get(pid, (False, None))
                if ok and isinstance(val, dict):
                    row = val
                elif isinstance(val, GcpError):
                    st = "permission_denied" if val.status in (401, 403) else "error"
                    row = {"project": pid, "status": st, "rolesAdded": 0, "error": val.kind or "iam_error"}
                else:
                    row = {"project": pid, "status": "error", "rolesAdded": 0, "error": "iam_error"}
                if row["status"] == "applied":
                    applied_any = True
                results.append(row)
        else:
            for pid in targets:
                row = _apply_one(pid)
                if row["status"] == "applied":
                    applied_any = True
                results.append(row)

    if applied_any:
        after_write(ctx)
        caps_api_status(ctx, probe=True, fresh=True)
        try:
            governance.write_audit(ctx, "antigravity.caps_onboarding.apply", {
                "scope": target_scope,
                "results": results,
            })
        except Exception:  # pylint: disable=broad-except
            LOG.debug("caps_onboarding_apply audit skipped")

    return {
        "scope": target_scope,
        "appliedCount": sum(1 for r in results if r["status"] == "applied"),
        "alreadyGrantedCount": sum(1 for r in results if r["status"] == "already_granted"),
        "permissionDeniedCount": sum(1 for r in results if r["status"] == "permission_denied"),
        "capsScanAllProjects": health_info.get("scanAllProjects"),
        "results": results,
    }


def _vertex_logging_manual_command(project_id, api_sa, api_disabled=False):
    """Quiet, single-shot CLI command to grant Vertex logging access and enable inference logging on one project."""
    parts = []
    if api_disabled:
        parts.append("gcloud services enable aiplatform.googleapis.com --project=%s --quiet" % project_id)
    elif api_sa and _SA_EMAIL_RE.match(api_sa):
        parts.append(
            "gcloud projects add-iam-policy-binding %s --member=\"serviceAccount:%s\" "
            "--role=\"roles/aiplatform.admin\" --condition=None --quiet --format=none >/dev/null"
            % (project_id, api_sa)
        )
    parts.append(
        "curl -sS -X POST -H \"Authorization: Bearer $(gcloud auth print-access-token)\" "
        "-H \"x-goog-user-project: %s\" -H \"Content-Type: application/json\" "
        "\"%s/projects/%s:setPublisherModelConfig\" "
        "-d '{\"publisherModelConfig\":{\"inferenceEventLoggingConfig\":{\"state\":\"ENABLED\"}}}'"
        % (project_id, VERTEX_LOGGING_V1BETA1, project_id)
    )
    return "\n".join(parts)


def _is_gcp_api_disabled(err):
    msg = str(getattr(err, "message", "") or "").lower()
    return ("service_disabled" in msg or "has not been used" in msg or "it is disabled" in msg
            or "api has not been used" in msg)


def enable_vertex_logging(ctx):
    """POST /api/v1/governance/antigravity/vertex-logging/enable — enables Gemini Platform inference request metadata
    logging on one or more managed workspace projects directly from the UI (tries Caps API first, then falls back to
    the Control Plane SA; returns a structured remediation command only when GCP blocks both SAs)."""
    client = _require_client(ctx)
    body = ctx.body if isinstance(getattr(ctx, "body", None), dict) else {}
    raw_list = body.get("projects")
    single = body.get("projectId") or body.get("project")
    if raw_list is None and single:
        raw_list = [single]
    if not isinstance(raw_list, list) or not raw_list:
        raise ApiError("bad_request", "Provide 'projectId' or a non-empty 'projects' list.")
    if len(raw_list) > 50:
        raise ApiError("bad_request", "At most 50 projects can be updated at once.")

    targets = []
    for item in raw_list:
        pid = str(item or "").strip().lower()
        if not config.valid_project(pid):
            raise ApiError("bad_request", "Invalid project ID: %s" % pid)
        if pid not in targets:
            targets.append(pid)
    _require_workspace_projects(ctx, client, targets)

    health_info = caps_api_status(ctx, probe=True)
    hub = _caps_hub_metadata(ctx, health_info=health_info)
    api_sa = hub.get("runtimeServiceAccount") or ""

    def _enable_one(pid):
        path = VERTEX_LOGGING_ENABLE_PATH.replace("{project_id}", CapsClient.quote(pid))
        caps_err_kind = None
        try:
            data, _ = client.write_ex("POST", path, {"dryRun": False})
            d = data if isinstance(data, dict) else {}
            act = str(d.get("action") or "").lower()
            err_code = str(d.get("error") or "").lower()
            if act == "enabled":
                return {"project": pid, "status": "enabled", "enabled": True, "state": "ENABLED", "via": "caps_api"}
            if act == "none" and d.get("enabled") is True:
                return {"project": pid, "status": "already_enabled", "enabled": True, "state": "ENABLED", "via": "caps_api"}
            if d.get("api_disabled") or err_code == "api_disabled":
                return {
                    "project": pid, "status": "api_disabled", "enabled": False,
                    "command": _vertex_logging_manual_command(pid, api_sa, api_disabled=True),
                }
            caps_err_kind = err_code or "failed"
        except CapsApiError as err:
            caps_err_kind = err.code or ("http_%d" % err.status)

        # Fallback: attempt direct setPublisherModelConfig with Control Plane SA (useful when Caps SA only holds
        # the read-only custom role or an older Caps API requires admin scope).
        from . import scope
        if scope._live(ctx):
            url = "%s/projects/%s:setPublisherModelConfig" % (VERTEX_LOGGING_V1BETA1, CapsClient.quote(pid))
            payload = {"publisherModelConfig": {"inferenceEventLoggingConfig": {"state": "ENABLED"}}}
            try:
                ctx.gcp.request("POST", url, quota_project=pid, json_body=payload, timeout=30)
                return {"project": pid, "status": "enabled", "enabled": True, "state": "ENABLED", "via": "control_plane"}
            except GcpError as err:
                if err.status == 409 or err.kind == "conflict":
                    return {"project": pid, "status": "already_enabled", "enabled": True, "state": "ENABLED", "via": "control_plane"}
                if _is_gcp_api_disabled(err):
                    return {
                        "project": pid, "status": "api_disabled", "enabled": False,
                        "command": _vertex_logging_manual_command(pid, api_sa, api_disabled=True),
                    }
                if err.status in (401, 403) or err.kind in ("denied", "permission_denied", "unauthenticated"):
                    return {
                        "project": pid, "status": "permission_denied", "enabled": None,
                        "error": "permission_denied",
                        "command": _vertex_logging_manual_command(pid, api_sa, api_disabled=False),
                    }
                return {
                    "project": pid, "status": "error", "enabled": None,
                    "error": err.kind or caps_err_kind or "error",
                    "command": _vertex_logging_manual_command(pid, api_sa, api_disabled=False),
                }

        status = "permission_denied" if caps_err_kind in ("denied", "forbidden", "permission_denied", "insufficient_scope") else "error"
        return {
            "project": pid, "status": status, "enabled": None,
            "error": caps_err_kind or "error",
            "command": _vertex_logging_manual_command(pid, api_sa, api_disabled=False),
        }

    if len(targets) > 1 and hasattr(ctx, "run"):
        outcomes = ctx.run({pid: (lambda p=pid: _enable_one(p)) for pid in targets})
        results = []
        for pid in targets:
            ok, val = outcomes.get(pid, (False, None))
            if ok and isinstance(val, dict):
                results.append(val)
            else:
                results.append({
                    "project": pid, "status": "error", "enabled": None, "error": "error",
                    "command": _vertex_logging_manual_command(pid, api_sa, api_disabled=False),
                })
    else:
        results = [_enable_one(pid) for pid in targets]
    changed = any(r["status"] in ("enabled", "already_enabled") for r in results)
    if changed:
        after_write(ctx)
        try:
            governance.write_audit(ctx, "antigravity.vertex_logging.enable", {
                "results": [{"project": r["project"], "status": r["status"]} for r in results],
            })
        except Exception:  # pylint: disable=broad-except
            LOG.debug("enable_vertex_logging audit skipped")

    return {
        "results": results,
        "enabledCount": sum(1 for r in results if r["status"] == "enabled"),
        "alreadyEnabledCount": sum(1 for r in results if r["status"] == "already_enabled"),
        "apiDisabledCount": sum(1 for r in results if r["status"] == "api_disabled"),
        "permissionDeniedCount": sum(1 for r in results if r["status"] == "permission_denied"),
        "errorCount": sum(1 for r in results if r["status"] == "error"),
    }


def _compare_caps_to_default(cap_limits, policy, credit=False):
    """Compares effective (costCap, tokenCap, requestCap) against global default policy."""
    if not isinstance(cap_limits, dict):
        return "same"
    pol = policy or {}
    pairs = [
        (cap_limits.get("tokenCap"), to_int(pol.get("token_cap"))),
        (cap_limits.get("requestCap"), to_int(pol.get("request_cap"))),
    ]
    if not credit:
        pairs.append((cap_limits.get("costCap"), float(pol.get("cost_cap") or 0.0)))
    raised = lowered = False
    for eff_raw, def_raw in pairs:
        if eff_raw is None:
            continue
        eff = float(eff_raw)
        df = float(def_raw or 0.0)
        if df <= 0 and eff <= 0:
            continue
        if df <= 0 and eff > 0:
            lowered = True
        elif df > 0 and eff <= 0:
            raised = True
        elif eff > df + 1e-9:
            raised = True
        elif eff < df - 1e-9:
            lowered = True
    if raised and lowered:
        return "mixed"
    if raised:
        return "raised"
    if lowered:
        return "lowered"
    return "same"


def source_groups(source):
    """The group ids of a rule source: "group:a" -> ["a"], "group:a+group:b" (strictest caps) -> ["a", "b"]."""
    return [part[6:] for part in str(source or "").split("+") if part.startswith("group:") and part[6:]]


def derive_policy_source_meta(row, groups_by_id=None, policy=None, exc=None, state=None,
                              rule_source=None, block_source=None, cap_limits=None, credit=False):
    """Returns normalized Phase 2 policy source metadata (`effectiveSource`, `matchedGroupId`, `matchedGroupName`,
    `matchedGroupPriority`, `comparedToDefault`), preferring Caps API v1.5.0 fields and deriving cleanly on legacy
    Caps API v1.4.12 or zero-usage users."""
    row = row if isinstance(row, dict) else {}
    groups_by_id = groups_by_id or {}
    rs = str(rule_source or row.get("rule_source") or "").strip()
    bs = str(block_source if block_source is not None else (row.get("block_source") or "")).strip()

    eff_src = row.get("effective_source")
    if eff_src not in ("user", "group", "policy"):
        if exc is not None or rs == "user" or bs in ("manual", "rule"):
            eff_src = "user"
        elif rs.startswith("group:") or bs.startswith("group:"):
            eff_src = "group"
        else:
            eff_src = "policy"

    mg_id = row.get("matched_group_id")
    mg_name = row.get("matched_group_name")
    mg_prio = row.get("matched_group_priority")
    if eff_src == "group":
        if not mg_id:
            if bs.startswith("group:"):
                mg_id = bs.split(":", 1)[1]
            elif rs.startswith("group:"):
                mg_id = rs.split(":", 1)[1]
        several = source_groups(rs) if not bs.startswith("group:") else []
        if len(several) > 1:   # strictest: these groups supply the limits together
            mg_id, mg_prio = several[0], None
            mg_name = ", ".join(str((groups_by_id.get(g) or {}).get("name") or g) for g in several)
        elif mg_id:
            ginfo = groups_by_id.get(mg_id) if isinstance(groups_by_id, dict) else None
            if not mg_name:
                mg_name = (ginfo or {}).get("name") or mg_id
            if mg_prio is None and ginfo is not None and ginfo.get("priority") is not None:
                mg_prio = to_int(ginfo.get("priority"))
    else:
        mg_id = mg_id if isinstance(mg_id, str) and mg_id else None
        mg_name = mg_name if isinstance(mg_name, str) and mg_name else None
        mg_prio = to_int(mg_prio) if mg_prio is not None else None

    cmp_def = row.get("compared_to_default")
    if cmp_def not in ("raised", "lowered", "same", "exempt", "blocked", "mixed"):
        ginfo = groups_by_id.get(mg_id) if (mg_id and isinstance(groups_by_id, dict)) else None
        grule_type = ((ginfo or {}).get("capRule") or {}).get("type") or (ginfo or {}).get("ruleType")
        if state == BLOCKED or (exc and exc.get("type") == "block") or (eff_src == "group" and (
            bs.startswith("group:") or grule_type == "block" or (ginfo or {}).get("blocked")
        )):
            cmp_def = "blocked"
        elif (exc and exc.get("type") == "allow") or (eff_src == "group" and grule_type == "allow"):
            cmp_def = "exempt"
        elif eff_src == "policy":
            cmp_def = "same"
        else:
            cmp_def = _compare_caps_to_default(cap_limits, policy, credit=credit)

    return {
        "effectiveSource": eff_src,
        "matchedGroupId": mg_id,
        "matchedGroupName": mg_name,
        "matchedGroupPriority": to_int(mg_prio) if mg_prio is not None else None,
        "comparedToDefault": cmp_def,
    }


def _pick_num(cast, *values, default):
    for v in values:
        if v is not None and not isinstance(v, bool):
            try:
                num = cast(v)
                if isinstance(num, float) and not math.isfinite(num):
                    continue
                return num
            except (TypeError, ValueError):
                continue
    return default


def _strictest_group_caps(member_groups, groups_by_id, base, credit):
    """_effective_group_caps with group_resolution=strictest: a block of any group wins; else each limit is the lowest
    positive one of all groups, and the default where no group sets one. An allow rule counts only when no other group
    sets a limit."""
    blocked = next((
        mg["id"] for mg in member_groups or ()
        if isinstance(groups_by_id.get(mg["id"]), dict)
        and (bool(groups_by_id[mg["id"]].get("block"))
             or (isinstance(groups_by_id[mg["id"]].get("capRule"), dict)
                 and groups_by_id[mg["id"]]["capRule"].get("pool") != "shared"
                 and groups_by_id[mg["id"]]["capRule"].get("type") == "block"))
    ), None)
    if blocked:
        return base + ("group:%s" % blocked,)
    rules = [(mg["id"], (groups_by_id.get(mg["id"]) or {}).get("capRule")) for mg in member_groups or ()]
    rules = [(gid, r) for gid, r in rules if isinstance(r, dict) and r.get("pool") != "shared"]
    out, used = [], set()
    for name, default in zip(("tokenCap", "requestCap", "costCap"), base):
        values = [] if (credit and name == "costCap") else [
            (float(r[name]), gid) for gid, r in rules
            if r.get("type") == "limit" and isinstance(r.get(name), (int, float)) and r[name] > 0]
        low = min((v for v, _gid in values), default=None)
        used |= {gid for v, gid in values if v == low}
        out.append(default if low is None else (low if name == "costCap" else to_int(low)))
    if used:
        return tuple(out) + ("+".join("group:%s" % gid for gid, _r in rules if gid in used),)
    allowed = next((gid for gid, r in rules if r.get("type") == "allow"), None)
    return base + ("group:%s" % allowed if allowed else "policy",)


def _effective_group_caps(member_groups, groups_by_id, base_tcap, base_rcap, base_ccap, credit, resolution=None):
    """Resolves the highest-priority group cap rule (lowest priority integer, then id) for a user without a Caps cap row."""
    if resolution == "strictest":
        return _strictest_group_caps(member_groups, groups_by_id, (base_tcap, base_rcap, base_ccap), credit)
    for mg in member_groups or ():
        g = groups_by_id.get(mg["id"])
        if not isinstance(g, dict):
            continue
        if g.get("block"):
            return base_tcap, base_rcap, base_ccap, "group:%s" % mg["id"]
        rule = g.get("capRule")
        if not isinstance(rule, dict):
            continue
        if rule.get("type") == "limit" and rule.get("pool") != "shared":
            tcap = to_int(rule["tokenCap"]) if rule.get("tokenCap") is not None else base_tcap
            rcap = to_int(rule["requestCap"]) if rule.get("requestCap") is not None else base_rcap
            ccap = 0.0 if credit else (float(rule["costCap"]) if rule.get("costCap") is not None else base_ccap)
            return tcap, rcap, ccap, "group:%s" % mg["id"]
        if rule.get("type") in ("allow", "block"):
            return base_tcap, base_rcap, base_ccap, "group:%s" % mg["id"]
    return base_tcap, base_rcap, base_ccap, "policy"


def _predict_period_dates(ag, anchors, now, zone):
    """Predicts (first_date, today_date) of the current period cap window from settings so /v1/usage/users can run
    concurrently in Wave 1 of compute_status instead of waiting sequentially behind /v1/caps/policy."""
    try:
        period = ag.get("period") or "monthly"
        window = ag.get("window") or "calendar"
        start_dt, _ = timeutil.governance_window(period, window, now=now, **anchors)
        first = start_dt.astimezone(zone).date()
        today = now.astimezone(zone).date()
        if first <= today and (today - first).days <= MAX_BYMODEL_DAYS:
            return first, today
    except (ValueError, TypeError):
        pass
    return None, None


def _has_configured_budgets(ctx):
    """Fast check whether any organization unit or project budgets exist (avoids sequential _unit_budgets round-trip
    when no budgets are configured)."""
    from . import budgets
    try:
        tree = budgets.load(ctx)
        return bool(tree.units or tree.projects)
    except Exception:  # pylint: disable=broad-except
        return True  # let _unit_budgets emit its normal warning when readable


def compute_status(ctx, mode=None, now=None, fresh=None):
    """The governance status from the Caps API, in compute_status's payload shape. Returns (payload, internal).

    Period caps (cap_model period): per-person state, usage, caps and over-cap flags come from GET /v1/caps/users,
    the policy and current window from GET /v1/caps/policy. Credit caps (D1): the month's Antigravity usage is read per
    weekly cycle from GET /v1/usage/users and each person's weekly free credit and monthly paid budget are evaluated
    here (services/credit_ledger.py), with Caps list-price costs in USD. Organization unit budgets (D4) are measured
    on the Caps chargeback figures (services/budgets.py). The plan and gates are the control plane's own evaluation of
    those rows (governance.evaluate). When the Caps API cannot be read, users / reviewQueue / manualActions are null
    (unknown) with a warning; otherwise lists are always lists ([] when empty)."""
    from . import caps_groups
    client = _require_client(ctx)
    ag = ctx.settings["governance"]["antigravity"]
    settings = ctx.settings
    credit = governance.credit_mode(ag)
    now = now or governance.utcnow()
    fresh = _fresh(client) if fresh is None else bool(fresh)
    cfg = governance.gov_config(settings)
    anchors = governance.period_anchor(settings)
    zone = timeutil.get_zone(anchors["tz"])
    today = now.astimezone(zone).date()
    gstate = governance.governance_state(ctx)
    mirror = governance.active_exceptions(gstate, now)

    # Wave 1: launch primary Caps reads + independent GCP discovery (eligible users, budgets check / license credits)
    # + predicted-window usage + /v1/groups concurrently. Caps GET count stays <= 6 in period mode.
    pred_first, pred_today = (None, None) if credit else _predict_period_dates(ag, anchors, now, zone)
    wave1 = {
        "policy": lambda: client.get(POLICY_PATH, fresh=fresh),
        "users": lambda: client.get_all(USERS_PATH, {"limit": USERS_PAGE, "fresh": True if fresh else None},
                                        max_pages=USERS_MAX_PAGES, fresh=fresh),
        "pricing": lambda: client.get(caps_usage.PRICING_PATH),
        "enforce_audit": lambda: client.get(AUDIT_PATH, {"action": "caps.enforce", "limit": RUNS_READ}),
        # The Enforcer's latest "IAM could not resolve these principals" report (Caps API v1.6.1+), so a block of a
        # mistyped or deleted account shows the failure instead of a silent "blocked" (QA WS4-06).
        "unresolvable_audit": lambda: client.get(AUDIT_PATH, {"action": UNRESOLVABLE_ACTION, "limit": 1}),
        "groups_raw": lambda: client.get_all(caps_groups.GROUPS_PATH, {"limit": caps_groups.GROUPS_PAGE},
                                             max_pages=caps_groups.GROUPS_MAX_PAGES, fresh=fresh),
        "eligible": lambda: eligible_users(ctx, cfg),
    }
    if not credit:
        if pred_first is not None:
            wave1["window_usage"] = lambda pf=pred_first, pt=pred_today: _usage_rows(client, pf, pt)
        wave1["has_budgets"] = lambda: _has_configured_budgets(ctx)
    else:
        wave1["license_credits"] = lambda: governance.license_credits(ctx)
    res = _run_concurrent(wave1, max_workers=10)
    ok_p, p_reply = res["policy"]
    ok_u, u_reply = res["users"]
    ok_pr, pr_reply = res["pricing"]
    ok_ea, ea_reply = res["enforce_audit"]
    p = {}
    if ok_p:
        _note(ctx, POLICY_PATH, p_reply)
        p = p_reply.data if isinstance(p_reply.data, dict) else {}
    else:
        _warn(ctx, POLICY_PATH, p_reply)
    pricing = {}
    if ok_pr:
        _note(ctx, caps_usage.PRICING_PATH, pr_reply)
        pricing = pr_reply.data if isinstance(pr_reply.data, dict) else {}
    else:
        _warn(ctx, caps_usage.PRICING_PATH, pr_reply)
    last_run, sched_run = _extract_last_runs(ea_reply.data) if ok_ea else (None, None)
    outside = external_deny_changes(ea_reply.data, now) if ok_ea else None
    if ok_ea:
        _note(ctx, AUDIT_PATH, ea_reply)
    ok_ua, ua_reply = res.get("unresolvable_audit", (False, None))
    unresolvable = unresolvable_principals(ua_reply.data) if ok_ua else {}
    # Credit caps measure Antigravity only, and with an older Caps API this page keeps listing Antigravity usage.
    metered = [SURFACE] if (credit or not p.get("service_account_caps")) else _metered(p)
    model_surfaces = {_MODEL_SURFACES[s] for s in metered}
    rows, service_rows, account_usage = {}, {}, {}
    readable = ok_u
    if ok_u:
        _note(ctx, USERS_PATH, u_reply)
        for row in (u_reply.data or {}).get("data") or []:
            if isinstance(row, dict):
                email = str(row.get("email") or "").strip().lower()
                if identity.is_person_key(email):
                    rows[email] = row
                elif is_service_account(email):
                    service_rows[email] = row   # listed apart from people (serviceAccounts)
    else:
        _warn(ctx, USERS_PATH, u_reply)
    # Why usage is unavailable (usageUnavailableReason), so the page names the real cause: a slow or unreachable Caps
    # API is not a missing logging permission.
    usage_reason = None if ok_u else _unavailable_reason(u_reply)
    mode = mode or p.get("enforcement_mode") or ag.get("enforcement_mode") or "manual"
    backend = p.get("enforcement_backend") or "iam_deny"
    policy_zone = timeutil.get_zone(p.get("reset_timezone") or anchors["tz"])
    policy_today = now.astimezone(policy_zone).date()
    cw, segs, (month_start, month_end) = _window(p, credit, settings, now)

    # Wave 2: groups snapshot (reusing Wave 1 /v1/groups reply), project coverage (cached), any window usage
    # fixup or credit weekly segments, and unit budgets (when configured) — all in parallel!
    groups_snap = {"mode": "caps_api", "groups": [], "byId": {}, "memberGroups": {}, "readable": False}
    elig = {"people": {}, "iamGroups": [], "orgUnits": {}, "sourcesChecked": {}}
    coverage = None
    usage_ok = readable
    seg_rows, window_rows = [], {}
    unit_flags, budget_status = {}, None
    has_budgets_pre = bool(res.get("has_budgets", (False, True))[1]) if (not credit and res.get("has_budgets", (False, False))[0]) else True

    if readable:
        if res["eligible"][0] and isinstance(res["eligible"][1], dict):
            elig = res["eligible"][1]

        wave2 = {
            "groups": lambda: caps_groups.groups_snapshot(
                ctx, client=client, fresh=fresh, policy=p, include_inherited=True,
                preloaded_groups_reply=res.get("groups_raw"),
            ),
            "coverage": lambda: project_coverage(ctx, client=client, policy=p, fresh=fresh),
        }
        spans = []
        need_window_fixup = False
        if credit:
            spans = [_local_dates(s.start, s.end, zone, today) for s in segs]
            if any((s.start.astimezone(zone).hour, s.start.astimezone(zone).minute) != (0, 0) for s in segs):
                ctx.warn(caps_usage.source_label(USAGE_USERS_PATH), "caps_api_day_boundaries",
                         "The weekly credit cycle does not start at midnight, so its usage is read from the Caps API by "
                         "whole days and the cycle boundary day counts in one cycle only.")
            for i, sp in enumerate(spans):
                if sp:
                    wave2[("seg", i)] = lambda sp=sp: _usage_rows(client, sp[0], sp[1])
        else:
            start = parse_rfc3339(cw.get("start"))
            if start is not None:
                first = start.astimezone(policy_zone).date()
                if (policy_today - first).days <= MAX_BYMODEL_DAYS:
                    if metered != [SURFACE]:
                        need_window_fixup = True      # the early read covers Antigravity only
                        wave2["window_usage"] = lambda f=first, pt=policy_today: _usage_rows(
                            client, f, pt, every_service=True)
                        wave2["account_usage"] = lambda f=first, pt=policy_today: _usage_rows(
                            client, f, pt, every_service=True, accounts=True)
                    elif first == pred_first and policy_today == pred_today and "window_usage" in res:
                        ok_w, w_val = res["window_usage"]
                        if ok_w:
                            _note(ctx, USAGE_USERS_PATH, w_val[0])
                            window_rows = w_val[1]
                        else:
                            _warn(ctx, USAGE_USERS_PATH, w_val)
                    else:
                        need_window_fixup = True
                        wave2["window_usage"] = lambda f=first, pt=policy_today: _usage_rows(client, f, pt)
                    if service_rows and "account_usage" not in wave2:
                        wave2["account_usage"] = lambda f=first, pt=policy_today: _usage_rows(
                            client, f, pt, every_service=True, accounts=True)
            if has_budgets_pre:
                wave2["unit_budgets"] = lambda: governance._unit_budgets(ctx, False, {}, None, None, [])

        aux = _run_concurrent(wave2, max_workers=10)
        if aux["groups"][0] and isinstance(aux["groups"][1], dict):
            groups_snap = aux["groups"][1]
        if aux["coverage"][0] and isinstance(aux["coverage"][1], dict):
            coverage = aux["coverage"][1]
        if credit:
            for i, sp in enumerate(spans):
                if not sp:
                    seg_rows.append({})
                    continue
                ok_s, val_s = aux[("seg", i)]
                if not ok_s:
                    _warn(ctx, USAGE_USERS_PATH, val_s)
                    usage_ok = False
                    usage_reason = usage_reason or _unavailable_reason(val_s)
                    seg_rows.append({})
                    continue
                _note(ctx, USAGE_USERS_PATH, val_s[0])
                seg_rows.append(val_s[1])
        else:
            if need_window_fixup and "window_usage" in aux:
                ok_w, w_val = aux["window_usage"]
                if ok_w:
                    _note(ctx, USAGE_USERS_PATH, w_val[0])
                    window_rows = w_val[1]
                else:
                    _warn(ctx, USAGE_USERS_PATH, w_val)
            if aux.get("account_usage", (False, None))[0]:
                account_usage = aux["account_usage"][1][1]
            if has_budgets_pre and "unit_budgets" in aux and aux["unit_budgets"][0]:
                unit_flags, budget_status = aux["unit_budgets"][1]

    rate = _usd_rate(pricing) if credit else 1.0
    if credit and rate is None:
        ctx.warn(caps_usage.source_label(caps_usage.PRICING_PATH), "fx_unavailable",
                 "The Caps API prices are in %s without an exchange rate, so credit caps (in USD) cannot be measured."
                 % str(pricing.get("currency") or "")[:3])
    prefixes = governance.credit_prefixes(ag)
    caps_currency = str(p.get("currency") or pricing.get("currency") or "USD").upper()
    price_map = caps_usage.price_index(pricing)

    elig_people = elig.get("people") or {}
    org_units = elig.get("orgUnits") or {}
    member_groups = groups_snap.get("memberGroups") or {}
    groups_by_id = groups_snap.get("byId") or {}

    population = set(rows)
    if credit:
        for r in seg_rows:
            population |= set(r)
    else:
        # People with metered usage in the window but no Caps cap row yet (under every cap): listed as allowed.
        population |= {e for e, r in window_rows.items()
                       if _service_counts(r, metered)["requests"] or _service_counts(r, metered)["tokens"]
                       or caps_usage.metering(r)["failedRequests"]}
    if readable:
        # Include all licensed, IAM-authorized and grouped users (including 0-usage users) so admins can group & cap them.
        population |= set(elig_people) | set(member_groups)
    population = {e for e in population if identity.is_person_key(e)}

    # Credit ledgers (D1).
    caps_exclude_inc = p["exclude_included_quota"] if isinstance(p.get("exclude_included_quota"), bool) else None
    ledgers, terms, org_paid, org_budget, org_used_up = {}, {}, None, None, False
    if credit and usage_ok:
        lc_ok, lc_val = res.get("license_credits", (False, None))
        tiers = lc_val if (lc_ok and isinstance(lc_val, dict)) else governance.license_credits(ctx)
        for email in sorted(population):
            exc = exception_of(email, rows.get(email), mirror)
            tier, tier_credit = tiers.get(email) or (None, None)
            credit_month, budget = governance.credit_terms(ag, exc, tier_credit)
            user_seg_rows = [srows.get(email) for srows in seg_rows]
            waived_at_source = included_waived_at_source(user_seg_rows, exclude_included_quota=caps_exclude_inc)
            if waived_at_source:
                # Seat-included quota was already priced at $0 at source by the Caps API: never deduct weekly free
                # credit a second time on top of overage usage.
                effective_credit_week = 0.0
                terms[email] = {"creditMonth": 0.0, "creditSource": "included_quota", "tier": tier,
                                "creditSkippedWaived": True}
            else:
                effective_credit_week = credit_month / 4.0
                terms[email] = {"creditMonth": round(credit_month, 6),
                                "creditSource": governance.credit_source_of(exc, tier), "tier": tier}
            costs, known, partial, week_cost = [], True, False, 0.0
            for seg, srows in zip(segs, seg_rows):
                g, o, k, part = split_cost_usd(srows.get(email), prefixes, rate)
                known, partial = known and k, partial or part
                costs.append((g, o))
                if seg.in_week:
                    week_cost += g + o
            led = credit_ledger.run(segs, costs, effective_credit_week)
            ledgers[email] = (led, budget, known, partial, week_cost)
        org_paid = round(sum(item[0].paid_month for item in ledgers.values()), 6)
        org_budget = governance.usd_budget(ag.get("org_paid_budget_month"))
        org_used_up = org_budget is not None and org_paid >= org_budget - credit_ledger.EPS

    # Organization unit budgets (D4): period mode already computed in Wave 2; credit mode computes here.
    if credit and usage_ok:
        unit_flags, budget_status = governance._unit_budgets(
            ctx, False, {}, None, None, sorted(population))
    month_reset = timeutil.governance_next_reset("monthly", "calendar", now=now, **dict(anchors, day=1))
    next_reset = parse_rfc3339(cw.get("next_reset"))
    policy_cap_scope = p.get("cap_scope") if p.get("cap_scope") in ("total", "per_project") else (
        ag.get("cap_scope") if ag.get("cap_scope") in ("total", "per_project") else "total"
    )

    users = []
    for email in sorted(population):
        row = rows.get(email)
        state = caps_state(row)
        exc = exception_of(email, row, mirror)
        u_groups = list(member_groups.get(email) or [])
        seen_gids = {g["id"] for g in u_groups}
        for raw_gid in (row or {}).get("groups") or ():
            gid = str(raw_gid or "").strip()
            if gid and gid not in seen_gids:
                ginfo = groups_by_id.get(gid)
                u_groups.append({
                    "id": gid,
                    "name": (ginfo or {}).get("name") or gid,
                    "priority": (ginfo or {}).get("priority") if ginfo else 100,
                    "hasRule": bool((ginfo or {}).get("capRule")),
                    "ruleType": ((ginfo or {}).get("capRule") or {}).get("type"),
                    "pool": (ginfo or {}).get("pool"),
                    "blocked": bool((ginfo or {}).get("blocked")),
                })
                seen_gids.add(gid)
        u_groups.sort(key=lambda g: (g["priority"] if isinstance(g.get("priority"), int) else 10**9, g["id"]))

        limit = (row or {}).get("limit") if isinstance((row or {}).get("limit"), dict) else {}
        base_tcap = to_int(p.get("token_cap"))
        base_rcap = to_int(p.get("request_cap"))
        base_ccap = 0.0 if credit else float(p.get("cost_cap") or 0.0)
        if row:
            tcap = to_int(limit.get("token_cap"))
            rcap = to_int(limit.get("request_cap"))
            ccap = 0.0 if credit else float(limit.get("cost_cap") or 0.0)
            rule_source = str(row.get("rule_source") or "").strip() or ("user" if exc else "policy")
        else:
            tcap, rcap, ccap, rule_source = _effective_group_caps(
                u_groups, groups_by_id, base_tcap, base_rcap, base_ccap, credit, p.get("group_resolution")
            )
            if exc:
                rule_source = "user"
        group_pools = [str(gp) for gp in ((row or {}).get("group_pools") or ()) if isinstance(gp, str)]
        if not group_pools:
            group_pools = [g["id"] for g in u_groups if g.get("pool") == "shared"]

        flags = unit_flags.get(email) or {}
        unit_suspend, unit_review = bool(flags.get("suspend")), bool(flags.get("review"))
        susp = None
        if state == CAPPED:
            raw_until = _clamped_restore_at(row, cw, next_reset)
            blk = (row or {}).get("block") if isinstance((row or {}).get("block"), dict) else {}
            raw_since = ((row or {}).get("blocked_at") or (row or {}).get("suspended_at")
                         or blk.get("blocked_at") or blk.get("created_at") or blk.get("since"))
            since_iso = iso(parse_rfc3339(raw_since)) if raw_since else None
            blocked_by = (row or {}).get("blocked_by") or blk.get("by") or blk.get("actor") or None
            susp = {"since": since_iso, "until": raw_until,
                    "trigger": "auto" if (row or {}).get("status") == "suspended" else "admin", "by": blocked_by,
                    "reasons": list((row or {}).get("over_cap_reasons") or []), "tokens": None, "requests": None,
                    "cost": None}

        block_source = (row or {}).get("block_source")
        if row is None and not (exc and exc.get("type") == "allow"):
            blocked_grp = next((g for g in u_groups if g.get("blocked") or g.get("ruleType") == "block"), None)
            if blocked_grp:
                state = BLOCKED
                block_source = "group:%s" % blocked_grp["id"]

        elig_info = elig_people.get(email) or {}
        row_projects = [pr for pr in ((row or {}).get("projects") or ()) if isinstance(pr, dict)]
        w_projects = [str(pr) for pr in ((window_rows.get(email) or {}).get("projects") or ()) if isinstance(pr, str)]
        assigned_projects = sorted(set(elig_info.get("projects") or ()) | set(w_projects) |
                                   {str(pr.get("project")) for pr in row_projects if pr.get("project")})
        multi_project = bool((row or {}).get("multi_project")) or len(w_projects) > 1 or len(row_projects) > 1

        cap_limits = {"tokenCap": tcap, "requestCap": rcap, "costCap": ccap}
        policy_meta = derive_policy_source_meta(
            row, groups_by_id=groups_by_id, policy=p, exc=exc, state=state,
            rule_source=rule_source, block_source=block_source, cap_limits=cap_limits, credit=credit,
        )
        out = {"uid": uid_for(email), "email": email, "state": state, "reason": None, "plannedAction": "none",
               # Caps API v1.6.2+: "restoring" while a lifted deny entry is still propagating (up to ~5 minutes),
               # with restore_propagation {state, expected_effective_by, max_effective_by} (QA WS3-13).
               "enforcementStatus": (row or {}).get("enforcement_status"),
               "restorePropagation": _restore_propagation(row),
               "exception": governance.public_exception(exc), "suspension": susp,
               "caps": cap_limits, "costBasis": "list_price",
               "ruleSource": rule_source, "blockSource": block_source,
               "effectiveSource": policy_meta["effectiveSource"],
               "matchedGroupId": policy_meta["matchedGroupId"],
               "matchedGroupName": policy_meta["matchedGroupName"],
               "matchedGroupPriority": policy_meta["matchedGroupPriority"],
               "comparedToDefault": policy_meta["comparedToDefault"],
               "groups": u_groups, "groupPools": group_pools,
               "capScope": (row or {}).get("cap_scope") or policy_cap_scope,
               "multiProject": multi_project, "projects": row_projects,
               "overScope": (row or {}).get("over_scope"),
               "assignedProjects": assigned_projects,
               "licensed": bool(elig_info.get("licensed")),
               "tier": (elig_info.get("tiers") or [None])[0],
               "orgUnit": org_units.get(email)}
        out.update(caps_rules.unmetered(row))
        if _temporary_block(row):
            out["hold"] = True     # a manual block lifts at its end (Caps), never on a usage-based restore
        reset_at = next_reset
        force_review = False
        if credit and usage_ok:
            led, budget, known, partial, week_cost = ledgers[email]
            u = _sum_usage(seg_rows, email, segs, lambda s: s.in_week)
            out["caps"]["paidBudget"] = budget
            out["caps"]["creditWeek"] = round(led.credit_week, 6)
            over_t, ratio_t, reasons_t = governance.cap_check(u["tokens"], u["requests"], tcap, rcap)
            org_or_unit = org_used_up or unit_suspend or unit_review
            limited = budget is not None or org_or_unit
            if known:
                over_l, reasons_l = credit_ledger.decide(led, budget, org_or_unit)
                if over_l and (unit_suspend or unit_review) and \
                        not credit_ledger.budget_used_up(led, budget, org_used_up):
                    reasons_l = ["unit_budget"] + [r for r in reasons_l if r != "budget"]
                    force_review = not unit_suspend and not over_t
            else:
                over_l, reasons_l = (None if limited else False), []
            over = True if over_t else over_l
            times = []
            if over_l:
                times.append(credit_ledger.restore_time(led, budget, now, next_reset, month_end, org_or_unit))
            if over_t:
                times.append(next_reset)
            reset_at = None if (not times or None in times) else max(times)
            month_user_rows = [r.get(email) for r, s in zip(seg_rows, segs) if s.in_month and isinstance(r.get(email), dict)]
            merged = _merged_models(month_user_rows)
            by_model = caps_usage.model_entries(merged, prefixes, caps_currency, price_map=price_map,
                                                exclude_included_quota=caps_exclude_inc)
            seg_qbs = [caps_usage.normalize_caps_quota_breakdown(r.get("quota_breakdown"), model_rows=by_model)
                       for r in month_user_rows if isinstance(r.get("quota_breakdown"), dict)]
            seg_qbs = [q for q in seg_qbs if q is not None]
            if seg_qbs:
                qb = caps_usage.merge_quota_breakdowns(seg_qbs, exclude_included_quota=caps_exclude_inc)
            else:
                qb = caps_usage.summarize_quota(by_model, fallback_cost=round(week_cost, 6) if known else None,
                                                exclude_included_quota=caps_exclude_inc)
            out.update({"requests": u["requests"], "tokens": u["tokens"], "promptTokens": u["promptTokens"],
                        "candidateTokens": u["candidateTokens"], "clients": [],
                        "models": sorted({m["model"] for m in by_model}), "byModel": by_model,
                        "estimatedCost": round(week_cost, 6) if known else None, "costPartial": partial,
                        "quotaBreakdown": qb, "costBasis": qb["costBasis"], **caps_usage.sum_metering(by_model),
                        "overCap": over,
                        "capUsage": round(max(ratio_t or 0.0, governance._credit_ratio(led, budget)), 4)
                        if known else ratio_t,
                        "overCapReasons": reasons_l + reasons_t,
                        "credit": dict(governance._credit_row(led, budget, known, org_or_unit),
                                       **(terms.get(email) or {}))})
        elif readable:
            u = _row_usage(row) if row else _window_usage(window_rows.get(email), prefixes, caps_currency,
                                                          price_map=price_map, services=metered)
            over = (row or {}).get("over_cap") if row else False
            util = (row or {}).get("utilization_pct")
            cap_usage = round(float(util) / 100.0, 4) if isinstance(util, (int, float)) else (0.0 if not row else None)
            reasons = [r for r in (row or {}).get("over_cap_reasons") or [] if isinstance(r, str)]
            if (unit_suspend or unit_review) and flags.get("paid"):
                force_review = not unit_suspend and not over
                over, reasons = True, reasons + ["unit_budget"]
                if month_reset is not None:
                    reset_at = max(reset_at, month_reset) if reset_at is not None else month_reset
            w_row = window_rows.get(email) or {}
            by_model = caps_usage.model_entries(w_row, prefixes, caps_currency,
                                                price_map=price_map, exclude_included_quota=caps_exclude_inc) if window_rows else []
            by_model = [m for m in by_model if m.get("surface") in model_surfaces]
            raw_caps_qb = (row or {}).get("quota_breakdown") if isinstance((row or {}).get("quota_breakdown"), dict) else (
                w_row.get("quota_breakdown") if isinstance(w_row.get("quota_breakdown"), dict) else None
            )
            qb = caps_usage.summarize_quota(by_model, fallback_cost=u["estimatedCost"], caps_qb=raw_caps_qb,
                                            exclude_included_quota=caps_exclude_inc)
            out.update({"requests": u["requests"], "tokens": u["tokens"], "promptTokens": u["promptTokens"],
                        "candidateTokens": u["candidateTokens"], "clients": [],
                        "models": sorted({m["model"] for m in by_model}), "byModel": by_model,
                        "estimatedCost": u["estimatedCost"], "costPartial": u["costPartial"],
                        "quotaBreakdown": qb, "costBasis": qb["costBasis"],
                        **caps_usage.sum_metering(by_model or [caps_usage.metering(w_row)]),
                        "overCap": over, "capUsage": cap_usage, "overCapReasons": reasons})
        else:
            out.update({"requests": None, "tokens": None, "promptTokens": None, "candidateTokens": None,
                        "clients": None, "models": None, "byModel": None, "estimatedCost": None,
                        "costPartial": False, "quotaBreakdown": None, "overCap": None,
                        "capUsage": None, "overCapReasons": None})
            if credit:
                out["credit"] = None

        has_usage = bool((out.get("requests") or 0) > 0 or (out.get("tokens") or 0) > 0)
        e_sources = set(elig_info.get("sources") or ())
        if has_usage:
            e_sources.add("usage")
        if exc or (row and row.get("rule")):
            e_sources.add("rule")
        if u_groups:
            e_sources.add("group")
        out["hasUsage"] = has_usage
        out["eligibleSources"] = sorted(e_sources)

        if force_review:
            out["forceReview"] = True
        if flags:
            out["unitBudget"] = {"suspend": list(flags.get("suspend") or []), "review": list(flags.get("review") or [])}
        out["resetAt"] = iso(reset_at) if (out["overCap"] and reset_at is not None) else None
        out["restoreAt"] = susp["until"] if susp is not None else None
        users.append(out)

    records = sum(u["requests"] or 0 for u in users) if usage_ok else 0
    cap_raw = p.get("enforcement_capacity") if isinstance(p.get("enforcement_capacity"), dict) else None
    cap_view = _capacity_view(cap_raw)
    cap_limit = (cap_view or {}).get("min_capacity")
    cap_per_att = cap_raw.get("capacity_per_attachment") if isinstance(cap_raw, dict) else None
    cap_attachments = []
    if isinstance(cap_per_att, dict):
        fallback_cap = cap_limit if cap_limit is not None else 0
        cap_attachments = sorted(
            (k for k in cap_per_att if isinstance(k, str)),
            key=lambda ap: (
                fallback_cap if _opt_nonneg_int(cap_per_att.get(ap)) is None else _opt_nonneg_int(cap_per_att.get(ap)),
                ap,
            ),
        )
    deny = {"attachments": cap_attachments, "unreadable": 0, "foreign": 0,
            "current": sum(1 for u in users if u["state"] in (CAPPED, BLOCKED)),
            "surgeMin": _pick_num(int, p.get("surge_guard_min"), ag.get("surge_guard_min"), default=10),
            "surgeRatio": _pick_num(float, p.get("surge_guard_ratio"), ag.get("surge_guard_ratio"), default=0.5)}
    if cap_limit is not None:
        deny["limit"] = cap_limit
        deny["warnAt"] = max(1, int(cap_limit * 0.8)) if cap_limit > 0 else 0
        deny["overflowEnabled"] = bool((cap_view or {}).get("overflow_enabled"))
    gates, plan, budget_n = governance.evaluate(
        users, readable, usage_ok, records, [], cfg, cfg.access_role,
        mode="manual" if backend == "notify_only" else mode, now=now, telemetry_truncated=False,
        backend="notify_only" if backend == "notify_only" else "iam_deny", deny=deny)
    for gate in gates:
        if gate["id"] == "G1_POLICY_READABLE" and backend != "notify_only":
            gate["detail"] = ("Per-person cap state read from the Caps API." if readable else
                              "The Caps API could not be read, so the cap state is unknown.")
    planned = {}
    for action in ("block", "review", "restore", "disallow", "manual"):
        for uid in plan[action]:
            planned[uid] = action
    by_state = {s: 0 for s in STATES}
    review_queue = []
    for u in users:
        u["plannedAction"] = planned.get(u["uid"], "none")
        by_state[u["state"]] += 1
        if u["plannedAction"] == "review":
            review_queue.append({"uid": u["uid"], "email": u["email"], "requests": u["requests"],
                                 "tokens": u["tokens"], "estimatedCost": u["estimatedCost"],
                                 "capUsage": u["capUsage"], "overCapReasons": u["overCapReasons"],
                                 "caps": u["caps"], "exception": u["exception"], "credit": u.get("credit"),
                                 "ruleSource": u.get("ruleSource"), "groups": u.get("groups")})
    _backfill_suspension_since(client, users, fresh=fresh)
    if credit:
        users.sort(key=lambda u: (-(((u.get("credit") or {}).get("costMonth")) or 0), -(u["tokens"] or 0), u["email"]))
    else:
        users.sort(key=lambda u: (-(u["tokens"] or 0), -(u["requests"] or 0), u["email"]))
    review_queue.sort(key=lambda r: (-(r["capUsage"] or 0), r["email"]))
    exception_rows = []
    for email in sorted(population | set(mirror) | set(service_rows)):
        exc_row = rows.get(email) or service_rows.get(email)
        exc = exception_of(email, exc_row, mirror)
        if exc is None:
            continue
        state = caps_state(exc_row) if readable else governance.UNKNOWN
        item = dict(governance.public_exception(exc), uid=uid_for(email), email=email, state=state,
                    principalType=principal_type(email))
        if exc.get("type") == "block" and email in unresolvable:
            item["enforcementError"] = {"code": "principal_not_found", "at": unresolvable[email]}
        exception_rows.append(item)
    service_accounts = _service_account_rows(ctx, service_rows, account_usage, p, mirror, groups_by_id, member_groups,
                                             model_surfaces, prefixes, caps_currency, price_map, next_reset, cw)
    costs = [u["estimatedCost"] for u in users if u.get("estimatedCost") is not None]
    used_models = {m["model"] for u in users for m in (u.get("byModel") or [])}
    policy_out = _policy_view(ctx, p, ag, credit, cw, budget_n, _pricing_public(pricing, used_models), mode, anchors)
    policy_out["features"] = caps_identity.public_features(caps_identity.features(ctx))
    # "logging": the Caps API runs without BigQuery, so it has no Gemini Enterprise counts and no history beyond the log
    # retention. None: an older Caps API does not say.
    policy_out["capsUsageSource"] = caps_api_status(ctx, probe=False)["usageSource"]
    user_qbs = [u["quotaBreakdown"] for u in users if isinstance(u.get("quotaBreakdown"), dict)]
    if user_qbs:
        tot_qb = caps_usage.merge_quota_breakdowns(user_qbs, exclude_included_quota=caps_exclude_inc)
    else:
        all_models_flat = [m for u in users for m in (u.get("byModel") or [])]
        tot_qb = caps_usage.summarize_quota(all_models_flat, fallback_cost=round(sum(costs), 6) if costs else 0.0,
                                            exclude_included_quota=caps_exclude_inc)
    totals = {"requests": records if usage_ok else None,
              "tokens": sum(u["tokens"] or 0 for u in users) if usage_ok else None,
              "estimatedCost": round(sum(costs), 6) if usage_ok else None,
              "includedRequests": tot_qb["includedRequests"] if usage_ok else None,
              "includedTokens": tot_qb["includedTokens"] if usage_ok else None,
              "includedListValue": tot_qb["includedListValue"] if usage_ok else None,
              "includedListPartial": tot_qb["includedListPartial"] if usage_ok else False,
              "includedBilledCost": tot_qb["includedBilledCost"] if usage_ok else None,
              "includedWaivedCost": tot_qb["includedWaivedCost"] if usage_ok else None,
              "overageRequests": tot_qb["overageRequests"] if usage_ok else None,
              "overageTokens": tot_qb["overageTokens"] if usage_ok else None,
              "overageCost": tot_qb["overageCost"] if usage_ok else None,
              "quotaBreakdown": tot_qb if usage_ok else None,
              **caps_usage.sum_metering(users if usage_ok else ()),
              "overCap": sum(1 for u in users if u["overCap"]) if usage_ok else None,
              "suspended": by_state[CAPPED] if readable else None,
              "review": len(plan["review"]), "exceptions": len(exception_rows),
              # Never part of the people figures above, and never left out silently either.
              "serviceAccounts": len(service_accounts) if readable else None,
              "serviceAccountCost": round(sum(r["estimatedCost"] or 0 for r in service_accounts), 6)
              if readable else None,
              "serviceAccountsSuspended": sum(1 for r in service_accounts if r["state"] in (CAPPED, BLOCKED))
              if readable else None}
    if credit:
        crows = [u.get("credit") for u in users if u.get("credit")]
        policy_out.update({"creditPerWeek": round(float(ag.get("credit_per_user_month") or 0) / 4.0, 6),
                           "paidBudgetMonth": governance.usd_budget(ag.get("paid_budget_month")),
                           "orgPaidBudgetMonth": org_budget if usage_ok else governance.usd_budget(
                               ag.get("org_paid_budget_month")),
                           "orgPaidMonth": org_paid, "orgBudgetUsedUp": org_used_up,
                           "monthStart": iso(month_start), "monthEnd": iso(month_end),
                           "creditModels": list(prefixes)})
        totals.update({"paidMonth": org_paid,
                       "freeMonth": round(sum(r["freeMonth"] for r in crows), 6) if usage_ok else None,
                       "costMonth": round(sum(r["costMonth"] for r in crows), 6) if usage_ok else None,
                       "budgetUsedUp": sum(1 for r in crows if r["budgetUsedUp"]) if usage_ok else None})
    known_population = readable or usage_ok
    active_count = sum(1 for u in users if u.get("hasUsage")) if known_population else None
    unused_count = sum(1 for u in users if not u.get("hasUsage")) if known_population else None
    licensed_count = sum(1 for u in users if u.get("licensed")) if known_population else None
    last_activity_at = _latest_active_iso(rows, window_rows, *seg_rows) if usage_ok else None
    recent_requests = records if usage_ok else None
    recent_users = sum(1 for u in users if (u.get("requests") or 0) > 0) if usage_ok else None
    telemetry_detected = True if (usage_ok and records > 0) else None
    if usage_ok and records == 0:
        lookback_start = policy_today - dt.timedelta(days=TELEMETRY_LOOKBACK_DAYS)
        try:
            _, recent_map = _usage_rows(client, lookback_start, policy_today)
            r_reqs = 0
            r_users = 0
            for rrow in recent_map.values():
                sc = caps_usage.surface_counts(rrow, SURFACE)
                if sc["requests"] or sc["tokens"]:
                    r_reqs += sc["requests"]
                    r_users += 1
            recent_requests = r_reqs
            recent_users = r_users
            telemetry_detected = bool(r_reqs > 0 or r_users > 0)
            if not last_activity_at and recent_map:
                last_activity_at = _latest_active_iso(recent_map)
        except CapsApiError as err:
            LOG.debug("telemetry lookback unavailable: %s", err.code)
            telemetry_detected = None
    raw_inf_log = str(ag.get("inference_log") or "").strip()
    inference_log = urllib.parse.unquote(raw_inf_log) if raw_inf_log else DEFAULT_INFERENCE_LOG
    grp_list = groups_snap.get("groups") or []
    groups_summary = {
        "mode": groups_snap.get("mode") or "caps_api",
        "readable": bool(groups_snap.get("readable")),
        "total": len(grp_list),
        "inherited": sum(1 for g in grp_list if g.get("inherited")),
        "withCaps": sum(1 for g in grp_list if g.get("capRule")),
        "sharedPools": sum(1 for g in grp_list if g.get("pool") == "shared"),
        "blocked": sum(1 for g in grp_list if g.get("blocked")),
        "items": [{"id": g["id"], "name": g["name"], "priority": g["priority"],
                   "memberCount": g["memberCount"], "hasRule": bool(g.get("capRule")),
                   "ruleType": (g.get("capRule") or {}).get("type"), "pool": g.get("pool"),
                   "blocked": g["blocked"], "overCap": g.get("overCap"),
                   "managed": bool(g.get("managed", True)),
                   "inherited": bool(g.get("inherited")),
                   "googleGroup": g.get("googleGroup")} for g in grp_list],
    }
    all_iam_groups = sorted(set(elig.get("iamGroups") or ()) | set(groups_snap.get("iamEmails") or ()))
    payload = {
        "policy": policy_out, "usageSource": SOURCE if usage_ok else "unavailable",
        "usageUnavailableReason": None if usage_ok else (usage_reason or "caps_api_error"), "gates": gates,
        "population": {"total": len(users) if known_population else None,
                       "active": active_count,
                       "unused": unused_count,
                       "licensed": licensed_count,
                       "byState": by_state if known_population else None,
                       "enforceableCoverage": round((by_state[EA] + by_state[CAPPED] + by_state[BLOCKED]) / len(users),
                                                    4) if (readable and users) else None},
        "users": users if known_population else None, "plan": plan,
        "serviceAccounts": service_accounts if readable else None,
        "features": policy_out["features"],
        "manualActions": [] if readable else None,
        "reviewQueue": review_queue if (readable and usage_ok) else None,
        "exceptions": exception_rows, "totals": totals,
        "groupsSummary": groups_summary,
        "iamGroups": all_iam_groups,
        "projectCoverage": coverage,
        "enforcement": {"mode": mode, "backend": backend, "lastRun": last_run, "source": SOURCE,
                        "scheduler": {"configured": True, "lastRun": sched_run, "stale": False, "job": None},
                        "realtime": {"configured": None, "lastEventAt": None, "lastTriggerAt": None,
                                     "lastTriggerVia": None, "triggers": 0},
                        # Every reader gets this answer, so it counts the attachment points; GET .../enforcement names
                        # them (project ids) for administrators.
                        "externalDenyChanges": dict(outside, attachments=len(outside["attachments"])) if outside else None,
                        "durable": True},
        "prerequisites": {"markerRoles": [], "permissions": {},
                          "telemetryDetected": telemetry_detected,
                          "lastActivityAt": last_activity_at,
                          "recentRequests": recent_requests,
                          "recentUsers": recent_users,
                          "recentLookbackDays": TELEMETRY_LOOKBACK_DAYS,
                          "inferenceLog": inference_log},
    }
    if budget_status is not None:
        payload["budgets"] = budget_status.public()
    usage_obj = governance.Usage(SOURCE)
    usage_obj.ok = usage_ok
    usage_obj.records = records
    for u in users:
        if u.get("requests"):
            rec = usage_obj.user(u["email"])
            rec["requests"] = u["requests"]
            rec["tokens"] = u["tokens"] or 0
    internal = {"policy": None, "readable": readable, "cfg": cfg, "usage": usage_obj,
                "idx": governance.PolicyIndex(None, readable=False), "now": now, "nextReset": next_reset,
                "tz": anchors["tz"], "mode": mode, "state": gstate, "backend": backend, "deny": None,
                "denyPeople": {}, "budgetStatus": budget_status,
                "periodEnd": parse_rfc3339(cw.get("end")) or next_reset,
                "pricing": None, "credit": credit, "orgUsedUp": org_used_up, "capsRows": rows,
                "capsServiceRows": service_rows,
                "capsPolicy": p}
    return payload, internal


def account_state(ctx, email, row):
    """What the pages show about one service account besides its usage: protection, whether the default caps apply to
    it, and services that were added after it was suspended and are not denied yet."""
    row = row if isinstance(row, dict) else {}
    found = caps_identity.protection_of(ctx, email, row)
    action = row.get("on_limit")
    return {"principalType": "service_account", "protected": found["protected"], "protectedReason": found["reason"],
            # What reaching the cap does: notify, review or block (None from a Caps API older than 1.9.0).
            "onLimit": action if action in caps_rules.ON_LIMIT else None,
            # An older rule on hold: it denies nothing more than it does now (heldProjects) until it is saved again.
            "confirmationPending": row.get("confirmation_pending") is True,
            "heldProjects": [str(p) for p in ((row.get("rule") or {}).get("effective_projects") or ())
                             if isinstance(p, str)] if isinstance(row.get("rule"), dict) else [],
            "meteredServices": [str(s) for s in row.get("metered_services") or () if isinstance(s, str)] or None,
            "unappliedServices": [str(s) for s in row.get("unapplied_services") or () if isinstance(s, str)]}


def _service_account_rows(ctx, service_rows, account_usage, p, mirror, groups_by_id, member_groups, model_surfaces,
                          prefixes, currency, price_map, next_reset, cw):
    """The service accounts of the status, in the shape of its people rows as far as it applies to them (no license,
    organization unit, credit or sign-in). They stay out of every people figure, plan and queue of this module."""
    out = []
    for email in sorted(service_rows):
        row = service_rows[email]
        state = caps_state(row)
        exc = exception_of(email, row, mirror)
        limit = row.get("limit") if isinstance(row.get("limit"), dict) else {}
        limits = {"tokenCap": to_int(limit.get("token_cap")), "requestCap": to_int(limit.get("request_cap")),
                  "costCap": float(limit.get("cost_cap") or 0.0)}
        groups = list(member_groups.get(email) or [])
        meta = derive_policy_source_meta(row, groups_by_id=groups_by_id, policy=p, exc=exc, state=state,
                                         rule_source=row.get("rule_source") or "policy",
                                         block_source=row.get("block_source"), cap_limits=limits, credit=False)
        usage = _row_usage(row)
        util = row.get("utilization_pct")
        projects = [pr for pr in (row.get("projects") or ()) if isinstance(pr, dict)]
        until = _clamped_restore_at(row, cw, next_reset) if state == CAPPED else None
        row_surfaces = {_MODEL_SURFACES[s] for s in (row.get("metered_services") or ())
                        if s in _MODEL_SURFACES} or model_surfaces
        by_model = [m for m in caps_usage.model_entries(account_usage.get(email) or {}, prefixes, currency,
                                                        price_map=price_map) if m.get("surface") in row_surfaces]
        caps_qb = row.get("quota_breakdown") or (account_usage.get(email) or {}).get("quota_breakdown")
        qb = None
        if by_model or isinstance(caps_qb, dict):
            qb = caps_usage.summarize_quota(by_model, fallback_cost=usage["estimatedCost"], caps_qb=caps_qb)
        item = {"uid": uid_for(email), "email": email, "state": state, "reason": None, "plannedAction": "none",
                "enforcementStatus": row.get("enforcement_status"), "restorePropagation": _restore_propagation(row),
                "exception": governance.public_exception(exc), "caps": limits,
                "costBasis": qb["costBasis"] if qb else "list_price",
                "suspension": {"since": None, "until": until, "reasons": list(row.get("over_cap_reasons") or [])}
                if state == CAPPED else None,
                "restoreAt": until, "ruleSource": row.get("rule_source") or "policy",
                "blockSource": row.get("block_source"), "blockedServices": _all_blocked_services(row),
                "groups": groups, "capScope": row.get("cap_scope"), "projects": projects,
                "assignedProjects": sorted({str(pr["project"]) for pr in projects if pr.get("project")}),
                "requests": usage["requests"], "tokens": usage["tokens"], "promptTokens": usage["promptTokens"],
                "candidateTokens": usage["candidateTokens"], "estimatedCost": usage["estimatedCost"],
                "costPartial": usage["costPartial"], "byModel": by_model, "quotaBreakdown": qb,
                "models": sorted({m["model"] for m in by_model}),
                **caps_usage.sum_metering(by_model or [caps_usage.metering(account_usage.get(email))]),
                "overCap": row.get("over_cap"), "overCapReasons": list(row.get("over_cap_reasons") or []),
                "capUsage": round(float(util) / 100.0, 4) if isinstance(util, (int, float)) else None,
                "hasUsage": bool(usage["requests"] or usage["tokens"]), "licensed": False}
        item.update(meta)
        item.update(account_state(ctx, email, row))
        item.update(caps_rules.unmetered(row))
        out.append(item)
    out.sort(key=lambda r: (-(r["estimatedCost"] or 0), -r["tokens"], r["email"]))
    return out


def _backfill_suspension_since(client, users, fresh=False):
    """Best-effort: when any suspended user has no blocked_at timestamp on its Caps row, fill `suspension.since`
    (and `by`) from the latest `user.blocked` audit entries so the Suspended users table does not show '—' (QA WS1-13)."""
    missing = {u["email"]: u["suspension"] for u in users
               if u.get("state") == CAPPED and isinstance(u.get("suspension"), dict) and not u["suspension"].get("since")}
    if not missing:
        return
    try:
        reply = client.get(AUDIT_PATH, {"action": "user.blocked", "limit": 50}, fresh=fresh)
    except CapsApiError:
        return
    entries = (reply.data or {}).get("data") if isinstance(reply.data, dict) else None
    if not isinstance(entries, list):
        return
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        details = entry.get("details") if isinstance(entry.get("details"), dict) else {}
        raw_target = entry.get("target") or details.get("email") or details.get("user") or ""
        key = identity.person_key(raw_target) if isinstance(raw_target, str) else None
        if not key or key not in missing:
            continue
        ts = entry.get("timestamp") or details.get("at")
        if ts:
            missing[key]["since"] = iso(parse_rfc3339(ts)) or ts
            if not missing[key].get("by") and entry.get("actor"):
                missing[key]["by"] = entry.get("actor")
            missing.pop(key, None)
            if not missing:
                break


def status(ctx):
    params = getattr(ctx, "params", None) or {}
    req_fresh = str(params.get("fresh") or params.get("refresh") or "").lower() in ("1", "true")
    # Run compute_status and Discovery Engine metadataLogging probe concurrently instead of sequentially.
    res = _run_concurrent({
        "status": lambda: compute_status(ctx, fresh=True if req_fresh else None),
        "meta_log": lambda: governance.dev_tools_logging_status(ctx),
    }, max_workers=2)
    ok_st, st_val = res["status"]
    if not ok_st:
        raise st_val
    payload, _ = st_val
    ok_ml, ml_val = res["meta_log"]
    if ok_ml and isinstance(ml_val, dict):
        payload["prerequisites"]["metadataLogging"] = ml_val
    else:
        if not ok_ml and ml_val is not None:
            LOG.warning("dev tools logging status unavailable: %s", type(ml_val).__name__)
        payload["prerequisites"]["metadataLogging"] = {"checked": False, "missingLocations": [],
                                                       "enabledLocations": []}
    return payload


def default_status(ctx):
    return compute_status(ctx)


def _resolve_history_dates(params, today):
    """Validates month=YYYY-MM, start/end=YYYY-MM-DD, or days=N (1..365). Returns (period_key, start_date, end_date)."""
    month = str((params or {}).get("month") or "").strip()
    start_raw = str((params or {}).get("start") or "").strip()
    end_raw = str((params or {}).get("end") or "").strip()
    days_raw = str((params or {}).get("days") or "").strip()

    if month:
        hit = MONTH_RE.match(month)
        if not hit:
            raise ApiError("bad_request", "Parameter 'month' must be in YYYY-MM format.")
        year, mon = int(hit.group(1)), int(hit.group(2))
        if (year, mon) > (today.year, today.month):
            raise ApiError("bad_request", "Parameter 'month' must not be in the future.")
        if (today.year - year) * 12 + (today.month - mon) > 24:
            raise ApiError("bad_request", "Parameter 'month' must be within the last 24 months.")
        first = dt.date(year, mon, 1)
        last = min(dt.date(year, mon, calendar.monthrange(year, mon)[1]), today)
        return month, first, last

    if start_raw or end_raw:
        if not (start_raw and end_raw) or not DATE_RE.match(start_raw) or not DATE_RE.match(end_raw):
            raise ApiError("bad_request", "Parameters 'start' and 'end' must both be YYYY-MM-DD dates.")
        try:
            first = dt.date.fromisoformat(start_raw)
            last = dt.date.fromisoformat(end_raw)
        except ValueError:
            raise ApiError("bad_request", "Parameters 'start' and 'end' must be valid calendar dates.")
        if first > last:
            raise ApiError("bad_request", "Parameter 'start' must be on or before 'end'.")
        if last > today:
            raise ApiError("bad_request", "Parameter 'end' must not be in the future.")
        if (last - first).days > 366:
            raise ApiError("bad_request", "Date range must not exceed 366 days.")
        return "%s..%s" % (first.isoformat(), last.isoformat()), first, last

    if days_raw:
        try:
            days = int(days_raw)
        except ValueError:
            raise ApiError("bad_request", "Parameter 'days' must be an integer between 1 and 365.")
        if days < 1 or days > 365:
            raise ApiError("bad_request", "Parameter 'days' must be between 1 and 365.")
    else:
        days = TELEMETRY_LOOKBACK_DAYS
    first = today - dt.timedelta(days=days - 1)
    return "last_%dd" % days, first, today


def historical_usage(ctx):
    """GET /api/v1/governance/antigravity/usage: read-only Antigravity-only usage for any past month, trailing N days,
    or custom YYYY-MM-DD start..end date range, returning per-user, per-model, and per-project breakdowns."""
    client = _require_client(ctx)
    ag = ctx.settings["governance"]["antigravity"]
    anchors = governance.period_anchor(ctx.settings)

    meta_res = client.run_parallel({
        "policy": lambda: client.get(POLICY_PATH),
        "pricing": lambda: client.get(caps_usage.PRICING_PATH),
    })
    ok_p, p_reply = meta_res["policy"]
    if ok_p:
        _note(ctx, POLICY_PATH, p_reply)
        policy = p_reply.data if isinstance(p_reply.data, dict) else {}
    else:
        _warn(ctx, POLICY_PATH, p_reply)
        policy = {}
    ok_pr, pr_reply = meta_res["pricing"]
    price_map = caps_usage.price_index(pr_reply.data if (ok_pr and isinstance(pr_reply.data, dict)) else {})

    tz_name = str(policy.get("reset_timezone") or anchors["tz"] or "UTC")
    zone = timeutil.get_zone(tz_name)
    today = governance.utcnow().astimezone(zone).date()
    period_key, start_date, end_date = _resolve_history_dates(ctx.params, today)
    project = getattr(ctx, "selected_project", "all")
    proj_arg = None if not project or project == "all" else project

    facts_rng = timeutil.DateRange(start_date, end_date, "day", tz_name)

    data_res = client.run_parallel({
        "usage": lambda: _usage_rows(client, start_date, end_date, project=proj_arg),
        "facts": lambda: caps_usage.facts(ctx, facts_rng, "user,project,model", surface=SURFACE, max_pages=10,
                                          project=proj_arg, warn_not_found=False),
    })
    ok_u, u_val = data_res["usage"]
    if not ok_u:
        _warn(ctx, USAGE_USERS_PATH, u_val)
        raise caps_client.api_error_for(u_val) if isinstance(u_val, CapsApiError) else u_val
    reply, raw_rows = u_val
    _note(ctx, USAGE_USERS_PATH, reply)
    facts_rows = []
    ok_f, f_res = data_res.get("facts", (False, None))
    if ok_f and isinstance(f_res, dict):
        facts_rows = [item for _, item in (f_res.get("rows") or ()) if isinstance(item, dict)]

    data = reply.data if isinstance(reply.data, dict) else {}
    currency = str(data.get("currency") or policy.get("currency") or ag.get("currency") or "USD").upper()
    prefixes = governance.credit_prefixes(ag)

    hist_excl = policy["exclude_included_quota"] if isinstance(policy.get("exclude_included_quota"), bool) else None
    users = []
    all_models = []
    hist_qbs = []
    agg_models = {}
    tot_req = tot_tok = tot_in = tot_out = tot_cached = 0
    tot_cost = 0.0
    cost_known = True
    for email, row in sorted(raw_rows.items()):
        sc = caps_usage.surface_counts(row, SURFACE)
        if sc["requests"] == 0 and sc["tokens"] == 0 and not caps_usage.metering(row)["failedRequests"]:
            continue
        by_model = [m for m in caps_usage.model_entries(row, prefixes, currency, price_map=price_map,
                                                        exclude_included_quota=hist_excl)
                    if m.get("surface") == SURFACE]
        all_models.extend(by_model)
        for m in by_model:
            mkey = m["model"]
            mrec = agg_models.setdefault(mkey, {
                "model": mkey,
                "requests": 0,
                "tokens": 0,
                "promptTokens": 0,
                "candidateTokens": 0,
                "cachedTokens": 0,
                "cost": 0.0,
                "_costKnown": True,
                "_users": set(),
                "_rows": [],
            })
            mrec["_rows"].append(m)
            mrec["requests"] += to_int(m.get("requests"))
            mrec["tokens"] += to_int(m.get("tokens"))
            mrec["promptTokens"] += to_int(m.get("promptTokens"))
            mrec["candidateTokens"] += to_int(m.get("candidateTokens"))
            mrec["cachedTokens"] += to_int(m.get("cachedTokens"))
            if isinstance(m.get("cost"), (int, float)) and not isinstance(m.get("cost"), bool):
                mrec["cost"] += float(m["cost"])
            elif to_int(m.get("tokens")) > 0:
                mrec["_costKnown"] = False
            if m.get("requests") or m.get("tokens"):
                mrec["_users"].add(email)
        priced = [m["cost"] for m in by_model if m.get("cost") is not None]
        est_cost = round(sum(priced), 6) if priced else None
        cost_partial = any(bool(m.get("costPartial")) for m in by_model)
        qb = caps_usage.summarize_quota(by_model, fallback_cost=est_cost, caps_qb=row.get("quota_breakdown"),
                                        exclude_included_quota=hist_excl)
        hist_qbs.append(qb)
        last_active = iso(parse_rfc3339(row.get("last_active"))) if row.get("last_active") else None
        u_by_proj = []
        u_projs = set()
        for pr in row.get("by_project") or ():
            if not isinstance(pr, dict) or not pr.get("project"):
                continue
            pid = str(pr["project"]).strip().lower()
            if proj_arg and pid != proj_arg:
                continue
            u_projs.add(pid)
            pc = pr.get("estimated_cost")
            u_by_proj.append({
                "project": pid,
                "requests": to_int(pr.get("requests")),
                "tokens": to_int(pr.get("total_tokens")),
                "estimatedCost": round(float(pc), 6) if isinstance(pc, (int, float)) and not isinstance(pc, bool) else None,
            })
        if not u_projs:
            for pr in row.get("projects") or ():
                if isinstance(pr, str) and pr.strip():
                    pid = pr.strip().lower()
                    if not proj_arg or pid == proj_arg:
                        u_projs.add(pid)
        users.append({
            "uid": uid_for(email),
            "email": email,
            "requests": sc["requests"],
            "tokens": sc["tokens"],
            "promptTokens": sc["promptTokens"],
            "candidateTokens": sc["outputTokens"],
            "cachedTokens": sc["cachedTokens"],
            "estimatedCost": est_cost,
            "costPartial": cost_partial,
            "costBasis": qb["costBasis"],
            "quotaBreakdown": qb,
            **caps_usage.sum_metering(by_model or [caps_usage.metering(row)]),
            "lastActive": last_active,
            "projects": sorted(u_projs),
            "byProject": sorted(u_by_proj, key=lambda x: (-(x["estimatedCost"] or 0.0), -x["tokens"], x["project"])),
            "models": sorted({m["model"] for m in by_model}),
            "byModel": by_model,
        })
        tot_req += sc["requests"]
        tot_tok += sc["tokens"]
        tot_in += sc["promptTokens"]
        tot_out += sc["outputTokens"]
        tot_cached += sc["cachedTokens"]
        if est_cost is None and (sc["requests"] or sc["tokens"]):   # failed calls alone cost nothing
            cost_known = False
        elif est_cost is None:
            continue
        else:
            tot_cost += est_cost
    users.sort(key=lambda u: (-(u["tokens"] or 0), -(u["requests"] or 0), u["email"]))

    by_model_out = []
    tot_model_cost = sum(m["cost"] for m in agg_models.values() if m["_costKnown"])
    for mrec in agg_models.values():
        mcost = round(mrec["cost"], 6) if mrec["_costKnown"] else None
        by_model_out.append({
            "model": mrec["model"],
            "requests": mrec["requests"],
            "tokens": mrec["tokens"],
            "promptTokens": mrec["promptTokens"],
            "candidateTokens": mrec["candidateTokens"],
            "cachedTokens": mrec["cachedTokens"],
            "cost": round(mrec["cost"], 4) if mrec["_costKnown"] else None,
            "estimatedCost": mcost,
            "users": len(mrec["_users"]),
            **caps_usage.sum_metering(mrec["_rows"]),
            "costShare": round(mrec["cost"] / tot_model_cost, 4) if (mrec["_costKnown"] and tot_model_cost > 0) else None,
        })
    by_model_out.sort(key=lambda m: (-(m["cost"] if m["cost"] is not None else -1.0), -m["tokens"], -m["requests"], m["model"]))

    proj_agg = caps_usage.aggregate_project_drilldown(
        facts_rows=facts_rows,
        usage_rows=raw_rows,
        project_filter=proj_arg,
        surface_filter=SURFACE,
    )
    by_project_out = []
    for pid, prec in proj_agg.items():
        top_models = sorted(
            (
                {
                    "model": m["model"],
                    "tokens": m["tokens"],
                    "requests": m["requests"],
                    "cost": round(m["cost"], 4),
                    **caps_usage.sum_metering(m["meters"]),
                }
                for m in prec["models"].values()
            ),
            key=lambda m: (-m["cost"], -m["tokens"], -m["requests"], m["model"]),
        )
        pcost = round(prec["cost"], 4)
        by_project_out.append({
            "project": pid,
            "projectId": pid,
            "requests": prec["requests"],
            "tokens": prec["tokens"],
            "cost": pcost,
            "estimatedCost": round(prec["cost"], 6),
            "users": sum(1 for u in prec["users"].values() if u["requests"] or u["tokens"]),   # not who only failed
            **caps_usage.sum_metering(prec["meters"]),
            "topModels": top_models,
        })
    by_project_out.sort(key=lambda p: (-p["cost"], -p["tokens"], -p["requests"], p["project"]))

    raw_sum_qb = (data.get("summary") or {}).get("quota_breakdown") if isinstance(data.get("summary"), dict) else None
    if isinstance(raw_sum_qb, dict):
        tot_qb = caps_usage.normalize_caps_quota_breakdown(raw_sum_qb, model_rows=all_models)
    elif hist_qbs:
        tot_qb = caps_usage.merge_quota_breakdowns(hist_qbs, exclude_included_quota=hist_excl)
    else:
        tot_qb = caps_usage.summarize_quota(all_models, fallback_cost=round(tot_cost, 6) if cost_known else None,
                                            exclude_included_quota=hist_excl)
    return {
        "period": period_key,
        "start": start_date.isoformat(),
        "end": end_date.isoformat(),
        "timezone": tz_name,
        "currency": currency,
        "usageSource": SOURCE,
        "totals": {
            "users": sum(1 for u in users if u["requests"] or u["tokens"]),   # not who only had failed calls
            "requests": tot_req,
            "tokens": tot_tok,
            "promptTokens": tot_in,
            "candidateTokens": tot_out,
            "cachedTokens": tot_cached,
            "estimatedCost": round(tot_cost, 6) if cost_known else None,
            "includedRequests": tot_qb["includedRequests"],
            "includedTokens": tot_qb["includedTokens"],
            "includedListValue": tot_qb["includedListValue"],
            "includedListPartial": tot_qb["includedListPartial"],
            "includedBilledCost": tot_qb["includedBilledCost"],
            "includedWaivedCost": tot_qb["includedWaivedCost"],
            "overageRequests": tot_qb["overageRequests"],
            "overageTokens": tot_qb["overageTokens"],
            "overageCost": tot_qb["overageCost"],
            "quotaBreakdown": tot_qb,
            **caps_usage.sum_metering(users),
        },
        "users": users,
        "byModel": by_model_out,
        "byProject": by_project_out,
    }


# ---------------------------------------------------------------------------------------------------------------
# Targets and period ends
# ---------------------------------------------------------------------------------------------------------------

def _period_end(ctx, internal):
    """When a decision "for this period" ends: the weekly credit cycle end with credit caps, else the Caps window end
    (the control plane's own computation when the Caps policy did not answer)."""
    end = internal.get("periodEnd")
    if end is None:
        end = governance.current_period_end(ctx)
    return end


def _find_user(payload, internal, uid=None, email=None):
    if email:
        for u in payload.get("users") or []:
            if u["email"] == email:
                return u
        return None
    for u in payload.get("users") or []:
        if u["uid"] == uid:
            return u
    accounts = internal.get("capsServiceRows") or {}
    for key in list(internal.get("capsRows") or {}) + list(accounts) + \
            [e["email"] for e in payload.get("exceptions") or []]:
        if uid_for(key) == uid:
            row = (internal.get("capsRows") or {}).get(key) or accounts.get(key)
            return {"uid": uid, "email": key, "state": caps_state(row), "overCap": None, "exception": None}
    return None


def _state_of(payload, internal, email):
    user = _find_user(payload, internal, email=email)
    if user is not None:
        return user["state"]
    return caps_state((internal.get("capsRows") or {}).get(email) or (internal.get("capsServiceRows") or {}).get(email))


def _drop_local_reads(ctx):
    """Before a write decides from the current state: drop this process's cached Caps answers (it will drop them after
    the write anyway), so the decision never rests on a copy up to a minute old, without asking the Caps API for its
    slow fresh=true recompute (the Caps API drops its own caches on every write)."""
    client = caps_client.client_for(ctx)
    if client is not None:
        client.invalidate()


def _require_status(ctx, fresh=False, mode=None):
    if not fresh:
        _drop_local_reads(ctx)
    payload, internal = compute_status(ctx, mode=mode, fresh=fresh)
    if not internal["readable"]:
        raise ApiError("unavailable", "The Caps API is unavailable, so the change was not applied. Try again later.")
    return payload, internal


def single_user_cap_row(ctx, email, client=None, fresh=False):
    """Reads GET /v1/caps/users/{email}. Returns (row_dict, True) on HTTP 200, (None, False) on HTTP 404 (legacy
    Caps API without single-user endpoint), and raises CapsApiError on upstream/auth failures."""
    client = client or _require_client(ctx)
    norm = str(email or "").strip().lower()
    path = USER_RULE_PATH.replace("{email}", CapsClient.quote(norm))
    try:
        reply = client.get(path, {"fresh": True} if fresh else None, fresh=fresh)
    except CapsApiError as err:
        if err.status == 404:
            return None, False
        raise
    _note(ctx, USER_RULE_PATH, reply)
    return (reply.data if isinstance(reply.data, dict) else {}), True


def _require_single_user_state(ctx, email, fresh=False):
    """Fast single-user state lookup for exception_save / exception_delete / user_action when `email` is known:
    uses GET /v1/caps/policy + GET /v1/caps/users/{email} instead of scanning all 20k rows in /v1/caps/users.
    Falls back cleanly to _require_status(ctx) if GET /v1/caps/users/{email} returns 404 (legacy Caps API)."""
    client = _require_client(ctx)
    if not fresh:
        _drop_local_reads(ctx)
    ag = ctx.settings["governance"]["antigravity"]
    now = governance.utcnow()
    res = client.run_parallel({
        "policy": lambda: client.get(POLICY_PATH, fresh=fresh),
        "user": lambda: single_user_cap_row(ctx, email, client=client, fresh=fresh),
    })
    ok_p, p_reply = res["policy"]
    ok_u, u_val = res["user"]
    if not ok_u:
        if isinstance(u_val, CapsApiError) and not u_val.unavailable:
            raise caps_client.api_error_for(u_val)
        raise ApiError("unavailable", "The Caps API is unavailable, so the change was not applied. Try again later.")
    cap_row, supported = u_val
    if not supported:
        payload, internal = _require_status(ctx, fresh=fresh)
        row = (internal.get("capsRows") or {}).get(email) or (internal.get("capsServiceRows") or {}).get(email)
        return {"row": row, "state": _state_of(payload, internal, email), "now": internal["now"],
                "periodEnd": _period_end(ctx, internal), "mode": internal["mode"], "backend": internal["backend"],
                "policy": internal.get("capsPolicy") or {}, "fallback": True}
    p = {}
    if ok_p:
        _note(ctx, POLICY_PATH, p_reply)
        p = p_reply.data if isinstance(p_reply.data, dict) else {}
    else:
        _warn(ctx, POLICY_PATH, p_reply)
    credit = governance.credit_mode(ag)
    cw, _, _ = _window(p, credit, ctx.settings, now)
    period_end = parse_rfc3339(cw.get("end")) or parse_rfc3339(cw.get("next_reset")) or governance.current_period_end(ctx)
    mode = p.get("enforcement_mode") or ag.get("enforcement_mode") or "manual"
    backend = p.get("enforcement_backend") or "iam_deny"
    return {"row": cap_row, "state": caps_state(cap_row), "now": now, "periodEnd": period_end,
            "mode": mode, "backend": backend, "policy": p, "fallback": False}


def single_user_iam(ctx, email, fresh=None, groups_info=None, usage_row=None, price_map=None):
    """Single-user IAM & cap state for GET /api/v1/users/detail via GET /v1/caps/users/{email} + GET /v1/caps/policy
    (ZERO calls to list-all /v1/caps/users or /v1/usage/users).
    Returns None when credit mode is active or when the connected Caps API returns 404 (so caller falls back cleanly
    to iam_context). Otherwise returns {"iamState", "policy", "readable", "traced", "capRow"}."""
    if not ctx.settings["modules"].get("antigravity", True) or caps_client.client_for(ctx) is None:
        return None
    ag = ctx.settings["governance"]["antigravity"]
    if governance.credit_mode(ag):
        return None
    client = _require_client(ctx)
    now = governance.utcnow()
    fresh = _fresh(client) if fresh is None else bool(fresh)
    anchors = governance.period_anchor(ctx.settings)
    res = client.run_parallel({
        "policy": lambda: client.get(POLICY_PATH, fresh=fresh),
        "user": lambda: single_user_cap_row(ctx, email, client=client, fresh=fresh),
    })
    ok_u, u_val = res["user"]
    if ok_u:
        row, supported = u_val
        if not supported:
            return None  # legacy Caps API without GET /v1/caps/users/{email} -> fall back cleanly
        readable = True
    else:
        _warn(ctx, USER_RULE_PATH, u_val)
        row, readable = None, False
    ok_p, p_reply = res["policy"]
    p = {}
    if ok_p:
        _note(ctx, POLICY_PATH, p_reply)
        p = p_reply.data if isinstance(p_reply.data, dict) else {}
    else:
        _warn(ctx, POLICY_PATH, p_reply)

    cw, _, _ = _window(p, False, ctx.settings, now)
    mode = p.get("enforcement_mode") or ag.get("enforcement_mode") or "manual"
    policy_out = _policy_view(ctx, p, ag, False, cw, 0, None, mode, anchors)
    if not readable:
        out_state = {"state": "UNKNOWN", "reason": "CAPS_API_UNAVAILABLE"}
        if is_service_account(email):
            out_state.update(serviceAccount=True, **account_state(ctx, email, None))
        return {"iamState": out_state, "policy": policy_out, "readable": False, "traced": False, "capRow": None}

    row = row if isinstance(row, dict) else {}
    mirror = _mirror(ctx, now)
    exc = exception_of(email, row, mirror)
    state = caps_state(row)
    raw_limit = row.get("limit")
    if isinstance(raw_limit, dict):
        # Caps API serializes an explicit 0 (unlimited) override as null inside row["limit"]: keep 0 / 0.0
        # (matching compute_status) rather than falling back to the global policy.
        tcap = to_int(raw_limit.get("token_cap"))
        rcap = to_int(raw_limit.get("request_cap"))
        ccap = float(raw_limit.get("cost_cap") or 0.0)
    else:
        tcap = to_int(p.get("token_cap"))
        rcap = to_int(p.get("request_cap"))
        ccap = float(p.get("cost_cap") or 0.0)
    cap_limits = {"tokenCap": tcap, "requestCap": rcap, "costCap": ccap}
    rule_source = str(row.get("rule_source") or "").strip() or ("user" if exc else "policy")
    block_source = row.get("block_source")

    g_list = []
    if isinstance(groups_info, dict) and isinstance(groups_info.get("groups"), list):
        g_list = list(groups_info["groups"])
    else:
        for gid in row.get("groups") or ():
            if isinstance(gid, str) and gid.strip():
                g_list.append({"id": gid.strip(), "name": gid.strip(), "priority": 100, "hasRule": False,
                               "ruleType": None, "pool": None, "blocked": False})
    groups_by_id = {g["id"]: g for g in g_list if isinstance(g, dict) and g.get("id")}
    policy_meta = derive_policy_source_meta(
        row, groups_by_id=groups_by_id, policy=p, exc=exc, state=state,
        rule_source=rule_source, block_source=block_source, cap_limits=cap_limits, credit=False,
    )
    if isinstance(groups_info, dict):
        for k in ("effectiveSource", "matchedGroupId", "matchedGroupName", "matchedGroupPriority", "comparedToDefault"):
            if groups_info.get(k) is not None and policy_meta.get(k) is None:
                policy_meta[k] = groups_info[k]

    u = _row_usage(row)
    util = row.get("utilization_pct")
    cap_usage = round(float(util) / 100.0, 4) if isinstance(util, (int, float)) else None
    reasons = [r for r in (row.get("over_cap_reasons") or ()) if isinstance(r, str)]
    next_reset = parse_rfc3339(cw.get("next_reset"))
    susp = None
    if state == CAPPED:
        raw_until = _clamped_restore_at(row, cw, next_reset)
        susp = {"since": None, "until": raw_until,
                "trigger": "auto" if row.get("status") == "suspended" else "admin", "by": None,
                "reasons": list(reasons), "tokens": None, "requests": None, "cost": None}
    row_projects = [pr for pr in (row.get("projects") or ()) if isinstance(pr, dict)]
    assigned = sorted({str(pr.get("project")) for pr in row_projects if pr.get("project")})
    caps_exclude_inc = p["exclude_included_quota"] if isinstance(p.get("exclude_included_quota"), bool) else None
    raw_qb = row.get("quota_breakdown") if isinstance(row.get("quota_breakdown"), dict) else None
    qb = caps_usage.normalize_caps_quota_breakdown(raw_qb) if raw_qb is not None else None
    if qb is None and isinstance(usage_row, dict) and usage_row:
        prefixes = governance.credit_prefixes(ag)
        ccy = str(p.get("currency") or "USD").upper()
        m_entries = [m for m in caps_usage.model_entries(usage_row, prefixes, ccy, price_map=price_map,
                                                         exclude_included_quota=caps_exclude_inc)
                     if m.get("surface") == SURFACE]
        qb = caps_usage.summarize_quota(m_entries, fallback_cost=u["estimatedCost"],
                                        exclude_included_quota=caps_exclude_inc)

    view = caps_row_view(row)
    iam_state = {
        "state": state,
        "reason": None,
        "capsStatus": view["capsStatus"],
        "restoreAt": susp["until"] if susp is not None else view["restoreAt"],
        "blockedServices": view["blockedServices"],
        "enforcementStatus": view["enforcementStatus"],
        "exception": governance.public_exception(exc),
        "suspension": susp,
        "overCap": row.get("over_cap"),
        "overCapReasons": reasons,
        "capUsage": cap_usage,
        "estimatedCost": u["estimatedCost"],
        "caps": cap_limits,
        "credit": None,
        "ruleSource": rule_source,
        "blockSource": block_source,
        "effectiveSource": policy_meta["effectiveSource"],
        "matchedGroupId": policy_meta["matchedGroupId"],
        "matchedGroupName": policy_meta["matchedGroupName"],
        "matchedGroupPriority": policy_meta["matchedGroupPriority"],
        "comparedToDefault": policy_meta["comparedToDefault"],
        "groups": g_list,
        "groupPools": [str(gp) for gp in (row.get("group_pools") or ()) if isinstance(gp, str)],
        "capScope": row.get("cap_scope") or policy_out["capScope"],
        "multiProject": bool(row.get("multi_project")) or len(row_projects) > 1,
        "projects": row_projects,
        "quotaBreakdown": qb,
        "licensed": False,
        "tier": None,
        "assignedProjects": assigned,
        **caps_rules.unmetered(row),
    }
    if is_service_account(email):
        iam_state.update(serviceAccount=True, **account_state(ctx, email, row))
    # Only treat as a real user trace if the person has usage, an explicit rule/block/suspension, or group membership.
    traced = bool(
        u["requests"] > 0 or u["tokens"] > 0 or exc is not None or isinstance(row.get("rule"), dict)
        or row.get("status") in ("blocked", "suspended", "over_cap")
        or bool(block_source) or bool(g_list) or bool(row.get("groups")) or bool(row_projects)
    )
    return {"iamState": iam_state, "policy": policy_out, "capsPolicy": p, "readable": True, "traced": traced,
            "capRow": row, "capQuota": raw_qb}


def _mirror_put(ctx, item, required=False):
    """Keeps the control plane's copy of a rule (credit terms, the administrator who made it, a rollback copy)."""
    def apply(state):
        governance._put_exception(state, item)
    try:
        governance.mutate_state(ctx, apply, required=required)
    except ApiError as err:
        if required:
            raise
        LOG.warning("rule copy not saved: %s", err.code)


def _mirror_remove(ctx, email, kind=None):
    def apply(state):
        state["exceptions"] = [e for e in state.get("exceptions") or []
                               if not (e["email"] == email and (kind is None or e["type"] == kind))]
    try:
        governance.mutate_state(ctx, apply)
    except ApiError as err:
        LOG.warning("rule copy not removed: %s", err.code)


def _until_text(value):
    return iso(value) if isinstance(value, dt.datetime) else value


def _change_result(uid, email, message="Applied by the Caps API."):
    return {"uid": uid, "email": email, "status": "applied", "message": message}


# ---------------------------------------------------------------------------------------------------------------
# Enforcement runs
# ---------------------------------------------------------------------------------------------------------------

_CAPS_ACTIONS = {"suspend": "block", "block": "disallow", "restore": "restore"}


def _uids(emails):
    """Converts person emails / workforce principals to control-plane UIDs, excluding service accounts (DEF-04)."""
    out = []
    for e in emails or []:
        if not isinstance(e, str):
            continue
        key = identity.person_key(e)
        if key is not None:
            out.append(uid_for(key))
    return out


def _account_changes(plan):
    """Service accounts of an enforcement plan: the lists above hold people only."""
    pick = lambda name: [e for e in plan.get(name) or () if is_service_account(e)]
    return {"suspended": pick("suspend"), "blocked": pick("block"), "restored": pick("restore"),
            "review": pick("review")}


def map_enforce_result(data, trigger, audit_logged):
    """A Caps EnforceResult in the shape of the local enforce endpoint (plan lists hold person uids)."""
    plan = data.get("plan") if isinstance(data.get("plan"), dict) else {}
    changes = []
    for c in data.get("changes") or []:
        if not isinstance(c, dict):
            continue
        key = identity.person_key(c.get("email"))
        if key is None:
            continue
        changes.append({
            "email": key,
            "uid": uid_for(key),
            "action": _CAPS_ACTIONS.get(c.get("action"), c.get("action")),
            "status": c.get("status"),
            "message": c.get("message") or "",
        })
    out = {"mode": data.get("mode") or "apply", "executed": bool(data.get("executed")),
           "result": data.get("result"), "trigger": trigger, "backend": data.get("backend"),
           "plan": {"aborted": bool(plan.get("aborted")), "abortReason": plan.get("abort_reason"),
                    "block": _uids(plan.get("suspend")), "disallow": _uids(plan.get("block")),
                    "restore": _uids(plan.get("restore")), "review": _uids(plan.get("review")), "manual": [],
                    "withheldRestores": bool(plan.get("withheld_restores")),
                    "deferredBlocks": _uids(plan.get("deferred")), "capacityHeld": _uids(plan.get("capacity_held")),
                    "changeBudget": plan.get("change_budget")},
           "gates": [g for g in data.get("gates") or [] if isinstance(g, dict)],
           "changes": changes, "serviceAccounts": _account_changes(plan),
           "auditLogged": audit_logged, "webhookSent": False, "via": SOURCE}
    if data.get("result") == "job_started":
        job = data.get("job") if isinstance(data.get("job"), dict) else {}
        out.update(triggered=True, job=job.get("job"), execution=job.get("execution"), operation=job.get("operation"))
    return out


def caps_enforce(ctx, dry_run, trigger="admin", fw=None):
    """POST /v1/caps/enforce with an explicit dryRun (the Caps API defaults to a dry run). Returns the raw result."""
    fw = fw or Forwarder(ctx)
    return fw.call("POST", ENFORCE_PATH, body={"dryRun": bool(dry_run)}, invalidate=not bool(dry_run)), fw


def credit_run(ctx, dry_run=False, trigger="admin"):
    """One enforcement run of credit caps (D1): the plan of compute_status (credit ledgers from Caps usage) is applied
    with POST /v1/users/{email}/block {until: the person's restore time} and .../unblock, then the Caps API runs its own
    caps (token and request caps per weekly cycle, rules). Returns the enforce endpoint's result."""
    payload, internal = _require_status(ctx, fresh=True)
    plan = payload["plan"]
    users = {u["uid"]: u for u in payload["users"] or []}
    fw = Forwarder(ctx)
    changes = []
    try:
        if not dry_run and not plan["aborted"]:
            for uid in plan["block"]:
                user = users.get(uid)
                if user is None:
                    continue
                until = user.get("resetAt") or _until_text(internal["nextReset"])
                fw.call("POST", BLOCK_PATH, user["email"], {"until": until, "reason": "Credit budget used up "
                                                                                       "(AI Control Plane)."})
                changes.append({"email": user["email"], "uid": uid, "action": "block", "status": "applied",
                                "message": "Suspended until %s." % until})
            for uid in plan["restore"]:
                user = users.get(uid)
                if user is None:
                    continue
                fw.call("POST", UNBLOCK_PATH, user["email"], {"reason": "Credit available again (AI Control Plane)."})
                changes.append({"email": user["email"], "uid": uid, "action": "restore", "status": "applied",
                                "message": "Restored."})
        data, _ = caps_enforce(ctx, dry_run, trigger, fw)
    except CapsApiError as err:
        raise fw.fail("enforce_run", "global", err, {"trigger": trigger, "capModel": "credit_budget"})
    audited = None
    if not dry_run:
        audited = fw.audit("enforce_run", {"result": "success", "target": "global", "trigger": trigger,
                                           "capModel": "credit_budget",
                                           "suspended": sum(1 for c in changes if c["action"] == "block"),
                                           "restored": sum(1 for c in changes if c["action"] == "restore")})
        after_write(ctx)
    caps_out = map_enforce_result(data or {}, trigger, audited)
    out = {"mode": "dry_run" if dry_run else "apply", "executed": bool(changes) or caps_out["executed"],
           "trigger": trigger, "backend": caps_out["backend"], "plan": plan, "gates": payload["gates"],
           "changes": changes + caps_out["changes"], "auditLogged": audited, "webhookSent": False, "via": SOURCE,
           "caps": caps_out, "result": "dry_run" if dry_run else ("aborted" if plan["aborted"] else "success")}
    if caps_out.get("triggered"):
        out.update(triggered=True, job=caps_out.get("job"), execution=caps_out.get("execution"),
                   operation=caps_out.get("operation"))
    return out


def run_now(ctx, dry_run=False, trigger="admin"):
    """The saved policy applied now: credit caps through credit_run, fixed period caps by the Caps API."""
    if governance.credit_mode(ctx.settings["governance"]["antigravity"]):
        return credit_run(ctx, dry_run=dry_run, trigger=trigger)
    fw = Forwarder(ctx)
    try:
        data, fw = caps_enforce(ctx, dry_run, trigger, fw=fw)
    except CapsApiError as err:
        raise fw.fail("enforce_run", "global", err, {"trigger": trigger})
    audited = None
    if not dry_run:
        changes = data.get("changes") or []
        audited = fw.audit("enforce_run", {"result": data.get("result") or "success", "target": "global",
                                           "trigger": trigger, "changes": len(changes)})
        after_write(ctx)
    return map_enforce_result(data, trigger, audited)


# Automatic-mode runs after a rule / group / policy change start in the background: POST /v1/caps/enforce takes
# 15-40 s (it plans with live usage before it starts the enforcer job), and the administrator's save waited for it
# (live QA: limit save 16 s, rule delete 40 s, settings save 38 s). Concurrent requests coalesce into one more run.
ASYNC_AUTO_ENFORCEMENT = True
_AUTO_RUN_LOCK = threading.Lock()
_AUTO_RUN_STATE = {"running": False, "again": False}


def _run_summary(out, res):
    changes = res.get("changes") or []
    out.update(started=True, execution=res.get("execution"),
               via="job" if (res.get("triggered") or res.get("result") == "job_started") else "run",
               suspended=sum(1 for c in changes if c.get("action") == "block" and c.get("status") == "applied"),
               restored=sum(1 for c in changes if c.get("action") == "restore" and c.get("status") == "applied"))
    return out


def request_enforcement(ctx, trigger="admin"):
    """After a policy or rule change in automatic mode: an enforcement run now. Never raises. Returns the local
    request_enforcement shape {"via", "started", "error", "execution", "suspended", "restored"}; via is "job" (the
    Caps enforcer job applies it, the page refreshes in about a minute) or "run" (applied in this call)."""
    out = {"via": "job", "started": False, "error": None, "execution": None, "suspended": 0, "restored": 0}
    if not ASYNC_AUTO_ENFORCEMENT:
        try:
            return _run_summary(out, run_now(ctx, dry_run=False, trigger=trigger))
        except ApiError as err:
            out["error"] = err.code
            return out

    def _fresh_ctx():
        app = getattr(ctx, "app", None)
        mgr = getattr(app, "settings", None)
        if mgr is not None and hasattr(mgr, "snapshot"):
            settings, version = mgr.snapshot()
            return _base.Ctx(app, settings, version, ctx.identity, params={}, body={})
        cloned = copy.copy(ctx)
        for attr, empty in (("warnings", []), ("sources", set()), ("params", {}), ("body", {}),
                            ("_dataset_failed", {})):
            if hasattr(cloned, attr):
                setattr(cloned, attr, empty)
        return cloned

    def worker():
        run_ctx = ctx
        while True:
            try:
                run_now(run_ctx, dry_run=False, trigger=trigger)
            except Exception as err:  # pylint: disable=broad-except
                LOG.warning("background enforcement run failed: %s", getattr(err, "code", type(err).__name__))
            with _AUTO_RUN_LOCK:
                if _AUTO_RUN_STATE["again"]:
                    _AUTO_RUN_STATE["again"] = False
                    run_ctx = _fresh_ctx()
                    continue
                _AUTO_RUN_STATE["running"] = False
                return

    with _AUTO_RUN_LOCK:
        if _AUTO_RUN_STATE["running"]:
            _AUTO_RUN_STATE["again"] = True
            out["started"] = True
            return out
        _AUTO_RUN_STATE["running"] = True
    try:
        threading.Thread(target=contextvars.copy_context().run, args=(worker,), name="caps-auto-enforce",
                         daemon=True).start()
    except RuntimeError:
        with _AUTO_RUN_LOCK:
            _AUTO_RUN_STATE["running"] = False
        out["error"] = "internal"
        return out
    out["started"] = True
    return out


def _auto_mode(ctx, internal=None):
    mode = (internal or {}).get("mode") or ctx.settings["governance"]["antigravity"].get("enforcement_mode")
    return (mode or "manual") == "auto"


def enforce(ctx):
    """POST .../enforce in Caps mode: an administrator's Run now (or dry run). A Cloud Scheduler call (OIDC token) is
    refused with 410: scheduled enforcement runs in the Caps API."""
    if getattr(ctx.identity, "auth_mode", "") == "scheduler":
        raise ApiError("gone", GONE_SCHEDULED)
    dry = ctx.body.get("dryRun", False)
    if not isinstance(dry, bool):
        raise ApiError("bad_request", "Field 'dryRun' must be true or false.")
    return run_now(ctx, dry_run=dry, trigger="admin")


def after_policy_change(ctx, keys):
    """governance.after_policy_change in Caps mode (the policy was synced to the Caps API already)."""
    if not (set(keys or ()) & governance.POLICY_KEYS):
        return None
    ag = ctx.settings["governance"]["antigravity"]
    if (ag.get("enforcement_mode") or "manual") != "auto" or not ctx.settings["modules"].get("antigravity", False):
        return None
    return request_enforcement(ctx, trigger="admin")


# ---------------------------------------------------------------------------------------------------------------
# Exception rules
# ---------------------------------------------------------------------------------------------------------------

def _clean_user_project_caps(raw):
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ApiError("bad_request", "Field 'projectCaps' must be an object mapping project IDs to cap objects.")
    from .. import config as _cfg
    out = {}
    for pid, vals in raw.items():
        if not isinstance(pid, str) or not _cfg.valid_project(pid.strip()):
            raise ApiError("bad_request", "Invalid project ID in 'projectCaps': %s" % str(pid)[:64])
        if not isinstance(vals, dict):
            raise ApiError("bad_request", "Each entry in 'projectCaps' must be an object.")
        tcap = governance._optional_cap(vals, "tokenCap" if "tokenCap" in vals else "token_cap", True, 10 ** 12)
        rcap = governance._optional_cap(vals, "requestCap" if "requestCap" in vals else "request_cap", True, 10 ** 9)
        ccap = governance._optional_cap(vals, "costCap" if "costCap" in vals else "cost_cap", False, 1e9)
        entry = {}
        if ccap is not None:
            entry["cost_cap"] = ccap
        if tcap is not None:
            entry["token_cap"] = tcap
        if rcap is not None:
            entry["request_cap"] = rcap
        entry.update(caps_rules.clean_cap(vals))
        if set(entry) - {"on_limit"}:
            out[pid.strip()] = entry
    return out or None


def _rule_body(kind, until, note, caps=None, cap_scope=None, project_caps=None, projects=None):
    body = {"type": kind, "note": note or ""}
    if until is not None:
        body["until"] = until
    if cap_scope in ("total", "per_project"):
        body["scope"] = cap_scope
    if kind == "limit":
        for ours, theirs in (("tokenCap", "token_cap"), ("requestCap", "request_cap"), ("costCap", "cost_cap")):
            if (caps or {}).get(ours) is not None:
                body[theirs] = caps[ours]
        if project_caps:
            body["project_caps"] = project_caps
    elif kind == "block" and projects:
        body["projects"] = list(projects)
    return body


def _caps_target(ctx):
    """(person key, None) for body.email, or (None, uid) for body.uid. Unlike governance._target_email (the retired
    local path), a workforce identity principal (principal://.../subject/...) is accepted as well: the Caps API keys
    people by e-mail or workforce principal, and the pages send that key as `email`. A service account is accepted too
    (the caller checks that the Caps API supports it and that it is not protected); other principals are refused."""
    raw = ctx.body.get("email")
    if raw is not None:
        key = identity.person_key(raw) if isinstance(raw, str) else None
        if key is None and is_service_account(raw):
            key = identity.parse(raw).key
            if not config.EMAIL_RE.match(key):
                key = None
        if not key:
            raise ApiError("bad_request", "Field 'email' must be the email address of a user.")
        return key, None
    uid = ctx.body.get("uid")
    if not isinstance(uid, str) or len(uid) != 16 or any(c not in "0123456789abcdef" for c in uid):
        raise ApiError("bad_request", "Field 'email' or 'uid' is required.")
    return None, uid


UNKNOWN_PRINCIPAL_MESSAGE = ("No usage, license, IAM access or organization membership was found for %s. Check the "
                             "spelling: IAM cannot deny an account that does not exist, so the block would not "
                             "take effect. Confirm to save the rule anyway.")


def principal_known(ctx, email, row=None):
    """Whether `email` is a person the workspace knows (QA WS4-06): usage or a rule in its Caps row, a Gemini
    Enterprise license, an IAM access binding on a workspace project, or an organization unit membership. True or
    False; None when nothing could be checked (no discovery source was readable), so the caller does not refuse."""
    r = row if isinstance(row, dict) else {}
    usage = r.get("usage") if isinstance(r.get("usage"), dict) else {}
    if any(isinstance(usage.get(k), (int, float)) and usage.get(k) > 0
           for k in ("requests", "total_tokens", "estimated_cost")) or usage.get("last_active"):
        return True
    if r.get("rule") or r.get("block") or str(r.get("status") or "").lower() in ("blocked", "suspended", "over_cap"):
        return True
    try:
        elig = eligible_users(ctx)
    except Exception:  # pylint: disable=broad-except  (discovery is best effort: never block the save on it)
        LOG.debug("principal check skipped: eligible users unavailable")
        return None
    if not isinstance(elig, dict):
        return None
    if email in (elig.get("people") or {}) or email in (elig.get("orgUnits") or {}):
        return True
    checked = elig.get("sourcesChecked") or {}
    return False if (checked.get("license") or checked.get("iam")) else None


def _refuse_lockout(ctx, email):
    """A block or disallow never targets the signed-in administrator, or a dashboard administrator listed by e-mail
    (domain wildcards such as *@example.com are not counted, or nobody in the domain could be blocked): 409."""
    me = str(getattr(getattr(ctx, "identity", None), "email", "") or "").strip().lower()
    if me and email == me:
        raise ApiError("conflict", "You cannot block your own account.")
    admins = ((getattr(ctx, "settings", None) or {}).get("security") or {}).get("admins") or []
    if email in {str(a).strip().lower() for a in admins if isinstance(a, str) and "*" not in a}:
        raise ApiError("conflict", "This user is a dashboard administrator. Remove administrator privileges in "
                                   "Settings > Access control first.")


def _rule_until(body, kind):
    """The explicit end of an allow or limit rule (body.until, an RFC 3339 time in the future), or None."""
    raw = body.get("until")
    if raw is None or raw == "" or kind == "block":
        return None
    at = parse_rfc3339(raw) if isinstance(raw, str) and len(raw) <= 64 else None
    if at is None or at <= governance.utcnow():
        raise ApiError("bad_request", "Field 'until' must be a time in the future.")
    return iso(at)


def exception_save(ctx):
    """POST .../exceptions in Caps mode (see the module docstring for the mapping)."""
    from .. import config as _cfg
    body = ctx.body
    kind = body.get("type")
    if kind not in governance.EXCEPTION_TYPES:
        raise ApiError("bad_request", "Field 'type' must be 'allow', 'block' or 'limit'.")
    scope = body.get("scope") or "permanent"
    if scope not in ("period", "permanent"):
        raise ApiError("bad_request", "Field 'scope' must be 'period' or 'permanent'.")
    if kind == "block":
        scope = "permanent"
    note = governance._note(body.get("note"))
    cap_scope = body.get("capScope")
    if cap_scope is not None and cap_scope != "":
        cap_scope = str(cap_scope).strip().lower()
        if cap_scope not in ("total", "per_project"):
            raise ApiError("bad_request", "Field 'capScope' must be 'total' or 'per_project'.")
    else:
        cap_scope = None
    project_caps = _clean_user_project_caps(body.get("projectCaps")) if kind == "limit" else None
    block_projects = None
    if kind == "block" and body.get("projects") is not None:
        if not isinstance(body.get("projects"), list):
            raise ApiError("bad_request", "Field 'projects' must be a list of project IDs.")
        block_projects = []
        for item in body["projects"]:
            p = str(item or "").strip()
            if not p:
                continue
            if not _cfg.valid_project(p):
                raise ApiError("bad_request", "Invalid project ID '%s'." % p[:64])
            if p not in block_projects:
                block_projects.append(p)
        block_projects = block_projects or None
    caps = {}
    if kind == "limit":
        caps = {"tokenCap": governance._optional_cap(body, "tokenCap", True, 10 ** 12),
                "requestCap": governance._optional_cap(body, "requestCap", True, 10 ** 9),
                "costCap": governance._optional_cap(body, "costCap", False, 1e9),
                "paidBudget": governance._optional_cap(body, "paidBudget", False, 1e9),
                "creditMonth": governance._optional_cap(body, "creditMonth", False, 1e6)}
    fine = caps_rules.clean(body) if kind == "limit" else {}
    if kind == "limit" and all(v is None for v in caps.values()) and not project_caps and not fine.get("service_caps"):
        raise ApiError("bad_request", "Set at least one individual cap.")
    until_day = _rule_until(body, kind)
    email, uid = _caps_target(ctx)
    caps_rules.require_support(ctx, body)
    if is_service_account(email):
        caps_identity.require_account_controls(ctx)
    if email and kind == "block":
        _refuse_lockout(ctx, email)
    if email:
        # Regular read (this process's cached copies dropped first, the Caps API drops its own on every write): a
        # fresh=true recompute re-reads every deny policy live and exhausted the IAM read quota.
        single = _require_single_user_state(ctx, email, fresh=False)
        previous = single["state"]
        until = _until_text(single["periodEnd"]) if scope == "period" else None
        auto_mode = single["mode"] == "auto"
        stored_rule = (single.get("row") or {}).get("rule")
        check_row = single.get("row")
    else:
        payload, internal = _require_status(ctx)
        user = _find_user(payload, internal, uid=uid)
        if user is None:
            raise ApiError("not_found", "User not found.")
        email = user["email"]
        if kind == "block":
            _refuse_lockout(ctx, email)
        previous = _state_of(payload, internal, email)
        until = _until_text(_period_end(ctx, internal)) if scope == "period" else None
        auto_mode = _auto_mode(ctx, internal)
        stored_rule = ((internal.get("capsRows") or {}).get(email) or {}).get("rule")
        check_row = (internal.get("capsRows") or {}).get(email)
    account = is_service_account(email)
    if account:
        if caps.get("paidBudget") is not None or caps.get("creditMonth") is not None:
            raise ApiError("bad_request",
                           "Credit and paid budgets belong to a licensed person, not to a service account.")
        if uid:
            check_row = (internal.get("capsServiceRows") or {}).get(email)
            stored_rule = (check_row or {}).get("rule")
            caps_identity.require_account_controls(ctx)
        caps_identity.refuse_protected(ctx, email, check_row)
    until = until_day or until
    # Merge with the stored rule (QA WS4-01): a PUT replaces the whole Caps rule, so fields this request does not
    # mention keep their stored values instead of being dropped (the paid-budget quick edit, for example, sends no
    # scope or per-project caps). Present keys, even null or [], are the new values.
    stored_rule = caps_rules.decoded(stored_rule) or {}
    if kind == "block" and not stored_rule and body.get("confirmUnknown") is not True:
        if principal_known(ctx, email, check_row) is False:
            raise ApiError("unknown_principal", UNKNOWN_PRINCIPAL_MESSAGE % email)
    same_type = stored_rule.get("type") == kind
    if "note" not in body and stored_rule.get("note"):
        note = governance._note(stored_rule.get("note"))
    if same_type and kind == "limit":
        if "capScope" not in body and stored_rule.get("scope") in ("total", "per_project"):
            cap_scope = stored_rule["scope"]
        if "projectCaps" not in body and isinstance(stored_rule.get("project_caps"), dict):
            project_caps = _clean_user_project_caps(stored_rule["project_caps"])
        for ours, theirs in (("tokenCap", "token_cap"), ("requestCap", "request_cap"), ("costCap", "cost_cap")):
            if ours not in body and caps.get(ours) is None and stored_rule.get(theirs) is not None:
                caps[ours] = stored_rule[theirs]
    if same_type and kind == "block" and "projects" not in body and isinstance(stored_rule.get("projects"), list):
        block_projects = [str(p) for p in stored_rule["projects"] if p] or None
    fine = caps_rules.carry_over(fine, stored_rule, same_type and kind == "limit")
    stored_services = [s for s in (stored_rule.get("services") or []) if isinstance(s, str)] \
        if "services" not in body else None

    def rule_put(rule):
        if stored_services:
            rule["services"] = list(stored_services)
        if rule["type"] == "limit":
            rule.update(fine)
            if account:   # never blocks unless the administrator chose it
                rule.setdefault("on_limit", "notify")
        return rule
    item = governance._exception_item(ctx, email, kind, None, note, caps)
    item["until"] = until
    action, new_state = None, previous
    enforcement_error = None
    fw = Forwarder(ctx)
    limit_rule = impact = None
    if kind == "limit" and (any(caps.get(k) is not None for k in ("tokenCap", "requestCap", "costCap")) or project_caps
                            or fine.get("service_caps")):
        from . import caps_policy
        limit_rule = rule_put(_rule_body("limit", until, note, caps, cap_scope=cap_scope, project_caps=project_caps))
        impact = caps_policy.confirm_change(ctx, "user", email, "PUT", limit_rule, stored_rule)
    try:
        if kind == "block":
            fw.call("PUT", USER_RULE_PATH, email, rule_put(_rule_body("block", None, note, projects=block_projects)))
            block_payload = {"reason": note or "Disallowed by an administrator."}
            if block_projects:
                block_payload["projects"] = block_projects
            blk_res = fw.call("POST", BLOCK_PATH, email, block_payload)
            enf = (blk_res or {}).get("enforcement") if isinstance(blk_res, dict) else None
            if isinstance(enf, dict) and email in {identity.person_key(p) or p for p in
                                                   (enf.get("unresolvable_principals") or ()) if isinstance(p, str)}:
                enforcement_error = {"code": "principal_not_found", "at": iso(governance.utcnow())}
            if previous in (EA, CAPPED):
                action, new_state = "disallow", BLOCKED
        elif kind == "allow":
            fw.call("PUT", USER_RULE_PATH, email, rule_put(_rule_body("allow", until, note)))
            if previous in (CAPPED, BLOCKED):
                fw.call("POST", UNBLOCK_PATH, email, {"reason": note or "Allowed by an administrator."})
                action, new_state = ("restore" if previous == CAPPED else "allow"), EA
        elif limit_rule is not None:
            fw.call("PUT", USER_RULE_PATH, email, limit_rule)
    except CapsApiError as err:
        raise fw.fail("exception_save", email, err, {"type": kind})
    _mirror_put(ctx, item, required=kind == "limit" and (caps.get("paidBudget") is not None or
                                                         caps.get("creditMonth") is not None))
    after_write(ctx)
    run = request_enforcement(ctx) if (action is None and kind == "limit" and auto_mode) else None
    audit_logged = fw.audit("exception_save", {
        "result": "success", "target": email, "type": kind, "scope": scope, "until": until, "caps": caps or None,
        "iamAction": action, "previousState": previous, "newState": new_state, "run": (run or {}).get("via"),
        **({"impact": impact} if impact else {})})
    enforcement = _change_result(uid_for(email), email) if action else None
    return {"exception": dict(governance.public_exception(item), email=email, uid=uid_for(email), state=new_state),
            "change": {"action": action, "previousState": previous, "newState": new_state} if action else None,
            "enforcement": enforcement, "enforcementError": enforcement_error, "run": run,
            "auditLogged": audit_logged}


def exception_delete(ctx):
    """POST .../exceptions/delete in Caps mode. A block rule is lifted with .../unblock (which also removes the Caps
    block rule); with restoreAccess false the permanent block becomes a block until the period end. An allow or limit
    rule is removed with DELETE /v1/caps/users/{email}."""
    email, uid = _caps_target(ctx)
    if not email:
        # A uid (as the review queue and older pages send it) is resolved through the status.
        payload, internal = _require_status(ctx)
        user = _find_user(payload, internal, uid=uid)
        if user is None:
            raise ApiError("not_found", "User not found.")
        email = user["email"]
    restore_access = ctx.body.get("restoreAccess", True)
    if not isinstance(restore_access, bool):
        raise ApiError("bad_request", "Field 'restoreAccess' must be true or false.")
    # Regular read first (fast); a fresh read only when it shows no rule, before answering 404.
    single = _require_single_user_state(ctx, email, fresh=False)
    current = exception_of(email, single["row"], _mirror(ctx, single["now"]))
    if current is None:
        single = _require_single_user_state(ctx, email, fresh=True)
        current = exception_of(email, single["row"], _mirror(ctx, single["now"]))
    now = single["now"]
    cap_row = single["row"]
    if current is None:
        raise ApiError("not_found", "No exception rule exists for this user.")
    previous = single["state"]
    change = None
    fw = Forwarder(ctx)
    caps_rule = isinstance((cap_row or {}).get("rule"), dict)
    if caps_rule and current["type"] != "block":
        from . import caps_policy
        caps_policy.confirm_change(ctx, "user", email, "DELETE")
    try:
        if current["type"] == "block" and restore_access:
            fw.call("POST", UNBLOCK_PATH, email, {"reason": "Block rule removed by an administrator."})
            if previous in (BLOCKED, CAPPED):
                change = {"action": "allow", "previousState": previous, "newState": EA}
        elif current["type"] == "block":
            until = _until_text(single["periodEnd"])
            if caps_rule:
                fw.call("DELETE", USER_RULE_PATH, email, ok_statuses=(404,))
            fw.call("POST", BLOCK_PATH, email, {"until": until, "reason": "Block rule removed; blocked until the "
                                                                         "period ends."})
        elif caps_rule:
            fw.call("DELETE", USER_RULE_PATH, email, ok_statuses=(404,))
    except CapsApiError as err:
        raise fw.fail("exception_delete", email, err, {"type": current["type"]})
    _mirror_remove(ctx, email)
    after_write(ctx)
    run = request_enforcement(ctx) if (current["type"] in ("allow", "limit") and single["mode"] == "auto") else None
    audit_logged = fw.audit("exception_delete", {"result": "success", "target": email, "type": current["type"],
                                                 "iamAction": change["action"] if change else None,
                                                 "run": (run or {}).get("via")})
    enforcement = _change_result(uid_for(email), email) if change else None
    return {"email": email, "removed": True, "change": change, "enforcement": enforcement, "run": run,
            "auditLogged": audit_logged}


# ---------------------------------------------------------------------------------------------------------------
# Drawer allow / disallow and review decisions (D3)
# ---------------------------------------------------------------------------------------------------------------

def user_action(ctx):
    uid = ctx.body.get("uid")
    action = ctx.body.get("action")
    if action not in ("allow", "disallow"):
        raise ApiError("bad_request", "Field 'action' must be 'allow' or 'disallow'.")
    if not isinstance(uid, str) or len(uid) != 16 or any(c not in "0123456789abcdef" for c in uid):
        raise ApiError("bad_request", "Field 'uid' is invalid.")
    raw_email = ctx.body.get("email")
    hint_email = None
    if isinstance(raw_email, str) and raw_email.strip():
        cand = raw_email.strip().lower()
        if (identity.is_person_key(cand) or is_service_account(cand)) and uid_for(cand) == uid:
            hint_email = cand
    if hint_email:
        single = _require_single_user_state(ctx, hint_email, fresh=False)
        try:
            governance.check_transition(single["state"], action)
        except ValueError:
            # The regular read may predate a change made elsewhere: confirm with a fresh read before refusing.
            single = _require_single_user_state(ctx, hint_email, fresh=True)
        if single["backend"] == "notify_only":
            raise ApiError("conflict", governance.NOTIFY_ONLY_REFUSED)
        email, state, row = hint_email, single["state"], single["row"]
        period_end = single["periodEnd"]
    else:
        payload, internal = _require_status(ctx, fresh=False)
        user = _find_user(payload, internal, uid=uid)
        stale_doubt = user is None
        if user is not None:
            try:
                governance.check_transition(user["state"], action)
            except ValueError:
                stale_doubt = True
        if stale_doubt:
            # Confirm with a fresh read before refusing (the regular read may predate a change made elsewhere).
            payload, internal = _require_status(ctx, fresh=True)
            user = _find_user(payload, internal, uid=uid)
        if internal["backend"] == "notify_only":
            raise ApiError("conflict", governance.NOTIFY_ONLY_REFUSED)
        if user is None:
            raise ApiError("not_found", "User not found.")
        email, state = user["email"], user["state"]
        row = (internal.get("capsServiceRows") or {}).get(email)
        period_end = _period_end(ctx, internal)
    try:
        governance.check_transition(state, action)
    except ValueError:
        if action == "allow":
            raise ApiError("conflict", "The user already has access.")
        raise ApiError("conflict", "The user does not currently have access that can be disallowed.")
    if action == "disallow":
        _refuse_lockout(ctx, email)
        if is_service_account(email):
            caps_identity.require_account_controls(ctx)
            caps_identity.refuse_protected(ctx, email, row)
    new_state = governance.TARGET_STATE[action]
    fw = Forwarder(ctx)
    exception = None
    try:
        if action == "disallow":
            note = "Disallowed by an administrator."
            fw.call("PUT", USER_RULE_PATH, email, _rule_body("block", None, note))
            fw.call("POST", BLOCK_PATH, email, {"reason": note})
            exception = governance._exception_item(ctx, email, "block", None, note)
        elif state == CAPPED:
            until = _until_text(period_end)
            note = "Restored early by an administrator."
            fw.call("PUT", USER_RULE_PATH, email, _rule_body("allow", until, note))
            fw.call("POST", UNBLOCK_PATH, email, {"reason": note})
            exception = governance._exception_item(ctx, email, "allow", None, note)
            exception["until"] = until
        else:
            fw.call("POST", UNBLOCK_PATH, email, {"reason": "Allowed by an administrator."})
    except CapsApiError as err:
        raise fw.fail(action, email, err, {"uid": uid})
    if exception is not None:
        _mirror_put(ctx, exception)
    elif action == "allow":
        _mirror_remove(ctx, email, "block")
    if action == "allow" and getattr(ctx.app, "settings", None) is not None and \
            hasattr(ctx.app.settings, "is_blocked") and ctx.app.settings.is_blocked(email):
        try:
            ctx.app.settings.mutate_auth(lambda auth: (auth.get("blocked") or {}).pop(email, None), ctx.identity.email)
        except ApiError:
            pass
    after_write(ctx)
    audit_logged = fw.audit(action, {"result": "success", "target": email, "previousState": state,
                                     "newState": new_state, "uid": uid})
    return {"uid": uid, "email": email, "action": action, "previousState": state, "newState": new_state,
            "auditLogged": audit_logged, "exception": governance.public_exception(exception),
            "enforcement": _change_result(uid, email)}


def review(ctx):
    """POST .../review in Caps mode (D3): the review queue stays in the control plane. suspend: an over-cap person with
    access is blocked until their reset (POST .../block {until}); allow: an allow rule until the period end, and a
    suspended person is restored (.../unblock). Up to 100 people; one Caps call per decision, all in one audit entry."""
    decision = ctx.body.get("decision")
    if decision not in ("suspend", "allow"):
        raise ApiError("bad_request", "Field 'decision' must be 'suspend' or 'allow'.")
    uids = governance._uids(ctx.body.get("uids"))
    note = governance._note(ctx.body.get("note"))
    payload, internal = _require_status(ctx, mode="manual")
    backend = internal["backend"]
    users = {u["uid"]: u for u in payload["users"] or []}
    period_end = _until_text(_period_end(ctx, internal))
    fw = Forwarder(ctx)
    results, mirrored, stopped = [], [], None
    try:
        for uid in uids:
            user = users.get(uid)
            if user is None:
                results.append({"uid": uid, "email": None, "status": "skipped", "message": "User not found."})
                continue
            email = user["email"]
            skip = None
            if decision == "suspend":
                if backend == "notify_only":
                    skip = governance.NOTIFY_ONLY_REFUSED
                elif user["state"] != EA:
                    skip = "The user has no access that can be suspended."
                elif user["overCap"] is not True:
                    skip = "The user is not over the cap."
                elif (user["exception"] or {}).get("type") == "allow":
                    skip = "An allow exception applies to this user."
                else:
                    try:
                        _refuse_lockout(ctx, email)
                    except ApiError as err:
                        skip = err.message
            elif user["state"] not in (EA, CAPPED):
                skip = "The user cannot be allowed in its current state."
            if skip:
                results.append({"uid": uid, "email": email, "status": "skipped", "message": skip})
                continue
            if stopped is not None:
                results.append({"uid": uid, "email": email, "status": "failed", "message": stopped})
                continue
            try:
                if decision == "suspend":
                    until = user.get("resetAt") or _until_text(internal["nextReset"]) or period_end
                    fw.call("POST", BLOCK_PATH, email, {"until": until, "reason": note or "Suspension approved in the "
                                                                                          "review queue."})
                    results.append({"uid": uid, "email": email, "status": "applied",
                                    "message": "Suspended until the period reset."})
                else:
                    text = note or "Allowed for the rest of the period by an administrator."
                    fw.call("PUT", USER_RULE_PATH, email, _rule_body("allow", period_end, text))
                    item = governance._exception_item(ctx, email, "allow", None, text)
                    item["until"] = period_end
                    mirrored.append(item)
                    if user["state"] == CAPPED:
                        fw.call("POST", UNBLOCK_PATH, email, {"reason": text})
                        results.append({"uid": uid, "email": email, "status": "applied",
                                        "message": "Restored for the rest of the period."})
                    else:
                        results.append({"uid": uid, "email": email, "status": "applied",
                                        "message": "Allowed for the rest of the period."})
            except CapsApiError as err:
                if err.unavailable and not any(r["status"] == "applied" for r in results):
                    while mirrored:
                        _mirror_put(ctx, mirrored.pop(0))
                    raise fw.fail("review_%s" % decision, "%d users" % len(uids), err)
                if err.code == "caps_api_timeout" or err.status == 504:
                    stopped = "Not sent: an earlier request timed out, so remaining items were stopped."
                    results.append({"uid": uid, "email": email, "status": "unknown", "resultUnknown": True,
                                    "message": caps_client.UNKNOWN_RESULT})
                    continue
                message = "The Caps API refused the change: %s" % err.message
                if err.unavailable:
                    stopped = "Not applied: the Caps API became unavailable."
                    message = stopped
                results.append({"uid": uid, "email": email, "status": "failed", "message": message})
    finally:
        while mirrored:
            _mirror_put(ctx, mirrored.pop(0))
    done = [r for r in results if r["status"] == "applied"]
    if fw.calls:
        after_write(ctx)
    audit_logged = fw.audit("review_%s" % decision, {
        "result": "success" if len(done) == len(results) else ("partial" if done else "failed"),
        "target": "%d users" % len(results), "backend": backend,
        "changes": [{"email": r["email"], "status": r["status"]} for r in results]})
    return {"decision": decision, "results": results, "auditLogged": audit_logged, "via": SOURCE}


# ---------------------------------------------------------------------------------------------------------------
# Enforcement status and audit log
# ---------------------------------------------------------------------------------------------------------------

def _opt_nonneg_int(val):
    if val is None or isinstance(val, bool):
        return None
    try:
        n = int(val)
    except (TypeError, ValueError):
        return None
    return n if n >= 0 else None


def _capacity_attachment_mode(raw: dict, hint: str | None = None) -> str | None:
    per = raw.get("capacity_per_attachment")
    if isinstance(per, dict) and per:
        keys = [k for k in per if isinstance(k, str)]
        if any("/organizations/" in k for k in keys):
            return "organization"
        if any("/folders/" in k for k in keys):
            return "folder"
        if any("/projects/" in k for k in keys):
            return "projects"
    h = str(hint or "").strip().lower()
    if h in ("organization", "folder", "projects", "auto", "scope"):
        return h
    return None


def _capacity_view(raw, *, attachment_hint: str | None = None) -> dict | None:
    """Caps API `enforcement_capacity` (v1.8.0+): people deniable at once, byte budget, overflow readiness."""
    if not isinstance(raw, dict):
        return None
    out = {
        "per_resource_principal_limit": _opt_nonneg_int(raw.get("per_resource_principal_limit")),
        "per_resource_bytes_limit": _opt_nonneg_int(raw.get("per_resource_bytes_limit")),
        "effective_resource_bytes": _opt_nonneg_int(raw.get("effective_resource_bytes")),
        "reserve": _opt_nonneg_int(raw.get("reserve")),
        "min_capacity": _opt_nonneg_int(raw.get("min_capacity")),
        "overflow_enabled": bool(raw.get("overflow_enabled")),
        "overflow_tag_key": raw.get("overflow_tag_key") if isinstance(raw.get("overflow_tag_key"), str) else None,
        "overflow_hosts": [h for h in raw.get("overflow_hosts") or [] if isinstance(h, str)][:50],
        "shard_principals": _opt_nonneg_int(raw.get("shard_principals")),
        "attachment_mode": _capacity_attachment_mode(raw, attachment_hint),
    }
    sharded = raw.get("sharded_attachments")
    out["sharded_attachments"] = ({k: to_int(v) for k, v in sharded.items() if isinstance(k, str)}
                                  if isinstance(sharded, dict) else {})
    return out


def enforcement_status(ctx):
    """GET .../enforcement in Caps mode: the Caps policy (backend, services, surge guard) and the project caps; deny
    policy counts and the job execution are not exposed by the Caps API (null). leftover lists the deny policy the
    control plane wrote before (it must be emptied and deleted, scripts/acp_freeze_enforcement.sh); markers the marker
    roles of the allow-policy swap still being released (D2)."""
    from . import caps_budgets
    settings = ctx.settings
    ag = settings["governance"]["antigravity"]
    gstate = governance.governance_state(ctx)
    try:
        p = caps_policy(ctx)
    except CapsApiError as err:
        _warn(ctx, POLICY_PATH, err)
        p = {}
    health = caps_api_status(ctx, probe=True, probe_usage_tz=False)
    health_attachment = health.get("denyAttachment") if isinstance(health, dict) else None
    cap_view = _capacity_view(p.get("enforcement_capacity"), attachment_hint=health_attachment)
    derived_attachment = (
        (cap_view or {}).get("attachment_mode")
        or health_attachment
        or ag.get("deny_attachment")
        or "projects"
    )
    services = list(p.get("default_block_services") or [])
    cap_scope = p.get("cap_scope") if p.get("cap_scope") in ("total", "per_project") else (
        ag.get("cap_scope") if ag.get("cap_scope") in ("total", "per_project") else "total"
    )
    health_policy_id = health.get("denyPolicyId") if isinstance(health, dict) else None
    out = {"backend": p.get("enforcement_backend") or None, "attachment": derived_attachment,
           "policyId": health_policy_id or "gcp-ai-caps-managed", "permissions": [], "geApp": "gemini_enterprise" in services,
           "agentPlatform": "gemini_platform" in services, "services": services,
           "meteredSurfaces": list(p.get("metered_surfaces") or []),
           "capScope": cap_scope, "projectCoverage": None,
           "surgeGuard": {"min": _pick_num(int, p.get("surge_guard_min"), default=10),
                          "ratio": _pick_num(float, p.get("surge_guard_ratio"), default=0.5)},
           "job": {"configured": None, "job": None, "error": None, "latest": None},
           "realtime": {"configured": None, "lastEventAt": None, "lastTriggerAt": None, "lastTriggerVia": None,
                        "triggers": 0},
           "deny": None, "leftover": None, "spendCaps": None, "source": SOURCE,
           "capacity": cap_view, "externalDenyChanges": None}
    try:
        runs = _require_client(ctx).get(AUDIT_PATH, {"action": "caps.enforce", "limit": RUNS_READ})
        out["externalDenyChanges"] = external_deny_changes(runs.data)
    except CapsApiError as err:
        _warn(ctx, AUDIT_PATH, err)
    try:
        out["projectCoverage"] = project_coverage(ctx, policy=p)
    except (ApiError, CapsApiError) as err:
        LOG.warning("project coverage check unavailable: %s", getattr(err, "code", "error"))
    record = gstate.get("deny") or {}
    recorded = [ap for ap in record.get("attachments") or [] if isinstance(ap, str)]
    if recorded:
        policy_id = record.get("policyId") or ag.get("deny_policy_id") or LEGACY_DENY_POLICY_ID
        check = legacy_deny_leftover(ctx, recorded, policy_id)
        if check["found"] or check["unknown"]:
            out["leftover"] = {"attachments": check["found"] + check["unknown"], "policyId": policy_id,
                               "found": check["found"], "unverified": check["unknown"]}
            if check["found"]:
                ctx.warn(LEGACY_DENY_SOURCE, "partial_data",
                         "The deny policy %s that this control plane wrote before the Caps API took over still exists "
                         "at %d attachment point(s); the people listed there stay denied until it is deleted "
                         "(scripts/acp_freeze_enforcement.sh --delete)." % (policy_id, len(check["found"])))
            else:
                ctx.warn(LEGACY_DENY_SOURCE, "partial_data",
                         "The deny policy %s that this control plane wrote before the Caps API took over could not be "
                         "checked at %d recorded attachment point(s) (no permission to read deny policies or the IAM "
                         "API is unavailable); run scripts/acp_freeze_enforcement.sh to check and remove it."
                         % (policy_id, len(check["unknown"])))
        else:
            clear_legacy_deny_record(ctx, recorded)
    try:
        out["spendCaps"] = caps_budgets.spend_caps_status(ctx)
    except (ApiError, CapsApiError) as err:
        LOG.warning("spend caps status unavailable: %s", getattr(err, "code", "error"))
    markers = gstate.get("markers")
    if markers:
        out["markers"] = {key: markers.get(key) for key in ("at", "holders", "released", "waiting", "manual", "error")}
    return out


LEGACY_DENY_POLICY_ID = "ai-control-plane-caps"
LEGACY_DENY_SOURCE = "api:iam.denypolicies"
LEGACY_DENY_URL = "https://iam.googleapis.com/v2/policies/%s/denypolicies/%s"
LEGACY_DENY_TTL = 600            # seconds between reads of the same attachment points (IAM policy reads are rate limited)
LEGACY_DENY_MAX_READS = 25       # attachment points read per check; the rest count as unverified


def legacy_deny_leftover(ctx, recorded, policy_id):
    """Reads the deny policy of the retired local engine at each recorded attachment point (GET .../denypolicies/ID),
    at most LEGACY_DENY_MAX_READS points and once every LEGACY_DENY_TTL seconds (cached; the IAM policy API allows
    few reads per minute). Returns {"found": [points where it exists], "unknown": [points that could not be read]};
    a point that answers NOT_FOUND has no leftover policy."""
    points = sorted({p for p in recorded if isinstance(p, str)})

    def load():
        batch = points[:LEGACY_DENY_MAX_READS]
        found, unknown = [], []

        def _check_one(point):
            url = LEGACY_DENY_URL % (urllib.parse.quote(point, safe=""), urllib.parse.quote(policy_id, safe=""))
            try:
                ctx.rest("GET", url)
                return "found"
            except GcpError as err:
                if err.kind != "not_found":
                    LOG.info("legacy deny policy read failed kind=%s", err.kind)
                    return "unknown"
                return "absent"

        if len(batch) > 1 and hasattr(ctx, "run"):
            outcomes = ctx.run({pt: (lambda p=pt: _check_one(p)) for pt in batch})
            for point in batch:
                ok, state = outcomes.get(point, (False, "unknown"))
                if ok and state == "found":
                    found.append(point)
                elif not ok or state == "unknown":
                    unknown.append(point)
        else:
            for point in batch:
                state = _check_one(point)
                if state == "found":
                    found.append(point)
                elif state == "unknown":
                    unknown.append(point)
        return {"found": found, "unknown": unknown + points[LEGACY_DENY_MAX_READS:]}
    cache = getattr(getattr(ctx, "app", None), "cache", None)
    if cache is None:
        return load()
    got, _ = cache.get_or_compute(("legacy_deny", policy_id, tuple(points)), LEGACY_DENY_TTL, load,
                                  cacheable=lambda r: not r["unknown"])
    return got


def clear_legacy_deny_record(ctx, recorded):
    """Drops the recorded attachment points of the retired engine's deny policy from the governance state once every
    one of them answered NOT_FOUND (only when the record still lists exactly those points). Never raises."""
    def apply(state):
        rec = state.get("deny") or {}
        if sorted(rec.get("attachments") or []) == sorted(recorded):
            state.pop("deny", None)
    try:
        governance.mutate_state(ctx, apply)
    except ApiError as err:
        LOG.warning("legacy deny record not cleared: %s", err.code)


SPEND_CAP_VIEWER_KEYS = ("enabled", "accountConfigured", "error")
COVERAGE_VIEWER_KEYS = ("capScope", "coveredCount", "uncoveredCount", "unknownCount", "totalProjects", "allCovered")


_LEGACY_POLICY_WARN_RE = re.compile(r"\bThe deny policy \S+ that\b")


def redact_legacy_deny_warning(message):
    """Omits the legacy IAM deny policy identifier from cached warning text returned to viewers/guests."""
    if not isinstance(message, str) or not message:
        return message
    return _LEGACY_POLICY_WARN_RE.sub("A legacy deny policy that", message)


def _mask_sa_email(value):
    if not isinstance(value, str) or "@" not in value:
        return None
    local, _, domain = value.rpartition("@")
    keep = local[:2] if len(local) > 2 else local[:1]
    if domain.lower().endswith(".iam.gserviceaccount.com"):
        return "%s***@***.iam.gserviceaccount.com" % keep
    return "%s***@***" % keep


def _redact_exception(exc):
    if not isinstance(exc, dict):
        return exc
    out = dict(exc)
    if "note" in out:
        out["note"] = None
    if "createdBy" in out:
        out["createdBy"] = None
    if out.get("principalType") == "service_account" and out.get("email"):
        out["email"] = _mask_sa_email(out["email"])
    return out


def status_viewer_view(data):
    """GET .../status for viewers and guests: redacts projectCoverage, serviceAccounts emails/reasons/projects,
    exceptions note/createdBy, groupsSummary googleGroup, iamGroups, reviewQueue, prerequisites.metadataLogging
    locations, and per-user project details without mutating the cached payload."""
    if not isinstance(data, dict):
        return data
    out = dict(data)
    cov = data.get("projectCoverage")
    if isinstance(cov, dict):
        out["projectCoverage"] = dict({key: cov.get(key) for key in COVERAGE_VIEWER_KEYS}, adminOnly=True)
    if isinstance(data.get("serviceAccounts"), list):
        redacted_sas = []
        for sa in data["serviceAccounts"]:
            if not isinstance(sa, dict):
                continue
            item = dict(sa)
            item["email"] = _mask_sa_email(item.get("email"))
            item["protectedReason"] = None
            item["reason"] = None
            item["heldProjects"] = []
            item["projects"] = []
            item["assignedProjects"] = []
            if "exception" in item:
                item["exception"] = _redact_exception(item["exception"])
            redacted_sas.append(item)
        out["serviceAccounts"] = redacted_sas
    if isinstance(data.get("exceptions"), list):
        out["exceptions"] = [_redact_exception(e) for e in data["exceptions"]]
    if isinstance(data.get("groupsSummary"), dict):
        gs = dict(data["groupsSummary"])
        if isinstance(gs.get("items"), list):
            gs["items"] = [
                dict(it, googleGroup=None) if isinstance(it, dict) else it
                for it in gs["items"]
            ]
        out["groupsSummary"] = gs
    if "iamGroups" in data:
        out["iamGroups"] = []
    if "reviewQueue" in data and data["reviewQueue"] is not None:
        out["reviewQueue"] = []
    if isinstance(data.get("prerequisites"), dict):
        prereq = dict(data["prerequisites"])
        ml = prereq.get("metadataLogging")
        if isinstance(ml, dict):
            ml_clean = dict(ml)
            ml_clean["locations"] = []
            ml_clean["enabledLocations"] = []
            ml_clean["missingLocations"] = []
            prereq["metadataLogging"] = ml_clean
        out["prerequisites"] = prereq
    if isinstance(data.get("users"), list):
        redacted_users = []
        for u in data["users"]:
            if not isinstance(u, dict):
                redacted_users.append(u)
                continue
            item = dict(u)
            if "byProject" in item:
                item["byProject"] = []
            if "projects" in item:
                item["projects"] = []
            if "assignedProjects" in item:
                item["assignedProjects"] = []
            if "exception" in item:
                item["exception"] = _redact_exception(item["exception"])
            redacted_users.append(item)
        out["users"] = redacted_users
    return out


def usage_viewer_view(data):
    """GET .../usage for viewers and guests: redacts per-project topology without mutating cache."""
    if not isinstance(data, dict):
        return data
    out = dict(data)
    if "byProject" in out:
        out["byProject"] = []
    if isinstance(data.get("users"), list):
        out["users"] = [
            dict(u, projects=[], byProject=[]) if isinstance(u, dict) else u
            for u in data["users"]
        ]
    return out


def audit_log_viewer_view(data):
    """GET /api/v1/governance/audit-log viewer redaction: strips details (external_deny_changes, people, notes,
    capsCalls) and resource/playground target paths."""
    if not isinstance(data, dict):
        return data
    items = data.get("items")
    if not isinstance(items, list):
        return data
    redacted = []
    for item in items:
        if not isinstance(item, dict):
            continue
        action = str(item.get("action") or "")
        target = item.get("target")
        if ("playground" in action.lower() or
                (isinstance(target, str) and target.startswith(("projects/", "folders/", "organizations/")))):
            target = None
        redacted.append({
            "time": item.get("time"),
            "actor": item.get("actor"),
            "action": item.get("action"),
            "target": target,
            "result": item.get("result"),
            "tool": item.get("tool"),
            "details": {},
        })
    return {"items": redacted}


def enforcement_viewer_view(data):
    """GET .../enforcement for viewers and guests (the route's viewer_view, applied after the cache, which does not
    know the caller): spend caps keep only SPEND_CAP_VIEWER_KEYS, project coverage keeps only summary counts,
    leftover drops attachment paths and policyId, capacity drops resource keys/hosts/tag keys, and policyId is
    hidden. Project/folder/organization IDs are never exposed to viewers or guests."""
    if not isinstance(data, dict):
        return data
    caps = data.get("spendCaps")
    cov = data.get("projectCoverage")
    leftover = data.get("leftover")
    capacity = data.get("capacity")
    outside = data.get("externalDenyChanges")
    changed = False
    out = dict(data)
    if isinstance(outside, dict):
        out["externalDenyChanges"] = dict(outside, attachments=len(outside.get("attachments") or ()))
        changed = True
    if isinstance(caps, dict):
        out["spendCaps"] = dict({key: caps.get(key) for key in SPEND_CAP_VIEWER_KEYS}, adminOnly=True)
        changed = True
    if isinstance(cov, dict):
        out["projectCoverage"] = dict({key: cov.get(key) for key in COVERAGE_VIEWER_KEYS}, adminOnly=True)
        changed = True
    if isinstance(leftover, dict):
        out["leftover"] = {
            "foundCount": len(leftover.get("found") or []),
            "unverifiedCount": len(leftover.get("unverified") or []),
            "policyId": None,
            "adminOnly": True,
        }
        changed = True
    if isinstance(capacity, dict):
        red_cap = dict(capacity)
        sharded = capacity.get("sharded_attachments")
        hosts = capacity.get("overflow_hosts")
        red_cap["sharded_attachments"] = {}
        red_cap["sharded_attachment_count"] = len(sharded) if isinstance(sharded, dict) else 0
        red_cap["overflow_hosts"] = []
        red_cap["overflow_hosts_count"] = len(hosts) if isinstance(hosts, list) else 0
        red_cap["overflow_tag_key"] = None
        out["capacity"] = red_cap
        changed = True
    if "policyId" in out and out["policyId"] is not None:
        out["policyId"] = None
        changed = True
    return out if changed else data


def _caps_audit_rows(data, limit):
    out = []
    for e in (data or {}).get("data") or []:
        if not isinstance(e, dict):
            continue
        details = e.get("details") if isinstance(e.get("details"), dict) else {}
        raw = str(details.get("result") or details.get("status") or "").lower()
        out.append({"time": iso(parse_rfc3339(e.get("timestamp"))) or e.get("timestamp"),
                    "actor": e.get("actor") if isinstance(e.get("actor"), str) else None,
                    "action": e.get("action") if isinstance(e.get("action"), str) else None,
                    "target": e.get("target") if isinstance(e.get("target"), str) else None,
                    "result": governance._RESULT_MAP.get(raw, "success"),
                    "tool": "caps-api", "details": dict(details, id=e.get("id"))})
    return out[:limit]


def audit_log(ctx):
    """GET /api/v1/governance/audit-log in Caps mode: the control plane's own entries (with the administrator as the
    actor and the Caps request ids) merged with the Caps audit trail (GET /v1/audit-logs), newest first."""
    try:
        limit = int(ctx.params.get("limit") or 50)
    except ValueError:
        raise ApiError("bad_request", "Parameter 'limit' must be an integer.")
    limit = max(1, min(limit, 200))
    client = _require_client(ctx)
    res = client.run_parallel({"own": lambda: governance.audit_entries(ctx, limit),
                               "caps": lambda: client.get(AUDIT_PATH, {"limit": limit})})
    items, any_ok = [], False
    ok, value = res["own"]
    label = "logging:%s" % ctx.settings["governance"]["antigravity"]["audit_log_name"]
    if ok:
        any_ok = True
        ctx.add_source(label)
        items.extend(value)
    else:
        ctx.warn_error(label, value, "The governance audit log")
    ok, value = res["caps"]
    if ok:
        any_ok = True
        _note(ctx, AUDIT_PATH, value)
        items.extend(_caps_audit_rows(value.data, limit))
    else:
        _warn(ctx, AUDIT_PATH, value)
    if not any_ok:
        return {"items": None}
    items.sort(key=lambda r: str(r.get("time") or ""), reverse=True)
    return {"items": items[:limit]}


# ---------------------------------------------------------------------------------------------------------------
# Policy sync (POST /api/v1/settings section governance)
# ---------------------------------------------------------------------------------------------------------------

def block_services(ag):
    """The services that count toward caps and are denied when one is reached: Antigravity unless it is turned off,
    plus Gemini Enterprise and Gemini Platform when the deny_ge_app / deny_agent_platform settings are on."""
    out = [] if ag.get("deny_antigravity") is False else ["antigravity"]
    if ag.get("deny_ge_app") is True:
        out.append("gemini_enterprise")
    if ag.get("deny_agent_platform") is True:
        out.append("gemini_platform")
    return out


def policy_body(ag, workspace_tz="UTC"):
    """PUT /v1/caps/policy body for the control plane's governance.antigravity settings (the CapPolicyUpdate fields of
    the Caps OpenAPI document; the change budget and surge guard are not part of it and stay as set in the Caps API).
    Credit caps keep their cost decisions here (D1): the Caps policy then caps tokens and requests per weekly credit
    cycle and has no cost cap."""
    credit = governance.credit_mode(ag)
    body = {"token_cap": to_int(ag.get("token_cap")), "request_cap": to_int(ag.get("request_cap")),
            "cost_cap": 0.0 if credit else float(ag.get("cost_cap") or 0.0),
            "reset_timezone": ag.get("reset_timezone") or workspace_tz,
            "reset_time": ag.get("reset_time") or "00:00",
            "reset_weekday": to_int(ag.get("reset_weekday")),
            "reset_day": max(1, min(31, to_int(ag.get("reset_day")) or 1)),
            "enforcement_mode": ag.get("enforcement_mode") if ag.get("enforcement_mode") in ("auto", "manual")
            else "manual",
            "default_block_services": block_services(ag), "metered_surfaces": block_services(ag)}
    if credit:
        body.update(period="weekly", window="calendar")
    else:
        body.update(period=ag.get("period") or "monthly", window=ag.get("window") or "calendar")
        if body["period"] == "wtu_cycle":
            # Caps reset together with the Gemini Enterprise WTU pool (Caps API v1.6+).
            body.update(window="calendar", wtu_anchor_project=str(ag.get("wtu_anchor_project") or ""),
                        wtu_edition=ag.get("wtu_edition") if ag.get("wtu_edition") in ("auto", "plus", "standard")
                        else "auto")
            wtu_loc = str(ag.get("wtu_location") or "").strip()
            if wtu_loc:
                body["wtu_location"] = wtu_loc
        if body["period"] == "custom":
            # Custom periods need their length and first day. The Caps API accepts both on PUT /v1/caps/policy
            # (services/caps.py update_policy), although the CapPolicyUpdate schema of its OpenAPI document omits them.
            body.update(cycle_days=max(1, min(92, to_int(ag.get("cycle_days")) or 30)),
                        cycle_start=str(ag.get("cycle_start") or ""))
    if ag.get("enforcement_backend") in ("iam_deny", "notify_only"):
        body["enforcement_backend"] = ag["enforcement_backend"]
    if ag.get("cap_scope") in ("total", "per_project"):
        body["cap_scope"] = ag["cap_scope"]
    if ag.get("service_account_caps") in ("explicit_only", "inherit"):
        body["service_account_caps"] = ag["service_account_caps"]
    if ag.get("block_batch_prediction") in ("on", "off"):
        body["block_batch_prediction"] = ag["block_batch_prediction"] == "on"
    if ag.get("group_resolution") in GROUP_RESOLUTIONS:
        body["group_resolution"] = ag["group_resolution"]
    if ag.get("user_warning_thresholds"):
        body["user_warning_thresholds"] = sorted({to_int(v) for v in ag["user_warning_thresholds"]})
    body["exclude_included_quota"] = bool(ag.get("exclude_included_quota", False))
    currency = str(ag.get("currency") or "").strip().upper()
    if len(currency) == 3 and currency.isalpha():
        body["currency"] = currency
    return body


# Policy fields newer than Caps API 1.9.0 -> the capability that names them. An older Caps API answers 200 and ignores
# a field it does not know, so these are never sent to it.
NEWER_POLICY_FIELDS = {"group_resolution": caps_identity.GROUP_RESOLUTION,
                       "user_warning_thresholds": caps_identity.WARNING_THRESHOLDS}


def supported_body(ctx, body):
    """`body` without the policy fields the connected Caps API does not know. Dropping one is only silent when it asks
    for what an older Caps API does anyway (reset of the whole section); any other value is refused."""
    asked = [name for name in NEWER_POLICY_FIELDS if name in body]
    if not asked:
        return body
    feats = caps_identity.features(ctx, fresh=True)
    if not feats["known"]:
        raise ApiError("unavailable", "The Caps API is unavailable, so the change was not applied. Try again later.")
    missing = [name for name in asked if NEWER_POLICY_FIELDS[name] not in feats["capabilities"]]
    if any(body[name] not in ("priority", []) for name in missing):
        raise ApiError("caps_upgrade_required", caps_identity.NEWER_MESSAGE)
    return {name: value for name, value in body.items() if name not in missing}


def overlay_settings(ctx, effective):
    """Caps mode: the cap policy fields of the effective settings (governance.antigravity) are replaced by the Caps
    policy, the source of truth, so the Settings page never shows an older saved value (for example a currency).
    A Caps failure leaves the settings as they are, with a warning on the request."""
    try:
        p = caps_policy(ctx)
    except CapsApiError as err:
        _warn(ctx, POLICY_PATH, err)
        return effective
    if not p:
        return effective
    ag = ((effective.get("governance") or {}).get("antigravity"))
    if not isinstance(ag, dict):
        return effective
    credit = governance.credit_mode(ag)
    for name in ("token_cap", "request_cap", "reset_timezone", "reset_time", "reset_weekday", "reset_day",
                 "cycle_days", "cycle_start", "enforcement_mode", "enforcement_backend", "change_budget_min",
                 "change_budget_ratio", "surge_guard_min", "surge_guard_ratio", "currency", "cap_scope",
                 "exclude_included_quota", "wtu_anchor_project", "wtu_edition", "wtu_location", "service_account_caps",
                 "group_resolution", "user_warning_thresholds"):
        if p.get(name) is not None:
            ag[name] = p[name]
    if isinstance(p.get("block_batch_prediction"), bool):
        ag["block_batch_prediction"] = "on" if p["block_batch_prediction"] else "off"
    if not credit:
        for name in ("cost_cap", "period", "window"):
            if p.get(name) is not None:
                ag[name] = p[name]
    cw_tz = (p.get("current_window") or {}).get("timezone") if isinstance(p.get("current_window"), dict) else None
    if isinstance(cw_tz, str) and cw_tz:
        ag["_caps_window_timezone"] = cw_tz
        if not ag.get("reset_timezone"):
            ag["reset_timezone"] = cw_tz
    services = p.get("default_block_services")
    if isinstance(services, list):
        ag["deny_antigravity"] = "antigravity" in services or not services
        ag["deny_ge_app"] = "gemini_enterprise" in services
        ag["deny_agent_platform"] = "gemini_platform" in services
    return effective


def overlay_services(ctx, ag):
    """Sets the service switches of `ag` to what the Caps API enforces now, so saving one switch never turns another
    one off that was changed elsewhere. Left as they are when the policy cannot be read: the save then fails closed."""
    try:
        services = (_require_client(ctx).get(POLICY_PATH, fresh=True).data or {}).get("default_block_services")
    except CapsApiError:
        return
    if isinstance(services, list) and services:
        ag["deny_antigravity"] = "antigravity" in services
        ag["deny_ge_app"] = "gemini_enterprise" in services
        ag["deny_agent_platform"] = "gemini_platform" in services


def policy_settings(ctx):
    """ctx.settings with the cap policy fields (period, window, reset time zone and day, ...) replaced by the Caps
    policy, the source of truth: a deep copy, ctx.settings is unchanged. Without the Caps API, or when its policy
    cannot be read (a warning is added), the settings as they are."""
    if caps_client.client_for(ctx) is None:
        return ctx.settings
    return overlay_settings(ctx, copy.deepcopy(ctx.settings))


def period_preview(ctx):
    """GET .../period-preview: governance.period_preview with its defaults (period, window, reset time zone, ...) taken
    from the Caps policy when the Caps API is configured, so the preview matches the windows the Caps API enforces.
    Parameters sent by the page (settings being edited) still win. Pure computation otherwise."""
    settings = policy_settings(ctx)
    period = (ctx.params or {}).get("period") or ((settings.get("governance") or {}).get("antigravity") or {}).get(
        "period")
    if period == timeutil.WTU_CYCLE:
        from . import caps_wtu
        return caps_wtu.cycle_preview(ctx, settings)
    view = types.SimpleNamespace(params=ctx.params, settings=settings)
    return governance.period_preview(view)


def check_backend(values):
    """Refuses the allow-policy swap in Caps mode (D2)."""
    if isinstance(values, dict) and values.get("enforcement_backend") == "iam_allow_swap":
        raise ApiError("bad_request", ALLOW_SWAP_REFUSED)


# Settings key -> the Caps policy fields it changes (policy_update).
_POLICY_FIELDS = {
    "token_cap": ("token_cap",), "request_cap": ("request_cap",), "cost_cap": ("cost_cap",),
    "currency": ("currency",), "period": ("period",), "window": ("window",),
    "reset_timezone": ("reset_timezone",), "reset_time": ("reset_time",), "reset_weekday": ("reset_weekday",),
    "reset_day": ("reset_day",), "cycle_days": ("cycle_days",), "cycle_start": ("cycle_start",),
    "enforcement_mode": ("enforcement_mode",), "enforcement_backend": ("enforcement_backend",),
    "cap_scope": ("cap_scope",),
    "exclude_included_quota": ("exclude_included_quota",),
    "wtu_anchor_project": ("wtu_anchor_project",), "wtu_edition": ("wtu_edition",),
    "deny_antigravity": ("default_block_services", "metered_surfaces"),
    "service_account_caps": ("service_account_caps",), "block_batch_prediction": ("block_batch_prediction",),
    "group_resolution": ("group_resolution",), "user_warning_thresholds": ("user_warning_thresholds",),
    "deny_ge_app": ("default_block_services", "metered_surfaces"),
    "deny_agent_platform": ("default_block_services", "metered_surfaces"),
    "cap_model": ("period", "window", "cost_cap"),
    "paid_budget_month": ("cost_cap",), "org_paid_budget_month": ("cost_cap",),
}


def policy_update(ag, keys, workspace_tz="UTC"):
    """The PUT /v1/caps/policy body for a settings save of `keys`: only the Caps fields those keys change (the Caps
    policy is the source of truth, so a save never overwrites fields it did not touch). Empty when none apply."""
    full = policy_body(ag, workspace_tz)
    full.setdefault("user_warning_thresholds", [])   # asked for by its key: back to the default of the Caps API
    fields = set()
    key_set = {str(key) for key in (keys or ())}
    for key in key_set:
        fields.update(_POLICY_FIELDS.get(key, ()))
    if "wtu_location" in key_set and "wtu_location" in full:
        fields.add("wtu_location")
    if governance.credit_mode(ag) and fields & {"period", "window", "cost_cap"}:
        fields.update({"period", "window", "cost_cap"})
    elif full.get("period") == "custom" and fields & {"period", "cycle_days", "cycle_start"}:
        fields.update({"period", "cycle_days", "cycle_start"})
    elif full.get("period") == "wtu_cycle" and fields & {"period", "wtu_anchor_project", "wtu_edition", "wtu_location"}:
        fields.update({"period", "window", "wtu_anchor_project", "wtu_edition"})
        if "wtu_location" in full:
            fields.add("wtu_location")
    return {name: full[name] for name in sorted(fields) if name in full}


SERVICE_KEYS = frozenset(("deny_antigravity", "deny_ge_app", "deny_agent_platform"))


def sync_policy(ctx, ag, workspace_tz, keys=None, token=None):
    """PUT /v1/caps/policy with the fields that the settings save of `keys` changes, from the would-be settings `ag`
    (before they are saved: a refusal leaves both unchanged). Raises ApiError (503 when the Caps API is unavailable).
    A change that can suspend someone needs `token`, the preview the administrator confirmed (caps_policy.authorize).
    If connected to a legacy Caps API (v1.4.12) that returns 400 on `exclude_included_quota`, strips that unsupported
    field and retries cleanly without failing. Returns the Caps policy, or None when no Caps field changes."""
    from . import caps_policy
    body = supported_body(ctx, policy_update(ag, keys, workspace_tz))
    if not body:
        return None
    allowed = caps_policy.authorize(ctx, body, token)
    if allowed["revision"] is not None:
        body["if_policy_revision"] = allowed["revision"]
    fw = Forwarder(ctx)
    stripped_quota_toggle = False
    try:
        data = fw.call("PUT", POLICY_PATH, body=body)
    except CapsApiError as err:
        if err.status == 409 and err.code == "policy_revision_mismatch":
            fw.fail("caps_policy_sync", "global", err, {"keys": sorted(keys or [])[:50]})
            raise ApiError("preview_stale", caps_policy.MESSAGES["preview_stale"])
        msg_l = (err.message or "").lower()
        if err.status == 400 and "exclude_included_quota" in body and (
                "exclude_included_quota" in msg_l or "unknown field" in msg_l or "unexpected field" in msg_l):
            stripped = {k: v for k, v in body.items() if k != "exclude_included_quota"}
            stripped_quota_toggle = True
            ctx.warn(
                caps_usage.source_label(POLICY_PATH),
                "legacy_caps_api",
                "The connected Caps API does not support the exclude_included_quota policy toggle (requires Caps API "
                "v1.5.0+). Other policy changes were applied.",
            )
            if stripped:
                try:
                    data = fw.call("PUT", POLICY_PATH, body=stripped)
                    body = stripped
                except CapsApiError as retry_err:
                    raise fw.fail("caps_policy_sync", "global", retry_err, {"keys": sorted(keys or [])[:50]})
            else:
                data = {}
                body = stripped
        else:
            raise fw.fail("caps_policy_sync", "global", err, {"keys": sorted(keys or [])[:50]})
    audit_payload = {"result": "success", "target": "global", "keys": sorted(keys or [])[:50],
                     "fields": sorted(k for k in body if k != "if_policy_revision")}
    if allowed["audit"]:
        audit_payload["preview"] = allowed["audit"]
    if stripped_quota_toggle:
        audit_payload["strippedUnsupportedFields"] = ["exclude_included_quota"]
    fw.audit("caps_policy_sync", audit_payload)
    after_write(ctx)
    return data


def _caps_timezone_command(service_name, hub_project, hub_region, target_tz, base_url=""):
    """Shell-safe fallback gcloud command to align WORKSPACE_TIMEZONE on older Caps APIs (< 1.7.2).
    Only strictly allowlisted identifiers are interpolated; invalid values fall back to safe defaults/placeholders."""
    svc = service_name if (isinstance(service_name, str) and _CLOUD_RUN_SVC_RE.match(service_name)) \
        else "gcp-ai-usage-caps-api"
    hub = hub_project if (isinstance(hub_project, str) and config.valid_project(hub_project)) else "<CAPS_PROJECT_ID>"
    reg = hub_region if (isinstance(hub_region, str) and config.LOCATION_RE.match(hub_region)) else ""
    if not reg and isinstance(base_url, str):
        m = _RUN_APP_REGION_RE.search(base_url)
        if m and config.LOCATION_RE.match(m.group(1)):
            reg = m.group(1)
    if not reg:
        reg = "<CAPS_REGION>"
    svc_q = shlex.quote(svc)
    enf_q = shlex.quote("%s-enforcer" % svc)
    hub_q = hub if hub.startswith("<") else shlex.quote(hub)
    reg_q = reg if reg.startswith("<") else shlex.quote(reg)
    env_arg = shlex.quote("WORKSPACE_TIMEZONE=%s" % target_tz)
    return (
        "gcloud run services update %s --project %s --region %s --update-env-vars=%s && "
        "gcloud run jobs update %s --project %s --region %s --update-env-vars=%s"
        % (svc_q, hub_q, reg_q, env_arg, enf_q, hub_q, reg_q, env_arg)
    )


def _public_caps_status(ctx, status, admin=True):
    """Formats caps_api_status for /api/v1/bootstrap, /api/v1/health and /api/v1/system/caps-timezone."""
    base_keys = ("configured", "reachable", "version", "timezone", "timezoneMismatch")
    out = {k: status.get(k) for k in base_keys}
    if admin:
        ws_tz = ((getattr(ctx, "settings", None) or {}).get("workspace") or {}).get("timezone")
        out["workspaceTimezone"] = status.get("workspaceTimezone") or ws_tz
        out["hubProject"] = status.get("hubProject")
        out["hubRegion"] = status.get("hubRegion")
        out["serviceName"] = status.get("serviceName")
        if status.get("capabilities"):  # a Caps API before 1.9.0 reports none, and its status keeps the earlier shape
            out["capabilities"] = status["capabilities"]
            out["enforcer"] = status.get("enforcer")
            if status.get("usageSource"):
                out["usageSource"] = status["usageSource"]
            out["batchPredictionBlock"] = status.get("batchPredictionBlock")
            held = getattr(getattr(ctx, "app", None), "_caps_self_protection", None)
            out["selfProtection"] = dict(held["result"]) if isinstance(held, dict) else None
    return out


def sync_caps_timezone(ctx, body=None):
    """POST /api/v1/system/caps-timezone: aligns the Caps API workspace_timezone & reset_timezone with the target
    timezone (default: current ACP workspace.timezone). Returns {synced: True, timezone, capsApi} on Caps API v1.7.2+,
    or {synced: False, reason: "caps_api_env_required", targetTimezone, currentTimezone, command, capsApi} when the
    connected Caps API is an older version (< 1.7.2) that ignores runtime workspace_timezone updates."""
    payload = ctx.body if body is None else body
    if payload is None:
        payload = {}
    if not isinstance(payload, dict):
        raise ApiError("bad_request", "The request body must be a JSON object.")
    raw_tz = payload.get("timezone")
    if raw_tz is None or (isinstance(raw_tz, str) and not raw_tz.strip()):
        target_tz = ((getattr(ctx, "settings", None) or {}).get("workspace") or {}).get("timezone") or "UTC"
    elif isinstance(raw_tz, str):
        target_tz = raw_tz.strip()
    else:
        raise ApiError("bad_request", "Field 'timezone' must be a valid IANA time zone name.")
    if not config.valid_timezone(target_tz):
        raise ApiError("bad_request", "Invalid value for timezone: must be a valid IANA time zone.")

    client = _require_client(ctx)
    prev_status = caps_api_status(ctx, probe=False)
    if not prev_status.get("reachable"):
        prev_status = caps_api_status(ctx, probe=True)
    prev_tz = (prev_status.get("timezone") or getattr(client, "caps_timezone", None)
               or getattr(client, "caps_timezone_hint", None))
    health_confirmed_runtime_tz = bool(getattr(client, "caps_supports_runtime_tz", False))

    policy_rev = payload.get("ifPolicyRevision")
    if isinstance(policy_rev, bool) or not isinstance(policy_rev, (str, int)):
        policy_rev = None
    if policy_rev is None and health_confirmed_runtime_tz:
        try:
            cur_reply = client.get(POLICY_PATH, fresh=True)
            cur_pol = cur_reply.data if isinstance(getattr(cur_reply, "data", None), dict) else {}
            raw_rev = cur_pol.get("policy_revision")
            if isinstance(raw_rev, (str, int)) and not isinstance(raw_rev, bool):
                policy_rev = raw_rev
        except CapsApiError:
            pass

    fw = Forwarder(ctx)
    rejected_ws_tz = False
    policy_resp = {}
    # Only send reset_timezone alongside workspace_timezone when /v1/health already confirmed v1.7.2+ runtime
    # workspace_timezone support. Against older Caps APIs (< 1.7.2), probing with workspace_timezone alone prevents
    # mutating reset_timezone on a failed sync (which would hide the mismatch on cold/restarted ACP instances).
    put_body = (
        {"workspace_timezone": target_tz, "reset_timezone": target_tz}
        if health_confirmed_runtime_tz
        else {"workspace_timezone": target_tz}
    )
    from . import caps_policy as _caps_policy
    auth_body = dict(put_body)
    try:
        allowed = _caps_policy.authorize(ctx, auth_body, token=payload.get("previewToken"))
    except ApiError as err:
        if err.code in ("preview_required", "preview_stale"):
            prev = _caps_policy.preview(ctx, auth_body)
            if prev.get("blockers"):
                b0 = prev["blockers"][0]
                raise ApiError(b0["code"], b0["message"], details={"preview": prev})
            raise ApiError(err.code, err.message, details={"preview": prev})
        raise
    if policy_rev is None and allowed["revision"] is not None:
        policy_rev = allowed["revision"]
    if policy_rev is not None:
        put_body["if_policy_revision"] = policy_rev
    try:
        policy_resp = fw.call("PUT", POLICY_PATH, body=put_body)
    except CapsApiError as err:
        if err.status == 409 and err.code == "policy_revision_mismatch":
            fw.fail("caps_timezone.synced", "global", err, {"targetTimezone": target_tz})
            raise ApiError("conflict", "The Caps API policy changed while syncing the time zone. Reload and try again.",
                           details={"code": "policy_revision_mismatch"})
        msg_l = (err.message or "").lower()
        if err.status == 400 and (not health_confirmed_runtime_tz or "workspace_timezone" in msg_l or "unknown" in msg_l):
            rejected_ws_tz = True
        else:
            raise fw.fail("caps_timezone.synced", "global", err, {"targetTimezone": target_tz})

    pol = policy_resp.get("policy") if isinstance(policy_resp.get("policy"), dict) else policy_resp
    raw_confirmed = pol.get("workspace_timezone") if isinstance(pol, dict) else None
    confirmed_tz = raw_confirmed.strip() if isinstance(raw_confirmed, str) and raw_confirmed.strip() else None

    if confirmed_tz == target_tz and not health_confirmed_runtime_tz:
        # Rare case: Caps API confirmed workspace_timezone on PUT even though /v1/health did not expose it yet.
        follow_body = {"reset_timezone": target_tz}
        new_rev = pol.get("policy_revision") if isinstance(pol, dict) else None
        if isinstance(new_rev, (str, int)) and not isinstance(new_rev, bool):
            follow_body["if_policy_revision"] = new_rev
        try:
            fw.call("PUT", POLICY_PATH, body=follow_body)
        except CapsApiError as err:
            if err.status == 409 and err.code == "policy_revision_mismatch":
                fw.fail("caps_timezone.synced", "global", err, {"targetTimezone": target_tz})
                raise ApiError("conflict", "The Caps API policy changed while syncing the time zone. Reload and try again.",
                               details={"code": "policy_revision_mismatch"})
            LOG.warning("reset_timezone follow-up failed after workspace_timezone sync: %s", err.code)

    if confirmed_tz == target_tz:
        try:
            client.caps_timezone = target_tz
            client.caps_timezone_hint = target_tz
        except AttributeError:  # pragma: no cover
            pass
    elif prev_tz and prev_tz != target_tz:
        # Preserve known pre-write timezone so a legacy Caps API's updated reset_timezone is never misread as
        # workspace_timezone.
        try:
            client.caps_timezone_hint = prev_tz
        except AttributeError:  # pragma: no cover
            pass

    cache = getattr(getattr(ctx, "app", None), "cache", None)
    if cache is not None and hasattr(cache, "delete"):
        cache.delete(("caps_api_health",))
        cache.delete(("health", getattr(ctx, "version", 1)))
    after_write(ctx)

    status = caps_api_status(ctx, probe=True, fresh=True, probe_usage_tz=(confirmed_tz != target_tz))
    aligned = (
        not rejected_ws_tz
        and bool(status.get("reachable"))
        and status.get("timezone") == target_tz
        and (confirmed_tz == target_tz or getattr(client, "caps_timezone", None) == target_tz)
    )

    if aligned:
        fw.audit("caps_timezone.synced", {
            "result": "success",
            "target": "global",
            "previousTimezone": prev_tz,
            "timezone": target_tz,
        })
        return {
            "synced": True,
            "timezone": target_tz,
            "capsApi": _public_caps_status(ctx, status, admin=True),
        }

    current_tz = status.get("timezone") or prev_tz or "UTC"
    if current_tz == target_tz and (rejected_ws_tz or confirmed_tz != target_tz):
        current_tz = prev_tz if (prev_tz and prev_tz != target_tz) else "UTC"
    ws_tz = ((getattr(ctx, "settings", None) or {}).get("workspace") or {}).get("timezone")
    status = dict(status, timezone=current_tz, timezoneMismatch=bool(ws_tz) and current_tz != ws_tz)
    cmd = _caps_timezone_command(
        status.get("serviceName") or prev_status.get("serviceName"),
        status.get("hubProject") or prev_status.get("hubProject"),
        status.get("hubRegion") or prev_status.get("hubRegion"),
        target_tz,
        base_url=getattr(client, "base_url", "") or "",
    )
    return {
        "synced": False,
        "reason": "caps_api_env_required",
        "targetTimezone": target_tz,
        "currentTimezone": current_tz,
        "command": cmd,
        "capsApi": _public_caps_status(ctx, status, admin=True),
    }


# ---------------------------------------------------------------------------------------------------------------
# Users & Access drawer: block / restore all AI access (POST /api/v1/users/access-action)
# ---------------------------------------------------------------------------------------------------------------

ALL_SERVICES = ("antigravity", "gemini_platform", "gemini_enterprise")


def _account_access(ctx, action, email, note, services):
    """block_all / unblock_all for a service account: only the Caps block. It never signs in to this dashboard, so no
    session, sign-in list or IAP access is touched. A protected account cannot be blocked, but an old block of one can
    always be lifted."""
    if action == "block_all":
        caps_identity.require_account_controls(ctx)
        single = _require_single_user_state(ctx, email)
        caps_identity.refuse_protected(ctx, email, single["row"])
        if single["backend"] == "notify_only":
            raise ApiError("conflict", governance.NOTIFY_ONLY_REFUSED)
    chosen = caps_rules.clean_services(services, "services") or list(ALL_SERVICES)
    fw = Forwarder(ctx)
    res = None
    try:
        if action == "block_all":
            fw.call("POST", BLOCK_PATH, email, {"services": chosen,
                                                "reason": note or "Service account blocked by an administrator."})
        else:
            res = fw.call("POST", UNBLOCK_PATH, email,
                          {"reason": note or "Service account unblocked by an administrator."})
    except CapsApiError as err:
        raise fw.fail(action, email, err)
    if action == "block_all":
        _mirror_put(ctx, governance._exception_item(ctx, email, "block", None,
                                                    note or "Service account blocked by an administrator."))
    else:
        _mirror_remove(ctx, email, "block")
    after_write(ctx)
    audited = fw.audit(action, {"result": "success", "target": email, "uid": uid_for(email), "services": chosen,
                                "principalType": "service_account", "dashboardBlocked": False})
    return {"uid": uid_for(email), "email": email, "action": action, "aiBlocked": action == "block_all",
            "principalType": "service_account", "services": chosen, "dashboardBlocked": False,
            # An older cap that would undo the unblock only alerts from now on; a group block is lifted at the group.
            "capOnHold": bool((res or {}).get("rules_waiting_for_confirmation")),
            "groupBlocks": [str(g) for g in (res or {}).get("remaining_group_blocks") or ()],
            "removedRoles": [], "restoredRoles": [], "warnings": [], "auditLogged": audited}


def access_action(ctx, action, uid=None, email=None, note="", services=None):
    """block_all: a Caps block on every AI surface (an IAM deny policy also stops access through groups and inherited
    roles, so project role bindings are no longer removed) plus the control plane's own sign-in block. unblock_all:
    .../unblock plus the sign-in block lifted; roles removed by the earlier local path are given back by it."""
    if action not in ("block_all", "unblock_all"):
        raise ApiError("bad_request", "Field 'action' must be 'block_all' or 'unblock_all'.")
    note = governance._note(note)
    mgr = getattr(ctx.app, "settings", None)
    blocked = mgr.blocked_accounts() if mgr is not None else {}
    target = (email or "").strip().lower() if isinstance(email, str) else ""
    if not target:
        payload, internal = _require_status(ctx)
        user = _find_user(payload, internal, uid=uid)
        if user is None:
            target = next((key for key in blocked if uid_for(key) == uid), "")
        else:
            target = user["email"]
    from .. import config
    if is_service_account(target) and config.EMAIL_RE.match(target):
        return _account_access(ctx, action, target, note, services)
    parsed = identity.parse(target)
    if parsed is None or not parsed.is_person:
        raise ApiError("not_found", "User not found.")
    target = parsed.key
    me = str(getattr(getattr(ctx, "identity", None), "email", "") or "").strip().lower()
    if me and target == me:
        raise ApiError("conflict", "You cannot block your own account.")
    if action == "block_all":
        _refuse_lockout(ctx, target)
    prior = blocked.get(target) or {}
    if action == "unblock_all" and prior.get("removedRoles"):
        # Blocked by the retired local path before the Caps API took over: it gives the removed roles back.
        restored = governance.restore_removed_roles(ctx, target)
    else:
        restored = []
    fw = Forwarder(ctx)
    try:
        if action == "block_all":
            fw.call("POST", BLOCK_PATH, target, {"services": list(ALL_SERVICES),
                                                 "reason": note or "All AI access blocked by an administrator."})
        else:
            fw.call("POST", UNBLOCK_PATH, target, {"reason": note or "All AI access restored by an administrator."})
    except CapsApiError as err:
        raise fw.fail(action, target, err)
    if mgr is not None:
        if action == "block_all":
            from . import access as access_svc, iap_access
            import time as _time
            admins_ui, allowed_ui = access_svc._ui_lists(mgr)
            if target in allowed_ui:
                access_svc._save_lists(ctx, admins_ui, [m for m in allowed_ui if m != target])
                try:
                    iap_access.revoke(ctx.app, ctx.quota_project, [target])
                except Exception:  # pylint: disable=broad-except
                    pass
            epoch = int(_time.time() * 1000)
            block_doc = {"at": iso(governance.utcnow()), "by": ctx.identity.email,
                         "note": note or "All AI access blocked by an administrator.", "removedRoles": [],
                         "restoreRoles": [], "caps": True}

            def apply_block(auth):
                auth["revoked"][target] = epoch
                auth.setdefault("blocked", {})[target] = block_doc
            mgr.mutate_auth(apply_block, ctx.identity.email)
        else:
            mgr.mutate_auth(lambda auth: (auth.get("blocked") or {}).pop(target, None), ctx.identity.email)
    if action == "block_all":
        _mirror_put(ctx, governance._exception_item(ctx, target, "block", None,
                                                    note or "All AI access blocked by an administrator."))
    else:
        _mirror_remove(ctx, target, "block")
    after_write(ctx)
    audit_logged = fw.audit(action, {"result": "success", "target": target, "uid": uid_for(target),
                                     "services": list(ALL_SERVICES), "dashboardBlocked": action == "block_all"})
    return {"uid": uid_for(target), "email": target, "action": action, "aiBlocked": action == "block_all",
            "principalType": principal_type(target), "dashboardBlocked": action == "block_all", "removedRoles": [], "restoredRoles": restored, "warnings": [], "auditLogged": audit_logged}
