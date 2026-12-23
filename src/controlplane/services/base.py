"""Request context, warnings and SQL helpers shared by all services."""

from __future__ import annotations

import copy
import datetime as dt
import decimal
import http.client
import logging
import os
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse

from .. import config
from ..gcp import GcpError
from ..httpkit import ApiError

LOG = logging.getLogger("controlplane.services")

DEFAULT_REST_FANOUT_LIMIT = 25
# Workspaces with at most this many projects are always scanned in full (no truncation notice): even with 3
# Discovery Engine locations that is <= 36 lightweight list calls. Larger workspaces keep the bounded fan-out.
SMALL_WORKSPACE_FULL_SCAN = 12
ACTIVE_PROJECTS_TTL = 1800
MAX_ACTIVE_PROJECTS_RECORDED = 100
NEGATIVE_DISABLED_TTL = 600
NEGATIVE_SPOKE_TTL = 300
MAX_REST_NEG_ENTRIES = 4096

_PROJ_LOC_RE = re.compile(r"/projects/([^/]+)(?:/locations/([^/]+))?")
_REGIONAL_HOST_RE = re.compile(r"^(?:(?:global|us|eu|[a-z]+-[a-z]+\d+)-)?([a-z0-9]+\.googleapis\.com)\Z")
_INVENTORY_NEG_SUFFIXES = (
    "/licenseConfigs",
    "/userLicenses",
    "/devToolsConfig",
    "/engines",
    "/reasoningEngines",
    "/agentGateways",
    "/authzPolicies",
    "/authzExtensions",
    "/telemetryPolicies",
    "/projectOverageConfig",
    "/timeSeries",
    "/metricDescriptors",
    "/logs",
)

AUDIT_ACTIVITY = "cloudaudit_googleapis_com_activity"
AUDIT_DATA_ACCESS = "cloudaudit_googleapis_com_data_access"
GE_MESSAGE = "discoveryengine_googleapis_com_gen_ai_user_message"
GE_INFERENCE = "discoveryengine_googleapis_com_gen_ai_client_inference_operation_details"
GE_ACTIVITY = "discoveryengine_googleapis_com_gemini_enterprise_user_activity"
ARMOR_OPS = "modelarmor_googleapis_com_sanitize_operations"
AGY_SINK = "businessaicode_googleapis_com_inference_response"
CORE_TABLES = (AUDIT_ACTIVITY, AUDIT_DATA_ACCESS, GE_MESSAGE, GE_ACTIVITY, ARMOR_OPS, AGY_SINK)
# Route ids of this product's built-in pages that read each core table (shown as links in Telemetry Extensions).
BUILTIN_PAGES = {
    AUDIT_ACTIVITY: ("registry", "deployments", "gateway"),
    AUDIT_DATA_ACCESS: ("overview", "gateway", "notebooklm", "users"),
    GE_ACTIVITY: ("gemini-enterprise", "model-armor", "users"),
    GE_MESSAGE: ("gemini-enterprise", "overview", "users"),
    ARMOR_OPS: ("model-armor", "overview", "users"),
    AGY_SINK: ("antigravity", "models", "users"),
}

TRANSIENT_CODES = {"timeout", "query_failed", "upstream_unavailable", "credentials_unavailable", "api_error",
                   "internal_error", "cost_limit", "caps_api_error",
                   # Caps API outage / degraded-mode copy (services/caps_usage.py): never cached as a good answer.
                   "caps_api_unavailable", "caps_api_stale"}


def discovery_host(location):
    """Discovery Engine endpoint for a Gemini Enterprise location (global, us, eu)."""
    return "https://discoveryengine.googleapis.com" if location == "global" else \
        "https://%s-discoveryengine.googleapis.com" % location


def discovery_locations(ctx):
    """Configured Gemini Enterprise locations that are well formed (default: global)."""
    locations = ctx.ws.get("discovery_engine_locations") or ["global"]
    return [loc for loc in locations if config.LOCATION_RE.match(loc or "")]


def _url_scope(url):
    parsed = urllib.parse.urlsplit(url or "")
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    m = _PROJ_LOC_RE.search(path)
    project = m.group(1) if m else None
    location = m.group(2) if m else None
    rm = _REGIONAL_HOST_RE.match(host)
    base_service = rm.group(1) if rm else host
    return host, base_service, project, location, path


def _is_service_disabled_err(err):
    if not isinstance(err, GcpError):
        return False
    if err.status != 403 and err.kind != "denied":
        return False
    text = "%s %s" % (err.message or "", err.reason or "")
    return ("SERVICE_DISABLED" in text or "has not been used in project" in text or "it is disabled" in text)


_DE_DISABLED_PHRASES = (
    "not activated", "not enabled", "has not been enabled", "has not been used",
    "it is disabled", "is disabled", "service_disabled", "api_disabled",
    "enable discovery engine", "activate discovery engine", "activate the api",
    "enable the api", "api is not enabled",
)


def is_discovery_engine_disabled(err):
    """True only when a Discovery Engine error specifically indicates the API is not enabled/activated
    (never for generic 400 FAILED_PRECONDITION validation/state errors)."""
    if not isinstance(err, GcpError):
        return False
    kind = getattr(err, "kind", "")
    reason = str(getattr(err, "reason", "") or "")
    text = str(getattr(err, "message", "") or "")
    low = ("%s %s" % (text, reason)).lower()
    if (err.status == 400 or kind == "invalid") and reason == "FAILED_PRECONDITION":
        return any(phrase in low for phrase in _DE_DISABLED_PHRASES)
    return (err.status == 403 or kind == "denied") and (
        "SERVICE_DISABLED" in text or "SERVICE_DISABLED" in reason
        or "has not been used in project" in low or "it is disabled" in low)


def _is_refresh_requested(ctx):
    params = getattr(ctx, "params", None) or {}
    return str(params.get("refresh") or params.get("fresh") or "").strip().lower() in ("1", "true", "yes")


def _neg_store(ctx):
    """Per-app bounded negative REST cache that auto-clears whenever app.cache.clear() increments _clear_gen."""
    app = getattr(ctx, "app", None)
    if app is None:
        return None
    lock = getattr(app, "_rest_neg_lock", None)
    if lock is None:
        lock = threading.Lock()
        try:
            app._rest_neg_lock = lock
            app._rest_neg_data = {}
            app._rest_neg_gen = -1
        except AttributeError:
            return None
    cache = getattr(app, "cache", None)
    cur_gen = getattr(cache, "_clear_gen", 0) if cache is not None else 0
    with lock:
        if getattr(app, "_rest_neg_gen", -1) != cur_gen:
            app._rest_neg_data.clear()
            app._rest_neg_gen = cur_gen
    return lock, app._rest_neg_data


def clear_rest_negative_cache(ctx, project=None):
    """Clears all three negative-cache layers (base._neg_store, de_disabled TTL entries, and Gcp._neg_cache)."""
    store = _neg_store(ctx)
    if store is not None:
        lock, data = store
        with lock:
            if not project:
                data.clear()
            else:
                for key in [k for k in data if project in k or ("/projects/%s/" % project) in str(k[-1])]:
                    del data[key]
    cache = getattr(getattr(ctx, "app", None), "cache", None)
    if cache is not None:
        if not project and hasattr(cache, "clear"):
            cache.clear("de_disabled")
        elif project and hasattr(cache, "clear_matching"):
            cache.clear_matching(lambda k: isinstance(k, tuple) and len(k) >= 2 and k[0] == "de_disabled" and k[1] == project)
    try:
        gcp = getattr(ctx, "gcp", None)
    except AttributeError:
        gcp = None
    if gcp is not None and hasattr(gcp, "clear_negative_cache"):
        gcp.clear_negative_cache()


def _lookup_rest_negative(ctx, url):
    if _is_refresh_requested(ctx):
        return None
    store = _neg_store(ctx)
    if store is None:
        return None
    lock, data = store
    if not data:
        return None
    host, base_service, project, location, path = _url_scope(url)
    candidates = []
    if project and host:
        candidates.append(("service_disabled", host, project))
    if project and base_service == "discoveryengine.googleapis.com":
        candidates.append(("precondition", host, project, location or ""))
    if path.endswith(_INVENTORY_NEG_SUFFIXES) or (project and project != getattr(ctx, "project", None)):
        candidates.append(("neg_get", host, path))
    if not candidates:
        return None
    now = time.monotonic()
    with lock:
        for key in candidates:
            hit = data.get(key)
            if hit is None:
                continue
            if hit[0] <= now:
                del data[key]
                continue
            kind, status, message, reason = hit[1:]
            return GcpError(kind, status=status, message=message, reason=reason)
    return None


def _remember_rest_negative(ctx, url, err):
    if not isinstance(err, GcpError):
        return
    store = _neg_store(ctx)
    if store is None:
        return
    host, base_service, project, location, path = _url_scope(url)
    hub = getattr(ctx, "project", None)
    key = None
    ttl = 0
    if project and host and _is_service_disabled_err(err):
        key = ("service_disabled", host, project)
        ttl = NEGATIVE_DISABLED_TTL
    elif (project and base_service == "discoveryengine.googleapis.com"
          and err.status == 400 and err.reason == "FAILED_PRECONDITION"
          and is_discovery_engine_disabled(err)):
        key = ("precondition", host, project, location or "")
        ttl = NEGATIVE_DISABLED_TTL
    elif (err.status == 404 or err.kind == "not_found") and path.endswith("/projectOverageConfig"):
        key = ("neg_get", host, path)
        ttl = NEGATIVE_DISABLED_TTL
    elif project and project != hub and (err.status in (403, 404) or err.kind in ("denied", "not_found")):
        if path.endswith(_INVENTORY_NEG_SUFFIXES) or err.kind == "denied" or err.status == 403:
            key = ("neg_get", host, path)
            ttl = NEGATIVE_SPOKE_TTL
    if key is None or ttl <= 0:
        return
    lock, data = store
    now = time.monotonic()
    with lock:
        data[key] = (now + ttl, err.kind, err.status, err.message, err.reason)
        if len(data) > MAX_REST_NEG_ENTRIES:
            for old_key in [k for k, v in data.items() if v[0] <= now]:
                del data[old_key]
            while len(data) > MAX_REST_NEG_ENTRIES:
                oldest = min(data, key=lambda k: data[k][0])
                del data[oldest]


def note_active_projects(ctx, projects):
    """Records recently active AI project IDs in app.cache so REST fan-outs prioritize active spokes first."""
    cache = getattr(getattr(ctx, "app", None), "cache", None)
    hub = getattr(ctx, "project", None)
    if cache is None or not hub or not hasattr(cache, "get") or not hasattr(cache, "set"):
        return
    cleaned = []
    for raw in projects or ():
        pid = str(raw or "").strip().lower()
        if pid and config.valid_project(pid) and pid not in cleaned:
            cleaned.append(pid)
    if not cleaned:
        return
    key = ("active_ai_projects", hub)
    hit, existing = cache.get(key)
    merged = list(cleaned)
    if hit and isinstance(existing, (list, tuple)):
        for pid in existing:
            if pid not in merged:
                merged.append(pid)
    try:
        cache.set(key, merged[:MAX_ACTIVE_PROJECTS_RECORDED], ACTIVE_PROJECTS_TTL, stale_ttl=0)
    except TypeError:
        cache.set(key, merged[:MAX_ACTIVE_PROJECTS_RECORDED], ACTIVE_PROJECTS_TTL)


def _cached_active_projects(ctx):
    cache = getattr(getattr(ctx, "app", None), "cache", None)
    hub = getattr(ctx, "project", None)
    if cache is None or not hub or not hasattr(cache, "get"):
        return ()
    hit, existing = cache.get(("active_ai_projects", hub))
    if hit and isinstance(existing, (list, tuple)):
        return tuple(existing)
    return ()


def rest_fanout_limit(max_calls, n_locations):
    """Per-project cap for a REST fan-out over n_locations: max_calls // n_locations, clamped to
    [5, DEFAULT_REST_FANOUT_LIMIT]. rest_fanout_projects lifts it for workspaces of <= SMALL_WORKSPACE_FULL_SCAN projects."""
    per_loc = int(max_calls or 0) // max(1, int(n_locations or 1))
    return min(DEFAULT_REST_FANOUT_LIMIT, max(5, per_loc))


def rest_fanout_projects(ctx, limit=DEFAULT_REST_FANOUT_LIMIT, projects=None):
    """Prioritized bounded project slice for heavy per-project REST fan-outs.

    Always returns `(selected_projects, total_projects, truncated)` in deterministic priority order:
      1. Hub project (`ctx.project`)
      2. Explicitly pinned `workspace.projects`
      3. Recently active BQ/Caps AI projects (if cached)
      4. Remaining workspace projects in discovery order

    When the caller selected a single spoke (`?project=spoke-42`), `ctx.projects == ['spoke-42']`, so
    `rest_fanout_projects` always returns `(['spoke-42'], 1, False)` with zero truncation.
    """
    if projects is None and hasattr(ctx, "rest_fanout_projects"):
        return ctx.rest_fanout_projects(limit=limit)
    raw = list(projects) if projects is not None else list(getattr(ctx, "projects", None) or [getattr(ctx, "project", None)])
    candidates = []
    seen = set()
    for p in raw:
        if isinstance(p, str) and p and p not in seen:
            seen.add(p)
            candidates.append(p)
    total = len(candidates)
    cap = max(1, int(limit or DEFAULT_REST_FANOUT_LIMIT))
    if projects is None and total <= SMALL_WORKSPACE_FULL_SCAN:
        cap = max(cap, total)
    if total <= 1:
        return candidates, total, False
    cand_set = set(candidates)
    hub = getattr(ctx, "project", None)
    ws = getattr(ctx, "ws", None) or {}
    pinned = [p for p in (ws.get("projects") or ()) if isinstance(p, str) and p in cand_set]
    active = [p for p in _cached_active_projects(ctx) if p in cand_set]
    ordered = []
    added = set()
    for bucket in (([hub] if hub and hub in cand_set else ()), pinned, active, candidates):
        for pid in bucket:
            if pid not in added:
                added.add(pid)
                ordered.append(pid)
    selected = ordered[:cap]
    return selected, total, total > len(selected)


def warn_rest_truncated(ctx, source, shown, total, what):
    """Emits a non-fatal truncation notice when a heavy REST scan was capped on selected_project == 'all'."""
    if total <= shown:
        return
    ctx.warn(
        source,
        "truncated",
        "%s scanned %d of %d workspace projects (prioritizing hub, pinned, and active projects). "
        "Select a specific project to inspect it directly; BigQuery analytics cover all projects."
        % (what, shown, total),
    )


# ---------------------------------------------------------------------------
# Pinned outbound HTTPS (prevents DNS-rebinding TOCTOU, enforces TLS 1.2 + SNI)
# ---------------------------------------------------------------------------

MAX_PINNED_ADDRS = 4
_REDIRECT_STRIP_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization"})


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection to a pre-resolved, pre-validated IP address with TLS SNI verified against `host`."""

    def __init__(self, host, pinned_ip, **kwargs):
        super().__init__(host, **kwargs)
        self._pinned_ip = pinned_ip

    def connect(self):
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except Exception:
            sock.close()
            raise


class PinnedHTTPSResponse:
    """Context-managed HTTPS response backed by a DNS-pinned connection."""

    def __init__(self, conn, resp):
        self._conn = conn
        self._resp = resp
        self.status = int(resp.status)
        self.reason = resp.reason
        self.headers = resp.headers

    def read(self, amt=None):
        return self._resp.read() if amt is None else self._resp.read(amt)

    def close(self):
        try:
            self._resp.close()
        finally:
            self._conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
        return False


def _tls_context():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _validate_https_target(url, allowed_hosts=None):
    if not isinstance(url, str) or config.CONTROL_RE.search(url):
        raise ValueError("URL is invalid")
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    try:
        port = parsed.port
    except ValueError as err:
        raise ValueError("URL port is invalid") from err
    if parsed.scheme != "https" or not host or parsed.username or parsed.password or port not in (None, 443):
        raise ValueError("URL scheme, credentials, host or port is not allowed")
    if allowed_hosts is not None and host not in allowed_hosts:
        raise ValueError("URL host is not in the configured allowlist")
    return parsed, host, port or 443


def open_pinned_https(url, *, method="GET", body=None, headers=None, timeout=15.0,
                      allowed_hosts=None, allow_redirects=False, max_redirects=5, check_status=True):
    """Opens an outbound HTTPS URL pinned to verified public IPs (no DNS rebinding TOCTOU, TLS 1.2+ with SNI)."""
    hosts = frozenset(str(h).lower().rstrip(".") for h in allowed_hosts) if allowed_hosts is not None else None
    current_url = url
    cur_method = method.upper()
    cur_body = body
    cur_headers = dict(headers or {})
    total_timeout = max(0.2, float(timeout))
    deadline = time.monotonic() + total_timeout
    ssl_ctx = _tls_context()

    for hop in range(max(0, int(max_redirects)) + 1):
        parsed, host, port = _validate_https_target(current_url, hosts)
        addrs = config.resolve_public_ips(host, port=port)
        if not addrs:
            raise ValueError("URL host does not resolve to a public address")
        candidates = addrs[:MAX_PINNED_ADDRS]
        conn = None
        last_err = None
        for idx, addr in enumerate(candidates):
            remaining = max(0.2, deadline - time.monotonic())
            left = len(candidates) - idx
            per_addr = total_timeout if len(candidates) == 1 else max(0.2, remaining / left)
            cand = _PinnedHTTPSConnection(host, addr, port=port, timeout=per_addr, context=ssl_ctx)
            try:
                cand.connect()
                conn = cand
                break
            except OSError as err:
                last_err = err
                try:
                    cand.close()
                except Exception:  # pylint: disable=broad-except
                    pass
        if conn is None:
            raise last_err if last_err is not None else OSError("failed to connect to %s" % host)
        try:
            if conn.sock is not None:
                conn.sock.settimeout(max(0.2, deadline - time.monotonic()))
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            req_headers = dict(cur_headers)
            if not any(k.lower() == "host" for k in req_headers):
                req_headers["Host"] = host
            conn.request(cur_method, path, body=cur_body, headers=req_headers)
            resp = conn.getresponse()
            status = int(resp.status)
            if 300 <= status < 400:
                location = resp.getheader("Location") or ""
                resp.close()
                conn.close()
                conn = None
                if not allow_redirects:
                    raise ValueError("redirect blocked (HTTP %s)" % status)
                if hop >= max_redirects:
                    raise ValueError("too many redirects")
                if not location:
                    raise ValueError("redirect missing Location header")
                current_url = urllib.parse.urljoin(current_url, location)
                cur_headers = {k: v for k, v in cur_headers.items() if k.lower() not in _REDIRECT_STRIP_HEADERS}
                if status == 303 and cur_method not in ("GET", "HEAD"):
                    cur_method = "GET"
                    cur_body = None
                continue
            if check_status and status >= 400:
                reason, resp_headers = resp.reason, resp.headers
                resp.close()
                conn.close()
                conn = None
                raise urllib.error.HTTPError(config.redact_url(current_url), status, reason, resp_headers, None)
            return PinnedHTTPSResponse(conn, resp)
        except Exception:
            if conn is not None:
                conn.close()
            raise
    raise ValueError("too many redirects")


def request_get(ctx, url, **kwargs):
    """GET via ctx.gcp.request with spoke negative caching (403/404/SERVICE_DISABLED)."""
    cached_err = _lookup_rest_negative(ctx, url)
    if cached_err is not None:
        raise cached_err
    try:
        return ctx.gcp.request("GET", url, quota_project=ctx.quota_project, **kwargs)
    except GcpError as err:
        _remember_rest_negative(ctx, url, err)
        raise


_READONLY_POST_SUFFIXES = (":getIamPolicy", ":testIamPermissions", ":query", ":search", ":list", ":get")


def _is_mutating_rest(method, url):
    if method == "GET":
        return False
    if method == "POST":
        path = urllib.parse.urlsplit(url or "").path or ""
        if path.endswith(_READONLY_POST_SUFFIXES):
            return False
    return True


def paginate(ctx, url, **kwargs):
    """Paginates a Google Cloud REST list endpoint with spoke negative caching (403/404/SERVICE_DISABLED)."""
    method = kwargs.get("method", "GET")
    if method == "GET":
        cached_err = _lookup_rest_negative(ctx, url)
        if cached_err is not None:
            raise cached_err
    elif _is_mutating_rest(method, url):
        _, _, proj, _, _ = _url_scope(url)
        if proj:
            clear_rest_negative_cache(ctx, project=proj)
    try:
        return ctx.gcp.paginate(url, quota_project=ctx.quota_project, **kwargs)
    except GcpError as err:
        if method == "GET":
            _remember_rest_negative(ctx, url, err)
        raise


def num(value, default=0):
    if value is None:
        return default
    if isinstance(value, decimal.Decimal):
        return float(value)
    return value


def to_int(value):
    value = num(value, 0)
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def to_float(value):
    value = num(value, None)
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def money(value):
    value = to_float(value)
    return None if value is None else round(value, 2)


def ratio(num_value, den_value, digits=4):
    if num_value is None or den_value in (None, 0):
        return None
    return round(float(num_value) / float(den_value), digits)


def iso(value):
    if value is None:
        return None
    if isinstance(value, dt.datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=dt.timezone.utc)
        return value.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(value, str):
        return value
    return str(value)


def parse_rfc3339(value):
    if not isinstance(value, str) or not value:
        return None
    text = value.strip().replace("Z", "+00:00")
    if "." in text:
        head, _, tail = text.partition(".")
        frac = ""
        rest = ""
        for i, ch in enumerate(tail):
            if not ch.isdigit():
                rest = tail[i:]
                break
            frac += ch
        text = head + ("." + frac[:6] if frac else "") + rest
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed


# ---------------------------------------------------------------------------
# SQL fragments (only fixed SQL text; values always go through parameters)
# ---------------------------------------------------------------------------

def human_sql(col):
    """BigQuery predicate matching human principals (Google accounts and Workforce Identity Federation subjects)
    while excluding service accounts, groups, domains, deleted principals, principalSets, and agent identities."""
    lc = "LOWER(%s)" % col
    return (
        "((%s LIKE '%%@%%' AND NOT ENDS_WITH(%s, '.gserviceaccount.com')"
        " AND NOT STARTS_WITH(%s, 'principal://')"
        " AND NOT REGEXP_CONTAINS(%s, r'^(group|domain|deleted|serviceaccount|principalset):'))"
        " OR REGEXP_CONTAINS(%s, r'^principal://iam\\.googleapis\\.com/locations/global/workforcepools/[^/]+/subject/[^\\s]+$')"
        " OR (STARTS_WITH(%s, 'principal://goog/subject/') AND %s LIKE '%%@%%'"
        " AND NOT ENDS_WITH(%s, '.gserviceaccount.com')))"
        % (lc, lc, lc, lc, lc, lc, lc, lc)
    )


def bucket_sql(ts):
    return ("DATE_ADD(@start_date, INTERVAL DIV(DATE_DIFF(DATE(%s, @tz), @start_date, DAY), @bucket_days) "
            "* @bucket_days DAY)" % ts)


def period_sql(ts):
    return "IF(%s >= @start_ts, 'cur', 'prev')" % ts


def bucket_or_sentinel(ts):
    return "IF(%s >= @start_ts, %s, DATE '1970-01-01')" % (ts, bucket_sql(ts))


def range_params(rng, with_prev=True):
    prev = rng.previous()
    first = prev.start if with_prev else rng.start
    lo = (first - dt.timedelta(days=1)).strftime("%Y%m%d")
    hi = (rng.end + dt.timedelta(days=1)).strftime("%Y%m%d")
    return {"start_ts": rng.start_ts(), "end_ts": rng.end_ts(),
            "prev_start_ts": prev.start_ts() if with_prev else rng.start_ts(),
            "tz": rng.tz_name, "start_date": rng.start, "bucket_days": rng.bucket_days,
            "sfx_start": lo, "sfx_end": hi}


def split_rollup(rows):
    """Splits ROLLUP(period, bucket) rows into ({period: totals_row}, {bucket_date: row})."""
    totals = {}
    buckets = {}
    for row in rows:
        period = row.get("period")
        bucket = row.get("bucket")
        if period is None:
            continue
        if bucket is None:
            totals[period] = row
        elif period == "cur":
            if isinstance(bucket, dt.datetime):
                bucket = bucket.date()
            buckets[bucket] = row
    return totals, buckets


def bucket_values(rng, buckets, key, cast=int):
    out = []
    for day in rng.buckets():
        row = buckets.get(day)
        value = num(row.get(key), 0) if row else 0
        out.append(cast(value) if cast is int else round(float(value), 6))
    return out


# ---------------------------------------------------------------------------
# Request context
# ---------------------------------------------------------------------------

class Ctx:
    def __init__(self, app, settings, version, identity, params=None, body=None, rng=None):
        self.app = app
        self.settings = settings
        self.version = version
        self.identity = identity
        self.params = params or {}
        self.body = body or {}
        self.range = rng
        self.warnings = []
        self.sources = set()
        self._lock = threading.Lock()
        self._dataset_failed = {}

    # -- shortcuts ----------------------------------------------------------------
    @property
    def gcp(self):
        return self.app.gcp

    @property
    def registry(self):
        return self.app.registry

    @property
    def ws(self):
        return self.settings["workspace"]

    @property
    def project(self):
        return self.ws["project_id"]

    @property
    def selected_project(self):
        raw = (self.params.get("project") or "all").strip().lower()
        if raw and raw != "all" and config.valid_project(raw):
            if any(p.lower() == raw for p in self.known_projects):
                return raw
            if any(p.lower() == raw for p in self.all_projects):
                return raw
        return "all"

    def _crm_discovered(self, blocking=True):
        """Returns cached or freshly discovered [{id, name, displayName, parent, labels}] from Cloud Resource Manager
        (paginated projects:search up to workspace.scope_max_projects, default 500; no 25-project cap)."""
        if not (self.project and config.valid_project(self.project)
                and self.project not in ("demo-project", "my-project")
                and (config.workspace_configured(self.settings) or os.environ.get("K_SERVICE"))
                and self.ws.get("scan_all_projects", True)
                and hasattr(self.app, "cache")):
            return []
        from . import scope
        limit = scope.max_projects(self)
        cache_key = ("crm_project_meta", self.project, limit)
        if not blocking:
            hit, cached = self.app.cache.get(cache_key)
            if not hit:
                return []
            if isinstance(cached, dict):
                self._crm_truncated = bool(cached.get("truncated"))
                return cached.get("projects") or []
            return cached or []
        if not (hasattr(self.app, "gcp") and type(self.gcp).__name__ == "Gcp"):
            return []

        def discover():
            try:
                page_size = scope.PAGE_SIZE
                max_pages = min(scope.MAX_PROJECT_PAGES, max(10, (limit + 24) // 25 + 1))
                found = []
                seen = set()
                truncated = False
                token = None
                for page_idx in range(max_pages):
                    req_params = {"pageSize": page_size}
                    if token:
                        req_params["pageToken"] = token
                    payload, _ = self.gcp.request(
                        "GET",
                        "https://cloudresourcemanager.googleapis.com/v3/projects:search",
                        quota_project=self.quota_project,
                        params=req_params,
                    )
                    for item in (payload or {}).get("projects") or ():
                        if not isinstance(item, dict) or item.get("state") != "ACTIVE":
                            continue
                        pid = (item.get("projectId") or "").strip().lower()
                        if not config.valid_project(pid) or pid.startswith("ai-control-plane-auth-") or pid in seen:
                            continue
                        if len(found) >= limit:
                            truncated = True
                            break
                        seen.add(pid)
                        dname = str(item.get("displayName") or pid)[:120]
                        found.append({
                            "id": pid,
                            "name": dname,
                            "displayName": dname,
                            "parent": str(item.get("parent") or "")[:120] or None,
                            "labels": scope._labels(item.get("labels")),  # pylint: disable=protected-access
                        })
                    token = (payload or {}).get("nextPageToken")
                    if len(found) >= limit:
                        if token:
                            truncated = True
                        break
                    if not token:
                        break
                    if page_idx + 1 >= max_pages:
                        truncated = True
                return {"projects": found, "truncated": truncated}
            except Exception:  # pylint: disable=broad-except
                return {"projects": [], "truncated": False}

        discovered, _ = self.app.cache.get_or_compute(cache_key, 300, discover)
        if isinstance(discovered, dict):
            self._crm_truncated = bool(discovered.get("truncated"))
            return discovered.get("projects") or []
        return discovered or []

    def _scope_discovered(self, blocking=True):
        """Projects found under workspace.scope_ids ([{id, name, parent, ...}], see scope.discover) for a folder or
        organization scope, else None (projects scope: hub, pinned and projects:search discovery).

        [] when the scope could not be discovered (yet): outside a configured workspace with the real Google Cloud
        client (unit tests make no calls), and with blocking=False until a discovery is cached."""
        if self.ws.get("scope_type") not in ("folder", "organization"):
            return None
        from . import scope
        if scope.scope_spec(self) is None:
            return None
        found = scope.discover(self, blocking=blocking) or {}
        return [item for item in found.get("projects") or [] if isinstance(item, dict) and item.get("id")]

    @property
    def excluded_projects(self):
        """Normalized project IDs explicitly excluded from workspace scanning (the Hub project is never excluded)."""
        hub = (self.project or "").strip().lower()
        return frozenset(
            str(p).strip().lower()
            for p in (self.ws.get("excluded_projects") or ())
            if isinstance(p, str) and config.valid_project(p.strip().lower()) and p.strip().lower() != hub
        )

    def _scoped_project_ids(self, discovered):
        """Hub project first, then pinned workspace.projects, then up to scope_max_projects discovered projects,
        filtering out any explicitly excluded non-hub projects."""
        from . import scope
        excluded = self.excluded_projects
        out = []
        if self.project and config.valid_project(self.project):
            out.append(self.project)
        seen = set(out)
        for p in self.ws.get("projects") or []:
            if config.valid_project(p) and p not in seen and p.lower() not in excluded:
                seen.add(p)
                out.append(p)
        added, limit = 0, scope.max_projects(self)
        for item in discovered or ():
            pid = item.get("id") if isinstance(item, dict) else item
            if added >= limit:
                break
            if isinstance(pid, str) and config.valid_project(pid) and pid not in seen and pid.lower() not in excluded:
                seen.add(pid)
                out.append(pid)
                added += 1
        return out

    @property
    def known_projects(self):
        """Projects known without making a blocking network call (hub + pinned + cached discovery)."""
        scoped = self._scope_discovered(blocking=False)
        if scoped is not None:
            return self._scoped_project_ids(scoped) or ([self.project] if self.project else [])
        return self._scoped_project_ids(self._crm_discovered(blocking=False)) or ([self.project] if self.project else [])

    @property
    def all_projects(self):
        """Ordered list of all GCP project IDs in the workspace (hub + pinned + discovered up to scope_max_projects)."""
        scoped = self._scope_discovered(blocking=True)
        if scoped is not None:
            return self._scoped_project_ids(scoped) or [self.project]
        return self._scoped_project_ids(self._crm_discovered(blocking=True)) or [self.project]

    def _build_project_details(self, pids, meta_map, discovered_source):
        """Builds project_details entries with real GCP displayName & parent (fetching missing hub/pinned via CRM)."""
        from . import scope
        missing = [pid for pid in pids if pid not in meta_map]
        if missing and scope._live(self):
            fetched = scope.project_metadata(self, projects=missing)
            if fetched:
                meta_map = dict(meta_map)
                meta_map.update(fetched)
        primary_parent = (meta_map.get(self.project) or {}).get("parent")
        configured_set = {p for p in (self.ws.get("projects") or []) if config.valid_project(p)}
        details = []
        for pid in pids:
            meta = meta_map.get(pid) or {}
            parent = meta.get("parent")
            if pid == self.project:
                source = "hub"
            elif pid in configured_set:
                source = "pinned"
            else:
                source = discovered_source
            dname = meta.get("displayName") or meta.get("name") or pid
            details.append({
                "id": pid,
                "name": dname,
                "displayName": dname,
                "parent": parent,
                "sameOrg": (parent == primary_parent) if (parent and primary_parent) else None,
                "source": source,
            })
        return details

    @property
    def project_details(self):
        """Metadata explaining how each project in the workspace was linked and grouped."""
        scoped = self._scope_discovered(blocking=True)
        if scoped is not None:
            return self._scoped_project_details(scoped)
        crm_list = self._crm_discovered(blocking=True)
        crm_map = {item["id"]: item for item in crm_list if isinstance(item, dict) and item.get("id")}
        pids = self._scoped_project_ids(crm_list) or [self.project]
        return self._build_project_details(pids, crm_map, "discovered")

    def _scoped_project_details(self, discovered):
        """project_details of a folder / organization scope: discovered projects have source "scope"; sameOrg is None
        unless both parents are known (the hub project may lie outside the scope)."""
        scope_map = {item["id"]: item for item in discovered}
        pids = self._scoped_project_ids(discovered) or [self.project]
        return self._build_project_details(pids, scope_map, "scope")

    @property
    def projects(self):
        """Ordered list of GCP project IDs to scan for this request (filtered by ?project= when specified)."""
        all_p = self.all_projects
        sel = self.selected_project
        if sel != "all" and sel in all_p:
            return [sel]
        return all_p

    @property
    def active_project(self):
        """Single target project when filtered by ?project=<id>, otherwise the primary workspace project."""
        sel = self.selected_project
        if sel != "all" and sel in self.all_projects:
            return sel
        return self.project

    def rest_fanout_projects(self, limit=DEFAULT_REST_FANOUT_LIMIT, projects=None):
        """Prioritized bounded project slice `(selected, total, truncated)` for per-project REST fan-outs.

        Order: hub project (`self.project`) -> pinned `workspace.projects` -> recently active BQ/Caps projects ->
        remaining projects. Single-project selections (`?project=spoke-42`) are never truncated."""
        raw = list(projects) if projects is not None else list(self.projects)
        candidates = []
        seen = set()
        for p in raw:
            if isinstance(p, str) and p and p not in seen:
                seen.add(p)
                candidates.append(p)
        total = len(candidates)
        cap = max(1, int(limit or DEFAULT_REST_FANOUT_LIMIT))
        if projects is None and len(self.all_projects) <= SMALL_WORKSPACE_FULL_SCAN:
            cap = max(cap, total)
        if total <= 1:
            return candidates, total, False
        cand_set = set(candidates)
        pinned = [p for p in (self.ws.get("projects") or ()) if isinstance(p, str) and p in cand_set]
        active = [p for p in _cached_active_projects(self) if p in cand_set]
        ordered = []
        added = set()
        for bucket in (([self.project] if self.project and self.project in cand_set else ()),
                       pinned, active, candidates):
            for pid in bucket:
                if pid not in added:
                    added.add(pid)
                    ordered.append(pid)
        selected = ordered[:cap]
        return selected, total, total > len(selected)

    @property
    def quota_project(self):
        return config.quota_project(self.settings)

    @property
    def audit_dataset(self):
        return self.ws["audit_dataset"]

    @property
    def central_audit_project(self):
        """Project of the central audit dataset that an organization or folder aggregated log sink fills with every
        project's entries (workspace.audit_project, or auto-inherited from cached Caps API health when unset), or ""
        when each scanned project has its own audit dataset."""
        value = self.ws.get("audit_project") or ""
        if config.valid_project(value):
            return value
        client = getattr(getattr(self, "app", None), "caps_client", None)
        if client is not None and getattr(client, "configured", False):
            ap = ""
            usrc = ""
            cache = getattr(self.app, "cache", None)
            if cache is not None and hasattr(cache, "get"):
                hit, got = cache.get(("caps_api_health",))
                if hit and isinstance(got, dict):
                    usrc = str(got.get("usageSource") or got.get("usage_source") or "").strip().lower()
                    ap = got.get("auditProject") or got.get("audit_project") or ""
            if not usrc:
                usrc = str(getattr(client, "usage_source", "") or "").strip().lower()
            if usrc == "logging":
                return ""
            if not ap:
                ap = getattr(client, "audit_project", "") or ""
            if config.valid_project(ap):
                # A single-project hub reporting itself as audit_project is not a multi-project central sink.
                if ap == self.project and len(self.all_projects) <= 1:
                    return ""
                return ap
        return ""

    @property
    def max_bytes(self):
        return int(self.settings["bigquery"]["max_bytes_billed"])

    @property
    def tz_name(self):
        return self.ws.get("timezone") or "UTC"

    @property
    def excluded_patterns(self):
        return list(self.settings["model_catalog"]["excluded_sku_patterns"])

    def child(self, rng=None):
        return Ctx(self.app, self.settings, self.version, self.identity, dict(self.params), self.body,
                   rng if rng is not None else self.range)

    def absorb(self, other):
        for w in other.warnings:
            self.warn(w["source"], w["code"], w["message"])
        with self._lock:
            self.sources |= other.sources

    # -- warnings -----------------------------------------------------------------
    def warn(self, source, code, message):
        with self._lock:
            for w in self.warnings:
                if w["source"] == source and w["code"] == code:
                    return
            self.warnings.append({"source": source, "code": code, "message": message})

    def warn_error(self, source, err, what):
        if isinstance(err, GcpError):
            code, message = describe_error(err, what)
        elif isinstance(err, ApiError):
            raise err
        else:
            LOG.exception("unexpected service error source=%s", source)
            code, message = "internal_error", "%s could not be processed." % what
        self.warn(source, code, message)

    def add_source(self, label):
        with self._lock:
            self.sources.add(label)

    def has_transient_warning(self):
        return any(w["code"] in TRANSIENT_CODES for w in self.warnings)

    # -- data access --------------------------------------------------------------
    def query(self, sql, params, module, max_bytes=None, max_rows=None, timeout=60):
        return self.gcp.query(sql, params, quota_project=self.quota_project, module=module,
                              max_bytes=max_bytes or self.max_bytes, max_rows=max_rows, timeout=timeout).rows

    def rest(self, method, url, **kwargs):
        if method == "GET":
            cached_err = _lookup_rest_negative(self, url)
            if cached_err is not None:
                raise cached_err
        else:
            if _is_mutating_rest(method, url):
                _, _, proj, _, _ = _url_scope(url)
                if proj:
                    clear_rest_negative_cache(self, project=proj)
        try:
            return self.gcp.request(method, url, quota_project=self.quota_project, **kwargs)[0]
        except GcpError as err:
            if method == "GET":
                _remember_rest_negative(self, url, err)
            raise

    def paginate(self, url, **kwargs):
        return paginate(self, url, **kwargs)

    def _emit_dataset_failure(self, project, dataset, err):
        key = (project, dataset)
        if key in self._dataset_failed:
            return
        if isinstance(err, GcpError):
            if err.kind == "not_found":
                self.warn("bigquery:%s" % dataset, "dataset_not_found",
                          "Dataset %s was not found in project %s." % (dataset, project))
            else:
                self.warn_error("bigquery:%s" % dataset, err, "BigQuery dataset %s" % dataset)
        elif isinstance(err, ValueError):
            self.warn("bigquery:%s" % dataset, "not_configured", "Dataset %s is not a valid identifier." % dataset)
        self._dataset_failed[key] = True

    def dataset_source(self, project, dataset, logical, required_time=True, warn_missing_table=True):
        label = "bigquery:%s.%s" % (dataset, logical)
        key = (project, dataset)
        if key in self._dataset_failed:
            return None
        try:
            src = self.registry.source(project, dataset, logical, self.quota_project, self.max_bytes)
        except (GcpError, ValueError) as err:
            self._emit_dataset_failure(project, dataset, err)
            return None
        if src is None:
            if warn_missing_table:
                self.warn(label, "table_not_found", "Table not found in dataset %s" % dataset)
            return None
        if required_time and src.time_column() is None:
            self.warn(label, "unsupported_schema", "Table has no TIMESTAMP column to filter on.")
            return None
        return src

    def audit_dataset_ready(self):
        """True when at least one scanned project has a readable audit dataset (`ge_analytics`); with a central audit
        dataset (workspace.audit_project) only that project's dataset is checked.

        Cloud Logging sinks materialize BigQuery tables lazily on the first matching log entry, so an
        accessible dataset with missing tables means zero recorded events yet rather than an error."""
        dataset = self.audit_dataset
        central = self.central_audit_project
        if central:
            projects = [central]
        else:
            projects, _total, _trunc = self.rest_fanout_projects(limit=DEFAULT_REST_FANOUT_LIMIT)
        first_err = None
        for idx, proj in enumerate(projects):
            if (proj, dataset) in self._dataset_failed:
                continue
            try:
                self.registry.tables(proj, dataset, self.quota_project, self.max_bytes)
                return True
            except (GcpError, ValueError) as err:
                if idx == 0:
                    first_err = (proj, err)
        if first_err is not None:
            self._emit_dataset_failure(first_err[0], dataset, first_err[1])
        return False

    def _audit_target_location(self):
        """Selects one consistent BigQuery location when scanned projects span multiple regions.

        BigQuery cannot UNION or JOIN tables across different dataset locations (for example `ASIA-NORTHEAST3`
        and `US`) in a single SQL job. When multiple locations exist among `self.projects`, we pick the
        location with the richest audit table coverage (breaking ties in favor of the primary project).
        None with a central audit dataset: there is one dataset, hence one location."""
        if self.central_audit_project:
            return None
        if getattr(self, "_cached_audit_loc_ready", False):
            return self._cached_audit_loc
        dataset = self.audit_dataset
        projects, _total, _trunc = self.rest_fanout_projects(limit=DEFAULT_REST_FANOUT_LIMIT)
        if len(projects) <= 1 or not hasattr(self.registry, "dataset_location"):
            self._cached_audit_loc = None
            self._cached_audit_loc_ready = True
            return None
        loc_scores = {}
        loc_projects = {}
        primary_loc = None
        for idx, proj in enumerate(projects):
            if (proj, dataset) in self._dataset_failed:
                continue
            try:
                loc = self.registry.dataset_location(proj, dataset, self.quota_project)
                groups = self.registry.tables(proj, dataset, self.quota_project, self.max_bytes)
            except (GcpError, ValueError):
                if idx > 0:
                    self._dataset_failed[(proj, dataset)] = True
                continue
            if not loc:
                continue
            if idx == 0:
                primary_loc = loc
            loc_scores[loc] = loc_scores.get(loc, 0) + max(len(groups), 1)
            loc_projects.setdefault(loc, []).append(proj)
        if len(loc_scores) <= 1:
            chosen = next(iter(loc_scores), None)
        else:
            chosen = max(loc_scores.keys(), key=lambda l: (loc_scores[l], 1 if l == primary_loc else 0))
            dropped = sorted(p for loc, ps in loc_projects.items() if loc != chosen for p in ps)
            if dropped:
                self.warn("bigquery:%s" % dataset, "partial_data",
                          "Audit datasets span multiple BigQuery locations (%s); querying %s and skipping %d "
                          "project(s) in other locations."
                          % (", ".join(sorted(loc_scores)), chosen, len(dropped)))
        self._cached_audit_loc = chosen
        self._cached_audit_loc_ready = True
        return chosen

    def audit_source(self, logical, optional=False):
        """Resolves `logical` across all scanned projects (single `Source` or multi-project `UnionSource`).

        When the audit dataset exists and is readable, missing sink tables do NOT emit `table_not_found`
        warnings because Log Router creates each table only after the first event arrives. With a central audit
        dataset (workspace.audit_project) the table is resolved there only (see _central_audit_source)."""
        from ..schema import UnionSource
        central = self.central_audit_project
        if central:
            return self._central_audit_source(central, logical, optional)
        dataset = self.audit_dataset
        label = "bigquery:%s.%s" % (dataset, logical)
        projects, total_projects, truncated = self.rest_fanout_projects(limit=DEFAULT_REST_FANOUT_LIMIT)
        if truncated and not optional:
            warn_rest_truncated(self, "bigquery:%s" % dataset, len(projects), total_projects,
                                "Per-project BigQuery dataset scan (configure workspace.audit_project for org-wide "
                                "central sink)")
        target_loc = self._audit_target_location()
        matched = []
        any_dataset_ok = False
        first_err = None
        bad_schema = False
        for idx, proj in enumerate(projects):
            if (proj, dataset) in self._dataset_failed:
                continue
            try:
                proj_loc = (self.registry.dataset_location(proj, dataset, self.quota_project)
                            if hasattr(self.registry, "dataset_location") else None)
                groups = self.registry.tables(proj, dataset, self.quota_project, self.max_bytes)
                any_dataset_ok = True
            except (GcpError, ValueError) as err:
                if idx == 0:
                    first_err = (proj, err)
                else:
                    self._dataset_failed[(proj, dataset)] = True
                continue
            if target_loc and proj_loc and proj_loc != target_loc:
                continue
            if logical not in groups:
                continue
            try:
                src = self.registry.source(proj, dataset, logical, self.quota_project, self.max_bytes)
            except (GcpError, ValueError) as err:
                if idx == 0 and not optional:
                    self.warn_error(label, err, "Table %s" % logical)
                continue
            if src is None:
                continue
            if src.time_column() is None:
                bad_schema = True
                continue
            matched.append(src)
        if any_dataset_ok and first_err is not None:
            self._dataset_failed[(first_err[0], dataset)] = True
        if len(matched) == 1:
            return matched[0]
        if len(matched) > 1:
            return UnionSource(matched)
        if bad_schema and not optional:
            self.warn(label, "unsupported_schema", "Table has no TIMESTAMP column to filter on.")
        elif not any_dataset_ok and first_err is not None and not optional:
            self._emit_dataset_failure(first_err[0], dataset, first_err[1])
        return None

    def _central_audit_source(self, central, logical, optional):
        """`logical` in the central audit dataset: a shallow copy of the registry `Source` whose project_filter keeps
        only the entries of the scanned projects (self.projects, which reflects ?project=). The registry object itself
        is never changed. Warnings follow audit_source for a single project."""
        dataset = self.audit_dataset
        label = "bigquery:%s.%s" % (dataset, logical)
        if (central, dataset) in self._dataset_failed:
            return None
        try:
            groups = self.registry.tables(central, dataset, self.quota_project, self.max_bytes)
        except (GcpError, ValueError) as err:
            if not optional:
                self._emit_dataset_failure(central, dataset, err)
            return None
        if logical not in groups:
            return None
        try:
            src = self.registry.source(central, dataset, logical, self.quota_project, self.max_bytes)
        except (GcpError, ValueError) as err:
            if not optional:
                self.warn_error(label, err, "Table %s" % logical)
            return None
        if src is None:
            return None
        if src.time_column() is None:
            if not optional:
                self.warn(label, "unsupported_schema", "Table has no TIMESTAMP column to filter on.")
            return None
        scoped = copy.copy(src)
        scope_type = self.ws.get("scope_type") or "projects"
        scope_filter = str(self.ws.get("scope_filter") or "none").strip().lower()
        filtered_org = (scope_type == "organization" and scope_filter not in ("", "none"))
        org_wide = ((scope_type == "organization" and not filtered_org)
                    or (scope_type == "projects" and bool(self.ws.get("scan_all_projects", True))))
        if self.selected_project == "all" and org_wide:
            scoped.project_filter = None
            excluded = tuple(sorted(self.excluded_projects))
            scoped.exclude_projects = excluded or None
        else:
            scoped.project_filter = tuple(self.projects)
            scoped.exclude_projects = None
        return scoped

    def billing_source(self, warn_unconfigured=False):
        b = self.ws["billing"]
        label = "bigquery:%s.%s" % (b.get("dataset") or "billing", b.get("table") or "export")
        if not config.billing_configured(self.settings):
            if warn_unconfigured:
                self.warn(label, "not_configured", "The billing export table is not configured.")
            return None
        project = config.billing_project(self.settings)
        try:
            src = self.registry.table_source(project, b["dataset"], b["table"], self.quota_project)
        except GcpError as err:
            if err.kind == "not_found":
                self.warn(label, "table_not_found", "Billing export table not found in dataset %s" % b["dataset"])
            else:
                self.warn_error(label, err, "The billing export table")
            return None
        except ValueError:
            self.warn(label, "not_configured", "The billing export table identifier is invalid.")
            return None
        if src.schema.node("usage_start_time") is None or src.schema.node("cost") is None:
            self.warn(label, "unsupported_schema", "The billing table does not look like a billing export.")
            return None
        return src

    def run(self, tasks):
        return self.gcp.run_parallel(tasks)

    def run_composite(self, tasks):
        """Runs composite tasks (that themselves run queries) on the orchestrator pool."""
        return self.gcp.run_parallel(tasks, pool=self.gcp.orchestrator)

    def memo(self, name, key, fn, ttl=None, fresh=None):
        """Caches fn(child_ctx) per settings version and replays its warnings and sources."""
        def compute():
            child = self.child()
            value = fn(child)
            return value, list(child.warnings), set(child.sources)

        ttl = ttl if ttl is not None else int(self.settings["server"].get("cache_ttl_seconds") or 0)
        cache_key = ("memo", name, self.version, self.selected_project, key)
        want_fresh = _is_refresh_requested(self) if fresh is None else bool(fresh)
        kwargs = {"cacheable": lambda v: not any(w["code"] in TRANSIENT_CODES for w in v[1])}
        if want_fresh:
            kwargs["fresh"] = True
        (value, warnings, sources), _ = self.app.cache.get_or_compute(cache_key, ttl, compute, **kwargs)
        for w in warnings:
            self.warn(w["source"], w["code"], w["message"])
        with self._lock:
            self.sources |= sources
        return value


def describe_error(err, what):
    kind = getattr(err, "kind", "http")
    inner = what[0].lower() + what[1:] if what.startswith("The ") else what
    if kind == "not_found":
        return "not_found", "%s was not found." % what
    if kind == "denied":
        return "access_denied", "Access to %s was denied for the service identity." % inner
    if kind == "credentials":
        return "credentials_unavailable", "Google Cloud credentials are unavailable."
    if kind == "timeout":
        return "timeout", "%s timed out." % what
    if kind == "cost_limit":
        return "cost_limit", "%s exceeded the configured bytes-billed limit." % what
    if kind == "invalid":
        return "query_failed", "%s could not be queried." % what
    if kind in ("conflict", "precondition"):
        return "api_error", "%s rejected the request." % what
    return "upstream_unavailable", "%s is temporarily unavailable." % what


def require_identity_admin(ctx):
    if not ctx.identity.can_write:
        raise ApiError("forbidden", "Administrator privileges are required.")
