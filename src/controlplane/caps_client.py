"""Server-side client for the Caps API (gcp-ai-usage-caps-api), standard library only.

The control plane is a backend-for-frontend here: the browser never talks to the Caps API. Properties:

- TLS 1.2 or newer for https, and HTTP redirects are refused (a misconfigured base URL can never send the API key to
  another host). http is accepted only for a loopback host outside Cloud Run (local tests).
- The API key comes only from the environment (CAPS_API_KEY, mounted from Secret Manager on Cloud Run). It is never
  logged, never put in an error message and never stored in the settings.
- Reads: 15 s timeout (never retried after a timeout), at most 2 retries for idempotent GETs on 429 / 502 / 503 / 504
  and connection errors, with backoff that honours Retry-After. Writes: 180 s timeout, never retried, and they fail closed (CapsApiError, which
  callers turn into HTTP 503). After a successful write the read cache is invalidated.
- One in-process cache per client (shared by every request of the process): identical GETs within 60 s are served from
  memory, and concurrent identical GETs are coalesced into one upstream call. When the Caps API is unreachable, the
  last good response up to an hour old is served with stale=True (degraded mode); there is no local fallback
  computation.
- Feature flag: the client is `configured` only when both CAPS_API_BASE_URL and CAPS_API_KEY are set. Callers keep
  their existing local code path otherwise.
"""

from __future__ import annotations

import base64
import calendar
import concurrent.futures
import contextvars
import email.utils
import hashlib
import json
import logging
import math
import os
import random
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from .cache import is_revalidating

LOG = logging.getLogger("controlplane.caps_client")

READ_TIMEOUT = 15    # a cold read gives up quickly: the last good answer (STALE_TTL) is shown instead of a minute's wait
WRITE_TIMEOUT = 180   # a write that enforces reads deny policies first, which Google Cloud limits per minute
MAX_RETRIES = 2
CACHE_TTL = 60
STALE_TTL = 60 * 60   # degraded mode: last good answer served (marked stale) up to an hour
SWR_TTL = 10 * 60
MAX_PARALLEL = 6
MAX_RETRY_AFTER = 10
RETRY_STATUSES = (429, 502, 503, 504)
UNKNOWN_RESULT = ("The Caps API did not answer in time, so it is not known whether the change was saved. Reload the page and "
                  "check before you try again.")
# A failed upstream call is remembered this long, so requests that waited on it do not call again at once.
FAILURE_MEMORY = 2.0
MAX_CACHE_ENTRIES = 512
USER_AGENT = "ai-control-plane-caps-client/1.0"
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")
_SECRET_RE = re.compile(r"(gcpai_[A-Za-z0-9_\-]+|[Bb]earer\s+[A-Za-z0-9._\-]+)")
_METADATA_IDENTITY_URL = ("http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/"
                          "identity?audience=%s&format=full")
ID_TOKEN_REFRESH_MARGIN = 120.0
ID_TOKEN_DEFAULT_TTL = 300.0
ID_TOKEN_MAX_TTL = 3300.0
ID_TOKEN_MIN_TTL = 30.0
INVOKER_IAM_MODES = ("auto", "true", "false")


class CapsApiError(Exception):
    """A failed Caps API call. `message` is safe to show: it never holds the API key or a raw upstream body."""

    def __init__(self, status, code, message, err_type="api_error"):
        super().__init__("%s %s" % (status, code))
        self.status = int(status)
        self.code = str(code)
        self.err_type = str(err_type)
        self.message = sanitize_message(message)
        self.request_id = None  # X-Request-Id of the failed answer, when the Caps API sent one
        self.retry_after = None  # seconds named by a 429 answer
        self.details = {}       # the other fields of the error object (for example what a refused block would affect)

    @property
    def unavailable(self):
        """True when the Caps API could not be reached or answered with a server-side or rate-limit error."""
        return self.status in (0, 429, 500, 502, 503, 504)


class CapsReply:
    """A GET result: data (the JSON body), stale (served from the degraded-mode copy) and age_seconds."""

    __slots__ = ("data", "stale", "age_seconds")

    def __init__(self, data, stale=False, age_seconds=0):
        self.data = data
        self.stale = bool(stale)
        self.age_seconds = int(age_seconds)


def sanitize_message(text, limit=300):
    """Upstream text without credentials or control characters, truncated."""
    text = _SECRET_RE.sub("[redacted]", str(text or ""))
    text = re.sub(r"[\x00-\x1f\x7f]", " ", text)
    return text[:limit]


def validate_base_url(url, environ=None):
    """Returns the normalized base URL (no trailing slash) or raises ValueError. https only; http only for a loopback
    host and never on Cloud Run. No credentials, query, fragment or path."""
    environ = os.environ if environ is None else environ
    raw = (url or "").strip()
    if not raw:
        return ""
    if len(raw) > 300 or re.search(r"[\x00-\x20\x7f]", raw):
        raise ValueError("CAPS_API_BASE_URL is not a valid URL")
    parts = urllib.parse.urlsplit(raw)
    if parts.username is not None or parts.password is not None or parts.query or parts.fragment:
        raise ValueError("CAPS_API_BASE_URL must not contain credentials, a query or a fragment")
    if parts.path not in ("", "/") or not parts.hostname:
        raise ValueError("CAPS_API_BASE_URL must be a base URL such as https://caps-api.example.com")
    try:
        parts.port  # noqa: B018 - raises ValueError on an invalid port
    except ValueError:
        raise ValueError("CAPS_API_BASE_URL has an invalid port")
    if parts.scheme == "https":
        return raw.rstrip("/")
    if parts.scheme == "http" and parts.hostname in LOOPBACK_HOSTS and not environ.get("K_SERVICE"):
        return raw.rstrip("/")
    raise ValueError("CAPS_API_BASE_URL must use https (http is accepted only for a loopback host in local tests)")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # pylint: disable=too-many-arguments
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)


def _cache_key(path, params):
    clean = tuple(sorted((str(k), _param_text(v)) for k, v in (params or {}).items() if v is not None and v != ""))
    return (path, clean)


def _param_text(value):
    if value is True:
        return "true"
    if value is False:
        return "false"
    return str(value)


def _asks_fresh(params):
    """True when a GET carries the Caps fresh=true query parameter."""
    return isinstance(params, dict) and _param_text(params.get("fresh")).lower() in ("true", "1")


def _retry_after(headers, cap=MAX_RETRY_AFTER):
    """Seconds from a Retry-After header (delta seconds or HTTP date), capped, or None."""
    raw = (headers.get("Retry-After") if headers is not None else None) or ""
    raw = raw.strip()
    if not raw:
        return None
    if raw.isdigit():
        return min(cap, int(raw))
    try:
        when = email.utils.parsedate_to_datetime(raw)
    except (TypeError, ValueError):
        return None
    if when is None:
        return None
    ts = calendar.timegm(when.utctimetuple()) if when.tzinfo is None else when.timestamp()
    return max(0.0, min(cap, ts - time.time()))


def _invoker_iam_mode(environ):
    raw = str((environ or {}).get("CAPS_API_INVOKER_IAM") or "auto").strip().lower()
    if raw in ("", "auto"):
        return "auto"
    if raw in ("1", "true", "yes", "on"):
        return "true"
    if raw in ("0", "false", "no", "off"):
        return "false"
    LOG.warning("ignoring invalid CAPS_API_INVOKER_IAM=%r; defaulting to auto", raw)
    return "auto"


def _jwt_exp(token):
    """Extracts the numeric `exp` claim from an OIDC ID token payload (for cache TTL only), or None."""
    if not isinstance(token, str) or token.count(".") != 2:
        return None
    try:
        seg = token.split(".")[1]
        seg += "=" * (-len(seg) % 4)
        claims = json.loads(base64.urlsafe_b64decode(seg.encode("ascii")).decode("utf-8"))
        exp = claims.get("exp") if isinstance(claims, dict) else None
        if isinstance(exp, (int, float)) and not isinstance(exp, bool):
            return float(exp)
    except Exception:  # pylint: disable=broad-except
        return None
    return None


def _is_caps_json_error(raw):
    """True when an HTTP error body is a Caps API JSON error envelope ({"error": {...}})."""
    stripped = (raw or "").lstrip()
    if not stripped.startswith("{"):
        return False
    try:
        parsed = json.loads(stripped)
    except ValueError:
        return False
    return isinstance(parsed, dict) and isinstance(parsed.get("error"), dict)


def _fetch_google_id_token(audience, on_gce=True):
    """Mints a Google OIDC ID token for `audience`. Tries the GCE/Cloud Run metadata server first when on GCE/Cloud
    Run, then falls back to google.oauth2.id_token.fetch_id_token (ADC / impersonated credentials)."""
    last_err = None
    if on_gce:
        url = _METADATA_IDENTITY_URL % urllib.parse.quote(audience, safe="")
        req = urllib.request.Request(url, headers={"Metadata-Flavor": "Google"})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:  # nosec B310 - fixed metadata server URL
                tok = resp.read(16384).decode("utf-8").strip()
            if tok and tok.count(".") == 2:
                return tok
        except Exception as err:  # pylint: disable=broad-except
            last_err = err
    try:
        from google.auth.transport import requests as ga_requests  # lazy import
        from google.oauth2 import id_token as google_id_token
        tok = google_id_token.fetch_id_token(ga_requests.Request(), audience)
        if isinstance(tok, str) and tok.strip():
            return tok.strip()
    except Exception as err:  # pylint: disable=broad-except
        last_err = err
    raise RuntimeError("ID token unavailable (%s)" % (type(last_err).__name__ if last_err else "empty"))


class CapsClient:
    """See the module docstring. One instance per process (App.caps_client)."""

    def __init__(self, base_url="", api_key="", *, environ=None, read_timeout=READ_TIMEOUT,
                 write_timeout=WRITE_TIMEOUT, max_retries=MAX_RETRIES, cache_ttl=CACHE_TTL, stale_ttl=STALE_TTL,
                 swr_ttl=0, sleep=time.sleep, clock=time.monotonic, wall_clock=time.time,
                 id_token_fetcher=None):
        env = os.environ if environ is None else environ
        self.base_url = validate_base_url(base_url, env)
        self._api_key = (api_key or "").strip()
        self.read_timeout = read_timeout
        self.write_timeout = write_timeout
        self.max_retries = max(0, int(max_retries))
        self.cache_ttl = cache_ttl
        self.stale_ttl = max(stale_ttl, cache_ttl)
        self.swr_ttl = min(self.stale_ttl, max(0, int(swr_ttl or 0)))
        self._sleep = sleep
        self._clock = clock
        self._wall_clock = wall_clock
        self._on_cloud_run = bool(env.get("K_SERVICE"))
        self._has_gce_metadata = bool(env.get("K_SERVICE") or env.get("GCE_METADATA_HOST"))
        self._invoker_iam_mode = _invoker_iam_mode(env)
        self._use_invoker_iam = (
            self._invoker_iam_mode == "true"
            or (self._invoker_iam_mode == "auto" and self._on_cloud_run)
        ) and self._is_https_remote()
        self._id_token_fetcher = id_token_fetcher
        self._id_token_lock = threading.Lock()
        self._id_token_cache = None  # (expires_at_mono, token)
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self._opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirect())
        self._lock = threading.Lock()
        self._entries = {}      # key -> (fetched_at, data)
        self._failures = {}     # key -> (failed_at, CapsApiError)
        self._key_locks = {}
        self._refreshing = set()
        self._swr_sem = threading.Semaphore(MAX_PARALLEL)
        self._generation = 0
        self.upstream_calls = 0  # number of HTTP attempts (tests and diagnostics)
        # Monotonic time of the last write (successful or not): status reads shortly after a write ask the Caps API for
        # fresh data (fresh=true), so the page shows the change at once.
        self.last_write_at = None

    def _origin(self):
        if not self.base_url:
            return ""
        parts = urllib.parse.urlsplit(self.base_url)
        return "%s://%s" % (parts.scheme, parts.netloc) if (parts.scheme and parts.netloc) else ""

    def _is_https_remote(self):
        if not self.base_url:
            return False
        parts = urllib.parse.urlsplit(self.base_url)
        return parts.scheme == "https" and (parts.hostname or "").lower() not in LOOPBACK_HOSTS

    def _get_id_token(self, force_refresh=False):
        """Returns a cached Google OIDC ID token for the Caps API origin audience (exp - 120s TTL, thread-safe)."""
        audience = self._origin()
        if not audience or not self._is_https_remote():
            return None
        now = self._clock()
        with self._id_token_lock:
            if not force_refresh and self._id_token_cache is not None and self._id_token_cache[0] > now:
                return self._id_token_cache[1]
            fetcher = self._id_token_fetcher
            if fetcher is not None:
                tok = str(fetcher(audience) or "").strip()
                if not tok:
                    raise RuntimeError("ID token fetcher returned empty token")
            else:
                tok = _fetch_google_id_token(audience, on_gce=self._has_gce_metadata)
            exp = _jwt_exp(tok)
            if exp is not None:
                remaining = exp - self._wall_clock() - ID_TOKEN_REFRESH_MARGIN
                ttl = max(0.0, min(ID_TOKEN_MAX_TTL, remaining))
                if ttl > 0:
                    ttl = max(ID_TOKEN_MIN_TTL, ttl) if remaining >= ID_TOKEN_MIN_TTL else remaining
            else:
                ttl = ID_TOKEN_DEFAULT_TTL
            if ttl > 0:
                self._id_token_cache = (self._clock() + ttl, tok)
            else:
                self._id_token_cache = None
            return tok

    def __repr__(self):  # never shows the key
        return "CapsClient(base_url=%r, configured=%s)" % (self.base_url, self.configured)

    @property
    def configured(self):
        return bool(self.base_url and self._api_key)

    @property
    def key_fingerprint(self):
        return hashlib.sha256(self._api_key.encode("utf-8")).hexdigest()[:12] if self._api_key else ""

    @staticmethod
    def quote(segment):
        return urllib.parse.quote(str(segment), safe="")

    # -- cache -----------------------------------------------------------------------------------------------
    def invalidate(self, prefix=None):
        """Drops cached GET responses (all, or those whose path starts with prefix), including the degraded-mode
        copies: after a write, older data must not be shown as current."""
        with self._lock:
            self._generation += 1
            for key in [k for k in self._entries if prefix is None or k[0].startswith(prefix)]:
                del self._entries[key]
            for key in [k for k in self._failures if prefix is None or k[0].startswith(prefix)]:
                del self._failures[key]

    def _key_lock(self, key):
        with self._lock:
            lock = self._key_locks.get(key)
            if lock is None:
                if len(self._key_locks) > 4096:
                    self._key_locks = {k: v for k, v in self._key_locks.items() if v.locked()}
                lock = threading.Lock()
                self._key_locks[key] = lock
            return lock

    def _lookup(self, key):
        with self._lock:
            return self._entries.get(key)

    def _store(self, key, data, generation):
        with self._lock:
            if generation != self._generation:
                return  # a write invalidated the cache while this read was in flight
            self._entries[key] = (self._clock(), data)
            self._failures.pop(key, None)
            while len(self._entries) > MAX_CACHE_ENTRIES:
                oldest = min(self._entries, key=lambda k: self._entries[k][0])
                del self._entries[oldest]

    def _schedule_refresh(self, key, path, params, generation):
        """Triggers a single-flight background GET to refresh an SWR-served cache entry."""
        with self._lock:
            if key in self._refreshing or generation != self._generation:
                return False
            if not self._swr_sem.acquire(blocking=False):
                return False
            self._refreshing.add(key)

        params_copy = dict(params) if params else None

        def _bg():
            try:
                data = self._call("GET", path, params=params_copy)
                self._store(key, data, generation)
            except CapsApiError as err:
                with self._lock:
                    if generation == self._generation:
                        self._failures[key] = (self._clock(), err)
                        if not err.unavailable:
                            # Auth / client errors (400/401/403/404) must never stay hidden behind a cached copy.
                            self._entries.pop(key, None)
            except Exception:  # pylint: disable=broad-except
                LOG.debug("caps background SWR refresh failed path=%s", path, exc_info=True)
            finally:
                with self._lock:
                    self._refreshing.discard(key)
                self._swr_sem.release()

        threading.Thread(target=_bg, name="caps-swr", daemon=True).start()
        return True

    # -- public calls ------------------------------------------------------------------------------------------
    def get(self, path, params=None, fresh=False):
        """GET a /v1/ path. Returns a CapsReply; raises CapsApiError when the call fails and no copy younger than
        stale_ttl exists (or the error is not an availability error, such as 400/401/403/404)."""
        self._require(path)
        key = _cache_key(path, params)
        hit = self._lookup(key)
        now = self._clock()
        if hit is not None and not fresh:
            age = now - hit[0]
            if age < self.cache_ttl:
                return CapsReply(hit[1], False, age)
            if self.swr_ttl > self.cache_ttl and age < self.swr_ttl and not is_revalidating():
                with self._lock:
                    failed = self._failures.get(key)
                    generation = self._generation
                if failed is None or now - failed[0] >= FAILURE_MEMORY:
                    self._schedule_refresh(key, path, params, generation)
                    return CapsReply(hit[1], False, age)
        with self._key_lock(key):
            hit = self._lookup(key)
            now = self._clock()
            if hit is not None and not fresh and now - hit[0] < self.cache_ttl:
                return CapsReply(hit[1], False, now - hit[0])
            with self._lock:
                failed = self._failures.get(key)
                generation = self._generation
            if failed is not None and now - failed[0] < FAILURE_MEMORY:
                return self._degrade(key, failed[1])
            fresh_param = _asks_fresh(params)
            try:
                # A fresh=true read makes the Caps API recompute (live deny policies, usage) and can take longer than
                # the read timeout. Retrying it recomputes again, so it gets one attempt; on a timeout or availability
                # error the same read without fresh=true follows at once. The Caps API keeps the answer it computed for
                # the abandoned call (and drops its own caches on every write), so that read is current and fast,
                # instead of three timed-out attempts (60 s) and then the pre-write copy.
                data = self._call("GET", path, params=params, max_attempts=1 if fresh_param else None)
            except CapsApiError as err:
                if fresh_param and err.unavailable:
                    relaxed = {k: v for k, v in params.items() if k != "fresh"}
                    try:
                        data = self._call("GET", path, params=relaxed, max_attempts=2)
                    except CapsApiError as err2:
                        with self._lock:
                            self._failures[key] = (self._clock(), err2)
                        return self._degrade(key, err2)
                    LOG.info("caps fresh read failed path=%s code=%s; served the regular read", path, err.code)
                    self._store(key, data, generation)
                    return CapsReply(data, False, 0)
                with self._lock:
                    self._failures[key] = (self._clock(), err)
                return self._degrade(key, err)
            self._store(key, data, generation)
            return CapsReply(data, False, 0)

    def get_all(self, path, params=None, data_key="data", max_pages=20, fresh=False):
        """GET every page of a Caps list (has_more / next_cursor). Returns a CapsReply whose data is the first page's
        envelope with `data` holding all items and `truncated` True when max_pages was reached. fresh skips the local
        cache only; callers add the fresh=true query parameter themselves where the operation declares it."""
        items = []
        stale = False
        age = 0
        cursor = None
        first = None
        truncated = False
        for page_no in range(max_pages):
            page_params = dict(params or {})
            if cursor:
                page_params["cursor"] = cursor
            reply = self.get(path, page_params, fresh=fresh)
            stale = stale or reply.stale
            age = max(age, reply.age_seconds)
            page = reply.data if isinstance(reply.data, dict) else {}
            if first is None:
                first = dict(page)
            items.extend(page.get(data_key) or [])
            cursor = page.get("next_cursor")
            if not page.get("has_more") or not cursor:
                break
            if page_no == max_pages - 1:
                truncated = True
        out = dict(first or {})
        out[data_key] = items
        out["truncated"] = truncated
        return CapsReply(out, stale, age)

    def write(self, method, path, body=None, headers=None, *, params=None, invalidate=True):
        """PUT / POST / DELETE: one attempt (never retried), 180 s timeout, raises CapsApiError on any failure
        (fail closed). Unless invalidate=False (read-only POSTs such as policy preview or dryRun PUTs), the read cache
        is invalidated."""
        return self.write_ex(method, path, body=body, headers=headers, params=params, invalidate=invalidate)[0]

    def write_ex(self, method, path, body=None, headers=None, *, params=None, invalidate=True):
        """write() that also returns the Caps request id: (data, request_id). request_id is the X-Request-Id answer
        header (the id the Caps API logs the call under), or None without one. A failed call raises CapsApiError whose
        request_id is set the same way."""
        method = method.upper()
        if method not in ("PUT", "POST", "DELETE", "PATCH"):
            raise ValueError("write() is for PUT, POST, PATCH and DELETE")
        self._require(path)
        meta = {}
        try:
            data = self._call(method, path, params=params, body=body, headers=headers, meta=meta)
            return data, meta.get("request_id")
        finally:
            if invalidate:
                # Even a failed write may have changed state upstream (for example a timeout after the commit).
                self.last_write_at = self._clock()
                self.invalidate()

    def written_within(self, seconds):
        """True when this client made a write in the last `seconds` seconds."""
        at = self.last_write_at
        return at is not None and self._clock() - at < seconds

    def run_parallel(self, tasks, max_workers=MAX_PARALLEL):
        """Runs {name: fn} on a small thread pool (at most 6 Caps calls at a time) and returns
        {name: (True, value) | (False, exception)}. Context variables are copied into each worker."""
        results = {}
        if not tasks:
            return results
        workers = max(1, min(int(max_workers), MAX_PARALLEL, len(tasks)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="caps") as pool:
            futures = {}
            for name, fn in tasks.items():
                ctx = contextvars.copy_context()
                futures[pool.submit(ctx.run, fn)] = name
            for fut in concurrent.futures.as_completed(futures):
                name = futures[fut]
                try:
                    results[name] = (True, fut.result())
                except Exception as err:  # pylint: disable=broad-except
                    results[name] = (False, err)
        return results

    # -- internals -------------------------------------------------------------------------------------------
    def _require(self, path):
        if not self.configured:
            raise CapsApiError(503, "caps_api_not_configured", "The Caps API is not configured.",
                               "configuration_error")
        if not isinstance(path, str) or not path.startswith("/v1/") or ".." in path or "?" in path or "#" in path:
            raise ValueError("Caps API paths must start with /v1/ and carry no query string")

    def _degrade(self, key, err):
        hit = self._lookup(key)
        if err.unavailable and hit is not None:
            age = self._clock() - hit[0]
            if age < self.stale_ttl:
                LOG.warning("caps api unavailable path=%s code=%s; serving cached copy age_s=%d", key[0], err.code,
                            int(age))
                return CapsReply(hit[1], True, age)
        raise err

    def _call(self, method, path, params=None, body=None, headers=None, meta=None, max_attempts=None):
        query = ""
        if params:
            clean = {str(k): _param_text(v) for k, v in params.items() if v is not None and v != ""}
            if clean:
                query = "?" + urllib.parse.urlencode(sorted(clean.items()))
        url = self.base_url + path + query
        req_headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
        for name, value in (headers or {}).items():
            if str(name).lower() not in ("authorization", "x-serverless-authorization", "host"):
                req_headers[name] = value
        payload = None
        if body is not None:
            payload = json.dumps(body, allow_nan=False).encode("utf-8")
            req_headers["Content-Type"] = "application/json"
        read = method == "GET"
        attempts = (self.max_retries + 1) if read else 1
        if read and max_attempts is not None:
            attempts = max(1, min(attempts, int(max_attempts)))
        timeout = self.read_timeout if read else self.write_timeout
        last = None
        invoker_retried = False
        attempt = 0
        while attempt < attempts:
            req = urllib.request.Request(url, data=payload, headers=req_headers, method=method)
            # Added separately so credentials are never part of req_headers (which callers could log).
            req.add_unredirected_header("Authorization", "Bearer " + self._api_key)
            sent_id_token = False
            if self._invoker_iam_mode != "false" and self._use_invoker_iam and self._is_https_remote():
                try:
                    id_tok = self._get_id_token()
                except Exception as tok_err:  # pylint: disable=broad-except
                    LOG.warning("caps api invoker ID token mint failed mode=%s reason=%s",
                                self._invoker_iam_mode, type(tok_err).__name__)
                    if self._invoker_iam_mode == "true":
                        raise CapsApiError(
                            503,
                            "caps_api_invoker_denied",
                            "Could not mint a Google OIDC ID token for the Caps API. Check the runtime service "
                            "account and roles/run.invoker.",
                            "upstream_error",
                        )
                    id_tok = None
                if id_tok:
                    req.add_unredirected_header("X-Serverless-Authorization", "Bearer " + id_tok)
                    sent_id_token = True
            delay = None
            with self._lock:
                self.upstream_calls += 1
            try:
                with self._opener.open(req, timeout=timeout) as resp:  # nosec B310 - https or loopback only
                    if meta is not None:
                        meta["request_id"] = _request_id(resp.headers)
                    raw = resp.read()
                    try:
                        return json.loads(raw.decode("utf-8")) if raw else {}
                    except ValueError:
                        raise CapsApiError(502, "caps_api_bad_response", "The Caps API returned invalid JSON.",
                                           "upstream_error")
            except urllib.error.HTTPError as err:
                last, is_json_err = self._http_error_ex(err)
                last.request_id = _request_id(err.headers)
                if meta is not None:
                    meta["request_id"] = last.request_id
                if err.code in (401, 403) and not is_json_err:
                    # Cloud Run IAM edge (run.managed.requireInvokerIam) returns non-JSON 401/403 before the
                    # request ever reaches the Caps API container. In auto mode, enable ID tokens and retry once;
                    # if a cached token received a non-JSON 401, force-refresh once before failing.
                    should_retry_invoker = (
                        not invoker_retried
                        and self._is_https_remote()
                        and (
                            (self._invoker_iam_mode == "auto" and not sent_id_token)
                            or (sent_id_token and err.code == 401 and self._invoker_iam_mode != "false")
                        )
                    )
                    if should_retry_invoker:
                        invoker_retried = True
                        try:
                            id_tok = self._get_id_token(force_refresh=True)
                        except Exception as tok_err:  # pylint: disable=broad-except
                            LOG.warning("caps api edge %d detected; ID token mint failed reason=%s",
                                        err.code, type(tok_err).__name__)
                            id_tok = None
                        if id_tok:
                            self._use_invoker_iam = True
                            LOG.info("caps api edge %d detected; retrying with X-Serverless-Authorization ID token",
                                     err.code)
                            continue
                    raise CapsApiError(
                        err.code,
                        "caps_api_invoker_denied",
                        "The Caps API Cloud Run service rejected the request at the IAM layer (HTTP %d). Grant "
                        "roles/run.invoker to the control plane runtime service account." % err.code,
                        "upstream_error",
                    )
                if read and err.code in RETRY_STATUSES:
                    delay = _retry_after(err.headers)
                else:
                    raise last
            except CapsApiError:
                raise
            except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as err:
                reason = getattr(err, "reason", err)
                timed_out = isinstance(reason, TimeoutError) or "timed out" in str(reason).lower()
                last = CapsApiError(0, "caps_api_timeout" if timed_out else "caps_api_unreachable",
                                    "The Caps API timed out." if timed_out else "The Caps API could not be reached.",
                                    "upstream_error")
                if not read:
                    raise last
                if timed_out:
                    # A read that ran into the timeout is not retried: the Caps API is busy, and more attempts only
                    # hold the page before the last good copy is shown anyway (connection errors, 429 and 5xx answers
                    # come back fast and keep their retries).
                    raise last
            attempt += 1
            if attempt < attempts:
                if delay is None:
                    delay = min(MAX_RETRY_AFTER, 0.5 * (2 ** (attempt - 1))) + random.uniform(0, 0.25)  # nosec B311
                self._sleep(delay)
        raise last

    @staticmethod
    def _http_error_ex(err):
        try:
            raw = err.read().decode("utf-8", "replace")
        except Exception:  # pylint: disable=broad-except
            raw = ""
        is_json_err = _is_caps_json_error(raw)
        info = {}
        if is_json_err:
            try:
                parsed = json.loads(raw)
                info = parsed["error"]
            except (ValueError, KeyError, TypeError):
                info = {}
                is_json_err = False
        if 300 <= err.code < 400:
            return CapsApiError(502, "caps_api_redirect_refused", "The Caps API answered with a redirect, which is "
                                                                   "refused.", "upstream_error"), False
        code = str(info.get("code") or "http_%d" % err.code)
        out = CapsApiError(err.code, code, info.get("message") or "The Caps API request failed (HTTP %d)." % err.code,
                           str(info.get("type") or "api_error"))
        ra = _retry_after(err.headers, cap=3600)
        out.retry_after = int(math.ceil(ra)) if ra is not None else None
        out.details = {k: v for k, v in info.items() if k not in ("code", "message", "type", "details")}
        if isinstance(info.get("details"), dict):
            out.details.update(info["details"])
        return out, is_json_err

    @classmethod
    def _http_error(cls, err):
        return cls._http_error_ex(err)[0]


_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._:\-]{1,80}\Z")


def _request_id(headers):
    """The X-Request-Id of a Caps answer when it looks like an id (letters, digits, . _ : -; at most 80), else None."""
    raw = ((headers.get("X-Request-Id") if headers is not None else None) or "").strip()
    return raw if _REQUEST_ID_RE.match(raw) else None


# HTTP 409 codes of the Caps API that the pages act on, with the (translated) sentence to show; None = its own.
PASSED_CODES = {
    "protected_principal": None,
    "service_account_confirmation_required": "This can stop an application that uses the service account. Confirm the "
                                             "impact first.",
    "enforcer_not_ready": "The Caps API enforcer job has not run since the upgrade to 1.9.0, so this change was "
                          "refused. Run the enforcer job once, then try again.",
}


def api_error_for(err, saving=False):
    """The ACP API error for a failed Caps call made on behalf of a write route (fail closed): HTTP 503 when the Caps
    API is unreachable, rate limited, failing, not configured or refuses the control plane's own key (401/403); the
    caller's mistakes (400 / 404 / 409) keep their meaning. Messages never include the key."""
    from .httpkit import ApiError  # local import keeps this module free of server dependencies
    # 412 (stale etag) and 422 (unprocessable, lockout_prevented, outside the workspace scope) are the caller's to
    # fix as well: answering them with "unavailable, try again later" sent administrators into pointless retries.
    caller = {400: "bad_request", 404: "not_found", 409: "conflict", 412: "conflict", 422: "bad_request"}
    if isinstance(err, CapsApiError) and err.status == 409 and err.code in PASSED_CODES:
        return ApiError(err.code, PASSED_CODES[err.code] or "Caps API: %s" % err.message, details=err.details)
    if isinstance(err, CapsApiError) and err.status in caller:
        details = dict(err.details) if isinstance(err.details, dict) else {}
        if err.code and "code" not in details:
            details["code"] = err.code
        return ApiError(caller[err.status], "Caps API: %s" % err.message, details=details or None)
    if isinstance(err, CapsApiError) and err.code == "caps_api_invoker_denied":
        LOG.warning("caps api Cloud Run invoker IAM denied status=%d code=%s (grant roles/run.invoker on the "
                    "Caps API Cloud Run service to the control plane runtime service account; check "
                    "CAPS_API_INVOKER_IAM)", err.status, err.code)
        return ApiError(
            "unavailable",
            "The Caps API rejected this service at Cloud Run IAM (missing roles/run.invoker). Grant "
            "roles/run.invoker on the Caps API service to the control plane runtime service account.",
            details={"code": "caps_api_invoker_denied"},
        )
    if isinstance(err, CapsApiError) and err.status in (401, 403):
        # Same (translated) message for the page; the log names the real cause for the operator.
        LOG.warning("caps api refused the control plane key status=%d code=%s (check CAPS_API_KEY and its "
                    "caps:write scope)", err.status, err.code)
    if saving and isinstance(err, CapsApiError) and (err.code == "caps_api_timeout" or err.status == 504):
        # The Caps API may have finished the write after the wait ended, so "not applied" would be a guess.
        return ApiError("unavailable", UNKNOWN_RESULT, details={"resultUnknown": True})
    if isinstance(err, CapsApiError) and err.status == 429:
        return ApiError("unavailable", "The Caps API received too many requests, so nothing was saved. Try again in "
                                       "%d seconds." % (err.retry_after or 60))
    return ApiError("unavailable", "The Caps API is unavailable, so the change was not applied. Try again later.")


def from_settings(settings, environ=None):
    """A client for the effective settings (caps_api.*) and the environment key CAPS_API_KEY. An invalid base URL
    is logged (without the key) and yields an unconfigured client, so the local code paths stay in use."""
    environ = os.environ if environ is None else environ
    cfg = (settings or {}).get("caps_api") or {}
    base = cfg.get("base_url") or ""
    key = environ.get("CAPS_API_KEY") or ""
    raw_swr = cfg.get("swr_ttl_seconds")
    kwargs = {"read_timeout": int(cfg.get("read_timeout_seconds") or READ_TIMEOUT),
              "write_timeout": int(cfg.get("write_timeout_seconds") or WRITE_TIMEOUT),
              "max_retries": int(cfg.get("max_retries") if cfg.get("max_retries") is not None else MAX_RETRIES),
              "cache_ttl": int(cfg.get("cache_ttl_seconds") or CACHE_TTL),
              "stale_ttl": int(cfg.get("stale_ttl_seconds") or STALE_TTL),
              "swr_ttl": int(raw_swr) if raw_swr is not None else SWR_TTL}
    try:
        return CapsClient(base, key, environ=environ, **kwargs)
    except ValueError as err:
        LOG.error("caps api disabled: %s", err)
        return CapsClient("", "", environ=environ)


def client_for(ctx):
    """The process client of a request context, or None when the Caps API is not configured (callers then keep the
    local code path)."""
    client = getattr(getattr(ctx, "app", None), "caps_client", None)
    return client if (client is not None and client.configured) else None
