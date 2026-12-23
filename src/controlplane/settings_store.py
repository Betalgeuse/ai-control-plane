"""Persistence of UI-managed settings overrides and telemetry connectors.

The store persists ONLY overrides:
{"version": 1, "overrides": {...nested...}, "connectors": [...], "updatedAt": "...", "updatedBy": "...",
 "auth": {"requests": [...], "lastLogin": {...}, "revoked": {...}},
 "governance": {"exceptions": [...], "suspensions": [...], "notified": {...}, "lastRun": {...}}}
The "auth" part (Google sign-in access requests, last sign-in times and per-account session
revocation epochs) and the "governance" part (Antigravity per-user exception rules, suspension
records and enforcement run summaries) are internal: they are never returned by the settings API
and changing them does not invalidate cached data.
Backends: file (atomic temp+rename, directory 0700, file 0600), gcs (JSON API with
ifGenerationMatch optimistic concurrency) and memory. Settings are reloaded from the
store every 30 seconds for multi-instance consistency.
"""

from __future__ import annotations

import collections
import copy
try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None
import json
import logging
import os
import re
import tempfile
import threading
import time
import urllib.parse

from . import config, identity
from .httpkit import ApiError, now_iso

LOG = logging.getLogger("controlplane.settings")

RELOAD_SECONDS = 30
# Between full reloads a cheap generation probe (object metadata only) runs at most this often, so a settings or
# auth change saved on another Cloud Run instance (account deleted, role changed, session revoked, module toggled)
# applies here within a few seconds instead of up to RELOAD_SECONDS.
GENERATION_PROBE_SECONDS = 3
ACCOUNT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._@\-]{1,127}\Z")
# OAuth client connected in Settings > Access control: Google web client ID and the Secret Manager version that holds
# its client secret (the secret value never enters the settings store).
OAUTH_CLIENT_ID_RE = re.compile(r"^[0-9]{6,32}-[a-z0-9]{8,64}\.apps\.googleusercontent\.com\Z")
SECRET_VERSION_RE = re.compile(r"^projects/[A-Za-z0-9._:-]{1,64}/secrets/[A-Za-z0-9_-]{1,255}/versions/[0-9]{1,12}\Z")
EMPTY_AUTH = {"requests": [], "lastLogin": {}, "revoked": {}, "accounts": {}, "blocked": {}}
EMPTY_GOVERNANCE = {"exceptions": [], "suspensions": [], "notified": {}, "lastRun": None, "lastScheduledRun": None}
EMPTY_PRICING = {"syncedAt": None, "syncedBy": None, "lastAttemptAt": None, "trigger": None, "fx": None, "models": {},
                 "unitPrices": [], "sources": [], "alerts": [], "lastError": None, "catalogServices": [],
                 "storage": None}
EMPTY_DOC = {"version": 1, "overrides": {}, "connectors": [], "updatedAt": None, "updatedBy": None,
             "auth": EMPTY_AUTH, "governance": EMPTY_GOVERNANCE, "pricing": EMPTY_PRICING}
MAX_ACCESS_REQUESTS = 200
MAX_AUTH_ENTRIES = 5000
MAX_GOVERNANCE_ENTRIES = 5000
REVOCATION_RETENTION_MS = 8 * 24 * 3600 * 1000  # longer than the maximum session lifetime (7 days)
EXCEPTION_TYPES = ("allow", "block", "limit")
SUSPENSION_TRIGGERS = ("auto", "review", "admin", "bulk", "unblock")
CAP_REASONS = ("tokens", "requests", "cost", "budget", "credit", "paid", "unit_budget")
MAX_DENY_ATTACHMENTS = 5000
DENY_ATTACHMENT_RE = re.compile(r"^cloudresourcemanager\.googleapis\.com/(?:organizations/[0-9]{1,30}"
                                r"|folders/[0-9]{1,30}|projects/[a-z0-9][a-z0-9.:\-]{4,99})$")


def _valid_account_key(key):
    return isinstance(key, str) and bool(config.EMAIL_RE.match(key) or ACCOUNT_ID_RE.match(key))


def _clean_roles(values, limit=40):
    if not isinstance(values, list):
        return []
    out = []
    for item in values[:limit]:
        role = str(item or "").strip()
        if config.ROLE_RE.match(role) and role not in out:
            out.append(role)
    return out


def sanitize_auth(auth):
    """Bounded, type-checked copy of the internal sign-in state."""
    auth = auth if isinstance(auth, dict) else {}
    requests = []
    seen = set()
    for item in auth.get("requests") or []:
        if not isinstance(item, dict):
            continue
        email = str(item.get("email") or "").strip().lower()
        if not config.EMAIL_RE.match(email) or email in seen:
            continue
        seen.add(email)
        requests.append({"email": email, "name": str(item.get("name") or "")[:120],
                         "requestedAt": str(item.get("requestedAt") or "")[:40]})
    requests = requests[-MAX_ACCESS_REQUESTS:]
    last_login_items = []
    for email, when in (auth.get("lastLogin") or {}).items():
        if _valid_account_key(email) and isinstance(when, str):
            last_login_items.append((email, when[:40]))
    last_login_items.sort(key=lambda kv: (kv[1], kv[0]))
    last_login = dict(last_login_items[-MAX_AUTH_ENTRIES:])

    revoked_items = []
    floor = int(time.time() * 1000) - REVOCATION_RETENTION_MS
    for email, epoch in (auth.get("revoked") or {}).items():
        if _valid_account_key(email) and isinstance(epoch, int) and not isinstance(epoch, bool) and epoch > floor:
            revoked_items.append((email, epoch))
    revoked_items.sort(key=lambda kv: (kv[1], kv[0]))
    revoked = dict(revoked_items[-MAX_AUTH_ENTRIES:])

    account_items = {}
    for acct, meta in (auth.get("accounts") or {}).items():
        key = str(acct or "").strip().lower()
        if not _valid_account_key(key) or not isinstance(meta, dict):
            continue
        role = "admin" if meta.get("role") == "admin" or key == "admin" else "viewer"
        pw_hash = str(meta.get("passwordHash") or "")[:256]
        name = str(meta.get("name") or "")[:120]
        updated_at = str(meta.get("updatedAt") or "")[:40]
        account_items[key] = {"role": role, "passwordHash": pw_hash, "name": name, "updatedAt": updated_at}
    if len(account_items) > MAX_AUTH_ENTRIES:
        admin_entry = account_items.pop("admin", None)
        limit = MAX_AUTH_ENTRIES - (1 if admin_entry is not None else 0)
        kept_accts = sorted(account_items.items(), key=lambda kv: (kv[1].get("updatedAt") or "", kv[0]))[-limit:]
        accounts = dict(kept_accts)
        if admin_entry is not None:
            accounts["admin"] = admin_entry
    else:
        accounts = account_items

    blocked_items = {}
    for email, meta in (auth.get("blocked") or {}).items():
        key = str(email or "").strip().lower()
        if not _valid_account_key(key) or not isinstance(meta, dict):
            continue
        blocked_items[key] = {
            "at": str(meta.get("at") or "")[:40],
            "by": str(meta.get("by") or "")[:254],
            "note": str(meta.get("note") or "")[:200],
            "removedRoles": _clean_roles(meta.get("removedRoles")),
            "restoreRoles": _clean_roles(meta.get("restoreRoles")),
        }
    if len(blocked_items) > MAX_AUTH_ENTRIES:
        blocked = dict(sorted(blocked_items.items(), key=lambda kv: (kv[1].get("at") or "", kv[0]))[-MAX_AUTH_ENTRIES:])
    else:
        blocked = blocked_items
    out = {"requests": requests, "lastLogin": last_login, "revoked": revoked, "accounts": accounts, "blocked": blocked}
    oauth = auth.get("oauth")
    if isinstance(oauth, dict) and OAUTH_CLIENT_ID_RE.match(str(oauth.get("clientId") or "")) and \
            SECRET_VERSION_RE.match(str(oauth.get("secretVersion") or "")):
        out["oauth"] = {"clientId": oauth["clientId"], "secretVersion": oauth["secretVersion"],
                        "updatedAt": str(oauth.get("updatedAt") or "")[:40],
                        "updatedBy": str(oauth.get("updatedBy") or "")[:254]}
    return out


def _opt_str(value, limit=40):
    return value[:limit] if isinstance(value, str) and value else None


def _opt_num(value, lo, hi, integer=False):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value:
        return None
    if value < lo or value > hi:
        return None
    return int(value) if integer else float(value)


def _run_summary(run):
    if not isinstance(run, dict):
        return None
    out = {"at": _opt_str(run.get("at")), "trigger": _opt_str(run.get("trigger"), 20),
           "actor": _opt_str(run.get("actor"), 200), "mode": _opt_str(run.get("mode"), 20),
           "result": _opt_str(run.get("result"), 20)}
    for key in ("blocked", "restored", "disallowed", "review", "failed"):
        out[key] = _opt_num(run.get(key), 0, 10 ** 7, integer=True) or 0
    return out if out["at"] else None


def _person(value):
    """A person key of the governance state: a Google Account e-mail or a workforce principal (identity.py), lower-cased;
    "" for anything else."""
    key = str(value or "").strip().lower()
    return key if (config.EMAIL_RE.match(key) or identity.is_workforce_key(key)) and len(key) <= 600 else ""


def _deny_record(raw):
    """Where the managed deny policy was attached by the last iam_deny run: {"attachments", "policyId", "at",
    "cleanupAt"}; None when absent or empty."""
    if not isinstance(raw, dict):
        return None
    points = []
    for item in raw.get("attachments") or []:
        if isinstance(item, str) and DENY_ATTACHMENT_RE.fullmatch(item) and item not in points:
            points.append(item)
    policy_id = raw.get("policyId")
    out = {"attachments": points[:MAX_DENY_ATTACHMENTS],
           "policyId": policy_id if isinstance(policy_id, str) and config.DENY_POLICY_ID_RE.fullmatch(policy_id)
           else None,
           "at": _opt_str(raw.get("at")), "cleanupAt": _opt_str(raw.get("cleanupAt"))}
    return out if (out["attachments"] or out["at"]) else None


def sanitize_governance(state):
    """Bounded, type-checked copy of the internal Antigravity governance state:
    exceptions  per-user exception rules {email, type allow|block|limit, until, caps, note, createdBy, createdAt}
    suspensions users suspended by the control plane {email, since, until, trigger, by, reasons, usage}; with the
                iam_deny backend also approved (a review decision not applied yet) and hold (stays suspended until
                the end)
    notified    {email: windowStart} users already announced to the webhook for the review queue
    lastRun / lastScheduledRun  summaries of the latest enforcement runs
    deny        where the managed deny policy was attached by the last iam_deny run (see _deny_record).
    markers     counts of the last hand-over of marker roles left by iam_allow_swap (see _marker_record).
    usageEvents real-time enforcement heartbeat: last usage event and last run it started (see _usage_events_record).
    runRequest  why the dashboard started the next enforcement job execution (see _run_request).
    "email" is a person key: an e-mail address or a workforce principal."""
    state = state if isinstance(state, dict) else {}
    exceptions = []
    seen = set()
    for item in state.get("exceptions") or []:
        if not isinstance(item, dict):
            continue
        email = _person(item.get("email"))
        kind = item.get("type")
        if not email or kind not in EXCEPTION_TYPES or email in seen:
            continue
        seen.add(email)
        exceptions.append({
            "email": email, "type": kind, "until": _opt_str(item.get("until")),
            "tokenCap": _opt_num(item.get("tokenCap"), 0, 10 ** 12, integer=True) if kind == "limit" else None,
            "requestCap": _opt_num(item.get("requestCap"), 0, 10 ** 9, integer=True) if kind == "limit" else None,
            "costCap": _opt_num(item.get("costCap"), 0, 1e9) if kind == "limit" else None,
            "paidBudget": _opt_num(item.get("paidBudget"), 0, 1e9) if kind == "limit" else None,
            "creditMonth": _opt_num(item.get("creditMonth"), 0, 1e6) if kind == "limit" else None,
            "note": str(item.get("note") or "")[:200], "createdBy": str(item.get("createdBy") or "")[:200],
            "createdAt": _opt_str(item.get("createdAt"))})
    suspensions = []
    seen = set()
    for item in state.get("suspensions") or []:
        if not isinstance(item, dict):
            continue
        email = _person(item.get("email"))
        if not email or email in seen:
            continue
        seen.add(email)
        trigger = item.get("trigger") if item.get("trigger") in SUSPENSION_TRIGGERS else "admin"
        record = {
            "email": email, "since": _opt_str(item.get("since")), "until": _opt_str(item.get("until")),
            "trigger": trigger, "by": str(item.get("by") or "")[:200],
            "reasons": [r for r in item.get("reasons") or [] if r in CAP_REASONS][:7],
            "tokens": _opt_num(item.get("tokens"), 0, 10 ** 15, integer=True),
            "requests": _opt_num(item.get("requests"), 0, 10 ** 12, integer=True),
            "cost": _opt_num(item.get("cost"), 0, 1e12)}
        for flag in ("approved", "hold"):
            if item.get(flag) is True:
                record[flag] = True
        suspensions.append(record)
    notified = {}
    for email, when in list((state.get("notified") or {}).items())[-MAX_GOVERNANCE_ENTRIES:]:
        key = _person(email)
        if key and isinstance(when, str):
            notified[key] = when[:40]
    out = {"exceptions": exceptions[-MAX_GOVERNANCE_ENTRIES:], "suspensions": suspensions[-MAX_GOVERNANCE_ENTRIES:],
           "notified": notified, "lastRun": _run_summary(state.get("lastRun")),
           "lastScheduledRun": _run_summary(state.get("lastScheduledRun"))}
    deny = _deny_record(state.get("deny"))
    if deny is not None:
        out["deny"] = deny
    markers = _marker_record(state.get("markers"))
    if markers is not None:
        out["markers"] = markers
    usage_events = _usage_events_record(state.get("usageEvents"))
    if usage_events is not None:
        out["usageEvents"] = usage_events
    run_request = _run_request(state.get("runRequest"))
    if run_request is not None:
        out["runRequest"] = run_request
    return out


RUN_REQUEST_TRIGGERS = ("usage", "admin")


def _usage_events_record(raw):
    """Heartbeat of the retired local real-time enforcement (kept so older documents still load), counts and times only: {"lastEventAt", "lastTriggerAt",
    "lastTriggerVia" job|run, "triggers"}; None when absent."""
    if not isinstance(raw, dict):
        return None
    via = raw.get("lastTriggerVia")
    out = {"lastEventAt": _opt_str(raw.get("lastEventAt")), "lastTriggerAt": _opt_str(raw.get("lastTriggerAt")),
           "lastTriggerVia": via if via in ("job", "run") else None,
           "triggers": _opt_num(raw.get("triggers"), 0, 10 ** 9, integer=True) or 0}
    return out if (out["lastEventAt"] or out["lastTriggerAt"]) else None


def _run_request(raw):
    """Why the dashboard started the next enforcement job execution, which the job records as its trigger:
    {"trigger" usage|admin, "at"}; None when absent."""
    if not isinstance(raw, dict) or raw.get("trigger") not in RUN_REQUEST_TRIGGERS or not _opt_str(raw.get("at")):
        return None
    return {"trigger": raw["trigger"], "at": _opt_str(raw.get("at"))}


def _marker_record(raw):
    """Summary of the last release of marker roles left by iam_allow_swap (governance.release_markers): {"at",
    "holders", "released", "waiting", "manual", "error"}, counts only; None when absent."""
    if not isinstance(raw, dict) or not _opt_str(raw.get("at")):
        return None
    out = {"at": _opt_str(raw.get("at"))}
    for key in ("holders", "released", "waiting", "manual"):
        out[key] = _opt_num(raw.get(key), 0, 10 ** 7, integer=True) or 0
    error = raw.get("error")
    out["error"] = error[:40] if isinstance(error, str) and re.fullmatch(r"[a-z_]{1,40}", error) else None
    return out


def _sanitize_fx(fx_raw):
    """{"base": "USD", "rates": {CUR: {"rate", "previous", "source", "asOf"}}, "updatedAt"} (legacy usdKrw migrated)."""
    if not isinstance(fx_raw, dict):
        return None
    rates_raw = fx_raw.get("rates") if isinstance(fx_raw.get("rates"), dict) else {}
    if not rates_raw and fx_raw.get("usdKrw") is not None:
        rates_raw = {"KRW": {"rate": fx_raw.get("usdKrw"), "previous": fx_raw.get("previousUsdKrw"),
                             "source": fx_raw.get("source"), "asOf": fx_raw.get("asOf")}}
    rates = {}
    for cur, item in list(rates_raw.items())[:40]:
        if not isinstance(cur, str) or not re.match(r"^[A-Z]{3}\Z", cur) or not isinstance(item, dict):
            continue
        rate = _opt_num(item.get("rate"), 1e-9, 1e9)
        if rate is None:
            continue
        rates[cur] = {"rate": round(rate, 6), "previous": _opt_num(item.get("previous"), 1e-9, 1e9),
                      "source": _opt_str(item.get("source"), 80) or "unknown", "asOf": _opt_str(item.get("asOf"), 60)}
    return {"base": "USD", "rates": rates, "updatedAt": _opt_str(fx_raw.get("updatedAt"), 40)}


def sanitize_pricing(state):
    """Bounded, type-checked copy of synced official token prices, exchange rates, storage prices and alerts."""
    state = state if isinstance(state, dict) else {}
    models = {}
    for key, item in list((state.get("models") or {}).items())[:400]:
        if not isinstance(key, str) or not key or len(key) > 80 or not isinstance(item, dict):
            continue
        if item.get("source") == "baseline":
            continue  # left over from the removed built-in price table
        inp = _opt_num(item.get("input"), 0.0, 100000.0)
        out = _opt_num(item.get("output"), 0.0, 100000.0)
        cached = _opt_num(item.get("cached"), 0.0, 100000.0)
        if inp is None and out is None and cached is None:
            continue
        models[key] = {
            "input": round(inp, 6) if inp is not None else None,
            "output": round(out, 6) if out is not None else None,
            "cached": round(cached, 6) if cached is not None else None,
            "source": _opt_str(item.get("source"), 60) or "unknown",
            "label": _opt_str(item.get("label"), 120) or key,
        }
    sources = []
    for s in (state.get("sources") or [])[:20]:
        if not isinstance(s, dict):
            continue
        sources.append({
            "id": _opt_str(s.get("id"), 80) or "source",
            "url": _opt_str(s.get("url"), 240) or "",
            "status": _opt_str(s.get("status"), 20) or "unknown",
            "checkedAt": _opt_str(s.get("checkedAt"), 40),
            "detail": _opt_str(s.get("detail"), 240),
            "modelsFound": _opt_num(s.get("modelsFound"), 0, 10000, integer=True) or 0,
        })
    alerts = []
    seen_ids = set()
    for a in (state.get("alerts") or [])[-100:]:
        if not isinstance(a, dict):
            continue
        aid = _opt_str(a.get("id"), 60)
        kind = _opt_str(a.get("kind"), 30)
        if not aid or aid in seen_ids or kind not in ("fx", "model_price", "new_model"):
            continue
        seen_ids.add(aid)
        alerts.append({
            "id": aid,
            "at": _opt_str(a.get("at"), 40) or "",
            "kind": kind,
            "target": _opt_str(a.get("target"), 80) or "",
            "label": _opt_str(a.get("label"), 120) or "",
            "field": _opt_str(a.get("field"), 30) or "",
            "before": _opt_num(a.get("before"), 0.0, 1e9),
            "after": _opt_num(a.get("after"), 0.0, 1e9),
            "pctChange": _opt_num(a.get("pctChange"), -100.0, 100000.0),
            "currency": _opt_str(a.get("currency"), 10) or "USD",
            "source": _opt_str(a.get("source"), 80) or "",
            "acknowledgedAt": _opt_str(a.get("acknowledgedAt"), 40),
            "acknowledgedBy": _opt_str(a.get("acknowledgedBy"), 200),
        })
    services = []
    for svc in (state.get("catalogServices") or [])[:60]:
        if isinstance(svc, dict) and _opt_str(svc.get("id"), 40) and _opt_str(svc.get("name"), 120):
            services.append({"id": svc["id"][:40], "name": svc["name"][:120]})
    storage = None
    raw_storage = state.get("storage")
    if isinstance(raw_storage, dict):
        storage = {"service": _opt_str(raw_storage.get("service"), 80), "currency": "USD",
                   "ingestPerGiB": _opt_num(raw_storage.get("ingestPerGiB"), 0.0, 1e6),
                   "storagePerGiBMonth": _opt_num(raw_storage.get("storagePerGiBMonth"), 0.0, 1e6),
                   "source": _opt_str(raw_storage.get("source"), 60), "updatedAt": _opt_str(raw_storage.get("updatedAt"), 40)}
    unit_prices = []
    for u in (state.get("unitPrices") or [])[:200]:
        if not isinstance(u, dict):
            continue
        ukey = _opt_str(u.get("key"), 120)
        usd_p = _opt_num(u.get("usdPrice"), 0.0, 1e6)
        if not ukey or usd_p is None:
            continue
        unit_prices.append({
            "key": ukey,
            "category": _opt_str(u.get("category"), 60) or "Other",
            "label": _opt_str(u.get("label"), 160) or ukey,
            "service": _opt_str(u.get("service"), 120) or "",
            "unit": _opt_str(u.get("unit"), 40) or "unit",
            "usdPrice": round(usd_p, 6),
            "source": _opt_str(u.get("source"), 60) or "cloud_billing_catalog",
        })
    return {
        "syncedAt": _opt_str(state.get("syncedAt"), 40),
        "syncedBy": _opt_str(state.get("syncedBy"), 200),
        "lastAttemptAt": _opt_str(state.get("lastAttemptAt"), 40),
        "trigger": _opt_str(state.get("trigger"), 40),
        "fx": _sanitize_fx(state.get("fx")),
        "models": models,
        "unitPrices": unit_prices,
        "sources": sources,
        "alerts": alerts,
        "lastError": _opt_str(state.get("lastError"), 240),
        "catalogServices": services,
        "storage": storage,
    }


def _settings_part(doc):
    return doc.get("overrides"), doc.get("connectors")


class StoreConflict(Exception):
    pass


class StoreError(Exception):
    pass


class MemoryStore:
    backend = "memory"
    durable = False

    def __init__(self):
        self._lock = threading.Lock()
        self._doc = copy.deepcopy(EMPTY_DOC)
        self._generation = 0

    @property
    def location(self):
        return "memory"

    def load(self):
        with self._lock:
            return copy.deepcopy(self._doc), self._generation

    def generation(self):
        with self._lock:
            return self._generation

    def save(self, doc, generation):
        with self._lock:
            if generation != self._generation:
                raise StoreConflict()
            self._doc = copy.deepcopy(doc)
            self._generation += 1
            return self._generation


class FileStore:
    backend = "file"

    def __init__(self, path, durable):
        self.path = path
        self.durable = durable
        self._lock = threading.Lock()

    @property
    def location(self):
        return os.path.relpath(self.path, config.repo_root()) if self.path.startswith(config.repo_root()) \
            else self.path

    def _generation(self):
        try:
            return os.stat(self.path).st_mtime_ns
        except FileNotFoundError:
            return 0

    def generation(self):
        return self._generation()

    def load(self):
        with self._lock:
            gen = self._generation()
            if not gen:
                return copy.deepcopy(EMPTY_DOC), 0
            try:
                with open(self.path, "r", encoding="utf-8") as fh:
                    doc = json.load(fh)
            except (OSError, ValueError) as err:
                raise StoreError("settings file unreadable: %s" % type(err).__name__)
            return doc if isinstance(doc, dict) else copy.deepcopy(EMPTY_DOC), gen

    def _save_locked(self, doc, generation, directory):
        if self._generation() != generation:
            raise StoreConflict()
        fd, tmp = tempfile.mkstemp(prefix=".settings-", suffix=".json", dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(doc, fh, ensure_ascii=False, indent=2, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        new_gen = self._generation()
        if new_gen == generation:
            bump_ns = generation + 1000
            try:
                os.utime(self.path, ns=(bump_ns, bump_ns))
                new_gen = self._generation()
            except OSError:
                pass
        return new_gen

    def save(self, doc, generation):
        directory = os.path.dirname(self.path) or "."
        os.makedirs(directory, mode=0o700, exist_ok=True)
        with self._lock:
            if fcntl is None:
                return self._save_locked(doc, generation, directory)
            lock_path = self.path + ".lock"
            with open(lock_path, "a+", encoding="utf-8") as lfh:
                fcntl.flock(lfh.fileno(), fcntl.LOCK_EX)
                try:
                    return self._save_locked(doc, generation, directory)
                finally:
                    fcntl.flock(lfh.fileno(), fcntl.LOCK_UN)


class GcsStore:
    backend = "gcs"
    durable = True

    def __init__(self, gcp, bucket, obj, quota_project_fn):
        self.gcp = gcp
        self.bucket = bucket
        self.obj = obj
        self.quota_project_fn = quota_project_fn

    @property
    def location(self):
        return "gs://%s/%s" % (self.bucket, self.obj)

    def load(self):
        from .gcp import GcpError
        url = "https://storage.googleapis.com/storage/v1/b/%s/o/%s" % (
            urllib.parse.quote(self.bucket, safe=""), urllib.parse.quote(self.obj, safe=""))
        try:
            content, headers = self.gcp.request("GET", url, quota_project=self.quota_project_fn(),
                                                params={"alt": "media"}, expect_json=False, quiet_statuses=(404,))
        except GcpError as err:
            if err.kind == "not_found":
                return copy.deepcopy(EMPTY_DOC), 0
            raise StoreError("settings object unreadable (%s)" % err.kind)
        generation = int(headers.get("x-goog-generation") or 0)
        try:
            doc = json.loads(content.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise StoreError("settings object is not valid JSON")
        return doc if isinstance(doc, dict) else copy.deepcopy(EMPTY_DOC), generation

    def generation(self):
        """Current object generation from metadata only (no body); None when it cannot be read."""
        from .gcp import GcpError
        url = "https://storage.googleapis.com/storage/v1/b/%s/o/%s" % (
            urllib.parse.quote(self.bucket, safe=""), urllib.parse.quote(self.obj, safe=""))
        try:
            payload, _ = self.gcp.request("GET", url, quota_project=self.quota_project_fn(),
                                          params={"fields": "generation"}, quiet_statuses=(404,))
        except GcpError as err:
            return 0 if err.kind == "not_found" else None
        try:
            return int((payload or {}).get("generation") or 0)
        except (TypeError, ValueError):
            return None

    def save(self, doc, generation):
        from .gcp import GcpError
        url = "https://storage.googleapis.com/upload/storage/v1/b/%s/o" % urllib.parse.quote(self.bucket, safe="")
        body = json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")
        try:
            payload, _ = self.gcp.request("POST", url, quota_project=self.quota_project_fn(),
                                          params={"uploadType": "media", "name": self.obj,
                                                  "ifGenerationMatch": str(generation)},
                                          data=body, headers={"Content-Type": "application/json"})
        except GcpError as err:
            if err.kind == "precondition":
                raise StoreConflict()
            raise StoreError("settings object could not be written (%s)" % err.kind)
        return int(payload.get("generation") or 0)


def make_store(base_settings, gcp, environ=None):
    environ = os.environ if environ is None else environ
    storage = base_settings.get("storage", {})
    backend = storage.get("backend", "auto")
    on_cloud_run = bool(environ.get("K_SERVICE"))
    if backend == "auto":
        if storage.get("gcs_bucket"):
            backend = "gcs"
        else:
            backend = "memory" if on_cloud_run else "file"
    if backend == "gcs":
        if not storage.get("gcs_bucket"):
            raise ValueError("storage.backend is gcs but storage.gcs_bucket is empty")
        return GcsStore(gcp, storage["gcs_bucket"], storage.get("gcs_object") or "control-plane/settings.json",
                        lambda: config.quota_project(base_settings))
    if backend == "file":
        path = storage.get("file_path") or "data/settings.json"
        if not os.path.isabs(path):
            path = os.path.join(config.repo_root(), path)
        return FileStore(path, durable=not on_cloud_run)
    return MemoryStore()


class UserDocStore:
    """Small per-user JSON documents (personal widget layouts) next to the settings document.

    Uses the backend of the settings store: <settings folder>/users/<key>.json in the same bucket or
    directory, or process memory. Keys are user hashes (security.uid_for), never email addresses.
    Writes are optimistic: a concurrent change is retried on the fresh document."""

    KEY_LEN = 16

    def __init__(self, settings_store):
        self.base = settings_store
        self._memory = {}
        self._lock = threading.Lock()

    def _store(self, key):
        if not isinstance(key, str) or len(key) != self.KEY_LEN or any(c not in "0123456789abcdef" for c in key):
            raise ValueError("invalid user document key")
        base = self.base
        if isinstance(base, GcsStore):
            folder = base.obj.rsplit("/", 1)[0] + "/" if "/" in base.obj else ""
            return GcsStore(base.gcp, base.bucket, "%susers/%s.json" % (folder, key), base.quota_project_fn)
        if isinstance(base, FileStore):
            return FileStore(os.path.join(os.path.dirname(base.path), "users", key + ".json"), base.durable)
        return None

    def load(self, key):
        """Returns (doc, generation); a missing document is ({}, 0)."""
        store = self._store(key)
        if store is None:
            with self._lock:
                doc, generation = self._memory.get(key, ({}, 0))
                return copy.deepcopy(doc), generation
        doc, generation = store.load()
        return (doc if generation and isinstance(doc, dict) else {}), generation

    def mutate(self, key, fn, attempts=3):
        """Applies fn(doc) to the current document and saves it; returns the saved document."""
        for _ in range(attempts):
            doc, generation = self.load(key)
            fn(doc)
            store = self._store(key)
            try:
                if store is None:
                    with self._lock:
                        if self._memory.get(key, ({}, 0))[1] != generation:
                            raise StoreConflict()
                        self._memory[key] = (copy.deepcopy(doc), generation + 1)
                else:
                    store.save(doc, generation)
                return doc
            except StoreConflict:
                continue
        raise StoreConflict()


class AuxDocStore:
    """Named internal JSON documents next to the settings document (telemetry profiles and overrides,
    managed Log Router sinks, maintenance runs).

    <settings folder>/aux/<name>.json in the same bucket or directory, or process memory. Reads are cached for
    a few seconds per instance; writes use optimistic concurrency and retry on a concurrent change."""

    NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,40}\Z")
    READ_TTL = 10.0
    MAX_CACHE_ENTRIES = 128

    def __init__(self, settings_store):
        self.base = settings_store
        self._memory = {}
        self._cache = collections.OrderedDict()
        self._lock = threading.Lock()

    def _cache_put(self, name, doc, generation, now):
        self._cache[name] = (copy.deepcopy(doc), generation, now)
        self._cache.move_to_end(name)
        while len(self._cache) > self.MAX_CACHE_ENTRIES:
            self._cache.popitem(last=False)

    def _store(self, name):
        if not isinstance(name, str) or not self.NAME_RE.match(name):
            raise ValueError("invalid document name")
        base = self.base
        if isinstance(base, GcsStore):
            folder = base.obj.rsplit("/", 1)[0] + "/" if "/" in base.obj else ""
            return GcsStore(base.gcp, base.bucket, "%saux/%s.json" % (folder, name), base.quota_project_fn)
        if isinstance(base, FileStore):
            return FileStore(os.path.join(os.path.dirname(base.path), "aux", name + ".json"), base.durable)
        return None

    @property
    def durable(self):
        return bool(getattr(self.base, "durable", False))

    def load(self, name, fresh=False, cache=True):
        """Returns (doc, generation); a missing document is ({}, 0)."""
        store = self._store(name)
        if store is None:
            with self._lock:
                doc, generation = self._memory.get(name, ({}, 0))
                return copy.deepcopy(doc), generation
        now = time.monotonic()
        if cache and not fresh:
            with self._lock:
                hit = self._cache.get(name)
                if hit and now - hit[2] < self.READ_TTL:
                    self._cache.move_to_end(name)
                    return copy.deepcopy(hit[0]), hit[1]
        doc, generation = store.load()
        doc = doc if generation and isinstance(doc, dict) else {}
        if cache:
            with self._lock:
                self._cache_put(name, doc, generation, now)
        return doc, generation

    def mutate(self, name, fn, attempts=4, cache=True):
        """Applies fn(doc) to the current document, saves it and returns fn's result."""
        for _ in range(attempts):
            doc, generation = self.load(name, fresh=True, cache=cache)
            result = fn(doc)
            store = self._store(name)
            try:
                if store is None:
                    with self._lock:
                        if self._memory.get(name, ({}, 0))[1] != generation:
                            raise StoreConflict()
                        self._memory[name] = (copy.deepcopy(doc), generation + 1)
                else:
                    new_gen = store.save(doc, generation)
                    with self._lock:
                        if cache:
                            self._cache_put(name, doc, new_gen, time.monotonic())
                        else:
                            self._cache.pop(name, None)
                return result
            except StoreConflict:
                with self._lock:
                    self._cache.pop(name, None)
                continue
        raise StoreConflict()


_FALLBACK_AUX = {}
_FALLBACK_LOCK = threading.Lock()


def aux_docs(app):
    """The application's AuxDocStore; a process-memory store for contexts without one (tests, tools)."""
    store = getattr(app, "aux_docs", None) if app is not None else None
    if store is not None:
        return store
    with _FALLBACK_LOCK:
        store = getattr(app, "aux_docs", None) if app is not None else None
        if store is not None:
            return store
        store = AuxDocStore(MemoryStore())
        if app is not None:
            try:
                app.aux_docs = store  # kept with the object, so state never leaks to a later object with the same id
                return store
            except (AttributeError, TypeError):
                pass
        return _FALLBACK_AUX.setdefault(id(app) if app is not None else None, store)


class SettingsManager:
    """Effective settings = finalize(base (defaults+yaml+env) merged with persisted overrides)."""

    def __init__(self, base, store):
        self.base = base
        self.store = store
        self._lock = threading.RLock()
        self._doc = copy.deepcopy(EMPTY_DOC)
        self._generation = 0
        self._loaded_at = 0.0
        self._reloading = False
        self.version = 1
        self.load_error = None
        self._effective = self._compute()
        self.reload(initial=True)

    # -- loading ------------------------------------------------------------------
    def _sanitize(self, doc):
        overrides = doc.get("overrides") if isinstance(doc.get("overrides"), dict) else {}
        clean = config.validate_layer(overrides, "settings store", strict_security=False)
        # UI-locked keys are never honored from the store.
        for dotted in config.UI_LOCKED_KEYS:
            config.del_path(clean, dotted)
        connectors = [c for c in (doc.get("connectors") or []) if isinstance(c, dict)][:200]
        return {"version": 1, "overrides": clean, "connectors": connectors,
                "updatedAt": doc.get("updatedAt"), "updatedBy": doc.get("updatedBy"),
                "auth": sanitize_auth(doc.get("auth")), "governance": sanitize_governance(doc.get("governance")),
                "pricing": sanitize_pricing(doc.get("pricing"))}

    def _compute(self, doc=None):
        doc = self._doc if doc is None else doc
        overrides = doc.get("overrides") or {}
        eff = config.deep_merge(self.base, overrides)
        for dotted in config.MEMBER_LIST_KEYS:
            config.set_path(eff, dotted, config.merge_admins(config.get_path(self.base, dotted, []),
                                                             config.get_path(overrides, dotted)))
        eff["telemetry"]["connectors"] = [c for c in (self.base["telemetry"].get("connectors") or [])] + \
            [c for c in (doc.get("connectors") or [])]
        return config.finalize(eff)

    def reload(self, initial=False):
        try:
            doc, generation = self.store.load()
            self.load_error = None
        except StoreError as err:
            self.load_error = str(err)
            LOG.warning("settings store load failed: %s", err)
            self._loaded_at = time.monotonic()
            return
        with self._lock:
            self._loaded_at = time.monotonic()
            if generation == self._generation and not initial:
                return
            clean = self._sanitize(doc)
            changed = _settings_part(clean) != _settings_part(self._doc)
            pricing_changed = (clean.get("pricing") or {}).get("models") != (self._doc.get("pricing") or {}).get("models") \
                or (clean.get("pricing") or {}).get("fx") != (self._doc.get("pricing") or {}).get("fx")
            self._doc = clean
            self._generation = generation
            if changed or initial:
                self._effective = self._compute()
                if not initial:
                    self.version += 1
            elif pricing_changed and not initial:
                self.version += 1

    def maybe_reload(self):
        with self._lock:
            if self._reloading:
                return
            now = time.monotonic()
            loaded_at = self._loaded_at
            probed_at = getattr(self, "_probed_at", 0.0)
            known_gen = self._generation
        if now - loaded_at < RELOAD_SECONDS:
            probe = getattr(self.store, "generation", None)
            if probe is None or now - probed_at < GENERATION_PROBE_SECONDS:
                return
            with self._lock:
                self._probed_at = now
            try:
                current = probe()
            except Exception:  # a failed probe never breaks a request; the periodic reload still runs
                current = None
            if current is None or current == known_gen:
                return
        with self._lock:
            if self._reloading:
                return
            self._reloading = True
        try:
            self.reload()
        finally:
            with self._lock:
                self._reloading = False

    def sync_if_stale(self):
        """Immediately checks the backing store generation (bypassing the periodic throttle) and reloads on change.
        Used on authentication-critical paths (login, password change) so multi-instance updates propagate immediately."""
        probe = getattr(self.store, "generation", None)
        if probe is None:
            return
        with self._lock:
            if self._reloading:
                return
            known_gen = self._generation
        try:
            current = probe()
        except Exception:
            return
        with self._lock:
            self._probed_at = time.monotonic()
            if current is None or current == known_gen or self._reloading:
                return
            self._reloading = True
        try:
            self.reload()
        finally:
            with self._lock:
                self._reloading = False

    # -- reading ------------------------------------------------------------------
    def snapshot(self):
        with self._lock:
            return copy.deepcopy(self._effective), self.version

    def overrides(self):
        with self._lock:
            return copy.deepcopy(self._doc.get("overrides") or {})

    def ui_connectors(self):
        with self._lock:
            return copy.deepcopy(self._doc.get("connectors") or [])

    def config_connector_ids(self):
        return {c.get("id") for c in (self.base["telemetry"].get("connectors") or []) if isinstance(c, dict)}

    def persistence(self):
        with self._lock:
            return {"backend": self.store.backend, "durable": bool(self.store.durable),
                    "location": self.store.location, "updatedAt": self._doc.get("updatedAt"),
                    "updatedBy": self._doc.get("updatedBy")}

    # -- writing ------------------------------------------------------------------
    def _mutate(self, fn, actor, bump=True, check=None):
        """Applies fn(doc) with optimistic concurrency (one retry after reload). bump=False is used
        for internal sign-in state: the settings version (cache key) and audit fields stay unchanged.
        check(effective) may raise ApiError to refuse the change before anything is written."""
        hold_lock = getattr(self.store, "backend", None) in ("memory", "file")
        for attempt in (1, 2):
            if hold_lock:
                self._lock.acquire()
            try:
                with self._lock:
                    doc = copy.deepcopy(self._doc)
                    generation = self._generation
                result = fn(doc)
                if check is not None:
                    check(self._compute(self._sanitize(doc)))
                if bump:
                    doc["updatedAt"] = now_iso()
                    doc["updatedBy"] = actor
                try:
                    new_gen = self.store.save(doc, generation)
                except StoreConflict:
                    if attempt == 1:
                        self.reload()
                        continue
                    raise ApiError("conflict", "Settings were changed concurrently. Reload and try again.")
                except (StoreError, OSError) as err:
                    LOG.error("settings store write failed: %s", type(err).__name__)
                    raise ApiError("upstream_error", "The settings could not be saved.")
                with self._lock:
                    self._doc = self._sanitize(doc)
                    self._generation = new_gen
                    if bump:
                        self._effective = self._compute()
                        self.version += 1
                    self._loaded_at = time.monotonic()
                return result
            finally:
                if hold_lock:
                    self._lock.release()
        raise ApiError("conflict", "Settings were changed concurrently. Reload and try again.")

    def update_section(self, section, values, actor, check=None):
        with self._lock:
            effective = copy.deepcopy(self._effective)
        changes = config.validate_section_update(section, values, effective, self.base)

        def apply(doc):
            overrides = doc.setdefault("overrides", {})
            for dotted, value in changes.items():
                base_value = config.get_path(self.base, dotted)
                if dotted in config.MEMBER_LIST_KEYS:
                    if value:
                        config.set_path(overrides, dotted, value)
                    else:
                        config.del_path(overrides, dotted)
                elif value == base_value:
                    config.del_path(overrides, dotted)
                else:
                    config.set_path(overrides, dotted, value)
        self._mutate(apply, actor, check=check)

    def reset(self, section, keys, actor, check=None):
        dotted_keys = config.reset_keys(section, keys)

        def apply(doc):
            overrides = doc.setdefault("overrides", {})
            for dotted in dotted_keys:
                if dotted == "model_catalog":
                    known = config.get_path(overrides, "model_catalog.known_models")
                    config.del_path(overrides, dotted)
                    if known:
                        config.set_path(overrides, "model_catalog.known_models", known)
                else:
                    config.del_path(overrides, dotted)
        self._mutate(apply, actor, check=check)

    # -- internal sign-in state ------------------------------------------------------
    def auth_state(self):
        with self._lock:
            return copy.deepcopy(self._doc.get("auth") or EMPTY_AUTH)

    def blocked_accounts(self):
        with self._lock:
            return copy.deepcopy(((self._doc.get("auth") or {}).get("blocked")) or {})

    def is_blocked(self, email):
        key = str(email or "").strip().lower()
        if not key:
            return False
        with self._lock:
            return key in (((self._doc.get("auth") or {}).get("blocked")) or {})

    def revoked_at(self, email):
        """Epoch (ms) before which sessions of this account are invalid; 0 when never revoked."""
        with self._lock:
            return int(((self._doc.get("auth") or {}).get("revoked") or {}).get(email, 0))

    def mutate_auth(self, fn, actor):
        def apply(doc):
            auth = sanitize_auth(doc.get("auth"))
            doc["auth"] = auth
            return fn(auth)
        return self._mutate(apply, actor, bump=False)

    # -- internal Antigravity governance state ------------------------------------------
    def governance_state(self):
        with self._lock:
            return copy.deepcopy(self._doc.get("governance") or EMPTY_GOVERNANCE)

    def governance_durable(self):
        return bool(getattr(self.store, "durable", False))

    def mutate_governance(self, fn, actor):
        """Applies fn(state) to the governance part with optimistic concurrency; returns fn's result."""
        def apply(doc):
            state = sanitize_governance(doc.get("governance"))
            doc["governance"] = state
            return fn(state)
        return self._mutate(apply, actor, bump=False)

    # -- internal synced public pricing & FX state ----------------------------------
    def pricing_state(self):
        with self._lock:
            return copy.deepcopy(self._doc.get("pricing") or EMPTY_PRICING)

    def mutate_pricing(self, fn, actor, bump_cache=False):
        """Applies fn(state) to the pricing part; bumps cache version when prices/FX changed."""
        def apply(doc):
            state = sanitize_pricing(doc.get("pricing"))
            doc["pricing"] = state
            return fn(state)
        result = self._mutate(apply, actor, bump=False)
        if bump_cache:
            with self._lock:
                self.version += 1
        return result

    def save_connectors(self, fn, actor):
        def apply(doc):
            connectors = doc.setdefault("connectors", [])
            return fn(connectors)
        return self._mutate(apply, actor)

    def record_models(self, keys, today_iso, auto_enable, actor="system", recent=None):
        """Appends newly observed model keys to model_catalog.known_models. The very first
        observation seeds a baseline (not flagged as new). Later, only keys in `recent` (first usage
        within the new-model window) are flagged as new; other keys are old usage that a longer date
        range revealed and join the baseline. Returns the known list."""
        with self._lock:
            known = config.get_path(self._doc.get("overrides") or {}, "model_catalog.known_models") or []
        known_keys = {k.get("key") for k in known if isinstance(k, dict)}
        new = [k for k in sorted(set(keys)) if k not in known_keys]
        if not new:
            return known
        seeding = not known
        if seeding:
            fresh = []
        elif recent is None:
            fresh = list(new)
        else:
            fresh = [k for k in new if k in set(recent)]

        def apply(doc):
            overrides = doc.setdefault("overrides", {})
            current = config.get_path(overrides, "model_catalog.known_models") or []
            current_keys = {k.get("key") for k in current if isinstance(k, dict)}
            for key in new:
                if key not in current_keys:
                    current.append({"key": key, "detectedAt": today_iso, "baseline": key not in fresh})
            config.set_path(overrides, "model_catalog.known_models", current[-2000:])
            if not auto_enable and fresh:
                disabled = config.get_path(overrides, "model_catalog.disabled_models") or list(
                    config.get_path(self.base, "model_catalog.disabled_models") or [])
                for key in fresh:
                    if key not in disabled:
                        disabled.append(key)
                config.set_path(overrides, "model_catalog.disabled_models", disabled)
        try:
            self._mutate(apply, actor)
        except ApiError as err:
            LOG.warning("could not record model catalog snapshot: %s", err.code)
        with self._lock:
            return config.get_path(self._doc.get("overrides") or {}, "model_catalog.known_models") or []
