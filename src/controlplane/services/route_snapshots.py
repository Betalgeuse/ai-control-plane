"""Durable last-good snapshots of cached GET routes.

A cold Cloud Run instance has an empty in-memory cache, so the first visitor used to wait for every Caps API,
Cloud Logging and BigQuery read behind a page (5-13 s for Users, the overview governance card, FinOps, the model
catalog). Each instance now saves the last good answer of every cached GET route next to the settings document
(aux/rs_<hash>.json, one small document per route and parameter set); a cold instance answers from that snapshot at
once and refreshes it in the background (stale-while-revalidate across instances).

Writes that change caps state (App.invalidate_governance) and settings changes bump a shared generation
(aux/route_snapshot_gen.json); snapshots of an older generation are ignored, so a stale answer is never served after
an administrator change. Snapshots older than MAX_AGE_SECONDS are ignored too.
"""

import hashlib
import json
import logging
import threading
import time

from ..settings_store import aux_docs

LOG = logging.getLogger("controlplane.route_snapshots")

GEN_DOC = "route_snapshot_gen"
DOC_PREFIX = "rs_"
MAX_AGE_SECONDS = 24 * 3600
MIN_SAVE_INTERVAL_SECONDS = 60
MAX_BYTES = 4 * 1024 * 1024

_LOCK = threading.Lock()
_STATE = {"gen": 0, "saved": {}, "seen": set(), "refreshing": set()}


def _sig(key):
    raw = json.dumps(key, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _doc_name(key):
    return DOC_PREFIX + _sig(key)


def generation():
    """In-process generation, bumped by purge(); captured before a compute so a write in between drops its save."""
    with _LOCK:
        return _STATE["gen"]


def _shared_gen(app, fresh=False):
    try:
        doc, _ = aux_docs(app).load(GEN_DOC, fresh=fresh)
        value = (doc or {}).get("gen")
        return int(value) if isinstance(value, (int, float)) else 0
    except Exception as err:  # pylint: disable=broad-except
        LOG.debug("route snapshot generation unavailable: %s", type(err).__name__)
        return None


def shared_generation(app):
    """Cross-instance snapshot generation, read fresh before compute() so a concurrent purge rejects stale writes."""
    return _shared_gen(app, fresh=True)


def mark_seen(key):
    """Records that this process computed key; later cache misses (after invalidation) recompute instead of using
    a snapshot, so snapshots only ever answer the first request of a cold process."""
    with _LOCK:
        seen = _STATE["seen"]
        if len(seen) > 8192:
            seen.clear()
        seen.add(_sig(key))


def load(app, key):
    """The saved result envelope ({data, warnings, sources, generatedAt}) for key, or None. Only a key this process
    has never computed is answered from a snapshot (a cold instance)."""
    sig = _sig(key)
    with _LOCK:
        if sig in _STATE["seen"]:
            return None
    shared = _shared_gen(app, fresh=True)
    if shared is None:
        return None
    try:
        doc, _ = aux_docs(app).load(DOC_PREFIX + sig, cache=False)
    except Exception as err:  # pylint: disable=broad-except
        LOG.debug("route snapshot load failed: %s", type(err).__name__)
        return None
    if not isinstance(doc, dict) or doc.get("gen") != shared:
        return None
    ts = doc.get("ts")
    result = doc.get("result")
    if not isinstance(ts, (int, float)) or time.time() - ts > MAX_AGE_SECONDS:
        return None
    if not isinstance(result, dict) or "data" not in result:
        return None
    with _LOCK:
        if sig in _STATE["seen"]:
            return None
        seen = _STATE["seen"]
        if len(seen) > 8192:
            seen.clear()
        seen.add(sig)
    result.setdefault("warnings", [])
    result.setdefault("sources", [])
    return result


def _save(app, key, result, gen, shared_gen=None):
    name = _doc_name(key)
    now = time.time()
    with _LOCK:
        if gen != _STATE["gen"]:
            return False
        if now - _STATE["saved"].get(name, 0) < MIN_SAVE_INTERVAL_SECONDS:
            return False
        _STATE["saved"][name] = now
        if len(_STATE["saved"]) > 4096:
            _STATE["saved"].clear()
    try:
        encoded = json.dumps(result, default=str)
        if len(encoded.encode("utf-8")) > MAX_BYTES:
            return False
        safe_result = json.loads(encoded)
    except (TypeError, ValueError):
        return False
    expected_shared = _shared_gen(app, fresh=True) if shared_gen is None else shared_gen
    if expected_shared is None:
        return False
    if shared_gen is not None:
        current_shared = _shared_gen(app, fresh=True)
        if current_shared != shared_gen:
            with _LOCK:
                if _STATE["saved"].get(name) == now:
                    _STATE["saved"].pop(name, None)
            return False

    aborted = {"flag": False}

    def apply(doc):
        with _LOCK:
            if gen != _STATE["gen"]:
                aborted["flag"] = True
                return False
        doc.clear()
        doc.update({"gen": expected_shared, "ts": now, "result": safe_result})
        return True

    try:
        if shared_gen is not None and _shared_gen(app, fresh=True) != shared_gen:
            with _LOCK:
                if _STATE["saved"].get(name) == now:
                    _STATE["saved"].pop(name, None)
            return False
        saved = bool(aux_docs(app).mutate(name, apply, cache=False))
        return saved and not aborted["flag"]
    except Exception as err:  # pylint: disable=broad-except
        LOG.debug("route snapshot save failed: %s", type(err).__name__)
        return False


def save_async(app, key, result, gen=None, shared_gen=None):
    gen = generation() if gen is None else gen
    threading.Thread(target=_save, args=(app, key, result, gen, shared_gen), name="cp-route-snapshot",
                     daemon=True).start()


def refresh_async(app, key, ttl, compute, cacheable):
    """Recomputes key into the in-memory cache behind a snapshot answer, then saves the new snapshot."""
    sig = _sig(key)
    with _LOCK:
        if sig in _STATE["refreshing"]:
            return
        _STATE["refreshing"].add(sig)
        gen = _STATE["gen"]

    def run():
        try:
            shared_gen = _shared_gen(app, fresh=True)
            result, cached = app.cache.get_or_compute(key, ttl, compute, cacheable=cacheable)
            mark_seen(key)
            if not cached and cacheable(result):
                _save(app, key, result, gen, shared_gen=shared_gen)
        except Exception as err:  # pylint: disable=broad-except
            LOG.debug("route snapshot refresh failed: %s", type(err).__name__)
        finally:
            with _LOCK:
                _STATE["refreshing"].discard(sig)

    threading.Thread(target=run, name="cp-route-snapshot-refresh", daemon=True).start()


def purge(app):
    """Invalidates every snapshot of every instance (after caps writes and settings changes). Never raises."""
    with _LOCK:
        _STATE["gen"] += 1
        _STATE["saved"].clear()

    def bump(doc):
        value = doc.get("gen")
        doc["gen"] = (int(value) if isinstance(value, (int, float)) else 0) + 1
        return True

    try:
        aux_docs(app).mutate(GEN_DOC, bump)
    except Exception as err:  # pylint: disable=broad-except
        LOG.debug("route snapshot purge failed: %s", type(err).__name__)
