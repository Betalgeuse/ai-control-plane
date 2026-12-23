"""TTL cache with Stale-While-Revalidate (SWR) and per-key locks to avoid stampedes."""

from __future__ import annotations

import contextvars
import logging
import threading
import time
from collections import OrderedDict

LOG = logging.getLogger("controlplane.cache")

_REVALIDATING = contextvars.ContextVar("cache_revalidating", default=False)
DEFAULT_MIN_STALE_TTL = 600
DEFAULT_STALE_MULTIPLIER = 5
DEFAULT_MAX_SWR_WORKERS = 16


def is_revalidating():
    """True when the current execution context is running a background SWR cache refresh."""
    return bool(_REVALIDATING.get())


def _effective_stale_ttl(ttl, stale_ttl, swr, default_stale_ttl):
    if stale_ttl is not None:
        return max(ttl, stale_ttl) if stale_ttl > 0 else ttl
    if not swr:
        return ttl
    if default_stale_ttl is not None:
        return max(ttl, default_stale_ttl) if default_stale_ttl > 0 else ttl
    return max(ttl * DEFAULT_STALE_MULTIPLIER, DEFAULT_MIN_STALE_TTL)


class TTLCache:
    def __init__(self, max_entries=512, *, clock=time.monotonic, swr=True, default_stale_ttl=None,
                 max_swr_workers=DEFAULT_MAX_SWR_WORKERS):
        self.max_entries = max_entries
        self._clock = clock
        self._swr = bool(swr)
        self._default_stale_ttl = default_stale_ttl
        self._lock = threading.Lock()
        self._data = OrderedDict()  # key -> (expires_at, stale_until, value)
        self._key_locks = {}
        self._clear_gen = 0
        self._key_gen = {}
        self._refreshing = set()
        self._swr_sem = threading.Semaphore(max(1, int(max_swr_workers)))

    def _bump_key_gen_locked(self, key):
        if len(self._key_gen) > max(4096, self.max_entries * 8):
            self._clear_gen += 1
            self._key_gen.clear()
            return
        self._key_gen[key] = self._key_gen.get(key, 0) + 1

    def _generation_locked(self, key):
        return (self._clear_gen, self._key_gen.get(key, 0))

    def _put_locked(self, key, value, ttl, stale_ttl, now):
        eff_stale = _effective_stale_ttl(ttl, stale_ttl, self._swr, self._default_stale_ttl)
        self._data[key] = (now + ttl, now + eff_stale, value)
        self._data.move_to_end(key)
        while len(self._data) > self.max_entries:
            self._data.popitem(last=False)

    def get(self, key):
        """Returns (True, value) for a fresh entry, else (False, None).

        Entries past `ttl` but still within `stale_until` return (False, None) without being deleted so
        `get_or_compute` can serve them via Stale-While-Revalidate.
        """
        now = self._clock()
        with self._lock:
            hit = self._data.get(key)
            if hit is None:
                return False, None
            expires_at, stale_until, value = hit
            if expires_at <= now:
                if stale_until <= now:
                    del self._data[key]
                return False, None
            self._data.move_to_end(key)
            return True, value

    def has_any(self, key):
        """True when `key` holds a fresh or still-servable stale entry (get_or_compute would answer it at once)."""
        now = self._clock()
        with self._lock:
            hit = self._data.get(key)
            return hit is not None and hit[1] > now

    def set(self, key, value, ttl, stale_ttl=None):
        if not ttl or ttl <= 0:
            return
        now = self._clock()
        with self._lock:
            self._bump_key_gen_locked(key)
            self._put_locked(key, value, ttl, stale_ttl, now)

    def delete(self, key):
        with self._lock:
            self._data.pop(key, None)
            self._bump_key_gen_locked(key)

    def clear(self, prefix=None):
        with self._lock:
            if prefix is None:
                self._clear_gen += 1
                self._data.clear()
                self._key_gen.clear()
                return
            to_bump = set()
            for key in [k for k in self._data if isinstance(k, tuple) and k and k[0] == prefix]:
                del self._data[key]
                to_bump.add(key)
            for key in self._refreshing:
                if isinstance(key, tuple) and key and key[0] == prefix:
                    to_bump.add(key)
            for key, lock in self._key_locks.items():
                if lock.locked() and isinstance(key, tuple) and key and key[0] == prefix:
                    to_bump.add(key)
            for key in to_bump:
                self._bump_key_gen_locked(key)

    def clear_matching(self, predicate):
        """Removes every entry whose key satisfies predicate(key) without invalidating unrelated in-flight keys."""
        with self._lock:
            to_bump = set()
            for key in [k for k in self._data if predicate(k)]:
                del self._data[key]
                to_bump.add(key)
            for key in self._refreshing:
                if predicate(key):
                    to_bump.add(key)
            for key, lock in self._key_locks.items():
                if lock.locked() and predicate(key):
                    to_bump.add(key)
            for key in to_bump:
                self._bump_key_gen_locked(key)

    def _key_lock(self, key):
        with self._lock:
            lock = self._key_locks.get(key)
            if lock is None:
                if len(self._key_locks) > 4096:
                    self._key_locks = {k: v for k, v in self._key_locks.items() if v.locked()}
                lock = threading.Lock()
                self._key_locks[key] = lock
            return lock

    def _store_if_current(self, key, value, ttl, stale_ttl, expected_gen):
        if not ttl or ttl <= 0:
            return False
        now = self._clock()
        with self._lock:
            if self._generation_locked(key) != expected_gen:
                return False
            self._bump_key_gen_locked(key)
            self._put_locked(key, value, ttl, stale_ttl, now)
            return True

    def _schedule_refresh(self, key, ttl, fn, cacheable, stale_ttl, expected_gen):
        with self._lock:
            if key in self._refreshing or self._generation_locked(key) != expected_gen:
                return False
            if not self._swr_sem.acquire(blocking=False):
                return False
            self._refreshing.add(key)

        def _bg_refresh():
            token = _REVALIDATING.set(True)
            try:
                new_value = fn()
                if ttl and ttl > 0 and (cacheable is None or cacheable(new_value)):
                    self._store_if_current(key, new_value, ttl, stale_ttl, expected_gen)
            except Exception:  # pylint: disable=broad-except
                LOG.debug("background SWR refresh failed key=%r", key, exc_info=True)
            finally:
                _REVALIDATING.reset(token)
                with self._lock:
                    self._refreshing.discard(key)
                self._swr_sem.release()

        thread = threading.Thread(target=_bg_refresh, name="cache-swr", daemon=True)
        thread.start()
        return True

    def get_or_compute(self, key, ttl, fn, cacheable=None, stale_ttl=None, fresh=False):
        """Returns (value, cached).

        - Fresh hit (age < ttl): returns (value, True) immediately.
        - Stale hit (ttl <= age < stale_ttl) when SWR is active and not `fresh`: returns (value, True) immediately
          and triggers a single-flight background refresh thread.
        - Cold miss / expired past stale_ttl / `fresh=True`: only one thread computes `key` at a time.
        """
        if not fresh:
            now = self._clock()
            swr_candidate = None
            with self._lock:
                hit = self._data.get(key)
                if hit is not None:
                    expires_at, stale_until, value = hit
                    if now < expires_at:
                        self._data.move_to_end(key)
                        return value, True
                    if self._swr and stale_ttl != 0 and now < stale_until and not is_revalidating():
                        self._data.move_to_end(key)
                        swr_candidate = (value, self._generation_locked(key))
                    elif now >= stale_until:
                        del self._data[key]
            if swr_candidate is not None:
                value, expected_gen = swr_candidate
                self._schedule_refresh(key, ttl, fn, cacheable, stale_ttl, expected_gen)
                return value, True

        with self._key_lock(key):
            if not fresh:
                found, value = self.get(key)
                if found:
                    return value, True
            with self._lock:
                expected_gen = self._generation_locked(key)
            value = fn()
            if ttl and ttl > 0 and (cacheable is None or cacheable(value)):
                self._store_if_current(key, value, ttl, stale_ttl, expected_gen)
            return value, False
