"""Caps API client (controlplane.caps_client): transport security, retries, cache, coalescing, degraded mode and
fail-closed writes, against the offline fake (fake_caps_api)."""

import ssl
import threading
import time
import unittest
import urllib.request

import support  # noqa: F401  (puts src/ on sys.path)
from fake_caps_api import API_KEY, FakeCapsState, fact, start_fake_caps

from controlplane import caps_client, config
from controlplane.caps_client import CapsApiError, CapsClient


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class Base(unittest.TestCase):
    def setUp(self):
        self.server, self.state, self.base = start_fake_caps(FakeCapsState())
        self.state.atoms.append(fact("alice@example.com", "antigravity", "gemini-3.8-flash", "2026-11-03T05:00:00Z",
                                     requests=2, input_tokens=100, output_tokens=50))
        self.sleeps = []
        self.clock = FakeClock()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def client(self, **kwargs):
        kwargs.setdefault("sleep", self.sleeps.append)
        kwargs.setdefault("clock", self.clock)
        return CapsClient(self.base, API_KEY, environ={}, **kwargs)


class BaseUrlTest(unittest.TestCase):
    def test_https_and_loopback_http_are_accepted(self):
        self.assertEqual(caps_client.validate_base_url("https://caps.example.com/", {}), "https://caps.example.com")
        self.assertEqual(caps_client.validate_base_url("http://127.0.0.1:8080", {}), "http://127.0.0.1:8080")
        self.assertEqual(caps_client.validate_base_url("http://localhost:9", {}), "http://localhost:9")
        self.assertEqual(caps_client.validate_base_url("", {}), "")

    def test_plain_http_credentials_paths_and_queries_are_refused(self):
        for url in ("http://caps.example.com", "https://user:pw@caps.example.com", "https://caps.example.com/v1",
                    "https://caps.example.com?x=1", "https://caps.example.com#f", "ftp://caps.example.com",
                    "https://caps.example.com:99999", "https://caps example.com"):
            with self.assertRaises(ValueError, msg=url):
                caps_client.validate_base_url(url, {})

    def test_loopback_http_is_refused_on_cloud_run(self):
        with self.assertRaises(ValueError):
            caps_client.validate_base_url("http://127.0.0.1:8080", {"K_SERVICE": "ai-control-plane"})

    def test_configured_needs_both_url_and_key(self):
        self.assertFalse(CapsClient("", "k", environ={}).configured)
        self.assertFalse(CapsClient("https://caps.example.com", "", environ={}).configured)
        self.assertTrue(CapsClient("https://caps.example.com", "k", environ={}).configured)

    def test_unconfigured_client_refuses_calls(self):
        with self.assertRaises(CapsApiError) as cm:
            CapsClient("", "", environ={}).get("/v1/health")
        self.assertEqual(cm.exception.code, "caps_api_not_configured")

    def test_only_v1_paths_without_query_strings(self):
        c = CapsClient("https://caps.example.com", "k", environ={})
        for path in ("/admin", "v1/x", "/v1/../admin", "/v1/usage/users?email=a"):
            with self.assertRaises(ValueError, msg=path):
                c.get(path)

    def test_tls_minimum_is_1_2(self):
        c = CapsClient("https://caps.example.com", "k", environ={})
        https = [h for h in c._opener.handlers if isinstance(h, urllib.request.HTTPSHandler)]  # pylint: disable=protected-access
        self.assertEqual(len(https), 1)
        self.assertGreaterEqual(https[0]._context.minimum_version, ssl.TLSVersion.TLSv1_2)  # pylint: disable=protected-access

    def test_repr_and_errors_never_show_the_key(self):
        c = CapsClient("https://caps.example.com", "gcpai_supersecretvalue", environ={})
        self.assertNotIn("supersecret", repr(c))
        self.assertEqual(caps_client.sanitize_message("bad key gcpai_abc123 and Bearer xyz.789"),
                         "bad key [redacted] and [redacted]")


class SettingsTest(unittest.TestCase):
    def test_env_maps_base_url_and_keeps_the_key_out_of_the_settings(self):
        env = {"CAPS_API_BASE_URL": "https://caps.example.com", "CAPS_API_KEY": "gcpai_dont_store_me"}
        layer = config.env_layer(env)
        self.assertEqual(layer["caps_api"]["base_url"], "https://caps.example.com")
        self.assertNotIn("gcpai_dont_store_me", repr(layer))
        settings = config.deep_merge(config.DEFAULTS, layer)
        client = caps_client.from_settings(settings, env)
        self.assertTrue(client.configured)
        self.assertEqual(client.read_timeout, 15)
        self.assertEqual(client.write_timeout, 180)
        self.assertEqual(client.cache_ttl, 60)
        self.assertEqual(client.stale_ttl, 3600)
        self.assertEqual(client.swr_ttl, 600)
        disabled = caps_client.from_settings(
            config.deep_merge(settings, {"caps_api": {"swr_ttl_seconds": 0}}), env)
        self.assertEqual(disabled.swr_ttl, 0)

    def test_invalid_url_or_missing_key_leaves_the_client_unconfigured(self):
        self.assertFalse(caps_client.from_settings({"caps_api": {"base_url": "https://caps.example.com"}}, {})
                         .configured)
        layer = config.env_layer({"CAPS_API_BASE_URL": "http://caps.example.com"})
        self.assertNotIn("caps_api", layer)  # rejected by the validator
        bad = caps_client.from_settings({"caps_api": {"base_url": "http://caps.example.com"}},
                                        {"CAPS_API_KEY": "k"})
        self.assertFalse(bad.configured)

    def test_viewer_view_hides_the_base_url(self):
        settings = config.deep_merge(config.DEFAULTS, {"caps_api": {"base_url": "https://caps.example.com"}})
        self.assertEqual(config.mask_settings_for_viewer(settings)["caps_api"]["base_url"], "***")

    def test_client_for_without_a_configured_client_is_none(self):
        self.assertIsNone(caps_client.client_for(support.FakeCtx()))


class TransportTest(Base):
    def test_get_sends_the_bearer_key_and_returns_json(self):
        reply = self.client().get("/v1/health")
        self.assertEqual(reply.data["status"], "ok")
        self.assertFalse(reply.stale)

    def test_wrong_key_is_an_error_and_not_retried(self):
        c = CapsClient(self.base, "gcpai_wrong", environ={}, sleep=self.sleeps.append)
        with self.assertRaises(CapsApiError) as cm:
            c.get("/v1/health")
        self.assertEqual(cm.exception.status, 401)
        self.assertEqual(self.state.count("GET", "/v1/health"), 1)
        self.assertNotIn("gcpai_wrong", cm.exception.message)

    def test_redirects_are_refused_and_not_followed(self):
        self.state.redirect_to = "http://127.0.0.1:9/steal"
        with self.assertRaises(CapsApiError) as cm:
            self.client(max_retries=0).get("/v1/health")
        self.assertEqual(cm.exception.code, "caps_api_redirect_refused")
        self.assertEqual(len(self.state.calls), 1)

    def test_upstream_messages_are_sanitized(self):
        self.state.fail(400, body='{"error":{"code":"bad","message":"echo Bearer gcpai_leak123 \\u0007 x"}}')
        with self.assertRaises(CapsApiError) as cm:
            self.client().get("/v1/health")
        self.assertNotIn("gcpai_leak123", cm.exception.message)
        self.assertNotIn("\x07", cm.exception.message)


class RetryTest(Base):
    def test_get_is_retried_twice_on_5xx_then_succeeds(self):
        self.state.fail(503, times=2)
        reply = self.client().get("/v1/health")
        self.assertEqual(reply.data["status"], "ok")
        self.assertEqual(self.state.count("GET", "/v1/health"), 3)
        self.assertEqual(len(self.sleeps), 2)

    def test_retry_after_is_honoured_on_429(self):
        self.state.fail(429, times=1, retry_after=3)
        self.client().get("/v1/health")
        self.assertEqual(self.sleeps, [3])

    def test_retry_after_is_capped(self):
        self.state.fail(429, times=1, retry_after=3600)
        self.client().get("/v1/health")
        self.assertEqual(self.sleeps, [caps_client.MAX_RETRY_AFTER])

    def test_gives_up_after_two_retries(self):
        self.state.fail(502, times=5)
        with self.assertRaises(CapsApiError) as cm:
            self.client().get("/v1/health")
        self.assertEqual(cm.exception.status, 502)
        self.assertTrue(cm.exception.unavailable)
        self.assertEqual(self.state.count("GET", "/v1/health"), 3)

    def test_client_errors_are_not_retried(self):
        for status in (400, 403, 404):
            self.state.calls.clear()
            self.state.fail(status)
            with self.assertRaises(CapsApiError):
                self.client().get("/v1/health", fresh=True)
            self.assertEqual(self.state.count("GET", "/v1/health"), 1, status)

    def test_timeouts_are_not_retried_for_reads(self):
        # A timed-out read gives up at once (the last good copy, if any, is served by _degrade) instead of holding
        # the page for (1 + retries) x timeout.
        self.state.delay = 0.4
        with self.assertRaises(CapsApiError) as cm:
            self.client(read_timeout=0.1, max_retries=2).get("/v1/health")
        self.assertEqual(cm.exception.code, "caps_api_timeout")
        self.assertEqual(self.state.count("GET", "/v1/health"), 1)

    def test_connection_errors_are_retried_for_reads(self):
        self.server.shutdown()
        self.server.server_close()
        c = self.client()
        with self.assertRaises(CapsApiError) as cm:
            c.get("/v1/health")
        self.assertEqual(cm.exception.code, "caps_api_unreachable")
        self.assertEqual(c.upstream_calls, 3)
        self.server, self.state, self.base = start_fake_caps(FakeCapsState())  # for tearDown

    def test_writes_are_never_retried_and_fail_closed(self):
        self.state.fail(503, times=3)
        c = self.client()
        with self.assertRaises(CapsApiError) as cm:
            c.write("PUT", "/v1/caps/policy", {"cost_cap": 1})
        self.assertEqual(self.state.count("PUT", "/v1/caps/policy"), 1)
        self.assertEqual(self.sleeps, [])
        err = caps_client.api_error_for(cm.exception)
        self.assertEqual(err.status, 503)
        self.assertEqual(err.code, "unavailable")

    def test_write_timeout_fails_closed(self):
        self.state.delay = 0.4
        with self.assertRaises(CapsApiError) as cm:
            self.client(write_timeout=0.1).write("POST", "/v1/users/a%40example.com/block", {"reason": "x"})
        self.assertEqual(caps_client.api_error_for(cm.exception).status, 503)
        self.assertEqual(len(self.state.calls), 1)

    def test_write_validation_errors_keep_their_meaning(self):
        self.state.fail(400)
        with self.assertRaises(CapsApiError) as cm:
            self.client().write("PUT", "/v1/caps/policy", {})
        self.assertEqual(caps_client.api_error_for(cm.exception).status, 400)
        self.assertEqual(caps_client.api_error_for(CapsApiError(401, "unauthorized", "x")).status, 503)

    def test_write_methods_only(self):
        with self.assertRaises(ValueError):
            self.client().write("GET", "/v1/caps/policy")

    def test_write_ex_returns_the_caps_request_id(self):
        c = self.client()
        self.assertFalse(c.written_within(60))
        data, request_id = c.write_ex("PUT", "/v1/caps/policy", {"cost_cap": 2})
        self.assertEqual(data["object"], "cap_policy")
        self.assertRegex(request_id, r"^req_\d{4}$")
        self.assertEqual(request_id, self.state.request_ids[-1])
        self.assertTrue(c.written_within(60))
        self.clock.now += 61
        self.assertFalse(c.written_within(60))

    def test_failed_writes_carry_the_request_id(self):
        with self.assertRaises(CapsApiError) as cm:
            self.client().write_ex("DELETE", "/v1/caps/users/nobody%40example.com")
        self.assertEqual(cm.exception.status, 404)
        self.assertRegex(cm.exception.request_id, r"^req_\d{4}$")

    def test_request_id_header_is_validated(self):
        self.assertIsNone(caps_client._request_id({"X-Request-Id": "bad id\\nwith newline"}))
        self.assertIsNone(caps_client._request_id({"X-Request-Id": "x" * 81}))
        self.assertEqual(caps_client._request_id({"X-Request-Id": "req_0001"}), "req_0001")
        self.assertIsNone(caps_client._request_id(None))


class CacheTest(Base):
    def test_identical_gets_within_the_ttl_hit_the_cache(self):
        c = self.client()
        c.get("/v1/usage/users", {"start": "2026-11-01", "end": "2026-11-05"})
        c.get("/v1/usage/users", {"end": "2026-11-05", "start": "2026-11-01"})
        self.assertEqual(self.state.count("GET", "/v1/usage/users"), 1)
        self.clock.now += 61
        c.get("/v1/usage/users", {"start": "2026-11-01", "end": "2026-11-05"})
        self.assertEqual(self.state.count("GET", "/v1/usage/users"), 2)

    def test_different_params_are_different_entries(self):
        c = self.client()
        c.get("/v1/usage/users", {"start": "2026-11-01"})
        c.get("/v1/usage/users", {"start": "2026-11-02"})
        self.assertEqual(self.state.count("GET", "/v1/usage/users"), 2)

    def test_concurrent_identical_gets_are_coalesced(self):
        self.state.delay = 0.3
        c = CapsClient(self.base, API_KEY, environ={})
        results = []
        threads = [threading.Thread(target=lambda: results.append(c.get("/v1/health").data)) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(results), 6)
        self.assertEqual(self.state.count("GET", "/v1/health"), 1)

    def test_writes_invalidate_the_cache(self):
        c = self.client()
        c.get("/v1/health")
        c.write("PUT", "/v1/caps/policy", {"cost_cap": 5})
        c.get("/v1/health")
        self.assertEqual(self.state.count("GET", "/v1/health"), 2)

    def test_explicit_invalidate_by_prefix(self):
        c = self.client()
        c.get("/v1/health")
        c.get("/v1/pricing")
        c.invalidate("/v1/pricing")
        c.get("/v1/health")
        c.get("/v1/pricing")
        self.assertEqual(self.state.count("GET", "/v1/health"), 1)
        self.assertEqual(self.state.count("GET", "/v1/pricing"), 2)

    def test_get_all_follows_cursors(self):
        for i in range(5):
            self.state.atoms.append(fact("u%d@example.com" % i, "antigravity", "m", "2026-11-03T06:00:00Z"))
        self.state.page_size = 2
        reply = self.client().get_all("/v1/usage/users", {"start": "2026-11-01", "end": "2026-11-05", "limit": 1000})
        self.assertEqual(len(reply.data["data"]), 6)
        self.assertFalse(reply.data["truncated"])
        self.assertEqual(self.state.count("GET", "/v1/usage/users"), 3)


class DegradedModeTest(Base):
    def test_last_good_copy_is_served_stale_up_to_15_minutes(self):
        c = self.client()
        first = c.get("/v1/health")
        self.assertFalse(first.stale)
        self.clock.now += 120
        self.state.fail(503, times=3)
        stale = c.get("/v1/health")
        self.assertTrue(stale.stale)
        self.assertEqual(stale.age_seconds, 120)
        self.assertEqual(stale.data, first.data)

    def test_copies_older_than_the_stale_ttl_are_not_served(self):
        c = self.client()
        c.get("/v1/health")
        self.clock.now += caps_client.STALE_TTL + 1
        self.state.fail(503, times=3)
        with self.assertRaises(CapsApiError):
            c.get("/v1/health")

    def test_unreachable_upstream_serves_the_copy(self):
        c = self.client()
        c.get("/v1/health")
        self.clock.now += 300
        self.server.shutdown()
        self.server.server_close()
        self.assertTrue(c.get("/v1/health").stale)
        self.server, self.state, self.base = start_fake_caps(FakeCapsState())

    def test_authorization_errors_are_never_hidden_by_a_copy(self):
        c = self.client()
        c.get("/v1/health")
        self.clock.now += 120
        self.state.fail(403)
        with self.assertRaises(CapsApiError) as cm:
            c.get("/v1/health")
        self.assertEqual(cm.exception.status, 403)

    def test_waiters_reuse_a_recent_failure(self):
        c = self.client()
        self.state.fail(503, times=3)
        with self.assertRaises(CapsApiError):
            c.get("/v1/health")
        calls = self.state.count("GET", "/v1/health")
        with self.assertRaises(CapsApiError):
            c.get("/v1/health")  # within FAILURE_MEMORY: no new upstream call
        self.assertEqual(self.state.count("GET", "/v1/health"), calls)

    def test_invalidate_drops_the_degraded_copy(self):
        c = self.client()
        c.get("/v1/health")
        c.invalidate()
        self.clock.now += 120
        self.state.fail(503, times=3)
        with self.assertRaises(CapsApiError):
            c.get("/v1/health")


class ParallelTest(unittest.TestCase):
    def test_at_most_six_calls_run_at_once_and_errors_are_returned(self):
        c = CapsClient("https://caps.example.com", "k", environ={})
        lock = threading.Lock()
        state = {"now": 0, "peak": 0}

        def task(i):
            def run():
                with lock:
                    state["now"] += 1
                    state["peak"] = max(state["peak"], state["now"])
                time.sleep(0.05)
                with lock:
                    state["now"] -= 1
                if i == 3:
                    raise CapsApiError(503, "x", "boom")
                return i
            return run
        res = c.run_parallel({i: task(i) for i in range(15)}, max_workers=50)
        self.assertLessEqual(state["peak"], 6)
        self.assertGreater(state["peak"], 1)
        self.assertEqual(res[5], (True, 5))
        self.assertFalse(res[3][0])
        self.assertIsInstance(res[3][1], CapsApiError)


class SwrCacheTest(Base):
    def _wait_for_calls(self, path, expected, timeout=3.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.state.count("GET", path) >= expected:
                return True
            time.sleep(0.01)
        return False

    def test_swr_serves_immediately_while_refreshing_single_flight(self):
        c = self.client(cache_ttl=60, stale_ttl=900, swr_ttl=600)
        first = c.get("/v1/usage/users", {"start": "2026-11-01", "end": "2026-11-05"})
        self.assertEqual(len(first.data["data"]), 1)
        self.assertEqual(self.state.count("GET", "/v1/usage/users"), 1)

        # Add a new user upstream, slow the upstream, and advance clock past cache_ttl (still within swr_ttl).
        self.state.atoms.append(fact("bob@example.com", "antigravity", "gemini-3.8-flash", "2026-11-04T05:00:00Z",
                                     requests=1, input_tokens=50, output_tokens=20))
        self.state.delay = 0.25
        self.clock.now += 120

        # Multiple concurrent callers get the stale copy IMMEDIATELY (<100ms) and trigger ONLY ONE background refresh.
        t0 = time.monotonic()
        r1 = c.get("/v1/usage/users", {"start": "2026-11-01", "end": "2026-11-05"})
        r2 = c.get("/v1/usage/users", {"start": "2026-11-01", "end": "2026-11-05"})
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.15)
        self.assertFalse(r1.stale)
        self.assertEqual(len(r1.data["data"]), 1)
        self.assertEqual(len(r2.data["data"]), 1)

        # Wait for the single background refresh to complete and update cache.
        self.assertTrue(self._wait_for_calls("/v1/usage/users", 2))
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            refreshed = c.get("/v1/usage/users", {"start": "2026-11-01", "end": "2026-11-05"})
            if len(refreshed.data["data"]) == 2:
                break
            time.sleep(0.01)
        self.assertEqual(len(refreshed.data["data"]), 2)
        self.assertEqual(self.state.count("GET", "/v1/usage/users"), 2)

    def test_fresh_and_invalidate_bypass_swr_and_block_stale_writeback(self):
        c = self.client(cache_ttl=60, stale_ttl=900, swr_ttl=600)
        c.get("/v1/health")
        self.assertEqual(self.state.count("GET", "/v1/health"), 1)

        # fresh=True bypasses SWR synchronously even within swr_ttl.
        self.clock.now += 120
        c.get("/v1/health", fresh=True)
        self.assertEqual(self.state.count("GET", "/v1/health"), 2)

        # Start a slow SWR background refresh, then issue a write() which calls invalidate().
        # The in-flight pre-write background refresh must NOT repopulate the cache after write().
        self.state.delay = 0.25
        self.clock.now += 120
        c.get("/v1/health")  # serves stale immediately and spawns slow background refresh
        self.state.delay = 0.0
        c.write("PUT", "/v1/caps/policy", {"cost_cap": 10})
        time.sleep(0.35)  # allow the pre-write background refresh to finish (must be discarded!)
        # Next read after write MUST hit upstream (cache was not clobbered by pre-write SWR refresh).
        before = self.state.count("GET", "/v1/health")
        c.get("/v1/health")
        self.assertEqual(self.state.count("GET", "/v1/health"), before + 1)

    def test_swr_skips_when_outer_ttl_cache_is_revalidating(self):
        from controlplane import cache as cache_mod
        c = self.client(cache_ttl=60, stale_ttl=900, swr_ttl=600)
        c.get("/v1/health")
        self.clock.now += 120
        cache_mod._REVALIDATING.active = True
        try:
            c.get("/v1/health")
        finally:
            cache_mod._REVALIDATING.active = False
        # Must have fetched synchronously (not returned stale copy from CapsClient SWR).
        self.assertEqual(self.state.count("GET", "/v1/health"), 2)

    def test_swr_background_403_evicts_entry(self):
        c = self.client(cache_ttl=60, stale_ttl=900, swr_ttl=600)
        c.get("/v1/health")
        self.clock.now += 120
        self.state.fail(403, times=5)
        # First call serves stale and kicks off background refresh which hits 403 and evicts the entry.
        c.get("/v1/health")
        self.assertTrue(self._wait_for_calls("/v1/health", 2))
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and c._lookup(caps_client._cache_key("/v1/health", None)) is not None:
            time.sleep(0.01)
        with self.assertRaises(CapsApiError) as cm:
            c.get("/v1/health")
        self.assertEqual(cm.exception.status, 403)


if __name__ == "__main__":
    unittest.main()
