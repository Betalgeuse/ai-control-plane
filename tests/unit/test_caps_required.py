"""The Caps API is required (S6): 503 caps_api_not_configured, the Caps API health status, Caps access states on the
Users pages (persons and service accounts), Caps policy windows, the local maintenance monitor opt-in and the fresh
monotonic clock."""

import copy
import datetime as dt
import time
import unittest
from unittest import mock

import support
from fake_caps_api import API_KEY, FakeCapsState, fact, start_fake_caps

from controlplane.caps_client import CapsClient
from controlplane.httpkit import ApiError
from controlplane.security import Identity, uid_for
from controlplane.services import caps_chargeback, caps_governance, maintenance, system, users

ALICE = "alice@example.com"
ROBOT = "robot@demo-project.iam.gserviceaccount.com"


class CapsBase(unittest.TestCase):
    def setUp(self):
        self.server, self.state, self.base = start_fake_caps(FakeCapsState())
        self.client = CapsClient(self.base, API_KEY, environ={}, sleep=lambda s: None)
        self.state.window = ("2026-11-01T00:00:00Z", "2026-12-01T00:00:00Z")
        self.state.atoms.append(fact(ALICE, "antigravity", "gemini-3.8-flash", "2026-11-03T05:00:00Z", requests=3,
                                     input_tokens=1000, output_tokens=200))

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def ctx(self, caps=True, params=None, body=None, tz="Asia/Seoul"):
        settings = support.make_settings()
        settings["workspace"]["timezone"] = tz
        settings["governance"]["antigravity"]["reset_timezone"] = tz   # the control plane's own saved value
        ctx = support.FakeCtx(settings=settings, params=params or {}, body=body or {})
        ctx.identity = Identity("admin@example.com", "admin", "iap", "iap:admin@example.com")
        if caps:
            ctx.app.caps_client = self.client
        return ctx


class HealthStatusTest(CapsBase):
    def test_not_configured(self):
        status = caps_governance.caps_api_status(self.ctx(caps=False))
        self.assertEqual((status["configured"], status["reachable"], status["error"]),
                         (False, None, "caps_api_not_configured"))

    def test_reachable_with_version_and_probe_cache(self):
        ctx = self.ctx()
        self.assertEqual(caps_governance.caps_api_status(ctx, probe=False)["reachable"], None)   # never probed
        status = caps_governance.caps_api_status(ctx)
        self.assertEqual((status["configured"], status["reachable"], status["version"]), (True, True, "1.5.0"))
        caps_governance.caps_api_status(ctx)
        self.assertEqual(self.state.count("GET", "/v1/health"), 1)        # cached for HEALTH_TTL
        self.assertTrue(caps_governance.caps_api_status(ctx, probe=False)["reachable"])   # bootstrap: no call
        self.assertEqual(self.state.count("GET", "/v1/health"), 1)

    def test_timezone_is_known_right_after_a_restart(self):
        """QA WS2-08: a new instance (no /v1/usage answer yet) had capsApi.timezone null, so the time zone check was
        skipped after every deployment or restart. The status now takes the Caps time zone from the policy."""
        self.state.policy["reset_timezone"] = "America/New_York"
        ctx = self.ctx(tz="Asia/Seoul")
        status = caps_governance.caps_api_status(ctx)
        self.assertEqual((status["timezone"], status["timezoneMismatch"]), ("America/New_York", True))
        self.assertEqual(caps_governance.caps_api_status(ctx, probe=False)["timezone"], "America/New_York")
        self.assertEqual(self.state.count("GET", "/v1/caps/policy"), 1)   # looked up once per instance
        caps_governance.caps_api_status(ctx)
        self.assertEqual(self.state.count("GET", "/v1/caps/policy"), 1)
        # A /v1/usage answer (the authoritative time zone) wins over the hint.
        self.client.caps_timezone = "Asia/Seoul"
        status = caps_governance.caps_api_status(ctx, probe=False)
        self.assertEqual((status["timezone"], status["timezoneMismatch"]), ("Asia/Seoul", False))

    def test_unreachable(self):
        self.state.fail(503, times=10, path_prefix="/v1/health")
        status = caps_governance.caps_api_status(self.ctx())
        self.assertFalse(status["reachable"])
        self.assertTrue(status["error"])

    def test_health_check_row_and_capsapi_object(self):
        ctx = self.ctx()
        system_status = system._caps_status(ctx)   # pylint: disable=protected-access
        self.assertEqual(
            set(system_status),
            {"configured", "reachable", "version", "timezone", "timezoneMismatch",
             "workspaceTimezone", "hubProject", "hubRegion", "serviceName"},
        )
        self.assertTrue(system_status["reachable"])
        # Viewer callers receive only the minimal 5-key shape (no hub deployment identifiers).
        viewer_ctx = self.ctx()
        viewer_ctx.identity = Identity("viewer@example.com", "viewer", "iap", "iap:viewer@example.com")
        viewer_status = system._caps_status(viewer_ctx, probe=False)   # pylint: disable=protected-access
        self.assertEqual(set(viewer_status), {"configured", "reachable", "version", "timezone", "timezoneMismatch"})

    def test_not_configured_message_has_a_remediation(self):
        err = caps_governance.not_configured_error()
        self.assertEqual((err.code, err.status), ("caps_api_not_configured", 503))
        self.assertIn("CAPS_API_BASE_URL", err.message)
        self.assertIn("Install the Caps API first", err.message)


class AccessStateTest(CapsBase):
    """F1/F2: access states come from the Caps API rows, never from the project allow policy."""

    def internal(self):
        payload, internal = caps_governance.default_status(self.ctx())
        return payload, internal

    def test_person_without_a_caps_row_is_allowed_and_suspended_rows_are_capped(self):
        self.state.suspensions["carol@example.com"] = {"until": "2026-12-01T00:00:00Z"}
        payload, internal = self.internal()
        self.assertTrue(internal["readable"])
        out = users.iam_for("dave@example.com", payload, internal, ctx=self.ctx(), blocked_map={})
        self.assertEqual((out["state"], out["reason"]), ("ENFORCEABLE_ALLOWED", None))
        carol = users.iam_for("carol@example.com", payload, internal, ctx=self.ctx(), blocked_map={})
        self.assertEqual(carol["state"], "CAPPED_BY_TOOL")
        self.assertEqual(carol["restoreAt"], "2026-12-01T00:00:00Z")

    def test_people_with_usage_but_no_cap_row_are_in_the_status_population(self):
        self.state.policy["metered_surfaces"] = ["gemini_platform"]    # the fake then lists no cap row for alice
        payload, _ = self.internal()
        alice = next(u for u in payload["users"] if u["email"] == ALICE)
        self.assertEqual(alice["state"], "ENFORCEABLE_ALLOWED")
        self.assertEqual(alice["requests"], 3)
        self.assertEqual(payload["population"]["total"], 1)

    def test_service_account_is_shown_read_only(self):
        self.state.suspensions[ROBOT] = {"until": "2027-01-01T00:00:00Z"}
        payload, internal = self.internal()
        self.assertNotIn(ROBOT, {u["email"] for u in payload["users"]})   # never acted on from the status
        out = users.iam_for(ROBOT, payload, internal, ctx=self.ctx(), blocked_map={})
        self.assertEqual(out["state"], "CAPPED_BY_TOOL")
        self.assertTrue(out["serviceAccount"])
        iam, _, _, _ = users._detail_iam(self.ctx(), ROBOT, (True, (payload, internal)))  # pylint: disable=protected-access
        self.assertEqual(iam["actions"], {"allow": False, "disallow": False, "blockAll": False, "unblockAll": False})
        self.assertIn("read-only", iam["note"])
        self.assertIsNone(iam["remediation"])

    def test_caps_unreadable_is_unknown_without_the_iam_remediation(self):
        out = users.caps_access_state(ALICE, {"readable": False})
        self.assertEqual((out["state"], out["reason"]), ("UNKNOWN", "CAPS_API_UNAVAILABLE"))
        self.assertNotIn("POLICY_UNREADABLE", str(out))


class CapsPolicyWindowTest(CapsBase):
    """F4: the period preview and the billing-report month follow the Caps policy (reset time zone UTC here),
    not the workspace time zone (Asia/Seoul)."""

    def test_period_preview_defaults_come_from_the_caps_policy(self):
        out = caps_governance.period_preview(self.ctx())
        self.assertEqual(out["timezone"], "UTC")
        local = caps_governance.period_preview(self.ctx(caps=False))
        self.assertEqual(local["timezone"], "Asia/Seoul")
        sent = caps_governance.period_preview(self.ctx(params={"tz": "Europe/Paris"}))
        self.assertEqual(sent["timezone"], "Europe/Paris")             # the page's unsaved value still wins

    def test_billing_report_month_uses_the_caps_reset_time_zone(self):
        ctx = self.ctx(params={"month": "2026-11"})
        seen = {}

        def fake_report(c, month, project=None):
            seen["month"] = month
            return {"currency": "USD", "month": month, "complete": True, "users": [],
                    "totals": {"requests": 0, "tokens": 0, "promptTokens": 0, "cachedTokens": 0, "outputTokens": 0,
                               "cost": 0.0, "chargeable": 0.0}}
        with mock.patch.object(caps_chargeback, "billing_report", side_effect=fake_report):
            out = caps_chargeback.governance_billing_report(ctx)
        self.assertEqual(seen["month"], "2026-11")
        self.assertEqual(out["timezone"], "UTC")

    def test_policy_settings_leave_the_request_settings_unchanged(self):
        ctx = self.ctx()
        before = copy.deepcopy(ctx.settings)
        merged = caps_governance.policy_settings(ctx)
        self.assertEqual(merged["governance"]["antigravity"]["reset_timezone"], "UTC")
        self.assertEqual(ctx.settings, before)


class NotConfiguredMixedPagesTest(CapsBase):
    def test_access_action_and_chargeback_need_the_caps_api(self):
        with self.assertRaises(ApiError) as err:
            users.access_action(self.ctx(caps=False, body={"uid": uid_for(ALICE), "action": "block_all"}))
        self.assertEqual(err.exception.code, "caps_api_not_configured")
        from controlplane.services import chargeback
        with self.assertRaises(ApiError) as err:
            chargeback._billing_report(self.ctx(caps=False), "2026-11")   # pylint: disable=protected-access
        self.assertEqual(err.exception.status, 503)


class _Status:
    """A budgets.BudgetStatus stand-in: one unit budget over its 50 % and 80 % thresholds."""
    NODE = {"id": "b_00000000a1", "scope": "unit", "unitId": "u_sales", "thresholds": [50, 80, 100]}

    def __init__(self, crossed=(50, 80)):
        self.units = {"u_sales": {"node": self.NODE, "crossed": list(crossed)}}
        self.projects = {}


class BudgetAlertsTest(CapsBase):
    """D4: organization unit budget thresholds announced once per month from the Caps chargeback figures."""
    HOOK = "https://hooks.slack.com/services/T000/B000/XXXX"

    def setUp(self):
        super().setUp()
        from controlplane import settings_store
        self.aux = settings_store.AuxDocStore(settings_store.MemoryStore())

    def actx(self, caps=True, hook=HOOK):
        ctx = self.ctx(caps=caps)
        ctx.settings["governance"]["antigravity"]["webhook_url"] = hook
        ctx.app.aux_docs = self.aux
        return ctx

    def run_alerts(self, ctx, status, post_status=200):
        from controlplane.services import budget_alerts, budgets, governance, org_model
        posts = []

        class _Resp:
            def __init__(self, st):
                self.status = st

            def read(self, _n=None):
                return b"ok"

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

        def pinned_post(url, method="POST", body=None, headers=None, timeout=None,
                        allowed_hosts=None, allow_redirects=None, check_status=None):
            import json as _json
            posts.append((url, _json.loads(body.decode("utf-8")) if body else None, allow_redirects))
            return _Resp(post_status)

        tree = mock.Mock(units={"u_sales": {}}, projects={})
        with mock.patch.object(budgets, "load", return_value=tree), \
                mock.patch.object(governance, "_unit_budgets", return_value=({}, status)), \
                mock.patch.object(org_model, "load", return_value=None), \
                mock.patch.object(budgets, "alert_text",
                                  side_effect=lambda node, th, st, org: "Unit <!channel> reached %d%%." % th), \
                mock.patch.object(governance, "write_audit", return_value=True), \
                mock.patch("controlplane.services.base.open_pinned_https", side_effect=pinned_post):
            return budget_alerts.run(ctx), posts

    def test_a_crossed_threshold_is_sent_once(self):
        out, posts = self.run_alerts(self.actx(), _Status())
        self.assertEqual(out["sent"], 2)
        self.assertEqual(len(posts), 1)
        url, body, redirects = posts[0]
        self.assertEqual((url, redirects), (self.HOOK, False))
        self.assertNotIn("<", body["text"])                 # mentions neutralised
        self.assertIn("\u2039!channel\u203a", body["text"])
        again, posts = self.run_alerts(self.actx(), _Status())
        self.assertEqual((again["sent"], posts), (0, []))
        more, posts = self.run_alerts(self.actx(), _Status(crossed=(50, 80, 100)))
        self.assertEqual((more["sent"], len(posts)), (1, 1))   # only the new threshold

    def test_a_failed_delivery_is_not_recorded_and_retried(self):
        out, posts = self.run_alerts(self.actx(), _Status(), post_status=500)
        self.assertEqual((out["error"], out["pending"], len(posts)), ("webhook_failed", 2, 1))
        out, posts = self.run_alerts(self.actx(), _Status())
        self.assertEqual((out["sent"], len(posts)), (2, 1))

    def test_skipped_without_the_caps_api_or_an_allowed_webhook(self):
        out, posts = self.run_alerts(self.actx(caps=False), _Status())
        self.assertEqual(out["skipped"], "caps_api_not_configured")
        self.assertIn("Caps API", out["note"])
        self.assertEqual(posts, [])
        out, posts = self.run_alerts(self.actx(hook="https://evil.example.com/hook"), _Status())
        self.assertEqual((out["skipped"], posts), ("no_webhook", []))

    def test_maintenance_task_retries_after_a_failure_and_notes_a_skip(self):
        from controlplane import settings_store
        app = support.FakeApp()
        app.settings = settings_store.SettingsManager(support.make_settings(), settings_store.MemoryStore())
        app.gcp = None
        with mock.patch("controlplane.services.budget_alerts.run", return_value={"error": "webhook_failed"}) as run:
            maintenance._budget_alerts(app, app.settings.snapshot()[0], "system", "scheduled", {})   # pylint: disable=protected-access
            maintenance._budget_alerts(app, app.settings.snapshot()[0], "system", "scheduled", {})   # pylint: disable=protected-access
        self.assertEqual(run.call_count, 2)                  # an error is retried on the next tick
        with mock.patch("controlplane.services.budget_alerts.run",
                        return_value={"skipped": "caps_api_not_configured", "note": "x"}) as run:
            maintenance._budget_alerts(app, app.settings.snapshot()[0], "system", "scheduled", {})   # pylint: disable=protected-access
            maintenance._budget_alerts(app, app.settings.snapshot()[0], "system", "scheduled", {})   # pylint: disable=protected-access
        self.assertEqual(run.call_count, 1)                  # a successful (skipped) check waits BUDGET_ALERT_SECONDS
        rec = maintenance.status(app)["budget_alerts"]
        self.assertEqual((rec["status"], rec["summary"]["skipped"]), ("ok", "caps_api_not_configured"))


class LocalMonitorTest(unittest.TestCase):
    """F6: a local run starts the in-process maintenance monitor only with MAINTENANCE_MONITOR=1."""

    def app(self, mode):
        settings = support.make_settings()
        settings["security"]["auth_mode"] = mode
        mgr = mock.Mock()
        mgr.snapshot.return_value = (settings, 1)
        return mock.Mock(settings=mgr)

    def test_local_needs_the_opt_in(self):
        app = self.app("local")
        self.assertFalse(maintenance.local_monitor_allowed(app, {}))
        self.assertTrue(maintenance.local_monitor_allowed(app, {"MAINTENANCE_MONITOR": "1"}))
        monitor = maintenance.MaintenanceMonitor(app, environ={})
        self.assertFalse(monitor.start())
        self.assertIsNone(monitor._thread)   # pylint: disable=protected-access

    def test_shared_modes_are_unchanged(self):
        self.assertTrue(maintenance.local_monitor_allowed(self.app("iap"), {}))
        self.assertTrue(maintenance.local_monitor_allowed(self.app("google"), {"K_SERVICE": ""}))


class FreshClockTest(unittest.TestCase):
    """A just-started sandbox has time.monotonic() near 0: "never happened" must not read as "just happened"."""

    def test_caps_client_has_no_write_until_one_happens(self):
        client = CapsClient("https://caps.example.com", API_KEY, environ={}, clock=lambda: 0.5)
        self.assertFalse(client.written_within(60))

    def test_adc_failure_memory_starts_empty(self):
        from controlplane.gcp import Gcp
        gcp = Gcp(max_workers=1)
        try:
            self.assertIsNone(gcp._base_error_at)   # pylint: disable=protected-access
        finally:
            gcp.pool.shutdown(wait=False)
            gcp.subpool.shutdown(wait=False)
            gcp.orchestrator.shutdown(wait=False)

    def test_monotonic_is_usable(self):
        self.assertGreaterEqual(time.monotonic(), 0.0)
        self.assertIsInstance(dt.datetime.now(dt.timezone.utc), dt.datetime)


if __name__ == "__main__":
    unittest.main()
