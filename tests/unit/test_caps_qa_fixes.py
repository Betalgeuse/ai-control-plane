"""Pre-delivery QA fixes on the Caps write paths (cap set / lift correctness through the BFF).

- Caps 412 / 422 answers keep their meaning (409 / 400 with the Caps message) instead of "unavailable, try again".
- The drawer disallow and a block rule never target the signed-in administrator or a listed administrator.
- Exception rules accept workforce identity principals, and exception delete accepts a uid.
- A project cap lifted for the period shows as lifted, not paused / provisioning, while its deny policy is removed.
- The caps-onboarding apply route is rate limited like every other governance write.
"""

import unittest

from fake_caps_api import FakeCapsState  # noqa: F401  (imported for parity with the other Caps suites)
from test_caps_writes import ALICE, BOB, CapsWriteBase

from controlplane import app as app_module
from controlplane import caps_client
from controlplane.caps_client import CapsApiError
from controlplane.httpkit import ApiError
from controlplane.security import uid_for
from controlplane.services import caps_control, caps_governance, governance

WORKFORCE = "principal://iam.googleapis.com/locations/global/workforcePools/acme-pool/subject/dana@acme.example"


class ErrorMappingTest(unittest.TestCase):
    def test_caller_errors_keep_their_meaning(self):
        cases = {400: ("bad_request", 400), 404: ("not_found", 404), 409: ("conflict", 409),
                 412: ("conflict", 409), 422: ("bad_request", 400)}
        for status, (code, http) in cases.items():
            err = caps_client.api_error_for(CapsApiError(status, "x", "Project 'p' is outside the workspace scope."))
            self.assertEqual((err.code, err.status), (code, http), status)
            self.assertIn("outside the workspace scope", err.message)

    def test_availability_and_key_errors_fail_closed_with_503(self):
        for status in (0, 401, 403, 429, 500, 502, 503, 504):
            err = caps_client.api_error_for(CapsApiError(status, "x", "secret-free message"))
            self.assertEqual((err.code, err.status), ("unavailable", 503), status)
            self.assertNotIn("secret-free", err.message)


class LockoutGuardTest(CapsWriteBase):
    def test_disallow_refuses_the_signed_in_administrator(self):
        me = "admin@example.com"
        with self.assertRaises(ApiError) as err:
            caps_governance.user_action(self.ctx(body={"uid": uid_for(me), "email": me, "action": "disallow"}))
        self.assertEqual(err.exception.code, "conflict")
        self.assertEqual(self.writes("POST"), [])
        self.assertEqual(self.writes("PUT"), [])

    def test_block_rule_refuses_a_listed_administrator(self):
        settings = self.settings()
        settings["security"]["admins"] = ["admin@example.com", BOB]
        with self.assertRaises(ApiError) as err:
            caps_governance.exception_save(self.ctx(body={"email": BOB, "type": "block"}, settings=settings))
        self.assertEqual(err.exception.code, "conflict")
        self.assertEqual(self.state.writes, [])

    def test_domain_wildcard_admins_do_not_stop_blocking_people(self):
        settings = self.settings()
        settings["security"]["admins"] = ["admin@example.com", "*@example.com"]
        out = caps_governance.exception_save(self.ctx(body={"email": BOB, "type": "block"}, settings=settings))
        self.assertEqual(out["exception"]["type"], "block")
        self.assertIn(BOB, self.state.blocks)
        caps_governance.exception_delete(self.ctx(body={"email": BOB}, settings=settings))
        self.assertNotIn(BOB, self.state.blocks)

    def test_limit_and_allow_rules_for_an_administrator_are_still_allowed(self):
        out = caps_governance.exception_save(self.ctx(body={"email": "admin@example.com", "type": "limit",
                                                            "costCap": 5}))
        self.assertEqual(out["exception"]["type"], "limit")


class TargetResolutionTest(CapsWriteBase):
    def test_workforce_principal_limit_rule(self):
        # (The fake Caps API unquotes the whole path, so the single-user GET of a principal with slashes falls back to
        # the full status read here; the real Caps router unquotes per segment.)
        out = caps_governance.exception_save(self.ctx(body={"email": WORKFORCE, "type": "limit", "costCap": 2.5}))
        key = out["exception"]["email"]
        self.assertTrue(key.startswith("principal://"))
        put = self.writes("PUT", "/v1/caps/users/")[-1]
        self.assertEqual(put[2]["cost_cap"], 2.5)
        self.assertIn("workforcepools/acme-pool/subject/dana@acme.example", put[1].lower())

    def test_service_accounts_and_garbage_are_refused(self):
        # This fake is a Caps API without service account support (older than 1.9.0): the refusal says so.
        for email, code in (("robot@proj.iam.gserviceaccount.com", "caps_upgrade_required"),
                            ("not-an-email", "bad_request"), (42, "bad_request")):
            with self.assertRaises(ApiError) as err:
                caps_governance.exception_save(self.ctx(body={"email": email, "type": "allow"}))
            self.assertEqual(err.exception.code, code, email)
        self.assertEqual(self.state.writes, [])

    def test_exception_delete_by_uid(self):
        caps_governance.exception_save(self.ctx(body={"email": ALICE, "type": "limit", "requestCap": 7}))
        out = caps_governance.exception_delete(self.ctx(body={"uid": uid_for(ALICE)}))
        self.assertEqual(out["email"], ALICE)
        self.assertNotIn(ALICE, self.state.rules)

    def test_exception_delete_unknown_uid_is_404(self):
        with self.assertRaises(ApiError) as err:
            caps_governance.exception_delete(self.ctx(body={"uid": "0" * 16}))
        self.assertEqual(err.exception.code, "not_found")


class FreshAfterWriteTest(CapsWriteBase):
    def test_block_then_unblock_is_visible_on_the_next_status_read(self):
        ctx = self.ctx()
        before = {u["email"]: u["state"] for u in caps_governance.status(ctx)["users"]}
        self.assertEqual(before[BOB], governance.EA)
        caps_governance.exception_save(self.ctx(body={"email": BOB, "type": "block"}))
        after = {u["email"]: u["state"] for u in caps_governance.status(self.ctx())["users"]}
        self.assertEqual(after[BOB], governance.BLOCKED)
        caps_governance.exception_delete(self.ctx(body={"email": BOB}))
        final = {u["email"]: u["state"] for u in caps_governance.status(self.ctx())["users"]}
        self.assertEqual(final[BOB], governance.EA)

    def test_caps_422_on_a_write_is_a_400_and_is_audited(self):
        self.state.fail(422, times=1, path_prefix="/v1/caps/users/", method="PUT")
        with self.assertRaises(ApiError) as err:
            caps_governance.exception_save(self.ctx(body={"email": BOB, "type": "limit", "costCap": 3}))
        self.assertEqual((err.exception.code, err.exception.status), ("bad_request", 400))
        self.assertEqual(self.last_audit("exception_save")["result"], "failed")


class ProjectCapRowTest(unittest.TestCase):
    def _row(self, iam):
        raw = {"project_id": "spoke-a", "configured": {"amount": 100.0, "currency": "USD", "action": "hard_cap"},
               "iam_deny_cap": iam}
        return caps_control._project_cap_row("spoke-a", raw, "hub-p")  # pylint: disable=protected-access

    def test_enforced_cap_is_paused(self):
        row = self._row({"state": "ENFORCED", "enforcement_status": "enforced", "policy_exists": True,
                         "current_spend": 120.0, "utilization_pct": 120.0})
        self.assertEqual((row["state"], row["paused"], row["lifted"]), ("paused", True, False))

    def test_lifted_cap_shows_lifted_while_the_policy_is_released(self):
        row = self._row({"state": "AWAITING_NEXT_PERIOD", "enforcement_status": "propagating",
                         "policy_exists": True, "lifted_period": "2026-12", "current_spend": 120.0,
                         "utilization_pct": 120.0})
        self.assertFalse(row["paused"])
        self.assertTrue(row["lifted"])
        self.assertTrue(row["releasing"])
        self.assertNotIn(row["state"], ("paused", "provisioning"))

    def test_lifted_cap_after_release(self):
        row = self._row({"state": "AWAITING_NEXT_PERIOD", "enforcement_status": "none", "policy_exists": False,
                         "lifted_period": "2026-12", "current_spend": 50.0, "utilization_pct": 50.0})
        self.assertEqual((row["state"], row["paused"], row["lifted"], row["releasing"]),
                         ("active", False, True, False))

    def test_notify_only_backend_never_reports_paused(self):
        row = self._row({"state": "ENFORCED", "enforcement_status": "notify_only", "policy_exists": False,
                         "enforcement_backend": "notify_only", "current_spend": 150.0, "utilization_pct": 150.0})
        self.assertFalse(row["paused"])

    def test_uncapped_project_has_no_lift_flags(self):
        row = caps_control._project_cap_row("spoke-b", {}, "hub-p")  # pylint: disable=protected-access
        self.assertEqual((row["state"], row["lifted"], row["releasing"]), ("uncapped", False, False))


class RouteOptionsTest(unittest.TestCase):
    def test_caps_onboarding_apply_is_rate_limited(self):
        opts = app_module.ROUTER.routes[("POST", "/api/v1/governance/antigravity/caps-onboarding/apply")][1]
        self.assertEqual(opts.get("rate"), "governance")
        self.assertTrue(opts.get("admin"))


class FreshReadFallbackTest(unittest.TestCase):
    """A fresh=true read that fails (the Caps recompute is slower than the timeout) is not retried three times and
    then answered with the pre-write copy: the same read without fresh=true follows at once."""

    def setUp(self):
        from fake_caps_api import API_KEY, start_fake_caps
        self.server, self.state, base = start_fake_caps(FakeCapsState())
        self.client = caps_client.CapsClient(base, API_KEY, environ={}, sleep=lambda s: None)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def test_failed_fresh_read_falls_back_to_the_regular_read_once(self):
        self.state.fail(503, times=1, path_prefix="/v1/caps/users")
        reply = self.client.get("/v1/caps/users", {"limit": 5, "fresh": True}, fresh=True)
        self.assertFalse(reply.stale)
        users_calls = [q for m, p, q in self.state.calls if p == "/v1/caps/users"]
        self.assertEqual(len(users_calls), 2)                 # one fresh attempt, one regular read
        self.assertEqual(users_calls[0].get("fresh"), "true")
        self.assertNotIn("fresh", users_calls[1])

    def test_fresh_timeout_is_not_retried(self):
        self.state.delay = 0.4
        from fake_caps_api import API_KEY
        client = caps_client.CapsClient(self.client.base_url, API_KEY, environ={}, sleep=lambda s: None,
                                        read_timeout=0.1)
        with self.assertRaises(CapsApiError):
            client.get("/v1/health", {"fresh": True}, fresh=True)
        # 1 fresh attempt + the regular read (which may retry a timeout once) = at most 3, never 3 fresh attempts
        fresh_calls = [q for m, p, q in self.state.calls if p == "/v1/health" and q.get("fresh") == "true"]
        self.assertEqual(len(fresh_calls), 1)
        self.assertLessEqual(self.state.count("GET", "/v1/health"), 3)

    def test_regular_reads_keep_their_retries(self):
        self.state.fail(503, times=1, path_prefix="/v1/health")
        reply = self.client.get("/v1/health")
        self.assertFalse(reply.stale)
        self.assertEqual(self.state.count("GET", "/v1/health"), 2)


class ScopedInvalidationTest(unittest.TestCase):
    def test_governance_write_keeps_unrelated_route_caches(self):
        from controlplane.cache import TTLCache
        app = app_module.App.__new__(app_module.App)
        app.cache = TTLCache(64)
        keep = [("route", "/api/v1/agent-platform/gateways/traffic", None, (), 1),
                ("route", "/api/v1/model-armor/events", None, (), 1),
                ("route", "/api/v1/system/available-months", None, (), 1),
                ("memo", "agent_gateways", 1, None, "inventory")]
        drop = [("route", "/api/v1/governance/antigravity/status", None, (), 1),
                ("route", "/api/v1/budgets", None, (), 1), ("route", "/api/v1/users", None, (), 1),
                ("route", "/api/v1/overview/summary", None, (), 1), ("caps_api_health",),
                ("memo", "eligible_users", 1, None, "x")]
        for key in keep + drop:
            app.cache.set(key, "v", 600)
        app.invalidate_governance()
        for key in keep:
            self.assertEqual(app.cache.get(key)[0], True, key)
        for key in drop:
            self.assertEqual(app.cache.get(key)[0], False, key)


class ModelArmorTextTest(unittest.TestCase):
    def test_python_repr_becomes_readable_lines(self):
        from controlplane.services import model_armor
        self.assertEqual(model_armor.readable_text("{'uri': 'https://n.example/x', 'title': 'Doc A'}"),
                         "Doc A - https://n.example/x")
        self.assertEqual(model_armor.readable_text('[{"title": "A", "uri": "u1"}, {"title": "B", "uri": "u2"}]'),
                         "A - u1\nB - u2")
        for plain in ("plain {text}", "", None, "{not: python}", "__import__('os').system('x')"):
            self.assertEqual(model_armor.readable_text(plain), plain)


class TelemetryEventTest(unittest.TestCase):
    def test_events_carry_a_code_and_params(self):
        from controlplane.services import telemetry_routing
        ev = telemetry_routing._event("created", {"id": "rt_1", "sink": "s", "title": "t"},  # pylint: disable=protected-access
                                      "2 logs, sampling 50%, retention 3 days", code="route_saved",
                                      params={"logs": 2, "samplePercent": 50, "retentionDays": 3})
        self.assertEqual(ev["detailCode"], "route_saved")
        self.assertEqual(ev["detailParams"], {"logs": 2, "samplePercent": 50, "retentionDays": 3})
        self.assertEqual(ev["detail"], "2 logs, sampling 50%, retention 3 days")   # kept for older pages


class UsageReasonTest(CapsWriteBase):
    def test_caps_timeout_is_named_as_the_reason(self):
        self.assertEqual(caps_governance._unavailable_reason(  # pylint: disable=protected-access
            CapsApiError(0, "caps_api_timeout", "x")), "caps_api_timeout")
        self.assertEqual(caps_governance._unavailable_reason(  # pylint: disable=protected-access
            CapsApiError(403, "forbidden", "x")), "caps_api_permission")
        self.state.fail(503, times=20, path_prefix="/v1/caps/users")
        out = caps_governance.status(self.ctx())
        self.assertEqual(out["usageSource"], "unavailable")
        self.assertEqual(out["usageUnavailableReason"], "caps_api_unavailable")

    def test_reason_is_null_when_usage_reads(self):
        out = caps_governance.status(self.ctx())
        self.assertIsNone(out["usageUnavailableReason"])


class ProjectCapDryRunTest(unittest.TestCase):
    def _client_ctx(self, body):
        from test_caps_control import _StubCapsClient, _make_ctx
        client = _StubCapsClient(write_responses={("PUT", "/v1/caps/projects/spoke-a"): {
            "object": "project_cap", "project_id": "spoke-a", "dry_run": bool(body.get("dryRun")),
            "configured": {"amount": 1e6, "currency": "USD", "action": "notify"},
            "apply_result": {"status": "dry_run", "op": "none"}}})
        return client, _make_ctx(client, body=body)

    def test_dry_run_is_forwarded_and_not_audited(self):
        client, ctx = self._client_ctx({"projectId": "spoke-a", "amount": 1000000, "action": "notify",
                                        "dryRun": True})
        out = caps_control.save_project_cap(ctx)
        self.assertIs(client.write_calls[0][2]["dryRun"], True)
        self.assertIs(out["dryRun"], True)

    def test_dry_run_must_be_boolean_and_defaults_to_false(self):
        client, ctx = self._client_ctx({"projectId": "spoke-a", "amount": 10, "dryRun": "yes"})
        with self.assertRaises(ApiError):
            caps_control.save_project_cap(ctx)
        client, ctx = self._client_ctx({"projectId": "spoke-a", "amount": 10})
        caps_control.save_project_cap(ctx)
        self.assertIs(client.write_calls[0][2]["dryRun"], False)

    def test_project_row_exposes_the_cap_action(self):
        row = caps_control._project_cap_row("spoke-a", {  # pylint: disable=protected-access
            "configured": {"amount": 5.0, "currency": "USD", "action": "notify"}, "iam_deny_cap": {}}, "hub")
        self.assertEqual(row["action"], "notify")
        row = caps_control._project_cap_row("spoke-b", {}, "hub")  # pylint: disable=protected-access
        self.assertIsNone(row["action"])


class BulkClearRuleServiceAccountTest(CapsWriteBase):
    def test_clear_rule_lifts_a_service_account_block(self):
        from controlplane.services import caps_groups
        sa = "robot@proj.iam.gserviceaccount.com"
        caps_groups.bulk_user_action(self.ctx(body={"action": "block", "emails": [sa]}))
        out = caps_groups.bulk_user_action(self.ctx(body={"action": "clear_rule", "emails": [sa]}))
        self.assertEqual(out["results"][0]["status"], "applied")
        self.assertTrue(self.writes("POST", "/v1/users/%s/unblock" % sa))


class AsyncAutoEnforcementTest(CapsWriteBase):
    def test_auto_mode_save_returns_before_the_run_and_the_run_happens(self):
        import time as _t
        caps_governance.ASYNC_AUTO_ENFORCEMENT = True
        try:
            self.state.policy["enforcement_mode"] = "auto"
            out = caps_governance.exception_save(self.ctx(body={"email": BOB, "type": "limit", "tokenCap": 5},
                                                          settings=self.settings(enforcement_mode="auto")))
            self.assertEqual((out["run"]["started"], out["run"]["via"]), (True, "job"))
            for _ in range(100):
                if self.state.enforce_bodies:
                    break
                _t.sleep(0.05)
            self.assertEqual(self.state.enforce_bodies[-1], {"dryRun": False})
            for _ in range(100):
                if not caps_governance._AUTO_RUN_STATE["running"]:  # pylint: disable=protected-access
                    break
                _t.sleep(0.05)
        finally:
            caps_governance.ASYNC_AUTO_ENFORCEMENT = False

    def test_sync_run_reports_job_or_run(self):
        out = caps_governance._run_summary({"via": "job"}, {"result": "job_started", "changes": []})  # pylint: disable=protected-access
        self.assertEqual(out["via"], "job")
        out = caps_governance._run_summary({"via": "job"}, {"result": "success", "changes": [  # pylint: disable=protected-access
            {"action": "block", "status": "applied"}]})
        self.assertEqual((out["via"], out["suspended"]), ("run", 1))


if __name__ == "__main__":
    unittest.main()
