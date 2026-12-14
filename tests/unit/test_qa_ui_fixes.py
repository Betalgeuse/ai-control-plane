"""Unit tests for QA WS4 and WS1 UI/BFF fixes."""

from __future__ import annotations

import types
import unittest
from unittest import mock

from controlplane import auth, security
from controlplane.httpkit import ApiError
from controlplane.services import caps_governance, caps_groups, caps_wtu, system


class PasswordPolicyAndSecretCleanupTest(unittest.TestCase):
    def test_password_policy_min_8_chars(self):
        with self.assertRaises(ApiError):
            auth.check_password_policy("abcd", "viewer1")
        with self.assertRaises(ApiError):
            auth.check_password_policy("viewer12", "viewer12")
        with self.assertRaises(ApiError):
            auth.check_password_policy("admin", "admin")
        auth.check_password_policy("StrongPass123!", "viewer1")

    def test_retire_initial_admin_secret_best_effort(self):
        gcp = mock.MagicMock()
        gcp.request.side_effect = [
            ({"name": "projects/123456/secrets/ai-control-plane-admin-password/versions/1", "state": "ENABLED"}, {}),
            ({}, {}),
            ({}, {}),
        ]
        ctx = types.SimpleNamespace(
            project="demo-hub",
            quota_project="demo-hub",
            app=types.SimpleNamespace(gcp=gcp, environ={}),
        )
        system._retire_initial_admin_secret(ctx)
        self.assertEqual(gcp.request.call_count, 3)
        self.assertEqual(gcp.request.call_args_list[0].args[0], "GET")
        self.assertIn("projects/demo-hub/secrets/ai-control-plane-admin-password/versions/latest",
                      gcp.request.call_args_list[0].args[1])
        self.assertEqual(gcp.request.call_args_list[1].args[0], "POST")
        self.assertTrue(gcp.request.call_args_list[1].args[1].endswith(":addVersion"))
        self.assertEqual(gcp.request.call_args_list[2].args[0], "POST")
        self.assertTrue(gcp.request.call_args_list[2].args[1].endswith("/versions/1:disable"))
        self.assertEqual(gcp.request.call_args_list[0].kwargs["quota_project"], "demo-hub")

        # Permission error or local error must never raise.
        gcp.request.side_effect = RuntimeError("403 forbidden")
        system._retire_initial_admin_secret(ctx)


class GroupRuleMergeAndTimezoneTest(unittest.TestCase):
    def test_merge_rule_input_preserves_services(self):
        existing = {"type": "limit", "cost_cap": 5.0, "services": ["gemini_platform"], "note": "old"}
        merged = caps_groups.merge_rule_input({"type": "limit", "costCap": 10.0}, existing)
        self.assertEqual(merged["services"], ["gemini_platform"])
        self.assertEqual(merged["costCap"], 10.0)
        self.assertEqual(merged["note"], "old")

    def test_wtu_display_tz_prefers_param_then_caps_window_then_workspace(self):
        settings = {"governance": {"antigravity": {"_caps_window_timezone": "Asia/Seoul", "reset_timezone": "UTC"}},
                    "workspace": {"timezone": "America/New_York"}}
        self.assertEqual(caps_wtu._display_tz({"tz": "Asia/Tokyo"}, settings), "Asia/Tokyo")
        self.assertEqual(caps_wtu._display_tz({}, settings), "Asia/Seoul")
        settings2 = {"governance": {"antigravity": {}}, "workspace": {"timezone": "Asia/Seoul"}}
        self.assertEqual(caps_wtu._display_tz({}, settings2), "Asia/Seoul")


class SuspensionBackfillAndSessionRateLimitTest(unittest.TestCase):
    def test_backfill_suspension_since_from_audit(self):
        client = mock.MagicMock()
        client.get.return_value = types.SimpleNamespace(data={"data": [
            {"action": "user.blocked", "target": "alice@example.com", "timestamp": "2026-12-14T16:08:10Z", "actor": "admin@example.com"},
        ]})
        users = [
            {"email": "alice@example.com", "state": caps_governance.CAPPED, "suspension": {"since": None, "by": None}},
        ]
        caps_governance._backfill_suspension_since(client, users, fresh=True)
        self.assertEqual(users[0]["suspension"]["since"], "2026-12-14T16:08:10Z")
        self.assertEqual(users[0]["suspension"]["by"], "admin@example.com")

    def test_check_general_per_session_bucket(self):
        limiter = security.RateLimiter({"general": 2, "general_account": 5})
        limiter.check_general("admin", "sess-a")
        limiter.check_general("admin", "sess-a")
        with self.assertRaises(ApiError):
            limiter.check_general("admin", "sess-a")
        # Different session of the same account still has its own quota under general_account.
        limiter.check_general("admin", "sess-b")
        limiter.check_general("admin", "sess-b")

    def test_retire_initial_admin_secret_uses_numeric_version_and_sentinel(self):
        from controlplane.services import system as system_svc
        calls = []
        class FakeGcp:
            def request(self, method, url, **kwargs):
                calls.append((method, url, kwargs.get("json_body")))
                if method == "GET":
                    return ({"name": "projects/123456/secrets/ai-control-plane-admin-password/versions/1", "state": "ENABLED"}, {})
                return ({}, {})
        ctx = types.SimpleNamespace(
            project="demo-proj",
            quota_project="demo-proj",
            app=types.SimpleNamespace(gcp=FakeGcp(), environ={}),
        )
        system_svc._retire_initial_admin_secret(ctx)
        self.assertEqual(len(calls), 3)
        self.assertEqual(calls[0][0], "GET")
        self.assertTrue(calls[0][1].endswith("/versions/latest"))
        self.assertEqual(calls[1][0], "POST")
        self.assertTrue(calls[1][1].endswith(":addVersion"))
        self.assertEqual(calls[2][0], "POST")
        self.assertTrue(calls[2][1].endswith("/versions/1:disable"))
        self.assertNotIn("/versions/latest:disable", calls[2][1])


if __name__ == "__main__":
    unittest.main()
