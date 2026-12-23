"""Unit tests for Project Spend Caps and Model Control BFF routes (services/caps_control.py)."""

from __future__ import annotations

import datetime as dt
import json
import unittest
from unittest import mock

import support

from controlplane import app as app_mod
from controlplane.caps_client import CapsApiError, CapsReply
from controlplane.httpkit import ApiError
from controlplane.services import caps_control, caps_governance, governance


class _StubCapsClient:
    """In-memory CapsClient stand-in for deterministic unit tests."""

    def __init__(self, responses=None, write_responses=None):
        self.configured = True
        self.responses = dict(responses or {})
        self.write_responses = dict(write_responses or {})
        self.get_calls = []
        self.write_calls = []
        self.invalidations = 0
        self._written_recently = False

    def written_within(self, _seconds):
        return self._written_recently

    def invalidate(self, _prefix=None):
        self.invalidations += 1

    def get(self, path, params=None, fresh=False):
        self.get_calls.append((path, params, fresh))
        val = self.responses.get(path)
        if callable(val):
            val = val(path, params, fresh)
        if isinstance(val, Exception):
            raise val
        if isinstance(val, CapsReply):
            return val
        return CapsReply(val if val is not None else {}, False, 0)

    def get_all(self, path, params=None, data_key="data", max_pages=20, fresh=False):  # pylint: disable=unused-argument
        return self.get(path, params=params, fresh=fresh)

    def write_ex(self, method, path, body=None, headers=None, *, invalidate=True):  # pylint: disable=unused-argument
        self.write_calls.append((method, path, body))
        if invalidate:
            self._written_recently = True
            self.invalidate()
        val = self.write_responses.get((method, path))
        if val is None:
            val = self.write_responses.get(path)
        if callable(val):
            val = val(method, path, body)
        if isinstance(val, Exception):
            raise val
        return (val if isinstance(val, dict) else {}), "req-test-123"

    def run_parallel(self, tasks, max_workers=6):  # pylint: disable=unused-argument
        out = {}
        for name, fn in tasks.items():
            try:
                out[name] = (True, fn())
            except Exception as err:  # pylint: disable=broad-except
                out[name] = (False, err)
        return out


def _make_ctx(client, body=None, params=None):
    ctx = support.FakeCtx(body=body or {}, params=params or {})
    ctx.app.caps_client = client
    ctx.audit_entries = []

    def _rest(method, url, json_body=None, **_kwargs):
        if method == "POST" and url.endswith("/entries:write"):
            ctx.audit_entries.append(json_body)
            return {}
        raise AssertionError("unexpected REST call %s %s" % (method, url))

    ctx.rest = _rest
    return ctx


class RouteRegistrationTest(unittest.TestCase):
    def test_all_eight_routes_registered_with_expected_options(self):
        expected = [
            ("GET", "/api/v1/governance/antigravity/project-caps", {
                "module": "antigravity",
                "cache": True,
                "ttl": 30,
                "mask": {"nulls": ("budget", "etag")},
                "viewer_view": caps_control.project_caps_viewer_view,
            }),
            ("POST", "/api/v1/governance/antigravity/project-caps", {"module": "antigravity", "admin": True, "rate": "governance"}),
            ("POST", "/api/v1/governance/antigravity/project-caps/delete", {"module": "antigravity", "admin": True, "rate": "governance"}),
            ("POST", "/api/v1/governance/antigravity/project-caps/lift", {"module": "antigravity", "admin": True, "rate": "governance"}),
        ]
        for method, path, opts in expected:
            self.assertIn((method, path), app_mod.ROUTER.routes, "Missing route %s %s" % (method, path))
            fn, route_opts = app_mod.ROUTER.routes[(method, path)]
            self.assertTrue(hasattr(fn, "caps"), "Route %s %s must be wrapped with _CAPS" % (method, path))
            for key, val in opts.items():
                self.assertEqual(route_opts.get(key), val, "Route %s %s option %s mismatch" % (method, path, key))

        retired_model_routes = [
            ("GET", "/api/v1/governance/antigravity/model-control"),
            ("POST", "/api/v1/governance/antigravity/model-rules/group"),
            ("POST", "/api/v1/governance/antigravity/model-rules/default"),
            ("POST", "/api/v1/governance/antigravity/model-rules/evaluate"),
        ]
        for method, path in retired_model_routes:
            self.assertIn((method, path), app_mod.ROUTER.routes, "Missing retired route %s %s" % (method, path))
            fn, _ = app_mod.ROUTER.routes[(method, path)]
            with self.assertRaises(ApiError) as cm:
                fn(support.FakeCtx())
            self.assertEqual(cm.exception.status, 410, "Route %s %s must return 410 Gone" % (method, path))

    def test_require_wrapper_returns_503_when_caps_unconfigured(self):
        ctx = support.FakeCtx()
        ctx.app.caps_client = None
        fn, _ = app_mod.ROUTER.routes[("GET", "/api/v1/governance/antigravity/project-caps")]
        with self.assertRaises(ApiError) as cm:
            fn(ctx)
        self.assertEqual(cm.exception.code, "caps_api_not_configured")


class ProjectCapsTest(unittest.TestCase):
    def test_project_caps_happy_path_states_and_summary(self):
        client = _StubCapsClient(responses={
            "/v1/health": {
                "status": "ok",
                "hub_project": "hub-proj",
                "managed_projects": ["hub-proj", "spoke-warn", "spoke-paused", "spoke-prov", "spoke-uncapped"],
            },
            "/v1/caps/policy": {"currency": "USD"},
            "/v1/caps/projects": {
                "period": "2026-12",
                "data": [
                    {
                        "project_id": "hub-proj",
                        "configured": {"amount": 200.0, "currency": "USD", "services": ["antigravity"], "updated_at": "2026-12-01T00:00:00Z"},
                        "iam_deny_cap": {"state": "CONFIGURED", "enforcement_status": "none", "current_spend": 25.0, "utilization_pct": 12.5},
                    },
                    {
                        "project_id": "spoke-warn",
                        "configured": {"amount": 100.0, "currency": "USD", "services": ["antigravity", "gemini_platform"]},
                        "iam_deny_cap": {"state": "CONFIGURED", "enforcement_status": "none", "current_spend": 85.0, "utilization_pct": 85.0},
                    },
                    {
                        "project_id": "spoke-paused",
                        "configured": {"amount": 50.0, "currency": "USD", "services": ["antigravity"]},
                        "iam_deny_cap": {"state": "ENFORCED", "enforcement_status": "enforced", "policy_exists": True, "current_spend": 52.5, "utilization_pct": 105.0},
                    },
                    {
                        "project_id": "spoke-prov",
                        "configured": {"amount": 100.0, "currency": "USD", "services": ["antigravity"]},
                        "iam_deny_cap": {"state": "ENFORCED", "enforcement_status": "propagating", "current_spend": 100.0, "utilization_pct": 100.0},
                    },
                ],
            },
        })
        ctx = _make_ctx(client)
        out = caps_control.project_caps(ctx)

        self.assertEqual(out["currency"], "USD")
        self.assertEqual(out["hubProject"], "hub-proj")
        self.assertEqual(out["projects"][0]["projectId"], "hub-proj")
        self.assertEqual(out["projects"][0]["role"], "hub")

        by_id = {p["projectId"]: p for p in out["projects"]}
        self.assertEqual(by_id["hub-proj"]["state"], "active")
        self.assertEqual(by_id["hub-proj"]["currency"], "USD")
        self.assertFalse(by_id["hub-proj"]["paused"])
        self.assertEqual(by_id["spoke-warn"]["state"], "warning")
        self.assertEqual(by_id["spoke-paused"]["state"], "paused")
        self.assertTrue(by_id["spoke-paused"]["paused"])
        self.assertEqual(by_id["spoke-prov"]["state"], "provisioning")
        self.assertEqual(by_id["spoke-uncapped"]["state"], "uncapped")
        self.assertFalse(by_id["spoke-uncapped"]["hasCap"])
        self.assertIsNone(by_id["spoke-uncapped"]["amount"])
        self.assertIsNone(by_id["spoke-uncapped"]["currency"])

        self.assertEqual(out["summary"]["total"], 5)
        self.assertEqual(out["summary"]["capped"], 4)
        self.assertEqual(out["summary"]["paused"], 2)  # spoke-paused + spoke-prov (state ENFORCED)
        self.assertEqual(out["summary"]["warning"], 1)
        self.assertEqual(out["summary"]["totalBudget"], 450.0)
        self.assertEqual(out["summary"]["totalSpent"], 262.5)

    def test_project_caps_graceful_degradation_on_403_and_404(self):
        client = _StubCapsClient(responses={
            "/v1/caps/projects": CapsApiError(403, "forbidden", "Denied"),
            "/v1/caps/policy": CapsApiError(404, "not_found", "Missing"),
            "/v1/health": {"status": "ok", "hub_project": "demo-project", "managed_projects": ["demo-project"]},
        })
        ctx = _make_ctx(client)
        out = caps_control.project_caps(ctx)
        self.assertEqual(out["hubProject"], "demo-project")
        self.assertEqual(len(out["projects"]), 1)
        self.assertEqual(out["projects"][0]["state"], "uncapped")
        self.assertEqual(len(ctx.warnings), 2)

    def test_save_project_cap_usd_and_non_usd_and_cache_invalidation(self):
        client = _StubCapsClient(write_responses={
            ("PUT", "/v1/caps/projects/demo-project"): {
                "object": "project_cap",
                "project_id": "demo-project",
                "enforcement_mode": "log_iam_deny",
                "configured": {"amount": 150.0, "currency": "USD", "action": "hard_cap", "services": ["antigravity"]},
                "apply_result": {"status": "configured"},
            },
            ("PUT", "/v1/caps/projects/spoke-krw"): {
                "object": "project_cap",
                "project_id": "spoke-krw",
                "enforcement_mode": "log_iam_deny",
                "configured": {"amount": 500000.0, "currency": "KRW", "action": "notify", "services": ["antigravity"]},
                "apply_result": {"status": "notify_only"},
            },
        })
        ctx = _make_ctx(client, body={
            "projectId": "demo-project",
            "amount": 150,
            "currency": "USD",
            "services": ["antigravity", "gemini_platform", "gemini_enterprise"],
        })
        out = caps_control.save_project_cap(ctx)
        self.assertEqual(out["projectId"], "demo-project")
        self.assertEqual(out["amount"], 150.0)
        method, path, payload = client.write_calls[0]
        self.assertEqual((method, path), ("PUT", "/v1/caps/projects/demo-project"))
        self.assertEqual(payload["monthly_usd"], 150.0)
        self.assertEqual(payload["amount"], 150.0)
        self.assertEqual(payload["currency"], "USD")
        self.assertEqual(payload["services"], ["antigravity", "gemini_platform", "gemini_enterprise"])
        self.assertTrue(payload["apply"])
        self.assertFalse(payload["dryRun"])
        self.assertGreaterEqual(client.invalidations, 1)
        self.assertEqual(ctx.app.invalidations, 1)

        # Non-USD should omit monthly_usd
        ctx2 = _make_ctx(client, body={
            "projectId": "spoke-krw",
            "amount": 500000,
            "currency": "krw",
            "action": "notify",
        })
        caps_control.save_project_cap(ctx2)
        _, path2, payload2 = client.write_calls[1]
        self.assertEqual(path2, "/v1/caps/projects/spoke-krw")
        self.assertNotIn("monthly_usd", payload2)
        self.assertEqual(payload2["currency"], "KRW")
        self.assertEqual(payload2["action"], "notify")

    def test_save_project_cap_validation_400s(self):
        client = _StubCapsClient()
        bad_bodies = [
            {"amount": 100},                                     # missing projectId
            {"projectId": "INVALID PROJECT!", "amount": 100},    # bad projectId
            {"projectId": "demo-project", "amount": 0},          # non-positive amount
            {"projectId": "demo-project", "amount": -5},         # negative amount
            {"projectId": "demo-project", "amount": True},       # bool amount
            {"projectId": "demo-project", "amount": 10, "currency": "US"},
            {"projectId": "demo-project", "amount": 10, "services": []},
            {"projectId": "demo-project", "amount": 10, "services": ["unknown_svc"]},
            {"projectId": "demo-project", "amount": 10, "services": ["aiplatform.googleapis.com"]},
            {"projectId": "demo-project", "amount": 10, "action": "destroy"},
        ]
        for body in bad_bodies:
            with self.assertRaises(ApiError, msg="Expected 400 for %r" % (body,)) as cm:
                caps_control.save_project_cap(_make_ctx(client, body=body))
            self.assertEqual(cm.exception.code, "bad_request")
        self.assertEqual(client.write_calls, [])

    def test_delete_and_lift_project_cap(self):
        client = _StubCapsClient(write_responses={
            ("DELETE", "/v1/caps/projects/demo-project"): {"deleted": True, "enforcement": {"result": "applied"}},
            ("POST", "/v1/caps/projects/demo-project/lift"): {
                "status": "lifted",
                "state": "AWAITING_NEXT_PERIOD",
                "message": "Lifted until next period.",
            },
        })
        ctx_del = _make_ctx(client, body={"projectId": "demo-project"})
        res_del = caps_control.delete_project_cap(ctx_del)
        self.assertTrue(res_del["deleted"])
        self.assertEqual(client.write_calls[0], ("DELETE", "/v1/caps/projects/demo-project", None))
        self.assertEqual(ctx_del.app.invalidations, 1)

        ctx_lift = _make_ctx(client, body={"projectId": "demo-project", "reason": "Month-end release"})
        res_lift = caps_control.lift_project_cap(ctx_lift)
        self.assertEqual(res_lift["status"], "lifted")
        self.assertEqual(res_lift["state"], "AWAITING_NEXT_PERIOD")
        self.assertEqual(client.write_calls[1], ("POST", "/v1/caps/projects/demo-project/lift", {"reason": "Month-end release"}))
        self.assertEqual(ctx_lift.app.invalidations, 1)

        with self.assertRaises(ApiError) as cm:
            caps_control.delete_project_cap(_make_ctx(client, body={"projectId": ""}))
        self.assertEqual(cm.exception.code, "bad_request")

        with self.assertRaises(ApiError) as cm:
            caps_control.lift_project_cap(_make_ctx(client, body={"projectId": "demo-project", "reason": 123}))
        self.assertEqual(cm.exception.code, "bad_request")

    def test_project_caps_drilldown_models_groups_users_and_no_raw_leak(self):
        client = _StubCapsClient(responses={
            "/v1/health": {"status": "ok", "hub_project": "hub-proj", "managed_projects": ["hub-proj", "spoke-a"]},
            "/v1/caps/policy": {"currency": "USD"},
            "/v1/caps/projects": {
                "data": [
                    {
                        "project_id": "hub-proj",
                        "configured": {
                            "amount": 200.0,
                            "currency": "USD",
                            "services": ["antigravity"],
                            "updated_by": "secret-admin@example.com",
                            "exceptions": [{"email": "vip@example.com"}],
                        },
                        "iam_deny_cap": {
                            "state": "CONFIGURED",
                            "enforcement_status": "none",
                            "current_spend": 36.0,
                            "utilization_pct": 18.0,
                            "etag": "sensitive-etag-123",
                        },
                        "cloud_billing_spend_cap": {
                            "budget": "billingAccounts/012345-6789AB-CDEF01/budgets/abc",
                            "amount": 200.0,
                        },
                    },
                ],
            },
            "/v1/groups": {
                "data": [
                    {
                        "id": "eng-core",
                        "name": "Engineering Core",
                        "priority": 10,
                        "members": ["alice@example.com", "bob@example.com", "idle@example.com"],
                        "effective_members": ["alice@example.com", "bob@example.com", "idle@example.com"],
                    },
                ],
            },
            "/v1/groups/discover": {
                "data": [
                    {
                        "email": "org-team@example.com",
                        "display_name": "ORG_TEAM",
                        "member_count": 2,
                        "members": ["alice@example.com", "other@example.com"],
                    },
                ],
            },
            "/v1/usage/facts": {
                "data": [
                    {
                        "bucket_start": "2026-11-18T00:00:00Z",
                        "project": "hub-proj",
                        "email": "alice@example.com",
                        "model": "gemini-2.5-pro",
                        "requests": 2,
                        "total_tokens": 1000,
                        "list_cost": 10.0,
                    },
                    {
                        "bucket_start": "2026-11-18T00:00:00Z",
                        "project": "hub-proj",
                        "email": "alice@example.com",
                        "model": "claude-sonnet-4",
                        "requests": 1,
                        "total_tokens": 500,
                        "list_cost": 5.0,
                    },
                    {
                        "bucket_start": "2026-11-18T00:00:00Z",
                        "project": "hub-proj",
                        "email": "bob@example.com",
                        "model": "gemini-2.5-pro",
                        "requests": 4,
                        "total_tokens": 2000,
                        "list_cost": 20.0,
                    },
                    {
                        "bucket_start": "2026-11-18T00:00:00Z",
                        "project": "hub-proj",
                        "email": "carol@example.com",
                        "model": "gemini-2.5-flash",
                        "requests": 1,
                        "total_tokens": 300,
                        "list_cost": 1.0,
                    },
                    {
                        "bucket_start": "2026-11-18T00:00:00Z",
                        "project": "spoke-a",
                        "email": "bob@example.com",
                        "model": "gemini-2.5-flash",
                        "requests": 3,
                        "total_tokens": 900,
                        "list_cost": 4.5,
                    },
                ],
            },
        })
        with mock.patch.object(governance, "utcnow", return_value=dt.datetime(2026, 11, 20, 3, 0, tzinfo=dt.timezone.utc)):
            out = caps_control.project_caps(_make_ctx(client))

        by_id = {p["projectId"]: p for p in out["projects"]}
        hub = by_id["hub-proj"]
        spoke = by_id["spoke-a"]

        # HIGH-2: raw upstream payload (billing account ID, etag, exceptions, updated_by) must never be emitted
        self.assertNotIn("raw", hub)
        dumped = json.dumps(out)
        self.assertNotIn("012345-6789AB-CDEF01", dumped)
        self.assertNotIn("sensitive-etag-123", dumped)
        self.assertNotIn("secret-admin@example.com", dumped)

        # topModels sorted by cost desc
        self.assertEqual(hub["tokens"], 3800)
        self.assertEqual(hub["requests"], 8)
        self.assertEqual(hub["topModels"], [
            {"model": "gemini-2.5-pro", "tokens": 3000, "requests": 6, "cost": 30.0},
            {"model": "claude-sonnet-4", "tokens": 500, "requests": 1, "cost": 5.0},
            {"model": "gemini-2.5-flash", "tokens": 300, "requests": 1, "cost": 1.0},
        ])

        # users sorted by cost desc with groups & per-model breakdown
        self.assertEqual([u["email"] for u in hub["users"]], ["bob@example.com", "alice@example.com", "carol@example.com"])
        alice = hub["users"][1]
        self.assertEqual(alice["cost"], 15.0)
        self.assertEqual(alice["groups"], ["Engineering Core", "ORG_TEAM"])
        self.assertEqual(alice["models"], [
            {"model": "gemini-2.5-pro", "tokens": 1000, "requests": 2, "cost": 10.0},
            {"model": "claude-sonnet-4", "tokens": 500, "requests": 1, "cost": 5.0},
        ])
        self.assertEqual(hub["users"][2]["groups"], [])  # carol ungrouped

        # groups include both manual Caps group and inherited Cloud Identity group
        self.assertEqual([g["groupId"] for g in hub["groups"]], ["eng-core", "org-team"])
        eng = hub["groups"][0]
        self.assertEqual(eng["groupName"], "Engineering Core")
        self.assertFalse(eng["inherited"])
        self.assertEqual(eng["memberCount"], 2)
        self.assertEqual(eng["totalMembers"], 3)
        self.assertEqual(eng["spent"], 35.0)
        self.assertEqual(eng["tokens"], 3500)
        self.assertEqual([u["email"] for u in eng["users"]], ["bob@example.com", "alice@example.com"])
        org = hub["groups"][1]
        self.assertEqual(org["groupName"], "ORG_TEAM")
        self.assertTrue(org["inherited"])
        self.assertEqual(org["spent"], 15.0)
        self.assertEqual(org["memberCount"], 1)

        # Uncapped spoke project picks up spend from facts cleanly
        self.assertEqual(spoke["spent"], 4.5)
        self.assertEqual(spoke["topModels"], [{"model": "gemini-2.5-flash", "tokens": 900, "requests": 3, "cost": 4.5}])

        # Custom date range (?start=&end=) overrides spent with drill-down cost and tags range.custom=True
        with mock.patch.object(governance, "utcnow", return_value=dt.datetime(2026, 11, 20, 3, 0, tzinfo=dt.timezone.utc)):
            custom_out = caps_control.project_caps(_make_ctx(client, params={"start": "2026-11-10", "end": "2026-11-18"}))
        self.assertEqual(custom_out["range"], {
            "start": "2026-11-10", "end": "2026-11-18", "custom": True, "timezone": "UTC",
        })
        facts_call = [c for c in client.get_calls if c[0] == "/v1/usage/facts"][-1]
        self.assertEqual(facts_call[1]["start_time"], "2026-11-10T00:00:00Z")
        self.assertEqual(facts_call[1]["end_time"], "2026-11-19T00:00:00Z")

        # Invalid custom date range returns 400 bad_request
        with mock.patch.object(governance, "utcnow", return_value=dt.datetime(2026, 11, 20, 3, 0, tzinfo=dt.timezone.utc)):
            with self.assertRaises(ApiError) as cm_bad:
                caps_control.project_caps(_make_ctx(client, params={"start": "2026-11-19", "end": "2026-11-10"}))
            self.assertEqual(cm_bad.exception.code, "bad_request")

        # Route cache key MUST distinguish different start/end params when rng is None!
        k1 = app_mod._cache_key("/api/v1/governance/antigravity/project-caps",
                                {"start": "2026-11-01", "end": "2026-11-10"}, None, 1)
        k2 = app_mod._cache_key("/api/v1/governance/antigravity/project-caps",
                                {"start": "2026-11-11", "end": "2026-11-20"}, None, 1)
        self.assertNotEqual(k1, k2)

    def test_project_caps_falls_back_to_usage_users_when_facts_unavailable(self):
        client = _StubCapsClient(responses={
            "/v1/health": {"status": "ok", "hub_project": "hub-proj", "managed_projects": ["hub-proj"]},
            "/v1/caps/policy": {"currency": "USD"},
            "/v1/caps/projects": {"data": []},
            "/v1/groups": {"data": []},
            "/v1/usage/facts": CapsApiError(404, "not_found", "No facts endpoint"),
            "/v1/usage/users": {
                "data": [
                    {
                        "email": "alice@example.com",
                        "by_project": [{"project": "hub-proj", "requests": 4, "total_tokens": 1200, "estimated_cost": 6.25}],
                        "by_model": [
                            {"model": "gemini-2.5-pro", "surface": "antigravity", "requests": 4, "total_tokens": 1200, "estimated_cost": 6.25},
                        ],
                    },
                ],
            },
        })
        ctx = _make_ctx(client)
        out = caps_control.project_caps(ctx)
        self.assertEqual(ctx.warnings, [])
        hub = out["projects"][0]
        self.assertEqual(hub["spent"], 6.25)
        self.assertEqual(hub["topModels"], [{"model": "gemini-2.5-pro", "tokens": 1200, "requests": 4, "cost": 6.25}])
        self.assertEqual(hub["users"][0]["email"], "alice@example.com")

    def test_viewer_views_redact_project_ids_scopes_and_raw_warnings(self):
        pc_payload = {
            "currency": "USD",
            "hubProject": "hub-proj",
            "range": {"start": "2026-11-01", "end": "2026-11-20", "custom": False, "timezone": "UTC"},
            "projects": [{"projectId": "hub-proj", "spent": 42.0, "users": [{"email": "alice@example.com"}]}],
            "summary": {"total": 1, "capped": 1, "paused": 0, "warning": 0, "totalBudget": 100.0, "totalSpent": 42.0},
        }
        pc_viewer = caps_control.project_caps_viewer_view(pc_payload)
        self.assertTrue(pc_viewer["adminOnly"])
        self.assertIsNone(pc_viewer["hubProject"])
        self.assertEqual(pc_viewer["projects"], [])
        self.assertEqual(pc_viewer["summary"]["totalSpent"], 42.0)
        self.assertNotIn("hub-proj", json.dumps(pc_viewer))
        self.assertNotIn("alice@example.com", json.dumps(pc_viewer))

    def test_upstream_write_failure_maps_error_and_invalidates_cache(self):
        client = _StubCapsClient(write_responses={
            ("PUT", "/v1/caps/projects/demo-project"): CapsApiError(503, "unavailable", "Down"),
        })
        ctx1 = _make_ctx(client, body={"projectId": "demo-project", "amount": 50})
        with self.assertRaises(ApiError) as cm1:
            caps_control.save_project_cap(ctx1)
        self.assertEqual(cm1.exception.code, "unavailable")
        self.assertEqual(ctx1.app.invalidations, 1)


    def test_project_caps_builds_multi_axis_daily_trends_and_viewer_view_redacts_them(self):
        client = _StubCapsClient(responses={
            "/v1/health": {"status": "ok", "hub_project": "hub-proj", "managed_projects": ["hub-proj", "spoke-a"]},
            "/v1/caps/policy": {"currency": "USD"},
            "/v1/caps/projects": {
                "data": [
                    {
                        "project_id": "hub-proj",
                        "configured": {"amount": 100.0, "currency": "USD", "services": ["antigravity"]},
                        "iam_deny_cap": {"state": "CONFIGURED", "enforcement_status": "none", "current_spend": 15.0},
                    },
                ],
            },
            "/v1/usage/facts": {
                "data": [
                    {
                        "bucket_start": "2026-12-01T00:00:00Z",
                        "project": "hub-proj",
                        "email": "alice@example.com",
                        "model": "gemini-2.5-pro",
                        "requests": 4,
                        "total_tokens": 12000,
                        "estimated_cost": 1.25,
                    },
                    {
                        "bucket_start": "2026-12-02T00:00:00Z",
                        "project": "spoke-a",
                        "email": "bob@example.com",
                        "model": "gemini-2.5-flash",
                        "requests": 10,
                        "total_tokens": 30000,
                        "estimated_cost": 0.75,
                    },
                ],
            },
        })
        ctx = _make_ctx(client, params={"start": "2026-12-01", "end": "2026-12-03"})
        out = caps_control.project_caps(ctx)
        trends = out["trends"]
        self.assertEqual(trends["buckets"], ["2026-12-01", "2026-12-02", "2026-12-03"])
        self.assertAlmostEqual(trends["totals"]["cost"], 2.0)
        self.assertEqual(trends["totals"]["tokens"], 42000)
        self.assertEqual(trends["totals"]["requests"], 14)
        self.assertEqual(trends["counts"], {"projects": 2, "users": 2, "models": 2})

        proj_by_k = {p["key"]: p for p in trends["byProject"]}
        self.assertEqual(proj_by_k["hub-proj"]["cost"], [1.25, 0.0, 0.0])
        self.assertEqual(proj_by_k["hub-proj"]["capAmount"], 100.0)
        self.assertEqual(proj_by_k["spoke-a"]["cost"], [0.0, 0.75, 0.0])
        self.assertIsNone(proj_by_k["spoke-a"]["capAmount"])

        user_by_k = {u["key"]: u for u in trends["byUser"]}
        self.assertEqual(user_by_k["alice@example.com"]["tokens"], [12000, 0, 0])
        model_by_k = {m["key"]: m for m in trends["byModel"]}
        self.assertEqual(model_by_k["gemini-2.5-flash"]["requests"], [0, 10, 0])

        # Viewer view MUST redact trends (contains project IDs and user emails)
        viewer = caps_control.project_caps_viewer_view(out)
        self.assertIsNone(viewer["trends"])
        self.assertEqual(viewer["projects"], [])
        self.assertTrue(viewer["adminOnly"])


if __name__ == "__main__":
    unittest.main()
