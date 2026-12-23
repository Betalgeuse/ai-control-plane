"""v2.9.0: Caps API 1.8.0 deny capacity surfaced in the enforcement card."""

from __future__ import annotations

import os
import unittest

import controlplane
from controlplane.services import caps_governance

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


class CapacityViewTest(unittest.TestCase):
    def test_capacity_view_sanitizes_caps_payload(self):
        raw = {"per_resource_principal_limit": 2500, "min_capacity": 5000, "overflow_enabled": True,
               "overflow_tag_key": "123/gcp-ai-caps", "overflow_hosts": ["cloudresourcemanager.googleapis.com/organizations/123"],
               "shard_principals": 400, "sharded_attachments": {"cloudresourcemanager.googleapis.com/projects/p": 7},
               "capacity_per_attachment": {"cloudresourcemanager.googleapis.com/projects/p": 5000},
               "known_ancestors": {"p": ["x"]}}
        view = caps_governance._capacity_view(raw)  # pylint: disable=protected-access
        self.assertEqual(view["min_capacity"], 5000)
        self.assertTrue(view["overflow_enabled"])
        self.assertEqual(view["attachment_mode"], "projects")
        self.assertEqual(view["sharded_attachments"], {"cloudresourcemanager.googleapis.com/projects/p": 7})
        self.assertNotIn("known_ancestors", view)

    def test_capacity_view_preserves_zero_and_derives_org_and_folder_modes(self):
        raw_zero = {"per_resource_principal_limit": 2500, "min_capacity": 0, "overflow_enabled": False,
                    "capacity_per_attachment": {"cloudresourcemanager.googleapis.com/organizations/123": 0}}
        view_zero = caps_governance._capacity_view(raw_zero)  # pylint: disable=protected-access
        self.assertEqual(view_zero["min_capacity"], 0)
        self.assertEqual(view_zero["attachment_mode"], "organization")

        raw_fld = {"per_resource_principal_limit": 2500, "min_capacity": 7500, "overflow_enabled": True,
                   "capacity_per_attachment": {"cloudresourcemanager.googleapis.com/folders/555": 7500}}
        view_fld = caps_governance._capacity_view(raw_fld)  # pylint: disable=protected-access
        self.assertEqual(view_fld["attachment_mode"], "folder")

    def test_capacity_view_absent_for_older_caps_api(self):
        self.assertIsNone(caps_governance._capacity_view(None))  # pylint: disable=protected-access
        self.assertIsNone(caps_governance._capacity_view("x"))  # pylint: disable=protected-access


class Version290Test(unittest.TestCase):
    def test_version_and_texts(self):
        self.assertEqual(controlplane.__version__, "2.11.1")
        with open(os.path.join(ROOT, "CHANGELOG.md"), encoding="utf-8") as fh:
            text = fh.read()
            self.assertIn("## 2.11.1", text)
            self.assertIn("## 2.9.2", text)
            self.assertIn("## 2.9.1", text)
            self.assertIn("## 2.9.0", text)
        with open(os.path.join(ROOT, "src/web/assets/js/pages/antigravity.js"), encoding="utf-8") as fh:
            js = fh.read()
        self.assertNotIn("An attachment point lists at most 2,500 people", js.split("G6_DENY_CAPACITY", 1)[1][:400])
        self.assertIn("capacityLabel(e.capacity)", js)
        self.assertIn("isNum(c.min_capacity)", js)
        self.assertIn("c.attachment_mode === 'organization'", js)
        self.assertIn("c.attachment_mode === 'folder'", js)
        with open(os.path.join(ROOT, "src/web/assets/js/i18n/ko.js"), encoding="utf-8") as fh:
            ko = fh.read()
        self.assertIn('"{n} people per project": "프로젝트당 {n}명"', ko)
        self.assertIn('"{n} people organization-wide": "조직 전체 {n}명"', ko)
        self.assertIn('"{a} denied principals (capacity {b}).":', ko)

    def test_enforcement_status_derives_attachment_from_caps_api_and_keeps_zero(self):
        import types
        from unittest import mock
        from controlplane.caps_client import CapsReply

        class FakeClient:
            def get(self, path, params=None, fresh=False):
                if path == caps_governance.POLICY_PATH:
                    return CapsReply({
                        "enforcement_backend": "iam_deny",
                        "default_block_services": ["antigravity"],
                        "enforcement_capacity": {
                            "per_resource_principal_limit": 2500,
                            "min_capacity": 0,
                            "overflow_enabled": False,
                            "capacity_per_attachment": {
                                "cloudresourcemanager.googleapis.com/organizations/123456789012": 0
                            },
                        },
                    }, False, 0.0)
                return CapsReply({}, False, 0.0)

        ctx = types.SimpleNamespace(
            settings={"governance": {"antigravity": {"deny_attachment": "projects", "cap_scope": "total"}},
                      "workspace": {"timezone": "Asia/Seoul"}},
            app=types.SimpleNamespace(cache=None),
            add_source=lambda *a, **k: None,
            warn=lambda *a, **k: None,
        )
        with mock.patch("controlplane.caps_client.client_for", return_value=FakeClient()), \
             mock.patch.object(caps_governance.governance, "governance_state", return_value={}), \
             mock.patch.object(caps_governance, "project_coverage", return_value=None), \
             mock.patch.object(caps_governance, "caps_api_status", return_value={"configured": True, "denyAttachment": "auto"}), \
             mock.patch("controlplane.services.caps_budgets.spend_caps_status", return_value=None):
            res = caps_governance.enforcement_status(ctx)
        self.assertEqual(res["attachment"], "organization")
        self.assertEqual(res["capacity"]["min_capacity"], 0)
        self.assertEqual(res["capacity"]["attachment_mode"], "organization")


class LiveBug4ComputeStatusG6CapacityTest(unittest.TestCase):
    """Live Bug #4 (VM-602): compute_status() & governance.evaluate() honor Caps API dynamic min_capacity."""

    def _run_compute_status(self, *, blocked_count: int, over_cap_active: int = 0,
                            enforcement_capacity: dict | None = None):
        import types
        from unittest import mock
        from controlplane.caps_client import CapsReply
        from controlplane.services import caps_groups, caps_usage

        rows = []
        for i in range(blocked_count):
            rows.append({
                "email": "blocked%05d@example.com" % i,
                "status": "blocked",
                "over_cap": True,
                "utilization_pct": 120.0,
                "usage": {"requests": 10, "total_tokens": 1000, "estimated_cost": 1.0},
            })
        for i in range(over_cap_active):
            rows.append({
                "email": "over%05d@example.com" % i,
                "status": "active",
                "over_cap": True,
                "over_cap_reasons": ["tokens"],
                "utilization_pct": 150.0,
                "usage": {"requests": 10, "total_tokens": 2000, "estimated_cost": 2.0},
            })

        policy_payload = {
            "enforcement_backend": "iam_deny",
            "enforcement_mode": "auto",
            "period": "weekly",
            "default_block_services": ["antigravity"],
            "surge_guard_min": 10000,
            "surge_guard_ratio": 0.99,
            "current_window": {
                "start": "2026-12-14T00:00:00Z",
                "end": "2026-12-21T00:00:00Z",
                "next_reset": "2026-12-21T00:00:00Z",
            },
        }
        if enforcement_capacity is not None:
            policy_payload["enforcement_capacity"] = enforcement_capacity

        class FakeClient:
            def get(self, path, params=None, fresh=False):
                if path == caps_governance.POLICY_PATH:
                    return CapsReply(policy_payload, False, 0.0)
                if path == caps_usage.PRICING_PATH:
                    return CapsReply({"currency": "USD", "models": {}}, False, 0.0)
                if path == caps_governance.AUDIT_PATH:
                    return CapsReply({"data": []}, False, 0.0)
                return CapsReply({"data": []}, False, 0.0)

            def get_all(self, path, params=None, max_pages=20, fresh=False):
                if path == caps_governance.USERS_PATH:
                    return CapsReply({"data": rows}, False, 0.0)
                if path == caps_groups.GROUPS_PATH:
                    return CapsReply({"data": []}, False, 0.0)
                return CapsReply({"data": []}, False, 0.0)

        import copy
        from controlplane import config as cp_config

        settings = copy.deepcopy(cp_config.DEFAULTS)
        settings["workspace"].update({"project_id": "demo-hub", "timezone": "UTC",
                                      "projects": ["demo-hub", "demo-spoke"]})
        settings["governance"]["antigravity"].update({
            "deny_attachment": "projects",
            "cap_scope": "total",
            "enforcement_mode": "auto",
            "change_budget_min": 10000,
            "change_budget_ratio": 1.0,
            "surge_guard_min": 10000,
            "surge_guard_ratio": 0.99,
        })
        ctx = types.SimpleNamespace(
            settings=settings,
            app=types.SimpleNamespace(cache=None, config=settings),
            add_source=lambda *a, **k: None,
            warn=lambda *a, **k: None,
        )
        with mock.patch("controlplane.caps_client.client_for", return_value=FakeClient()), \
             mock.patch.object(caps_governance.governance, "governance_state", return_value={}), \
             mock.patch.object(caps_governance, "eligible_users",
                               return_value={"people": {}, "orgUnits": {}, "sourcesChecked": {}}), \
             mock.patch.object(caps_governance, "_has_configured_budgets", return_value=False), \
             mock.patch.object(caps_governance, "_usage_rows", return_value=(CapsReply({"data": []}, False, 0.0), {})), \
             mock.patch.object(caps_governance, "project_coverage", return_value=None), \
             mock.patch.object(caps_governance, "_backfill_suspension_since", return_value=None), \
             mock.patch.object(caps_governance, "_policy_view", return_value={}):
            payload, _ = caps_governance.compute_status(ctx, mode="auto", fresh=True)
        g6 = next(g for g in payload["gates"] if g["id"] == "G6_DENY_CAPACITY")
        return payload, g6

    def test_g6_pass_at_2503_when_min_capacity_is_5000(self):
        cap = {
            "per_resource_principal_limit": 2500,
            "min_capacity": 5000,
            "overflow_enabled": True,
            "capacity_per_attachment": {
                "cloudresourcemanager.googleapis.com/projects/demo-spoke": 7500,
                "cloudresourcemanager.googleapis.com/projects/demo-hub": 5000,
            },
        }
        payload, g6 = self._run_compute_status(blocked_count=2503, enforcement_capacity=cap)
        self.assertEqual(g6["status"], "pass", g6)
        self.assertEqual(g6["detail"], "At most 2503 people per attachment point; the limit is 5000.")
        self.assertEqual(payload["plan"]["capacityHeld"], [])

    def test_g6_warn_at_4200_of_5000_names_tightest_attachment(self):
        cap = {
            "per_resource_principal_limit": 2500,
            "min_capacity": 5000,
            "overflow_enabled": True,
            "capacity_per_attachment": {
                "cloudresourcemanager.googleapis.com/projects/demo-spoke": 7500,
                "cloudresourcemanager.googleapis.com/projects/demo-hub": 5000,
            },
        }
        payload, g6 = self._run_compute_status(blocked_count=4200, enforcement_capacity=cap)
        self.assertEqual(g6["status"], "warn", g6)
        self.assertEqual(g6["detail"], "4200 people at projects/demo-hub; a warning starts at 4000 and the limit is 5000.")
        self.assertEqual(payload["plan"]["capacityHeld"], [])

    def test_g6_holds_excess_at_6200_of_5000(self):
        cap = {
            "per_resource_principal_limit": 2500,
            "min_capacity": 5000,
            "overflow_enabled": True,
            "capacity_per_attachment": {
                "cloudresourcemanager.googleapis.com/projects/demo-hub": 5000,
            },
        }
        payload, g6 = self._run_compute_status(blocked_count=4900, over_cap_active=1300, enforcement_capacity=cap)
        self.assertEqual(g6["status"], "warn", g6)
        self.assertEqual(len(payload["plan"]["capacityHeld"]), 1200)
        self.assertEqual(
            g6["detail"],
            "1200 new suspensions wait because projects/demo-hub would go over the limit of 5000 people.",
        )

    def test_g6_preserves_explicit_zero_min_capacity(self):
        cap_zero = {
            "per_resource_principal_limit": 2500,
            "min_capacity": 0,
            "overflow_enabled": False,
            "capacity_per_attachment": {
                "cloudresourcemanager.googleapis.com/projects/demo-hub": 0,
            },
        }
        payload0, g6_0 = self._run_compute_status(blocked_count=0, over_cap_active=0, enforcement_capacity=cap_zero)
        self.assertEqual(g6_0["status"], "warn", g6_0)
        self.assertEqual(g6_0["detail"], "0 people at projects/demo-hub; a warning starts at 0 and the limit is 0.")
        self.assertEqual(payload0["plan"]["capacityHeld"], [])

        payload3, g6_3 = self._run_compute_status(blocked_count=0, over_cap_active=3, enforcement_capacity=cap_zero)
        self.assertEqual(g6_3["status"], "warn", g6_3)
        self.assertEqual(len(payload3["plan"]["capacityHeld"]), 3)
        self.assertEqual(
            g6_3["detail"],
            "3 new suspensions wait because projects/demo-hub would go over the limit of 0 people.",
        )

    def test_g6_falls_back_to_2500_for_older_caps_api(self):
        _, g6 = self._run_compute_status(blocked_count=2100, enforcement_capacity=None)
        self.assertEqual(g6["status"], "warn", g6)
        self.assertEqual(g6["detail"], "2100 people at -; a warning starts at 2000 and the limit is 2500.")


class Round2AuditRegressionTest(unittest.TestCase):
    """Round-2 Red-Team Audit regressions (P1-5, P2-4): dynamic policyId, byte/reserve fields, auto/scope hint,
    config enum auto, updated settings/G6 copy & min_capacity==0 subtitle, synced OpenAPI fixture."""

    def test_capacity_view_exposes_bytes_and_reserve_and_preserves_auto_scope_hint(self):
        raw = {
            "per_resource_principal_limit": 2500,
            "per_resource_bytes_limit": 280000,
            "effective_resource_bytes": 240000,
            "reserve": 50,
            "min_capacity": 4900,
            "overflow_enabled": True,
            "capacity_per_attachment": {},
        }
        v_auto = caps_governance._capacity_view(raw, attachment_hint="auto")  # pylint: disable=protected-access
        self.assertEqual(v_auto["attachment_mode"], "auto")
        self.assertEqual(v_auto["per_resource_bytes_limit"], 280000)
        self.assertEqual(v_auto["effective_resource_bytes"], 240000)
        self.assertEqual(v_auto["reserve"], 50)
        v_scope = caps_governance._capacity_view(raw, attachment_hint="scope")  # pylint: disable=protected-access
        self.assertEqual(v_scope["attachment_mode"], "scope")

    def test_enforcement_status_uses_caps_health_deny_policy_id(self):
        import types
        from unittest import mock
        from controlplane.caps_client import CapsReply

        class FakeClient:
            def get(self, path, params=None, fresh=False):
                if path == caps_governance.POLICY_PATH:
                    return CapsReply({
                        "enforcement_backend": "iam_deny",
                        "default_block_services": ["antigravity"],
                        "enforcement_capacity": {"per_resource_principal_limit": 2500, "min_capacity": 5000,
                                                 "overflow_enabled": True},
                    }, False, 0.0)
                return CapsReply({}, False, 0.0)

        ctx = types.SimpleNamespace(
            settings={"governance": {"antigravity": {"deny_attachment": "projects", "cap_scope": "total"}},
                      "workspace": {"timezone": "Asia/Seoul"}},
            app=types.SimpleNamespace(cache=None),
            add_source=lambda *a, **k: None,
            warn=lambda *a, **k: None,
        )
        with mock.patch("controlplane.caps_client.client_for", return_value=FakeClient()), \
             mock.patch.object(caps_governance.governance, "governance_state", return_value={}), \
             mock.patch.object(caps_governance, "project_coverage", return_value=None), \
             mock.patch.object(caps_governance, "caps_api_status",
                               return_value={"configured": True, "denyAttachment": "auto",
                                             "denyPolicyId": "gcp-ai-caps-custom"}), \
             mock.patch("controlplane.services.caps_budgets.spend_caps_status", return_value=None):
            res = caps_governance.enforcement_status(ctx)
        self.assertEqual(res["policyId"], "gcp-ai-caps-custom")
        self.assertEqual(res["attachment"], "auto")

    def test_config_allows_auto_deny_attachment_and_ui_copy_is_updated(self):
        from controlplane import config as cp_config
        v = cp_config.VALIDATORS["governance.antigravity.deny_attachment"]
        self.assertEqual(v("auto"), "auto")
        self.assertEqual(v("scope"), "scope")
        self.assertEqual(v("projects"), "projects")
        with self.assertRaises(ValueError):
            v("invalid_mode")
        with open(os.path.join(ROOT, "src/web/assets/js/pages/settings.js"), encoding="utf-8") as fh:
            settings_js = fh.read()
        self.assertNotIn("A deny policy lists at most 2,500 people per attachment point.", settings_js)
        self.assertIn("~300 KiB", settings_js)
        with open(os.path.join(ROOT, "src/web/assets/js/pages/antigravity.js"), encoding="utf-8") as fh:
            ag_js = fh.read()
        self.assertIn("c.min_capacity === 0", ag_js)
        self.assertIn("No available deny capacity remains", ag_js)
        self.assertIn("~300 KiB", ag_js)
        with open(os.path.join(ROOT, "src/web/assets/js/i18n/ko.js"), encoding="utf-8") as fh:
            ko = fh.read()
        self.assertNotIn("2,500 per project. Overflow to the organization is not set up", ko)
        self.assertNotIn("A deny policy lists at most 2,500 people per attachment point.", ko)
        self.assertIn("사용 가능한 차단 용량이 없습니다", ko)
        with open(os.path.join(ROOT, "tests/unit/fixtures/caps_api_openapi.yaml"), encoding="utf-8") as fh:
            spec = fh.read()
        self.assertIn("enforcement_capacity", spec)
        self.assertIn("retried_items", spec)


if __name__ == "__main__":
    unittest.main()
