"""Phase 2 (P1) backend unit tests:
1. Single-user Caps API migration (ZERO list-all /v1/usage/users or /v1/caps/users full scans).
2. Strict legacy Caps API v1.4.12 backward compatibility (404/400/missing-field fallbacks with zero errors).
3. IAM / Google Group priority caps, multi-project projectCaps, memberDetails, quotaBreakdown, and IAM group discovery.
4. Multi-project auto-discovery >25 pagination, real GCP displayName, source tiers, and Caps managed_projects coverage.
5. Vertex logging diagnostics on enforcement_status and health (with silent None on 403/404).
"""

from __future__ import annotations

import datetime as dt
import unittest
from unittest import mock

import support
from fake_caps_api import API_KEY, FakeCapsState, fact, start_fake_caps

from controlplane import timeutil
from controlplane.caps_client import CapsClient
from controlplane.gcp import Gcp, GcpError
from controlplane.httpkit import ApiError
from controlplane.security import Identity, uid_for
from controlplane.services import base, caps_governance, caps_groups, caps_usage, scope, system, users
from controlplane.settings_store import MemoryStore, SettingsManager

ALICE = "alice@example.com"
BOB = "bob@example.com"
CAROL = "carol@example.com"
NOW = dt.datetime(2026, 11, 20, 12, 0, tzinfo=dt.timezone.utc)


def _rng():
    return timeutil.parse_range({"start": "2026-11-01", "end": "2026-11-20"}, "UTC", 20)


class Phase2CapsBase(unittest.TestCase):
    LEGACY = False
    LEGACY_REJECT_SURFACE = False

    def setUp(self):
        self.state = FakeCapsState(legacy_v1412=self.LEGACY, legacy_reject_surface=self.LEGACY_REJECT_SURFACE)
        self.state.managed_projects = {"demo-project", "proj-b"}
        self.state.policy.update(token_cap=500000, request_cap=1000, cost_cap=100.0, enforcement_mode="manual")
        self.state.atoms.extend([
            fact(ALICE, "antigravity", "gemini-3.8-flash", "2026-11-03T05:00:00Z", requests=4,
                 input_tokens=800, output_tokens=200, client="antigravity_cli", project="demo-project",
                 traffic="included_quota"),
            fact(ALICE, "antigravity", "claude-sonnet-5-5", "2026-11-04T06:00:00Z", requests=2,
                 input_tokens=1000, output_tokens=500, client="antigravity_cli", project="proj-b",
                 traffic="overage"),
            fact(ALICE, "gemini_platform", "gemini-3.8-flash", "2026-11-05T07:00:00Z", requests=3,
                 input_tokens=400, output_tokens=100, project="demo-project"),
            fact(BOB, "antigravity", "gemini-3.8-flash", "2026-11-05T08:00:00Z", requests=1,
                 input_tokens=100, output_tokens=50, client="antigravity_cli", project="demo-project",
                 traffic="overage"),
        ])
        self.state.groups["vip-eng"] = {
            "id": "vip-eng", "name": "VIP Engineering", "description": "Higher caps",
            "priority": 10, "members": [ALICE], "excluded": [BOB],
            "google_group": "vip-eng@example.com", "synced_members": [],
        }
        self.state.group_caps["vip-eng"] = {
            "type": "limit", "pool": "per_member", "cost_cap": 300.0, "scope": "per_project",
            "project_caps": {"demo-project": {"cost_cap": 200.0}, "proj-b": {"cost_cap": 150.0}},
            "note": "VIP raised caps",
        }
        self.server, self.state, self.base_url = start_fake_caps(self.state)
        self.addCleanup(self._stop)
        self.client = CapsClient(self.base_url, API_KEY, environ={})
        self.store = MemoryStore()
        self.settings_mgr = SettingsManager(support.make_settings(workspace={"projects": ["proj-b"]}), self.store)

    def _stop(self):
        self.server.shutdown()
        self.server.server_close()

    def ctx(self, params=None, body=None, settings=None, gcp=None):
        s = settings or self.settings_mgr.snapshot()[0]
        c = support.FakeCtx(settings=s, params=params or {}, body=body or {})
        c.range = _rng()
        c.app.caps_client = self.client
        c.app.settings = self.settings_mgr
        c.audit_source = lambda *a, **kw: None
        c.audit_dataset_ready = lambda: False
        c.rest = lambda *a, **kw: {}
        c.max_bytes = 20000000000
        c.run = lambda tasks: {k: (True, fn()) for k, fn in tasks.items()}
        c.run_composite = c.run
        if gcp is not None:
            c.app.gcp = gcp
        return c


class SingleUserApiMigrationTest(Phase2CapsBase):
    def test_user_detail_uses_single_user_endpoints_with_zero_full_scans(self):
        for part in (None, "core", "activity"):
            self.state.calls.clear()
            self.client.invalidate()
            params = {"uid": uid_for(ALICE), "email": ALICE}
            if part:
                params["part"] = part
            out = users.detail(self.ctx(params=params))
            paths = [(m, p) for m, p, _ in self.state.calls]
            self.assertNotIn(("GET", "/v1/usage/users"), paths, "must not scan all usage users (part=%s)" % part)
            self.assertNotIn(("GET", "/v1/caps/users"), paths, "must not scan all caps users (part=%s)" % part)
            self.assertTrue(any(p.startswith("/v1/usage/users/") for _, p in paths), part)
            if part in (None, "core"):
                self.assertTrue(any(p.startswith("/v1/caps/users/") for _, p in paths), part)
                self.assertTrue(any(p.endswith("/projects") for _, p in paths), part)
                self.assertTrue(any(p.endswith("/groups") for _, p in paths), part)
                self.assertIsNotNone(out["projectsBreakdown"])
                self.assertEqual(out["projectsBreakdown"]["source"], "caps_api")
                self.assertTrue(out["projectsBreakdown"]["multiProject"])
                by_p = {p["project"]: p for p in out["projectsBreakdown"]["projects"]}
                self.assertEqual(set(by_p), {"demo-project", "proj-b"})
                self.assertEqual(by_p["demo-project"]["limit"]["source"], "group_project_cap")
                self.assertEqual(by_p["demo-project"]["limit"]["costCap"], 200.0)
                self.assertIsNotNone(by_p["demo-project"]["quotaBreakdown"])
                self.assertIsNotNone(out["groupsInfo"])
                self.assertEqual(out["groupsInfo"]["source"], "caps_api")
                self.assertEqual(out["groupsInfo"]["effectiveSource"], "group")
                self.assertEqual(out["groupsInfo"]["matchedGroupId"], "vip-eng")
                self.assertEqual(out["groupsInfo"]["matchedGroupName"], "VIP Engineering")
                self.assertEqual(out["groupsInfo"]["matchedGroupPriority"], 10)
                self.assertEqual(out["groupsInfo"]["comparedToDefault"], "raised")
                self.assertEqual(out["iam"]["effectiveSource"], "group")
                self.assertEqual(out["iam"]["matchedGroupId"], "vip-eng")
                self.assertEqual(out["iam"]["comparedToDefault"], "raised")
            else:
                self.assertIsNone(out["projectsBreakdown"])
                self.assertIsNone(out["groupsInfo"])

    def test_unknown_person_still_returns_not_found(self):
        unknown = "nobody@example.com"
        with self.assertRaises(ApiError) as err:
            users.detail(self.ctx(params={"uid": uid_for(unknown), "email": unknown, "part": "core"}))
        self.assertEqual(err.exception.code, "not_found")

    def test_single_user_write_paths_avoid_full_caps_users_scan(self):
        with mock.patch("controlplane.services.governance.utcnow", return_value=NOW):
            self.state.calls.clear()
            caps_governance.exception_save(self.ctx(body={
                "email": BOB, "type": "limit", "costCap": 250.0, "capScope": "per_project",
                "projectCaps": {"demo-project": {"costCap": 150.0}},
            }))
            paths = [(m, p) for m, p, _ in self.state.calls]
            self.assertNotIn(("GET", "/v1/caps/users"), paths)
            self.assertIn(("GET", "/v1/caps/users/bob%40example.com"), paths)
            self.assertEqual(self.state.rules[BOB]["scope"], "per_project")
            self.assertEqual(self.state.rules[BOB]["project_caps"]["demo-project"]["cost_cap"], 150.0)

            self.state.calls.clear()
            caps_governance.user_action(self.ctx(body={"uid": uid_for(BOB), "email": BOB, "action": "disallow"}))
            paths = [(m, p) for m, p, _ in self.state.calls]
            self.assertNotIn(("GET", "/v1/caps/users"), paths)
            self.assertIn(("GET", "/v1/caps/users/bob%40example.com"), paths)

            self.state.calls.clear()
            caps_governance.exception_delete(self.ctx(body={"email": BOB}))
            paths = [(m, p) for m, p, _ in self.state.calls]
            self.assertNotIn(("GET", "/v1/caps/users"), paths)
            self.assertIn(("GET", "/v1/caps/users/bob%40example.com"), paths)


class Phase2LegacyV1412FallbackTest(Phase2CapsBase):
    LEGACY = True

    def test_user_detail_falls_back_cleanly_on_legacy_v1412_404s(self):
        out = users.detail(self.ctx(params={"uid": uid_for(ALICE), "email": ALICE, "part": "core"}))
        self.assertEqual(out["user"]["email"], ALICE)
        self.assertEqual(out["projectsBreakdown"]["source"], "fallback")
        self.assertEqual(out["groupsInfo"]["source"], "fallback")
        self.assertEqual(out["groupsInfo"]["effectiveSource"], "group")
        self.assertEqual(out["groupsInfo"]["matchedGroupId"], "vip-eng")
        self.assertEqual(out["groupsInfo"]["matchedGroupName"], "VIP Engineering")
        self.assertEqual(out["groupsInfo"]["matchedGroupPriority"], 10)
        self.assertEqual(out["groupsInfo"]["comparedToDefault"], "raised")
        self.assertEqual(out["iam"]["effectiveSource"], "group")
        self.assertIsNotNone(out["modelTotals"]["quotaBreakdown"])

    def test_legacy_writes_and_reconcile_strip_fallback(self):
        with mock.patch("controlplane.services.governance.utcnow", return_value=NOW):
            res = caps_governance.exception_save(self.ctx(body={"email": BOB, "type": "limit", "costCap": 80.0}))
            self.assertEqual(res["exception"]["email"], BOB)
            res = caps_governance.exception_delete(self.ctx(body={"email": BOB}))
            self.assertEqual(res["email"], BOB)
            # Legacy v1.4.12 rejects 'reconcile' on PUT /v1/caps/groups/{id} with 400 -> must strip & retry cleanly.
            gres = caps_groups.save_group_cap(self.ctx(body={
                "id": "vip-eng",
                "capRule": {"type": "limit", "pool": "per_member", "costCap": 400.0, "reconcile": True},
            }))
            self.assertEqual(gres["id"], "vip-eng")
            self.assertEqual(self.state.group_caps["vip-eng"]["cost_cap"], 400.0)

    def test_legacy_health_and_enforcement_return_silent_none_for_v15_features(self):
        st = caps_governance.caps_api_status(self.ctx())
        self.assertIsNone(st["managedProjects"])
        self.assertIsNone(st["scanAllProjects"])
        enf = caps_governance.enforcement_status(self.ctx())
        self.assertTrue(enf["projectCoverage"]["covered"])
        self.assertIsNone(enf["projectCoverage"]["covered"][0]["vertexLogging"])
        self.assertIsNone(caps_governance.vertex_logging_status(self.ctx(), "demo-project"))
        sp = scope.scope_projects(self.ctx())
        self.assertFalse(sp["capsCoverage"]["known"])
        self.assertTrue(all(p["capsManaged"] is None for p in sp["projects"]))


class LegacyQueryParamRetryTest(Phase2CapsBase):
    LEGACY = False
    LEGACY_REJECT_SURFACE = True

    def test_retries_without_surface_or_project_param_on_http_400(self):
        ctx = self.ctx(params={"project": "proj-b"})
        got = caps_usage.user_detail_row(ctx, _rng(), ALICE, surface="antigravity")
        self.assertIsNotNone(got)
        self.assertEqual(got["source"], "single_user")
        self.assertEqual(got["row"]["email"], ALICE)

        up = caps_usage.user_projects(ctx, _rng(), ALICE)
        self.assertIsNotNone(up)
        # Client-side filter must still keep only proj-b after retrying without ?project=
        self.assertEqual([p["project"] for p in up["projects"]], ["proj-b"])


class GroupPriorityAndIamDiscoveryTest(Phase2CapsBase):
    def test_group_caps_expose_project_caps_quota_breakdown_and_member_details(self):
        listed = caps_groups.list_groups(self.ctx())
        vip = next(g for g in listed["groups"] if g["id"] == "vip-eng")
        self.assertEqual(vip["capRule"]["scope"], "per_project")
        self.assertEqual(vip["capRule"]["projectCaps"]["demo-project"]["costCap"], 200.0)
        self.assertEqual(vip["capRule"]["projectCaps"]["proj-b"]["costCap"], 150.0)
        self.assertIsNotNone(vip["quotaBreakdown"])
        self.assertEqual(len(vip["memberDetails"]), 1)
        m0 = vip["memberDetails"][0]
        self.assertEqual(m0["email"], ALICE)
        self.assertEqual(m0["effectiveSource"], "group")
        self.assertEqual(m0["comparedToDefault"], "raised")

        # Status rows carry #28 fields
        status = caps_governance.status(self.ctx())
        alice_row = next(u for u in status["users"] if u["email"] == ALICE)
        bob_row = next(u for u in status["users"] if u["email"] == BOB)
        self.assertEqual(alice_row["effectiveSource"], "group")
        self.assertEqual(alice_row["matchedGroupId"], "vip-eng")
        self.assertEqual(alice_row["matchedGroupName"], "VIP Engineering")
        self.assertEqual(alice_row["matchedGroupPriority"], 10)
        self.assertEqual(alice_row["comparedToDefault"], "raised")
        self.assertEqual(bob_row["effectiveSource"], "policy")
        self.assertEqual(bob_row["comparedToDefault"], "same")

        # Reconciliation surfaced from real Caps API "enforcement" key on all group mutations
        self.assertEqual(
            caps_groups._reconcile_summary({"object": "group_cap_rule", "enforcement": {"executed": True, "applied": True}}),
            {"executed": True, "applied": True},
        )
        saved = caps_groups.save_group_cap(self.ctx(body={
            "id": "vip-eng",
            "capRule": {"type": "limit", "pool": "per_member", "scope": "per_project",
                        "projectCaps": {"demo-project": {"costCap": 250.0}}, "reconcile": True},
        }))
        self.assertEqual(saved["reconciliation"]["executed"], True)
        self.assertEqual(saved["reconciliation"]["applied"], True)
        self.assertEqual(saved["capRule"]["projectCaps"]["demo-project"]["costCap"], 250.0)

        upd_m = caps_groups.update_members(self.ctx(body={"id": "vip-eng", "target": "members", "add": [CAROL]}))
        self.assertEqual(upd_m["reconciliation"]["executed"], True)
        self.assertEqual(upd_m["reconciliation"]["applied"], True)

        upd_g = caps_groups.save_group(self.ctx(body={"id": "vip-eng", "update": True, "name": "VIP Engineering",
                                                      "priority": 10}))
        self.assertEqual(upd_g["reconciliation"]["executed"], True)

        del_g = caps_groups.delete_group(self.ctx(body={"id": "vip-eng"}))
        self.assertEqual(del_g["reconciliation"]["executed"], True)

    def test_single_user_iam_preserves_explicit_zero_unlimited_cap_override(self):
        # Global cost_cap=100.0; group sets explicit 0.0 (unlimited) which Caps API serializes as null in row["limit"].
        self.state.group_caps["vip-eng"] = {
            "type": "limit", "pool": "per_member", "cost_cap": 0.0, "token_cap": 0, "request_cap": 0,
            "note": "Unlimited VIP",
        }
        status = caps_governance.status(self.ctx())
        alice_status = next(u for u in status["users"] if u["email"] == ALICE)
        self.assertEqual(alice_status["caps"]["costCap"], 0.0)
        self.assertEqual(alice_status["comparedToDefault"], "raised")

        detail = users.detail(self.ctx(params={"uid": uid_for(ALICE), "email": ALICE, "part": "core"}))
        self.assertEqual(detail["iam"]["caps"]["costCap"], 0.0)
        self.assertEqual(detail["iam"]["caps"]["tokenCap"], 0)
        self.assertEqual(detail["iam"]["caps"]["requestCap"], 0)
        self.assertEqual(detail["iam"]["comparedToDefault"], "raised")

    def test_discover_iam_groups_isolates_403_and_marks_already_managed(self):
        class FakeIamGcp:
            def request(self, method, url, **kwargs):
                if "/projects/demo-project:getIamPolicy" in url:
                    return {"bindings": [
                        {"role": "roles/discoveryengine.agentspaceUser",
                         "members": ["group:vip-eng@example.com", "group:Data-Team@Example.com", "user:alice@example.com"]},
                        {"role": "roles/viewer", "members": ["group:vip-eng@example.com"]},
                    ]}, {}
                if "/projects/proj-b:getIamPolicy" in url:
                    return {"bindings": [
                        {"role": "roles/aiplatform.user", "members": ["group:vip-eng@example.com"]},
                    ]}, {}
                if "/projects/proj-denied:getIamPolicy" in url:
                    raise GcpError("denied", 403, "Permission denied")
                return {}, {}

        s = support.make_settings(workspace={"projects": ["proj-b", "proj-denied"]})
        out = caps_groups.discover_iam_groups(self.ctx(settings=s, gcp=FakeIamGcp()))
        self.assertEqual(out["scannedProjects"], 2)
        self.assertEqual(out["totalProjects"], 3)
        self.assertEqual(out["unreadableProjects"], ["proj-denied"])
        by_email = {g["email"]: g for g in out["groups"]}
        self.assertEqual(set(by_email), {"vip-eng@example.com", "data-team@example.com"})
        self.assertTrue(by_email["vip-eng@example.com"]["alreadyManaged"])
        self.assertEqual(by_email["vip-eng@example.com"]["groupId"], "vip-eng")
        self.assertEqual(by_email["vip-eng@example.com"]["projects"], ["demo-project", "proj-b"])
        self.assertEqual(by_email["vip-eng@example.com"]["roles"],
                         ["roles/aiplatform.user", "roles/discoveryengine.agentspaceUser", "roles/viewer"])
        self.assertFalse(by_email["data-team@example.com"]["alreadyManaged"])
        self.assertIsNone(by_email["data-team@example.com"]["groupId"])


class Phase2RealLegacyV1412Http200Test(Phase2CapsBase):
    """Real legacy Caps API v1.4.12 (60ac5f9): single-user endpoints return HTTP 200 WITHOUT v1.5.0 fields
    (no effective_source / matched_group_* / compared_to_default / quota_breakdown)."""
    LEGACY = True

    def setUp(self):
        super().setUp()
        # Real v1.4.12 exposes single-user GETs (HTTP 200), just without v1.5.0 additive fields.
        self.state.single_user_enabled = True

    def test_v1412_http200_upgrades_group_meta_and_enriches_project_quota_list_value(self):
        # Group is type="allow" with name="VIP Engineering", priority=10 -> must NOT stay placeholder name/100/"same".
        self.state.group_caps["vip-eng"] = {
            "type": "allow", "pool": "per_member", "note": "Exempt VIP",
        }
        out = users.detail(self.ctx(params={"uid": uid_for(ALICE), "email": ALICE, "part": "core"}))
        # Defect #3: real group name, priority, and exempt comparedToDefault derived from /v1/users/{email}/groups
        self.assertEqual(out["iam"]["effectiveSource"], "group")
        self.assertEqual(out["iam"]["matchedGroupId"], "vip-eng")
        self.assertEqual(out["iam"]["matchedGroupName"], "VIP Engineering")
        self.assertEqual(out["iam"]["matchedGroupPriority"], 10)
        self.assertEqual(out["iam"]["comparedToDefault"], "exempt")
        self.assertEqual(out["groupsInfo"]["source"], "caps_api")
        self.assertEqual(out["groupsInfo"]["matchedGroupName"], "VIP Engineering")
        self.assertEqual(out["groupsInfo"]["matchedGroupPriority"], 10)
        self.assertEqual(out["groupsInfo"]["comparedToDefault"], "exempt")

        # Defect #4: projectsBreakdown[].quotaBreakdown.includedListValue enriched from /v1/pricing
        # demo-project has 800 input + 200 output included_quota tokens on gemini-3.8-flash (0.3/M in, 2.5/M out)
        # -> (800 * 0.3 + 200 * 2.5) / 1e6 = 0.00074 USD
        pb = out["projectsBreakdown"]
        self.assertEqual(pb["source"], "caps_api")
        by_p = {p["project"]: p for p in pb["projects"]}
        dp_qb = by_p["demo-project"]["quotaBreakdown"]
        self.assertEqual(dp_qb["includedTokens"], 1000)
        self.assertAlmostEqual(dp_qb["includedListValue"], 0.00074, places=6)
        self.assertFalse(dp_qb["includedListPartial"])
        self.assertAlmostEqual(pb["quotaBreakdown"]["includedListValue"], 0.00074, places=6)

    def test_v1412_http200_explicit_zero_unlimited_cap_derives_raised(self):
        # Defect #2 + #3 combined on real v1.4.12 HTTP 200
        self.state.group_caps["vip-eng"] = {
            "type": "limit", "pool": "per_member", "cost_cap": 0.0, "token_cap": 0, "request_cap": 0,
            "note": "Unlimited VIP",
        }
        out = users.detail(self.ctx(params={"uid": uid_for(ALICE), "email": ALICE, "part": "core"}))
        self.assertEqual(out["iam"]["caps"]["costCap"], 0.0)
        self.assertEqual(out["iam"]["matchedGroupName"], "VIP Engineering")
        self.assertEqual(out["iam"]["matchedGroupPriority"], 10)
        self.assertEqual(out["iam"]["comparedToDefault"], "raised")
        self.assertEqual(out["groupsInfo"]["comparedToDefault"], "raised")


class MultiProjectDiscoveryAndDisplayNameTest(unittest.TestCase):
    def _make_gcp(self, request_fn):
        gcp = Gcp()
        gcp.request = request_fn
        self.addCleanup(lambda: [pool.shutdown(wait=False) for pool in (gcp.pool, gcp.subpool, gcp.orchestrator)])
        return gcp

    def test_projects_search_paginates_beyond_25_and_respects_scope_max_projects(self):
        # 60 active projects served 25 per page -> 3 pages via projects:search
        items = [{"projectId": "auto-proj-%03d" % i, "displayName": "Auto Project %03d" % i,
                  "state": "ACTIVE", "parent": "organizations/10"} for i in range(60)]
        calls = []

        def fake_req(method, url, *, quota_project=None, params=None, json_body=None, **_kwargs):
            calls.append((method, url, dict(params or {})))
            if url == "https://cloudresourcemanager.googleapis.com/v3/projects:search":
                start = int((params or {}).get("pageToken") or 0)
                page_size = 25
                chunk = items[start:start + page_size]
                payload = {"projects": chunk}
                if start + page_size < len(items):
                    payload["nextPageToken"] = str(start + page_size)
                return payload, {}
            if url.startswith("https://cloudresourcemanager.googleapis.com/v3/projects/"):
                pid = url.rsplit("/", 1)[-1]
                return {"projectId": pid, "displayName": "Real Name %s" % pid, "parent": "organizations/10",
                        "labels": {"env": "prod"}}, {}
            raise AssertionError("unexpected %s %s" % (method, url))

        app = support.FakeApp()
        app.gcp = self._make_gcp(fake_req)
        s = support.make_settings(workspace={"project_id": "acme-hub", "projects": ["acme-pin"],
                                             "scan_all_projects": True, "scope_max_projects": 300})
        ctx = base.Ctx(app, s, 1, Identity("admin@example.com", "admin", "google", "u:admin"))
        all_p = ctx.all_projects
        self.assertEqual(len(all_p), 62)   # hub + pinned + all 60 discovered (> 25!)
        self.assertEqual(all_p[:3], ["acme-hub", "acme-pin", "auto-proj-000"])
        self.assertEqual(len(ctx.known_projects), 62)
        details = {d["id"]: d for d in ctx.project_details}
        self.assertEqual(details["acme-hub"]["source"], "hub")
        self.assertEqual(details["acme-hub"]["displayName"], "Real Name acme-hub")
        self.assertEqual(details["acme-hub"]["name"], "Real Name acme-hub")
        self.assertEqual(details["acme-pin"]["source"], "pinned")
        self.assertEqual(details["acme-pin"]["displayName"], "Real Name acme-pin")
        self.assertEqual(details["auto-proj-000"]["source"], "discovered")
        self.assertEqual(details["auto-proj-000"]["displayName"], "Auto Project 000")
        self.assertTrue(details["auto-proj-000"]["sameOrg"])

        # Smaller scope_max_projects bounds discovered count cleanly
        s2 = support.make_settings(workspace={"project_id": "acme-hub", "projects": ["acme-pin"],
                                              "scan_all_projects": True, "scope_max_projects": 40})
        ctx2 = base.Ctx(app, s2, 1, Identity("admin@example.com", "admin", "google", "u:admin"))
        self.assertEqual(len(ctx2.all_projects), 42)  # hub + pinned + 40

    def test_scope_projects_and_bootstrap_expose_real_display_name_and_caps_coverage(self):
        state = FakeCapsState()
        state.managed_projects = {"acme-hub", "acme-pin"}
        state.hub_project = "acme-hub"
        server, state, base_url = start_fake_caps(state)
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))

        def fake_req(method, url, *, quota_project=None, params=None, json_body=None, **_kwargs):
            if url == "https://cloudresourcemanager.googleapis.com/v3/projects:search":
                return {"projects": [
                    {"projectId": "acme-hub", "displayName": "Acme AI Hub", "state": "ACTIVE",
                     "parent": "organizations/1"},
                    {"projectId": "acme-extra", "displayName": "Acme Sandbox", "state": "ACTIVE",
                     "parent": "organizations/1"},
                ]}, {}
            if url.startswith("https://cloudresourcemanager.googleapis.com/v3/projects/"):
                pid = url.rsplit("/", 1)[-1]
                names = {"acme-hub": "Acme AI Hub", "acme-pin": "Acme Pinned Prod", "acme-extra": "Acme Sandbox"}
                return {"projectId": pid, "displayName": names.get(pid, pid),
                        "parent": "organizations/1", "labels": {"tier": "core"}}, {}
            raise AssertionError("unexpected %s %s" % (method, url))

        app = support.FakeApp()
        app.gcp = self._make_gcp(fake_req)
        app.caps_client = CapsClient(base_url, API_KEY, environ={})
        s = support.make_settings(workspace={"project_id": "acme-hub", "projects": ["acme-pin"],
                                             "scan_all_projects": True})
        app.settings = SettingsManager(s, MemoryStore())
        ctx = base.Ctx(app, s, 1, Identity("admin@example.com", "admin", "google", "u:admin"))

        sp = scope.scope_projects(ctx)
        by_id = {p["id"]: p for p in sp["projects"]}
        self.assertEqual(by_id["acme-hub"]["displayName"], "Acme AI Hub")
        self.assertEqual(by_id["acme-hub"]["source"], "hub")
        self.assertIs(by_id["acme-hub"]["capsManaged"], True)
        self.assertEqual(by_id["acme-pin"]["displayName"], "Acme Pinned Prod")
        self.assertEqual(by_id["acme-pin"]["source"], "pinned")
        self.assertIs(by_id["acme-pin"]["capsManaged"], True)
        self.assertEqual(by_id["acme-extra"]["displayName"], "Acme Sandbox")
        self.assertEqual(by_id["acme-extra"]["source"], "discovered")
        self.assertIs(by_id["acme-extra"]["capsManaged"], False)
        self.assertEqual(sp["capsCoverage"], {
            "known": True, "capsScanAllProjects": True, "managedCount": 2, "unmanagedCount": 1, "totalProjects": 3,
            "unmanagedProjects": ["acme-extra"],
        })

        # Bootstrap picks up cached managed_projects with probe=False; admins get sync metadata, viewers get minimal 5 keys
        handler = mock.Mock(headers={}, is_https=False)
        boot, _ = system.bootstrap(ctx, handler)
        self.assertEqual(
            set(boot["capsApi"]),
            {"configured", "reachable", "version", "timezone", "timezoneMismatch",
             "workspaceTimezone", "hubProject", "hubRegion", "serviceName"},
        )
        viewer_ctx = base.Ctx(app, s, 1, Identity("viewer@example.com", "viewer", "google", "u:viewer"))
        vboot, _ = system.bootstrap(viewer_ctx, handler)
        self.assertEqual(set(vboot["capsApi"]), {"configured", "reachable", "version", "timezone", "timezoneMismatch"})
        self.assertEqual(boot["workspace"]["groupingCriteria"]["tiers"], ["hub", "pinned", "discovered"])
        boot_by_id = {p["id"]: p for p in boot["workspace"]["projectDetails"]}
        self.assertIs(boot_by_id["acme-hub"]["capsManaged"], True)
        self.assertIs(boot_by_id["acme-extra"]["capsManaged"], False)
        self.assertEqual(boot_by_id["acme-pin"]["displayName"], "Acme Pinned Prod")


class VertexLoggingDiagnosticsTest(Phase2CapsBase):
    def test_vertex_logging_in_enforcement_and_health(self):
        self.state.vertex_logging["demo-project"] = {
            "object": "vertex_logging_status", "project": "demo-project",
            "enabled": False, "state": "DISABLED", "readable": True,
            "action": "none", "error": None, "note": "Enable request-response logging",
        }
        enf = caps_governance.enforcement_status(self.ctx())
        cov = {c["project"]: c for c in enf["projectCoverage"]["covered"]}
        self.assertEqual(cov["demo-project"]["vertexLogging"]["enabled"], False)
        self.assertEqual(cov["demo-project"]["vertexLogging"]["state"], "DISABLED")
        self.assertEqual(cov["proj-b"]["vertexLogging"]["enabled"], True)

        # Unmanaged project returns None silently (403)
        self.assertIsNone(caps_governance.vertex_logging_status(self.ctx(), "unmanaged-proj"))

        # Health check includes vertex_logging check and vertexLogging diagnostic
        ctx = self.ctx()
        ctx.registry = mock.Mock(tables=mock.Mock(return_value={}))
        ctx.app.gcp = mock.Mock(request=mock.Mock(return_value=({}, {})))
        ctx.app.ai = mock.Mock()
        ctx.rest = mock.Mock(return_value={})
        health = system.run_health(ctx)
        self.assertEqual(health["vertexLogging"]["state"], "DISABLED")
        vl_check = next(c for c in health["checks"] if c["id"] == "vertex_logging")
        self.assertEqual(vl_check["status"], "warning")


if __name__ == "__main__":
    unittest.main()
