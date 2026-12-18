"""Unit tests for workspace project exclusion, Caps API onboarding plan/direct-apply, and Cloud Identity IAM group discovery."""

from __future__ import annotations

import unittest
from unittest import mock

import support
from fake_caps_api import API_KEY, FakeCapsState, start_fake_caps

from controlplane import config
from controlplane.caps_client import CapsClient
from controlplane.gcp import Gcp, GcpError
from controlplane.httpkit import ApiError
from controlplane.security import Identity
from controlplane.services import base, caps_governance, caps_groups, scope
from controlplane.settings_store import MemoryStore, SettingsManager


class _FakeGcp(Gcp):
    """Minimal live-like Gcp fake supporting CRM v3 IAM policies, testIamPermissions, organizations, and Cloud Identity."""

    def __init__(self, *, policies=None, perms=None, orgs=None, conflict_once=None, forbidden=None, ci_groups=None):
        self.policies = dict(policies or {})
        self.perms = dict(perms or {})
        self.orgs = dict(orgs or {})
        self.conflict_once = set(conflict_once or ())
        self.forbidden = set(forbidden or ())
        self.ci_groups = list(ci_groups or [])
        self.calls = []

    def run_parallel(self, tasks):
        out = {}
        for k, fn in tasks.items():
            try:
                out[k] = (True, fn())
            except Exception as err:  # pylint: disable=broad-except
                out[k] = (False, err)
        return out

    def request(self, method, url, *, quota_project="", params=None, json_body=None, data=None, headers=None,
                timeout=30, expect_json=True):
        self.calls.append((method, url, dict(params or {}), json_body))
        if ":testIamPermissions" in url:
            res = url.split("/v3/", 1)[1].split(":", 1)[0]
            return {"permissions": list(self.perms.get(res, ()))}, {}
        if ":getIamPolicy" in url:
            res = url.split("/v3/", 1)[1].split(":", 1)[0] if "/v3/" in url else url.split("/v1/", 1)[1].split(":", 1)[0]
            if res in self.forbidden:
                raise GcpError("permission_denied", status=403, message="forbidden")
            return dict(self.policies.get(res, {"bindings": [], "etag": "e1", "version": 3})), {}
        if ":setIamPolicy" in url:
            res = url.split("/v3/", 1)[1].split(":", 1)[0]
            if res in self.forbidden:
                raise GcpError("permission_denied", status=403, message="forbidden")
            if res in self.conflict_once:
                self.conflict_once.remove(res)
                raise GcpError("conflict", status=409, message="etag mismatch")
            self.policies[res] = dict(json_body["policy"])
            return dict(json_body["policy"]), {}
        if "/v3/organizations/" in url and method == "GET":
            oid = url.rsplit("/organizations/", 1)[1]
            if oid in self.orgs:
                return dict(self.orgs[oid]), {}
            raise GcpError("permission_denied", status=403, message="no org")
        if "/v3/projects/" in url and method == "GET":
            pid = url.rsplit("/projects/", 1)[1]
            return {"projectId": pid, "displayName": pid.title(), "parent": "organizations/999000111"}, {}
        if "cloudidentity.googleapis.com/v1/groups" in url and method == "GET":
            return {"groups": list(self.ci_groups)}, {}
        return {}, {}


GcpFake = type("Gcp", (_FakeGcp,), {})  # scope._live checks type(ctx.gcp).__name__ == "Gcp"


class CapsOnboardingAndExcludeTest(unittest.TestCase):
    def setUp(self):
        self.state = FakeCapsState(legacy_v1412=False)
        self.state.managed_projects = {"acme-hub", "acme-spoke"}
        self.state.org_id = "999000111"
        self.state.discovered_cloud_identity_groups = [{
            "email": "core-ai@example.com",
            "display_name": "Core AI Org",
            "resource_name": "groups/g001",
            "labels": ["cloudidentity.googleapis.com/groups.discussion_forum"],
            "discovered_via": ["sa_membership"],
            "member_count": 2,
            "members": ["alice@example.com", "bob@example.com"],
            "already_managed": False,
            "group_id": None,
        }]
        self.server, self.state, self.url = start_fake_caps(self.state)
        self.client = CapsClient(self.url, API_KEY, environ={})

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def _app_and_ctx(self, gcp=None, projects=None, excluded=None, scan_all=True, body=None, params=None):
        ws = {
            "project_id": "acme-hub",
            "projects": projects if projects is not None else ["acme-spoke", "acme-temp-e2e"],
            "scan_all_projects": scan_all,
        }
        if excluded:
            ws["excluded_projects"] = list(excluded)
        s = support.make_settings(workspace=ws, security={"admins": ["admin@example.com"]},
                                  caps_api={"base_url": self.url, "api_key": API_KEY})
        mgr = SettingsManager(s, MemoryStore())
        app = support.FakeApp()
        app.gcp = gcp or GcpFake()
        app.caps_client = self.client
        app.settings = mgr
        app.on_settings_changed = lambda: app.cache.clear()
        app.invalidate_governance = lambda: app.cache.clear()
        eff, ver = mgr.snapshot()
        return app, base.Ctx(app, eff, ver, Identity("admin@example.com", "admin", "google", "admin@example.com"),
                             params=params or {}, body=body or {})

    def test_exclude_and_restore_projects_filters_all_projects_and_blocks_hub(self):
        app, ctx = self._app_and_ctx()
        self.assertEqual(ctx.all_projects, ["acme-hub", "acme-spoke", "acme-temp-e2e"])

        # Hub project cannot be excluded.
        with self.assertRaises(ApiError) as cm:
            scope.exclude_projects(base.Ctx(app, ctx.settings, ctx.version, ctx.identity,
                                            body={"project": "acme-hub", "excluded": True}))
        self.assertEqual(cm.exception.status, 400)

        # Exclude acme-temp-e2e -> immediately hidden from all_projects & scope_projects; listed in excludedProjects.
        res = scope.exclude_projects(base.Ctx(app, ctx.settings, ctx.version, ctx.identity,
                                              body={"project": "acme-temp-e2e", "excluded": True}))
        self.assertEqual(res["excludedProjects"], ["acme-temp-e2e"])
        eff, ver = app.settings.snapshot()
        ctx2 = base.Ctx(app, eff, ver, ctx.identity)
        self.assertEqual(ctx2.all_projects, ["acme-hub", "acme-spoke"])
        sp = scope.scope_projects(ctx2)
        self.assertEqual([p["id"] for p in sp["projects"]], ["acme-hub", "acme-spoke"])
        self.assertEqual([p["id"] for p in sp["excludedProjects"]], ["acme-temp-e2e"])
        self.assertEqual(sp["capsCoverage"]["unmanagedCount"], 0)
        self.assertTrue(sp["capsCoverage"]["capsScanAllProjects"])

        # Restore acme-temp-e2e -> returns immediately.
        res2 = scope.exclude_projects(base.Ctx(app, eff, ver, ctx.identity,
                                               body={"project": "acme-temp-e2e", "excluded": False}))
        self.assertEqual(res2["excludedProjects"], [])
        eff3, ver3 = app.settings.snapshot()
        self.assertEqual(base.Ctx(app, eff3, ver3, ctx.identity).all_projects, ["acme-hub", "acme-spoke", "acme-temp-e2e"])

    def test_caps_onboarding_plan_iam_missing_vs_scan_projects_and_commands(self):
        gcp = GcpFake(
            perms={"projects/acme-temp-e2e": ["resourcemanager.projects.setIamPolicy"]},
            orgs={"999000111": {"directoryCustomerId": "C01234abc"}},
        )
        _, ctx = self._app_and_ctx(gcp=gcp)
        plan = caps_governance.caps_onboarding_plan(ctx)
        self.assertEqual(plan["cause"], "iam_missing")
        self.assertTrue(plan["capsScanAllProjects"])
        self.assertTrue(plan["canApplyAnyProject"])
        self.assertFalse(plan["canApplyOrg"])
        self.assertEqual([p["id"] for p in plan["projects"]], ["acme-temp-e2e"])
        self.assertTrue(plan["projects"][0]["canApplyIam"])
        self.assertIn("ai-usage-caps-api@acme-hub.iam.gserviceaccount.com", plan["commands"]["gcloudProjects"])
        self.assertNotIn("SCAN_ALL_PROJECTS=true", plan["commands"]["gcloudProjects"])
        self.assertIn("organizations add-iam-policy-binding 999000111", plan["commands"]["gcloudOrg"])
        self.assertIn("./scripts/prepare.sh --project acme-hub", plan["commands"]["prepareScript"])

        # When scan_all_projects is False -> cause becomes scan_projects_and_iam & includes Cloud Run update.
        self.state.scan_all_projects = False
        plan2 = caps_governance.caps_onboarding_plan(
            base.Ctx(ctx.app, ctx.settings, ctx.version, ctx.identity, params={"refresh": "1"})
        )
        self.assertEqual(plan2["cause"], "scan_projects_and_iam")
        self.assertIn("SCAN_ALL_PROJECTS=true", plan2["commands"]["gcloudProjects"])

    def test_caps_onboarding_apply_merges_iam_handles_conflict_and_403(self):
        existing_policy = {
            "bindings": [
                {"role": "roles/browser", "members": ["user:someone@example.com"],
                 "condition": {"title": "cond", "expression": "true"}},
            ],
            "etag": "e1",
            "version": 3,
        }
        gcp = GcpFake(
            policies={"projects/acme-temp-e2e": existing_policy},
            conflict_once={"projects/acme-temp-e2e"},
            forbidden={"projects/acme-locked"},
        )
        _, ctx = self._app_and_ctx(
            gcp=gcp,
            projects=["acme-spoke", "acme-temp-e2e", "acme-locked"],
            body={"projects": ["acme-temp-e2e", "acme-locked"], "scope": "projects"},
        )
        res = caps_governance.caps_onboarding_apply(ctx)
        self.assertEqual(res["appliedCount"], 1)
        self.assertEqual(res["permissionDeniedCount"], 1)
        by_p = {r["project"]: r for r in res["results"]}
        self.assertEqual(by_p["acme-temp-e2e"]["status"], "applied")
        self.assertGreater(by_p["acme-temp-e2e"]["rolesAdded"], 0)
        self.assertEqual(by_p["acme-locked"]["status"], "permission_denied")

        # Existing conditional binding preserved; new unconditional binding added.
        new_pol = gcp.policies["projects/acme-temp-e2e"]
        self.assertTrue(any(b.get("condition") for b in new_pol["bindings"]))
        uncond_browser = [b for b in new_pol["bindings"] if b["role"] == "roles/browser" and not b.get("condition")]
        self.assertEqual(len(uncond_browser), 1)
        self.assertIn("serviceAccount:ai-usage-caps-api@acme-hub.iam.gserviceaccount.com", uncond_browser[0]["members"])
        self.assertIn("serviceAccount:ai-usage-caps-enforcer@acme-hub.iam.gserviceaccount.com", uncond_browser[0]["members"])

        # Re-applying is idempotent -> already_granted.
        res2 = caps_governance.caps_onboarding_apply(
            base.Ctx(ctx.app, ctx.settings, ctx.version, ctx.identity,
                     body={"projects": ["acme-temp-e2e"], "scope": "projects"})
        )
        self.assertEqual(res2["alreadyGrantedCount"], 1)

    def test_discover_iam_groups_merges_cloud_identity_and_project_bindings_and_legacy_fallback(self):
        gcp = GcpFake(
            policies={
                "projects/acme-hub": {
                    "bindings": [{"role": "roles/aiplatform.user", "members": ["group:eng-team@example.com"]}],
                },
            },
            orgs={"999000111": {"directoryCustomerId": "C01234abc"}},
            ci_groups=[
                {"name": "groups/g002", "groupKey": {"id": "abuse@example.com"}, "displayName": "abuse"},
                {"name": "groups/g003", "groupKey": {"id": "eng-team@example.com"}, "displayName": "Engineering Team"},
            ],
        )
        _, ctx = self._app_and_ctx(gcp=gcp, projects=[])
        disc = caps_groups.discover_iam_groups(ctx)
        self.assertTrue(disc["cloudIdentityChecked"])
        self.assertEqual(disc["customerId"], "C01234abc")
        by_email = {g["email"]: g for g in disc["groups"]}
        # Built-in abuse@ alias with no IAM binding is filtered out.
        self.assertNotIn("abuse@example.com", by_email)
        # Cloud Identity group discovered via Caps API /v1/groups/discover!
        self.assertIn("core-ai@example.com", by_email)
        self.assertEqual(by_email["core-ai@example.com"]["displayName"], "Core AI Org")
        self.assertEqual(by_email["core-ai@example.com"]["sources"], ["cloud_identity"])
        self.assertEqual(by_email["core-ai@example.com"]["memberCount"], 2)
        self.assertEqual(by_email["core-ai@example.com"]["members"], ["alice@example.com", "bob@example.com"])
        # Project IAM binding merged with Cloud Identity display name!
        self.assertIn("eng-team@example.com", by_email)
        self.assertEqual(by_email["eng-team@example.com"]["displayName"], "Engineering Team")
        self.assertEqual(by_email["eng-team@example.com"]["sources"], ["cloud_identity", "iam_binding"])
        self.assertEqual(by_email["eng-team@example.com"]["projects"], ["acme-hub"])

        # Legacy v1.4.12 Caps API (404 on /v1/groups/discover) degrades cleanly with zero error!
        self.state.legacy_v1412 = True
        self.client.invalidate()
        disc_legacy = caps_groups.discover_iam_groups(ctx)
        self.assertIn("eng-team@example.com", {g["email"] for g in disc_legacy["groups"]})

    def test_list_groups_inherits_cloud_identity_groups_directly_with_nonzero_summary(self):
        gcp = GcpFake(orgs={"999000111": {"directoryCustomerId": "C01234abc"}})
        _, ctx = self._app_and_ctx(gcp=gcp, projects=[])
        # Zero Caps groups created yet, yet Cloud Identity group Core AI Org is inherited directly into groups[]!
        listed = caps_groups.list_groups(ctx)
        self.assertEqual(listed["summary"]["total"], 1)
        self.assertEqual(listed["summary"]["inherited"], 1)
        self.assertEqual(listed["summary"]["withCaps"], 0)
        self.assertEqual(listed["summary"]["membersCovered"], 2)
        self.assertEqual(len(listed["groups"]), 1)
        g = listed["groups"][0]
        self.assertEqual(g["name"], "Core AI Org")
        self.assertEqual(g["googleGroup"], "core-ai@example.com")
        self.assertTrue(g["inherited"])
        self.assertFalse(g["managed"])
        self.assertIsNone(g["priority"])
        self.assertEqual(g["effectiveMembers"], ["alice@example.com", "bob@example.com"])

    def test_project_coverage_skips_unmanaged_projects_without_403_fanout(self):
        _, ctx = self._app_and_ctx(projects=["acme-spoke", "acme-temp-e2e"])
        seen_paths = []
        orig_get = self.client.get

        def spy_get(path, params=None, fresh=False):
            seen_paths.append(path)
            return orig_get(path, params=params, fresh=fresh)

        with mock.patch.object(self.client, "get", side_effect=spy_get):
            cov = caps_governance.project_coverage(ctx, client=self.client)
        self.assertEqual([c["project"] for c in cov["covered"]], ["acme-hub", "acme-spoke"])
        self.assertEqual(cov["uncovered"], ["acme-temp-e2e"])
        self.assertFalse(cov["allCovered"])
        # Unmanaged project must never trigger doomed /capabilities or /vertex-logging 403/404 fanout calls.
        self.assertFalse(any("acme-temp-e2e" in p for p in seen_paths), seen_paths)

    def test_onboarding_commands_are_quiet_and_include_vertex_logging_role(self):
        self.assertIn("roles/aiplatform.admin", caps_governance.CAPS_API_MANAGED_ROLES)
        _, ctx = self._app_and_ctx()
        plan = caps_governance.caps_onboarding_plan(ctx)
        proj_cmd = plan["commands"]["gcloudProjects"]
        org_cmd = plan["commands"]["gcloudOrg"]
        self.assertIn("--format=none >/dev/null", proj_cmd)
        self.assertIn("--format=none >/dev/null", org_cmd)
        self.assertIn("roles/aiplatform.admin", proj_cmd)
        self.assertIn("setPublisherModelConfig", proj_cmd)

    def test_iam_and_logging_actions_refuse_projects_outside_the_workspace(self):
        # Security review D-11: a well-formed project ID is not enough for an action the dashboard performs with its
        # own service account. Nothing is read or written for a project that is not part of the workspace.
        for fn, body in ((caps_governance.caps_onboarding_apply, {"scope": "projects", "projects": ["acme-spoke", "other-org-prod"]}),
                         (caps_governance.enable_vertex_logging, {"projects": ["other-org-prod"]}),
                         (caps_governance.enable_vertex_logging, {"projectId": "other-org-prod"})):
            gcp = GcpFake()
            _, ctx = self._app_and_ctx(gcp=gcp, body=body)
            with mock.patch.object(self.client, "write_ex", side_effect=AssertionError("no Caps API write")), \
                    mock.patch.object(caps_governance, "_merge_iam_roles", side_effect=AssertionError("no IAM write")):
                with self.assertRaises(ApiError) as cm:
                    fn(ctx)
            self.assertEqual(cm.exception.status, 400, body)
            self.assertIn("Not a project of this workspace: other-org-prod", cm.exception.message)

    def test_enable_vertex_logging_caps_api_and_fallback_paths(self):
        gcp = GcpFake()
        _, ctx = self._app_and_ctx(gcp=gcp, body={"projects": ["acme-hub", "acme-spoke"]})

        def fake_write(method, path, body=None, headers=None):
            if "acme-hub" in path:
                return {"project": "acme-hub", "action": "enabled", "enabled": True, "state": "ENABLED"}, "r1"
            if "acme-spoke" in path:
                return {"project": "acme-spoke", "action": "failed", "api_disabled": True, "error": "api_disabled"}, "r2"
            raise AssertionError("unexpected path %s" % path)

        with mock.patch.object(self.client, "write_ex", side_effect=fake_write):
            res = caps_governance.enable_vertex_logging(ctx)
        self.assertEqual(res["enabledCount"], 1)
        self.assertEqual(res["apiDisabledCount"], 1)
        by_p = {r["project"]: r for r in res["results"]}
        self.assertEqual(by_p["acme-hub"]["status"], "enabled")
        self.assertEqual(by_p["acme-spoke"]["status"], "api_disabled")
        self.assertIn("gcloud services enable aiplatform.googleapis.com", by_p["acme-spoke"]["command"])

        # Fallback to direct Control Plane SA when Caps API denies permission -> returns permission_denied + quiet cmd
        class _DeniedGcp(_FakeGcp):
            def request(self, method, url, **kw):
                if "setPublisherModelConfig" in url:
                    raise GcpError("permission_denied", status=403, message="denied")
                return super().request(method, url, **kw)

        DeniedGcp = type("Gcp", (_DeniedGcp,), {})
        _, ctx2 = self._app_and_ctx(gcp=DeniedGcp(), body={"projectId": "acme-spoke"})
        with mock.patch.object(self.client, "write_ex", return_value=({"action": "failed", "error": "denied"}, "r3")):
            res2 = caps_governance.enable_vertex_logging(ctx2)
        self.assertEqual(res2["permissionDeniedCount"], 1)
        self.assertIn("roles/aiplatform.admin", res2["results"][0]["command"])
        self.assertIn("--format=none >/dev/null", res2["results"][0]["command"])

    def test_project_coverage_exposes_truncation_and_onboarding_forwards_refresh(self):
        many = ["acme-spoke-%02d" % i for i in range(25)]
        self.state.managed_projects = {"acme-hub"} | set(many)
        _, ctx = self._app_and_ctx(projects=many)
        cov = caps_governance.project_coverage(ctx, client=self.client)
        self.assertTrue(cov["truncated"])
        self.assertEqual(cov["totalProjects"], caps_governance.MAX_COVERAGE_PROJECTS)
        self.assertEqual(cov["workspaceTotalProjects"], 26)  # hub + 25 spokes

        # caps_onboarding_plan(refresh=1) must pass fresh=True to project_coverage and forward truncation fields.
        seen_fresh = []
        orig_cov = caps_governance.project_coverage

        def spy_cov(c, client=None, policy=None, fresh=False):
            seen_fresh.append(fresh)
            return orig_cov(c, client=client, policy=policy, fresh=fresh)

        _, ctx_ref = self._app_and_ctx(projects=many, params={"refresh": "1"})
        with mock.patch.object(caps_governance, "project_coverage", side_effect=spy_cov):
            plan = caps_governance.caps_onboarding_plan(ctx_ref)
        self.assertEqual(seen_fresh, [True])
        self.assertTrue(plan["truncated"])
        self.assertEqual(plan["workspaceTotalProjects"], 26)

    def test_org_scale_rest_fanout_and_negative_cache_guards(self):
        import datetime as dt
        from controlplane import gcp as gcp_mod
        from controlplane.services import finops, governance
        self.assertEqual(gcp_mod.MAX_NEGATIVE_CACHE_ENTRIES, 4096)
        self.assertEqual(caps_groups.MAX_IAM_GROUP_SCAN_PROJECTS, 20)
        self.assertEqual(governance.MAX_DEV_TOOLS_LOGGING_PROJECTS, 20)

        # dev_tools_logging_status caps REST calls at 20 projects even when workspace has 30.
        many = ["acme-spoke-%02d" % i for i in range(30)]
        seen_urls = []
        _, ctx = self._app_and_ctx(projects=many)
        ctx.rest = lambda _m, url, **_kw: seen_urls.append(url) or {}
        governance.dev_tools_logging_status(ctx)
        seen_projs = {u.split("/projects/", 1)[1].split("/", 1)[0] for u in seen_urls}
        self.assertLessEqual(len(seen_projs), 20)

        # finops._agy_daily_model_tokens skips Cloud Logging entries:list fallback for >15 projects or central_audit_project.
        now = dt.datetime(2026, 11, 10, tzinfo=dt.timezone.utc)
        ctx_many = support.FakeCtx(settings=support.make_settings(
            workspace={"project_id": "acme-hub", "projects": many[:20], "scan_all_projects": False, "audit_project": ""}
        ))
        with mock.patch.object(governance, "_logging_usage_project", side_effect=AssertionError("must not fan out")):
            self.assertEqual(finops._agy_daily_model_tokens(ctx_many, now - dt.timedelta(days=1), now, "UTC"), ({}, None))

        ctx_central = support.FakeCtx(settings=support.make_settings(
            workspace={"project_id": "acme-hub", "projects": [], "scan_all_projects": False, "audit_project": "acme-hub"}
        ))
        with mock.patch.object(governance, "_logging_usage_project", side_effect=AssertionError("must not fan out")):
            self.assertEqual(finops._agy_daily_model_tokens(ctx_central, now - dt.timedelta(days=1), now, "UTC"), ({}, None))


if __name__ == "__main__":
    unittest.main()
