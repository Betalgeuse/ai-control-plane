"""AI Control Plane 2.10.0: caps per person and service account over the Caps API 1.9.0 contract.

A1 rows that open the user drawer carry a uid; A2 the policy impact preview is enforced by the server; A3 service
accounts are listed apart from people; A4 service account actions; A5 protected identities; A6 the console protects the
identity it runs as; A8 a Caps API 1.8.x keeps working. Every test talks to the offline fake Caps API."""

import copy
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

import support
from fake_caps_api import API_KEY, fact
from test_caps_writes import ALICE, BOB, CapsWriteBase

import test_caps_contract as contract
from controlplane import caps_client, security, timeutil
from controlplane.caps_client import CapsApiError, CapsClient
from controlplane.httpkit import ApiError
from controlplane.security import uid_for
from controlplane.services import (caps_budgets, caps_control, caps_governance, caps_groups, caps_identity, caps_policy, caps_rules, governance,
                                   overview, system, users)

SA = "batch-runner@demo-project.iam.gserviceaccount.com"
OTHER_SA = "nightly@demo-project.iam.gserviceaccount.com"
OWN_SA = "ai-control-plane-sa@demo-project.iam.gserviceaccount.com"
SAME_NAME_ELSEWHERE = "ai-control-plane-sa@other-project.iam.gserviceaccount.com"
API_SA = "ai-usage-caps-api@demo-project.iam.gserviceaccount.com"
AGENT = "service-123456789012@gcp-sa-aiplatform.iam.gserviceaccount.com"
WORKFORCE_LOOKALIKE = ("principal://iam.googleapis.com/locations/global/workforcepools/pool-a/subject/"
                       "bot@demo-project.iam.gserviceaccount.com")


class V190Base(CapsWriteBase):
    """The write-path fixture on a 1.9.0 Caps API, with the console running as OWN_SA."""

    CAPS_STATE = {"v190": True}

    def setUp(self):
        super().setUp()
        env = mock.patch.dict(os.environ, {"RUNTIME_SERVICE_ACCOUNT": OWN_SA})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("K_SERVICE", None)

    def seed(self):
        super().seed()
        self.state.atoms.extend([
            fact(SA, "gemini_platform", "gemini-3.8-flash", "2026-11-17T05:00:00Z", requests=40,
                 input_tokens=5_000_000, output_tokens=1_000_000),
            fact(None, "gemini_platform", "gemini-3.8-flash", "2026-11-17T06:00:00Z", requests=7,
                 input_tokens=700_000, output_tokens=0),
        ])

    def drawer(self, uid, email):
        ctx = self.ctx(params={"uid": uid, "email": email, "part": "core"})
        ctx.range = timeutil.parse_range({"start": "2026-11-01", "end": "2026-11-20"}, "UTC", 20)
        return users.detail(ctx)

    def users_page(self):
        ctx = self.ctx()
        ctx.range = timeutil.parse_range({"start": "2026-11-01", "end": "2026-11-20"}, "UTC", 20)
        return users.list_users(ctx)

    def save(self, values, token=None):
        body = {"section": "governance", "values": values}
        if token is not None:
            body["previewToken"] = token
        return system.settings_post(self.ctx(body=body))

    def preview(self, values):
        return system.policy_preview(self.ctx(body={"values": values}))

    def policy_puts(self):
        return self.writes("PUT", "/v1/caps/policy")

    def refused(self, code, fn, *args, **kwargs):
        with self.assertRaises(ApiError) as err:
            fn(*args, **kwargs)
        self.assertEqual(err.exception.code, code, err.exception.message)
        return err.exception


# ---------------------------------------------------------------------------------------------------------------
# A1: every row that opens the user drawer carries the uid the drawer route accepts
# ---------------------------------------------------------------------------------------------------------------

class DrawerUidTest(V190Base):
    def setUp(self):
        super().setUp()
        self.state.groups["eng"] = {"id": "eng", "name": "Engineering", "priority": 10, "members": [ALICE, SA],
                                    "excluded": [], "google_group": None, "synced_members": []}

    def test_project_detail_rows_open_the_drawer_for_people_and_service_accounts(self):
        project = next(p for p in caps_control.project_caps(self.ctx())["projects"] if p["projectId"] == "demo-project")
        group = next(g for g in project["groups"] if g["groupId"] == "eng")
        for rows in (project["users"], group["users"]):
            by_email = {r["email"]: r for r in rows}
            self.assertTrue({ALICE, SA} <= set(by_email))
            for email, row in by_email.items():
                self.assertEqual(row["uid"], uid_for(email))
                self.assertEqual(self.drawer(row["uid"], email)["user"]["email"], email)
            self.assertEqual(by_email[SA]["principalType"], "service_account")
            self.assertEqual(by_email[ALICE]["principalType"], "user")

    def test_an_email_is_still_not_accepted_as_a_uid(self):
        self.refused("bad_request", self.drawer, ALICE, ALICE)

    def test_no_page_falls_back_to_the_email_as_uid(self):
        root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "src", "web", "assets", "js")
        for folder, _dirs, files in os.walk(root):
            for name in files:
                if name.endswith(".js"):
                    with open(os.path.join(folder, name), encoding="utf-8") as fh:
                        self.assertNotRegex(fh.read(), r"openUserDrawer\([^,)]*\|\|", name)

    def test_group_member_rows_carry_a_uid(self):
        out = caps_groups.list_groups(self.ctx())
        group = next(g for g in out["groups"] if g["id"] == "eng")
        rows = list(group.get("memberDetails") or []) + list(group.get("memberUsage") or [])
        self.assertTrue(rows)
        for row in rows:
            self.assertEqual(row["uid"], uid_for(row["email"]))

    def test_viewers_and_guests_still_get_no_project_rows(self):
        view = caps_control.project_caps_viewer_view(caps_control.project_caps(self.ctx()))
        self.assertEqual((view["projects"], view["trends"]), ([], None))
        self.assertNotIn(uid_for(ALICE), repr(view))

    def test_usage_without_an_identity_is_reported_and_not_dropped(self):
        out = caps_control.project_caps(self.ctx())
        project = next(p for p in out["projects"] if p["projectId"] == "demo-project")
        self.assertEqual(project["noIdentity"]["requests"], 7)
        self.assertEqual(project["noIdentity"]["tokens"], 700_000)
        self.assertGreater(project["noIdentity"]["cost"], 0)
        listed = sum(r["requests"] for r in project["users"]) + project["noIdentity"]["requests"]
        self.assertEqual(listed, project["requests"])
        self.assertNotIn("", [r["email"] for r in project["users"]])
        series = next(s for s in out["trends"]["byUser"] if s.get("noIdentity"))
        self.assertEqual(series["totalRequests"], 7)


# ---------------------------------------------------------------------------------------------------------------
# A2: the preview gate
# ---------------------------------------------------------------------------------------------------------------

class PolicyPreviewTest(V190Base):
    def setUp(self):
        super().setUp()
        self.state.protected[OWN_SA] = {"note": ""}
        self.state.policy.update(enforcement_mode="auto")

    def confirm(self, values):
        out = self.preview(values)
        self.assertTrue(out["required"], out)
        return out

    def test_preview_lists_who_would_be_suspended_and_saves_nothing(self):
        out = self.confirm({"token_cap": 1000})
        self.assertEqual([r["email"] for r in out["wouldSuspend"]], [ALICE])
        self.assertEqual(out["wouldSuspend"][0]["uid"], uid_for(ALICE))
        self.assertEqual(out["counts"]["suspend"], {"user": 1, "service_account": 0, "workforce": 0})
        self.assertTrue(out["determinate"])
        self.assertTrue(out["token"])
        self.assertEqual(self.policy_puts(), [])
        self.assertEqual(self.state.policy["token_cap"], 0)

    def test_save_without_a_preview_is_refused_and_changes_nothing(self):
        for values in ({"token_cap": 1000}, {"cost_cap": 1.5}, {"deny_ge_app": True}, {"deny_agent_platform": True},
                       {"period": "weekly"}, {"reset_timezone": "Asia/Seoul"}, {"reset_day": 9},
                       {"service_account_caps": "inherit"}):
            self.refused("preview_required", self.save, values)
        self.assertEqual(self.policy_puts(), [])

    def test_settings_reset_goes_through_the_same_gate(self):
        self.state.policy.update(enforcement_backend="notify_only")
        ctx = self.ctx(body={"section": "governance", "keys": ["enforcement_backend"]})
        self.refused("preview_required", system.settings_reset, ctx)
        shown = system.policy_preview(self.ctx(body={"reset": True, "keys": ["enforcement_backend"]}))
        ctx = self.ctx(body={"section": "governance", "keys": ["enforcement_backend"], "previewToken": shown["token"]})
        system.settings_reset(ctx)
        self.assertEqual(self.state.policy["enforcement_backend"], "iam_deny")

    def test_confirmed_preview_saves_with_the_policy_revision(self):
        out = self.confirm({"token_cap": 1000})
        self.save({"token_cap": 1000}, out["token"])
        self.assertEqual(self.state.policy["token_cap"], 1000)
        self.assertIn("if_policy_revision", self.policy_puts()[-1][2])
        entry = self.last_audit("caps_policy_sync")
        self.assertEqual(entry["preview"]["suspend"], 1)

    def test_a_token_for_other_values_is_refused(self):
        out = self.confirm({"token_cap": 1000})
        self.refused("preview_stale", self.save, {"token_cap": 10}, out["token"])
        self.refused("preview_stale", self.save, {"token_cap": 1000}, "not-a-token")
        self.assertEqual(self.policy_puts(), [])

    def test_a_policy_change_between_preview_and_save_is_refused(self):
        out = self.confirm({"token_cap": 1000})
        self.state.policy["metered_surfaces"] = ["antigravity", "gemini_enterprise"]
        self.refused("preview_stale", self.save, {"token_cap": 1000}, out["token"])

    def test_a_revision_race_at_the_caps_api_is_reported_as_stale(self):
        out = self.confirm({"token_cap": 1000})
        self.state.fail(409, path_prefix="/v1/caps/policy", method="PUT",
                        body='{"error": {"code": "policy_revision_mismatch", "message": "changed"}}')
        self.refused("preview_stale", self.save, {"token_cap": 1000}, out["token"])

    def test_someone_not_confirmed_blocks_the_save_and_fewer_people_do_not(self):
        out = self.confirm({"token_cap": 1000})
        self.state.atoms.append(fact(BOB, "antigravity", "gemini-3.8-flash", "2026-11-19T05:00:00Z", input_tokens=5000))
        self.client.invalidate()
        self.refused("preview_stale", self.save, {"token_cap": 1000}, out["token"])
        self.state.atoms[:] = [a for a in self.state.atoms if a["email"] not in (ALICE, BOB)]
        self.client.invalidate()
        self.save({"token_cap": 1000}, out["token"])
        self.assertEqual(self.state.policy["token_cap"], 1000)

    def test_an_added_service_for_a_suspended_person_must_be_confirmed(self):
        out = self.confirm({"deny_ge_app": True})
        self.state.suspensions[BOB] = {"until": "2026-12-01T00:00:00Z"}
        self.refused("preview_stale", self.save, {"deny_ge_app": True}, out["token"])

    def test_indeterminate_blocks_turning_a_service_on_and_says_why(self):
        self.state.preview_reasons = ["telemetry_truncated"]
        out = self.confirm({"deny_agent_platform": True})
        self.assertFalse(out["determinate"])
        self.assertEqual(out["reasons"], ["telemetry_truncated"])
        self.assertIsNone(out["token"])
        self.assertIn("preview_indeterminate", [b["code"] for b in out["blockers"]])
        self.refused("preview_indeterminate", self.save, {"deny_agent_platform": True}, "x")
        self.assertEqual(self.policy_puts(), [])

    def test_a_preview_that_becomes_indeterminate_before_the_save_is_refused(self):
        out = self.confirm({"deny_ge_app": True})
        self.state.preview_reasons = ["usage_degraded"]
        self.refused("preview_indeterminate", self.save, {"deny_ge_app": True}, out["token"])
        self.assertEqual(self.policy_puts(), [])

    def test_a_cap_change_can_be_saved_with_an_acknowledged_unknown_impact(self):
        # A new installation has no usage yet: caps must still be configurable, but never as "no impact".
        self.state.preview_reasons = ["telemetry_empty"]
        out = self.confirm({"token_cap": 1000})
        self.assertEqual([b["code"] for b in out["blockers"]], ["preview_indeterminate"])   # never in automatic mode
        self.state.policy["enforcement_mode"] = "manual"
        out = self.confirm({"token_cap": 1000})
        self.assertEqual((out["determinate"], out["blockers"]), (False, []))
        self.save({"token_cap": 1000}, out["token"])
        self.assertEqual(self.state.policy["token_cap"], 1000)
        self.refused("preview_indeterminate", self.save, {"enforcement_mode": "auto"}, out["token"])
        self.state.preview_reasons = ["telemetry_empty", "telemetry_degraded"]
        self.refused("preview_indeterminate", self.save, {"token_cap": 10}, out["token"])

    def test_relaxing_changes_need_no_preview_even_without_telemetry(self):
        self.state.policy.update(cost_cap=100.0, default_block_services=["antigravity", "gemini_platform"],
                                 metered_surfaces=["antigravity", "gemini_platform"], service_account_caps="inherit")
        self.state.fail(503, times=5, path_prefix="/v1/caps/policy/preview")
        for values in ({"cost_cap": 250.0}, {"cost_cap": 0}, {"deny_agent_platform": False},
                       {"enforcement_mode": "manual"}, {"enforcement_backend": "notify_only"},
                       {"service_account_caps": "explicit_only"}):
            self.save(values)
        self.assertEqual(self.state.policy["default_block_services"], ["antigravity"])
        self.assertEqual(self.state.policy["enforcement_backend"], "notify_only")

    def test_zero_means_unlimited_and_every_changed_field_must_relax(self):
        current = {"cost_cap": 0, "token_cap": 500, "request_cap": 0, "currency": "USD", "enforcement_mode": "manual",
                   "enforcement_backend": "notify_only", "default_block_services": ["antigravity"],
                   "metered_surfaces": ["antigravity"], "exclude_included_quota": True, "cap_scope": "total",
                   "service_account_caps": "explicit_only", "period": "monthly"}
        risky = lambda **body: caps_policy.risky_fields(current, body)
        self.assertEqual(risky(cost_cap=100), ["cost_cap"])
        self.assertEqual(risky(token_cap=0), [])
        self.assertEqual(risky(token_cap=499), ["token_cap"])
        self.assertEqual(risky(token_cap=501), [])
        self.assertEqual(risky(token_cap=900, cost_cap=5), ["cost_cap"])
        self.assertEqual(risky(token_cap=900, currency="KRW"), ["currency"])
        self.assertEqual(risky(enforcement_mode="auto"), ["enforcement_mode"])
        self.assertEqual(risky(enforcement_backend="iam_deny"), ["enforcement_backend"])
        self.assertEqual(risky(metered_surfaces=["antigravity", "gemini_platform"]), ["metered_surfaces"])
        self.assertEqual(risky(exclude_included_quota=False), ["exclude_included_quota"])
        self.assertEqual(risky(service_account_caps="inherit"), ["service_account_caps"])
        self.assertEqual(risky(period="weekly"), ["period"])
        self.assertEqual(risky(period="monthly", token_cap=500), [])

    def test_a_project_hard_cap_that_would_trip_is_shown_and_must_be_confirmed(self):
        out = self.confirm({"deny_ge_app": True})
        self.state.preview_extra = {"would_block_projects": [{"project": "demo-project", "services": ["antigravity"],
                                                              "amount": 5, "currency": "USD", "current_spend": 9}]}
        self.refused("preview_stale", self.save, {"deny_ge_app": True}, out["token"])
        out = self.confirm({"deny_ge_app": True})
        self.assertEqual([p["project"] for p in out["blockProjects"]], ["demo-project"])
        self.save({"deny_ge_app": True}, out["token"])

    def test_all_three_services_can_be_selected_and_one_must_stay(self):
        out = self.confirm({"deny_antigravity": False, "deny_agent_platform": True})
        self.save({"deny_antigravity": False, "deny_agent_platform": True}, out["token"])
        self.assertEqual(self.state.policy["default_block_services"], ["gemini_platform"])
        self.assertEqual(self.state.policy["metered_surfaces"], ["gemini_platform"])
        self.refused("bad_request", self.save, {"deny_agent_platform": False, "deny_antigravity": False})
        self.assertEqual(self.state.policy["default_block_services"], ["gemini_platform"])

    def test_a_service_save_starts_from_the_caps_policy_not_from_older_settings(self):
        # gemini_enterprise was turned on elsewhere; switching Gemini Platform on must not drop it.
        self.state.policy.update(default_block_services=["antigravity", "gemini_enterprise"],
                                 metered_surfaces=["antigravity", "gemini_enterprise"])
        out = self.confirm({"deny_agent_platform": True})
        self.save({"deny_agent_platform": True}, out["token"])
        self.assertEqual(self.state.policy["default_block_services"],
                         ["antigravity", "gemini_enterprise", "gemini_platform"])

    def test_health_unreadable_fails_closed_for_risky_changes(self):
        self.state.fail(503, times=20, path_prefix="/v1/health")
        self.refused("unavailable", self.save, {"token_cap": 1000})
        self.assertEqual(self.policy_puts(), [])


# ---------------------------------------------------------------------------------------------------------------
# A6: the console protects the identity it really runs as
# ---------------------------------------------------------------------------------------------------------------

class SelfProtectionTest(V190Base):
    def ensure(self, **kwargs):
        ctx = self.ctx()
        return caps_identity.ensure_self_protected(ctx.app, **kwargs)

    def test_startup_registers_the_runtime_identity_once(self):
        self.assertEqual(self.ensure()["status"], "confirmed")
        self.assertIn(OWN_SA, self.state.protected)
        self.assertEqual(self.ensure()["status"], "confirmed")
        self.assertEqual(len(self.writes("PUT", "/v1/caps/protected-service-accounts")), 1)

    def test_only_the_identity_of_this_deployment_is_protected(self):
        self.ensure()
        self.assertNotIn(SAME_NAME_ELSEWHERE, self.state.protected)
        self.assertFalse(caps_identity.protection_of(self.ctx(), SAME_NAME_ELSEWHERE)["protected"])
        self.assertEqual(caps_identity.protection_of(self.ctx(), OWN_SA)["reason"], "console_runtime")

    def test_missing_scope_is_never_shown_as_protected(self):
        self.state.protected_scope_ok = False
        self.assertEqual(self.ensure()["status"], "forbidden")

    def test_an_unreachable_caps_api_is_reported_and_retried(self):
        self.state.fail(503, times=20)
        self.assertEqual(self.ensure()["status"], "unavailable")
        self.state.faults.clear()
        self.client = CapsClient(self.base, API_KEY, environ={}, sleep=lambda s: None)   # no failure memory
        self.assertEqual(self.ensure(fresh=True)["status"], "confirmed")

    def test_unknown_identity_and_old_api(self):
        with mock.patch.dict(os.environ, {"RUNTIME_SERVICE_ACCOUNT": ""}):
            self.assertEqual(self.ensure()["status"], "identity_unknown")
        self.state.capabilities = None
        self.assertEqual(self.ensure(fresh=True)["status"], "unsupported")

    def test_gemini_platform_cannot_be_turned_on_until_confirmed(self):
        self.state.protected_scope_ok = False
        out = self.preview({"deny_agent_platform": True})
        self.assertIn("self_protection_unconfirmed", [b["code"] for b in out["blockers"]])
        self.assertIsNone(out["token"])
        self.refused("self_protection_unconfirmed", self.save, {"deny_agent_platform": True})
        self.assertEqual(self.policy_puts(), [])
        self.state.protected_scope_ok = True
        out = self.preview({"deny_agent_platform": True})
        self.save({"deny_agent_platform": True}, out["token"])
        self.assertIn("gemini_platform", self.state.policy["default_block_services"])
        self.assertIn(OWN_SA, self.state.protected)

    def test_protection_removed_after_the_preview_is_restored_before_the_save(self):
        out = self.preview({"deny_agent_platform": True})
        self.state.protected.clear()
        self.save({"deny_agent_platform": True}, out["token"])
        self.assertIn(OWN_SA, self.state.protected)

    def test_other_risky_changes_need_it_too_while_gemini_platform_is_blocked(self):
        self.state.policy.update(default_block_services=["antigravity", "gemini_platform"], enforcement_mode="manual",
                                 metered_surfaces=["antigravity", "gemini_platform"])
        self.state.protected_scope_ok = False
        self.refused("self_protection_unconfirmed", self.save, {"enforcement_mode": "auto"})
        self.save({"deny_agent_platform": False})      # turning it off always works

    def test_cloud_run_trusts_the_metadata_server_over_the_environment(self):
        with mock.patch.object(caps_identity, "_metadata_email", return_value=OWN_SA):
            env = {"K_SERVICE": "ai-control-plane", "RUNTIME_SERVICE_ACCOUNT": SAME_NAME_ELSEWHERE}
            self.assertEqual(caps_identity.own_service_account(env), OWN_SA)
        with mock.patch.object(caps_identity, "_metadata_email", return_value=None):
            self.assertIsNone(caps_identity.own_service_account(env))


# ---------------------------------------------------------------------------------------------------------------
# A3 / A4 / A5: lists, drawer and actions
# ---------------------------------------------------------------------------------------------------------------

class ServiceAccountListsTest(V190Base):
    def setUp(self):
        super().setUp()
        services = ["antigravity", "gemini_platform"]
        self.state.policy.update(cost_cap=2.0, default_block_services=services, metered_surfaces=services)

    def test_status_lists_service_accounts_apart_from_people(self):
        out = caps_governance.status(self.ctx())
        self.assertNotIn(SA, [u["email"] for u in out["users"]])
        self.assertEqual(out["population"]["total"], len(out["users"]))
        row = next(r for r in out["serviceAccounts"] if r["email"] == SA)
        self.assertEqual((row["uid"], row["principalType"], row["protected"]), (uid_for(SA), "service_account", False))
        self.assertGreater(row["estimatedCost"], 2.0)
        self.assertEqual((row["overCap"], row["onLimit"]), (True, "notify"))    # the default cap only alerts
        self.assertEqual(row["state"], governance.EA)
        self.assertEqual(out["policy"]["meteredServices"], ["antigravity", "gemini_platform"])
        self.assertGreater(out["totals"]["serviceAccountCost"], 2.0)
        self.assertAlmostEqual(out["totals"]["estimatedCost"], sum(u["estimatedCost"] for u in out["users"]), places=4)

    def test_model_breakdown_covers_every_metered_service(self):
        self.state.atoms.append(fact(ALICE, "gemini_platform", "gemini-3.8-pro", "2026-11-18T05:00:00Z",
                                     input_tokens=1000))
        out = caps_governance.status(self.ctx())
        alice = next(u for u in out["users"] if u["email"] == ALICE)
        self.assertEqual({m["surface"] for m in alice["byModel"]}, {"antigravity", "agent_platform"})

    def test_users_page_keeps_people_metrics_free_of_service_accounts(self):
        out = self.users_page()
        self.assertEqual({u["email"] for u in out["users"]}, {ALICE, BOB})
        self.assertEqual(out["kpis"]["activeUsers"], 2)
        self.assertEqual(out["kpis"]["serviceAccounts"], 1)
        self.assertEqual([r["email"] for r in out["serviceAccounts"]], [SA])
        self.assertEqual(out["serviceAccounts"][0]["principalType"], "service_account")
        self.assertAlmostEqual(out["kpis"]["estimatedCost"], sum(u["estimatedCost"] for u in out["users"]), places=5)
        self.assertGreater(out["kpis"]["serviceAccountCost"], 0)
        self.assertEqual(out["noIdentity"]["requests"], 7)

    def test_overview_does_not_count_service_accounts_as_people(self):
        self.state.atoms.append(fact(SA, "antigravity", "gemini-3.8-flash", "2026-11-18T05:00:00Z", input_tokens=9))
        ctx = self.ctx()
        ctx.range = timeutil.parse_range({"start": "2026-11-01", "end": "2026-11-20"}, "UTC", 20)
        usage = overview.caps_usage.usage_object(ctx, ctx.range)
        self.assertEqual(overview.people_with_requests(usage), 2)

    def test_a_workforce_subject_that_looks_like_a_service_account_is_a_person(self):
        self.assertFalse(caps_governance.is_service_account(WORKFORCE_LOOKALIKE))
        self.assertFalse(security.is_service_account(WORKFORCE_LOOKALIKE))
        self.assertTrue(security.is_service_account(SA))

    def test_enforcement_result_reports_service_accounts_separately(self):
        self.state.rules[SA] = {"type": "limit", "cost_cap": 1.0, "on_limit": "block"}
        self.state.policy["enforcement_mode"] = "auto"
        out = caps_governance.enforce(self.ctx(body={"dryRun": False}))
        self.assertNotIn(uid_for(SA), out["plan"]["block"])
        self.assertEqual(out["serviceAccounts"]["suspended"], [SA])


class ServiceAccountActionsTest(V190Base):
    def setUp(self):
        super().setUp()
        self.state.protected[OWN_SA] = {"note": ""}

    def test_drawer_offers_caps_and_blocks_but_no_sign_in_action(self):
        iam = self.drawer(uid_for(SA), SA)["iam"]
        self.assertTrue(iam["serviceAccount"])
        self.assertFalse(iam["protected"])
        acts = iam["actions"]
        self.assertTrue(acts["setCap"] and acts["blockServices"])
        self.assertFalse(acts["blockAll"] or acts["unblockAll"] or acts["disallow"] or acts["unblockServices"])

    def test_set_raise_and_remove_a_cap(self):
        out = caps_governance.exception_save(self.ctx(body={"email": SA, "type": "limit", "costCap": 5}))
        self.assertEqual(self.state.rules[SA]["cost_cap"], 5)
        self.assertEqual(out["exception"]["uid"], uid_for(SA))
        caps_governance.exception_save(self.ctx(body={"email": SA, "type": "limit", "costCap": 50}))
        self.assertEqual((self.state.rules[SA]["cost_cap"], self.state.rules[SA]["on_limit"]), (50, "notify"))
        listed = caps_governance.status(self.ctx())["exceptions"]
        self.assertEqual([(e["email"], e["principalType"]) for e in listed], [(SA, "service_account")])
        caps_governance.exception_delete(self.ctx(body={"email": SA}))
        self.assertNotIn(SA, self.state.rules)

    def test_credit_and_license_budgets_do_not_apply(self):
        self.refused("bad_request", caps_governance.exception_save,
                     self.ctx(body={"email": SA, "type": "limit", "paidBudget": 5}))

    def test_every_field_of_a_fine_grained_cap_reaches_the_caps_api_and_comes_back(self):
        body = {"email": SA, "type": "limit", "costCap": 100, "onLimit": "review", "until": "2026-11-30T00:00:00Z",
                "meteredServices": ["gemini_platform"], "note": "batch",
                "serviceCaps": {"gemini_platform": {"costCap": 40, "onLimit": "notify"}},
                "projectCaps": {"demo-project": {"costCap": 10, "onLimit": "notify",
                                                 "serviceCaps": {"gemini_platform": {"requestCap": 9}}}}}
        caps_governance.exception_save(self.ctx(body=body))
        rule = self.state.rules[SA]
        self.assertEqual((rule["on_limit"], rule["metered_services"]), ("review", ["gemini_platform"]))
        self.assertEqual(rule["service_caps"], {"gemini_platform": {"cost_cap": 40.0, "on_limit": "notify"}})
        self.assertEqual(rule["project_caps"], {"demo-project": {
            "cost_cap": 10.0, "on_limit": "notify", "service_caps": {"gemini_platform": {"request_cap": 9}}}})
        self.assertEqual(rule["until"], "2026-11-30T00:00:00Z")
        # A later edit of the amount alone keeps everything it does not mention.
        caps_governance.exception_save(self.ctx(body={"email": SA, "type": "limit", "costCap": 60}))
        again = self.state.rules[SA]
        for name in ("on_limit", "metered_services", "service_caps", "project_caps"):
            self.assertEqual(again[name], rule[name], name)
        shown = self.drawer(uid_for(SA), SA)["iam"]["exception"]
        self.assertEqual((shown["onLimit"], shown["meteredServices"]), ("review", ["gemini_platform"]))
        self.assertEqual(shown["serviceCaps"]["gemini_platform"]["costCap"], 40.0)
        self.assertEqual(shown["projectCaps"]["demo-project"]["serviceCaps"]["gemini_platform"]["requestCap"], 9)

    def test_only_a_service_cap_is_enough_and_bad_values_are_refused(self):
        caps_governance.exception_save(self.ctx(body={
            "email": SA, "type": "limit", "serviceCaps": {"gemini_platform": {"tokenCap": 5}}}))
        self.assertEqual(self.state.rules[SA]["service_caps"], {"gemini_platform": {"token_cap": 5}})
        for bad in ({"onLimit": "stop"}, {"meteredServices": []}, {"meteredServices": ["compute"]},
                    {"serviceCaps": {"compute": {"costCap": 1}}}, {"until": "2020-01-01T00:00:00Z"},
                    {"until": "tomorrow"}):
            self.refused("bad_request", caps_governance.exception_save,
                         self.ctx(body=dict({"email": SA, "type": "limit", "costCap": 1}, **bad)))

    def test_blocking_needs_the_impact_confirmed(self):
        body = {"email": SA, "type": "limit", "scope": "permanent", "costCap": 10, "onLimit": "block"}
        err = self.refused("preview_required", caps_governance.exception_save, self.ctx(body=body))
        shown = err.details["preview"]
        self.assertEqual(shown["confirmation"]["service_accounts"][0]["email"], SA)
        self.assertNotIn(SA, self.state.rules)
        caps_governance.exception_save(self.ctx(body=dict(body, previewToken=shown["token"],
                                                          confirmServiceAccountImpact=True)))
        self.assertEqual(self.state.rules[SA]["on_limit"], "block")

    def test_block_is_only_the_caps_block(self):
        self.refused("service_account_confirmation_required", users.access_action,
                     self.ctx(body={"uid": uid_for(SA), "email": SA, "action": "block_all"}))
        self.assertNotIn(SA, self.state.blocks)
        ctx = self.ctx(body={"uid": uid_for(SA), "email": SA, "action": "block_all",
                             "confirmServiceAccountImpact": True})
        with mock.patch.object(ctx.app.settings, "mutate_auth") as mutate:
            out = users.access_action(ctx)
        mutate.assert_not_called()                                # no dashboard session or sign-in list is touched
        self.assertFalse(out["dashboardBlocked"])
        self.assertEqual(self.state.blocks[SA]["services"], ["antigravity", "gemini_platform", "gemini_enterprise"])
        self.assertFalse(self.last_audit("block_all")["dashboardBlocked"])
        iam = self.drawer(uid_for(SA), SA)["iam"]
        self.assertTrue(iam["actions"]["unblockServices"])
        self.assertFalse(iam["actions"]["blockServices"])
        ctx = self.ctx(body={"uid": uid_for(SA), "email": SA, "action": "unblock_all"})
        with mock.patch.object(ctx.app.settings, "mutate_auth") as mutate:
            users.access_action(ctx)
        mutate.assert_not_called()
        self.assertNotIn(SA, self.state.blocks)

    def test_block_can_name_one_service(self):
        users.access_action(self.ctx(body={"email": SA, "action": "block_all", "services": ["gemini_platform"],
                                           "confirmServiceAccountImpact": True}))
        self.assertEqual(self.state.blocks[SA]["services"], ["gemini_platform"])
        self.refused("bad_request", users.access_action,
                     self.ctx(body={"email": SA, "action": "block_all", "services": ["compute"]}))

    def test_a_person_still_loses_the_dashboard_sign_in(self):
        ctx = self.ctx(body={"uid": uid_for(ALICE), "email": ALICE, "action": "block_all"})
        users.access_action(ctx)
        self.assertIn(ALICE, ctx.app.settings.blocked_accounts())

    def test_an_older_cap_that_waits_for_a_confirmation_is_marked(self):
        self.state.rules[SA] = {"email": SA, "type": "limit", "cost_cap": 1, "on_limit": "notify", "until": None,
                                "note": "", "confirmation_pending": True, "effective_projects": ["team-b-project"]}
        self.assertTrue(self.drawer(uid_for(SA), SA)["iam"]["confirmationPending"])
        self.assertEqual(self.drawer(uid_for(SA), SA)["iam"]["heldProjects"], ["team-b-project"])
        self.state.rules[SA].pop("confirmation_pending")
        self.client.invalidate()
        self.assertFalse(self.drawer(uid_for(SA), SA)["iam"]["confirmationPending"])

    def test_a_removal_carries_the_confirmation_and_an_unblock_asks_nothing(self):
        self.state.rules[SA] = {"email": SA, "type": "allow", "until": None, "note": ""}
        caps_governance.exception_delete(self.ctx(body={"email": SA, "confirmServiceAccountImpact": True}))
        self.assertEqual(self.writes("DELETE", "/v1/caps/users/" + SA)[-1][2], {"confirm_service_account_impact": True})
        self.state.blocks[SA] = {"services": ["antigravity"], "until": None, "reason": "", "source": "manual"}
        out = users.access_action(self.ctx(body={"uid": uid_for(SA), "email": SA, "action": "unblock_all"}))
        self.assertNotIn(SA, self.state.blocks)
        self.assertEqual((out["capOnHold"], out["groupBlocks"]), (False, []))
        answer = {"rules_waiting_for_confirmation": [SA], "remaining_group_blocks": ["eng"]}
        with mock.patch.object(caps_governance.Forwarder, "call", return_value=answer):
            out = users.access_action(self.ctx(body={"uid": uid_for(SA), "email": SA, "action": "unblock_all"}))
        self.assertEqual((out["capOnHold"], out["groupBlocks"]), (True, ["eng"]))

    def test_a_suspended_service_account_can_be_restored(self):
        self.state.rules[SA] = {"type": "limit", "cost_cap": 1.0}
        self.state.suspensions[SA] = {"until": "2026-12-01T00:00:00Z"}
        caps_governance.user_action(self.ctx(body={"uid": uid_for(SA), "email": SA, "action": "allow"}))
        self.assertNotIn(SA, self.state.suspensions)

    def test_controls_are_off_when_the_api_does_not_treat_service_accounts_as_subjects(self):
        self.state.service_account_subjects = False
        iam = self.drawer(uid_for(SA), SA)["iam"]
        self.assertFalse(any(iam["actions"].values()))
        self.assertEqual(iam["serviceAccountNote"], "subjects_off")
        self.refused("conflict", caps_governance.exception_save,
                     self.ctx(body={"email": SA, "type": "limit", "costCap": 5}))


class ProtectedIdentityTest(V190Base):
    def setUp(self):
        super().setUp()
        self.state.protected[OWN_SA] = {"note": ""}
        for email in (OWN_SA, API_SA, AGENT):
            self.state.atoms.append(fact(email, "gemini_platform", "gemini-3.8-flash", "2026-11-17T05:00:00Z",
                                         input_tokens=1_000_000))

    def attempts(self, email):
        body = lambda **kw: self.ctx(body=dict(kw, email=email))
        return [(caps_governance.exception_save, body(type="limit", costCap=1)),
                (caps_governance.exception_save, body(type="block", confirmUnknown=True)),
                (caps_governance.exception_save, body(type="allow")),
                (users.access_action, body(action="block_all")),
                (caps_governance.user_action, body(uid=uid_for(email), action="disallow"))]

    def test_every_direct_write_is_refused_before_it_reaches_the_caps_api(self):
        for email in (OWN_SA, API_SA, AGENT):
            for fn, ctx in self.attempts(email):
                self.refused("protected_principal", fn, ctx)
        self.assertEqual([w for w in self.state.writes if w[0] in ("PUT", "POST")], [])

    def test_bulk_never_blocks_a_service_account_and_caps_only_alert(self):
        out = caps_groups.bulk_user_action(self.ctx(body={"action": "block", "emails": [OWN_SA, SA, BOB]}))
        self.assertEqual({r["email"]: r["status"] for r in out["results"]},
                         {OWN_SA: "skipped", SA: "skipped", BOB: "applied"})
        self.assertEqual(set(self.state.blocks), {BOB})
        out = caps_groups.bulk_user_action(self.ctx(body={"action": "limit", "emails": [OWN_SA, SA], "costCap": 3}))
        self.assertEqual({r["email"]: r["status"] for r in out["results"]}, {OWN_SA: "skipped", SA: "applied"})
        self.assertEqual(self.state.rules[SA]["on_limit"], "notify")
        self.assertNotIn(OWN_SA, self.state.rules)

    def test_drawer_shows_the_reason_and_no_buttons(self):
        for email, reason in ((OWN_SA, "console_runtime"), (API_SA, "caps_control_plane"),
                              (AGENT, "google_managed_service_agent")):
            iam = self.drawer(uid_for(email), email)["iam"]
            self.assertEqual((iam["protected"], iam["protectedReason"]), (True, reason))
            self.assertFalse(any(iam["actions"].values()), iam["actions"])

    def test_a_409_of_the_caps_api_keeps_its_reason(self):
        with mock.patch.object(caps_identity, "protection_of", return_value={"protected": False, "reason": None}):
            self.refused("protected_principal", caps_governance.exception_save,
                         self.ctx(body={"email": AGENT, "type": "limit", "costCap": 1}))

    def test_project_rows_carry_the_lock_even_when_the_policy_does_not_count_the_service(self):
        project = next(p for p in caps_control.project_caps(self.ctx())["projects"] if p["projectId"] == "demo-project")
        rows = {u["email"]: u for u in project["users"]}
        self.assertEqual((rows[OWN_SA]["protected"], rows[OWN_SA]["protectedReason"]), (True, "console_runtime"))
        self.assertTrue(rows[API_SA]["protected"])
        self.assertNotIn("protected", rows[ALICE])

    def test_the_same_account_name_in_another_project_can_be_capped(self):
        caps_governance.exception_save(self.ctx(body={"email": SAME_NAME_ELSEWHERE, "type": "limit", "costCap": 1}))
        self.assertIn(SAME_NAME_ELSEWHERE, self.state.rules)

    def test_an_old_rule_or_block_of_a_protected_account_can_be_removed(self):
        self.state.rules[OWN_SA] = {"type": "limit", "cost_cap": 1.0}
        caps_governance.exception_delete(self.ctx(body={"email": OWN_SA}))
        self.assertNotIn(OWN_SA, self.state.rules)
        self.state.blocks[OWN_SA] = {"services": ["antigravity"], "until": None, "reason": "", "source": "manual"}
        users.access_action(self.ctx(body={"email": OWN_SA, "action": "unblock_all"}))
        self.assertNotIn(OWN_SA, self.state.blocks)


# ---------------------------------------------------------------------------------------------------------------
# A8: a Caps API 1.8.x
# ---------------------------------------------------------------------------------------------------------------

class GroupAndProjectCapsTest(V190Base):
    def setUp(self):
        super().setUp()
        self.state.groups["eng"] = {"id": "eng", "name": "Engineering", "priority": 10, "members": [ALICE, SA],
                                    "excluded": [], "google_group": None, "synced_members": []}

    def test_group_rule_keeps_the_fields_an_edit_does_not_show(self):
        caps_groups.save_group_cap(self.ctx(body={"id": "eng", "capRule": {
            "type": "limit", "costCap": 10, "onLimit": "review", "serviceAccountAction": "skip",
            "meteredServices": ["gemini_platform"], "serviceCaps": {"gemini_platform": {"costCap": 3}}}}))
        caps_groups.save_group_cap(self.ctx(body={"id": "eng", "capRule": {"type": "limit", "costCap": 20}}))
        rule = self.state.group_caps["eng"]
        self.assertEqual((rule["cost_cap"], rule["on_limit"], rule["service_account_action"]), (20.0, "review", "skip"))
        self.assertEqual(rule["metered_services"], ["gemini_platform"])
        self.assertEqual(rule["service_caps"], {"gemini_platform": {"cost_cap": 3.0}})

    def test_a_group_unblock_names_who_is_still_blocked(self):
        still = caps_groups._still_blocked({"members_still_blocked": [ALICE, {"email": SA, "source": "user"}, None, {}]})
        self.assertEqual([(r["email"], r["principalType"], r["source"]) for r in still],
                         [(ALICE, "user", None), (SA, "service_account", "user")])
        self.assertEqual(still[0]["uid"], uid_for(ALICE))
        self.assertEqual(caps_groups._still_blocked({"members_still_blocked": [], "still_blocked_details": [
            {"email": ALICE, "when": "next_run", "source": "default_limit"}]})[0]["when"], "next_run")
        self.assertEqual(caps_groups._still_blocked(None), [])

    def test_group_block_names_what_happens_to_service_accounts(self):
        caps_groups.group_action(self.ctx(body={"id": "eng", "action": "block", "serviceAccountAction": "notify"}))
        self.assertEqual(self.writes("POST", "/v1/groups/eng/block")[-1][2]["service_account_action"], "notify")

    def test_a_project_hard_cap_needs_a_choice_for_service_accounts(self):
        body = {"projectId": "demo-project", "amount": 10}
        self.refused("bad_request", caps_control.save_project_cap, self.ctx(body=body))
        self.assertEqual(self.state.project_caps, {})
        caps_control.save_project_cap(self.ctx(body=dict(body, serviceAccounts="exempt")))
        self.assertEqual(self.state.project_caps["demo-project"]["service_accounts"], "exempt")
        self.state.exempt_identities["demo-project"] = [{"email": SA, "reason": "service_accounts_exempt",
                                                         "current_spend": 5.5, "currency": "USD"}]
        self.client.invalidate()
        out = caps_control.project_caps(self.ctx())
        project = next(p for p in out["projects"] if p["projectId"] == "demo-project")
        self.assertTrue(out["accountChoice"])
        self.assertEqual(project["serviceAccounts"], "exempt")
        self.assertEqual([(e["uid"], e["spent"]) for e in project["exemptIdentities"]], [(uid_for(SA), 5.5)])


class LegacyCapsApiTest(V190Base):
    CAPS_STATE = {}

    def test_nothing_new_is_offered_and_nothing_fails(self):
        ctx = self.ctx()
        out = caps_governance.status(ctx)
        self.assertEqual(out["features"], {"serviceAccountCaps": False, "policyPreview": False,
                                           "protectedServiceAccounts": False, "ruleActions": False,
                                           "batchPredictionBlock": False,
                                           "serviceAccountSubjects": None})
        self.assertIsNone(out["policy"]["serviceAccountCaps"])
        self.assertEqual([w for w in ctx.warnings if w["code"] != "partial_data"], [])
        iam = self.drawer(uid_for(SA), SA)["iam"]
        self.assertFalse(any(iam["actions"].values()))
        self.assertEqual(iam["serviceAccountNote"], "upgrade")
        self.assertEqual([p for _m, p, _q in self.state.calls if "protected" in p or "preview" in p], [])

    def test_policy_saves_work_as_before_without_a_preview(self):
        self.assertFalse(self.preview({"token_cap": 1000})["required"])
        self.save({"token_cap": 1000, "enforcement_mode": "auto"})
        self.assertEqual(self.policy_puts()[-1][2], {"token_cap": 1000, "enforcement_mode": "auto"})
        self.save({"deny_ge_app": True})
        self.assertIn("gemini_enterprise", self.state.policy["default_block_services"])

    def test_gemini_platform_cannot_be_newly_turned_on(self):
        out = self.preview({"deny_agent_platform": True})
        self.assertEqual([b["code"] for b in out["blockers"]], ["caps_upgrade_required"])
        self.refused("caps_upgrade_required", self.save, {"deny_agent_platform": True})

    def test_gemini_platform_that_is_already_on_stays_and_can_be_turned_off(self):
        both = ["antigravity", "gemini_platform"]
        self.state.policy.update(default_block_services=both, metered_surfaces=both)
        self.save({"token_cap": 5})
        self.assertEqual(self.state.policy["default_block_services"], both)
        self.save({"deny_agent_platform": False})
        self.assertEqual(self.state.policy["default_block_services"], ["antigravity"])

    def test_the_new_policy_field_is_never_sent(self):
        self.refused("caps_upgrade_required", self.save, {"service_account_caps": "explicit_only"})
        self.assertEqual(self.policy_puts(), [])

    def test_service_account_rules_are_refused_with_the_upgrade_reason(self):
        self.refused("caps_upgrade_required", caps_governance.exception_save,
                     self.ctx(body={"email": SA, "type": "limit", "costCap": 5}))

    def test_fields_the_old_api_would_ignore_are_refused_not_dropped(self):
        self.refused("caps_upgrade_required", caps_governance.exception_save,
                     self.ctx(body={"email": ALICE, "type": "limit", "costCap": 5, "onLimit": "notify"}))
        self.refused("caps_upgrade_required", caps_control.save_project_cap,
                     self.ctx(body={"projectId": "demo-project", "amount": 5, "serviceAccounts": "exempt"}))
        caps_control.save_project_cap(self.ctx(body={"projectId": "demo-project", "amount": 5}))
        self.assertNotIn("service_accounts", self.state.writes[-1][2])


class SettingsShapeTest(unittest.TestCase):
    def test_policy_body_defaults_are_unchanged(self):
        ag = support.make_settings()["governance"]["antigravity"]
        body = caps_governance.policy_body(copy.deepcopy(ag), "UTC")
        self.assertEqual(body["default_block_services"], ["antigravity"])
        self.assertNotIn("service_account_caps", body)


# ---------------------------------------------------------------------------------------------------------------
# Rule changes: the server shows who a cap would suspend before it is saved
# ---------------------------------------------------------------------------------------------------------------

class RuleImpactTest(V190Base):
    """ALICE has usage in the fixture, so a tiny token cap puts her over it. The policy is set to automatic."""

    def setUp(self):
        super().setUp()
        self.state.policy["enforcement_mode"] = "auto"
        self.state.groups["eng"] = {"id": "eng", "name": "Engineering", "priority": 10, "members": [ALICE],
                                    "excluded": [], "google_group": None, "synced_members": []}

    def cap(self, email=ALICE, token=None, **extra):
        body = dict({"email": email, "type": "limit", "scope": "permanent", "tokenCap": 1}, **extra)
        if token:
            body["previewToken"] = token
        return caps_governance.exception_save(self.ctx(body=body))

    def test_a_cap_that_suspends_someone_is_refused_with_the_impact(self):
        err = self.refused("preview_required", self.cap)
        shown = err.details["preview"]
        self.assertEqual([r["email"] for r in shown["wouldSuspend"]], [ALICE])
        self.assertTrue(shown["token"])
        self.assertNotIn(ALICE, self.state.rules)
        self.cap(token=shown["token"])
        self.assertEqual(self.state.rules[ALICE]["token_cap"], 1)

    def test_a_cap_that_affects_nobody_is_saved_at_once(self):
        self.cap(tokenCap=10 ** 11)
        self.assertEqual(self.state.rules[ALICE]["token_cap"], 10 ** 11)

    def test_an_alert_only_cap_and_a_higher_cap_need_no_answer_from_the_caps_api(self):
        self.state.preview_reasons = ["telemetry_stale"]
        self.cap(onLimit="notify")
        self.assertEqual(self.state.rules[ALICE]["on_limit"], "notify")
        self.state.rules[ALICE] = {"email": ALICE, "type": "limit", "token_cap": 5, "until": None, "note": ""}
        self.cap(tokenCap=6)
        self.assertEqual(self.state.rules[ALICE]["token_cap"], 6)
        self.assertEqual(self.writes("POST", "/v1/caps/policy/preview"), [])

    def test_a_block_action_in_manual_mode_is_shown_too(self):
        self.state.policy["enforcement_mode"] = "manual"
        err = self.refused("preview_required", self.cap, onLimit="block")
        self.assertEqual([r["email"] for r in err.details["preview"]["wouldSuspend"]], [ALICE])

    def test_an_unreadable_health_answer_never_saves_a_tighter_rule_unasked(self):
        self.state.fail(503, times=20, path_prefix="/v1/health")
        self.refused("unavailable", self.cap)
        self.assertNotIn(ALICE, self.state.rules)
        self.refused("unavailable", self.cap, onLimit="notify")   # an older API would ignore the field
        caps_governance.exception_save(self.ctx(body={"email": ALICE, "type": "allow"}))   # nothing to ask
        self.assertEqual(self.state.rules[ALICE]["type"], "allow")

    def test_the_token_is_bound_to_the_rule_and_to_who_was_shown(self):
        token = self.refused("preview_required", self.cap).details["preview"]["token"]
        self.refused("preview_stale", self.cap, token=token, tokenCap=2)
        self.refused("preview_stale", self.cap, token="nonsense")
        self.assertNotIn(ALICE, self.state.rules)

    def test_people_over_another_cap_are_not_the_impact_of_this_rule(self):
        self.state.policy["token_cap"] = 1   # everyone with usage is over the default cap already
        self.state.atoms.append(fact("busy@example.com", "antigravity", "gemini-3.8-flash", "2026-11-17T05:00:00Z",
                                     requests=1, input_tokens=100, output_tokens=0))
        self.cap(email="busy@example.com", tokenCap=10 ** 11)
        self.assertIn("busy@example.com", self.state.rules)

    def test_unknown_impact_can_be_accepted_for_one_person_but_not_for_a_group(self):
        self.state.preview_reasons = ["telemetry_stale"]
        err = self.refused("preview_required", self.cap)
        self.assertFalse(err.details["preview"]["determinate"])
        self.cap(token=err.details["preview"]["token"])
        self.assertIn(ALICE, self.state.rules)
        err = self.refused("preview_indeterminate", self.group_cap)
        self.assertIsNone(err.details["preview"]["token"])
        self.assertNotIn("eng", self.state.group_caps)

    def test_without_any_usage_a_group_cap_can_be_confirmed(self):
        self.state.preview_reasons = ["telemetry_empty"]
        token = self.refused("preview_required", self.group_cap).details["preview"]["token"]
        self.group_cap(token=token)
        self.assertIn("eng", self.state.group_caps)
        # When the rule can block service accounts on an empty period, the preview returns a token WITH mandatory
        # service-account confirmation so the UI can show the typed BLOCK dialog instead of deadlocking, while
        # rejecting saves that omit confirmServiceAccountImpact=True.
        g_err = self.refused("preview_required", self.group_cap, serviceAccountAction="block")
        g_prev = g_err.details["preview"]
        self.assertTrue(g_prev["token"])
        self.assertTrue((g_prev.get("confirmation") or {}).get("applies_to_future_service_accounts"))
        self.refused("preview_stale", self.group_cap, token=g_prev["token"], serviceAccountAction="block")
        self.group_cap(token=g_prev["token"], confirm_sa=True, serviceAccountAction="block")
        self.assertEqual(self.state.group_caps["eng"]["service_account_action"], "block")

        p_err = self.refused("preview_required", self.project_cap, services=["antigravity"])
        p_prev = p_err.details["preview"]
        self.assertTrue(p_prev["token"])
        self.assertTrue((p_prev.get("confirmation") or {}).get("applies_to_future_service_accounts"))
        self.refused("preview_stale", self.project_cap, token=p_prev["token"], services=["antigravity"])
        self.refused("preview_required", self.project_cap, services=["antigravity"], serviceAccounts="exempt")

    def group_cap(self, token=None, update=True, gid="eng", confirm_sa=False, **rule):
        body = {"id": gid, "name": "Engineering", "update": update, "capRule": dict({"type": "limit", "tokenCap": 1}, **rule)}
        if not update:
            body["members"] = [ALICE]
        if token:
            body["previewToken"] = token
        if confirm_sa:
            body["confirmServiceAccountImpact"] = True
        return caps_groups.save_group(self.ctx(body=body))

    def test_a_group_cap_shows_its_members_and_nothing_is_saved_before(self):
        err = self.refused("preview_required", self.group_cap)
        self.assertEqual([r["email"] for r in err.details["preview"]["wouldSuspend"]], [ALICE])
        self.assertEqual(self.writes("PATCH", "/v1/groups/eng"), [])
        self.assertNotIn("eng", self.state.group_caps)
        self.group_cap(token=err.details["preview"]["token"])
        self.assertEqual(self.state.group_caps["eng"]["token_cap"], 1)

    def test_a_new_group_is_saved_without_its_cap_until_the_impact_is_confirmed(self):
        out = self.group_cap(update=False, gid="new-team")
        self.assertIn("new-team", self.state.groups)
        self.assertNotIn("new-team", self.state.group_caps)
        self.assertEqual(out["rulePending"]["code"], "preview_required")
        self.group_cap(gid="new-team", token=out["rulePending"]["preview"]["token"])
        self.assertIn("new-team", self.state.group_caps)

    def test_removing_a_rule_that_protects_someone_is_shown(self):
        self.state.policy["token_cap"] = 1
        self.state.rules[ALICE] = {"email": ALICE, "type": "allow", "until": None, "note": ""}
        body = {"email": ALICE}
        err = self.refused("preview_required", caps_governance.exception_delete, self.ctx(body=body))
        self.assertIn(ALICE, self.state.rules)
        caps_governance.exception_delete(self.ctx(body=dict(body, previewToken=err.details["preview"]["token"])))
        self.assertNotIn(ALICE, self.state.rules)

    def project_cap(self, token=None, **extra):
        body = dict({"projectId": "demo-project", "amount": 0.0001, "currency": "USD", "action": "hard_cap",
                     "serviceAccounts": "block"}, **extra)
        if token:
            body["previewToken"] = token
        return caps_control.save_project_cap(self.ctx(body=body))

    def test_a_project_hard_cap_that_stops_the_project_now_is_shown(self):
        err = self.refused("preview_required", self.project_cap)
        self.assertEqual([p["project"] for p in err.details["preview"]["blockProjects"]], ["demo-project"])
        self.assertEqual(self.writes("PUT", "/v1/caps/projects/demo-project"), [])
        self.project_cap(token=err.details["preview"]["token"])
        self.assertIn("demo-project", self.state.project_caps)

    def test_a_project_hard_cap_asks_when_service_accounts_are_not_tracked(self):
        self.state.service_account_subjects = False
        err = self.refused("service_account_confirmation_required", self.project_cap, amount=10 ** 6)
        self.assertEqual((err.details["service_accounts"], err.details["telemetry"]), ([], "unknown"))
        self.assertNotIn("demo-project", self.state.project_caps)
        self.assertFalse(caps_control.project_caps(self.ctx())["accountsTracked"])
        self.project_cap(amount=10 ** 6, serviceAccounts="exempt")
        self.refused("service_account_confirmation_required", self.project_cap, amount=10 ** 6)
        self.project_cap(amount=10 ** 6, confirmServiceAccountImpact=True)
        self.project_cap(amount=2 * 10 ** 6)   # it stops them already

    def test_a_wider_cap_of_a_stopped_project_needs_a_new_confirmation(self):
        row = {"project": "demo-project", "services": ["antigravity"], "caused_by_change": True, "already_enforced": True}
        self.state.preview_extra = {"would_block_projects": [dict(row, added_services=["gemini_platform"])]}
        shown = self.refused("preview_required", self.project_cap).details["preview"]
        self.assertEqual((shown["blockProjects"][0]["enforced"], shown["blockProjects"][0]["addedServices"]),
                         (True, ["gemini_platform"]))
        self.state.preview_extra = {"would_block_projects": [dict(row, added_services=["gemini_platform"],
                                                                  stops_service_accounts=True)]}
        self.refused("preview_stale", self.project_cap, token=shown["token"])

    def test_a_project_hard_cap_waits_for_the_protection_of_the_console(self):
        self.state.protected_scope_ok = False
        self.refused("self_protection_unconfirmed", self.project_cap, amount=10 ** 6)
        self.project_cap(amount=10 ** 6, services=["antigravity"])
        self.project_cap(amount=10 ** 6, action="notify")

    def test_a_budget_never_creates_a_hard_cap_that_stops_service_accounts_unasked(self):
        def guard(record, **body):
            caps_budgets._guard_hard_cap(self.ctx(), "demo-project", record, dict({"action": "hard_cap"}, **body))
        services = ["antigravity"]
        self.refused("conflict", guard, {}, monthly_usd=10 ** 6)
        self.refused("conflict", guard, {"action": "notify", "service_accounts": "block"}, monthly_usd=10 ** 6)
        stored = {"action": "hard_cap", "amount": 10 ** 6, "currency": "USD", "services": services,
                  "service_accounts": "exempt"}
        guard(stored, monthly_usd=10 ** 6 + 1, services=services, service_accounts="exempt")   # only raises it
        guard(stored, monthly_usd=10 ** 5, services=services, service_accounts="exempt")       # lower, nobody stopped
        self.refused("conflict", guard, stored, monthly_usd=0.0001, services=services, service_accounts="exempt")
        self.state.capabilities = None
        guard({}, monthly_usd=10 ** 6)   # an older Caps API: as before

    def test_the_service_account_confirmation_is_part_of_the_same_answer(self):
        err = self.refused("preview_required", self.cap, email=SA, onLimit="block", tokenCap=10 ** 11)
        shown = err.details["preview"]
        self.assertEqual(shown["confirmation"]["service_accounts"][0]["email"], SA)
        self.refused("preview_stale", self.cap, email=SA, onLimit="block", tokenCap=10 ** 11, token=shown["token"])
        self.cap(email=SA, onLimit="block", tokenCap=10 ** 11, token=shown["token"], confirmServiceAccountImpact=True)
        self.assertEqual(self.state.rules[SA]["on_limit"], "block")

    def test_a_bulk_cap_leaves_out_who_is_already_over_it(self):
        out = caps_groups.bulk_user_action(self.ctx(body={"action": "limit", "emails": [ALICE, "new@example.com"],
                                                          "tokenCap": 1}))
        status = {r["email"]: r["status"] for r in out["results"]}
        self.assertEqual(status, {ALICE: "skipped", "new@example.com": "applied"})
        self.assertNotIn(ALICE, self.state.rules)

    def test_a_follow_mode_action_is_not_written_back_as_a_choice(self):
        self.state.rules[ALICE] = {"email": ALICE, "type": "limit", "token_cap": 10 ** 11, "until": None, "note": "",
                                   "on_limit": "block", "on_limit_source": "enforcement_mode"}
        entry = {"token_cap": 10 ** 11, "on_limit": "block", "on_limit_source": "enforcement_mode"}
        self.state.rules[ALICE].update(service_caps={"antigravity": dict(entry)}, project_caps={
            "demo-project": dict(entry, service_caps={"antigravity": dict(entry)})})
        self.cap(tokenCap=10 ** 11 + 1)
        self.assertNotIn("on_limit", self.state.rules[ALICE])
        self.assertNotIn("on_limit", repr(self.state.rules[ALICE]))
        self.assertEqual(self.state.rules[ALICE]["service_caps"]["antigravity"]["token_cap"], 10 ** 11)

    def test_a_removed_amount_is_not_a_raise(self):
        raises = caps_rules.only_raises
        self.assertFalse(raises({"type": "limit", "cost_cap": 100, "token_cap": 5}, {"type": "limit", "token_cap": 5}))
        self.assertFalse(raises({"type": "limit", "cost_cap": 0}, {"type": "limit"}))
        self.assertFalse(raises({"type": "limit"}, {"type": "limit", "cost_cap": 5}))
        self.assertFalse(raises({"type": "limit", "cost_cap": 0}, {"type": "limit", "cost_cap": 5}))
        self.assertTrue(raises({"type": "limit", "cost_cap": 100}, {"type": "limit", "cost_cap": 0}))
        self.assertTrue(raises({"type": "limit", "cost_cap": 100}, {"type": "limit", "cost_cap": 101}))

    def test_removing_rules_in_bulk_keeps_the_ones_that_protect_someone(self):
        self.state.policy["token_cap"] = 1
        for email in (ALICE, "idle@example.com"):
            self.state.rules[email] = {"email": email, "type": "allow", "until": None, "note": ""}
        out = caps_groups.bulk_user_action(self.ctx(body={"action": "clear_rule", "emails": [ALICE, "idle@example.com"]}))
        self.assertEqual({r["email"]: r["status"] for r in out["results"]},
                         {ALICE: "skipped", "idle@example.com": "applied"})
        self.assertIn(ALICE, self.state.rules)
        # A group cap above the usage applies instead of the default: the rule can go.
        self.state.group_caps["eng"] = {"type": "limit", "token_cap": 10 ** 11, "pool": "per_member"}
        self.client.invalidate()
        out = caps_groups.bulk_user_action(self.ctx(body={"action": "clear_rule", "emails": [ALICE]}))
        self.assertEqual(out["results"][0]["status"], "applied")

    def test_removing_many_rules_never_asks_per_person(self):
        emails = ["person%d@example.com" % i for i in range(30)]
        for email in emails:
            self.state.rules[email] = {"email": email, "type": "limit", "token_cap": 10 ** 9, "until": None, "note": ""}
            self.state.atoms.append(fact(email, "antigravity", "gemini-3.8-flash", "2026-11-17T05:00:00Z", requests=1,
                                         input_tokens=10, output_tokens=0))
        out = caps_groups.bulk_user_action(self.ctx(body={"action": "clear_rule", "emails": emails}))
        self.assertEqual({r["status"] for r in out["results"]}, {"applied"})
        self.assertEqual(self.writes("POST", "/v1/caps/policy/preview"), [])

    def test_a_save_without_an_answer_is_not_called_failed(self):
        late = CapsApiError(0, "caps_api_timeout", "The Caps API timed out.")
        with mock.patch.object(caps_governance.Forwarder, "call", side_effect=late):
            err = self.refused("unavailable", self.cap, tokenCap=10 ** 11)
        self.assertIn("not known whether the change was saved", err.message)
        self.assertTrue(err.details["resultUnknown"])
        with mock.patch.object(caps_policy, "_ask", side_effect=late):   # a preview stores nothing
            self.assertIn("was not applied", self.refused("unavailable", self.cap).message)

    def test_a_rate_limit_is_named_as_one(self):
        self.state.fail(429, times=20, retry_after=37, path_prefix="/v1/caps/policy/preview")
        self.assertIn("too many requests, so nothing was saved. Try again in 37 seconds.",
                      self.refused("unavailable", self.cap).message)

    def test_deleting_a_group_that_raises_a_cap_is_shown(self):
        self.state.policy["token_cap"] = 1
        self.state.group_caps["eng"] = {"type": "limit", "token_cap": 10 ** 11, "pool": "per_member"}
        err = self.refused("preview_required", caps_groups.delete_group, self.ctx(body={"id": "eng"}))
        self.assertEqual([r["email"] for r in err.details["preview"]["wouldSuspend"]], [ALICE])
        self.assertIn("eng", self.state.groups)
        caps_groups.delete_group(self.ctx(body={"id": "eng", "previewToken": err.details["preview"]["token"]}))
        self.assertNotIn("eng", self.state.groups)


class Contract190Test(V190Base):
    """What the control plane sends and what the fake answers both fit the OpenAPI document of the Caps API 1.9.0."""

    def test_every_new_write_and_answer_is_declared(self):
        self.save({"deny_agent_platform": True, "service_account_caps": "explicit_only"},
                  self.preview({"deny_agent_platform": True, "service_account_caps": "explicit_only"})["token"])
        body = {"email": SA, "type": "limit", "scope": "permanent", "costCap": 5, "onLimit": "notify",
                "meteredServices": ["gemini_platform"], "serviceCaps": {"gemini_platform": {"costCap": 1}},
                "projectCaps": {"demo-project": {"costCap": 2, "onLimit": "review"}}}
        caps_governance.exception_save(self.ctx(body=body))
        caps_groups.save_group(self.ctx(body={"name": "Team", "id": "team", "members": [SA], "update": False, "capRule": {
            "type": "limit", "costCap": 10 ** 6, "serviceAccountAction": "notify"}}))
        caps_control.save_project_cap(self.ctx(body={"projectId": "demo-project", "amount": 10 ** 6, "currency": "USD",
                                                     "action": "hard_cap", "serviceAccounts": "exempt"}))
        spec = contract.load_spec()
        ops = contract.operations(spec)
        checked = set()
        for method, path, sent in self.state.writes:
            hit = contract.match(ops, method, path)
            self.assertIsNotNone(hit, "%s %s" % (method, path))
            props = contract.body_properties(spec, *hit)
            if props is not None and isinstance(sent, dict):
                self.assertEqual(set(sent) - props - contract.KNOWN_UNDECLARED.get(hit, set()), set(), hit)
                checked.add(hit[1])
        self.assertLessEqual({"/v1/caps/policy", "/v1/caps/users/{email}", "/v1/caps/groups/{group_id}",
                              "/v1/caps/projects/{project_id}"}, checked)
        policy_fields = set(spec["components"]["schemas"]["CapPolicyUpdate"]["properties"])
        previews = [sent for _m, path, sent in self.state.writes if path == "/v1/caps/policy/preview"]
        self.assertTrue([p for p in previews if "change" in p] and [p for p in previews if "change" not in p])
        for sent in previews:
            self.assertEqual(set(sent) - policy_fields - {"change"}, set())
            self.assertLessEqual(set(sent.get("change") or ()), {"target", "id", "method", "body"})
        schemas = spec["components"]["schemas"]
        answer = self.state.preview({"token_cap": 1})
        self.assertEqual(set(answer) - set(schemas["PolicyPreview"]["properties"]) - {"already_over"}, set())
        for row in answer["would_suspend"]:
            self.assertEqual(set(row) - set(schemas["PreviewRow"]["properties"]), set())
        self.assertTrue(answer["would_suspend"] or answer["review"] is not None)


class BatchPredictionTest(V190Base):
    def test_turning_it_on_needs_a_preview_and_off_does_not(self):
        self.refused("preview_required", self.save, {"block_batch_prediction": "on"})
        self.save({"block_batch_prediction": "on"}, self.preview({"block_batch_prediction": "on"})["token"])
        self.assertIs(self.state.policy["block_batch_prediction"], True)
        self.save({"block_batch_prediction": "off"})
        self.assertIs(self.state.policy["block_batch_prediction"], False)

    def test_other_saves_never_send_it(self):
        self.save({"token_cap": 10 ** 12}, self.preview({"token_cap": 10 ** 12})["token"])
        self.assertNotIn("block_batch_prediction", self.policy_puts()[-1])

    def test_an_api_without_the_setting_refuses_it(self):
        self.state.capabilities = [c for c in self.state.capabilities if c != "block_batch_prediction"]
        self.refused("caps_upgrade_required", self.save, {"block_batch_prediction": "on"})


AGENT_IDENTITY = "principal://agents.global.org-1.system.id.goog/resources/aiplatform/projects/1/locations/us-central1/reasoningengines/1"


class NotCoveredTest(V190Base):
    """What a cap does not see is named, never shown as zero or as a person."""

    def seed(self):
        super().seed()
        self.state.atoms.append(fact(AGENT_IDENTITY, "gemini_platform", "gemini-3.8-flash", "2026-11-17T07:00:00Z", requests=3,
                                     input_tokens=1000, output_tokens=0))

    def setUp(self):
        super().setUp()
        services = ["antigravity", "gemini_platform"]
        self.state.policy.update(default_block_services=services, metered_surfaces=services)
        self.state.project_caps["demo-project"] = {"project_id": "demo-project", "amount": 1000.0, "monthly_usd": 1000.0,
                                                   "currency": "USD", "action": "notify", "services": services,
                                                   "exceptions": []}

    def test_an_agent_identity_is_not_a_person(self):
        out = self.users_page()
        self.assertNotIn(AGENT_IDENTITY, [u["email"] for u in out["users"]])
        row = next(u for u in out["serviceAccounts"] if u["email"] == AGENT_IDENTITY)
        self.assertEqual(row["principalType"], "agent_identity")
        self.assertEqual(out["kpis"]["serviceAccounts"], 1)
        project = next(p for p in caps_control.project_caps(self.ctx())["projects"] if p["projectId"] == "demo-project")
        self.assertEqual({u["principalType"] for u in project["users"] if u["email"] == AGENT_IDENTITY}, {"agent_identity"})

    def test_calls_without_a_token_count_are_reported_per_identity_and_project(self):
        self.state.unmetered = {SA: {"openai_chat": 4, "predict": 1}}
        rows = {u["email"]: u for u in caps_governance.status(self.ctx())["serviceAccounts"]}
        self.assertEqual(rows[SA]["unmeteredRequests"], {"total": 5, "byType": {"openai_chat": 4, "predict": 1}})
        project = next(p for p in caps_control.project_caps(self.ctx())["projects"] if p["projectId"] == "demo-project")
        self.assertEqual(project["unmeteredRequests"]["total"], 5)
        self.assertEqual(self.drawer(uid_for(SA), SA)["iam"]["unmeteredRequests"]["total"], 5)

    def test_an_identity_with_only_counted_calls_carries_no_mark(self):
        self.state.unmetered = {SA: {}}
        rows = {u["email"]: u for u in caps_governance.status(self.ctx())["serviceAccounts"]}
        self.assertNotIn("unmeteredRequests", rows[SA])

    def test_the_drawer_of_a_person_names_them_too(self):
        self.state.unmetered = {ALICE: {"openai_chat": 2}}
        self.assertEqual(self.drawer(uid_for(ALICE), ALICE)["iam"]["unmeteredRequests"]["total"], 2)


class ManualPreviewTest(V190Base):
    def test_people_waiting_for_review_are_listed_once(self):
        row = {"email": ALICE, "principal_type": "user"}
        self.state.preview_extra = {"would_suspend": [row], "review": [row], "held": [dict(row, email="b@example.com")]}
        out = self.preview({"token_cap": 1})
        self.assertEqual([r["email"] for r in out["wouldSuspend"]], [ALICE])
        self.assertEqual([(r["email"], r["group"]) for r in out["pending"]], [("b@example.com", "held")])

    def test_an_amount_without_all_calls_is_marked(self):
        self.state.preview_extra = {"would_suspend": [{"email": ALICE, "unmetered_requests": {"total": 2, "by_type": {"predict": 2}}},
                                                      {"email": "b@example.com", "unmetered_requests": {"total": 0}}]}
        rows = {r["email"]: r["incomplete"] for r in self.preview({"token_cap": 1})["wouldSuspend"]}
        self.assertEqual(rows, {ALICE: True, "b@example.com": False})


class ReviewRoundFixesTest(V190Base):
    """Regressions for browser UI, gatekeeper, and red-team findings."""

    def test_list_groups_exposes_features_on_policy_and_top_level(self):
        listed = caps_groups.list_groups(self.ctx())
        self.assertTrue(listed["features"]["ruleActions"])
        self.assertTrue(listed["policy"]["features"]["ruleActions"])
        self.assertTrue(listed["policy"]["features"]["serviceAccountCaps"])

        self.state.v190 = False
        self.state.capabilities = None
        self.client.invalidate()
        legacy = caps_groups.list_groups(self.ctx())
        self.assertFalse(legacy["features"]["ruleActions"])
        self.assertFalse(legacy["policy"]["features"]["ruleActions"])

    def test_list_groups_includes_service_account_models_and_matching_totals(self):
        self.state.rules[SA] = {
            "type": "limit", "cost_cap": 50.0, "on_limit": "notify",
            "metered_services": ["gemini_platform"],
        }
        self.state.groups["core-eng"] = {
            "id": "core-eng", "name": "Core engineering", "priority": 10,
            "members": [ALICE, SA], "excluded": [], "google_group": None, "synced_members": [],
        }
        self.client.invalidate()
        listed = caps_groups.list_groups(self.ctx())
        g = next(x for x in listed["groups"] if x["id"] == "core-eng")
        by_email = {m["email"]: m for m in g["memberUsage"]}
        self.assertIn(SA, by_email)
        self.assertEqual(by_email[SA]["principalType"], "service_account")
        self.assertTrue(by_email[SA]["models"], "SA models must appear in group drilldown")
        self.assertEqual(by_email[SA]["models"][0]["model"], "gemini-3.8-flash")
        self.assertGreater(by_email[SA]["cost"], 0)
        self.assertEqual(by_email[SA]["requests"], 40)
        # Group usage total matches the sum of member costs and models include SA usage.
        member_cost_sum = round(sum(m["cost"] for m in g["memberUsage"]), 4)
        self.assertAlmostEqual(g["usage"]["estimatedCost"], member_cost_sum, places=2)
        self.assertAlmostEqual(sum(m["cost"] for m in g["models"]), member_cost_sum, places=2)
        # Status serviceAccounts also carries byModel even while global policy meters antigravity only.
        st = caps_governance.status(self.ctx())
        sa_row = next(r for r in st["serviceAccounts"] if r["email"] == SA)
        self.assertTrue(sa_row["byModel"])
        self.assertEqual(sa_row["byModel"][0]["model"], "gemini-3.8-flash")

    def test_person_drawer_offers_set_cap_on_v190_and_saves_fine_rule(self):
        d = self.drawer(uid_for(ALICE), ALICE)
        self.assertTrue(d["iam"]["actions"]["setCap"])
        self.assertEqual(users.detail_viewer_view(d)["iam"]["actions"], None)
        # Fine-grained person cap with onLimit=notify, meteredServices, serviceCaps saves cleanly.
        self.ctx_body_res = caps_governance.exception_save(self.ctx(body={
            "email": ALICE, "type": "limit", "scope": "permanent",
            "onLimit": "notify", "meteredServices": ["gemini_platform"],
            "serviceCaps": {"gemini_platform": {"costCap": 25.0}},
            "note": "Alert-only Gemini Platform cap",
        }))
        self.assertEqual(self.state.rules[ALICE]["on_limit"], "notify")
        self.assertEqual(self.state.rules[ALICE]["metered_services"], ["gemini_platform"])
        self.assertEqual(self.state.rules[ALICE]["service_caps"]["gemini_platform"]["cost_cap"], 25.0)
        # Legacy Caps API 1.8.x omits setCap on the person drawer.
        self.state.v190 = False
        self.state.capabilities = None
        self.client.invalidate()
        d_legacy = self.drawer(uid_for(ALICE), ALICE)
        self.assertNotIn("setCap", d_legacy["iam"]["actions"])

    def test_http_504_on_saving_returns_unknown_result(self):
        err = CapsApiError(504, "http_504", "Gateway Timeout")
        out = caps_client.api_error_for(err, saving=True)
        self.assertEqual(out.code, "unavailable")
        self.assertEqual(out.message, caps_client.UNKNOWN_RESULT)
        self.assertEqual(out.details, {"resultUnknown": True})
        out_read = caps_client.api_error_for(err, saving=False)
        self.assertIsNone(out_read.details)
        self.assertNotEqual(out_read.message, caps_client.UNKNOWN_RESULT)

    def test_guest_scrub_strips_confirmed_sas_and_scrubs_dict_keys(self):
        leaked_sa = "worker-app@other-proj.iam.gserviceaccount.com"
        self.state.groups["eng"] = {
            "id": "eng", "name": "Eng", "priority": 10,
            "members": [ALICE, leaked_sa], "excluded": [], "google_group": None, "synced_members": [],
        }
        self.state.group_blocks["eng"] = {
            "reason": "Hold", "services": ["gemini_platform"], "until": None,
            "service_account_action": "block",
            "confirmed_service_accounts": {leaked_sa: {"confirmed_at": "2026-11-17T00:00:00Z"}},
        }
        self.state.group_caps["eng"] = {
            "type": "limit", "pool": "per_member", "cost_cap": 10.0,
            "project_caps": {"other-proj": {"cost_cap": 5.0}},
        }
        self.client.invalidate()
        listed = caps_groups.list_groups(self.ctx())
        grp = next(g for g in listed["groups"] if g["id"] == "eng")
        self.assertNotIn("confirmed_service_accounts", grp["block"])

        scrubbed = security.guest_scrub(listed, terms=("other-proj", "demo-project"))
        dumped = json.dumps(scrubbed, ensure_ascii=False)
        self.assertNotIn(leaked_sa, dumped)
        self.assertNotIn("other-proj", dumped)
        # Direct dict-key check for email and project keys in guest_scrub.
        sample = {
            "projectCaps": {"other-proj": {"costCap": 10}},
            "confirmed_service_accounts": {leaked_sa: {"at": "2026-11-17T00:00:00Z"}},
            "session": {"csrfToken": "other-proj"},
        }
        cleaned = security.guest_scrub(sample, terms=("other-proj",))
        self.assertNotIn("other-proj", cleaned["projectCaps"])
        self.assertNotIn(leaked_sa, cleaned["confirmed_service_accounts"])
        self.assertNotIn("other-proj", json.dumps({k: v for k, v in cleaned.items() if k != "session"}))
        self.assertEqual(cleaned["session"]["csrfToken"], "other-proj")

    def test_bulk_partial_timeout_marks_timed_out_item_unknown_and_stops_rest(self):
        for fault_err in (
            CapsApiError(0, "caps_api_timeout", "timed out"),
            CapsApiError(504, "http_504", "Gateway Timeout"),
        ):
            charlie = "charlie@example.com"
            real_write = self.client.write_ex
            seen = []

            def flaky_write(method, path, body=None, _real=real_write, _seen=seen, _err=fault_err):
                _seen.append((method, path))
                if CapsClient.quote(BOB) in path:
                    raise _err
                return _real(method, path, body)

            with mock.patch.object(self.client, "write_ex", side_effect=flaky_write):
                res = caps_groups.bulk_user_action(self.ctx(body={
                    "action": "allow", "emails": [ALICE, BOB, charlie],
                }))
            by_email = {r["email"]: r for r in res["results"]}
            self.assertEqual(by_email[ALICE]["status"], "applied")
            self.assertEqual(by_email[BOB]["status"], "unknown")
            self.assertIs(by_email[BOB].get("resultUnknown"), True)
            self.assertEqual(by_email[BOB]["message"], caps_client.UNKNOWN_RESULT)
            self.assertNotIn("Not applied", by_email[BOB]["message"])
            self.assertEqual(by_email[charlie]["status"], "failed")
            self.assertIn("Not sent", by_email[charlie]["message"])
            self.assertFalse(any(charlie in p for _, p in seen))

    def test_bulk_clear_rule_checks_service_account_rows_under_inherit_and_group_block(self):
        self.state.policy.update(
            default_block_services=["antigravity", "gemini_platform"],
            metered_surfaces=["antigravity", "gemini_platform"],
            service_account_caps="inherit",
            cost_cap=0.01,
        )
        self.state.rules[SA] = {"type": "allow", "note": "Keep running"}
        self.client.invalidate()
        before_calls = len(self.state.calls)
        res = caps_groups.bulk_user_action(self.ctx(body={"action": "clear_rule", "emails": [SA]}))
        self.assertEqual(res["results"][0]["status"], "skipped")
        self.assertEqual(res["results"][0]["message"], caps_groups.BULK_WOULD_SUSPEND)
        new_deletes = [c for c in self.state.calls[before_calls:] if c[0] == "DELETE"]
        self.assertEqual(new_deletes, [])
        self.assertIn(SA, self.state.rules)

        # Also check explicit_only when SA belongs to a group with block.service_account_action == "block".
        self.state.policy["service_account_caps"] = "explicit_only"
        self.state.groups["sa-grp"] = {
            "id": "sa-grp", "name": "SA Group", "priority": 10,
            "members": [SA], "excluded": [], "google_group": None, "synced_members": [],
        }
        self.state.group_blocks["sa-grp"] = {
            "reason": "Blocked", "services": ["gemini_platform"], "until": None,
            "service_account_action": "block",
        }
        self.client.invalidate()
        res2 = caps_groups.bulk_user_action(self.ctx(body={"action": "clear_rule", "emails": [SA]}))
        self.assertEqual(res2["results"][0]["status"], "skipped")
        self.assertEqual(res2["results"][0]["message"], caps_groups.BULK_WOULD_SUSPEND)

        # Bulk limit on an SA over cap still applies with on_limit="notify" (never suspends).
        res3 = caps_groups.bulk_user_action(self.ctx(body={"action": "limit", "emails": [SA], "costCap": 0.01}))
        self.assertEqual(res3["results"][0]["status"], "applied")
        self.assertEqual(self.state.rules[SA]["on_limit"], "notify")

    def test_frontend_timeout_dedupe_and_motion_contracts_in_gjs(self):
        gjs = shutil.which("gjs")
        if not gjs:
            self.skipTest("gjs not available")
        js_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "src", "web", "assets", "js"))
        script = r"""
import GLib from 'gi://GLib';
const listeners = new Map();
const nodes = [];
class FakeNode {}
globalThis.Node = FakeNode;
function makeEl(tag, ns) {
  const el = Object.assign(new FakeNode(), {
    tagName: String(tag || 'div').toUpperCase(), ns, attrs: {}, style: { setProperty() {}, removeProperty() {} },
    classList: { _s: new Set(), add(...a) { a.forEach((x) => this._s.add(x)); }, remove(...a) { a.forEach((x) => this._s.delete(x)); }, contains(x) { return this._s.has(x); } },
    children: [], dataset: {}, textContent: '', isConnected: true,
    setAttribute(k, v) { this.attrs[k] = String(v); }, getAttribute(k) { return this.attrs[k] ?? null; }, removeAttribute(k) { delete this.attrs[k]; },
    append(...xs) { xs.forEach((x) => { if (x != null) this.children.push(x); }); },
    appendChild(x) { this.children.push(x); return x; },
    remove() { this.isConnected = false; },
    addEventListener() {}, querySelector() { return null; }, querySelectorAll() { return []; },
  });
  nodes.push(el);
  return el;
}
globalThis.URL = class URL {
  constructor(path, base = '') {
    const full = String(path).startsWith('http') ? String(path) : `${String(base).replace(/\/$/, '')}${path}`;
    const m = /^(https?:\/\/[^/?#]+)([^?#]*)(?:\?([^#]*))?/.exec(full) || [];
    this.origin = m[1] || '';
    this.pathname = m[2] || '/';
    this.searchParams = new Map();
    this.searchParams.set = Map.prototype.set;
    this._full = full;
  }
  toString() {
    const qs = [...this.searchParams.entries()].map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&');
    return qs ? `${this.origin}${this.pathname}?${qs}` : `${this.origin}${this.pathname}`;
  }
};
Object.assign(globalThis.window, {
  location: { origin: 'http://127.0.0.1:18411', hash: '#/antigravity', pathname: '/' },
  matchMedia: () => ({ matches: true }),
  addEventListener(type, fn) { (listeners.get(type) || listeners.set(type, []).get(type)).push(fn); },
  dispatchEvent(ev) { (listeners.get(ev.type) || []).forEach((fn) => fn(ev)); },
});
globalThis.CustomEvent = class CustomEvent { constructor(type, init = {}) { this.type = type; this.detail = init.detail; } };
globalThis.document = {
  documentElement: makeEl('html'),
  body: makeEl('body'),
  createElement: (t) => makeEl(t),
  createElementNS: (ns, t) => makeEl(t, ns),
  createTextNode: (t) => Object.assign(new FakeNode(), { textContent: String(t) }),
  querySelector: () => null,
  querySelectorAll: () => [],
};
const timers = [];
globalThis.setTimeout = (fn, ms) => { const id = timers.length + 1; timers.push({ id, fn, ms, cleared: false }); return id; };
globalThis.clearTimeout = (id) => { const t = timers.find((x) => x.id === id); if (t) t.cleared = true; };

const apiMod = await import('file://' + JS_ROOT + '/core/api.js');
const msgMod = await import('file://' + JS_ROOT + '/core/messages.js');
const i18nMod = await import('file://' + JS_ROOT + '/core/i18n.js');
const stateMod = await import('file://' + JS_ROOT + '/core/state.js');
await import('file://' + JS_ROOT + '/core/motion.js');
const accMod = await import('file://' + JS_ROOT + '/pages/_accounts.js');

const assert = (cond, msg) => { if (!cond) throw new Error('ASSERT FAILED: ' + msg); };

// 1. api.js: 502/503/504 non-JSON on POST -> code=network + NO_ANSWER
for (const status of [502, 503, 504]) {
  globalThis.fetch = async () => ({ ok: false, status, statusText: 'Gateway Error', json: async () => { throw new Error('html'); } });
  let caught = null;
  try { await apiMod.api.post('/api/v1/governance/antigravity/groups/delete', { id: 'g1' }); } catch (e) { caught = e; }
  assert(caught && caught.code === 'network' && caught.status === status, 'status ' + status + ' must become network');
  assert(caught.message.includes('not known whether the change was saved'), 'status ' + status + ' must use NO_ANSWER');
}

// 2. writeErrorToast: unknown result -> warning + Result unknown (EN & KO)
const netErr = new apiMod.ApiError(504, 'network', 'No answer from the server, so it is not known whether the change was saved. Reload the page and check before you try again.');
const bffErr = new apiMod.ApiError(503, 'unavailable', 'The Caps API did not answer in time, so it is not known whether the change was saved. Reload the page and check before you try again.', { resultUnknown: true });
const normalErr = new apiMod.ApiError(400, 'bad_request', 'Bad');
i18nMod.setLocale('en');
for (const e of [netErr, bffErr]) {
  const tw = msgMod.writeErrorToast(e, 'Delete failed');
  assert(tw.tone === 'warning' && tw.title === 'Result unknown', 'EN unknown toast: ' + JSON.stringify(tw));
}
const td = msgMod.writeErrorToast(normalErr, 'Delete failed');
assert(td.tone === 'danger' && td.title === 'Delete failed', 'EN normal toast: ' + JSON.stringify(td));
i18nMod.setLocale('ko');
const koTw = msgMod.writeErrorToast(bffErr, '삭제 실패');
assert(koTw.tone === 'warning' && koTw.title === '결과 알 수 없음', 'KO unknown toast: ' + JSON.stringify(koTw));
assert(koTw.text.includes('저장되었는지 알 수 없습니다'), 'KO unknown body: ' + koTw.text);
i18nMod.setLocale('en');

// 3. motion.js: suppress alert-only SA cap & partial group unblock; label SA as Service account on block
const fxCards = () => nodes.filter((n) => String(n.className || n.attrs.class || '').split(/\s+/).includes('fx-card'));
const textOf = (el) => {
  if (!el) return '';
  if (typeof el === 'string') return el;
  return (el.textContent || '') + (el.children || []).map(textOf).join(' ');
};
window.dispatchEvent(new CustomEvent('cp:api-write', {
  detail: { path: '/api/v1/governance/antigravity/exceptions', body: { email: 'sa@demo.iam.gserviceaccount.com', type: 'limit', onLimit: 'notify' }, data: {} },
}));
assert(fxCards().length === 0, 'notify cap must not emit enforcement fx card');
window.dispatchEvent(new CustomEvent('cp:api-write', {
  detail: { path: '/api/v1/governance/antigravity/groups/action', body: { id: 'contractors', action: 'unblock' }, data: { stillBlocked: [{ email: 'carol@example.com' }], stillBlockedChecked: true } },
}));
assert(fxCards().length === 0, 'partial group unblock must not emit Access restored fx card');
window.dispatchEvent(new CustomEvent('cp:api-write', {
  detail: { path: '/api/v1/governance/antigravity/exceptions', body: { email: 'sa@demo.iam.gserviceaccount.com', type: 'block' }, data: {} },
}));
assert(fxCards().length === 1, 'SA block must emit 1 fx card');
assert(textOf(fxCards()[0]).includes('Service account'), 'SA block fx card must say Service account, got: ' + textOf(fxCards()[0]));

// 4. saveGovernance & postAction in-flight deduplication + patiently 5s toast
stateMod.store.boot = { capsApi: { configured: true } };
let previewCalls = 0, saveCalls = 0, liftCalls = 0;
let releasePreview = null;
globalThis.fetch = (url) => {
  if (url.includes('/policy-preview')) {
    previewCalls += 1;
    return new Promise((resolve) => {
      releasePreview = () => resolve({ ok: true, status: 200, json: async () => ({ data: { required: false, blockers: [] } }) });
    });
  }
  if (url.includes('/settings')) {
    saveCalls += 1;
    return Promise.resolve({ ok: true, status: 200, json: async () => ({ data: { saved: true } }) });
  }
  if (url.includes('/project-caps/lift')) {
    liftCalls += 1;
    return new Promise((resolve) => {
      timers.push({ id: 9999, fn: () => resolve({ ok: true, status: 200, json: async () => ({ data: { lifted: true } }) }), ms: 10, cleared: false });
    });
  }
  return Promise.resolve({ ok: true, status: 200, json: async () => ({ data: {} }) });
};
const p1 = accMod.saveGovernance({ enforcement_mode: 'manual' });
const p2 = accMod.saveGovernance({ enforcement_mode: 'manual' });
assert(previewCalls === 1, 'concurrent saveGovernance must send only 1 preview, got ' + previewCalls);
// Fire the 5000ms patiently timer before resolving preview to verify toast is created and dismissed.
const slowTimer = timers.find((x) => x.ms === 5000 && !x.cleared);
assert(Boolean(slowTimer), 'patiently must schedule a 5000ms timer');
slowTimer.fn();
releasePreview();
await Promise.all([p1, p2]);
assert(saveCalls === 1, 'concurrent saveGovernance must send only 1 save, got ' + saveCalls);

const l1 = accMod.postAction('/api/v1/governance/antigravity/project-caps/lift', { projectId: 'demo-project' });
const l2 = accMod.postAction('/api/v1/governance/antigravity/project-caps/lift', { projectId: 'demo-project' });
assert(liftCalls === 1, 'concurrent postAction must send only 1 request, got ' + liftCalls);
timers.find((x) => x.id === 9999).fn();
await Promise.all([l1, l2]);
print('GJS_CONTRACTS_OK');
""".replace("JS_ROOT", json.dumps(js_root))
        with tempfile.TemporaryDirectory() as td:
            mjs = os.path.join(td, "contracts.mjs")
            with open(mjs, "w", encoding="utf-8") as fh:
                fh.write(script)
            proc = subprocess.run([gjs, "-m", mjs], text=True, capture_output=True, timeout=30)
        self.assertEqual(proc.returncode, 0, f"gjs failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
        self.assertIn("GJS_CONTRACTS_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
