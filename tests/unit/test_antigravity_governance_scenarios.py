"""End-to-end scenario tests for Antigravity governance upgrades:
1. Regular Quota (REGULAR_QUOTA = $0) vs. Billable Overage (OVERAGE_QUOTA) visibility & cap evaluation
2. Full eligible user population (zero-usage licensed, project IAM, and group-assigned users + IAM group discovery)
3. Priority-based group caps (raised & lowered vs. default policy, multi-group tie-breaking, exclusions,
   shared pool caps, user exception precedence, Google Group sync, group block/unblock, delete)
4. Local fallback grouping (local_fanout via AuxDocStore when Caps API does not expose /v1/groups)
5. Multi-project total vs. per-project cap alignment & uncovered project detection + viewer redaction
6. Bulk user actions (add/remove group, limit, allow, block, clear_rule), admin/self-block guards, and HTTP RBAC
"""

import copy
import datetime as dt
import http.client
import json
import os
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest import mock

import support  # noqa: F401
from fake_caps_api import API_KEY, FakeCapsState, fact, start_fake_caps

from controlplane import app as app_module
from controlplane import httpkit
from controlplane.caps_client import CapsClient
from controlplane.httpkit import ApiError
from controlplane.security import Identity, uid_for
from controlplane.settings_store import AuxDocStore, MemoryStore, SettingsManager
from controlplane.services import (
    caps_control,
    caps_governance,
    caps_groups,
    gemini_enterprise,
    governance,
    org_model,
    system,
    users,
)

NOW = dt.datetime(2026, 11, 20, 3, 0, tzinfo=dt.timezone.utc)
ADMIN = "admin@example.com"
ADMIN2 = "sec-admin@example.com"
VIEWER = "viewer@example.com"
ALICE = "alice@example.com"
BOB = "bob@example.com"
CAROL = "carol@example.com"
DAVE = "dave@example.com"
EVE = "eve@example.com"
FRANK = "frank@example.com"
GRACE = "grace@example.com"


class _StubOrg:
    def __init__(self, members=None):
        self.version, self.updated_at, self.updated_by, self.source = 1, None, None, {}
        self.units = {
            "u_root": {"id": "u_root", "name": "Company", "parent": None, "path": "Company", "costCenter": "", "depth": 0},
            "u_ai": {"id": "u_ai", "name": "AI Lab", "parent": "u_root", "path": "Company/AI Lab", "costCenter": "CC-AI", "depth": 1},
            "u_eng": {"id": "u_eng", "name": "Platform", "parent": "u_root", "path": "Company/Platform", "costCenter": "CC-ENG", "depth": 1},
        }
        self.members = dict(members or {ALICE: "u_ai", BOB: "u_eng", EVE: "u_ai"})
        self.projects = {}
        self.empty = False

    def unit(self, unit_id):
        return self.units.get(unit_id) or {"id": org_model.UNASSIGNED, "name": "Unassigned", "parent": None,
                                           "path": "Unassigned", "costCenter": "", "depth": 0}

    def ancestors(self, unit_id):
        if unit_id not in self.units:
            return [org_model.UNASSIGNED]
        out = []
        while unit_id:
            out.append(unit_id)
            unit_id = self.units[unit_id]["parent"]
        return out

    def dfs_order(self):
        return ["u_root", "u_ai", "u_eng"]

    def unit_for(self, person, project, labels=None, label_key=""):  # pylint: disable=unused-argument
        if person in self.members:
            return self.members[person], "member"
        return org_model.UNASSIGNED, "unassigned"


class ScenarioBase(unittest.TestCase):
    MANAGED_PROJECTS = ("hub-proj", "spoke-a")
    WORKSPACE_PROJECTS = ("hub-proj", "spoke-a")
    POLICY_OVERRIDES = {}

    def setUp(self):
        state = FakeCapsState()
        state.hub_project = self.MANAGED_PROJECTS[0]
        state.managed_projects = set(self.MANAGED_PROJECTS)
        state.unit_price = {"input": 0.3, "output": 2.5, "cached": 0.03}
        state.policy.update({
            "cost_cap": 100.0,
            "token_cap": 0,
            "request_cap": 0,
            "currency": "USD",
            "cap_scope": "total",
            "enforcement_mode": "manual",
            **self.POLICY_OVERRIDES,
        })
        self.server, self.state, self.base = start_fake_caps(state)
        self.client = CapsClient(self.base, API_KEY, environ={}, sleep=lambda s: None)
        self.audit = []
        self.iam_policies = {}
        self.licenses = {}
        self.mem_store = MemoryStore()
        self.aux_store = AuxDocStore(self.mem_store)
        self.patchers = [
            mock.patch.object(governance, "utcnow", return_value=NOW),
            mock.patch.object(governance, "dev_tools_logging_status",
                              return_value={"checked": False, "missingLocations": [], "enabledLocations": []}),
            mock.patch.object(governance, "license_credits", return_value={}),
            mock.patch.object(org_model, "load", side_effect=lambda c: _StubOrg()),
            mock.patch.object(gemini_enterprise, "license_index",
                              side_effect=lambda c, projects=None: SimpleNamespace(ok=True, people=copy.deepcopy(self.licenses))),
        ]
        for p in self.patchers:
            p.start()
        self.settings_data = self._base_settings()
        self.mgr = SettingsManager(copy.deepcopy(self.settings_data), self.mem_store)

    def tearDown(self):
        for p in self.patchers:
            p.stop()
        self.server.shutdown()
        self.server.server_close()

    def _base_settings(self):
        gov = {
            "enforcement_backend": "iam_deny",
            "credit_source": "fixed",
            "cost_cap": self.state.policy["cost_cap"],
            "token_cap": self.state.policy["token_cap"],
            "request_cap": self.state.policy["request_cap"],
            "cap_scope": self.state.policy["cap_scope"],
            "enforcement_mode": self.state.policy["enforcement_mode"],
        }
        s = support.make_settings(governance=gov)
        s["workspace"]["project_id"] = self.WORKSPACE_PROJECTS[0]
        s["workspace"]["projects"] = list(self.WORKSPACE_PROJECTS)
        s["modules"].update({"antigravity": True, "users": True, "chargeback": True})
        s["security"]["admins"] = [ADMIN, ADMIN2]
        return s

    def ctx(self, body=None, params=None, role="admin", email=None, eligible_discovery=False):
        actor = email or (ADMIN if role == "admin" else VIEWER)
        snap, _ = self.mgr.snapshot()
        ctx = support.FakeCtx(settings=snap, body=body, params=params, role=role)
        ctx.identity = Identity(actor, role, "iap", "iap:%s" % actor)
        ctx.app.settings = self.mgr
        ctx.app.aux_docs = self.aux_store
        ctx.app.caps_client = self.client
        ctx.rest = self._rest
        test = self

        class _Gcp:
            eligible_discovery_enabled = eligible_discovery

            @staticmethod
            def request(method, url, **kwargs):
                return test._rest(method, url, **kwargs), {}

        ctx.app.gcp = _Gcp()
        return ctx

    def _rest(self, method, url, **kwargs):
        body = kwargs.get("json_body") or {}
        if url.endswith("entries:write"):
            for entry in body.get("entries") or []:
                self.audit.append(entry["jsonPayload"])
            return {}
        if url.endswith("entries:list"):
            return {"entries": [{"timestamp": "2026-11-20T01:00:00Z", "jsonPayload": dict(p, tool="control-plane")}
                                for p in self.audit]}
        if url.endswith(":getIamPolicy"):
            # Extract project from .../projects/{pid}:getIamPolicy
            seg = url.split("/projects/", 1)[1].split(":", 1)[0]
            return copy.deepcopy(self.iam_policies.get(seg, {"bindings": []}))
        raise AssertionError("unexpected REST call %s %s" % (method, url))


class QuotaSplitVisibilityScenarioTest(ScenarioBase):
    """Scenario 1: Regular quota ($0 when exclude_included_quota=True; billed at list price by default) vs Billable
    overage across status, historical usage, and Users APIs."""

    POLICY_OVERRIDES = {"cost_cap": 20.0, "token_cap": 0, "request_cap": 0, "exclude_included_quota": True}

    def test_regular_quota_is_zero_cost_while_overage_trips_cost_cap_and_token_cap_counts_both(self):
        # gemini-3.8-flash list pricing in FakeCapsState: input $0.30/1M, output $2.50/1M
        # Alice: ONLY regular included quota — 20M input + 4M output (list value = $6 + $10 = $16.00), billed $0.00
        self.state.atoms.append(fact(
            ALICE, "antigravity", "gemini-3.8-flash", "2026-11-18T05:00:00Z",
            requests=120, input_tokens=20_000_000, output_tokens=4_000_000,
            project="hub-proj", traffic="included_quota",
        ))
        # Bob: BOTH included_quota (10M in + 2M out = $0 billed, $8 saved) AND overage (10M in + 10M out = $3 + $25 = $28 billed)
        self.state.atoms.append(fact(
            BOB, "antigravity", "gemini-3.8-flash", "2026-11-18T06:00:00Z",
            requests=50, input_tokens=10_000_000, output_tokens=2_000_000,
            project="hub-proj", traffic="included_quota",
        ))
        self.state.atoms.append(fact(
            BOB, "antigravity", "gemini-3.8-flash", "2026-11-19T06:00:00Z",
            requests=30, input_tokens=10_000_000, output_tokens=10_000_000,
            project="hub-proj", traffic="overage",
        ))

        st = caps_governance.status(self.ctx())
        by_email = {u["email"]: u for u in st["users"]}

        # Alice: 24M tokens, $0 billed, NOT over $20 cost cap, exact list value saved ($16.00) visible
        a = by_email[ALICE]
        self.assertEqual(a["tokens"], 24_000_000)
        self.assertEqual(a["estimatedCost"], 0.0)
        self.assertEqual(a["costBasis"], "included_quota")
        self.assertFalse(a["overCap"])
        self.assertEqual(a["quotaBreakdown"]["includedTokens"], 24_000_000)
        self.assertEqual(a["quotaBreakdown"]["includedRequests"], 120)
        self.assertEqual(a["quotaBreakdown"]["overageTokens"], 0)
        self.assertEqual(a["quotaBreakdown"]["overageCost"], 0.0)
        self.assertAlmostEqual(a["quotaBreakdown"]["includedListValue"], 16.0, places=4)

        # Bob: mixed — $28.00 billable overage trips $20 cost cap; $8.00 regular quota saved shown separately
        b = by_email[BOB]
        self.assertEqual(b["tokens"], 32_000_000)
        self.assertAlmostEqual(b["estimatedCost"], 28.0, places=4)
        self.assertEqual(b["costBasis"], "mixed")
        self.assertTrue(b["overCap"])
        self.assertIn("cost", b["overCapReasons"])
        self.assertEqual(b["quotaBreakdown"]["includedTokens"], 12_000_000)
        self.assertAlmostEqual(b["quotaBreakdown"]["includedListValue"], 8.0, places=4)
        self.assertEqual(b["quotaBreakdown"]["overageTokens"], 20_000_000)
        self.assertAlmostEqual(b["quotaBreakdown"]["overageCost"], 28.0, places=4)

        # Totals aggregate both included and overage accurately
        tot = st["totals"]
        self.assertEqual(tot["includedTokens"], 36_000_000)
        self.assertAlmostEqual(tot["includedListValue"], 24.0, places=4)
        self.assertEqual(tot["overageTokens"], 20_000_000)
        self.assertAlmostEqual(tot["overageCost"], 28.0, places=4)
        self.assertAlmostEqual(tot["estimatedCost"], 28.0, places=4)

        # Historical usage endpoint preserves identical quota breakdown
        hist = caps_governance.historical_usage(self.ctx(params={"days": "7"}))
        h_by_email = {u["email"]: u for u in hist["users"]}
        self.assertEqual(h_by_email[ALICE]["quotaBreakdown"]["includedTokens"], 24_000_000)
        self.assertAlmostEqual(h_by_email[ALICE]["quotaBreakdown"]["includedListValue"], 16.0, places=4)
        self.assertEqual(h_by_email[BOB]["costBasis"], "mixed")

        # Users list & User 360 detail preserve quotaBreakdown with zero extra Caps calls
        from controlplane import timeutil
        u_ctx = self.ctx(params={"start": "2026-11-15", "end": "2026-11-20"})
        u_ctx.range = timeutil.parse_range(u_ctx.params, "UTC", 7)
        ulist = users.list_users(u_ctx)
        u_map = {u["email"]: u for u in ulist["users"]}
        self.assertEqual(u_map[ALICE]["costBasis"], "included_quota")
        self.assertEqual(u_map[ALICE]["quotaBreakdown"]["includedTokens"], 24_000_000)
        self.assertEqual(u_map[BOB]["costBasis"], "mixed")

        # Now enable a token_cap of 20M — Alice (24M regular tokens, $0 cost) MUST trip the token cap!
        self.state.policy["token_cap"] = 20_000_000
        self.client.invalidate()
        st2 = caps_governance.status(self.ctx())
        a2 = {u["email"]: u for u in st2["users"]}[ALICE]
        self.assertTrue(a2["overCap"])
        self.assertIn("tokens", a2["overCapReasons"])
        self.assertNotIn("cost", a2["overCapReasons"])

    def test_zero_token_uncategorized_requests_alongside_included_quota_stay_included_only(self):
        # Mirrors live Caps API v1.4.12 where a model row has 628 total requests, 582 in by_traffic.included_quota
        # (with 100% of total_tokens), and 46 zero-token failed/cancelled requests omitted from by_traffic.
        from controlplane.services import caps_usage
        price_map = caps_usage.price_index({"data": [
            {"model": "gemini-4-argon", "input": 4.0, "output": 20.0, "cached": 0.2},
        ]})
        row = {
            "by_model": [{
                "model": "gemini-4-argon",
                "surface": "antigravity",
                "requests": 628,
                "input_tokens": 78_576_246,
                "output_tokens": 614_388,
                "cached_tokens": 55_880_034,
                "total_tokens": 79_190_634,
                "estimated_cost": 0.0,
                "cost_partial": False,
                "cost_basis": "included_quota",
                "by_traffic": {
                    "included_quota": {
                        "requests": 582,
                        "input_tokens": 78_576_246,
                        "output_tokens": 614_388,
                        "cached_tokens": 55_880_034,
                        "cache_write_tokens": 0,
                        "total_tokens": 79_190_634,
                    },
                },
            }],
        }
        entries = caps_usage.model_entries(row, (), "USD", price_map=price_map)
        qb = caps_usage.summarize_quota(entries, fallback_cost=0.0)
        self.assertEqual(qb["costBasis"], "included_quota")
        self.assertTrue(qb["hasIncluded"])
        self.assertFalse(qb["hasOverage"])
        self.assertEqual(qb["overageRequests"], 0)
        self.assertEqual(qb["overageTokens"], 0)
        self.assertEqual(qb["includedTokens"], 79_190_634)
        self.assertGreater(qb["includedListValue"], 100.0)


class EligiblePopulationScenarioTest(ScenarioBase):
    """Scenario 2: Full eligible population including zero-usage licensed, IAM, and grouped users + IAM group discovery."""

    def test_unused_licensed_iam_and_group_users_appear_with_metadata_and_iam_groups_discovered(self):
        # Only Alice has usage
        self.state.atoms.append(fact(
            ALICE, "antigravity", "gemini-3.8-flash", "2026-11-18T05:00:00Z",
            requests=5, input_tokens=100_000, output_tokens=50_000, project="hub-proj",
        ))
        # Carol has a Gemini Enterprise license, 0 usage
        self.licenses = {
            CAROL: [{"tier": "Gemini Enterprise Plus", "project": "hub-proj"}],
            ALICE: [{"tier": "Gemini Enterprise Standard", "project": "hub-proj"}],
        }
        # Dave has direct IAM access on spoke-a, 0 usage; plus an IAM group binding is present
        self.iam_policies = {
            "hub-proj": {
                "bindings": [
                    {"role": "roles/discoveryengine.user", "members": ["group:ai-core-team@example.com"]},
                ]
            },
            "spoke-a": {
                "bindings": [
                    {"role": "roles/discoveryengine.user", "members": ["user:%s" % DAVE, "group:ml-research@example.com"]},
                ]
            },
        }
        # Eve is placed in a governance group with 0 usage
        caps_groups.save_group(self.ctx(body={
            "id": "pre-provisioned",
            "name": "Pre-Provisioned Team",
            "priority": 40,
            "members": [EVE],
            "capRule": {"type": "limit", "costCap": 250.0, "pool": "per_member"},
        }))

        st = caps_governance.status(self.ctx(eligible_discovery=True))
        by_email = {u["email"]: u for u in st["users"]}

        self.assertEqual(set(by_email.keys()), {ALICE, CAROL, DAVE, EVE})
        self.assertEqual(st["population"]["total"], 4)
        self.assertEqual(st["population"]["active"], 1)
        self.assertEqual(st["population"]["unused"], 3)
        self.assertEqual(st["population"]["licensed"], 2)

        # Active user
        self.assertTrue(by_email[ALICE]["hasUsage"])
        self.assertTrue(by_email[ALICE]["licensed"])
        self.assertEqual(by_email[ALICE]["orgUnit"]["name"], "AI Lab")

        # Unused licensed user
        self.assertFalse(by_email[CAROL]["hasUsage"])
        self.assertTrue(by_email[CAROL]["licensed"])
        self.assertEqual(by_email[CAROL]["tier"], "Gemini Enterprise Plus")
        self.assertEqual(by_email[CAROL]["tokens"], 0)
        self.assertEqual(by_email[CAROL]["estimatedCost"], 0.0)
        self.assertIn("license", by_email[CAROL]["eligibleSources"])

        # Unused IAM user on spoke project
        self.assertFalse(by_email[DAVE]["hasUsage"])
        self.assertIn("spoke-a", by_email[DAVE]["assignedProjects"])
        self.assertIn("iam", by_email[DAVE]["eligibleSources"])

        # Unused group user inherits group's $250 cap immediately!
        self.assertFalse(by_email[EVE]["hasUsage"])
        self.assertEqual(by_email[EVE]["ruleSource"], "group:pre-provisioned")
        self.assertEqual(by_email[EVE]["caps"]["costCap"], 250.0)

        # Discovered IAM Google Groups surfaced for 1-click linking
        self.assertEqual(st["iamGroups"], ["ai-core-team@example.com", "ml-research@example.com"])


class PriorityGroupsScenarioTest(ScenarioBase):
    """Scenario 3: Priority-based raised/lowered caps, multi-group resolution, exclusions, shared pool, user override, block/sync/delete."""

    POLICY_OVERRIDES = {"cost_cap": 100.0, "cap_scope": "total"}

    def test_full_priority_group_lifecycle_and_precedence_matrix(self):
        # Alice spends $150 (over $100 default, under $500 VIP, over $20 contractor)
        # gemini-3.8-flash: 60M output tokens * $2.50/1M = $150.00
        self.state.atoms.append(fact(
            ALICE, "antigravity", "gemini-3.8-flash", "2026-11-18T05:00:00Z",
            requests=10, input_tokens=0, output_tokens=60_000_000, project="hub-proj",
        ))
        # Bob & Carol each spend $25 (each under $100 default and under $40 pool, combined $50 > $40 shared pool!)
        for person in (BOB, CAROL):
            self.state.atoms.append(fact(
                person, "antigravity", "gemini-3.8-flash", "2026-11-18T07:00:00Z",
                requests=5, input_tokens=0, output_tokens=10_000_000, project="hub-proj",
            ))

        # 1. Create VIP group (priority 10, RAISED $500 vs $100 default) with Google Group link
        vip_res = caps_groups.save_group(self.ctx(body={
            "id": "vip-research",
            "name": "VIP Research",
            "priority": 10,
            "googleGroup": "vip-research@example.com",
            "members": [ALICE],
            "capRule": {"type": "limit", "costCap": 500.0, "pool": "per_member", "note": "5x raised cap"},
        }))
        self.assertEqual(vip_res["mode"], "caps_api")
        self.assertEqual(vip_res["group"]["comparison"]["overall"], "higher")
        self.assertEqual(vip_res["group"]["comparison"]["cost"]["deltaPct"], 400.0)

        # 2. Create Contractors group (priority 200, LOWERED $20 vs $100 default) ALSO containing Alice
        con_res = caps_groups.save_group(self.ctx(body={
            "id": "contractors",
            "name": "Contractors",
            "priority": 200,
            "members": [ALICE, DAVE],
            "capRule": {"type": "limit", "costCap": 20.0, "pool": "per_member", "note": "Tighter cap"},
        }))
        self.assertEqual(con_res["group"]["comparison"]["overall"], "lower")
        self.assertEqual(con_res["group"]["comparison"]["cost"]["deltaPct"], -80.0)

        # 3. Create Shared Pool group (priority 50, shared pool $40) containing Bob & Carol
        caps_groups.save_group(self.ctx(body={
            "id": "lab-pool",
            "name": "Lab Shared Pool",
            "priority": 50,
            "members": [BOB, CAROL],
            "capRule": {"type": "limit", "costCap": 40.0, "pool": "shared"},
        }))

        # Verify priority resolution & shared pool evaluation
        st = caps_governance.status(self.ctx())
        by_email = {u["email"]: u for u in st["users"]}

        # Alice is in VIP (prio 10, $500) AND Contractors (prio 200, $20) -> VIP (#10) WINS!
        self.assertEqual(by_email[ALICE]["ruleSource"], "group:vip-research")
        self.assertEqual(by_email[ALICE]["caps"]["costCap"], 500.0)
        self.assertFalse(by_email[ALICE]["overCap"])
        self.assertEqual([g["id"] for g in by_email[ALICE]["groups"]], ["vip-research", "contractors"])

        # Bob & Carol each spent $25 (<$100 default), but combined $50 > $40 shared pool -> BOTH overCap!
        self.assertTrue(by_email[BOB]["overCap"])
        self.assertTrue(by_email[CAROL]["overCap"])
        self.assertIn("lab-pool", by_email[BOB]["groupPools"])

        # 4. Exclude Alice from VIP -> Alice falls through to Contractors (prio 200, $20) -> NOW overCap!
        caps_groups.update_members(self.ctx(body={
            "id": "vip-research",
            "target": "exclusions",
            "add": [ALICE],
        }))
        st2 = caps_governance.status(self.ctx())
        a2 = {u["email"]: u for u in st2["users"]}[ALICE]
        self.assertEqual(a2["ruleSource"], "group:contractors")
        self.assertEqual(a2["caps"]["costCap"], 20.0)
        self.assertTrue(a2["overCap"])

        # 5. User-level exception ($300) ALWAYS overrides every group!
        caps_governance.exception_save(self.ctx(body={
            "email": ALICE, "type": "limit", "scope": "permanent", "costCap": 300.0, "note": "Temp project boost",
        }))
        st3 = caps_governance.status(self.ctx())
        a3 = {u["email"]: u for u in st3["users"]}[ALICE]
        self.assertEqual(a3["ruleSource"], "user")
        self.assertEqual(a3["caps"]["costCap"], 300.0)
        self.assertFalse(a3["overCap"])

        # Remove Alice's user exception -> back to Contractors
        caps_governance.exception_delete(self.ctx(body={"email": ALICE}))

        # 6. Group block & unblock
        caps_groups.group_action(self.ctx(body={"id": "contractors", "action": "block", "reason": "Audit freeze"}))
        st4 = caps_governance.status(self.ctx())
        by4 = {u["email"]: u for u in st4["users"]}
        self.assertEqual(by4[DAVE]["state"], governance.BLOCKED)
        self.assertEqual(by4[DAVE]["blockSource"], "group:contractors")

        caps_groups.group_action(self.ctx(body={"id": "contractors", "action": "unblock"}))
        st5 = caps_governance.status(self.ctx())
        self.assertNotEqual({u["email"]: u for u in st5["users"]}[DAVE]["state"], governance.BLOCKED)

        # 7. Google Group sync pulls FRANK from Cloud Identity directory
        self.state.google_group_directory["vip-research@example.com"] = [FRANK]
        sync_res = caps_groups.sync_group(self.ctx(body={"id": "vip-research"}))
        self.assertTrue(sync_res["synced"])
        self.assertEqual(sync_res["members"], 1)

        # 8. List groups sorted by priority ascending
        listed = caps_groups.list_groups(self.ctx())
        self.assertEqual([g["id"] for g in listed["groups"]], ["vip-research", "lab-pool", "contractors"])
        self.assertEqual(listed["summary"]["total"], 3)
        self.assertEqual(listed["summary"]["sharedPools"], 1)

        # 9. Delete contractors -> Alice has no active group rule left -> falls back to default $100 policy (overCap since $150 > $100)
        caps_groups.delete_group(self.ctx(body={"id": "contractors"}))
        st6 = caps_governance.status(self.ctx())
        a6 = {u["email"]: u for u in st6["users"]}[ALICE]
        self.assertEqual(a6["ruleSource"], "policy")
        self.assertEqual(a6["caps"]["costCap"], 100.0)
        self.assertTrue(a6["overCap"])


class LocalFanoutFallbackScenarioTest(ScenarioBase):
    """Scenario 4: Automatic local_fanout fallback when connected Caps API returns 404 on /v1/groups."""

    POLICY_OVERRIDES = {"cost_cap": 100.0}

    def setUp(self):
        super().setUp()
        # Real fake Caps API HTTP 404 on /v1/groups* and /v1/caps/groups*
        self.state.groups_enabled = False

    def test_local_fanout_priority_resolution_respects_explicit_user_rules_and_block_unblock(self):
        # Give Bob an explicit individual user rule ($999) — local fanout MUST NEVER overwrite it!
        caps_governance.exception_save(self.ctx(body={
            "email": BOB, "type": "limit", "scope": "permanent", "costCap": 999.0, "note": "CEO approval",
        }))

        # Create priority 10 VIP ($400) and priority 100 Standard ($50) in local fallback mode
        r1 = caps_groups.save_group(self.ctx(body={
            "id": "local-vip", "name": "Local VIP", "priority": 10,
            "members": [ALICE, BOB],
            "capRule": {"type": "limit", "costCap": 400.0},
        }))
        self.assertEqual(r1["mode"], "local_fanout")

        r2 = caps_groups.save_group(self.ctx(body={
            "id": "local-std", "name": "Local Standard", "priority": 100,
            "members": [ALICE, CAROL],
            "capRule": {"type": "limit", "costCap": 50.0},
        }))
        self.assertEqual(r2["mode"], "local_fanout")

        # Alice got fanned out from priority 10 ($400); Carol got $50; Bob kept explicit $999!
        self.assertEqual(self.state.rules[ALICE]["cost_cap"], 400.0)
        self.assertTrue(self.state.rules[ALICE]["note"].startswith("[group:local-vip]"))
        self.assertEqual(self.state.rules[CAROL]["cost_cap"], 50.0)
        self.assertEqual(self.state.rules[BOB]["cost_cap"], 999.0)
        self.assertEqual(self.state.rules[BOB]["note"], "CEO approval")

        # Block local-std -> Carol is blocked; Unblock local-std -> Carol's block is lifted even though local-std has a $50 limit!
        caps_groups.group_action(self.ctx(body={"id": "local-std", "action": "block"}))
        self.assertIn(CAROL, self.state.blocks)
        caps_groups.group_action(self.ctx(body={"id": "local-std", "action": "unblock"}))
        self.assertNotIn(CAROL, self.state.blocks)
        self.assertEqual(self.state.rules[CAROL]["cost_cap"], 50.0)

        # Delete local-vip -> Alice automatically falls back to local-std ($50)!
        caps_groups.delete_group(self.ctx(body={"id": "local-vip"}))
        self.assertEqual(self.state.rules[ALICE]["cost_cap"], 50.0)
        self.assertTrue(self.state.rules[ALICE]["note"].startswith("[group:local-std]"))

        # Delete local-std -> Alice & Carol have their fanned-out [group:] rules cleanly removed; Bob's explicit rule untouched!
        caps_groups.delete_group(self.ctx(body={"id": "local-std"}))
        self.assertNotIn(ALICE, self.state.rules)
        self.assertNotIn(CAROL, self.state.rules)
        self.assertEqual(self.state.rules[BOB]["cost_cap"], 999.0)


class MultiProjectCoverageAndScopeScenarioTest(ScenarioBase):
    """Scenario 5: Multi-project total vs. per-project cap evaluation, uncovered project warning, and viewer redaction."""

    MANAGED_PROJECTS = ("hub-proj", "spoke-a")
    WORKSPACE_PROJECTS = ("hub-proj", "spoke-a", "spoke-uncovered")
    POLICY_OVERRIDES = {"cost_cap": 100.0, "cap_scope": "total"}

    def test_total_vs_per_project_cap_scope_and_uncovered_project_coverage_and_viewer_redaction(self):
        # Alice spends $60 in hub-proj (24M output tokens) + $60 in spoke-a (24M output tokens) = $120 total
        self.state.atoms.append(fact(
            ALICE, "antigravity", "gemini-3.8-flash", "2026-11-18T05:00:00Z",
            requests=10, input_tokens=0, output_tokens=24_000_000, project="hub-proj",
        ))
        self.state.atoms.append(fact(
            ALICE, "antigravity", "gemini-3.8-flash", "2026-11-18T06:00:00Z",
            requests=10, input_tokens=0, output_tokens=24_000_000, project="spoke-a",
        ))

        # 1. Under cap_scope="total": $60 + $60 = $120 > $100 -> OVER CAP!
        st_total = caps_governance.status(self.ctx())
        a_total = {u["email"]: u for u in st_total["users"]}[ALICE]
        self.assertTrue(a_total["overCap"])
        self.assertTrue(a_total["multiProject"])
        self.assertEqual(a_total["capScope"], "total")
        self.assertEqual(len(a_total["projects"]), 2)

        # Project coverage detects hub-proj & spoke-a covered, spoke-uncovered uncovered
        cov = st_total["projectCoverage"]
        self.assertEqual(cov["coveredCount"], 2)
        self.assertEqual(cov["uncovered"], ["spoke-uncovered"])
        self.assertFalse(cov["allCovered"])

        # 2. Switch cap_scope to "per_project" via Settings -> Caps API policy syncs automatically!
        system.settings_post(self.ctx(body={"section": "governance", "values": {"cap_scope": "per_project"}}))
        self.assertEqual(self.state.policy["cap_scope"], "per_project")

        # Under per_project: hub-proj ($60 <= $100) AND spoke-a ($60 <= $100) -> NOT over cap!
        st_per = caps_governance.status(self.ctx())
        a_per = {u["email"]: u for u in st_per["users"]}[ALICE]
        self.assertFalse(a_per["overCap"])
        self.assertEqual(a_per["capScope"], "per_project")

        # 3. Switch back to "total" -> overCap again!
        system.settings_post(self.ctx(body={"section": "governance", "values": {"cap_scope": "total"}}))
        st_back = caps_governance.status(self.ctx())
        self.assertTrue({u["email"]: u for u in st_back["users"]}[ALICE]["overCap"])

        # 4. Enforcement status includes projectCoverage; viewer view redacts ALL project IDs!
        enf = caps_governance.enforcement_status(self.ctx())
        self.assertEqual(enf["capScope"], "total")
        self.assertEqual(enf["projectCoverage"]["uncovered"], ["spoke-uncovered"])

        redacted = caps_governance.enforcement_viewer_view(enf)
        rcov = redacted["projectCoverage"]
        self.assertTrue(rcov["adminOnly"])
        self.assertEqual(rcov["coveredCount"], 2)
        self.assertEqual(rcov["uncoveredCount"], 1)
        self.assertEqual(rcov["totalProjects"], 3)
        self.assertNotIn("covered", rcov)
        self.assertNotIn("uncovered", rcov)
        self.assertNotIn("workspaceProjects", rcov)
        self.assertNotIn("spoke-uncovered", json.dumps(redacted))


class BulkActionsAndRbacScenarioTest(ScenarioBase):
    """Scenario 6: Bulk user actions, self-block/admin-block safety guards, and HTTP route RBAC/validation."""

    def test_bulk_actions_and_admin_self_block_safety_guards(self):
        # Create a target group
        caps_groups.save_group(self.ctx(body={
            "id": "eng-core", "name": "Engineering Core", "priority": 30,
            "capRule": {"type": "limit", "costCap": 300.0},
        }))

        # Bulk add Alice & Bob to group
        r_add = caps_groups.bulk_user_action(self.ctx(body={
            "action": "add_to_group", "groupId": "eng-core", "emails": [ALICE, BOB],
        }))
        self.assertEqual(len(r_add["results"]), 2)
        self.assertEqual(set(r_add["group"]["effectiveMembers"]), {ALICE, BOB})

        # Bulk set individual limit on Alice & Carol
        r_lim = caps_groups.bulk_user_action(self.ctx(body={
            "action": "limit", "emails": [ALICE, CAROL], "costCap": 450.0, "scope": "permanent", "note": "Sprint",
        }))
        self.assertTrue(all(r["status"] == "applied" for r in r_lim["results"]))
        self.assertEqual(self.state.rules[ALICE]["cost_cap"], 450.0)
        self.assertEqual(self.state.rules[CAROL]["cost_cap"], 450.0)

        # Bulk block including current admin, second admin, and regular user Dave
        r_blk = caps_groups.bulk_user_action(self.ctx(body={
            "action": "block", "emails": [ADMIN, ADMIN2, DAVE], "note": "Incident",
        }))
        by_em = {r["email"]: r for r in r_blk["results"]}
        self.assertEqual(by_em[ADMIN]["status"], "skipped")
        self.assertEqual(by_em[ADMIN2]["status"], "skipped")
        self.assertEqual(by_em[DAVE]["status"], "applied")
        self.assertNotIn(ADMIN, self.state.blocks)
        self.assertNotIn(ADMIN2, self.state.blocks)
        self.assertIn(DAVE, self.state.blocks)

        # Bulk allow restores Dave
        r_allow = caps_groups.bulk_user_action(self.ctx(body={"action": "allow", "emails": [DAVE]}))
        self.assertEqual(r_allow["results"][0]["status"], "applied")
        self.assertNotIn(DAVE, self.state.blocks)

        # Bulk clear_rule removes Alice & Carol individual limits
        r_clr = caps_groups.bulk_user_action(self.ctx(body={"action": "clear_rule", "emails": [ALICE, CAROL]}))
        self.assertTrue(all(r["status"] == "applied" for r in r_clr["results"]))
        self.assertNotIn(ALICE, self.state.rules)
        self.assertNotIn(CAROL, self.state.rules)

        # Bulk remove from group
        r_rem = caps_groups.bulk_user_action(self.ctx(body={
            "action": "remove_from_group", "groupId": "eng-core", "emails": [BOB],
        }))
        self.assertEqual(r_rem["group"]["effectiveMembers"], [ALICE])

    def test_validation_errors_and_http_rbac_for_viewers(self):
        # Invalid group ID / priority / empty bulk list
        with self.assertRaises(ApiError) as e1:
            caps_groups.save_group(self.ctx(body={"id": "INVALID ID!!", "name": "Bad"}))
        self.assertEqual(e1.exception.code, "bad_request")

        with self.assertRaises(ApiError) as e2:
            caps_groups.save_group(self.ctx(body={"id": "ok-id", "name": "Bad Prio", "priority": -5}))
        self.assertEqual(e2.exception.code, "bad_request")

        with self.assertRaises(ApiError) as e3:
            caps_groups.bulk_user_action(self.ctx(body={"action": "allow", "emails": []}))
        self.assertEqual(e3.exception.code, "bad_request")

        # HTTP-level RBAC + CSRF check via real 127.0.0.1 server
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        cfg_path = os.path.join(tmp.name, "config.yaml")
        with open(cfg_path, "w", encoding="utf-8") as fh:
            fh.write(
                "workspace:\n  project_id: hub-proj\n"
                "modules:\n  antigravity: true\n"
                "security:\n  auth_mode: iap\n  admins:\n    - %s\n"
                % ADMIN
            )
        app_inst = app_module.App(environ={"CONFIG_PATH": cfg_path})
        app_inst.caps_client = self.client
        # Keep audit log writes offline
        app_inst.gcp = self.ctx().app.gcp
        srv = app_module.make_server(app_inst, "127.0.0.1", 0)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))

        csrf_tok = "a" * 32
        csrf_cookie = "%s=%s" % (httpkit.csrf_cookie_name(False), csrf_tok)

        def call_http(method, path, body=None, role="viewer", email=VIEWER, csrf=True):
            ident = Identity(email, role, "iap", "iap:%s" % email)
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
            headers = {"Content-Type": "application/json"}
            if csrf:
                headers[httpkit.CSRF_HEADER] = csrf_tok
                headers["Cookie"] = csrf_cookie
            raw = json.dumps(body).encode("utf-8") if body is not None else None
            try:
                with mock.patch.object(app_module, "authenticate", return_value=ident):
                    conn.request(method, path, body=raw, headers=headers)
                    resp = conn.getresponse()
                    return resp.status, json.loads(resp.read() or b"{}")
            finally:
                conn.close()

        # Viewer GET /groups succeeds (200)
        st_get, payload_get = call_http("GET", "/api/v1/governance/antigravity/groups", role="viewer", email=VIEWER)
        self.assertEqual(st_get, 200)
        self.assertIn("groups", payload_get["data"])

        # Admin POST without CSRF token is rejected (403 csrf_failed)
        code_nocsrf, body_nocsrf = call_http("POST", "/api/v1/governance/antigravity/groups",
                                             body={"id": "x1", "name": "No CSRF"}, role="admin", email=ADMIN, csrf=False)
        self.assertEqual(code_nocsrf, 403)
        self.assertEqual(body_nocsrf["error"]["code"], "csrf_failed")

        # Viewer POST with valid CSRF to every new write endpoint is denied (403 forbidden)
        for path, body in (
            ("/api/v1/governance/antigravity/groups", {"id": "v1", "name": "Viewer Attempt"}),
            ("/api/v1/governance/antigravity/groups/delete", {"id": "v1"}),
            ("/api/v1/governance/antigravity/groups/members", {"id": "v1", "add": [ALICE]}),
            ("/api/v1/governance/antigravity/groups/sync", {"id": "v1"}),
            ("/api/v1/governance/antigravity/groups/cap", {"id": "v1", "capRule": {"type": "allow"}}),
            ("/api/v1/governance/antigravity/groups/action", {"id": "v1", "action": "block"}),
            ("/api/v1/governance/antigravity/bulk-action", {"action": "allow", "emails": [ALICE]}),
        ):
            code, payload_v = call_http("POST", path, body=body, role="viewer", email=VIEWER, csrf=True)
            self.assertEqual(code, 403, "expected 403 for viewer POST %s, got %s" % (path, code))
            self.assertEqual(payload_v["error"]["code"], "forbidden")

        # Admin POST /groups with valid CSRF succeeds (200)
        code_ok, payload_ok = call_http("POST", "/api/v1/governance/antigravity/groups",
                                        body={"id": "http-grp", "name": "HTTP Group", "priority": 25,
                                              "members": [ALICE], "capRule": {"type": "limit", "costCap": 200.0}},
                                        role="admin", email=ADMIN, csrf=True)
        self.assertEqual(code_ok, 200)
        self.assertEqual(payload_ok["data"]["group"]["id"], "http-grp")


class DrillDownCustomRangeAndPerfScenarioTest(ScenarioBase):
    """Scenario 7: Project/Group hierarchical drill-downs (including inherited IAM groups), custom date ranges on
    project-caps/groups/usage, and concurrent status + shared IAM cache performance."""

    MANAGED_PROJECTS = ("hub-proj", "spoke-a")
    WORKSPACE_PROJECTS = ("hub-proj", "spoke-a")

    def test_project_caps_and_groups_drilldown_and_custom_date_ranges(self):
        # Window 1 (Nov 5): Alice uses gemini-3.8-flash on hub-proj ($10 = 4M output tokens)
        self.state.atoms.append(fact(
            ALICE, "antigravity", "gemini-3.8-flash", "2026-11-05T08:00:00Z",
            requests=4, input_tokens=0, output_tokens=4_000_000, project="hub-proj",
        ))
        # Window 2 (Nov 18): Alice uses gemini-2.5-pro on hub-proj ($25 = 10M output), Bob uses gemini-3.8-flash on spoke-a ($15 = 6M output)
        self.state.atoms.append(fact(
            ALICE, "antigravity", "gemini-2.5-pro", "2026-11-18T08:00:00Z",
            requests=10, input_tokens=0, output_tokens=10_000_000, project="hub-proj",
        ))
        self.state.atoms.append(fact(
            BOB, "antigravity", "gemini-3.8-flash", "2026-11-18T09:00:00Z",
            requests=6, input_tokens=0, output_tokens=6_000_000, project="spoke-a",
        ))

        # Manual Caps group containing Alice & Bob
        caps_groups.save_group(self.ctx(body={
            "id": "eng-core",
            "name": "Engineering Core",
            "priority": 20,
            "members": [ALICE, BOB],
            "capRule": {"type": "limit", "costCap": 200.0},
        }))
        # Inherited GCP IAM / Cloud Identity group (not materialized in /v1/groups) containing Alice
        self.state.discovered_cloud_identity_groups = [{
            "email": "corp-org@example.com",
            "display_name": "CORP_ORG",
            "member_count": 2,
            "members": [ALICE, CAROL],
        }]
        self.iam_policies = {
            "hub-proj": {
                "bindings": [{"role": "roles/discoveryengine.user", "members": ["group:corp-org@example.com"]}],
            },
        }

        # 1. Project drill-down (default calendar month = Nov 1..20)
        pc = caps_control.project_caps(self.ctx())
        by_pid = {p["projectId"]: p for p in pc["projects"]}
        hub = by_pid["hub-proj"]
        spoke = by_pid["spoke-a"]

        self.assertEqual([m["model"] for m in hub["topModels"]], ["gemini-2.5-pro", "gemini-3.8-flash"])
        self.assertAlmostEqual(hub["topModels"][0]["cost"], 25.0, places=4)
        self.assertAlmostEqual(hub["topModels"][1]["cost"], 10.0, places=4)
        self.assertEqual([u["email"] for u in hub["users"]], [ALICE])
        self.assertEqual(hub["users"][0]["groups"], ["Engineering Core", "CORP_ORG"])
        self.assertEqual({g["groupId"] for g in hub["groups"]}, {"eng-core", "corp-org"})
        corp_hub = next(g for g in hub["groups"] if g["groupId"] == "corp-org")
        self.assertTrue(corp_hub["inherited"])
        self.assertTrue(corp_hub["iamBound"])
        self.assertAlmostEqual(corp_hub["spent"], 35.0, places=4)
        self.assertEqual([u["email"] for u in corp_hub["users"]], [ALICE])

        self.assertAlmostEqual(spoke["spent"], 15.0, places=4)
        self.assertEqual([u["email"] for u in spoke["users"]], [BOB])

        # 2. Custom date range on project-caps (Nov 1..10 isolates ONLY Nov 5 fact!)
        pc_early = caps_control.project_caps(self.ctx(params={"start": "2026-11-01", "end": "2026-11-10"}))
        early_by_pid = {p["projectId"]: p for p in pc_early["projects"]}
        self.assertTrue(pc_early["range"]["custom"])
        self.assertAlmostEqual(early_by_pid["hub-proj"]["spent"], 10.0, places=4)
        self.assertEqual([m["model"] for m in early_by_pid["hub-proj"]["topModels"]], ["gemini-3.8-flash"])
        self.assertEqual(early_by_pid["spoke-a"]["spent"], 0.0)
        self.assertEqual(early_by_pid["spoke-a"]["users"], [])

        # 3. Group drill-down (both manual eng-core AND inherited CORP_ORG have models[] and memberUsage[])
        grp = caps_groups.list_groups(self.ctx())
        g_by_id = {g["id"]: g for g in grp["groups"]}
        self.assertIn("eng-core", g_by_id)
        self.assertIn("corp-org", g_by_id)

        eng = g_by_id["eng-core"]
        self.assertEqual([m["model"] for m in eng["models"]], ["gemini-2.5-pro", "gemini-3.8-flash"])
        self.assertAlmostEqual(eng["models"][0]["cost"], 25.0, places=4)
        self.assertAlmostEqual(eng["models"][1]["cost"], 25.0, places=4)  # Alice $10 + Bob $15
        self.assertEqual([mu["email"] for mu in eng["memberUsage"]], [ALICE, BOB])
        self.assertAlmostEqual(eng["memberUsage"][0]["cost"], 35.0, places=4)
        self.assertEqual([m["model"] for m in eng["memberUsage"][0]["models"]], ["gemini-2.5-pro", "gemini-3.8-flash"])

        corp = g_by_id["corp-org"]
        self.assertTrue(corp["inherited"])
        self.assertIsNotNone(corp["usage"])
        self.assertAlmostEqual(corp["usage"]["estimatedCost"], 35.0, places=4)
        self.assertEqual([m["model"] for m in corp["models"]], ["gemini-2.5-pro", "gemini-3.8-flash"])
        self.assertEqual([mu["email"] for mu in corp["memberUsage"]], [ALICE, CAROL])
        self.assertAlmostEqual(corp["memberUsage"][0]["cost"], 35.0, places=4)
        self.assertEqual(corp["memberUsage"][1]["cost"], 0.0)

        # 4. Custom date range on /groups (Nov 1..10 shows only Nov 5 spend for eng-core and corp-org)
        grp_early = caps_groups.list_groups(self.ctx(params={"start": "2026-11-01", "end": "2026-11-10"}))
        g_early = {g["id"]: g for g in grp_early["groups"]}
        self.assertTrue(grp_early["range"]["custom"])
        self.assertAlmostEqual(g_early["eng-core"]["usage"]["estimatedCost"], 10.0, places=4)
        self.assertEqual([m["model"] for m in g_early["eng-core"]["models"]], ["gemini-3.8-flash"])
        self.assertAlmostEqual(g_early["corp-org"]["usage"]["estimatedCost"], 10.0, places=4)

        # 5. Historical usage custom date range returns per-user + per-model (byModel) + per-project (byProject)
        hist = caps_governance.historical_usage(self.ctx(params={"start": "2026-11-15", "end": "2026-11-20"}))
        self.assertEqual(hist["start"], "2026-11-15")
        self.assertEqual(hist["end"], "2026-11-20")
        self.assertEqual([u["email"] for u in hist["users"]], [ALICE, BOB])
        self.assertEqual([m["model"] for m in hist["byModel"]], ["gemini-2.5-pro", "gemini-3.8-flash"])
        self.assertAlmostEqual(hist["byModel"][0]["cost"], 25.0, places=4)
        self.assertAlmostEqual(hist["byModel"][1]["cost"], 15.0, places=4)
        p_map = {p["projectId"]: p for p in hist["byProject"]}
        self.assertEqual(set(p_map.keys()), {"hub-proj", "spoke-a"})
        self.assertAlmostEqual(p_map["hub-proj"]["cost"], 25.0, places=4)
        self.assertEqual(p_map["hub-proj"]["topModels"][0]["model"], "gemini-2.5-pro")
        self.assertAlmostEqual(p_map["spoke-a"]["cost"], 15.0, places=4)
        self.assertEqual(hist["users"][0]["projects"], ["hub-proj"])
        self.assertEqual(hist["users"][1]["projects"], ["spoke-a"])

    def test_status_runs_metadata_logging_concurrently_and_caches_iam_policy(self):
        # Verify status() overlaps compute_status() and dev_tools_logging_status() in parallel threads
        started = threading.Event()
        overlapped = {"yes": False}
        orig_compute = caps_governance.compute_status

        def slow_meta(_ctx):
            started.wait(timeout=2.0)
            overlapped["yes"] = True
            return {"checked": True, "missingLocations": [], "enabledLocations": ["global"]}

        def signaling_compute(ctx, *args, **kwargs):
            started.set()
            return orig_compute(ctx, *args, **kwargs)

        with mock.patch.object(caps_governance, "compute_status", side_effect=signaling_compute), \
             mock.patch.object(governance, "dev_tools_logging_status", side_effect=slow_meta):
            st = caps_governance.status(self.ctx())
        self.assertTrue(overlapped["yes"])
        self.assertTrue(st["prerequisites"]["metadataLogging"]["checked"])

        # Verify cached_project_iam_policy deduplicates getIamPolicy calls across eligible_users & group discovery
        iam_calls = []

        class Gcp:  # Name matches live Gcp client so single-flight IAM cache activates
            eligible_discovery_enabled = True

            @staticmethod
            def request(method, url, **_kwargs):
                iam_calls.append(url)
                return {"bindings": [{"role": "roles/discoveryengine.user", "members": ["group:eng@example.com"]}]}, {}

        from controlplane.cache import TTLCache
        c = self.ctx(eligible_discovery=True)
        c.app.gcp = Gcp()
        c.app.cache = TTLCache()
        caps_governance.eligible_users(c)
        caps_groups._discover_iam_groups_core(c, existing_groups=())  # pylint: disable=protected-access
        # Two workspace projects -> exactly 2 getIamPolicy calls total (zero duplicates on second caller!)
        self.assertEqual(len(iam_calls), 2)


if __name__ == "__main__":
    unittest.main()
