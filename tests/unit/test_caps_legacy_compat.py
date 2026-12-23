"""Comprehensive regression & legacy Stage-1 Caps API (v1.4.12) backward-compatibility tests for Phase 1 fixes:

- Bug #2: credit_budget no double credit deduction + runtime exclude_included_quota toggle (v1.5.0 bill_all default,
          overage_only toggle, and legacy v1.4.12 400-fallback stripping exclude_included_quota cleanly)
- Bug #3: models.py preserving Caps list_cost, Antigravity cached tokens, costBasis & quotaBreakdown (v1.5.0 & v1.4.12)
- Bug #4: caps_chargeback.py ?surface=antigravity scoping + legacy v1.4.12 (ignore & 400-retry) zero byProject pollution
          with strict integer-cent invariant sum(people) == sum(units) == sum(projects) == total
- Bug #5: caps_budgets.py preserving project cap services/exceptions/currency on save_budgets & apply_spend_caps
          even against legacy v1.4.12 Caps API (which resets omitted fields)
- Bug #6: users.py list_users & detail passing price_map so includedListValue is always populated
"""

from __future__ import annotations

import copy
import datetime as dt
import unittest
from types import SimpleNamespace
from unittest import mock

import support  # noqa: F401
from fake_caps_api import API_KEY, FakeCapsState, fact, start_fake_caps

from controlplane import timeutil
from controlplane.caps_client import CapsClient
from controlplane.httpkit import ApiError
from controlplane.security import Identity, uid_for
from controlplane.settings_store import AuxDocStore, MemoryStore, SettingsManager
from controlplane.services import (
    caps_budgets,
    caps_chargeback,
    caps_governance,
    chargeback,
    gemini_enterprise,
    governance,
    models,
    monitoring,
    org_model,
    pricing_sync,
    system,
    users,
)

NOW = dt.datetime(2026, 11, 20, 3, 0, tzinfo=dt.timezone.utc)
ADMIN = "admin@example.com"
ALICE = "alice@example.com"
BOB = "bob@example.com"


class _StubOrg:
    def __init__(self):
        self.version, self.updated_at, self.updated_by, self.source = 1, None, None, {}
        self.units = {
            "u_root": {"id": "u_root", "name": "Company", "parent": None, "path": "Company", "costCenter": "", "depth": 0},
            "u_eng": {"id": "u_eng", "name": "Engineering", "parent": "u_root", "path": "Company/Engineering",
                      "costCenter": "CC-ENG", "depth": 1},
        }
        self.members = {ALICE: "u_eng", BOB: "u_eng"}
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
        return ["u_root", "u_eng"]

    def unit_for(self, person, project, labels=None, label_key=""):  # pylint: disable=unused-argument
        if person in self.members:
            return self.members[person], "member"
        return org_model.UNASSIGNED, "unassigned"


class _CapsCompatBase(unittest.TestCase):
    LEGACY_V1412 = False
    LEGACY_REJECT_SURFACE = False
    POLICY_OVERRIDES = {}
    GOVERNANCE_SETTINGS = {}

    def setUp(self):
        state = FakeCapsState(legacy_v1412=self.LEGACY_V1412, legacy_reject_surface=self.LEGACY_REJECT_SURFACE)
        state.unit_price = {"input": 0.3, "output": 2.5, "cached": 0.03}
        state.managed_projects = {"hub-proj", "proj-agy", "proj-vertex"}
        state.hub_project = "hub-proj"
        state.policy.update({
            "cost_cap": 100.0,
            "token_cap": 0,
            "request_cap": 0,
            "currency": "USD",
            "enforcement_mode": "manual",
            **self.POLICY_OVERRIDES,
        })
        self.server, self.state, self.base = start_fake_caps(state)
        self.client = CapsClient(self.base, API_KEY, environ={}, sleep=lambda s: None)
        self.audit = []
        self.mem_store = MemoryStore()
        self.aux_store = AuxDocStore(self.mem_store)
        gov = {
            "enforcement_backend": "iam_deny",
            "credit_source": "fixed",
            "cost_cap": self.state.policy["cost_cap"],
            "enforcement_mode": "manual",
            **self.GOVERNANCE_SETTINGS,
        }
        s = support.make_settings(governance=gov)
        s["workspace"]["project_id"] = "hub-proj"
        s["workspace"]["projects"] = ["hub-proj", "proj-agy", "proj-vertex"]
        s["modules"].update({"antigravity": True, "users": True, "chargeback": True, "model_usage": True})
        s["security"]["admins"] = [ADMIN]
        self.mgr = SettingsManager(copy.deepcopy(s), self.mem_store)
        self.patchers = [
            mock.patch.object(governance, "utcnow", return_value=NOW),
            mock.patch.object(governance, "dev_tools_logging_status",
                              return_value={"checked": False, "missingLocations": [], "enabledLocations": []}),
            mock.patch.object(governance, "license_credits", return_value={}),
            mock.patch.object(org_model, "load", side_effect=lambda c: _StubOrg()),
            mock.patch.object(gemini_enterprise, "license_index",
                              side_effect=lambda c, projects=None: SimpleNamespace(ok=True, people={})),
        ]
        for p in self.patchers:
            p.start()

    def tearDown(self):
        for p in self.patchers:
            p.stop()
        self.server.shutdown()
        self.server.server_close()

    def ctx(self, body=None, params=None, rng=None, settings=None):
        snap, _ = self.mgr.snapshot()
        eff = copy.deepcopy(settings) if settings is not None else snap
        ctx = support.FakeCtx(settings=eff, body=body, params=params, role="admin")
        ctx.identity = Identity(ADMIN, "admin", "iap", "iap:%s" % ADMIN)
        ctx.app.settings = self.mgr
        ctx.app.aux_docs = self.aux_store
        ctx.app.caps_client = self.client
        if rng is not None:
            ctx.range = rng

        def fake_rest(method, url, **kwargs):
            req_body = kwargs.get("json_body") or {}
            if url.endswith("entries:write"):
                for entry in req_body.get("entries") or []:
                    self.audit.append(entry["jsonPayload"])
                return {}
            if url.endswith("entries:list"):
                return {"entries": []}
            return {}

        ctx.rest = fake_rest
        return ctx


class QuotaToggleAndCreditDedupV150Test(_CapsCompatBase):
    """Bug #2 on Caps API v1.5.0: bill_all default, runtime toggle, and zero double credit deduction."""

    POLICY_OVERRIDES = {"cost_cap": 20.0}

    def test_v150_default_bill_all_and_runtime_toggle_to_overage_only(self):
        # Alice: 20M input + 4M output REGULAR_QUOTA -> list value = $6 + $10 = $16.00
        self.state.atoms.append(fact(
            ALICE, "antigravity", "gemini-3.8-flash", "2026-11-18T05:00:00Z",
            requests=100, input_tokens=20_000_000, output_tokens=4_000_000,
            project="hub-proj", traffic="included_quota",
        ))
        # Default v1.5.0 policy: exclude_included_quota=False -> bill_all!
        st = caps_governance.status(self.ctx())
        self.assertTrue(st["policy"]["quotaToggleSupported"])
        self.assertFalse(st["policy"]["excludeIncludedQuota"])
        self.assertEqual(st["policy"]["includedQuotaMode"], "bill_all")
        a = {u["email"]: u for u in st["users"]}[ALICE]
        self.assertAlmostEqual(a["estimatedCost"], 16.0, places=4)
        self.assertEqual(a["costBasis"], "list_price")
        self.assertEqual(a["quotaBreakdown"]["mode"], "bill_all")
        self.assertFalse(a["quotaBreakdown"]["excludeIncludedQuota"])
        self.assertEqual(a["quotaBreakdown"]["includedTokens"], 24_000_000)
        self.assertAlmostEqual(a["quotaBreakdown"]["includedListValue"], 16.0, places=4)
        self.assertAlmostEqual(a["quotaBreakdown"]["includedBilledCost"], 16.0, places=4)
        self.assertAlmostEqual(a["quotaBreakdown"]["includedWaivedCost"], 0.0, places=4)
        self.assertAlmostEqual(a["quotaBreakdown"]["overageCost"], 0.0, places=4)

        # Toggle exclude_included_quota=True via Settings API -> syncs PUT /v1/caps/policy!
        system.settings_post(self.ctx(body={"section": "governance", "values": {"exclude_included_quota": True}}))
        self.assertTrue(self.state.policy["exclude_included_quota"])

        st2 = caps_governance.status(self.ctx())
        self.assertTrue(st2["policy"]["quotaToggleSupported"])
        self.assertTrue(st2["policy"]["excludeIncludedQuota"])
        self.assertEqual(st2["policy"]["includedQuotaMode"], "overage_only")
        a2 = {u["email"]: u for u in st2["users"]}[ALICE]
        self.assertAlmostEqual(a2["estimatedCost"], 0.0, places=4)
        self.assertEqual(a2["costBasis"], "included_quota")
        self.assertEqual(a2["quotaBreakdown"]["mode"], "overage_only")
        self.assertAlmostEqual(a2["quotaBreakdown"]["includedBilledCost"], 0.0, places=4)
        self.assertAlmostEqual(a2["quotaBreakdown"]["includedWaivedCost"], 16.0, places=4)
        self.assertAlmostEqual(st2["totals"]["includedWaivedCost"], 16.0, places=4)

    def test_credit_budget_does_not_double_deduct_when_included_waived_at_source(self):
        # User has REGULAR_QUOTA ($16 list value) + Gemini OVERAGE_QUOTA ($10 list value = 4M output * $2.50/1M).
        self.state.atoms.extend([
            fact(ALICE, "antigravity", "gemini-3.8-flash", "2026-11-18T05:00:00Z",
                 requests=50, input_tokens=20_000_000, output_tokens=4_000_000,
                 project="hub-proj", traffic="included_quota"),
            fact(ALICE, "antigravity", "gemini-3.8-flash", "2026-11-19T05:00:00Z",
                 requests=20, input_tokens=0, output_tokens=4_000_000,
                 project="hub-proj", traffic="overage"),
        ])
        s = copy.deepcopy(self.mgr.snapshot()[0])
        s["governance"]["antigravity"].update({
            "cap_model": "credit_budget",
            "credit_per_user_month": 12.0,   # $3/week
            "paid_budget_month": 50.0,
        })

        # 1. With exclude_included_quota=True (waived at source): credit_ledger MUST NOT subtract $3/week again!
        self.state.policy["exclude_included_quota"] = True
        self.client.invalidate()
        st_waived = caps_governance.status(self.ctx(settings=s))
        a_waived = {u["email"]: u for u in st_waived["users"]}[ALICE]
        self.assertAlmostEqual(a_waived["credit"]["paidMonth"], 10.0, places=4)
        self.assertAlmostEqual(a_waived["credit"]["freeMonth"], 0.0, places=4)
        self.assertTrue(a_waived["credit"].get("creditSkippedWaived"))

        # 2. With exclude_included_quota=False (bill_all: total $26 billed): weekly $3 credit applies ONCE ($23 paid)!
        self.state.policy["exclude_included_quota"] = False
        self.client.invalidate()
        st_bill_all = caps_governance.status(self.ctx(settings=s))
        a_all = {u["email"]: u for u in st_bill_all["users"]}[ALICE]
        self.assertAlmostEqual(a_all["credit"]["freeMonth"], 3.0, places=4)
        self.assertAlmostEqual(a_all["credit"]["paidMonth"], 23.0, places=4)


class LegacyV1412CompatTest(_CapsCompatBase):
    """Strict Stage-1 Caps API v1.4.12 backward compatibility: ZERO errors across policy, status, credit, models,
    chargeback, budgets, and users."""

    LEGACY_V1412 = True
    POLICY_OVERRIDES = {"cost_cap": 20.0}

    def test_legacy_v1412_policy_toggle_fallback_and_quota_breakdown_from_by_traffic(self):
        self.state.atoms.extend([
            fact(ALICE, "antigravity", "gemini-3.8-flash", "2026-11-18T05:00:00Z",
                 requests=60, input_tokens=20_000_000, output_tokens=4_000_000,
                 project="hub-proj", traffic="included_quota"),
            fact(BOB, "antigravity", "gemini-3.8-flash", "2026-11-18T06:00:00Z",
                 requests=20, input_tokens=0, output_tokens=4_000_000,
                 project="hub-proj", traffic="overage"),
        ])
        # 1. status() succeeds with quotaToggleSupported=False and full quotaBreakdown computed via by_traffic + price_map
        ctx = self.ctx()
        st = caps_governance.status(ctx)
        self.assertFalse(st["policy"]["quotaToggleSupported"])
        self.assertFalse(st["policy"]["excludeIncludedQuota"])
        by_email = {u["email"]: u for u in st["users"]}
        self.assertEqual(by_email[ALICE]["costBasis"], "included_quota")
        self.assertAlmostEqual(by_email[ALICE]["estimatedCost"], 0.0, places=4)
        self.assertAlmostEqual(by_email[ALICE]["quotaBreakdown"]["includedListValue"], 16.0, places=4)
        self.assertAlmostEqual(by_email[ALICE]["quotaBreakdown"]["includedWaivedCost"], 16.0, places=4)
        self.assertAlmostEqual(by_email[BOB]["estimatedCost"], 10.0, places=4)

        # 2. Saving settings with exclude_included_quota + token_cap against legacy v1.4.12 (400 on unknown field):
        #    MUST strip exclude_included_quota, succeed cleanly on token_cap, and emit non-fatal warning!
        save_ctx = self.ctx(body={"section": "governance",
                                  "values": {"token_cap": 5000000, "exclude_included_quota": True}})
        system.settings_post(save_ctx)
        self.assertEqual(self.state.policy["token_cap"], 5000000)
        self.assertNotIn("exclude_included_quota", self.state.policy)
        self.assertTrue(any(w["code"] == "legacy_caps_api" for w in save_ctx.warnings))

        # 3. Saving ONLY exclude_included_quota against legacy v1.4.12: MUST NOT raise 400 or 503!
        only_ctx = self.ctx(body={"section": "governance", "values": {"exclude_included_quota": False}})
        system.settings_post(only_ctx)
        self.assertTrue(any(w["code"] == "legacy_caps_api" for w in only_ctx.warnings))

    def test_legacy_v1412_credit_budget_prevents_double_credit_deduction(self):
        self.state.atoms.extend([
            fact(ALICE, "antigravity", "gemini-3.8-flash", "2026-11-18T05:00:00Z",
                 requests=50, input_tokens=20_000_000, output_tokens=4_000_000,
                 project="hub-proj", traffic="included_quota"),
            fact(ALICE, "antigravity", "gemini-3.8-flash", "2026-11-19T05:00:00Z",
                 requests=20, input_tokens=0, output_tokens=4_000_000,
                 project="hub-proj", traffic="overage"),
        ])
        s = copy.deepcopy(self.mgr.snapshot()[0])
        s["governance"]["antigravity"].update({
            "cap_model": "credit_budget", "credit_per_user_month": 12.0, "paid_budget_month": 50.0,
        })
        st = caps_governance.status(self.ctx(settings=s))
        a = {u["email"]: u for u in st["users"]}[ALICE]
        self.assertAlmostEqual(a["credit"]["paidMonth"], 10.0, places=4)
        self.assertAlmostEqual(a["credit"]["freeMonth"], 0.0, places=4)

    def test_legacy_v1412_chargeback_strips_non_antigravity_projects_and_preserves_invariants(self):
        # Bob uses Antigravity on proj-agy ($2.50 = 1M out) AND Gemini Platform on proj-vertex ($25.00 = 10M out).
        self.state.atoms.extend([
            fact(BOB, "antigravity", "claude-sonnet-5-5", "2026-11-10T05:00:00Z",
                 requests=2, input_tokens=0, output_tokens=1_000_000, project="proj-agy"),
            fact(BOB, "gemini_platform", "gemini-3.8-pro", "2026-11-11T05:00:00Z",
                 requests=8, input_tokens=0, output_tokens=10_000_000, project="proj-vertex"),
        ])
        ctx = self.ctx()
        model = chargeback.build(ctx, "2026-11")
        proj_ids = {p["project"] for p in model["summary"]["projects"]}
        self.assertEqual(proj_ids, {"proj-agy"})
        self.assertNotIn("proj-vertex", proj_ids)
        bob = next(u for u in model["users"] if u["person"] == BOB)
        self.assertAlmostEqual(bob["cost"], 2.5, places=2)
        self.assertEqual(bob["requests"], 2)
        self.assertEqual(bob["tokens"], 1_000_000)
        p_row = model["summary"]["projects"][0]
        self.assertAlmostEqual(p_row["cost"], 2.5, places=2)
        self.assertEqual(p_row["requests"], 2)
        self.assertEqual(p_row["tokens"], 1_000_000)
        self.assertTrue(any(w["code"] == "scope_filtered" for w in ctx.warnings))

    def test_legacy_v1412_project_caps_preserve_services_exceptions_and_currency(self):
        # Pre-existing custom project cap in Caps API v1.4.12 with non-USD currency (KRW: monthly_usd=None, amount=500000.0)
        self.state.project_caps["hub-proj"] = {
            "project_id": "hub-proj",
            "monthly_usd": None,
            "amount": 500000.0,
            "currency": "KRW",
            "action": "hard_cap",
            "services": ["antigravity"],
            "exceptions": ["vip@example.com", "svc@proj.iam.gserviceaccount.com"],
        }
        s = copy.deepcopy(self.mgr.snapshot()[0])
        s["governance"]["antigravity"]["spend_caps"] = True
        ctx_no_fx = self.ctx(body={"nodes": [{"scope": "project", "project": "hub-proj", "monthlyPaidUsd": 750.0,
                                              "action": "hard_cap"}]}, settings=s)
        # Without an FX rate, syncing a USD budget into a KRW cap must be refused (never write $750 as 750 KRW).
        with self.assertRaises(ApiError) as cm_fx:
            caps_budgets.save_budgets(ctx_no_fx)
        self.assertEqual(cm_fx.exception.code, "conflict")
        self.assertEqual((cm_fx.exception.details or {}).get("reason"), "fx_unavailable")
        self.assertEqual(self.state.project_caps["hub-proj"]["amount"], 500000.0)

        # With FX rate (1 USD = 1350 KRW), $750 converts to 1,012,500 KRW while preserving services/exceptions.
        self.mgr.mutate_pricing(
            lambda st: st.update({"fx": {"rates": {"KRW": {"rate": 1350.0, "source": "test"}}}}),
            "admin@example.com",
        )
        ctx = self.ctx(body={"nodes": [{"scope": "project", "project": "hub-proj", "monthlyPaidUsd": 750.0,
                                        "action": "hard_cap"}]}, settings=s)
        caps_budgets.save_budgets(ctx)
        saved = self.state.project_caps["hub-proj"]
        self.assertIsNone(saved["monthly_usd"])
        self.assertEqual(saved["amount"], 1012500.0)
        self.assertEqual(saved["services"], ["antigravity"])
        self.assertEqual(saved["exceptions"], ["vip@example.com", "svc@proj.iam.gserviceaccount.com"])
        self.assertEqual(saved["currency"], "KRW")
        put_writes = [b for m, p, b in self.state.writes if m == "PUT" and p == "/v1/caps/projects/hub-proj"]
        self.assertEqual(put_writes[-1].get("amount"), 1012500.0)
        self.assertEqual(put_writes[-1].get("currency"), "KRW")
        self.assertNotIn("monthly_usd", put_writes[-1])

        # apply_spend_caps MUST also send converted amount+currency and preserve services/exceptions!
        ctx2 = self.ctx(body={"dryRun": False}, settings=s)
        caps_budgets.apply_spend_caps(ctx2)
        applied = self.state.project_caps["hub-proj"]
        self.assertEqual(applied["amount"], 1012500.0)
        self.assertEqual(applied["services"], ["antigravity"])
        self.assertEqual(applied["exceptions"], ["vip@example.com", "svc@proj.iam.gserviceaccount.com"])
        self.assertEqual(applied["currency"], "KRW")

        # Explicit override on node updates services/exceptions (including explicit [] to clear exceptions)
        ctx3 = self.ctx(body={"nodes": [{"scope": "project", "project": "hub-proj", "monthlyPaidUsd": 750.0,
                                         "action": "hard_cap", "services": ["antigravity", "gemini_platform"],
                                         "exceptions": []}]}, settings=s)
        caps_budgets.save_budgets(ctx3)
        overridden = self.state.project_caps["hub-proj"]
        self.assertEqual(overridden["services"], ["antigravity", "gemini_platform"])
        self.assertEqual(overridden["exceptions"], [])

    def test_legacy_v1412_chargeback_populates_quota_breakdown_and_cost_basis(self):
        self.state.atoms.extend([
            fact(ALICE, "antigravity", "gemini-3.8-flash", "2026-11-10T05:00:00Z",
                 requests=50, input_tokens=20_000_000, output_tokens=4_000_000,
                 project="hub-proj", traffic="included_quota"),
            fact(BOB, "antigravity", "gemini-3.8-flash", "2026-11-10T06:00:00Z",
                 requests=20, input_tokens=10_000_000, output_tokens=2_000_000,
                 project="hub-proj", traffic="included_quota"),
            fact(BOB, "antigravity", "gemini-3.8-flash", "2026-11-11T06:00:00Z",
                 requests=10, input_tokens=0, output_tokens=4_000_000,
                 project="hub-proj", traffic="overage"),
        ])
        report = caps_chargeback.billing_report(self.ctx(), "2026-11")
        by_email = {u["email"]: u for u in report["users"]}
        self.assertEqual(by_email[ALICE]["costBasis"], "included_quota")
        self.assertIsNotNone(by_email[ALICE]["quotaBreakdown"])
        self.assertAlmostEqual(by_email[ALICE]["quotaBreakdown"]["includedListValue"], 16.0, places=4)
        self.assertEqual(by_email[BOB]["costBasis"], "mixed")
        self.assertAlmostEqual(by_email[BOB]["quotaBreakdown"]["includedListValue"], 8.0, places=4)
        self.assertAlmostEqual(by_email[BOB]["quotaBreakdown"]["overageCost"], 10.0, places=4)
        self.assertIsNotNone(report["totals"].get("quotaBreakdown"))
        self.assertAlmostEqual(report["totals"]["quotaBreakdown"]["includedListValue"], 24.0, places=4)

    def test_legacy_v1412_users_list_and_detail_populate_included_list_value_standalone(self):
        # Do NOT call caps_governance.status() first — users.py must fetch price_map itself!
        self.state.atoms.append(fact(
            ALICE, "antigravity", "gemini-3.8-flash", "2026-11-18T05:00:00Z",
            requests=100, input_tokens=20_000_000, output_tokens=4_000_000,
            project="hub-proj", traffic="included_quota",
        ))
        rng = timeutil.parse_range({"start": "2026-11-15", "end": "2026-11-20"}, "UTC", 7)
        u_ctx = self.ctx(params={"start": "2026-11-15", "end": "2026-11-20"}, rng=rng)
        ulist = users.list_users(u_ctx)
        alice_row = next(u for u in ulist["users"] if u["email"] == ALICE)
        self.assertAlmostEqual(alice_row["quotaBreakdown"]["includedListValue"], 16.0, places=4)
        self.assertAlmostEqual(alice_row["byModel"][0]["includedListValue"], 16.0, places=4)

        # Standalone user detail (fresh client cache)
        self.client.invalidate()
        d_ctx = self.ctx(params={"uid": uid_for(ALICE), "email": ALICE, "part": "core",
                                 "start": "2026-11-15", "end": "2026-11-20"}, rng=rng)
        det = users.detail(d_ctx)
        self.assertAlmostEqual(det["modelTotals"]["quotaBreakdown"]["includedListValue"], 16.0, places=4)
        self.assertAlmostEqual(det["antigravity"]["byModel"][0]["includedListValue"], 16.0, places=4)


class LegacyV1412StrictSurfaceRejectTest(_CapsCompatBase):
    """Legacy Caps API v1.4.12 returning HTTP 400 on unknown `?surface=` query param on /v1/billing/users."""

    LEGACY_V1412 = True
    LEGACY_REJECT_SURFACE = True

    def test_billing_users_retries_without_surface_on_400_and_isolates_antigravity_projects(self):
        self.state.atoms.extend([
            fact(BOB, "antigravity", "claude-sonnet-5-5", "2026-11-10T05:00:00Z",
                 requests=3, input_tokens=0, output_tokens=2_000_000, project="proj-agy"),
            fact(BOB, "gemini_platform", "gemini-3.8-pro", "2026-11-11T05:00:00Z",
                 requests=9, input_tokens=0, output_tokens=8_000_000, project="proj-vertex"),
        ])
        ctx = self.ctx()
        model = chargeback.build(ctx, "2026-11")
        billing_calls = [q for m, p, q in self.state.calls if p == "/v1/billing/users"]
        self.assertEqual(billing_calls[0].get("surface"), "antigravity")
        self.assertNotIn("surface", billing_calls[1])
        self.assertEqual([p["project"] for p in model["summary"]["projects"]], ["proj-agy"])
        self.assertAlmostEqual(model["summary"]["projects"][0]["cost"], 5.0, places=2)


class ModelsCachedTokensAndListCostTest(_CapsCompatBase):
    """Bug #3: models.py preserves Caps list_cost, subtracts cached tokens from Antigravity prompt, and surfaces
    costBasis + quotaBreakdown on both usage() and detail()."""

    def test_antigravity_cached_tokens_and_authoritative_caps_list_cost(self):
        # 10M input (6M cached, 4M uncached) + 1M output -> Caps list_cost = (4*0.3 + 6*0.03 + 1*2.5) = $3.88
        # Buggy old code multiplied full 10M * 0.3 + 1M * 2.5 = $5.50 and reported cached=0!
        self.state.atoms.append(fact(
            ALICE, "antigravity", "gemini-3.8-flash", "2026-11-18T05:00:00Z",
            requests=10, input_tokens=10_000_000, output_tokens=1_000_000, cached_tokens=6_000_000,
            project="hub-proj", traffic="overage",
        ))
        # Included-quota-only model with exclude_included_quota=True -> Caps list_cost = $0.0!
        self.state.policy["exclude_included_quota"] = True
        self.state.atoms.append(fact(
            BOB, "antigravity", "claude-sonnet-5-5", "2026-11-18T06:00:00Z",
            requests=5, input_tokens=4_000_000, output_tokens=1_000_000, cached_tokens=2_000_000,
            project="hub-proj", traffic="included_quota",
        ))
        rng = timeutil.parse_range({"start": "2026-11-15", "end": "2026-11-20"}, "UTC", 7)
        ctx = self.ctx(params={"model": "gemini-3.8-flash"}, rng=rng)
        rates = {
            "gemini-3.8-flash": {"input": 0.3, "output": 2.5, "cached": 0.03},
            "claude-sonnet-5.5": {"input": 3.0, "output": 15.0, "cached": 0.3},
        }
        with mock.patch.object(monitoring, "token_counts", return_value=({}, True)), \
                mock.patch.object(monitoring, "invocation_counts", return_value={}), \
                mock.patch.object(pricing_sync, "effective_token_rates", return_value=(rates, "USD", None)):
            u = models.usage(ctx)
            by_key = {m["key"]: m for m in u["models"]}

            # Gemini 3.8 Flash: cached=6M subtracted from input (4M uncached), authoritative Caps list_cost=$3.88
            gf = by_key["gemini-3.8-flash"]
            self.assertEqual(gf["tokens"]["input"], 4_000_000)
            self.assertEqual(gf["tokens"]["cached"], 6_000_000)
            self.assertEqual(gf["tokens"]["output"], 1_000_000)
            self.assertEqual(gf["tokens"]["total"], 11_000_000)
            self.assertAlmostEqual(gf["cost"], 3.88, places=2)
            self.assertEqual(gf["costBasis"], "list_price")
            self.assertIsNotNone(gf["quotaBreakdown"])
            self.assertEqual(gf["quotaBreakdown"]["overageTokens"], 11_000_000)

            # Claude Sonnet 5.5: 100% included_quota waived -> Caps list_cost=$0.0, NOT $27!
            cs = by_key["claude-sonnet-5.5"]
            self.assertEqual(cs["tokens"]["input"], 2_000_000)
            self.assertEqual(cs["tokens"]["cached"], 2_000_000)
            self.assertAlmostEqual(cs["cost"], 0.0, places=2)
            self.assertEqual(cs["costBasis"], "included_quota")
            self.assertEqual(cs["quotaBreakdown"]["includedTokens"], 5_000_000)
            self.assertTrue(all((s["cost"] or 0.0) == 0.0 for s in cs["skus"]))

            # Model detail also preserves cached trend series, costBasis & quotaBreakdown
            det = models.detail(ctx)
            self.assertAlmostEqual(det["model"]["cost"], 3.88, places=2)
            self.assertEqual(det["model"]["costBasis"], "list_price")
            self.assertIsNotNone(det["model"]["quotaBreakdown"])
            series_map = {s["key"]: sum(s["values"]) for s in det["trends"]["tokens"]["series"]}
            self.assertEqual(series_map["input"], 4_000_000)
            self.assertEqual(series_map["cached"], 6_000_000)
            self.assertEqual(series_map["output"], 1_000_000)
            self.assertTrue(det["topUsers"])
            self.assertIsNotNone(det["topUsers"][0]["quotaBreakdown"])

    def test_legacy_v1412_models_zero_cost_included_quota_and_cached_tokens(self):
        self.state.legacy_v1412 = True
        self.state.atoms.append(fact(
            ALICE, "antigravity", "gemini-3.8-flash", "2026-11-18T05:00:00Z",
            requests=10, input_tokens=10_000_000, output_tokens=2_000_000, cached_tokens=4_000_000,
            project="hub-proj", traffic="included_quota",
        ))
        rng = timeutil.parse_range({"start": "2026-11-15", "end": "2026-11-20"}, "UTC", 7)
        ctx = self.ctx(params={"model": "gemini-3.8-flash"}, rng=rng)
        rates = {"gemini-3.8-flash": {"input": 0.3, "output": 2.5, "cached": 0.03}}
        with mock.patch.object(monitoring, "token_counts", return_value=({}, True)), \
                mock.patch.object(monitoring, "invocation_counts", return_value={}), \
                mock.patch.object(pricing_sync, "effective_token_rates", return_value=(rates, "USD", None)):
            u = models.usage(ctx)
            gf = {m["key"]: m for m in u["models"]}["gemini-3.8-flash"]
            self.assertEqual(gf["tokens"]["input"], 6_000_000)
            self.assertEqual(gf["tokens"]["cached"], 4_000_000)
            self.assertAlmostEqual(gf["cost"], 0.0, places=2)
            self.assertEqual(gf["costBasis"], "included_quota")
            det = models.detail(ctx)
            self.assertEqual(det["model"]["costBasis"], "included_quota")
            self.assertAlmostEqual(det["topUsers"][0]["quotaBreakdown"]["includedListValue"], 6.92, places=2)


class ChargebackV150SurfaceScopeTest(_CapsCompatBase):
    """Bug #4 on Caps API v1.5.0: ?surface=antigravity scopes projects[] cleanly on server."""

    def test_v150_billing_requests_surface_antigravity_and_excludes_vertex_projects(self):
        self.state.atoms.extend([
            fact(BOB, "antigravity", "claude-sonnet-5-5", "2026-11-10T05:00:00Z",
                 requests=2, input_tokens=0, output_tokens=1_000_000, project="proj-agy"),
            fact(BOB, "gemini_platform", "gemini-3.8-pro", "2026-11-11T05:00:00Z",
                 requests=8, input_tokens=0, output_tokens=10_000_000, project="proj-vertex"),
        ])
        ctx = self.ctx()
        model = chargeback.build(ctx, "2026-11")
        billing_calls = [q for m, p, q in self.state.calls if p == "/v1/billing/users"]
        self.assertEqual(billing_calls[0].get("surface"), "antigravity")
        self.assertEqual([p["project"] for p in model["summary"]["projects"]], ["proj-agy"])
        self.assertAlmostEqual(model["summary"]["projects"][0]["cost"], 2.5, places=2)
        # Clean server-side scoping emits no scope_filtered warning and makes no extra /v1/usage/users call
        self.assertFalse(any(w["code"] == "scope_filtered" for w in ctx.warnings))
        self.assertEqual(self.state.count("GET", "/v1/usage/users"), 0)

    def test_v150_billing_propagates_included_quota_cost_basis(self):
        self.state.policy["exclude_included_quota"] = True
        self.state.atoms.append(fact(
            ALICE, "antigravity", "gemini-3.8-flash", "2026-11-10T05:00:00Z",
            requests=50, input_tokens=20_000_000, output_tokens=4_000_000,
            project="proj-agy", traffic="included_quota",
        ))
        report = caps_chargeback.billing_report(self.ctx(), "2026-11")
        self.assertEqual(report["costBasis"], "included_quota")
        self.assertEqual(report["users"][0]["costBasis"], "included_quota")
        self.assertAlmostEqual(report["users"][0]["quotaBreakdown"]["includedWaivedCost"], 16.0, places=4)


class MergeQuotaBreakdownsEdgeCaseTest(unittest.TestCase):
    """Unpriced positive-token rows merged with zero-token rows must keep cost None (never collapse to 0.0)."""

    def test_unpriced_positive_tokens_plus_zero_token_row_stays_none(self):
        from controlplane.services import caps_usage
        unpriced = caps_usage.normalize_caps_quota_breakdown({
            "mode": "bill_all", "exclude_included_quota": False,
            "included_quota": {"requests": 2, "input_tokens": 1000, "output_tokens": 500, "cached_tokens": 0,
                               "total_tokens": 1500, "list_cost": None, "billed_cost": None, "waived_cost": 0.0},
            "overage": {"requests": 1, "input_tokens": 500, "output_tokens": 500, "cached_tokens": 0,
                        "total_tokens": 1000, "list_cost": None, "billed_cost": None},
        })
        zero_row = caps_usage.normalize_caps_quota_breakdown({
            "mode": "bill_all", "exclude_included_quota": False,
            "included_quota": {"requests": 0, "input_tokens": 0, "output_tokens": 0, "cached_tokens": 0,
                               "total_tokens": 0, "list_cost": 0.0, "billed_cost": 0.0, "waived_cost": 0.0},
            "overage": {"requests": 0, "input_tokens": 0, "output_tokens": 0, "cached_tokens": 0,
                        "total_tokens": 0, "list_cost": 0.0, "billed_cost": 0.0},
        })
        merged = caps_usage.merge_quota_breakdowns([unpriced, zero_row])
        self.assertIsNone(merged["includedListValue"])
        self.assertIsNone(merged["includedBilledCost"])
        self.assertIsNone(merged["overageCost"])
        self.assertTrue(merged["includedListPartial"])


if __name__ == "__main__":
    unittest.main()
