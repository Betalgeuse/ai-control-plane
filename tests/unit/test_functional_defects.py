"""Regression unit tests for Release 3 functional defects in ACP (DEF-01, DEF-02, DEF-03, DEF-04, DEF-06)."""

from __future__ import annotations

import pathlib
import re
import unittest

import support
from test_caps_control import _StubCapsClient, _make_ctx

from controlplane.services import caps_control, caps_governance
from controlplane.services.caps_governance import uid_for

WEB_ROOT = pathlib.Path(__file__).resolve().parents[2] / "src" / "web" / "assets" / "js"


class _FxSettingsStub:
    """Minimal settings manager returning workspace FX rates for pricing_sync.fx_rate."""

    def __init__(self, rates=None):
        self._rates = dict(rates or {})

    def pricing_state(self):
        return {"fx": {"rates": self._rates}}


class Def01MultiCurrencyProjectCapsTest(unittest.TestCase):
    def _multi_ccy_client(self, *, krw_spend=0.0, krw_spend_usd=0.0):
        return _StubCapsClient(responses={
            "/v1/health": {
                "status": "ok",
                "hub_project": "acme-hub-proj",
                "managed_projects": ["acme-money-spoke", "acme-ai-spoke", "acme-hub-proj"],
            },
            "/v1/caps/policy": {"currency": "USD"},
            "/v1/caps/projects": {
                "period": "2026-12",
                "billing_currency": None,
                "data": [
                    # Deliberately listed first to reproduce the original DEF-01 bug where KRW became top-level currency
                    {
                        "project_id": "acme-money-spoke",
                        "configured": {"amount": 888888.0, "currency": "KRW", "services": ["antigravity"]},
                        "iam_deny_cap": {
                            "state": "CONFIGURED", "enforcement_status": "none",
                            "currency": "KRW", "current_spend": krw_spend, "current_spend_usd": krw_spend_usd,
                        },
                    },
                    {
                        "project_id": "acme-ai-spoke",
                        "configured": {"amount": 100.0, "currency": "USD", "services": ["antigravity"]},
                        "iam_deny_cap": {
                            "state": "CONFIGURED", "enforcement_status": "none",
                            "currency": "USD", "current_spend": 55.53, "current_spend_usd": 55.53,
                            "utilization_pct": 55.53,
                        },
                    },
                    {
                        "project_id": "acme-hub-proj",
                        "configured": None,
                        "iam_deny_cap": {
                            "state": None, "enforcement_status": "none",
                            "currency": "USD", "current_spend": 234.88, "current_spend_usd": 234.88,
                        },
                    },
                ],
            },
        })

    def test_mixed_usd_and_krw_without_fx_never_raw_sums_or_mislabels_currency(self):
        ctx = _make_ctx(self._multi_ccy_client())
        ctx.app.settings = _FxSettingsStub({})

        out = caps_control.project_caps(ctx)
        self.assertEqual(out["currency"], "USD")
        summary = out["summary"]
        self.assertTrue(summary["multiCurrency"])
        self.assertFalse(summary["fxConverted"])
        # Must NEVER raw-sum USD 100 + KRW 888888 = 888988
        self.assertIsNone(summary["totalBudget"])
        self.assertIsNone(summary["cappedSpent"])
        # All non-zero spend is USD (55.53 + 234.88 = 290.41)
        self.assertAlmostEqual(summary["totalSpent"], 290.41, places=2)
        self.assertEqual(summary["totalsByCurrency"], {
            "KRW": {"budget": 888888.0, "spent": 0.0, "cappedSpent": 0.0, "capped": 1},
            "USD": {"budget": 100.0, "spent": 290.41, "cappedSpent": 55.53, "capped": 1},
        })
        self.assertTrue(any(w.get("code") == "fx_unavailable" for w in ctx.warnings))

        # Viewer view keeps currency-separated aggregate summary without leaking project IDs
        viewer = caps_control.project_caps_viewer_view(out)
        self.assertEqual(viewer["projects"], [])
        self.assertEqual(viewer["summary"]["totalsByCurrency"], summary["totalsByCurrency"])

    def test_mixed_usd_and_krw_with_fx_converts_consistently_to_base_currency(self):
        ctx = _make_ctx(self._multi_ccy_client(krw_spend=14000.0, krw_spend_usd=10.0))
        ctx.app.settings = _FxSettingsStub({"KRW": {"rate": 1400.0, "source": "fx:test", "asOf": "2026-12-18"}})

        out = caps_control.project_caps(ctx)
        self.assertEqual(out["currency"], "USD")
        summary = out["summary"]
        self.assertTrue(summary["multiCurrency"])
        self.assertTrue(summary["fxConverted"])
        self.assertEqual(summary["fxRates"], {"KRW": 1400.0})
        # USD 100 + KRW 888888 / 1400 = 734.92
        self.assertAlmostEqual(summary["totalBudget"], round(100.0 + 888888.0 / 1400.0, 2), places=2)
        # USD 55.53 + USD 234.88 + KRW 14000 / 1400 (USD 10) = 300.41
        self.assertAlmostEqual(summary["totalSpent"], 300.41, places=2)
        # Capped projects: acme-ai-spoke (55.53) + acme-money-spoke (10.0) = 65.53
        self.assertAlmostEqual(summary["cappedSpent"], 65.53, places=2)
        self.assertEqual(summary["totalsByCurrency"]["KRW"]["budget"], 888888.0)
        self.assertEqual(summary["totalsByCurrency"]["KRW"]["spent"], 14000.0)
        self.assertEqual(summary["totalsByCurrency"]["USD"]["budget"], 100.0)
        self.assertEqual(ctx.warnings, [])

    def test_mixed_spend_currencies_without_fx_or_usd_fallback_sets_total_spent_none(self):
        client = _StubCapsClient(responses={
            "/v1/health": {"status": "ok", "hub_project": "p1", "managed_projects": ["p1", "p2"]},
            "/v1/caps/policy": {"currency": "USD"},
            "/v1/caps/projects": {
                "period": "2026-12",
                "data": [
                    {
                        "project_id": "p1",
                        "configured": {"amount": 50000.0, "currency": "KRW"},
                        "iam_deny_cap": {"currency": "KRW", "current_spend": 14000.0},
                    },
                    {
                        "project_id": "p2",
                        "configured": {"amount": 100.0, "currency": "USD"},
                        "iam_deny_cap": {"currency": "USD", "current_spend": 25.0},
                    },
                ],
            },
        })
        ctx = _make_ctx(client)
        ctx.app.settings = _FxSettingsStub({})
        out = caps_control.project_caps(ctx)
        self.assertEqual(out["currency"], "USD")
        self.assertIsNone(out["summary"]["totalBudget"])
        self.assertIsNone(out["summary"]["totalSpent"])
        self.assertIsNone(out["summary"]["cappedSpent"])
        self.assertEqual(out["summary"]["totalsByCurrency"]["KRW"]["spent"], 14000.0)
        self.assertEqual(out["summary"]["totalsByCurrency"]["USD"]["spent"], 25.0)

    def test_single_currency_krw_keeps_krw_without_fx(self):
        client = _StubCapsClient(responses={
            "/v1/health": {"status": "ok", "hub_project": "p1", "managed_projects": ["p1", "p2"]},
            "/v1/caps/policy": {"currency": "USD"},
            "/v1/caps/projects": {
                "period": "2026-12",
                "data": [
                    {
                        "project_id": "p1",
                        "configured": {"amount": 500000.0, "currency": "KRW"},
                        "iam_deny_cap": {"currency": "KRW", "current_spend": 120000.0},
                    },
                    {
                        "project_id": "p2",
                        "configured": None,
                        "iam_deny_cap": {"currency": "USD", "current_spend": 0.0},
                    },
                ],
            },
        })
        ctx = _make_ctx(client)
        out = caps_control.project_caps(ctx)
        self.assertEqual(out["currency"], "KRW")
        self.assertFalse(out["summary"]["multiCurrency"])
        self.assertEqual(out["summary"]["totalBudget"], 500000.0)
        self.assertEqual(out["summary"]["totalSpent"], 120000.0)


class Def03CapsRowViewBlockedProjectsTest(unittest.TestCase):
    def test_caps_row_view_unions_blocked_services_and_blocked_projects(self):
        row = {
            "status": "suspended",
            "status_scope": "projects",
            "blocked_services": [],
            "blocked_projects": {
                "acme-hub-proj": ["gemini_platform"],
                "acme-ai-spoke": ["antigravity", "gemini_platform"],
            },
            "enforcement_status": "enforced",
            "restore_at": "2026-12-19T00:00:00Z",
        }
        view = caps_governance.caps_row_view(row)
        self.assertEqual(view["blockedServices"], ["antigravity", "gemini_platform"])
        self.assertEqual(view["blockedProjects"], {
            "acme-hub-proj": ["gemini_platform"],
            "acme-ai-spoke": ["antigravity", "gemini_platform"],
        })

    def test_caps_row_view_includes_effective_blocked_services_without_duplicates(self):
        row = {
            "status": "suspended",
            "blocked_services": ["antigravity"],
            "blocked_projects": {"spoke-a": ["gemini_platform"]},
            "effective_blocked_services": ["antigravity", "gemini_platform", "gemini_enterprise"],
        }
        view = caps_governance.caps_row_view(row)
        self.assertEqual(view["blockedServices"], ["antigravity", "gemini_platform", "gemini_enterprise"])


class Def04EnforceServiceAccountFilterTest(unittest.TestCase):
    def test_map_enforce_result_excludes_service_accounts_from_plan_and_changes(self):
        sa = "caps-tester@acme-hub-proj.iam.gserviceaccount.com"
        alice = "alice@example.com"
        workforce = "principal://iam.googleapis.com/locations/global/workforcePools/corp/subject/bob"
        raw = {
            "mode": "dry_run",
            "executed": False,
            "result": "dry_run",
            "backend": "iam_deny",
            "plan": {
                "aborted": False,
                "suspend": [sa, alice],
                "block": [sa],
                "restore": [sa, workforce],
                "review": [sa, alice],
                "deferred": [sa],
                "capacity_held": [sa],
            },
            "gates": [],
            "changes": [
                {"email": sa, "action": "suspend", "status": "applied", "message": "sa"},
                {"email": alice, "action": "suspend", "status": "applied", "message": "person"},
            ],
        }
        out = caps_governance.map_enforce_result(raw, trigger="admin", audit_logged=False)
        sa_uid = uid_for(sa)
        alice_uid = uid_for(alice)
        wf_uid = uid_for(workforce.lower())

        for key in ("block", "disallow", "restore", "review", "deferredBlocks", "capacityHeld"):
            self.assertNotIn(sa_uid, out["plan"][key], f"SA UID leaked into plan.{key}")
        self.assertEqual(out["plan"]["block"], [alice_uid])
        self.assertEqual(out["plan"]["review"], [alice_uid])
        self.assertEqual(out["plan"]["restore"], [wf_uid])
        self.assertEqual(out["plan"]["disallow"], [])
        self.assertEqual([c["uid"] for c in out["changes"]], [alice_uid])


class Def02AndDef06FrontendRegressionTest(unittest.TestCase):
    def test_def02_policy_modal_owns_independent_abort_controller_and_load_guards_aborted_signal(self):
        comps = (WEB_ROOT / "core" / "components.js").read_text(encoding="utf-8")
        # load() must short-circuit BEFORE mounting a skeleton when signal is already aborted
        load_match = re.search(r"export async function load\([^)]+\)\s*\{([^}]+)", comps)
        self.assertIsNotNone(load_match)
        load_head = load_match.group(1)
        self.assertLess(
            load_head.index("if (signal && signal.aborted) return null;"),
            load_head.index("mount(target, skeleton("),
            "load() must return early on already-aborted signal before mounting skeleton",
        )

        agy = (WEB_ROOT / "pages" / "antigravity.js").read_text(encoding="utf-8")
        self.assertIn("const modalAbort = new AbortController();", agy)
        self.assertIn("const modalCtx = { ...ctx, signal: modalAbort.signal };", agy)
        self.assertIn("policyUsersPanel(modalCtx, policy)", agy)
        self.assertIn("policyGroupsPanel(modalCtx, policy)", agy)
        self.assertIn("policyProjectsPanel(modalCtx, policy)", agy)
        self.assertIn("modalAbort.abort();", agy)
        self.assertIn("createScopedReloadSignal(ctx.signal)", agy)

    def test_def06_wtu_until_text_uses_as_of_reference_time(self):
        wtu = (WEB_ROOT / "pages" / "wtu.js").read_text(encoding="utf-8")
        self.assertIn("export function untilText(iso, refIso = null)", wtu)
        self.assertIn("const refTime = asOf || d.asOf || null;", wtu)
        self.assertIn("untilText(nextRefill, refTime)", wtu)
        self.assertIn("poolCard(p, refTime)", wtu)
        self.assertIn("untilText(p.next_reset, refTime)", wtu)
        self.assertIn("refillCard(pools, refTime)", wtu)
        self.assertIn("untilText(r.at, refTime)", wtu)


if __name__ == "__main__":
    unittest.main()
