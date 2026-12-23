"""Regression tests for v2.10.1 core, auth, security, caps_*, budgets, chargeback, finops, and infra hardening."""

from __future__ import annotations

import base64
import copy
import datetime as dt
import decimal
import hashlib
import hmac
import json
import os
import pathlib
import tempfile
import threading
import time
import types
import unittest
import urllib.error
import urllib.request
from unittest import mock

import support  # noqa: F401
from fake_caps_api import API_KEY, FakeCapsState, start_fake_caps

from controlplane import app as app_mod
from controlplane import auth, cache, config, gcp, httpkit, schema, security, settings_store, timeutil
from controlplane.caps_client import CapsApiError, CapsClient, CapsReply
from controlplane.httpkit import ApiError
from controlplane.security import Identity, uid_for
from controlplane.services import (
    access,
    base,
    budgets,
    caps_budgets,
    caps_control,
    caps_governance,
    caps_groups,
    caps_identity,
    caps_policy,
    caps_wtu,
    chargeback,
    finops,
    governance,
    pricing_sync,
    route_snapshots,
    system,
)

ROOT = pathlib.Path(__file__).resolve().parents[2]
WIF_USER = "principal://iam.googleapis.com/locations/global/workforcepools/corp-pool/subject/alice-123"


def _make_ctx(client=None, settings=None, body=None, params=None, role="admin", email="admin@example.com",
              environ=None, mgr=None):
    ctx = support.FakeCtx(settings=settings or support.make_settings(), body=body or {}, params=params or {}, role=role)
    ctx.identity = Identity(email, role, "google" if role != "guest" else "guest",
                            ("user:" + email) if email else "guest:127.0.0.1")
    ctx.app.caps_client = client
    ctx.app.environ = {} if environ is None else dict(environ)
    ctx.app.aux_docs = settings_store.AuxDocStore(settings_store.MemoryStore())
    ctx.rest = lambda *a, **k: {}
    if mgr is not None:
        ctx.app.settings = mgr
    else:
        ctx.app.settings = settings_store.SettingsManager(copy.deepcopy(ctx.settings), settings_store.MemoryStore())
    return ctx


class CapsBudgetsFxTest(unittest.TestCase):
    """DEF-E-01: USD budgets converted to non-USD Caps project caps via FX; refused when FX missing."""

    def test_project_cap_body_refuses_without_fx_and_converts_with_fx(self):
        ctx = _make_ctx()
        existing = {"currency": "KRW", "amount": 100000.0, "action": "notify"}
        with self.assertRaises(ApiError) as cm:
            caps_budgets._project_cap_body(100.0, "notify", existing=existing, ctx=ctx, project="demo-project")
        self.assertEqual(cm.exception.code, "conflict")
        self.assertEqual(cm.exception.details["reason"], "fx_unavailable")

        ctx.app.settings.mutate_pricing(
            lambda st: st.update({"fx": {"rates": {"KRW": {"rate": 1400.0, "source": "test"}}}}),
            "admin@example.com",
        )
        body = caps_budgets._project_cap_body(100.0, "notify", existing=existing, ctx=ctx, project="demo-project")
        self.assertEqual(body["amount"], 140000.0)
        self.assertEqual(body["currency"], "KRW")
        self.assertNotIn("monthly_usd", body)

    def test_cap_equals_checks_currency(self):
        self.assertFalse(caps_budgets._cap_equals({"amount": 100.0, "currency": "KRW", "action": "notify"},
                                                  {"amount": 100.0, "action": "notify"}))
        self.assertTrue(caps_budgets._cap_equals({"amount": 140000.0, "currency": "KRW", "action": "notify"},
                                                 {"amount": 140000.0, "currency": "KRW", "action": "notify"}))
        self.assertTrue(caps_budgets._cap_equals({"monthly_usd": 100.0, "action": "notify"},
                                                 {"amount": 100.0, "action": "notify"}))

    def test_get_budgets_compares_with_fx_and_warns_when_missing(self):
        class _Client:
            configured = True

            def written_within(self, _s):
                return False

            def run_parallel(self, tasks):
                return {k: (True, fn()) for k, fn in tasks.items()}

            def get(self, path, params=None, fresh=False):
                return CapsReply({"data": [{"project_id": "demo-project",
                                            "configured": {"amount": 140000.0, "currency": "KRW",
                                                           "action": "notify"}}]}, False, 0.0)

        local_out = {"nodes": [{"scope": "project", "project": "demo-project", "monthlyPaidUsd": 100.0,
                                "action": "notify"}]}
        ctx = _make_ctx(client=_Client())
        with mock.patch.object(budgets, "get_budgets", return_value=copy.deepcopy(local_out)):
            out_no_fx = caps_budgets.get_budgets(ctx)
        self.assertEqual(out_no_fx["capsProjects"]["differ"], ["demo-project"])
        self.assertTrue(any(w["code"] == "fx_unavailable" for w in ctx.warnings))

        ctx.warnings.clear()
        ctx.app.settings.mutate_pricing(
            lambda st: st.update({"fx": {"rates": {"KRW": {"rate": 1400.0, "source": "test"}}}}),
            "admin@example.com",
        )
        with mock.patch.object(budgets, "get_budgets", return_value=copy.deepcopy(local_out)):
            out_fx = caps_budgets.get_budgets(ctx)
        self.assertEqual(out_fx["capsProjects"]["differ"], [])
        self.assertFalse(any(w["code"] == "fx_unavailable" for w in ctx.warnings))

    def test_spend_caps_status_preserves_cap_currency_in_plan(self):
        class _Client:
            configured = True

            def written_within(self, _s):
                return False

            def get(self, path, params=None, fresh=False):
                return CapsReply({
                    "billing_currency": "KRW",
                    "billing_account_configured": True,
                    "data": [{
                        "project_id": "demo-project",
                        "iam_deny_cap": {"amount": 1012500.0, "currency": "KRW", "state": "CONFIGURED"},
                    }],
                }, False, 0.0)

        ctx = _make_ctx(client=_Client())
        ctx.app.settings.mutate_pricing(
            lambda st: st.update({"fx": {"rates": {"KRW": {"rate": 1350.0, "source": "test"}}}}),
            "admin@example.com",
        )
        fake_tree = types.SimpleNamespace(nodes=[
            {"scope": "project", "project": "demo-project", "monthlyPaidUsd": 750.0, "action": "hard_cap"},
            {"scope": "project", "project": "new-project", "monthlyPaidUsd": 100.0, "action": "hard_cap"},
        ])
        with mock.patch.object(budgets, "load", return_value=fake_tree):
            out = caps_budgets.spend_caps_status(ctx)
        by_proj = {p["project"]: p for p in out["plan"]}
        self.assertEqual(by_proj["demo-project"]["currency"], "KRW")
        self.assertEqual(by_proj["demo-project"]["current"], 1012500.0)
        self.assertEqual(by_proj["demo-project"]["amount"], 750.0)
        self.assertEqual(by_proj["demo-project"]["op"], "none")
        self.assertEqual(by_proj["new-project"]["currency"], "KRW")
        self.assertIsNone(by_proj["new-project"]["current"])
        self.assertEqual(by_proj["new-project"]["op"], "create")


class CapsTimezoneRevisionTest(unittest.TestCase):
    """DEF-E-02: sync_caps_timezone passes if_policy_revision and handles 409 policy_revision_mismatch."""

    def test_passes_revision_and_maps_409_mismatch(self):
        writes = []

        class _Client:
            configured = True
            caps_timezone = "UTC"
            caps_timezone_hint = "UTC"
            caps_supports_runtime_tz = True
            base_url = "https://caps.example.com"

            def __init__(self, fail_mismatch=False):
                self.fail_mismatch = fail_mismatch

            def get(self, path, params=None, fresh=False):
                if path == "/v1/caps/policy":
                    return CapsReply({"workspace_timezone": "UTC", "policy_revision": 42}, False, 0.0)
                return CapsReply({"status": "ok", "workspace_timezone": "Asia/Seoul"}, False, 0.0)

            def write_ex(self, method, path, body=None, headers=None, *, invalidate=True):
                writes.append(dict(body or {}))
                if self.fail_mismatch:
                    err = CapsApiError(409, "policy_revision_mismatch", "revision changed")
                    err.request_id = "req-9"
                    raise err
                return {"workspace_timezone": "Asia/Seoul", "policy_revision": 43}, "req-10"

            def invalidate(self, _prefix=None):
                pass

        s = support.make_settings(workspace={"project_id": "demo-project", "timezone": "Asia/Seoul"})
        ctx = _make_ctx(client=_Client(fail_mismatch=False), settings=s, body={})
        res = caps_governance.sync_caps_timezone(ctx)
        self.assertTrue(res["synced"])
        self.assertEqual(writes[-1]["if_policy_revision"], 42)

        ctx2 = _make_ctx(client=_Client(fail_mismatch=True), settings=s, body={})
        with self.assertRaises(ApiError) as cm:
            caps_governance.sync_caps_timezone(ctx2)
        self.assertEqual(cm.exception.status, 409)
        self.assertEqual(cm.exception.code, "conflict")
        self.assertEqual((cm.exception.details or {}).get("code"), "policy_revision_mismatch")


class EnforcementViewerViewTest(unittest.TestCase):
    """DEF-E-03: enforcement_viewer_view redacts leftover, capacity keys/hosts/tag_key, and policyId."""

    def test_redacts_sensitive_fields_without_mutating_input(self):
        raw = {
            "backend": "iam_deny",
            "policyId": "gcp-ai-caps-secret-id",
            "spendCaps": {"enabled": True, "accountConfigured": True, "error": None, "desired": {"proj-secret": 10}},
            "projectCoverage": {"capScope": "total", "coveredCount": 1, "uncoveredCount": 0, "unknownCount": 0,
                                "totalProjects": 1, "allCovered": True, "covered": ["proj-secret"]},
            "leftover": {
                "attachments": ["cloudresourcemanager.googleapis.com/projects/proj-secret"],
                "found": ["cloudresourcemanager.googleapis.com/projects/proj-secret"],
                "unverified": ["cloudresourcemanager.googleapis.com/folders/999"],
                "policyId": "ai-control-plane-old",
            },
            "capacity": {
                "min_capacity": 2500,
                "sharded_attachments": {"cloudresourcemanager.googleapis.com/organizations/123456": 2},
                "overflow_hosts": ["projects/overflow-host-1"],
                "overflow_tag_key": "tagKeys/987654",
            },
        }
        snap = copy.deepcopy(raw)
        view = caps_governance.enforcement_viewer_view(raw)
        self.assertEqual(raw, snap)
        self.assertIsNone(view["policyId"])
        self.assertEqual(view["leftover"], {"foundCount": 1, "unverifiedCount": 1, "policyId": None, "adminOnly": True})
        self.assertEqual(view["capacity"]["sharded_attachments"], {})
        self.assertEqual(view["capacity"]["sharded_attachment_count"], 1)
        self.assertEqual(view["capacity"]["overflow_hosts"], [])
        self.assertEqual(view["capacity"]["overflow_hosts_count"], 1)
        self.assertIsNone(view["capacity"]["overflow_tag_key"])
        dumped = json.dumps(view)
        for leak in ("proj-secret", "123456", "overflow-host-1", "tagKeys/987654", "gcp-ai-caps-secret-id",
                     "ai-control-plane-old", "folders/999"):
            self.assertNotIn(leak, dumped)


class ProjectCapsCustomRangeCurrencyTest(unittest.TestCase):
    """DEF-E-04: custom range utilizationPct converts currencies using f_res.data['currency']."""

    def test_custom_range_utilization_converts_or_nulls_without_fx(self):
        class _Client:
            configured = True

            def written_within(self, _s):
                return False

            def run_parallel(self, tasks):
                return {k: (True, fn()) for k, fn in tasks.items()}

            def get(self, path, params=None, fresh=False):
                if path == "/v1/caps/projects":
                    return CapsReply({"billing_currency": "KRW", "data": [{
                        "project_id": "demo-project",
                        "configured": {"amount": 140000.0, "currency": "KRW", "action": "notify"},
                    }]}, False, 0.0)
                if path == "/v1/caps/policy":
                    return CapsReply({"currency": "KRW"}, False, 0.0)
                if path == "/v1/health":
                    return CapsReply({"status": "ok", "hub_project": "demo-project",
                                      "managed_projects": ["demo-project"]}, False, 0.0)
                return CapsReply({}, False, 0.0)

            def get_all(self, path, params=None, max_pages=10, fresh=False):
                if path == "/v1/usage/facts":
                    return CapsReply({"currency": "USD", "data": [{
                        "bucket_start": "2026-12-01T00:00:00Z", "project": "demo-project",
                        "email": "alice@example.com", "model": "gemini-2.5-flash",
                        "requests": 1, "total_tokens": 100, "list_cost": 50.0,
                    }]}, False, 0.0)
                return CapsReply({"data": []}, False, 0.0)

        ctx = _make_ctx(client=_Client(), params={"start": "2026-12-01", "end": "2026-12-02"})
        out_no_fx = caps_control.project_caps(ctx)
        row_no_fx = out_no_fx["projects"][0]
        self.assertEqual(row_no_fx["spentCurrency"], "USD")
        self.assertIsNone(row_no_fx["utilizationPct"])
        self.assertNotIn("spentInCapCurrency", row_no_fx)

        ctx.app.settings.mutate_pricing(
            lambda st: st.update({"fx": {"rates": {"KRW": {"rate": 1400.0, "source": "test"}}}}),
            "admin@example.com",
        )
        out_fx = caps_control.project_caps(ctx)
        row_fx = out_fx["projects"][0]
        self.assertEqual(row_fx["spentCurrency"], "USD")
        self.assertEqual(row_fx["spentInCapCurrency"], 70000.0)
        # $50 * 1400 = 70,000 KRW out of 140,000 KRW = 50.0%
        self.assertAlmostEqual(row_fx["utilizationPct"], 50.0, places=1)
        self.assertEqual(row_fx["state"], "active")

    def test_default_range_fx_converts_non_usd_cap_without_iam_util_pct(self):
        def _run(spend_usd, *, iam_cap=None, with_fx=True):
            class _Client:
                configured = True

                def written_within(self, _s):
                    return False

                def run_parallel(self, tasks):
                    return {k: (True, fn()) for k, fn in tasks.items()}

                def get(self, path, params=None, fresh=False):
                    if path == "/v1/caps/projects":
                        row = {
                            "project_id": "demo-project",
                            "configured": {"amount": 1012500.0, "currency": "KRW", "action": "notify"},
                        }
                        if iam_cap is not None:
                            row["iam_deny_cap"] = dict(iam_cap)
                        return CapsReply({"billing_currency": "KRW", "data": [row]}, False, 0.0)
                    if path == "/v1/caps/policy":
                        return CapsReply({"currency": "KRW"}, False, 0.0)
                    if path == "/v1/health":
                        return CapsReply({"status": "ok", "hub_project": "demo-project",
                                          "managed_projects": ["demo-project"]}, False, 0.0)
                    return CapsReply({}, False, 0.0)

                def get_all(self, path, params=None, max_pages=10, fresh=False):
                    if path == "/v1/usage/facts":
                        return CapsReply({"currency": "USD", "data": [{
                            "bucket_start": "2026-12-01T00:00:00Z", "project": "demo-project",
                            "email": "alice@example.com", "model": "gemini-2.5-flash",
                            "requests": 1, "total_tokens": 100, "list_cost": spend_usd,
                        }]}, False, 0.0)
                    return CapsReply({"data": []}, False, 0.0)

            ctx = _make_ctx(client=_Client())
            if with_fx:
                ctx.app.settings.mutate_pricing(
                    lambda st: st.update({"fx": {"rates": {"KRW": {"rate": 1350.0, "source": "test"}}}}),
                    "admin@example.com",
                )
            return caps_control.project_caps(ctx)

        # Default range without iam_deny_cap: $500 * 1350 = 675,000 / 1,012,500 = 66.7% active
        out_500 = _run(500.0)
        p500 = out_500["projects"][0]
        self.assertEqual(p500["spentCurrency"], "USD")
        self.assertEqual(p500["spentInCapCurrency"], 675000.0)
        self.assertAlmostEqual(p500["utilizationPct"], 66.7, places=1)
        self.assertEqual(p500["state"], "active")
        self.assertEqual(out_500["summary"]["warning"], 0)

        # Default range without iam_deny_cap: $700 * 1350 = 945,000 / 1,012,500 = 93.3% warning
        out_700 = _run(700.0)
        p700 = out_700["projects"][0]
        self.assertEqual(p700["spentCurrency"], "USD")
        self.assertEqual(p700["spentInCapCurrency"], 945000.0)
        self.assertAlmostEqual(p700["utilizationPct"], 93.3, places=1)
        self.assertEqual(p700["state"], "warning")
        self.assertEqual(out_700["summary"]["warning"], 1)

        # Default range with iam_deny_cap having current_spend_usd only (no utilization_pct)
        out_iam_no_pct = _run(0.0, iam_cap={"state": "CONFIGURED", "current_spend_usd": 700.0})
        p_iam = out_iam_no_pct["projects"][0]
        self.assertEqual(p_iam["spentCurrency"], "USD")
        self.assertEqual(p_iam["spentInCapCurrency"], 945000.0)
        self.assertAlmostEqual(p_iam["utilizationPct"], 93.3, places=1)
        self.assertEqual(p_iam["state"], "warning")

        # Default range without FX: utilizationPct becomes None instead of bogus 0.0%
        out_no_fx = _run(700.0, with_fx=False)
        p_nofx = out_no_fx["projects"][0]
        self.assertEqual(p_nofx["spentCurrency"], "USD")
        self.assertIsNone(p_nofx["utilizationPct"])
        self.assertNotIn("spentInCapCurrency", p_nofx)
        self.assertEqual(p_nofx["state"], "active")

        # Default range when iam_deny_cap already provides utilization_pct: keep authoritative pct, still expose spentCurrency/spentInCapCurrency
        out_iam_pct = _run(0.0, iam_cap={"state": "CONFIGURED", "current_spend_usd": 500.0, "utilization_pct": 65.0})
        p_auth = out_iam_pct["projects"][0]
        self.assertEqual(p_auth["spentCurrency"], "USD")
        self.assertEqual(p_auth["spentInCapCurrency"], 675000.0)
        self.assertAlmostEqual(p_auth["utilizationPct"], 65.0, places=1)
        self.assertEqual(p_auth["state"], "active")


class PreviewTokenSignatureTest(unittest.TestCase):
    """DEF-E-05: preview confirmation tokens are HMAC-SHA256 signed with 10-min TTL."""

    def _answer(self, total=1):
        return {
            "determinate": True, "truncated": False,
            "suspend": [{"uid": "u1234567890", "email": "a@example.com", "principalType": "user",
                         "projects": [], "services": [], "addedServices": [], "caused": True}] * total,
            "pending": [], "extend": [], "projects": [],
            "counts": {"suspend": {"user": total, "service_account": 0, "workforce": 0},
                       "restore": {"user": 0, "service_account": 0, "workforce": 0},
                       "extend": 0, "pending": 0, "protectedSkipped": 0},
        }

    def test_signed_token_rejects_unsigned_tampered_expired_and_wrong_secret(self):
        ctx = _make_ctx(environ={"SESSION_SECRET": "a" * 48})
        other_ctx = _make_ctx(environ={"SESSION_SECRET": "b" * 48})
        body, cur, ans = {"cost_cap": 10}, {"cost_cap": 100}, self._answer(1)
        now = 1_700_000_000
        tok = caps_policy._token(body, cur, ans, ctx=ctx, now=now)
        self.assertIn(".", tok)
        self.assertTrue(caps_policy._covered(tok, body, cur, ans, ctx=ctx, now=now + 599))
        # Expired at TTL boundary (600s)
        self.assertFalse(caps_policy._covered(tok, body, cur, ans, ctx=ctx, now=now + 600))
        # Wrong secret
        self.assertFalse(caps_policy._covered(tok, body, cur, ans, ctx=other_ctx, now=now + 10))
        # Tampered MAC
        payload, mac = tok.split(".")
        bad_mac = ("A" if mac[0] != "A" else "B") + mac[1:]
        self.assertFalse(caps_policy._covered(payload + "." + bad_mac, body, cur, ans, ctx=ctx, now=now))
        # Unsigned v1 forged token with t=True, n=999999999
        forged_doc = {"v": 1, "b": caps_policy._digest(body), "p": caps_policy._base_digest(cur),
                      "d": True, "n": 999999999, "t": True, "k": []}
        forged = base64.urlsafe_b64encode(json.dumps(forged_doc).encode("ascii")).decode("ascii")
        self.assertFalse(caps_policy._covered(forged, body, cur, ans, ctx=ctx, now=now))

    def test_token_key_uses_caps_client_private_api_key_when_environ_empty(self):
        shared_key = "shared-iap-token-key-01"
        c1 = CapsClient("https://caps.example.com", shared_key, environ={})
        c2 = CapsClient("https://caps.example.com", shared_key, environ={})
        ctx1 = _make_ctx(client=c1, environ={})
        ctx2 = _make_ctx(client=c2, environ={})
        ctx_none = _make_ctx(client=None, environ={})
        ephemeral_derived = hmac.new(caps_policy._ephemeral_key(), caps_policy._TOKEN_PURPOSE, hashlib.sha256).digest()
        k1 = caps_policy._token_key(ctx1)
        k2 = caps_policy._token_key(ctx2)
        self.assertEqual(k1, k2)
        self.assertNotEqual(k1, ephemeral_derived)
        self.assertNotEqual(k1, caps_policy._token_key(ctx_none))
        body, cur, ans = {"cost_cap": 10}, {"cost_cap": 100}, self._answer(1)
        now = 1_700_000_000
        tok = caps_policy._token(body, cur, ans, ctx=ctx1, now=now)
        self.assertTrue(caps_policy._covered(tok, body, cur, ans, ctx=ctx2, now=now + 10))
        self.assertFalse(caps_policy._covered(tok, body, cur, ans, ctx=ctx_none, now=now + 10))


class SaveGroupAndBulkActionTest(unittest.TestCase):
    """DEF-E-06 & DEF-E-19: save_group checks require_support; bulk_user_action checks feats['known']."""

    def test_save_group_refuses_190_rule_fields_on_legacy_api(self):
        class _Client:
            configured = True

            def get(self, path, params=None, fresh=False):
                return CapsReply({"status": "ok", "version": "1.8.0"}, False, 0.0)

        ctx = _make_ctx(client=_Client(), body={"name": "Eng", "capRule": {"type": "limit", "costCap": 10,
                                                                           "onLimit": "notify"}})
        with self.assertRaises(ApiError) as cm:
            caps_groups.save_group(ctx)
        self.assertEqual(cm.exception.code, "caps_upgrade_required")

    def test_bulk_user_action_fails_closed_when_health_unknown(self):
        class _Client:
            configured = True

            def get(self, path, params=None, fresh=False):
                if path == "/v1/health":
                    raise CapsApiError(503, "caps_api_unavailable", "down")
                return CapsReply({}, False, 0.0)

        ctx = _make_ctx(client=_Client(), body={"action": "limit", "emails": ["alice@example.com"], "costCap": 10})
        fake_internal = {"nextReset": dt.datetime(2027, 1, 1, tzinfo=dt.timezone.utc), "capsRows": {},
                         "capsServiceRows": {}}
        with mock.patch.object(caps_governance, "_require_status", return_value=({"users": []}, fake_internal)), \
                mock.patch.object(caps_identity, "features",
                                  return_value={"known": False, "capabilities": set(), "subjects": None}):
            with self.assertRaises(ApiError) as cm:
                caps_groups.bulk_user_action(ctx)
        self.assertEqual(cm.exception.code, "unavailable")


class AccessActionAndReviewTest(unittest.TestCase):
    """DEF-E-07, DEF-E-09, DEF-E-21: WIF + wildcard admin in access_action; lockout & timeout in review."""

    def test_access_action_supports_wif_and_ignores_wildcard_admin(self):
        calls = []

        class _Client:
            configured = True

            def write_ex(self, method, path, body=None, headers=None, *, invalidate=True):
                calls.append((method, path))
                return {"status": "ok"}, "req-1"

            def invalidate(self, _prefix=None):
                pass

        s = support.make_settings(security={"admins": ["admin@example.com", "*@example.com"]})
        ctx = _make_ctx(client=_Client(), settings=s, email="admin@example.com")
        # WIF user can be blocked
        res = caps_governance.access_action(ctx, "block_all", email=WIF_USER)
        self.assertEqual(res["email"], WIF_USER)
        self.assertEqual(res["principalType"], "workforce")
        # Non-explicit user matching wildcard *@example.com is NOT blocked by lockout guard
        res2 = caps_governance.access_action(ctx, "block_all", email="bob@example.com")
        self.assertEqual(res2["email"], "bob@example.com")
        # Self is still blocked
        with self.assertRaises(ApiError):
            caps_governance.access_action(ctx, "block_all", email="admin@example.com")

    def test_review_suspend_skips_admin_and_marks_second_timeout_unknown(self):
        blocked = []

        class _Client:
            configured = True

            def write_ex(self, method, path, body=None, headers=None, *, invalidate=True):
                if "carol" in path:
                    raise CapsApiError(504, "caps_api_timeout", "timed out")
                blocked.append(path)
                return {"status": "blocked"}, "req-1"

            def invalidate(self, _prefix=None):
                pass

        s = support.make_settings(security={"admins": ["admin@example.com", "other-admin@example.com", "*@example.com"]})
        users = [
            {"uid": uid_for("other-admin@example.com"), "email": "other-admin@example.com",
             "state": governance.EA, "overCap": True, "exception": None},
            {"uid": uid_for("bob@example.com"), "email": "bob@example.com",
             "state": governance.EA, "overCap": True, "exception": None},
            {"uid": uid_for("carol@example.com"), "email": "carol@example.com",
             "state": governance.EA, "overCap": True, "exception": None},
            {"uid": uid_for("dave@example.com"), "email": "dave@example.com",
             "state": governance.EA, "overCap": True, "exception": None},
        ]
        internal = {"backend": "iam_deny", "nextReset": dt.datetime(2027, 1, 1, tzinfo=dt.timezone.utc)}
        ctx = _make_ctx(client=_Client(), settings=s,
                        body={"decision": "suspend", "uids": [u["uid"] for u in users]})
        with mock.patch.object(caps_governance, "_require_status", return_value=({"users": users}, internal)):
            out = caps_governance.review(ctx)
        by_email = {r["email"]: r for r in out["results"]}
        self.assertEqual(by_email["other-admin@example.com"]["status"], "skipped")
        self.assertEqual(by_email["bob@example.com"]["status"], "applied")
        self.assertEqual(by_email["carol@example.com"]["status"], "unknown")
        self.assertTrue(by_email["carol@example.com"]["resultUnknown"])
        self.assertEqual(by_email["dave@example.com"]["status"], "failed")
        self.assertFalse(any("other-admin" in p for p in blocked))

    def test_review_allow_mirrors_rule_when_first_capped_user_unblock_times_out(self):
        class _Client:
            configured = True

            def write_ex(self, method, path, body=None, headers=None, *, invalidate=True):
                if method == "PUT" and path.startswith("/v1/caps/users/"):
                    return {"status": "ok"}, "req-rule-1"
                if method == "POST" and path.endswith("/unblock"):
                    raise CapsApiError(0, "caps_api_timeout", "timed out")
                raise AssertionError("unexpected call %s %s" % (method, path))

            def invalidate(self, _prefix=None):
                pass

        capped_email = "carol@example.com"
        users = [{
            "uid": uid_for(capped_email), "email": capped_email,
            "state": governance.CAPPED, "overCap": True, "exception": None,
        }]
        internal = {"backend": "iam_deny", "nextReset": dt.datetime(2027, 1, 1, tzinfo=dt.timezone.utc)}
        ctx = _make_ctx(client=_Client(), body={"decision": "allow", "uids": [users[0]["uid"]], "note": "approved"})
        with mock.patch.object(caps_governance, "_require_status", return_value=({"users": users}, internal)), \
                mock.patch.object(governance, "write_audit", return_value=True):
            with self.assertRaises(ApiError):
                caps_governance.review(ctx)
        mirrored = governance.governance_state(ctx).get("exceptions") or []
        self.assertTrue(any(e.get("email") == capped_email and e.get("type") == "allow" for e in mirrored), mirrored)


class BudgetsPreserveCapsWrittenTest(unittest.TestCase):
    """DEF-E-08: budgets.save_budgets preserves capsWritten before doc.clear()."""

    def test_preserves_caps_written_when_omitted(self):
        ctx = _make_ctx(body={"nodes": [{"scope": "project", "project": "demo-project",
                                         "monthlyPaidUsd": 50.0, "action": "notify"}]})
        budgets.save_budgets(ctx, caps_written={"demo-project": {"amount": 50.0, "action": "notify",
                                                                 "currency": "USD"}})
        ctx.body = {"nodes": [{"scope": "project", "project": "demo-project",
                               "monthlyPaidUsd": 75.0, "action": "notify"}]}
        budgets.save_budgets(ctx, caps_written=None)
        tree = budgets.load(ctx)
        self.assertEqual(tree.caps_written, {"demo-project": {"amount": 50.0, "action": "notify", "currency": "USD"}})


class ReadOnlyWriteNoInvalidateTest(unittest.TestCase):
    """DEF-E-10: write/write_ex with invalidate=False preserves GET cache and last_write_at."""

    def test_invalidate_false_keeps_cache_and_last_write_at(self):
        now = [100.0]
        client = CapsClient("http://127.0.0.1:1", "gcpai_test_key", environ={}, clock=lambda: now[0],
                            sleep=lambda _: None)
        client._store(("/v1/caps/policy", ""), {"cost_cap": 10}, client._generation)
        with mock.patch.object(client, "_call", return_value={"determinate": True}):
            client.write("POST", "/v1/caps/policy/preview", {}, invalidate=False)
        self.assertIsNone(client.last_write_at)
        self.assertIsNotNone(client._lookup(("/v1/caps/policy", "")))
        with mock.patch.object(client, "_call", return_value={"cost_cap": 20}):
            client.write("PUT", "/v1/caps/policy", {"cost_cap": 20})
        self.assertEqual(client.last_write_at, 100.0)
        self.assertIsNone(client._lookup(("/v1/caps/policy", "")))

    def test_http_session_token_matches_auth_read_cookie_name(self):
        # DEF-E-17: on HTTP (no K_SERVICE / non-HTTPS), app reads cp_session, ignoring spoofed __Host-cp_session.
        src = (ROOT / "src/controlplane/app.py").read_text(encoding="utf-8")
        self.assertIn('session_name = ("__Host-" + SESSION_COOKIE) if self.is_https else SESSION_COOKIE', src)
        self.assertIn("session_token = read_cookie(self.headers, session_name)", src)
        hdrs = {"Cookie": "__Host-cp_session=spoofed; cp_session=real-tok"}
        self.assertEqual(httpkit.read_cookie(hdrs, "__Host-cp_session" if httpkit.request_is_https(hdrs, {})
                                             else "cp_session"), "real-tok")


class PolicyKeysAndInferenceLogTest(unittest.TestCase):
    """DEF-E-11, DEF-E-13, DEF-E-20, DEF-E-25, DEF-E-28."""

    def test_policy_keys_cover_caps_policy_fields(self):
        missing = set(caps_governance._POLICY_FIELDS) - set(governance.POLICY_KEYS)
        self.assertEqual(missing, set())

    def test_inference_log_key_used_not_inference_log_name(self):
        src = (ROOT / "src/controlplane/services/caps_governance.py").read_text(encoding="utf-8")
        self.assertNotIn("inference_log_name", src)
        self.assertIn('ag.get("inference_log")', src)

    def test_enforcement_status_probes_health_on_cold_start(self):
        class _Client:
            configured = True

            def get(self, path, params=None, fresh=False):
                if path == "/v1/caps/policy":
                    return CapsReply({"enforcement_backend": "iam_deny", "default_block_services": []}, False, 0.0)
                if path == "/v1/health":
                    return CapsReply({"status": "ok", "enforcement": {"deny_policy_id": "gcp-ai-caps-custom"}},
                                     False, 0.0)
                return CapsReply({}, False, 0.0)

        ctx = _make_ctx(client=_Client())
        with mock.patch.object(caps_governance, "project_coverage", return_value=None), \
                mock.patch.object(caps_budgets, "spend_caps_status", return_value=None):
            out = caps_governance.enforcement_status(ctx)
        self.assertEqual(out["policyId"], "gcp-ai-caps-custom")

    def test_run_now_preserves_fw_calls_in_failure_audit(self):
        audits = []

        class _Client:
            configured = True

            def write_ex(self, method, path, body=None, headers=None, *, invalidate=True):
                err = CapsApiError(500, "internal", "boom")
                err.request_id = "req-fail-77"
                raise err

            def invalidate(self, _prefix=None):
                pass

        ctx = _make_ctx(client=_Client())
        with mock.patch.object(governance, "write_audit",
                               side_effect=lambda _c, act, entry: audits.append((act, entry)) or True):
            with self.assertRaises(ApiError):
                caps_governance.run_now(ctx, dry_run=False, trigger="admin")
        self.assertEqual(len(audits), 1)
        caps_calls = audits[0][1]["capsCalls"]
        self.assertEqual(len(caps_calls), 1)
        self.assertEqual(caps_calls[0]["requestId"], "req-fail-77")
        self.assertEqual(caps_calls[0]["status"], 500)

    def test_dead_code_and_stale_docs_removed(self):
        for name in ("model_control", "save_group_model_rule", "save_default_model_rule",
                     "evaluate_model_rules", "model_control_viewer_view"):
            self.assertFalse(hasattr(caps_control, name), name)
        self.assertNotIn("/api/v1/governance/antigravity/caps-onboarding", app_mod.SNAPSHOT_ROUTES)
        self.assertIn("180 s timeout", (ROOT / "src/controlplane/caps_client.py").read_text(encoding="utf-8"))
        self.assertIn("1 hour old", (ROOT / "src/controlplane/services/caps_usage.py").read_text(encoding="utf-8"))
        self.assertIn("MAX_CSV_BYTES, 5 MB", (ROOT / "src/controlplane/app.py").read_text(encoding="utf-8"))


class AuthAndAccessHardeningTest(unittest.TestCase):
    """DEF-E-12: change_password uses check_password_policy; save_user rejects whitespace and retires admin secret."""

    def test_change_password_rejects_email_local_part(self):
        base_s = support.make_settings(security={"auth_mode": "google"})
        mgr = settings_store.SettingsManager(base_s, settings_store.MemoryStore())
        mgr.mutate_auth(lambda a: a.setdefault("accounts", {}).__setitem__(
            "alexander@example.com", {"role": "viewer", "passwordHash": auth.hash_password("OldPass-1234!")}),
            "admin")
        signin = auth.GoogleSignIn(base_s, {"SESSION_SECRET": "s" * 40}, mgr)
        ident = Identity("alexander@example.com", "viewer", "google", "user:alexander@example.com")
        with self.assertRaises(ApiError) as cm:
            signin.change_password(ident, "OldPass-1234!", "alexander", "/", {}, base_s)
        self.assertEqual(cm.exception.code, "bad_request")

    def test_save_user_rejects_whitespace_password_and_retires_initial_admin_secret(self):
        base_s = support.make_settings(security={"auth_mode": "google", "admins": ["admin@example.com"]})
        mgr = settings_store.SettingsManager(base_s, settings_store.MemoryStore())
        signin = auth.GoogleSignIn(base_s, {"SESSION_SECRET": "s" * 40, "ADMIN_INITIAL_PASSWORD": "acp-init-secret1"},
                                   mgr)
        ctx = _make_ctx(settings=base_s, mgr=mgr, body={"email": "bob@example.com", "role": "viewer", "password": "   "})
        ctx.app.auth = signin
        with self.assertRaises(ApiError) as cm:
            access.save_user(ctx)
        self.assertEqual(cm.exception.code, "bad_request")

        ctx2 = _make_ctx(settings=base_s, mgr=mgr,
                         body={"email": "admin", "role": "admin", "password": "NewStrongPassword-99!"})
        ctx2.app.auth = signin
        with mock.patch.object(system, "_retire_initial_admin_secret") as retire:
            access.save_user(ctx2)
        retire.assert_called_once_with(ctx2)


class ChargebackHardeningTest(unittest.TestCase):
    """DEF-E-14 & DEF-E-15: project:dataset copy and orphan snapshot recovery."""

    def test_copy_to_bigquery_supports_colon_dataset(self):
        ctx = _make_ctx()
        urls = []
        ctx.rest = lambda method, url, **kw: urls.append((method, url)) or {}
        snap = {"closeId": "c_202611_1", "month": "2026-11", "closedAt": "2026-12-01T00:00:00Z", "orgVersion": 1}
        res = chargeback._copy_to_bigquery(ctx, "other-proj:fin_ds", snap, [], {"currency": "USD"})
        self.assertEqual(res["table"], "other-proj.fin_ds.chargeback_close")
        self.assertTrue(any("/projects/other-proj/datasets/fin_ds/tables" in u for _, u in urls))

    def test_close_recovers_from_orphan_snapshot_same_and_different_digest(self):
        model = {"facts": [], "users": [], "orgVersion": 1, "summary": {"currency": "USD"}}
        fact_rows = chargeback._fact_rows([])
        import hashlib
        digest = hashlib.sha256(json.dumps(fact_rows, separators=(",", ":"), ensure_ascii=False)
                                .encode("utf-8")).hexdigest()

        # Case 1: same-digest orphan snapshot -> reused idempotently
        ctx = _make_ctx(body={"month": "2026-10"})
        ctx.app.aux_docs.mutate("chargeback_close_2026_10_1", lambda d: d.update({
            "closeId": "c_202610_1", "month": "2026-10", "closedAt": "2026-11-01T00:00:00Z",
            "closedBy": "admin@example.com", "orgVersion": 1, "inputsSha256": digest,
            "summary": {"currency": "USD"}, "users": [],
        }))
        with mock.patch.object(chargeback, "build", return_value=model), \
                mock.patch.object(chargeback, "current_month", return_value="2026-12"), \
                mock.patch.object(governance, "write_audit", return_value=True):
            out = chargeback.close(ctx)
        self.assertEqual(out["closeId"], "c_202610_1")

        # Case 2: mismatched unindexed orphan snapshot -> advances to seq 2
        ctx2 = _make_ctx(body={"month": "2026-10"})
        ctx2.app.aux_docs.mutate("chargeback_close_2026_10_1", lambda d: d.update({
            "closeId": "c_202610_1", "month": "2026-10", "inputsSha256": "deadbeef",
        }))
        with mock.patch.object(chargeback, "build", return_value=model), \
                mock.patch.object(chargeback, "current_month", return_value="2026-12"), \
                mock.patch.object(governance, "write_audit", return_value=True):
            out2 = chargeback.close(ctx2)
        self.assertEqual(out2["closeId"], "c_202610_2")


class SettingsStoreAndSnapshotsTest(unittest.TestCase):
    """DEF-E-18 & DEF-E-23: locked MemoryStore/FileStore saves; snapshot byte len, default=str, immediate mark_seen."""

    def test_concurrent_file_and_memory_store_mutations_no_lost_updates(self):
        base_s = support.make_settings()
        with tempfile.TemporaryDirectory() as tmp:
            for store in (settings_store.MemoryStore(),
                          settings_store.FileStore(os.path.join(tmp, "settings.json"), True)):
                mgr = settings_store.SettingsManager(base_s, store)
                errors = []

                now_ms = int(time.time() * 1000)

                def worker(i, m=mgr, errs=errors, base_ms=now_ms):
                    try:
                        m.mutate_auth(
                            lambda a: a.setdefault("revoked", {}).__setitem__("u%d@example.com" % i, base_ms + i),
                            "admin@example.com",
                        )
                    except Exception as err:  # pylint: disable=broad-except
                        errs.append(err)

                threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(10)
                self.assertEqual(errors, [], store.backend)
                self.assertEqual(len(mgr.auth_state()["revoked"]), 12, store.backend)

    def test_route_snapshots_byte_limit_default_str_and_immediate_mark_seen(self):
        route_snapshots._STATE["saved"].clear()
        route_snapshots._STATE["seen"].clear()
        app = types.SimpleNamespace(aux_docs=settings_store.AuxDocStore(settings_store.MemoryStore()),
                                    cache=cache.TTLCache())
        key = ("route", "/api/v1/test", None, (), 1)
        # UTF-8 3-byte chars: char len < 100 but byte len > 100
        big = {"data": {"text": "가" * 50}, "warnings": [], "sources": []}
        with mock.patch.object(route_snapshots, "MAX_BYTES", 100):
            self.assertFalse(route_snapshots._save(app, key, big, route_snapshots.generation()))

        route_snapshots._STATE["saved"].clear()
        # Non-JSON types (datetime/Decimal) serialized via default=str
        rich = {"data": {"when": dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc), "amt": decimal.Decimal("12.34")},
                "warnings": [], "sources": []}
        with tempfile.TemporaryDirectory() as tmp:
            fapp = types.SimpleNamespace(
                aux_docs=settings_store.AuxDocStore(settings_store.FileStore(os.path.join(tmp, "s.json"), True)),
                cache=cache.TTLCache(),
            )
            self.assertTrue(route_snapshots._save(fapp, key, rich, route_snapshots.generation()))
            first = route_snapshots.load(fapp, key)
            self.assertIsNotNone(first)
            self.assertEqual(first["data"]["amt"], "12.34")
            # Immediate mark_seen: second load returns None
            self.assertIsNone(route_snapshots.load(fapp, key))


class RuntimeSaAndRevalidatingTest(unittest.TestCase):
    """DEF-E-24 & DEF-E-26: runtime_service_account retries after failure; is_revalidating propagates."""

    def test_runtime_service_account_does_not_cache_none(self):
        prev = dict(security._RUNTIME_SA)
        try:
            security._RUNTIME_SA.update({"value": None, "checked": False})
            # Without K_SERVICE must not poison cache
            self.assertIsNone(security.runtime_service_account({}))
            # Transient failure returns None without caching
            with mock.patch.object(urllib.request, "urlopen", side_effect=OSError("down")):
                self.assertIsNone(security.runtime_service_account({"K_SERVICE": "svc"}))

            class _Resp:
                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

                def read(self, _n):
                    return b"sa-run@demo-project.iam.gserviceaccount.com"

            with mock.patch.object(urllib.request, "urlopen", return_value=_Resp()) as mopen:
                self.assertEqual(security.runtime_service_account({"K_SERVICE": "svc"}),
                                 "sa-run@demo-project.iam.gserviceaccount.com")
                # Cached on success
                self.assertEqual(security.runtime_service_account({"K_SERVICE": "svc"}),
                                 "sa-run@demo-project.iam.gserviceaccount.com")
                self.assertEqual(mopen.call_count, 1)
        finally:
            security._RUNTIME_SA.update(prev)

    def test_is_revalidating_propagates_across_gcp_run_parallel(self):
        client = gcp.Gcp()
        self.addCleanup(lambda: [p.shutdown(wait=False) for p in (client.pool, client.subpool, client.orchestrator)])
        seen = {}
        tok = cache._REVALIDATING.set(True)
        try:
            res = client.run_parallel({
                "a": lambda: (seen.__setitem__("a", cache.is_revalidating()), cache.is_revalidating())[1],
                "b": lambda: (seen.__setitem__("b", cache.is_revalidating()), cache.is_revalidating())[1],
            })
        finally:
            cache._REVALIDATING.reset(tok)
        self.assertEqual(res, {"a": (True, True), "b": (True, True)})
        self.assertFalse(cache.is_revalidating())


class MinorAndSharedInfraTest(unittest.TestCase):
    """DEF-E-29 & base.py / schema.py shared infra gaps."""

    def test_router_allow_header_is_accurate(self):
        r = httpkit.Router()
        r.get("/only-get")(lambda: None)
        with self.assertRaises(ApiError) as cm:
            r.resolve("POST", "/only-get")
        self.assertEqual(cm.exception.status, 405)
        self.assertEqual(dict(cm.exception.headers)["Allow"], "GET")

    def test_config_paths_respects_explicit_environ(self):
        with mock.patch.dict(os.environ, {"CONFIG_PATH": "/tmp/should-not-be-used.yaml"}):
            main_path, _ = config.config_paths({})
        self.assertFalse(main_path.endswith("should-not-be-used.yaml"))

    def test_pricing_sync_redirect_blocks_bad_port_and_private_ip(self):
        fetch = pricing_sync.make_fetcher(["cloud.google.com"], allow_redirects=True)

        def _make_redirect_conn(target_url):
            class _RedirectConn:
                sock = None
                def __init__(self, host, pinned_ip, **kw):
                    pass
                def connect(self):
                    pass
                def request(self, *a, **kw):
                    pass
                def getresponse(self):
                    r = mock.MagicMock()
                    r.status = 302
                    r.reason = "Found"
                    r.getheader.return_value = target_url
                    return r
                def close(self):
                    pass
            return _RedirectConn

        with mock.patch.object(config, "resolve_public_ips", side_effect=[["93.184.216.34"], []]), \
                mock.patch.object(base, "_PinnedHTTPSConnection", _make_redirect_conn("https://cloud.google.com/next")):
            with self.assertRaises(ValueError):
                fetch("https://cloud.google.com/pricing")
        with mock.patch.object(config, "resolve_public_ips", return_value=["93.184.216.34"]), \
                mock.patch.object(base, "_PinnedHTTPSConnection", _make_redirect_conn("https://cloud.google.com:8443/next")):
            with self.assertRaises(ValueError):
                fetch("https://cloud.google.com/pricing")
            with self.assertRaises(ValueError):
                fetch("https://cloud.google.com:8443/pricing")

    def test_pricing_sync_trigger_sync_no_double_on_settings_changed(self):
        ctx = _make_ctx()
        count = [0]
        ctx.app.on_settings_changed = lambda: count.__setitem__(0, count[0] + 1)

        def _fake_sync(app, **_kw):
            app.on_settings_changed()
            return {"ok": True}

        with mock.patch.object(pricing_sync, "sync_pricing", side_effect=_fake_sync):
            pricing_sync.trigger_sync(ctx)
        self.assertEqual(count[0], 1)

    def test_health_refresh_clear_negative_cache_admin_only(self):
        cleared = [0]
        for role in ("viewer", "admin"):
            ctx = _make_ctx(role=role, params={"refresh": "1"})
            ctx.app.limiter = security.RateLimiter()
            ctx.gcp = types.SimpleNamespace(clear_negative_cache=lambda: cleared.__setitem__(0, cleared[0] + 1))
            with mock.patch.object(system, "run_health", return_value={"checks": [], "capsApi": {}}):
                system.health(ctx)
        self.assertEqual(cleared[0], 1)

    def test_release_markers_skips_write_when_already_zero(self):
        ctx = _make_ctx()
        ctx.app.settings.mutate_governance(
            lambda st: st.__setitem__("markers", {"at": "2026-12-01T00:00:00Z", "holders": 0,
                                                  "released": 0, "waiting": 0, "manual": 0, "error": None}),
            "admin",
        )
        with mock.patch.object(governance, "_caps_mode", return_value=True), \
                mock.patch.object(governance, "get_policy", return_value={"bindings": []}), \
                mock.patch.object(governance, "_save_markers") as msave:
            out = governance.release_markers(ctx)
        self.assertEqual(out["holders"], 0)
        msave.assert_not_called()

    def test_caps_identity_respects_app_environ(self):
        ctx = _make_ctx(environ={"RUNTIME_SERVICE_ACCOUNT": "app-sa@demo-project.iam.gserviceaccount.com"})
        with mock.patch.dict(os.environ, {"RUNTIME_SERVICE_ACCOUNT": "os-sa@demo-project.iam.gserviceaccount.com"}):
            self.assertTrue(caps_identity.protection_of(ctx, "app-sa@demo-project.iam.gserviceaccount.com")["protected"])
            self.assertFalse(caps_identity.protection_of(ctx, "os-sa@demo-project.iam.gserviceaccount.com")["protected"])

    def test_caps_wtu_quota_status_accepts_wif(self):
        seen = []

        class _Client:
            configured = True
            quote = staticmethod(CapsClient.quote)

            def get(self, path, params=None, fresh=False):
                seen.append(path)
                return CapsReply({"email": WIF_USER, "status": "ok"}, False, 0.0)

        ctx = _make_ctx(client=_Client(), params={"email": WIF_USER})
        out = caps_wtu.quota_status(ctx)
        self.assertEqual(out["status"], "ok")
        self.assertEqual(len(seen), 1)
        self.assertIn("workforcepools", seen[0])

    def test_wtu_route_refreshable_and_pools_forwards_refresh_and_policy_fresh(self):
        _, opts = app_mod.ROUTER.routes[("GET", "/api/v1/governance/antigravity/wtu")]
        self.assertTrue(opts.get("refreshable"))

        calls = []

        class _Client:
            configured = True

            def run_parallel(self, tasks):
                return {k: (True, fn()) for k, fn in tasks.items()}

            def get(self, path, params=None, fresh=False):
                calls.append((path, dict(params or {}), fresh))
                if path == caps_wtu.POOLS_PATH:
                    return CapsReply({"data": [], "summary": {}}, False, 0.0)
                return CapsReply({"period": "monthly"}, False, 0.0)

        for params, expected_fresh in (
            ({}, False),
            ({"refresh": "1"}, True),
            ({"refresh": "yes"}, True),
            ({"fresh": "true"}, True),
            ({"refresh": "1", "fresh": "1"}, True),
        ):
            calls.clear()
            caps_wtu.pools(_make_ctx(client=_Client(), params=params))
            by_path = {p: (q, f) for p, q, f in calls}
            self.assertEqual(by_path[caps_wtu.POOLS_PATH][1], expected_fresh, params)
            self.assertEqual(by_path[caps_governance.POLICY_PATH][1], expected_fresh, params)
            if expected_fresh:
                self.assertEqual(by_path[caps_wtu.POOLS_PATH][0].get("fresh"), "true", params)
            else:
                self.assertNotIn("fresh", by_path[caps_wtu.POOLS_PATH][0], params)

        # Verify route-level refreshable=True busts cache on repeated ?refresh=1&fresh=1 clicks
        route_cache = cache.TTLCache(64)
        key = app_mod._cache_key("/api/v1/governance/antigravity/wtu", {"refresh": "1", "fresh": "1"}, None, 1)
        hits = [0]

        def _fetch_once():
            if opts.get("refreshable"):
                route_cache.delete(key)
            val, was_cached = route_cache.get_or_compute(key, 30, lambda: hits.__setitem__(0, hits[0] + 1) or hits[0])
            return val, was_cached

        self.assertEqual(_fetch_once(), (1, False))
        self.assertEqual(_fetch_once(), (2, False))

    def test_finops_rising_skus_passes_sfx_and_daily_totals_handles_multicurrency(self):
        captured = {}

        class _Src:
            label = "bigquery:b.export"
            schema = schema.TableSchema.from_dicts([
                {"name": "usage_start_time", "type": "TIMESTAMP"},
                {"name": "cost", "type": "FLOAT64"},
                {"name": "currency", "type": "STRING"},
                {"name": "sku", "type": "RECORD", "fields": [{"name": "description", "type": "STRING"}]},
                {"name": "service", "type": "RECORD", "fields": [{"name": "description", "type": "STRING"}]},
            ])
            sharded = True

            def cte(self, name, start="start_ts", **_kw):
                return "%s AS (SELECT * FROM `p.d.t_*`)" % name

        ctx = _make_ctx()
        ctx.query = lambda sql, params, mod: captured.update(params) or []
        finops.rising_skus(ctx, _Src(), [dt.date(2026, 12, 10)], "all", "UTC")
        self.assertEqual(captured["sfx_start"], "20261208")
        self.assertEqual(captured["sfx_end"], "20261211")

        # Multi-currency without FX -> warns currency_mismatch and does not raw-sum
        rows = [
            {"day": dt.date(2026, 12, 10), "gross": 100000.0, "credits": 0.0, "ai_gross": 100000.0, "currency": "KRW"},
            {"day": dt.date(2026, 12, 10), "gross": 50.0, "credits": 0.0, "ai_gross": 50.0, "currency": "USD"},
        ]
        ctx.query = lambda sql, params, mod: rows
        rng = timeutil.DateRange(dt.date(2026, 12, 10), dt.date(2026, 12, 10), "day", "UTC")
        daily, ccy, _ = finops.daily_totals(ctx, _Src(), rng, "all")
        self.assertEqual(ccy, "KRW")
        self.assertEqual(daily[dt.date(2026, 12, 10)]["gross"], 100000.0)
        self.assertTrue(any(w["code"] == "currency_mismatch" for w in ctx.warnings))

        # With FX (1 USD = 1400 KRW) -> converts $50 to 70,000 KRW -> 170,000 KRW
        ctx.warnings.clear()
        ctx.app.settings.mutate_pricing(
            lambda st: st.update({"fx": {"rates": {"KRW": {"rate": 1400.0, "source": "test"}}}}),
            "admin@example.com",
        )
        daily2, ccy2, _ = finops.daily_totals(ctx, _Src(), rng, "all")
        self.assertEqual(ccy2, "KRW")
        self.assertAlmostEqual(daily2[dt.date(2026, 12, 10)]["gross"], 170000.0, places=2)

    def test_base_transient_codes_human_sql_location_warn_and_selected_project(self):
        self.assertTrue({"internal_error", "cost_limit", "caps_api_error"} <= base.TRANSIENT_CODES)
        pred = base.human_sql("principal")
        self.assertIn("workforcepools", pred)
        self.assertIn("principal://goog/subject/", pred)
        self.assertIn("serviceaccount", pred)

        # SchemaRegistry.tables includes location in cache key
        calls = []

        class _FakeGcp:
            def query(self, sql, params, **kw):
                calls.append(kw.get("location"))
                return types.SimpleNamespace(rows=[])

        reg = schema.SchemaRegistry(_FakeGcp())
        reg.tables("demo-project", "ds", "demo-project", 10**9, location="US")
        reg.tables("demo-project", "ds", "demo-project", 10**9, location="EU")
        reg.tables("demo-project", "ds", "demo-project", 10**9, location="us")
        self.assertEqual(calls, ["US", "EU"])

        # Unknown valid-format ?project= falls back to "all" consistently
        app = support.FakeApp()
        eff = support.make_settings(workspace={"project_id": "hub-proj", "projects": ["spoke-1"],
                                               "scan_all_projects": False})
        ctx = base.Ctx(app, eff, 1, Identity("admin@example.com", "admin", "google", "user:admin@example.com"),
                       params={"project": "unknown-proj"})
        self.assertEqual(ctx.selected_project, "all")
        self.assertEqual(ctx.projects, ["hub-proj", "spoke-1"])
        ctx_ok = base.Ctx(app, eff, 1, Identity("admin@example.com", "admin", "google", "user:admin@example.com"),
                          params={"project": "spoke-1"})
        self.assertEqual(ctx_ok.selected_project, "spoke-1")
        self.assertEqual(ctx_ok.projects, ["spoke-1"])

        # _audit_target_location warns when dropping sibling projects in other locations
        class _MultiReg:
            def dataset_location(self, p, _d, _q):
                return "US" if p == "hub-proj" else "EU"

            def tables(self, p, _d, _q, _m):
                return {"t1": {"kind": "table"}}

        app.registry = _MultiReg()
        ctx_loc = base.Ctx(app, eff, 1, Identity("admin@example.com", "admin", "google", "user:admin@example.com"))
        chosen = ctx_loc._audit_target_location()
        self.assertEqual(chosen, "US")
        self.assertTrue(any(w["code"] == "partial_data" and "skipping 1 project" in w["message"]
                            for w in ctx_loc.warnings))


if __name__ == "__main__":
    unittest.main()
