"""Regression tests for v2.11.1 Data, FinOps, SSRF, Services, Ops & IaC hardening."""

from __future__ import annotations

import datetime as dt
import http.client
import json
import os
import socket
import ssl
import subprocess
import unittest
from unittest import mock

import support
from support import PROJECT

from controlplane import config, identity, schema, settings_store, timeutil
from controlplane.gcp import GcpError
from controlplane.httpkit import ApiError
from controlplane.security import Identity, uid_for
from controlplane.services import (
    activity_months,
    agent_gateway,
    agents,
    base,
    credit_ledger,
    finops,
    ge_features,
    model_armor,
    models,
    monitoring,
    notebooklm,
    overview,
    pricing,
    pricing_sync,
    telemetry_routing,
    users,
)

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
UTC = dt.timezone.utc
SPOKE = "spoke-project-01"
WIF_UUID = "principal://iam.googleapis.com/locations/global/workforcepools/corp-pool/subject/550e8400-e29b-41d4-a716-446655440000"


def _billing_schema(with_project=True, with_credits=True, with_resource=False):
    fields = [
        {"name": "usage_start_time", "type": "TIMESTAMP"},
        {"name": "cost", "type": "FLOAT64"},
        {"name": "currency", "type": "STRING"},
        {"name": "currency_conversion_rate", "type": "FLOAT64"},
        {"name": "sku", "type": "RECORD", "fields": [{"name": "description", "type": "STRING"}]},
        {"name": "service", "type": "RECORD", "fields": [{"name": "description", "type": "STRING"}]},
        {"name": "usage", "type": "RECORD", "fields": [
            {"name": "amount", "type": "FLOAT64"},
            {"name": "unit", "type": "STRING"},
            {"name": "pricing_unit", "type": "STRING"},
        ]},
    ]
    if with_project:
        fields.append({"name": "project", "type": "RECORD", "fields": [{"name": "id", "type": "STRING"}]})
    if with_credits:
        fields.append({"name": "credits", "type": "RECORD", "mode": "REPEATED", "fields": [
            {"name": "type", "type": "STRING"},
            {"name": "name", "type": "STRING"},
            {"name": "amount", "type": "FLOAT64"},
        ]})
    if with_resource:
        fields.append({"name": "resource", "type": "RECORD", "fields": [
            {"name": "name", "type": "STRING"},
            {"name": "global_name", "type": "STRING"},
        ]})
    return schema.TableSchema.from_dicts(fields)


def _billing_source(with_project=True, with_credits=True, with_resource=False):
    return schema.Source(
        PROJECT, "billing_ds", "export", "table", "export",
        _billing_schema(with_project=with_project, with_credits=with_credits, with_resource=with_resource),
    )


def _make_ctx(role="admin", params=None, **ws_overrides):
    ws = {"project_id": PROJECT, "timezone": "UTC", "audit_dataset": "ge_analytics"}
    ws.update(ws_overrides)
    settings = support.make_settings(workspace=ws)
    ctx = support.FakeCtx(settings=settings, params=params or {}, role=role)
    ctx.app.settings = settings_store.SettingsManager(settings, settings_store.MemoryStore())
    return ctx


class UsersAndArmorHardeningTest(unittest.TestCase):
    def test_acp_p1_05_wif_uuid_accepted_in_identity_and_hinted_email(self):
        self.assertTrue(identity.is_person_key(WIF_UUID))
        self.assertTrue(users._identity(WIF_UUID))
        self.assertTrue(users._identity("alice@example.com"))
        self.assertFalse(users._identity(""))
        self.assertFalse(users._identity("not-a-principal"))

        uid = uid_for(WIF_UUID)
        mixed_case = WIF_UUID.replace("workforcepools", "workforcePools").replace("corp-pool", "Corp-Pool")
        ctx = _make_ctx(params={"email": mixed_case})
        self.assertEqual(users._hinted_email(ctx, uid), WIF_UUID)
        self.assertIsNone(users._hinted_email(ctx, "0" * 16))

        # Long Entra-style WIF URI (>320 chars) is accepted when uid matches.
        long_wif = "principal://iam.googleapis.com/locations/global/workforcepools/corp-pool/subject/" + ("a" * 400)
        self.assertGreater(len(long_wif), 320)
        ctx_long = _make_ctx(params={"email": long_wif})
        self.assertEqual(users._hinted_email(ctx_long, uid_for(long_wif)), long_wif)

    def test_new_16_armor_blocks_excludes_automatic_runs(self):
        act_src = mock.Mock(label="bigquery:ge.act")
        ops_src = mock.Mock(label="bigquery:ge.ops")
        ctx = _make_ctx()
        ctx.audit_source = lambda logical, optional=False: (
            act_src if "activity" in logical else (ops_src if "armor" in logical else None)
        )
        with mock.patch.object(users, "act_ctes", return_value=(["act AS (SELECT 1)"], {"user": True, "agent": False, "method": False, "token": True})), \
                mock.patch.object(users, "prompt_caps", return_value=(False, False)), \
                mock.patch.object(users, "armor_ctes", return_value=(["ops AS (SELECT 1)"], {"verdict": True, "corr": True})):
            ctes, _parts, _labels, available = users.long_ctes(ctx)
        act_tok = next(c for c in ctes if c.startswith("act_tok AS ("))
        self.assertIn("NOT is_auto", act_tok)
        self.assertIn("armorBlocks", available)


class SsrfAndPinnedHttpsHardeningTest(unittest.TestCase):
    def test_acp_p1_09_ip_classification_rejects_cgnat_nat64_sitelocal_and_tunnels(self):
        blocked = [
            "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "0.0.0.0",
            "100.64.0.1", "100.127.255.254",
            "224.0.0.1", "240.0.0.1",
            "::1", "::", "fe80::1", "fc00::1", "fd12::1", "ff02::1",
            "fec0::1", "fec0:0:0:ffff::1",
            "64:ff9b::169.254.169.254", "64:ff9b::8.8.8.8", "64:ff9b:1::1",
            "2001:20::1", "2002:0808:0808::1", "2001:0000:4136:e378::1",
            "::ffff:127.0.0.1", "::ffff:100.64.0.1", "::ffff:169.254.169.254",
        ]
        for addr in blocked:
            self.assertFalse(config.is_public_address(addr), "expected %s to be blocked" % addr)
        for addr in ("8.8.8.8", "1.1.1.1", "2607:f8b0:4004:c07::65", "::ffff:8.8.8.8"):
            self.assertTrue(config.is_public_address(addr), "expected %s to be allowed" % addr)
        # Trailing-dot internal hostnames are rejected.
        self.assertIsNone(config.public_https_host("https://localhost./x"))
        self.assertIsNone(config.public_https_host("https://metadata.google.internal./computeMetadata/v1/"))

    def test_acp_p1_09_resolve_public_ips_fails_closed_on_mixed_answers(self):
        infos = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("8.8.8.8", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("100.64.0.5", 443)),
        ]
        with mock.patch.object(socket, "getaddrinfo", return_value=infos):
            self.assertEqual(config.resolve_public_ips("fx.example.com"), [])
            self.assertFalse(pricing_sync._public_address("fx.example.com"))

    def test_acp_p1_09_open_pinned_https_pins_ip_sets_tls12_and_sni(self):
        created = []
        fake_sock = mock.MagicMock()

        class _FakeResp:
            status = 200
            reason = "OK"
            headers = {}

            def read(self, amt=None):
                return b'{"rates":{"KRW":1400}}'

            def close(self):
                pass

            def getheader(self, name):
                return None

        orig_conn = base._PinnedHTTPSConnection

        class _ProbeConn(orig_conn):
            def __init__(self, host, pinned_ip, **kw):
                super().__init__(host, pinned_ip, **kw)
                created.append((host, pinned_ip, kw.get("context")))

            def request(self, method, path, body=None, headers=None):
                self._req = (method, path, body, headers)

            def getresponse(self):
                return _FakeResp()

        wrapped_hostnames = []

        def fake_wrap(sock, server_hostname=None):
            wrapped_hostnames.append(server_hostname)
            return sock

        with mock.patch.object(config, "resolve_public_ips", return_value=["93.184.216.34"]) as m_res, \
                mock.patch.object(base, "_PinnedHTTPSConnection", _ProbeConn), \
                mock.patch.object(socket, "create_connection", return_value=fake_sock) as m_cc, \
                mock.patch.object(base, "_tls_context") as m_tls:
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ssl_mock = mock.MagicMock(wraps=ssl_ctx)
            ssl_mock.minimum_version = ssl.TLSVersion.TLSv1_2
            ssl_mock.wrap_socket.side_effect = fake_wrap
            m_tls.return_value = ssl_mock

            fetch = pricing_sync.make_fetcher(["fx.example.com"], allow_redirects=False)
            body = fetch("https://fx.example.com/v1/latest?key=secret123")
        self.assertIn("1400", body)
        self.assertEqual(m_res.call_count, 1)
        m_cc.assert_called_once()
        self.assertEqual(m_cc.call_args[0][0], ("93.184.216.34", 443))
        self.assertEqual(wrapped_hostnames, ["fx.example.com"])
        self.assertEqual(created[0][0], "fx.example.com")
        self.assertEqual(created[0][1], "93.184.216.34")
        # Real _tls_context enforces TLS 1.2 minimum.
        self.assertEqual(base._tls_context().minimum_version, ssl.TLSVersion.TLSv1_2)

    def test_acp_p1_09_fx_fetch_rejects_redirects_and_redacts_query(self):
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
                r.getheader.return_value = "https://fx.example.com/other"
                return r

            def close(self):
                pass

        with mock.patch.object(config, "resolve_public_ips", return_value=["93.184.216.34"]), \
                mock.patch.object(base, "_PinnedHTTPSConnection", _RedirectConn):
            fetch_fx = pricing_sync.make_fetcher(["fx.example.com"], allow_redirects=False)
            with self.assertRaises(ValueError):
                fetch_fx("https://fx.example.com/v1?api_key=TOPSECRET")

        # Redirect re-validation when allow_redirects=True blocks private rebind on 2nd hop.
        with mock.patch.object(config, "resolve_public_ips", side_effect=[["93.184.216.34"], []]), \
                mock.patch.object(base, "_PinnedHTTPSConnection", _RedirectConn):
            fetch_page = pricing_sync.make_fetcher(["fx.example.com"], allow_redirects=True)
            with self.assertRaises(ValueError):
                fetch_page("https://fx.example.com/pricing")

        # telemetry_routing.notify uses open_pinned_https with allow_redirects=False.
        with mock.patch.object(base, "open_pinned_https") as m_open:
            telemetry_routing.notify({"webhook": "https://chat.googleapis.com/v1/spaces/x/messages?key=k&token=t"}, "hi")
        m_open.assert_called_once()
        self.assertIs(m_open.call_args.kwargs.get("allow_redirects"), False)
        self.assertEqual(m_open.call_args.kwargs.get("method"), "POST")

        # Query string redaction in fetch_fx statuses.
        settings = support.make_settings(pricing={"fx_sources": ["https://fx.example.com/latest?api_key=SECRET"]})
        _rates, statuses = pricing_sync.fetch_fx(
            ["KRW"], settings, {}, None, lambda _u: (_ for _ in ()).throw(RuntimeError("boom")), "2026-12-01T00:00:00Z"
        )
        self.assertNotIn("SECRET", statuses[0]["url"])
        self.assertEqual(statuses[0]["url"], "https://fx.example.com/latest")


class GeFeaturesAndNegCacheHardeningTest(unittest.TestCase):
    def test_acp_p1_12_only_admin_clears_negative_cache(self):
        for ident in (
            Identity("viewer@example.com", "viewer", "iap", "iap:v"),
            Identity("guest", "viewer", "guest", "guest"),
            Identity("guest-admin", "admin", "guest", "guest"),
            None,
        ):
            ctx = _make_ctx(params={"refresh": "1"})
            ctx.identity = ident
            ctx.app.cache.set(("de_disabled", PROJECT, "global"), True, 600)
            ctx.gcp = mock.Mock()
            ge_features._maybe_clear_disabled(ctx)
            self.assertTrue(ctx.app.cache.get(("de_disabled", PROJECT, "global"))[0])
            ctx.gcp.clear_negative_cache.assert_not_called()

        admin_ctx = _make_ctx(role="admin", params={"refresh": "1"})
        admin_ctx.app.cache.set(("de_disabled", PROJECT, "global"), True, 600)
        admin_ctx.gcp = mock.Mock()
        ge_features._maybe_clear_disabled(admin_ctx)
        self.assertFalse(admin_ctx.app.cache.get(("de_disabled", PROJECT, "global"))[0])
        admin_ctx.gcp.clear_negative_cache.assert_called_once()

    def test_new_17_generic_failed_precondition_does_not_poison_de_location(self):
        generic = GcpError("invalid", status=400, reason="FAILED_PRECONDITION", message="Data store is still attached")
        empty = GcpError("invalid", status=400, reason="FAILED_PRECONDITION", message="")
        not_act = GcpError("invalid", status=400, reason="FAILED_PRECONDITION", message="Discovery Engine API not activated")
        self.assertFalse(ge_features._api_disabled(generic))
        self.assertFalse(ge_features._api_disabled(empty))
        self.assertTrue(ge_features._api_disabled(not_act))

        ctx = _make_ctx()
        url = "https://discoveryengine.googleapis.com/v1/projects/%s/locations/global/collections/default_collection/engines" % PROJECT
        base._remember_rest_negative(ctx, url, generic)
        self.assertIsNone(base._lookup_rest_negative(ctx, url))
        base._remember_rest_negative(ctx, url, not_act)
        self.assertIsNotNone(base._lookup_rest_negative(ctx, url))

    def test_def_f_p2_078_and_074_camelcase_mcp_and_etag_on_patch(self):
        loc, rem = ge_features._extract_mcp_servers({
            "mcpServers": {
                "localServers": [{"id": "loc-1"}, {"serverId": "loc-2"}],
                "remoteServers": [{"id": "rem-1"}, {"server_id": "rem-2"}],
            }
        })
        self.assertEqual(loc, ["loc-1", "loc-2"])
        self.assertEqual(rem, ["rem-1", "rem-2"])
        # Snake case still works.
        loc2, rem2 = ge_features._extract_mcp_servers({
            "mcp_servers": {"local_servers": [{"id": "s-loc"}], "remote_servers": [{"id": "s-rem"}]}
        })
        self.assertEqual((loc2, rem2), (["s-loc"], ["s-rem"]))

        # PATCH forwards engine etag in body without putting etag into updateMask.
        ctx = _make_ctx()
        engine_name = "projects/%s/locations/global/collections/default_collection/engines/eng-1" % PROJECT
        patch_calls = []

        def fake_rest(method, url, **kw):
            if method == "GET":
                return {"name": engine_name, "etag": '"v42"', "features": {}}
            patch_calls.append((url, kw))
            return {"name": engine_name, "etag": '"v43"', "features": {"agent-gallery": "FEATURE_STATE_ON"}}

        ctx.rest = fake_rest
        res = ge_features._apply_one(ctx, PROJECT, "global", "eng-1", {"agent-gallery": "on"}, {})
        self.assertEqual(res["status"], "updated")
        self.assertEqual(patch_calls[0][1]["json_body"]["etag"], '"v42"')
        self.assertEqual(patch_calls[0][1]["params"]["updateMask"], "features")


class DstFoldAndSchemaHardeningTest(unittest.TestCase):
    def test_acp_p1_13_dst_fallback_fold1_no_regression_or_double_reset(self):
        ny = timeutil.get_zone("America/New_York")
        # 2026-11-01 01:15 EDT (fold=0) = 05:15Z; 01:15 EST (fold=1) = 06:15Z.
        fold0 = dt.datetime(2026, 11, 1, 5, 15, tzinfo=UTC).astimezone(ny)
        fold1 = dt.datetime(2026, 11, 1, 6, 15, tzinfo=UTC).astimezone(ny)
        self.assertEqual((fold0.fold, fold1.fold), (0, 1))

        # at="01:30": at fold=0 (05:15Z < 05:30Z) still previous day; at fold=1 (06:15Z >= 05:30Z) today 01:30 EDT (05:30Z).
        s0 = timeutil._calendar_start("daily", fold0, at="01:30")
        s1 = timeutil._calendar_start("daily", fold1, at="01:30")
        self.assertEqual(s0.astimezone(UTC), dt.datetime(2026, 10, 31, 5, 30, tzinfo=UTC))
        self.assertEqual(s1.astimezone(UTC), dt.datetime(2026, 11, 1, 5, 30, tzinfo=UTC))
        self.assertEqual(s1.fold, 0)

        # at="01:00": both fold=0 and fold=1 stay at 01:00 EDT (05:00Z), no double-reset.
        r0 = timeutil._calendar_start("daily", fold0, at="01:00")
        r1 = timeutil._calendar_start("daily", fold1, at="01:00")
        self.assertEqual(r0.astimezone(UTC), dt.datetime(2026, 11, 1, 5, 0, tzinfo=UTC))
        self.assertEqual(r1.astimezone(UTC), dt.datetime(2026, 11, 1, 5, 0, tzinfo=UTC))

        # credit_ledger.Cycle.week keeps exact fold=0 boundary (Sunday = 6).
        cyc = credit_ledger.Cycle(tz="America/New_York", weekday=6, at="01:30")
        ws, we = cyc.week(fold1)
        self.assertEqual(ws, dt.datetime(2026, 11, 1, 5, 30, tzinfo=UTC))
        self.assertEqual(we, dt.datetime(2026, 11, 8, 6, 30, tzinfo=UTC))

        # pricing_sync.last_scheduled_time & schedule_info across fold=1.
        cfg = support.make_settings(pricing={"sync_time": "01:30", "sync_timezone": "America/New_York"})
        self.assertEqual(pricing_sync.last_scheduled_time(cfg, fold1), dt.datetime(2026, 11, 1, 5, 30, tzinfo=UTC))
        self.assertEqual(pricing_sync.schedule_info(cfg, fold1)["nextRunAt"], "2026-11-02T06:30:00Z")

    def test_acp_p1_14_and_new_09_partitiontime_null_and_string_json_union(self):
        s_json = schema.TableSchema.from_dicts([
            {"name": "timestamp", "type": "TIMESTAMP"},
            {"name": "payload", "type": "JSON"},
        ], ingestion_partitioned=True)
        s_str = schema.TableSchema.from_dicts([
            {"name": "timestamp", "type": "TIMESTAMP"},
            {"name": "payload", "type": "STRING"},
        ], ingestion_partitioned=True)
        src1 = schema.Source(PROJECT, "ds", "t", "table", "t", s_json)
        src2 = schema.Source(SPOKE, "ds", "t", "table", "t", s_str)
        expected = ("(_PARTITIONTIME IS NULL OR (_PARTITIONTIME >= TIMESTAMP_SUB(TIMESTAMP_TRUNC(@start_ts, DAY), INTERVAL 1 DAY) "
                    "AND _PARTITIONTIME < TIMESTAMP_ADD(@end_ts, INTERVAL 3 DAY)))")
        self.assertIn(expected, src1.cte("a"))
        usql = schema.UnionSource([src1, src2]).cte("u")
        self.assertEqual(usql.count(expected), 2)
        self.assertIn("SAFE.PARSE_JSON(`payload`) AS `payload`", usql)
        self.assertNotIn("TO_JSON(`payload`)", usql)


class PricingAndCurrencyHardeningTest(unittest.TestCase):
    def test_acp_p1_15_rejects_nan_inf_neg_fx_and_preserves_synced_at_on_total_failure(self):
        settings = support.make_settings(pricing={"fx_sources": ["https://fx.example.com/rates"], "public_sources": ["https://aistudio.google.com/pricing"]})
        prev_fx = {"base": "USD", "updatedAt": "2026-11-01T00:00:00Z", "rates": {"KRW": {"rate": 1400.0, "source": "feed", "asOf": "2026-11-01"}}}
        # Non-finite JSON constant (NaN) rejected even with previous rate.
        rates, statuses = pricing_sync.fetch_fx(["KRW", "JPY"], settings, {}, prev_fx, lambda _u: '{"rates":{"KRW":NaN,"JPY":Infinity}}', "2026-12-01T00:00:00Z")
        self.assertEqual(statuses[0]["status"], "error")
        self.assertEqual(rates["KRW"]["rate"], 1400.0)
        self.assertNotIn("JPY", rates)
        # Negative / zero rates rejected even without previous rate.
        rates2, _ = pricing_sync.fetch_fx(["EUR", "GBP"], settings, {"EUR": (-0.9, "now")}, None, lambda _u: '{"rates":{"GBP":0}}', "2026-12-01T00:00:00Z")
        self.assertEqual(rates2, {})

        # 100% failure preserves syncedAt & fx.updatedAt and records lastAttemptAt & lastError.
        app = support.FakeApp()
        app.settings = settings_store.SettingsManager(settings, settings_store.MemoryStore())
        app.settings.mutate_pricing(lambda st: st.update({"syncedAt": "2026-11-01T00:00:00Z", "fx": dict(prev_fx)}), "admin")
        resp = pricing_sync.sync_pricing(app, actor="admin", fetcher=lambda _u: (_ for _ in ()).throw(RuntimeError("down")))
        self.assertEqual(resp["syncedAt"], "2026-11-01T00:00:00Z")
        self.assertEqual(resp["fx"]["updatedAt"], "2026-11-01T00:00:00Z")
        self.assertIsNotNone(resp["lastAttemptAt"])
        self.assertIsNotNone(app.settings.pricing_state().get("lastAttemptAt"))
        self.assertTrue(resp["lastError"])

        # Partial failure (FX ok, page fails) advances syncedAt & fx.updatedAt.
        def partial_fetch(url):
            if "aistudio" in url:
                raise RuntimeError("page down")
            return '{"rates":{"KRW":1410.0}}'
        resp2 = pricing_sync.sync_pricing(app, actor="admin", fetcher=partial_fetch)
        self.assertNotEqual(resp2["syncedAt"], "2026-11-01T00:00:00Z")
        self.assertIsNone(resp2["lastError"])

    def test_new_12_and_new_20_override_normalization_and_missing_fx_warning(self):
        ctx = _make_ctx()
        ctx.settings["pricing"]["model_overrides"] = [{"model": "publishers/google/models/Gemini-2.5-Pro", "input": 2.0, "output": 10.0}]
        rates, _ccy, _fx = pricing_sync.effective_token_rates(ctx, currency="USD")
        self.assertIn("gemini-2.5-pro", rates)
        self.assertEqual(rates["gemini-2.5-pro"]["input"], 2.0)

        # Missing FX warns when model_overrides are skipped in pricing.build_price_table.
        with mock.patch.object(pricing, "synced_prices", return_value=({}, None, "USD")):
            pricing.build_price_table(ctx, "KRW")
        self.assertTrue(any(w["code"] == "overrides_skipped_no_fx" for w in ctx.warnings), ctx.warnings)

    def test_acp_p1_16_caps_currency_scale_pivots_via_usd_and_never_returns_one_on_missing(self):
        ctx = _make_ctx()
        ctx.app.settings.mutate_pricing(
            lambda st: st.update({"fx": {"rates": {"KRW": {"rate": 1400.0}, "EUR": {"rate": 0.9}}}}), "admin"
        )
        self.assertAlmostEqual(models._caps_currency_scale({"capsCurrency": "EUR"}, "KRW", None, ctx=ctx), 1400.0 / 0.9)
        self.assertAlmostEqual(models._caps_currency_scale({"capsCurrency": "KRW"}, "USD", None, ctx=ctx), 1.0 / 1400.0)
        self.assertIsNone(models._caps_currency_scale({"capsCurrency": "JPY"}, "KRW", None, ctx=ctx))

        # build_usage warns currency_mismatch and omits unconvertible Caps cost (never mixes 1:1).
        rng = timeutil.DateRange(dt.date(2026, 12, 10), dt.date(2026, 12, 10), "day", "UTC")
        data = {
            "currency": "USD", "capsApi": True,
            "status": {"billing": False, "monitoring": False, "invocations": False, "agy": True, "logs": False},
            "products": {},
            "models": {
                "gemini-2.5-flash": {
                    "key": "gemini-2.5-flash", "name": "Gemini 2.5 Flash", "sources": {"antigravity"},
                    "billing": {}, "mon": None, "inv": None,
                    "agy": {rng.start: {"tokens": 1000, "prompt": 500, "candidate": 500, "cached": 0,
                                        "cost": 500.0, "hasCost": True, "costComplete": True, "bases": {"list_price"}}},
                    "skus": {}, "cost": 0.0, "costDaily": {},
                    "billingTokens": {"input": 0, "output": 0, "cached": 0, "tokens": 0},
                    "billingTokenDaily": {}, "billingTokenDailyByKind": {}, "other": {}, "named": True,
                    "unmonitoredTokens": {"input": 0, "output": 0, "cached": 0, "tokens": 0},
                    "unmonitoredDaily": {}, "unmonitoredDailyByKind": {}, "logs": {},
                    "monitoredByProject": {}, "loggedProjects": set(), "capsQuota": [],
                    "capsCurrency": "JPY", "metering": [], "factBasis": True,
                },
            },
        }
        with mock.patch.object(pricing_sync, "effective_token_rates", return_value=({}, "USD", {"rate": 1.0})):
            built = models.build_usage(ctx, rng, data)
        self.assertTrue(any(w["code"] == "currency_mismatch" for w in ctx.warnings))
        self.assertIsNone(built["models"][0]["cost"])

    def test_acp_p1_16_and_new_10_11_13_finops_models_pricing_agents(self):
        ctx = _make_ctx()
        ctx.app.settings.mutate_pricing(
            lambda st: st.update({"fx": {"rates": {"KRW": {"rate": 1400.0}}}}), "admin"
        )
        src = _billing_source()
        rng = timeutil.DateRange(dt.date(2026, 12, 10), dt.date(2026, 12, 11), "day", "UTC")

        # rising_skus normalizes mixed currencies instead of raw summing.
        def fake_rising_q(sql, params, mod):
            self.assertIn("currency", sql)
            return [
                {"day": dt.date(2026, 12, 10), "sku": "S1", "service": "Vertex AI", "cost": 140000.0, "currency": "KRW"},
                {"day": dt.date(2026, 12, 11), "sku": "S1", "service": "Vertex AI", "cost": 140000.0, "currency": "KRW"},
                {"day": dt.date(2026, 12, 11), "sku": "S1", "service": "Vertex AI", "cost": 10.0, "currency": "USD"},
            ]
        ctx.query = fake_rising_q
        ris = finops.rising_skus(ctx, src, [dt.date(2026, 12, 11)], "all", "UTC", currency="KRW")
        self.assertAlmostEqual(ris[dt.date(2026, 12, 11)][0]["delta"], 14000.0)

        # pricing.effective_prices normalizes mixed currencies via row fx and warns when missing.
        prices, ccy, _ = pricing.effective_prices([
            {"sku": "Gemini 2.5 Flash Input Tokens", "service": "Vertex AI", "unit": "tokens", "pricing_unit": "tokens",
             "amount": 1_000_000, "cost": 1400.0, "currency": "KRW", "fx": 1400.0},
            {"sku": "Gemini 2.5 Flash Input Tokens", "service": "Vertex AI", "unit": "tokens", "pricing_unit": "tokens",
             "amount": 1_000_000, "cost": 1.0, "currency": "USD", "fx": 1.0},
        ])
        self.assertEqual(ccy, "KRW")
        self.assertAlmostEqual(prices["gemini-2.5-flash"]["input"], 1400.0)

        # NEW-10: spike_min_delta converted from USD to billing currency KRW.
        ctx.range = rng
        ctx.settings["finops"]["spike_min_delta"] = 100  # USD -> 140,000 KRW
        ctx.settings["finops"]["spike_threshold_pct"] = 10
        ctx.billing_source = lambda warn_unconfigured=False: src
        def fake_sum_q(sql, params, mod):
            if "AS ai_gross" in sql:
                return [
                    {"day": dt.date(2026, 12, 10), "gross": 1000.0, "credits": 0.0, "ai_gross": 1000.0, "currency": "KRW"},
                    {"day": dt.date(2026, 12, 11), "gross": 2000.0, "credits": 0.0, "ai_gross": 2000.0, "currency": "KRW"},
                ]
            return []
        ctx.query = fake_sum_q
        summ = finops.summary(ctx)
        self.assertEqual(summ["spikes"], [])  # +1000 KRW < 140,000 KRW

        # finops.summary normalizes mixed-currency skus and credit_rows to primary KRW.
        def fake_mix_q(sql, params, mod):
            if "AS ai_gross" in sql:
                return [{"day": dt.date(2026, 12, 10), "gross": 14000.0, "credits": -1400.0, "ai_gross": 14000.0, "currency": "KRW"}]
            if "UNNEST(b.credits)" in sql:
                return [
                    {"type": "PROMOTION", "name": "Promo", "amount": -1400.0, "currency": "KRW"},
                    {"type": "PROMOTION", "name": "Promo", "amount": -2.0, "currency": "USD"},
                ]
            if "GROUP BY service, sku, currency" in sql:
                return [
                    {"service": "Vertex AI", "sku": "S1", "cost": 1400.0, "currency": "KRW"},
                    {"service": "Vertex AI", "sku": "S1", "cost": 10.0, "currency": "USD"},
                ]
            return []
        ctx.query = fake_mix_q
        summ2 = finops.summary(ctx)
        self.assertEqual(len(summ2["topSkus"]), 1)
        self.assertAlmostEqual(summ2["topSkus"][0]["cost"], 15400.0)
        self.assertEqual(len(summ2["credits"]), 1)
        self.assertAlmostEqual(summ2["credits"][0]["amount"], -4200.0)

        # models.usage_data normalizes mixed-currency billing rows (without scaling token counts).
        ctx.query = lambda sql, params, mod: [
            {"bucket": dt.date(2026, 12, 10), "sku": "Gemini 2.5 Flash Input Tokens", "service": "Vertex AI",
             "unit": "tokens", "pricing_unit": "tokens", "amount": 1000.0, "cost": 1400.0, "currency": "KRW"},
            {"bucket": dt.date(2026, 12, 10), "sku": "Gemini 2.5 Flash Input Tokens", "service": "Vertex AI",
             "unit": "tokens", "pricing_unit": "tokens", "amount": 2000.0, "cost": 1.0, "currency": "USD"},
        ]
        with mock.patch.object(monitoring, "token_counts", return_value=({}, True)), \
                mock.patch.object(monitoring, "invocation_counts", return_value={}):
            ud = models.usage_data(ctx, rng)
        self.assertEqual(ud["currency"], "KRW")
        self.assertAlmostEqual(ud["models"]["gemini-2.5-flash"]["cost"], 2800.0)
        self.assertAlmostEqual(ud["models"]["gemini-2.5-flash"]["billingTokens"]["input"], 3000.0)

        # NEW-11: missing slot rate emits None (not 0.0).
        ctx2 = _make_ctx()
        rates_map = {"gemini-2.5-flash": {"input": 0.5, "output": None, "cached": None, "source": "override", "label": "Gemini 2.5 Flash"}}
        mon_counts = {"gemini-2.5-flash": {"input": {dt.date(2026, 12, 10): 1000}, "output": {dt.date(2026, 12, 10): 1000}, "cached": {}, "other": {}, "total": {dt.date(2026, 12, 10): 2000}}}
        with mock.patch.object(pricing_sync, "effective_token_rates", return_value=(rates_map, "USD", {"rate": 1.0})), \
                mock.patch.object(monitoring, "token_counts", return_value=(mon_counts, True)), \
                mock.patch.object(finops, "_agy_daily_model_tokens", return_value=({}, None)):
            est = finops.token_estimated_spend(ctx2, rng, "all")
        by_kind = {s["kind"]: s for s in est["skus"]}
        self.assertEqual(by_kind["input"]["unitPricePerMillion"], 0.5)
        self.assertIsNone(by_kind["output"]["unitPricePerMillion"])
        self.assertEqual(by_kind["output"]["priceSource"], "unpriced")

        # NEW-13: _agy_daily_model_tokens warns on spoke failure and does not cache partial results.
        ctx3 = _make_ctx(projects=[SPOKE])
        calls = [0]
        def fake_log(c, proj, log_id, s, e):
            calls[0] += 1
            if proj == SPOKE:
                raise GcpError("timeout", status=504, message="timeout")
            return [], False, None
        from controlplane.services import governance
        with mock.patch.object(governance, "_logging_usage_project", side_effect=fake_log):
            finops._agy_daily_model_tokens(ctx3, rng.start_ts(), rng.end_ts(), "UTC")
            self.assertTrue(any(w["source"].startswith("logging:%s:" % SPOKE) for w in ctx3.warnings))
            first_calls = calls[0]
            finops._agy_daily_model_tokens(ctx3, rng.start_ts(), rng.end_ts(), "UTC")
            self.assertGreater(calls[0], first_calls)  # was not cached

        # agents.runtime_costs filters by selected_project and normalizes currencies.
        ctx4 = _make_ctx(projects=[SPOKE], params={"project": SPOKE})
        ctx4.billing_source = lambda warn_unconfigured=False: _billing_source(with_resource=True)
        seen = {}
        def fake_rc_q(sql, params, mod):
            seen["sql"] = sql
            seen["params"] = params
            return [
                {"engine": "e1", "cost": 1400.0, "currency": "KRW"},
                {"engine": "e1", "cost": 2.0, "currency": "USD"},
            ]
        ctx4.query = fake_rc_q
        ctx4.app.settings = ctx.app.settings
        rc = agents.runtime_costs(ctx4, rng)
        self.assertEqual(seen["params"]["project"], SPOKE)
        self.assertAlmostEqual(rc["e1"]["cost"], 4200.0)
        self.assertEqual(rc["e1"]["currency"], "KRW")


class GatewayCentralAuditAndP2HardeningTest(unittest.TestCase):
    def test_acp_p1_17_agent_gateway_referenced_fails_closed_on_truncation_and_spoke_error(self):
        many = ["spoke-%02d" % i for i in range(30)]
        ctx = _make_ctx(projects=many)
        gw = {"project": PROJECT, "projectNumber": "123"}
        with self.assertRaises(ApiError) as cm:
            agent_gateway._referenced(ctx, gw, PROJECT, "us-central1", "gw-1")
        self.assertEqual(cm.exception.status, 409)

        ctx2 = _make_ctx(projects=[SPOKE])
        def fake_list(c, url, key, max_pages=10):
            if "/projects/%s/" % SPOKE in url:
                raise GcpError("unavailable", status=503, message="boom")
            return [], [], False
        with mock.patch.object(agent_gateway, "_list_all", side_effect=fake_list):
            with self.assertRaises(ApiError) as cm2:
                agent_gateway._referenced(ctx2, gw, PROJECT, "us-central1", "gw-1")
        self.assertEqual(cm2.exception.status, 409)

    def test_acp_p1_18_central_audit_applies_project_filter_when_org_scope_filtered(self):
        s = schema.TableSchema.from_dicts([
            {"name": "logName", "type": "STRING"},
            {"name": "timestamp", "type": "TIMESTAMP"},
        ])
        reg = mock.Mock()
        reg.tables.return_value = {"da": {"table": "da"}}
        reg.source.side_effect = lambda p, d, l, q, m: schema.Source(p, d, l, "table", l, s)
        app = support.FakeApp()
        app.registry = reg
        ws = {"project_id": PROJECT, "projects": [SPOKE], "audit_project": "central-logs",
              "audit_dataset": "ge_analytics", "scope_type": "organization", "scope_ids": ["123"],
              "scope_filter": "gemini_enterprise"}
        ctx = base.Ctx(app, support.make_settings(workspace=ws), 1, Identity("a@example.com", "admin", "google", "u:a"))
        scoped = ctx.audit_source("da")
        self.assertEqual(scoped.project_filter, (PROJECT, SPOKE))

    def test_def_f_04_05_and_new_18_models_hardening(self):
        # DEF-F-04: _model_top_users passes credit_prefixes and honors modules.antigravity=False.
        ctx = _make_ctx()
        ctx.settings["governance"]["antigravity"]["credit_model_prefixes"] = ["gemini-2.5"]
        ctx.settings["modules"]["antigravity"] = False
        rng = timeutil.DateRange(dt.date(2026, 12, 10), dt.date(2026, 12, 10), "day", "UTC")
        seen_prefixes = []
        def fake_entries(row, prefixes, ccy, **kw):
            seen_prefixes.append(prefixes)
            return [
                {"model": "gemini-2.5-flash", "surface": "antigravity", "requests": 5, "tokens": 500, "cost": 1.0},
                {"model": "gemini-2.5-flash", "surface": "gemini_platform", "requests": 2, "tokens": 200, "cost": 0.2},
            ]
        with mock.patch.object(models.caps_client, "client_for", return_value=object()), \
                mock.patch.object(models.caps_usage, "user_rows", return_value={"currency": "USD", "rows": {"alice@example.com": {}}}), \
                mock.patch.object(models.caps_usage, "price_map", return_value={}), \
                mock.patch.object(models.caps_usage, "model_entries", side_effect=fake_entries):
            top = models._model_top_users(ctx, rng, "gemini-2.5-flash")
        self.assertEqual(seen_prefixes, [("gemini-2.5",)])
        self.assertEqual(top[0]["surfaces"], ["gemini_platform"])
        self.assertEqual(top[0]["tokens"], 200)

        # DEF-F-05: admin GET (default record=False) does not mutate settings or scan 90 days.
        with mock.patch.object(ctx.app.settings, "record_models", side_effect=AssertionError("must not mutate")):
            models.model_flags(ctx, ["gemini-new-x"])
        models.model_flags(ctx, ["gemini-new-x"], record=True)
        self.assertTrue(any(e["key"] == "gemini-new-x" for e in ctx.app.settings.snapshot()[0]["model_catalog"]["known_models"]))

        # NEW-18: unpriced 0-token model coexisting with unpriced non-zero model keeps totals.cost=None;
        # detail costTrend is None for unpriced model.
        data = {
            "currency": "USD", "capsApi": False,
            "status": {"billing": False, "monitoring": True, "invocations": False, "agy": False, "logs": False},
            "products": {},
            "models": {
                "zero-unpriced": {"key": "zero-unpriced", "name": "Zero", "sources": {"monitoring"}, "billing": {},
                                  "mon": {"input": 0, "output": 0, "cached": 0, "total": 0, "daily": {}, "dailyByKind": {}},
                                  "inv": None, "agy": {}, "skus": {}, "cost": 0.0, "costDaily": {},
                                  "billingTokens": {"input": 0, "output": 0, "cached": 0, "tokens": 0},
                                  "billingTokenDaily": {}, "billingTokenDailyByKind": {}, "other": {}, "named": True,
                                  "unmonitoredTokens": {"input": 0, "output": 0, "cached": 0, "tokens": 0},
                                  "unmonitoredDaily": {}, "unmonitoredDailyByKind": {}, "logs": {},
                                  "monitoredByProject": {}, "loggedProjects": set(), "capsQuota": [],
                                  "capsCurrency": None, "metering": [], "factBasis": False},
                "busy-unpriced": {"key": "busy-unpriced", "name": "Busy", "sources": {"monitoring"}, "billing": {},
                                  "mon": {"input": 100, "output": 0, "cached": 0, "total": 100, "daily": {rng.start: 100}, "dailyByKind": {}},
                                  "inv": None, "agy": {}, "skus": {}, "cost": 0.0, "costDaily": {},
                                  "billingTokens": {"input": 0, "output": 0, "cached": 0, "tokens": 0},
                                  "billingTokenDaily": {}, "billingTokenDailyByKind": {}, "other": {}, "named": True,
                                  "unmonitoredTokens": {"input": 0, "output": 0, "cached": 0, "tokens": 0},
                                  "unmonitoredDaily": {}, "unmonitoredDailyByKind": {}, "logs": {},
                                  "monitoredByProject": {}, "loggedProjects": set(), "capsQuota": [],
                                  "capsCurrency": None, "metering": [], "factBasis": False},
            },
        }
        with mock.patch.object(pricing_sync, "effective_token_rates", return_value=({}, "USD", None)):
            built = models.build_usage(ctx, rng, data)
            self.assertIsNone(built["totals"]["cost"])
            self.assertIsNone(built["costTrend"])
            ctx_d = _make_ctx(params={"model": "busy-unpriced"})
            ctx_d.range = rng
            with mock.patch.object(models, "usage_data", return_value=data):
                det = models.detail(ctx_d)
            self.assertIsNone(det["trends"]["cost"])

    def test_def_f_p2_140_memo_honors_refresh_and_new_14_activity_months_no_error_cache(self):
        app = support.FakeApp()
        ctx = base.Ctx(app, support.make_settings(), 1, Identity("a@example.com", "admin", "google", "u:a"))
        n = [0]
        def fn(_c):
            n[0] += 1
            return n[0]
        self.assertEqual(ctx.memo("k", "1", fn, ttl=600), 1)
        self.assertEqual(ctx.memo("k", "1", fn, ttl=600), 1)
        ctx.params["refresh"] = "1"
        self.assertEqual(ctx.memo("k", "1", fn, ttl=600), 2)

        # clear_matching with unrelated predicate must NOT bump _clear_gen or discard in-flight get_or_compute.
        gen_before = app.cache._clear_gen
        def compute_while_clearing():
            app.cache.clear_matching(lambda k: isinstance(k, tuple) and k[0] == "de_disabled")
            return "kept"
        val, cached = app.cache.get_or_compute(("caps_api_health",), 60, compute_while_clearing)
        self.assertEqual((val, cached), ("kept", False))
        self.assertEqual(app.cache._clear_gen, gen_before)
        self.assertEqual(app.cache.get(("caps_api_health",)), (True, "kept"))

        # activity_months does not cache [cur_ym] on error.
        ctx_am = _make_ctx()
        attempts = [0]
        def flaky_query(sql, params, mod):
            attempts[0] += 1
            if attempts[0] == 1:
                raise RuntimeError("bq down")
            return [{"table_name": "cloudaudit_googleapis_com_data_access", "ym": "202611"}]
        ctx_am.query = flaky_query
        ctx_am.child = lambda rng=None: ctx_am
        with mock.patch.object(timeutil, "today_in", return_value=dt.date(2026, 12, 2)), \
                mock.patch.object(activity_months, "_monitoring_months", return_value=set()):
            out1 = activity_months.discover(ctx_am)
            out2 = activity_months.discover(ctx_am)
        self.assertEqual(out1["all"], ["2026-12"])
        self.assertEqual(out2["all"], ["2026-11"])

    def test_monitoring_model_armor_and_notebooklm_p2s(self):
        # monitoring warns on max_pages truncation across all 3 paginated helpers (and replays on cache hit).
        ctx = _make_ctx()
        ctx.gcp = mock.Mock()
        s = dt.datetime(2026, 12, 1, tzinfo=UTC)
        e = dt.datetime(2026, 12, 2, tzinfo=UTC)
        with mock.patch.object(base, "request_get", return_value=({"timeSeries": [], "nextPageToken": "tok"}, {})):
            monitoring.time_series(ctx, monitoring.TOKEN_METRIC, [], s, e, max_pages=1)
        self.assertTrue(any(w["code"] == "truncated" for w in ctx.warnings))
        ctx.warnings.clear()
        with mock.patch.object(base, "request_get", side_effect=AssertionError("should hit cache")):
            monitoring.time_series(ctx, monitoring.TOKEN_METRIC, [], s, e, max_pages=1)
        self.assertTrue(any(w["code"] == "truncated" for w in ctx.warnings))
        ctx.warnings.clear()
        ctx.gcp.request.return_value = ({"metricDescriptors": [], "nextPageToken": "tok"}, {})
        monitoring.metric_types(ctx, PROJECT, "aiplatform.googleapis.com/", max_pages=1)
        self.assertTrue(any(w["code"] == "truncated" for w in ctx.warnings))
        ctx.warnings.clear()
        ctx.gcp.request.return_value = ({"timeSeries": [], "nextPageToken": "tok"}, {})
        monitoring.aligned_series(ctx, PROJECT, 'metric.type="x"', s, e, "ALIGN_SUM", max_pages=1)
        self.assertTrue(any(w["code"] == "truncated" for w in ctx.warnings))

        # model_armor: by_user applies human_sql and missing verdict sets trend=None.
        ctx_ma = _make_ctx()
        ctx_ma.range = timeutil.DateRange(dt.date(2026, 12, 1), dt.date(2026, 12, 1), "day", "UTC")
        fake_src = mock.Mock(label="bigquery:ge.ops")
        fake_act = mock.Mock(label="bigquery:ge.act")
        ctx_ma.audit_source = lambda logical, optional=False: fake_src if "armor" in logical else fake_act
        captured = []
        ctx_ma.query = lambda sql, params, mod: captured.append(sql) or []
        with mock.patch.object(model_armor, "armor_totals", return_value={"totals": {"cur": {"ops": 5}, "prev": {}}, "buckets": {}, "caps": {"verdict": False}}), \
                mock.patch.object(model_armor, "armor_ctes", return_value=(["ops AS (SELECT 1)"], {"verdict": False})), \
                mock.patch.object(model_armor, "attribution_ctes", return_value=["act AS (SELECT 1)"]):
            ma_out = model_armor.summary(ctx_ma)
        self.assertIsNone(ma_out["trend"])
        user_sql = next(q for q in captured if "origin = 'user'" in q)
        self.assertIn("workforcepools", user_sql)

        # notebooklm: accepts WIF humans, case-insensitive prompt_key, excludes 0-prompt callers.
        nb_schema = schema.TableSchema.from_dicts([
            {"name": "timestamp", "type": "TIMESTAMP"},
            {"name": "protopayload_auditlog", "type": "RECORD", "fields": [
                {"name": "serviceName", "type": "STRING"},
                {"name": "methodName", "type": "STRING"},
                {"name": "resourceName", "type": "STRING"},
                {"name": "authenticationInfo", "type": "RECORD", "fields": [{"name": "principalEmail", "type": "STRING"}]},
            ]},
        ])
        nb_src = schema.Source(PROJECT, "ge", "da", "table", "da", nb_schema)
        nb_sql = "\n".join(notebooklm.nb_ctes(nb_src))
        self.assertIn("workforcepools", nb_sql)
        self.assertIn("LOWER(", nb_sql)
        self.assertIn(notebooklm.PROMPT_METHOD.lower(), nb_sql)

        ctx_nb = _make_ctx()
        ctx_nb.range = ctx_ma.range
        ctx_nb.audit_source = lambda logical, optional=False: nb_src
        nb_queries = []
        def fake_nb_q(sql, params, mod):
            nb_queries.append(sql)
            return [{"email": "reader@example.com", "prompts": 0, "notebooks": 1},
                    {"email": "writer@example.com", "prompts": 2, "notebooks": 1}]
        ctx_nb.query = fake_nb_q
        with mock.patch.object(notebooklm, "nb_totals", return_value=({"cur": {}, "prev": {}}, {})):
            nb_out = notebooklm.summary(ctx_nb)
        self.assertIn("HAVING prompts > 0", nb_queries[0])
        self.assertEqual([u["email"] for u in nb_out["topUsers"]], ["writer@example.com"])

    def test_def_f_p2_039_overview_prev_uses_usage_object_when_facts_lack_attribution(self):
        ctx = _make_ctx()
        prev = timeutil.DateRange(dt.date(2026, 9, 1), dt.date(2026, 9, 7), "day", "UTC")
        fake_reply = mock.Mock(data={
            "telemetry": {"token_sources": {"gemini_platform": "logs"}},
            "summary": {"unattributed_tokens": 200},
            "data": [
                {"bucket_start": "2026-09-02T00:00:00Z", "model": "gemini-2.5-flash",
                 "surface": "antigravity", "project": PROJECT, "total_tokens": 500},
            ],
        }, warnings=[], headers={})
        fake_client = mock.Mock()
        fake_client.get_all.return_value = fake_reply
        fake_usage = mock.Mock(ok=True, users={"alice@example.com": {"tokens": 300}})
        with mock.patch.object(overview.caps_client, "client_for", return_value=fake_client), \
                mock.patch.object(overview.caps_usage, "_note"), \
                mock.patch.object(overview.caps_usage, "usage_object", return_value=fake_usage) as m_uo:
            tot = overview._prev_period_totals(ctx, prev, False, True)
        self.assertEqual(tot["agyTokens"], 300)
        m_uo.assert_called_once()

        # When row-level attribution marks user=None or attribution=unattributed, no extra usage_object call is needed.
        fake_reply2 = mock.Mock(data={
            "telemetry": {"token_sources": {"gemini_platform": "logs"}},
            "data": [
                {"bucket_start": "2026-09-02T00:00:00Z", "model": "gemini-2.5-flash",
                 "surface": "antigravity", "project": PROJECT, "user": "alice@example.com", "total_tokens": 300},
                {"bucket_start": "2026-09-02T00:00:00Z", "model": "gemini-2.5-flash",
                 "surface": "antigravity", "project": PROJECT, "user": None, "total_tokens": 200},
            ],
        }, warnings=[], headers={})
        fake_client.get_all.return_value = fake_reply2
        with mock.patch.object(overview.caps_client, "client_for", return_value=fake_client), \
                mock.patch.object(overview.caps_usage, "_note"), \
                mock.patch.object(overview.caps_usage, "usage_object", side_effect=AssertionError("unexpected")):
            tot2 = overview._prev_period_totals(ctx, prev, False, True)
        self.assertEqual(tot2["agyTokens"], 300)


class OpsAndIacHardeningTest(unittest.TestCase):
    def _read(self, rel):
        with open(os.path.join(REPO_ROOT, rel), encoding="utf-8") as fh:
            return fh.read()

    def test_ops_02_validate_env_kv_rejects_delimiters_and_newlines_without_leaking_value(self):
        deploy = self._read("scripts/deploy.sh")
        start = deploy.index("validate_env_kv() {")
        end = deploy.index("\n}\n", start) + 3
        fn_src = deploy[start:end]
        for bad_val, label in (
            ("Acme##AUTH_MODE=local", "double-hash"),
            ("line1\nSECRET_VAL=1", "newline"),
            ("line1\rSECRET_VAL=1", "cr"),
        ):
            script = "set -u\ndie() { echo \"DIE:$*\" >&2; exit 2; }\n" + fn_src + '\nvalidate_env_kv ORGANIZATION_NAME "$BAD_VAL"\n'
            env = dict(os.environ, BAD_VAL=bad_val)
            proc = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, check=False)
            self.assertNotEqual(proc.returncode, 0, label)
            self.assertNotIn("AUTH_MODE", proc.stderr + proc.stdout)
            self.assertNotIn("SECRET_VAL", proc.stderr + proc.stdout)
        # Valid value passes.
        ok_script = "set -u\ndie() { echo \"DIE:$*\" >&2; exit 2; }\n" + fn_src + '\nvalidate_env_kv ORGANIZATION_NAME "Acme Corp"\n'
        proc_ok = subprocess.run(["bash", "-c", ok_script], capture_output=True, text=True, check=False)
        self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
        # Bridge deploy also validates ORGANIZATION_NAME.
        self.assertIn("validate_env_kv ORGANIZATION_NAME", deploy)

    def test_ops_08_and_ops_14_common_sh_vpcsc_loc_match_and_impersonation(self):
        import tempfile
        common = self._read("scripts/lib/common.sh")
        self.assertNotIn("|prohibited by organization", common)
        with tempfile.TemporaryDirectory() as td:
            f_bare = os.path.join(td, "bare.txt")
            f_vpc = os.path.join(td, "vpc.txt")
            f_spv = os.path.join(td, "spv.txt")
            with open(f_bare, "w", encoding="utf-8") as fh:
                fh.write("Operation prohibited by organization policy\n")
            with open(f_vpc, "w", encoding="utf-8") as fh:
                fh.write("Request prohibited by organization policy. vpcServiceControls: blocked\n")
            with open(f_spv, "w", encoding="utf-8") as fh:
                fh.write("SECURITY_POLICY_VIOLATED\n")
            script = (
                "set -euo pipefail\n"
                f'source "{os.path.join(REPO_ROOT, "scripts/lib/common.sh")}"\n'
                f'if is_vpcsc_denial "{f_bare}"; then echo "BAD_BARE"; exit 1; fi\n'
                f'is_vpcsc_denial "{f_vpc}" || {{ echo "MISS_VPCSC"; exit 1; }}\n'
                f'is_vpcsc_denial "{f_spv}" || {{ echo "MISS_SPV"; exit 1; }}\n'
                'echo "VPCSC_OK"\n'
                'CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT="sa1@p.iam.gserviceaccount.com,sa2@p.iam.gserviceaccount.com, ,"\n'
                'out="$(gcloud_impersonated_account)"\n'
                'echo "IMP=$out"\n'
            )
            proc = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("VPCSC_OK", proc.stdout)
        self.assertIn("IMP=sa2@p.iam.gserviceaccount.com", proc.stdout)
        self.assertIn("def loc_match(", common)

    def test_ops_09_10_14_deploy_and_teardown_contracts(self):
        deploy = self._read("scripts/deploy.sh")
        teardown = self._read("scripts/teardown.sh")
        self.assertIn("cleanup_build_on_exit", deploy)
        self.assertIn("guide_add_cleanup", deploy)
        self.assertIn("_build/caps-source", deploy)
        self.assertIn("wait_for_sa", deploy)
        self.assertIn("X-Serverless-Authorization", deploy)
        self.assertIn("configure_iap_custom_oauth", deploy)
        self.assertIn("--attempt-deadline 300s", deploy)
        self.assertNotIn("--attempt-deadline 600s", deploy)
        # teardown reuses acp_discover_existing and removes bindings before SA deletion.
        self.assertIn("acp_discover_existing", teardown)
        self.assertIn("remove_resource_bindings", teardown)
        idx_sched = teardown.index("SCHEDULER_SA")
        idx_del_sa = teardown.index("iam service-accounts delete")
        self.assertLess(idx_sched, idx_del_sa)

    def test_ops_13_terraform_parity_and_fmt(self):
        tf = self._read("terraform/main.tf")
        self.assertIn('"roles/bigquery.user"', tf)
        self.assertIn('"roles/logging.configWriter"', tf)
        self.assertIn("google_iap_web_cloud_run_service_iam_member", tf)
        self.assertIn("var.service_name", tf)
        self.assertIn('var.billing_table_id != ""', tf)
        self.assertIn("SCAN_ALL_PROJECTS", tf)
        self.assertIn("DISABLED_MODULES", tf)
        self.assertIn("CAPS_API_PROJECT", tf)
        self.assertIn("RUNTIME_SERVICE_ACCOUNT", tf)
        self.assertFalse(os.path.exists(os.path.join(REPO_ROOT, "terraform", ".terraform")))

    def test_ops_16_freeze_and_migrate_scripts(self):
        freeze = self._read("scripts/acp_freeze_enforcement.sh")
        self.assertIn('REGION="asia-northeast3"', freeze)
        self.assertIn("valid_project_id", freeze)
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "migrate_acp_to_caps_mod", os.path.join(REPO_ROOT, "scripts", "migrate_acp_to_caps.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for bad in (float("nan"), float("inf"), float("-inf"), -1.0, True):
            sdoc = {"overrides": {"governance": {"antigravity": {"currency": "USD"}}},
                    "governance": {"exceptions": [{"email": "alice@example.com", "type": "limit", "costCap": bad}]}}
            with self.assertRaises(mod.InputError):
                mod.build_plan(sdoc, {}, {"currency": "USD"}, {}, {})
        # confirm_service_account_impact flag injects into step bodies.
        sdoc_ok = {"overrides": {"governance": {"antigravity": {"currency": "USD"}}},
                   "governance": {"exceptions": [{"email": "alice@example.com", "type": "limit", "costCap": 10.0}]}}
        plan = mod.build_plan(sdoc_ok, {}, {"currency": "USD"}, {}, {}, confirm_service_account_impact=True)
        self.assertTrue(plan["steps"][0]["body"]["confirm_service_account_impact"])

    def test_ops_17_and_p3_dockerignore_ci_guide_prepare_docs_and_no_tilde(self):
        di = self._read(".dockerignore")
        for pat in ("**/client_secret*.json", "**/*.pem", "**/*.key", "**/config.local.yaml", "**/.env", "**/.env.*"):
            self.assertIn(pat, di)
        self.assertIn("terraform fmt -check", self._read(".github/workflows/tests.yml"))
        self.assertIn('GUIDE_SKIP_REPORT=1', self._read("scripts/prepare.sh").split("unknown argument")[1][:40])
        self.assertIn('"${2:0:2}" != "--"', self._read("scripts/lib/guide.sh"))
        for rel in ("scripts/install.sh", "scripts/release_bundle.sh", "docs/install-requirements.md"):
            self.assertNotIn("v2.7.4", self._read(rel), rel)
        self.assertFalse(os.path.exists(os.path.join(REPO_ROOT, "~")))

    def test_browser_e2e_regressions_currency_breakdown_and_central_audit(self):
        import types
        from controlplane.services import caps_control, finops, base as svc_base
        # 1. normalize_currency_rows preserves single-currency proxy rows (dict subclass with dynamic get).
        class ProxyRow(dict):
            def get(self, k, d=None):
                return {"currency": "USD", "sku": "Gemini 2.5 Pro Input", "cost": 1.25}.get(k, d)
        out_rows, out_ccy = finops.normalize_currency_rows(None, [ProxyRow()], ("cost",), warn=False)
        self.assertEqual(out_ccy, "USD")
        self.assertEqual(out_rows[0].get("sku"), "Gemini 2.5 Pro Input")

        # 2. BUG-1: _summarize_project_currencies scales breakdown costs into KRW when FX present, or marks USD when absent.
        def _sample_proj():
            return [{
                "projectId": "p1", "hasCap": True, "amount": 200000.0, "currency": "KRW",
                "spent": 140000.0, "utilizationPct": 70.0, "state": "active",
                "topModels": [{"model": "m1", "cost": 100.0, "tokens": 1000, "requests": 1}],
                "users": [{"email": "a@example.com", "cost": 100.0, "models": [{"model": "m1", "cost": 100.0}]}],
                "groups": [{"groupId": "g1", "spent": 100.0, "models": [{"model": "m1", "cost": 100.0}],
                            "users": [{"email": "a@example.com", "spent": 100.0, "cost": 100.0,
                                       "models": [{"model": "m1", "cost": 100.0}]}]}],
                "noIdentity": {"cost": 5.0, "tokens": 10, "requests": 1},
            }]
        by_pid = {"p1": {"iam_deny_cap": {"current_spend": 140000.0, "currency": "KRW", "utilization_pct": 70.0}}}
        with mock.patch.object(caps_control, "_fx_rate_from_usd", side_effect=lambda _c, cur: 1400.0 if cur == "KRW" else 1.0):
            ps = _sample_proj()
            caps_control._summarize_project_currencies(None, ps, by_pid, {}, {"currency": "USD"}, False, facts_currency="USD")
            self.assertEqual(ps[0]["breakdownCurrency"], "KRW")
            self.assertEqual(ps[0]["topModels"][0]["cost"], 140000.0)
            self.assertEqual(ps[0]["users"][0]["cost"], 140000.0)
            self.assertEqual(ps[0]["groups"][0]["spent"], 140000.0)
            self.assertEqual(ps[0]["noIdentity"]["cost"], 7000.0)
        with mock.patch.object(caps_control, "_fx_rate_from_usd", side_effect=lambda _c, cur: 1.0 if cur == "USD" else None):
            ps2 = _sample_proj()
            caps_control._summarize_project_currencies(None, ps2, by_pid, {}, {"currency": "USD"}, False, facts_currency="USD")
            self.assertEqual(ps2[0]["breakdownCurrency"], "USD")
            self.assertEqual(ps2[0]["topModels"][0]["cost"], 100.0)

        # 3. BUG-3: single-project hub or logging-mode Caps API is not treated as a multi-project central_audit_project.
        fake_client = types.SimpleNamespace(configured=True, audit_project="solo-proj", usage_source="auto")
        fake_app = types.SimpleNamespace(caps_client=fake_client, cache=None)
        ctx_solo = types.SimpleNamespace(app=fake_app, ws={"audit_project": ""}, project="solo-proj", all_projects=["solo-proj"])
        self.assertEqual(svc_base.Ctx.central_audit_project.fget(ctx_solo), "")
        fake_client_log = types.SimpleNamespace(configured=True, audit_project="hub-proj", usage_source="logging")
        ctx_log = types.SimpleNamespace(app=types.SimpleNamespace(caps_client=fake_client_log, cache=None),
                                        ws={"audit_project": ""}, project="hub-proj", all_projects=["hub-proj", "spoke-1"])
        self.assertEqual(svc_base.Ctx.central_audit_project.fget(ctx_log), "")


if __name__ == "__main__":
    unittest.main()
