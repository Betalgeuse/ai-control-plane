"""Regression tests for v2.10.1 backend service, AI engine, and analyst eval hardening (DEF-F-01..12 + P2)."""

from __future__ import annotations

import copy
import datetime as dt
import importlib.util
import os
import unittest
from unittest import mock

import support  # noqa: F401  (puts src/ on sys.path)

from controlplane import ai as ai_mod
from controlplane import settings_store, timeutil
from controlplane.gcp import GcpError, QueryResult
from controlplane.httpkit import ApiError
from controlplane.security import Identity, uid_for
from controlplane.services import (
    agent_detail,
    agent_gateway,
    agents,
    analyst,
    gateway,
    ge_features,
    gemini_enterprise,
    model_armor,
    models,
    monitoring,
    notebooklm,
    overview,
    route_snapshots,
    telemetry,
    telemetry_routing as routing,
    users,
)

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PROJECT = "demo-project"
SPOKE = "spoke-project"
GIB = 2 ** 30
WRITER = "serviceAccount:service-100000@gcp-sa-logging.iam.gserviceaccount.com"
LOG_A = "projects/%s/logs/custom_app" % PROJECT
LOG_B = "projects/%s/logs/custom_app" % SPOKE
WIF_USER = "principal://iam.googleapis.com/locations/global/workforcePools/corp-pool/subject/alice"
GOOG_USER = "principal://goog/subject/alice@example.com"


class _FakeRoutingCloud:
    def __init__(self, etag=None):
        self.datasets = {}
        self.tables = {}
        self.sinks = {}
        self.exported_by_project = {}
        self.calls = []
        self.etag = etag
        self.fail_patch_table = False
        self.fail_delete_sink = set()
        self.patch_412_once = False

    def rest(self, method, url, json_body=None, params=None, headers=None, timeout=None):
        self.calls.append((method, url, copy.deepcopy(json_body), dict(headers or {})))
        import urllib.parse
        parsed = urllib.parse.urlparse(url)
        parts = [urllib.parse.unquote(p) for p in parsed.path.split("/") if p]
        if parsed.hostname == "bigquery.googleapis.com":
            proj = parts[3]
            if len(parts) == 5 and method == "POST":
                ref = json_body["datasetReference"]
                meta = dict(json_body, id="%s:%s" % (ref["projectId"], ref["datasetId"]), access=[])
                if self.etag:
                    meta["etag"] = self.etag
                self.datasets[(proj, ref["datasetId"])] = meta
                return copy.deepcopy(meta)
            key = (proj, parts[5])
            if len(parts) == 6:
                if key not in self.datasets:
                    raise GcpError("not_found", status=404)
                if method == "PATCH":
                    if self.patch_412_once:
                        self.patch_412_once = False
                        raise GcpError("conflict", status=412)
                    self.datasets[key].update(json_body)
                return copy.deepcopy(self.datasets[key])
            tkey = key + (parts[7],)
            if tkey not in self.tables:
                raise GcpError("not_found", status=404)
            if method == "PATCH":
                if self.fail_patch_table:
                    raise GcpError("unavailable", status=503)
                self.tables[tkey].update(json_body)
            return copy.deepcopy(self.tables[tkey])
        if parsed.hostname == "logging.googleapis.com":
            proj = parts[2]
            if method == "POST":
                name = json_body["name"]
                if (proj, name) in self.sinks:
                    raise GcpError("conflict", status=409)
                sink = dict(json_body, writerIdentity=WRITER)
                self.sinks[(proj, name)] = sink
                return copy.deepcopy(sink)
            name = parts[4]
            if (proj, name) not in self.sinks:
                raise GcpError("not_found", status=404)
            if method == "DELETE":
                if (proj, name) in self.fail_delete_sink:
                    raise GcpError("denied", status=403)
                del self.sinks[(proj, name)]
                return {}
            if method in ("PUT", "PATCH"):
                self.sinks[(proj, name)].update(json_body)
            return copy.deepcopy(self.sinks[(proj, name)])
        raise AssertionError("unexpected REST %s %s" % (method, url))

    def request(self, method, url, quota_project=None, params=None, timeout=None, **kwargs):
        proj = url.split("/projects/", 1)[1].split("/", 1)[0]
        data = self.exported_by_project.get(proj, {})
        series = [{"resource": {"type": "logging_sink", "labels": {"name": name}},
                   "points": [{"value": {"int64Value": str(val)}}]} for name, val in data.items()]
        return {"timeSeries": series}, {}


class _RoutingCtx(support.FakeCtx):
    def __init__(self, cloud, tz="UTC", projects=(PROJECT, SPOKE), routing_cfg=None, body=None, role="admin"):
        base_cfg = support.make_settings()
        rcfg = dict(base_cfg["telemetry"]["routing"], **(routing_cfg or {}))
        settings = support.make_settings(
            workspace={"project_id": PROJECT, "projects": list(projects), "timezone": tz, "audit_dataset": "ge_analytics"},
            telemetry={"routing": rcfg},
        )
        super().__init__(settings=settings, body=body, role=role)
        self.cloud = cloud
        self.gcp = cloud
        self.registry = mock.Mock(dataset_location=mock.Mock(return_value="US"))

    def rest(self, method, url, **kwargs):
        return self.cloud.rest(method, url, **kwargs)


class TelemetryRoutingHardeningTest(unittest.TestCase):
    def test_def_f01_negative_utc_tz_no_overflow(self):
        cloud = _FakeRoutingCloud()
        ctx = _RoutingCtx(cloud, tz="America/Los_Angeles", body={"title": "App", "project": PROJECT, "logs": [LOG_A]})
        with mock.patch.object(routing, "log_volumes", return_value={}):
            route = routing.save_route(ctx)["route"]
        # Active route with pausedAt=None must not overflow datetime.min in America/Los_Angeles.
        summary = routing.run_enforcement(ctx)
        self.assertEqual(summary["errors"], 0)
        # Paused route with 0001-01-01T00:00:00Z overflows .astimezone(America/Los_Angeles) -> clamped & resumed.
        def mark_paused(doc):
            doc["routes"][0]["status"] = "paused_budget"
            doc["routes"][0]["pausedAt"] = "0001-01-01T00:00:00Z"
        routing._mutate(ctx, mark_paused)
        with mock.patch.object(routing, "notify"):
            summary2 = routing.run_enforcement(ctx)
        self.assertEqual(summary2["resumed"], 1)
        # Positive-UTC max date clamp (9999-12-31T23:59:59Z stays paused without overflow).
        ctx_kr = _RoutingCtx(cloud, tz="Asia/Seoul")
        ctx_kr.app = ctx.app
        def mark_future(doc):
            doc["routes"][0]["status"] = "paused_budget"
            doc["routes"][0]["pausedAt"] = "9999-12-31T23:59:59Z"
        routing._mutate(ctx_kr, mark_future)
        with mock.patch.object(routing, "notify"):
            summary3 = routing.run_enforcement(ctx_kr)
        self.assertEqual(summary3["resumed"], 0)
        self.assertEqual(route["project"], PROJECT)

    def test_def_f02_sink_prefix_enforced(self):
        cloud = _FakeRoutingCloud()
        for bad in ("_Default", "_Required", "custom-unmanaged", 123):
            ctx = _RoutingCtx(cloud, body={"title": "App", "project": PROJECT, "logs": [LOG_A], "sinkName": bad})
            with mock.patch.object(routing, "log_volumes", return_value={}):
                with self.assertRaises(ApiError) as cm:
                    routing.save_route(ctx)
                self.assertEqual(cm.exception.code, "bad_request", bad)
        ctx = _RoutingCtx(cloud, body={"title": "App", "project": PROJECT, "logs": [LOG_A], "sinkName": "acp-tx-custom"})
        with mock.patch.object(routing, "log_volumes", return_value={}):
            res = routing.save_route(ctx)
        self.assertEqual(res["route"]["sink"], "acp-tx-custom")

    def test_def_f02_bytes_today_keyed_by_project_and_sink(self):
        cloud = _FakeRoutingCloud()
        ctx = _RoutingCtx(cloud, routing_cfg={"sink_daily_gb": 1.0, "daily_budget_gb": 0})
        with mock.patch.object(routing, "log_volumes", return_value={}):
            ctx.body = {"title": "Hub", "project": PROJECT, "logs": [LOG_A], "sinkName": "acp-tx-shared"}
            r_hub = routing.save_route(ctx)["route"]
            ctx.body = {"title": "Spoke", "project": SPOKE, "logs": [LOG_B], "sinkName": "acp-tx-shared"}
            r_spoke = routing.save_route(ctx)["route"]
        cloud.exported_by_project = {
            PROJECT: {"acp-tx-shared": int(2.0 * GIB)},
            SPOKE: {"acp-tx-shared": int(0.1 * GIB)},
        }
        with mock.patch.object(routing, "log_volumes", return_value={}):
            listed = {r["id"]: r["bytesToday"] for r in routing.get_routing(ctx)["routes"]}
        self.assertEqual(listed[r_hub["id"]], int(2.0 * GIB))
        self.assertEqual(listed[r_spoke["id"]], int(0.1 * GIB))
        with mock.patch.object(routing, "notify"):
            summary = routing.run_enforcement(ctx)
        self.assertEqual(summary["paused"], 1)
        self.assertTrue(cloud.sinks[(PROJECT, "acp-tx-shared")]["disabled"])
        self.assertFalse(cloud.sinks[(SPOKE, "acp-tx-shared")]["disabled"])

    def test_def_f02_orphan_sink_cleanup_and_warning_on_project_change(self):
        cloud = _FakeRoutingCloud()
        ctx = _RoutingCtx(cloud, body={"title": "App", "project": PROJECT, "logs": [LOG_A]})
        with mock.patch.object(routing, "log_volumes", return_value={}):
            r1 = routing.save_route(ctx)["route"]
            # Move to SPOKE -> old sink deleted.
            ctx.body = {"id": r1["id"], "project": SPOKE, "logs": [LOG_B]}
            routing.save_route(ctx)
            self.assertNotIn((PROJECT, r1["sink"]), cloud.sinks)
            self.assertIn((SPOKE, r1["sink"]), cloud.sinks)
            # Move back to PROJECT when deleting SPOKE sink fails -> warning recorded, route still saved.
            cloud.fail_delete_sink.add((SPOKE, r1["sink"]))
            ctx.warnings.clear()
            ctx.body = {"id": r1["id"], "project": PROJECT, "logs": [LOG_A]}
            r3 = routing.save_route(ctx)["route"]
            self.assertEqual(r3["project"], PROJECT)
            self.assertTrue(any(w["code"] == "cleanup_failed" for w in ctx.warnings))

    def test_def_f02_grant_writer_etag_and_412_retry(self):
        cloud = _FakeRoutingCloud(etag='"etag-1"')
        cloud.datasets[(PROJECT, "telemetry_routed")] = {"access": [], "etag": '"etag-1"'}
        cloud.patch_412_once = True
        ctx = _RoutingCtx(cloud)
        self.assertTrue(routing.grant_writer(ctx, "telemetry_routed", WRITER))
        patches = [c for c in cloud.calls if c[0] == "PATCH"]
        self.assertEqual(len(patches), 2)
        self.assertEqual(patches[0][3].get("If-Match"), '"etag-1"')

    def test_def_f02_last_retention_day_only_on_success(self):
        cloud = _FakeRoutingCloud()
        cloud.tables[(PROJECT, "telemetry_routed", "custom_app")] = {"timePartitioning": {"type": "DAY"}}
        ctx = _RoutingCtx(cloud, body={"title": "App", "project": PROJECT, "logs": [LOG_A]})
        with mock.patch.object(routing, "log_volumes", return_value={}):
            routing.save_route(ctx)
        # Change retention and force PATCH failure.
        ctx.settings["telemetry"]["routing"]["retention_days"] = 7
        cloud.fail_patch_table = True
        s_fail = routing.run_enforcement(ctx, trigger="daily")
        self.assertGreater(s_fail["errors"], 0)
        self.assertIsNone(routing.load_state(ctx).get("lastRetentionDay"))
        # Succeed now.
        cloud.fail_patch_table = False
        s_ok = routing.run_enforcement(ctx, trigger="daily")
        self.assertEqual(s_ok["errors"], 0)
        self.assertIsNotNone(routing.load_state(ctx).get("lastRetentionDay"))

    def test_def_f02_estimate_filter_guard_legacy_no_mutate_and_snapshot_purge(self):
        cloud = _FakeRoutingCloud()
        ctx = _RoutingCtx(cloud, body={"logs": [], "filter": ["not", "a", "string"]})
        with mock.patch.object(routing, "log_volumes", return_value={}):
            with self.assertRaises(ApiError) as cm:
                routing.estimate_route(ctx)
            self.assertEqual(cm.exception.code, "bad_request")
        orig = {"logNames": [LOG_A], "createConnector": False}
        ctx.body = dict(orig)
        with mock.patch.object(routing, "log_volumes", return_value={}), \
                mock.patch.object(route_snapshots, "purge") as purge:
            res = routing.legacy_create_sink(ctx)
            self.assertEqual(ctx.body, orig)
            self.assertGreaterEqual(purge.call_count, 1)
            purge.reset_mock()
            ctx.body = {"id": res["route"]["id"], "action": "pause"}
            routing.route_action(ctx)
            self.assertEqual(purge.call_count, 1)
            purge.reset_mock()
            ctx.body = {}
            routing.enforce(ctx)
            self.assertEqual(purge.call_count, 1)


class UsersHardeningTest(unittest.TestCase):
    def test_def_f03_detail_iam_identity_blind_and_viewer_view(self):
        settings = support.make_settings(security={"admins": ["boss@example.com"]})
        ctx_viewer = support.FakeCtx(settings=settings, role="viewer")
        ctx_viewer.identity = Identity("alice@example.com", "viewer", "iap", "iap:alice")
        ctx_admin = support.FakeCtx(settings=settings, role="admin")
        ctx_admin.identity = Identity("other-admin@example.com", "admin", "iap", "iap:other")
        state = {"state": "ENFORCEABLE_ALLOWED", "reason": None, "serviceAccount": False}
        with mock.patch.object(users.caps_client, "client_for", return_value=None):
            iam_v, _, _ = users._build_detail_iam(ctx_viewer, "alice@example.com", state, True, {}, {})
            iam_a, _, _ = users._build_detail_iam(ctx_admin, "alice@example.com", state, True, {}, {})
            iam_boss, _, _ = users._build_detail_iam(ctx_admin, "boss@example.com", state, True, {}, {})
        self.assertEqual(iam_v["actions"], iam_a["actions"])
        self.assertTrue(iam_v["actions"]["blockAll"])
        self.assertFalse(iam_v["isAdminTarget"])
        self.assertTrue(iam_boss["isAdminTarget"])
        self.assertFalse(iam_boss["actions"]["blockAll"])
        # viewer_view strips actions and isAdminTarget without mutating cached dict.
        cached = {"user": {"email": "boss@example.com"}, "iam": iam_boss}
        snap = copy.deepcopy(cached)
        stripped = users.detail_viewer_view(cached)
        self.assertIsNone(stripped["iam"]["actions"])
        self.assertNotIn("isAdminTarget", stripped["iam"])
        self.assertEqual(cached, snap)

    def test_def_f03_service_account_cost_none_and_excludes_agent_identity(self):
        ctx = support.FakeCtx()
        ctx.range = timeutil.parse_range({"preset": "7d"}, "UTC", 7)
        sa = "bot@demo-project.iam.gserviceaccount.com"
        ag = "principal://agents.global.org-1.system.id.goog/resources/aiplatform/projects/1/agents/9"
        table = {"sourced": True, "available": [], "users": {sa: {}, ag: {}}}
        caps_rows = {"currency": "USD", "rows": {sa: {"models": []}, ag: {"models": []}}}
        def fake_entries(crow, prefixes, ccy, email=None, price_map=None):
            if email == sa:
                return [{"model": "gemini-2.5-flash", "surface": "antigravity", "cost": None, "tokens": 100, "requests": 1}]
            return [{"model": "gemini-2.5-flash", "surface": "antigravity", "cost": 42.0, "tokens": 100, "requests": 1}]
        with mock.patch.object(users.caps_client, "client_for", return_value=object()), \
                mock.patch.object(users, "user_table", return_value=table), \
                mock.patch.object(users, "iam_context", return_value=(None, None)), \
                mock.patch.object(users, "_blocked_map", return_value={}), \
                mock.patch.object(users.caps_usage, "user_rows", return_value=caps_rows), \
                mock.patch.object(users.caps_usage, "price_map", return_value={}), \
                mock.patch.object(users.caps_usage, "model_entries", side_effect=fake_entries), \
                mock.patch.object(users, "_agent_platform_models", return_value=[]):
            out = users.list_users(ctx)
        self.assertEqual(out["kpis"]["serviceAccounts"], 1)
        self.assertIsNone(out["kpis"]["serviceAccountCost"])

    def test_def_f03_iam_context_fallback_guarded_and_empty_email_rejected(self):
        ctx = support.FakeCtx(body={"action": "block_all", "email": ""})
        with self.assertRaises(ApiError) as cm:
            users.access_action(ctx)
        self.assertEqual(cm.exception.code, "bad_request")
        ctx.body = {"action": "block_all", "email": "   "}
        with self.assertRaises(ApiError) as cm2:
            users.access_action(ctx)
        self.assertEqual(cm2.exception.code, "bad_request")
        # detail iam_context fallback catches error cleanly.
        dctx = support.FakeCtx(params={"uid": uid_for("alice@example.com"), "email": "alice@example.com", "part": "core"})
        dctx.range = timeutil.parse_range({"preset": "7d"}, "UTC", 7)
        with mock.patch.object(users, "_long_ctes_with_sources", return_value=(None, [], {}, {})), \
                mock.patch.object(users.caps_client, "client_for", return_value=object()), \
                mock.patch.object(users, "_blocked_map", return_value={"alice@example.com": {"active": True}}), \
                mock.patch.object(users, "iam_context", side_effect=RuntimeError("boom")), \
                mock.patch.object(users.caps_usage, "user_rows", return_value=None), \
                mock.patch.object(users.caps_usage, "price_map", return_value={}), \
                mock.patch.object(users.caps_usage, "user_projects", return_value=None), \
                mock.patch.object(users.caps_usage, "user_groups", return_value=None), \
                mock.patch.object(users, "_agent_platform_models", return_value=[]):
            with mock.patch("controlplane.services.caps_governance.single_user_iam", side_effect=RuntimeError("404")):
                out = users.detail(dctx)
        self.assertEqual(out["iam"]["state"], "UNKNOWN")


class ModelsHardeningTest(unittest.TestCase):
    def test_def_f04_model_top_users_excludes_service_accounts(self):
        ctx = support.FakeCtx()
        rng = timeutil.parse_range({"preset": "7d"}, "UTC", 7)
        wif_oid = "principal://iam.googleapis.com/locations/global/workforcepools/corp-pool/subject/oid-12345"
        caps = {"currency": "USD", "rows": {
            "alice@example.com": {"r": 1},
            wif_oid: {"r": 4},
            "worker@demo-project.iam.gserviceaccount.com": {"r": 2},
            "serviceaccount:ci@demo-project.iam.gserviceaccount.com": {"r": 3},
            "group:eng@example.com": {"r": 5},
            "deleted:user:old@example.com?uid=123": {"r": 6},
            "domain:example.com": {"r": 7},
            "principalset://iam.googleapis.com/locations/global/workforcepools/corp-pool/group/eng": {"r": 8},
        }}
        def fake_entries(row, prefixes, ccy, email=None, price_map=None):
            return [{"model": "gemini-2.5-flash", "surface": "antigravity", "requests": row["r"],
                     "tokens": 10, "promptTokens": 5, "outputTokens": 5, "cachedTokens": 0, "cost": 0.1}]
        with mock.patch.object(models.caps_client, "client_for", return_value=object()), \
                mock.patch.object(models.caps_usage, "user_rows", return_value=caps), \
                mock.patch.object(models.caps_usage, "price_map", return_value={}), \
                mock.patch.object(models.caps_usage, "model_entries", side_effect=fake_entries):
            top = models._model_top_users(ctx, rng, "gemini-2.5-flash")
        self.assertEqual([u["email"] for u in top], [wif_oid, "alice@example.com"])

    def test_def_f05_model_flags_skips_mutation_for_viewer_and_guest(self):
        mgr = settings_store.SettingsManager(support.make_settings(), settings_store.MemoryStore())
        for ident in (
            Identity("viewer@example.com", "viewer", "iap", "iap:v"),
            Identity("guest", "viewer", "guest", "guest"),
            None,
        ):
            ctx = support.FakeCtx(settings=mgr.snapshot()[0])
            ctx.app.settings = mgr
            ctx.identity = ident
            with mock.patch.object(mgr, "record_models", side_effect=AssertionError("must not mutate")):
                enabled, _ = models.model_flags(ctx, ["gemini-2.5-flash"])
            self.assertEqual(enabled, {"gemini-2.5-flash": True})
        # Admin GET (default record=False) must NOT mutate settings (DEF-F-05).
        admin_ctx = support.FakeCtx(settings=mgr.snapshot()[0], role="admin")
        admin_ctx.app.settings = mgr
        with mock.patch.object(mgr, "record_models", side_effect=AssertionError("must not mutate on GET")):
            models.model_flags(admin_ctx, ["gemini-2.5-flash"])
        # Explicit record=True allows admin (still blocked for viewer/guest above).
        models.model_flags(admin_ctx, ["gemini-2.5-flash"], record=True)
        known = mgr.snapshot()[0]["model_catalog"]["known_models"]
        self.assertTrue(any(e.get("key") == "gemini-2.5-flash" for e in known))

    def test_def_f05_estimate_mode_all_unpriced_returns_none_and_skips_empty_model_id(self):
        ctx = support.FakeCtx()
        rng = timeutil.parse_range({"preset": "7d"}, "UTC", 7)
        with mock.patch.object(models.monitoring, "token_counts",
                               return_value=({"": {"total": {}}, "   ": {"total": {}},
                                              "unknown-custom-x": {"input": {rng.start: 100}, "output": {}, "cached": {}, "total": {rng.start: 100}}}, True)), \
                mock.patch.object(models.monitoring, "invocation_counts",
                                  return_value={"": {"invocations": 5, "errors": 0, "daily": {}, "dailyErrors": {}},
                                                "unknown-custom-x": {"invocations": 1, "errors": 0, "daily": {rng.start: 1}, "dailyErrors": {}}}):
            data = models.usage_data(ctx, rng)
        self.assertEqual(list(data["models"].keys()), ["unknown-custom-x"])
        with mock.patch("controlplane.services.pricing_sync.effective_token_rates", return_value=({}, "USD", None)):
            out = models.build_usage(ctx, rng, data)
        self.assertEqual(out["costSource"], "token_estimate")
        self.assertIsNone(out["totals"]["cost"])
        self.assertIsNone(out["costTrend"])


class TelemetryHardeningTest(unittest.TestCase):
    def test_def_f06_connector_data_cache_key_and_no_error_cache(self):
        Gcp = type("Gcp", (), {})
        ctx = support.FakeCtx(params={"id": "conn_1"})
        ctx.gcp = Gcp()
        ctx.range = timeutil.parse_range({"start": "2026-10-01", "end": "2026-10-07"}, "UTC", 7)
        calls = {"n": 0}
        def fake_compute(c, cid, rng):
            calls["n"] += 1
            if calls["n"] == 1:
                c.warn("connector:conn_1", "upstream_unavailable", "down")
                return {"connector": {"id": cid, "health": "error"}}
            c.add_source("bigquery:demo.t")
            return {"connector": {"id": cid, "health": "ok"}, "proj": c.selected_project, "bd": rng.bucket_days}
        with mock.patch.object(telemetry, "_compute_connector_data", side_effect=fake_compute):
            r1 = telemetry.connector_data(ctx)
            self.assertEqual(r1["connector"]["health"], "error")
            # Error must not be cached -> 2nd call recomputes.
            r2 = telemetry.connector_data(ctx)
            self.assertEqual(calls["n"], 2)
            self.assertEqual(r2["proj"], "all")
            # Cache hit replays source without recomputing.
            ctx.sources.clear()
            r3 = telemetry.connector_data(ctx)
            self.assertEqual(calls["n"], 2)
            self.assertIn("bigquery:demo.t", ctx.sources)
            # Different selected_project misses cache.
            ctx.params["project"] = SPOKE
            r4 = telemetry.connector_data(ctx)
            self.assertEqual(calls["n"], 3)
            self.assertEqual(r4["proj"], SPOKE)
            # Different bucket_days misses cache even when granularity is identical.
            class _RngProxy:
                def __init__(self, base, bd):
                    self.start, self.end, self.granularity, self.bucket_days = base.start, base.end, base.granularity, bd
            ctx.range = _RngProxy(ctx.range, 7)
            r5 = telemetry.connector_data(ctx)
            self.assertEqual(calls["n"], 4)
            self.assertEqual(r5["bd"], 7)

    def test_def_f06_tops_sql_has_limit_and_project_and_admin_checks(self):
        ctx = support.FakeCtx(settings=support.make_settings(
            workspace={"project_id": PROJECT, "projects": [SPOKE], "audit_dataset": "ge_analytics", "timezone": "UTC"}
        ))
        # Out-of-workspace project rejected.
        bad = {"name": "Ext", "source": "bigquery",
               "bigquery": {"project": "evil-external-proj", "dataset": "ds", "table": "tbl"},
               "mapping": {"time": "ts"}}
        with self.assertRaises(ApiError) as cm:
            telemetry.validate_connector(ctx, bad)
        self.assertEqual(cm.exception.code, "bad_request")
        # Non-admin rejected on save/delete.
        vctx = support.FakeCtx(role="viewer", body={"id": "conn_12345678"})
        for fn in (telemetry.save_connector, telemetry.delete_connector):
            with self.assertRaises(ApiError) as cmv:
                fn(vctx)
            self.assertEqual(cmv.exception.code, "forbidden")
        # tops_sql has LIMIT in every UNION ALL branch.
        captured = []
        fake_schema = mock.Mock(tree={})
        fake_src = mock.Mock(schema=fake_schema, label="bigquery:demo.t")
        fake_src.cte.return_value = "src AS (SELECT 1)"
        ctx.range = timeutil.parse_range({"preset": "7d"}, "UTC", 7)
        ctx.query = lambda sql, params, mod: captured.append(sql) or []
        with mock.patch.object(telemetry, "_bq_source", return_value=(fake_src, {"time": "ts"})), \
                mock.patch.object(telemetry, "expr", return_value=None):
            telemetry._bq_data(ctx, {"bigquery": {"project": PROJECT}}, ctx.range, telemetry._empty_data({}, ctx.range))
        tops = next(s for s in captured if "'operation' AS kind" in s)
        self.assertEqual(tops.count("LIMIT 50"), 4)
        # save_override purges route snapshots.
        with mock.patch.object(route_snapshots, "purge") as purge:
            ctx.body = {"key": "log:test", "group": "G"}
            telemetry.save_override(ctx)
            self.assertEqual(purge.call_count, 1)


class MonitoringHardeningTest(unittest.TestCase):
    def test_def_f07_spoke_failure_warns_and_not_cached_and_blank_guarded(self):
        settings = support.make_settings(workspace={"project_id": PROJECT, "projects": [SPOKE], "timezone": "UTC",
                                                    "audit_dataset": "ge_analytics"})
        ctx = support.FakeCtx(settings=settings)
        start = dt.datetime(2026, 10, 1, tzinfo=dt.timezone.utc)
        end = dt.datetime(2026, 10, 2, tzinfo=dt.timezone.utc)
        calls = {"n": 0}
        def fake_proj(_c, proj, *a, **kw):
            calls["n"] += 1
            if proj == SPOKE:
                raise GcpError("unavailable", status=503)
            return [({"resource.label.project_id": proj}, [(dt.date(2026, 10, 1), 10)])]
        with mock.patch.object(monitoring, "_project_time_series", side_effect=fake_proj):
            out1 = monitoring.time_series(ctx, monitoring.TOKEN_METRIC, [], start, end)
            self.assertEqual(len(out1), 1)
            self.assertTrue(any(SPOKE in w["source"] for w in ctx.warnings))
            out2 = monitoring.time_series(ctx, monitoring.TOKEN_METRIC, [], start, end)
            self.assertEqual(len(out2), 1)
            self.assertEqual(calls["n"], 4)  # partial result not cached -> fetched both projects again
        # Blank project returns [] without HTTP call.
        bctx = support.FakeCtx(settings=support.make_settings(
            workspace={"project_id": "", "projects": [], "timezone": "UTC", "audit_dataset": "ge_analytics"}
        ))
        bctx.gcp = mock.Mock()
        self.assertEqual(monitoring.time_series(bctx, monitoring.TOKEN_METRIC, [], start, end), [])
        self.assertEqual(monitoring.metric_types(bctx, "", "ai"), {})
        self.assertEqual(monitoring.aligned_series(bctx, "  ", "f", start, end, "ALIGN_SUM"), [])
        bctx.gcp.request.assert_not_called()

    def test_def_f07_invocation_codes_and_url_quoting(self):
        ctx = support.FakeCtx()
        day = dt.date(2026, 10, 1)
        series = [
            ({"resource.label.model_user_id": "m", "metric.label.response_code": "200"}, [(day, 5)]),
            ({"resource.label.model_user_id": "m", "metric.label.response_code": "OK"}, [(day, 3)]),
            ({"resource.label.model_user_id": "m", "metric.label.response_code": ""}, [(day, 2)]),
            ({"resource.label.model_user_id": "m", "metric.label.response_code": "0"}, [(day, 1)]),
            ({"resource.label.model_user_id": "m", "metric.label.response_code": "500"}, [(day, 4)]),
        ]
        with mock.patch.object(monitoring, "time_series", return_value=series):
            inv = monitoring.invocation_counts(ctx, dt.datetime(2026, 10, 1, tzinfo=dt.timezone.utc),
                                               dt.datetime(2026, 10, 2, tzinfo=dt.timezone.utc))
        self.assertEqual((inv["m"]["invocations"], inv["m"]["errors"]), (15, 4))
        seen_urls = []
        with mock.patch.object(monitoring._base, "request_get",
                               side_effect=lambda _c, url, **kw: (seen_urls.append(url) or {}, {})):
            monitoring._project_time_series(ctx, "example.com:proj-1", "m", [],
                                            dt.datetime(2026, 10, 1, tzinfo=dt.timezone.utc),
                                            dt.datetime(2026, 10, 2, tzinfo=dt.timezone.utc))
        self.assertIn("example.com%3Aproj-1", seen_urls[0])


class SnapshotPurgeAndGatewayHardeningTest(unittest.TestCase):
    def test_def_f08_ge_features_and_agent_gateway_purge_snapshots_and_refresh_yes(self):
        ctx = support.FakeCtx(params={"refresh": "yes"})
        ctx.app.cache.set(("de_disabled", PROJECT, "global"), True, 600)
        ge_features._maybe_clear_disabled(ctx)
        self.assertFalse(ctx.app.cache.get(("de_disabled", PROJECT, "global"))[0])
        ctx.body = {"changes": [{"project": PROJECT, "location": "global", "engineId": "eng", "set": {"a": "on"}}]}
        with mock.patch.object(ge_features, "_apply_one", return_value={"key": "k", "status": "updated", "requested": {"a": "on"}}), \
                mock.patch.object(ge_features.governance, "write_audit", return_value=True), \
                mock.patch.object(route_snapshots, "purge") as purge:
            ge_features.apply(ctx)
            self.assertEqual(purge.call_count, 1)
        with mock.patch.object(agent_gateway.governance, "write_audit", return_value=True), \
                mock.patch.object(route_snapshots, "purge") as purge:
            with agent_gateway._Audit(ctx, "test", "t"):
                pass
            self.assertEqual(purge.call_count, 1)

    def test_def_f10_alignment_period_cap_and_numeric_lro(self):
        ctx = support.FakeCtx()
        rng = timeutil.parse_range({"start": "2025-01-01", "end": "2026-01-01"}, "UTC", 366)
        seen = []
        ctx.rest = lambda m, u, params=None, timeout=None: (seen.append(dict(params)) or {})
        agent_gateway._metric_series(ctx, PROJECT, "f", rng, "ALIGN_DELTA", "REDUCE_PERCENTILE_50", period=9999999)
        self.assertEqual(seen[0]["aggregation.alignmentPeriod"], "86400s")
        # Numeric project number accepted when matching workspace project number.
        ctx_op = support.FakeCtx(params={"api": "networkservices",
                                         "name": "projects/123456789012/locations/us-central1/operations/op-1"})
        ctx_op.rest = lambda m, u, **kw: {"done": True}
        with mock.patch.object(ge_features, "_resolve_project_number", return_value="123456789012"), \
                mock.patch.object(route_snapshots, "purge") as purge:
            out = agent_gateway.operation(ctx_op)
            self.assertTrue(out["done"])
            self.assertEqual(purge.call_count, 1)
        # Unknown numeric project number rejected.
        with mock.patch.object(ge_features, "_resolve_project_number", return_value="999999999999"):
            with self.assertRaises(ApiError) as cm:
                agent_gateway.operation(ctx_op)
            self.assertEqual(cm.exception.code, "bad_request")

    def test_def_f10_latency_p50_not_overwritten_and_gateway_filter_applied(self):
        ctx = support.FakeCtx(params={"gateway": "%s/us-central1/gw-a" % PROJECT})
        ctx.range = timeutil.parse_range({"start": "2026-10-13", "end": "2026-10-19"}, "UTC", 7)
        gw = {"key": "%s/us-central1/gw-a" % PROJECT, "name": "gw-a", "project": PROJECT, "location": "us-central1",
              "accessPath": "AGENT_TO_ANYWHERE", "policies": [],
              "semantic": {"state": "enforced"},
              "contentSecurity": {"state": "configured", "requestTemplate": "projects/p/locations/us-central1/templates/tmpl-req",
                                  "responseTemplate": None}}
        req_entry = {"timestamp": "2026-10-19T00:00:00Z", "httpRequest": {"status": 200, "latency": "0.150s"},
                     "resource": {"labels": {"gateway_name": "gw-a", "location": "us-central1"}}, "jsonPayload": {}}
        seen_filters = []
        def fake_read(_c, _p, flt, _lim):
            seen_filters.append(flt)
            return ([req_entry], False) if "gateway_requests" in flt else ([], False)
        with mock.patch.object(agent_gateway, "_inventory", return_value={"gateways": [gw]}), \
                mock.patch.object(agent_gateway, "_read_log", side_effect=fake_read), \
                mock.patch.object(agent_gateway, "_gateway_metrics",
                                  return_value={"total": 0, "days": {}, "byGateway": {}, "latency": {"p50": None, "p95": 420.0}}), \
                mock.patch.object(agent_gateway, "_extension_metrics", return_value={}):
            out = agent_gateway.traffic(ctx)
        self.assertEqual(out["kpis"]["latencyP50"], 150.0)
        self.assertEqual(out["kpis"]["latencyP95"], 420.0)
        iap_flt = next(f for f in seen_filters if "egressViaIAP" in f)
        sgp_flt = next(f for f in seen_filters if "semantic-governance-policy" in f)
        armor_flt = next(f for f in seen_filters if "sanitize_operations" in f)
        self.assertIn("gw-a", iap_flt)
        self.assertIn("gw-a", sgp_flt)
        self.assertIn("tmpl-req", armor_flt)


class AgentsHardeningTest(unittest.TestCase):
    def test_def_f09_normalized_model_aggregation_and_wif_classification(self):
        ctx = support.FakeCtx()
        ctx.range = timeutil.parse_range({"preset": "7d"}, "UTC", 7)
        id_rows = [
            {"principal": WIF_USER, "model": "gemini-2.5-flash", "calls": 60, "model_calls": 60},
            {"principal": WIF_USER, "model": "gemini-2.5-flash-001", "calls": 40, "model_calls": 40},
            {"principal": GOOG_USER, "model": "gemini-2.5-flash", "calls": 0, "model_calls": 60},
            {"principal": "bot@demo-project.iam.gserviceaccount.com", "model": "gemini-2.5-flash-001", "calls": 100, "model_calls": 140},
        ]
        mdata = {"status": {"billing": True}, "models": {"gemini-2.5-flash": {
            "mon": {"input": 500, "output": 500, "cached": 0, "total": 1000, "daily": {}, "dailyByKind": {}},
            "unmonitoredTokens": {"input": 0, "output": 0, "cached": 0, "tokens": 0},
            "agy": {}, "logs": {}, "cost": 10.0,
        }}}
        with mock.patch.object(agents, "_deployments_engine_info",
                               return_value={"engines": [], "engineCalls": {}, "enginesAvailable": True, "engineCallsAvailable": True}), \
                mock.patch.object(agents, "runtime_costs", return_value=None), \
                mock.patch.object(agents, "identity_usage", return_value=id_rows), \
                mock.patch.object(models, "usage_data", return_value=mdata):
            out = agents.deployments(ctx)
        usage = out["identityUsage"]
        # WIF user's two aliases merged into 1 row; total allocated tokens <= 1000.
        wif_rows = [u for u in usage if u["principal"] == WIF_USER]
        self.assertEqual(len(wif_rows), 1)
        self.assertEqual(wif_rows[0]["calls"], 100)
        self.assertEqual(wif_rows[0]["type"], "workforce")
        self.assertLessEqual(sum(u["allocatedTokens"] for u in usage), 1000)
        sa_row = next(u for u in usage if u["principal"].endswith(".gserviceaccount.com"))
        self.assertEqual(sa_row["type"], "service_account")


class AnalystAiEvalHardeningTest(unittest.TestCase):
    def test_def_f11_cost_limit_sql_cleared_meta_out_masking_narrative_and_tables(self):
        billing_sql = "SELECT * FROM `demo-project.ge_analytics.gcp_billing_export_resource_v1_01ABCD_23EF45_6789AB`"
        class FakeAi:
            def __init__(self, responses):
                self.responses = list(responses)
            def resolve_model(self, settings, req):
                return "gemini-requested"
            def generate(self, *a, meta_out=None, **kw):
                if isinstance(meta_out, dict):
                    meta_out["model"] = "gemini-fallback"
                nxt = self.responses.pop(0)
                if isinstance(nxt, Exception):
                    raise nxt
                return nxt
        # 1) cost_limit returns distinct message, clears sql, records fallback model.
        ctx = support.FakeCtx(body={"question": "q", "locale": "en"})
        ctx.app.ai = FakeAi([{"sql": billing_sql, "answer": "stale", "suggestions": []}])
        ctx.gcp = mock.Mock()
        ctx.gcp.dry_run_query.side_effect = GcpError("cost_limit")
        with mock.patch.object(analyst, "schema_context", return_value=[]):
            out = analyst.chat(ctx)
        self.assertEqual(out["answer"], analyst.MESSAGES["en"]["cost_limit"])
        self.assertEqual(out["sql"], "")
        self.assertEqual(out["model"], "gemini-fallback")
        # 2) Non-admin viewer gets billing ID masked in sql; narrative failure replaces stale plan answer.
        vctx = support.FakeCtx(body={"question": "q", "locale": "en"}, role="viewer")
        vctx.app.ai = FakeAi([
            {"sql": billing_sql, "answer": "HALLUCINATED_PRE_ROW", "suggestions": []},
            GcpError("unavailable"),
        ])
        vctx.gcp = mock.Mock()
        vctx.gcp.dry_run_query.return_value = {"statementType": "SELECT", "tables": [("demo-project", "ge_analytics", "t")],
                                               "routines": [], "bytes": 100}
        vctx.gcp.query.return_value = QueryResult(rows=[{"c": 1}], schema=[("c", "INT64")], total_rows=1, bytes_processed=100)
        with mock.patch.object(analyst, "schema_context", return_value=[]):
            vout = analyst.chat(vctx)
        self.assertNotIn("01ABCD_23EF45_6789AB", vout["sql"])
        self.assertIn("XXXXXX_XXXXXX_XXXXXX", vout["sql"])
        self.assertEqual(vout["answer"], analyst.MESSAGES["en"]["narrative_failed"])
        self.assertNotIn("HALLUCINATED_PRE_ROW", vout["answer"])
        # 3) >= 50 tables gets dedicated too_many_tables message.
        tctx = support.FakeCtx(body={"question": "q", "locale": "en"})
        tctx.app.ai = FakeAi([{"sql": billing_sql, "answer": "stale", "suggestions": []}])
        tctx.gcp = mock.Mock()
        tctx.gcp.dry_run_query.return_value = {
            "statementType": "SELECT",
            "tables": [("demo-project", "ge_analytics", "t%d" % i) for i in range(analyst.DRY_RUN_TABLE_LIST_LIMIT)],
            "routines": [], "bytes": 100,
        }
        with mock.patch.object(analyst, "schema_context", return_value=[]):
            tout = analyst.chat(tctx)
        self.assertEqual(tout["answer"], analyst.MESSAGES["en"]["too_many_tables"])
        self.assertEqual(tout["sql"], "")

    def test_def_f11_ai_unavailable_ttl(self):
        engine = ai_mod.AiEngine(gcp=None)
        settings = support.make_settings(ai_engine={"default_model": "gemini-a", "models": ["gemini-a", "gemini-b"],
                                                    "fallback_models": ["gemini-b"], "discover_models": False})
        now = [1000.0]
        with mock.patch.object(ai_mod.time, "monotonic", side_effect=lambda: now[0]):
            engine._mark_unavailable((PROJECT, "global", "gemini-a"))
            self.assertEqual(engine.effective_model(settings, "gemini-a"), "gemini-b")
            now[0] += ai_mod.UNAVAILABLE_TTL + 1
            self.assertEqual(engine.effective_model(settings, "gemini-a"), "gemini-a")

    def test_def_f11_run_eval_forbidden_and_central_audit(self):
        spec = importlib.util.spec_from_file_location("run_eval_mod", os.path.join(REPO_ROOT, "eval", "analyst", "run_eval.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertIn("ASSERT", mod.FORBIDDEN)
        self.assertIn("RAISE", mod.FORBIDDEN)
        live = mod.Live.__new__(mod.Live)
        live._csrf = ""
        boot = {"data": {"session": {"role": "admin", "csrfToken": "t"},
                         "workspace": {"projectId": PROJECT, "auditDataset": "ge_analytics", "timezone": "UTC",
                                       "today": "2026-10-19"}}}
        sett = {"data": {"effective": {"workspace": {"audit_project": "central-audit-proj"},
                                       "model_catalog": {}, "telemetry": {}, "security": {}}}}
        live.http = mock.Mock(return_value=(200, boot, {}, 1))
        live.get = mock.Mock(return_value=(200, sett, {}, 1))
        ws = live.workspace()
        self.assertIn(["central-audit-proj", "ge_analytics"], ws["allowlist"])


class ModelArmorAndP2HardeningTest(unittest.TestCase):
    def test_def_f12_model_armor_email_excludes_automatic(self):
        ctx = support.FakeCtx()
        rng = timeutil.parse_range({"preset": "7d"}, "UTC", 7)
        captured = []
        ctx.query = lambda sql, params, mod: captured.append(sql) or []
        with mock.patch.object(model_armor, "attribution_ctes", return_value=["act AS (SELECT 1)"]), \
                mock.patch.object(model_armor, "armor_ctes", return_value=(["ops AS (SELECT 1)"], {})):
            model_armor.events_query(ctx, mock.Mock(), mock.Mock(), rng, email="alice@example.com")
        self.assertIn("!= 'automatic'", captured[0])

    def test_p2_overview_prev_unlogged_and_unattributed(self):
        ctx = support.FakeCtx()
        prev = timeutil.parse_range({"start": "2026-09-01", "end": "2026-09-07"}, "UTC", 7)
        bsrc = mock.Mock(label="bigquery:demo.billing")
        ctx.billing_source = lambda: bsrc
        billing_rows = [
            {"sku": "Gemini 2.5 Flash Input Tokens", "service": "Vertex AI", "unit": "tokens", "pricing_unit": "tokens",
             "project": PROJECT, "amount": 500},
            {"sku": "Gemini 2.5 Flash Input Tokens", "service": "Vertex AI", "unit": "tokens", "pricing_unit": "tokens",
             "project": SPOKE, "amount": 300},
        ]
        caps_facts = {
            "platformTokens": True,
            "rows": [
                {"model": "gemini-2.5-flash", "surface": "gemini_platform", "project": PROJECT, "total": 450, "attributedTotal": 450},
                {"model": "gemini-2.5-flash", "surface": "antigravity", "project": PROJECT, "total": 200, "attributedTotal": 120},
            ],
        }
        with mock.patch.object(overview.caps_client, "client_for", return_value=object()), \
                mock.patch.object(overview, "_prev_caps_facts", return_value=caps_facts), \
                mock.patch.object(models, "billing_rows", return_value=billing_rows) as m_br:
            tot = overview._prev_period_totals(ctx, prev, True, True)
        self.assertEqual(m_br.call_args.kwargs.get("include_project"), True)
        # 450 (hub logs) + 300 (spoke unlogged billing) + 200 (agy total) = 950
        self.assertEqual(tot["modelTokens"], 950)
        # Antigravity prev excludes 80 unattributed tokens -> 120
        self.assertEqual(tot["agyTokens"], 120)

    def test_p2_gemini_enterprise_ev_cte_top_users_and_licenses(self):
        sql = gemini_enterprise.ev_cte(True, True)
        self.assertIn("cur_prompts", sql)
        self.assertIn("prev_prompts", sql)
        ctx = support.FakeCtx(settings=support.make_settings(
            workspace={"project_id": PROJECT, "projects": [SPOKE], "timezone": "UTC", "audit_dataset": "ge_analytics"}
        ))
        rng = timeutil.parse_range({"preset": "7d"}, "UTC", 7)
        captured = []
        ctx.query = lambda s, p, m: captured.append(s) or []
        with mock.patch.object(gemini_enterprise, "msg_ctes", return_value=(["msg AS (SELECT 1)"], {})):
            gemini_enterprise._top_users(ctx, mock.Mock(), None, rng)
        self.assertIn("AND human = 1", captured[0])
        # Licenses dedupe includes project and prefers ASSIGNED within same (project, email, loc).
        tasks_res = {
            ("configs", PROJECT, "global"): (True, ([], None)),
            ("users", PROJECT, "global"): (True, ([
                {"userPrincipal": "alice@example.com", "licenseAssignmentState": "UNASSIGNED"},
                {"userPrincipal": "alice@example.com", "licenseAssignmentState": "ASSIGNED"},
            ], False)),
            ("configs", SPOKE, "global"): (True, ([], None)),
            ("users", SPOKE, "global"): (True, ([
                {"userPrincipal": "alice@example.com", "licenseAssignmentState": "UNASSIGNED"},
            ], False)),
        }
        with mock.patch.object(gemini_enterprise, "_license_fanout_projects", return_value=([PROJECT, SPOKE], 2, False)), \
                mock.patch.object(gemini_enterprise, "_fetch_license_tasks", return_value=tasks_res):
            lic = gemini_enterprise.licenses(ctx)
        by_proj = {u["project"]: u["state"] for u in lic["users"]}
        self.assertEqual(by_proj, {PROJECT: "ASSIGNED", SPOKE: "UNASSIGNED"})
        self.assertEqual(lic["assigned"], 1)

    def test_p2_notebooklm_excludes_failed_calls(self):
        src = mock.Mock()
        src.cte.return_value = "da_src AS (SELECT 1)"
        fields = {"service": "svc", "method": "m", "principal": "p", "resource": "r", "code": "c", "ts": "ts"}
        with mock.patch.object(notebooklm, "audit_fields", return_value=fields):
            ctes = notebooklm.nb_ctes(src)
        self.assertIn("(c IS NULL OR c = 0)", ctes[1])

    def test_p2_agent_detail_playground_admin_cycles_and_target_params(self):
        vctx = support.FakeCtx(role="viewer")
        with self.assertRaises(ApiError) as cm:
            agent_detail.playground(vctx)
        self.assertEqual(cm.exception.code, "forbidden")
        # target() must not mutate ctx.params["project"] for out-of-workspace project.
        ctx = support.FakeCtx(params={"project": PROJECT, "region": "us-central1", "engine": "12345"},
                              body={"project": "evil-other-project", "region": "us-central1", "engine": "12345"})
        with self.assertRaises(ApiError):
            agent_detail.target(ctx)
        self.assertEqual(ctx.params["project"], PROJECT)
        # _ordered() preserves pure cycles and self-loops.
        t0 = dt.datetime(2026, 10, 1, tzinfo=dt.timezone.utc)
        spans = [
            {"id": "a", "parent": "b", "start": t0},
            {"id": "b", "parent": "a", "start": t0 + dt.timedelta(seconds=1)},
            {"id": "self", "parent": "self", "start": t0 + dt.timedelta(seconds=2)},
        ]
        ordered_ids = [s["id"] for s, _ in agent_detail._ordered(spans)]
        self.assertEqual(set(ordered_ids), {"a", "b", "self"})
        self.assertEqual(len(ordered_ids), 3)

    def test_p2_gateway_limit_wif_and_empty_model_id(self):
        ctx = support.FakeCtx()
        ctx.range = timeutil.parse_range({"preset": "7d"}, "UTC", 7)
        captured = []
        def fake_query(sql, params, mod):
            captured.append(sql)
            if "GROUP BY principal" in sql:
                return [
                    {"principal": WIF_USER, "n": 10, "errors": 0, "last_seen": None},
                    {"principal": "bot@demo-project.iam.gserviceaccount.com", "n": 5, "errors": 0, "last_seen": None},
                ]
            return []
        ctx.query = fake_query
        with mock.patch.object(ctx, "audit_source", return_value=None), \
                mock.patch.object(gateway, "gateway_ctes", return_value=(["cl AS (SELECT 1)"], ["bigquery:demo.t"])), \
                mock.patch.object(gateway.monitoring, "invocation_counts",
                                  return_value={"": {"invocations": 9, "errors": 0},
                                                "gemini-2.5-flash": {"invocations": 3, "errors": 0}}):
            out = gateway.summary(ctx)
        msql = next(s for s in captured if "GROUP BY service, method" in s)
        self.assertIn("LIMIT 1000", msql)
        types = {p["principal"]: p["type"] for p in out["topPrincipals"]}
        self.assertEqual(types[WIF_USER], "workforce")
        self.assertEqual(types["bot@demo-project.iam.gserviceaccount.com"], "service_account")
        self.assertEqual([m["model"] for m in out["modelInvocations"]], ["gemini-2.5-flash"])


if __name__ == "__main__":
    unittest.main()
