"""End-to-end GET endpoint coverage without Google Cloud access.

Every GET endpoint of the real application runs against fake BigQuery schemas (all core tables
present, some date-sharded, a billing export with credits/resource columns), fake REST payloads
and fake query results. The tests verify 200 responses without internal errors, that every
generated query binds all of its @parameters (as BigQuery requires), and the null-vs-empty
semantics when sources succeed with no data.
"""

import datetime as dt
import http.client
import json
import os
import tempfile
import threading
import unittest
from unittest import mock

import support  # noqa: F401  (puts src/ on sys.path)

from controlplane import app as app_module
from controlplane import schema as schema_mod
from controlplane.gcp import Gcp, GcpError, QueryResult
from controlplane.security import uid_for

try:  # build_params needs the BigQuery client library (pinned in requirements.txt)
    import google.cloud.bigquery  # noqa: F401
    HAVE_BIGQUERY = True
except ImportError:  # pragma: no cover
    HAVE_BIGQUERY = False

PROJECT = "demo-project"
BILLING_TABLE = "gcp_billing_export_resource_v1_ABCDEF_ABCDEF_ABCDEF"


def rec(name, *fields, mode="NULLABLE"):
    return {"name": name, "type": "RECORD", "mode": mode, "fields": list(fields)}


def col(name, ftype="STRING"):
    return {"name": name, "type": ftype}


COMMON = [col("logName"), col("severity"), col("insertId"), col("trace"), col("timestamp", "TIMESTAMP"),
          col("receiveTimestamp", "TIMESTAMP")]
AUDIT = COMMON + [rec("protopayload_auditlog", col("serviceName"), col("methodName"), col("resourceName"),
                      rec("authenticationInfo", col("principalEmail")),
                      rec("status", col("code", "INTEGER"), col("message")),
                      rec("requestMetadata", col("callerIp"), col("callerSuppliedUserAgent")))]
JSON_LOG = COMMON + [col("jsonPayload", "JSON"),
                     rec("labels", col("modelarmor_googleapis_com_client_correlation_id"), col("user_id"),
                         col("client_name"), col("model_id"))]
ARMOR = JSON_LOG + [col("jsonpayload_v1_sanitizeoperationlogentry", "JSON")]
BILLING = [col("billing_account_id"), rec("service", col("id"), col("description")),
           rec("sku", col("id"), col("description")), col("usage_start_time", "TIMESTAMP"),
           col("usage_end_time", "TIMESTAMP"), rec("project", col("id"), col("name")),
           rec("resource", col("name"), col("global_name")), col("cost", "FLOAT"), col("currency"),
           rec("usage", col("amount", "FLOAT"), col("unit"), col("pricing_unit")),
           rec("credits", col("name"), col("amount", "FLOAT"), col("type"), mode="REPEATED")]
TABLES = {
    "cloudaudit_googleapis_com_activity": AUDIT,
    "cloudaudit_googleapis_com_data_access_20261018": AUDIT,
    "cloudaudit_googleapis_com_data_access_20261019": AUDIT,
    "discoveryengine_googleapis_com_gen_ai_user_message_20261019": JSON_LOG,
    "discoveryengine_googleapis_com_gemini_enterprise_user_activity": JSON_LOG,
    "modelarmor_googleapis_com_sanitize_operations": ARMOR,
    "businessaicode_googleapis_com_inference_response": JSON_LOG,
    "codemender_googleapis_com_events": JSON_LOG,
}
NUMERIC = {"n", "calls", "cost", "amount", "gross", "credits", "ai_gross", "tokens", "prompt_tokens",
           "candidate_tokens", "total", "prompts", "users", "ops", "events", "requests", "errors", "notebooks",
           "uploads", "agent_calls", "principals", "humans", "services", "callers", "code", "row_count",
           "size_bytes", "prev_calls", "model_calls", "invocations", "prompt_blocks", "response_blocks",
           "geactivity", "notebooklmactivity", "geprompts", "agentcalls", "notebooklmprompts",
           "antigravityrequests", "antigravitytokens", "agentplatformcalls", "armorblocks", "fileuploads"}
CONFIG = """workspace:
  project_id: demo-project
  audit_dataset: ge_analytics
  timezone: Asia/Seoul
  billing:
    dataset: billing_detailed_usage
    table: gcp_billing_export_resource_v1_ABCDEF_ABCDEF_ABCDEF
    account_id: ABCDEF-ABCDEF-ABCDEF
security:
  auth_mode: local
storage:
  backend: memory
telemetry:
  connectors:
    - id: conn_0000abcd
      name: CodeMender
      enabled: true
      source: bigquery
      bigquery: {project: demo-project, dataset: ge_analytics, table: codemender_googleapis_com_events}
      mapping: {time: timestamp, user: labels.user_id, model: labels.model_id,
                tokens: jsonPayload.metadata.totalTokenCount, operation: logName, status: severity}
    - id: conn_0000beef
      name: Inference
      enabled: true
      source: logging
      logging: {filter: 'logName:"inference"'}
      mapping: {time: timestamp, user: labels.user_id, model: labels.model_id,
                tokens: jsonPayload.metadata.totalTokenCount, operation: labels.client_name, status: severity}
"""
ENDPOINTS = [
    "/api/v1/overview/summary", "/api/v1/overview/summary?granularity=week&start=2026-09-01&end=2026-10-19",
    "/api/v1/gemini-enterprise/summary", "/api/v1/gemini-enterprise/licenses",
    "/api/v1/gemini-enterprise/file-uploads", "/api/v1/notebooklm/summary", "/api/v1/forecast/exhaustion",
    "/api/v1/forecast/scorecard", "/api/v1/forecast/caps", "/api/v1/forecast/outcomes", "/api/v1/models/usage",
    "/api/v1/models/detail?model=gemini-3.8-flash", "/api/v1/models/catalog", "/api/v1/system/available-months",
    "/api/v1/agent-platform/gateway", "/api/v1/agent-platform/gateways",
    "/api/v1/agent-platform/gateways/traffic", "/api/v1/agent-platform/registry",
    "/api/v1/agent-platform/deployments", "/api/v1/model-armor/summary",
    "/api/v1/model-armor/events?verdict=all&filter=sdp", "/api/v1/users",
    "/api/v1/finops/summary", "/api/v1/finops/summary?project=demo-project", "/api/v1/telemetry/discover",
    "/api/v1/telemetry/connectors", "/api/v1/telemetry/connectors/data?id=conn_0000abcd",
    "/api/v1/telemetry/connectors/data?id=conn_0000beef", "/api/v1/health",
    "/api/v1/scope/projects", "/api/v1/org/tree",
    "/api/v1/governance/antigravity/period-preview",
    "/api/v1/governance/antigravity/period-preview?period=monthly&day=31",
    "/api/v1/governance/antigravity/period-preview?period=custom&cycleDays=14&cycleStart=2026-10-01",
    "/api/v1/scope/candidates?kind=project&query=sales", "/api/v1/scope/candidates?kind=organization",
]

# Screens that need the Caps API (503 caps_api_not_configured in this workspace without one).
CAPS_ENDPOINTS = [
    "/api/v1/governance/antigravity/status", "/api/v1/governance/antigravity/status?period=weekly&window=rolling",
    "/api/v1/governance/audit-log", "/api/v1/governance/antigravity/enforcement",
    "/api/v1/governance/antigravity/billing-report", "/api/v1/budgets", "/api/v1/budgets/spend-caps",
    # live chargeback months read the Caps API ledger (closed months are served from their snapshot)
    "/api/v1/chargeback/summary", "/api/v1/chargeback/summary?month=2026-10", "/api/v1/chargeback/report?level=user",
    "/api/v1/chargeback/report?level=unit&month=2026-10", "/api/v1/chargeback/report?level=project",
]


class AnyRow(dict):
    """A result row that returns a plausible value for any column name."""

    def get(self, key, default=None):
        k = key.lower()
        if k == "period":
            return "cur"
        if k in ("bucket", "day"):
            return dt.date(2026, 10, 19)
        if k in ("ts", "last", "last_active", "last_seen", "last_call", "last_used", "last_blocked"):
            return dt.datetime(2026, 10, 19, 3, 0, tzinfo=dt.timezone.utc)
        if k in ("email", "principal", "user", "k"):
            return "alice@example.com"
        if k in ("table_id", "table_name"):
            return "cloudaudit_googleapis_com_activity"
        if k in ("blocked", "is_prompt", "is_upload") or k.startswith("f_"):
            return True
        values = {"kind": "operation", "outcome": "success", "currency": "USD", "model": "gemini-3.8-flash",
                  "sku": "Gemini 3.8 Flash Text Input Tokens", "service": "aiplatform.googleapis.com",
                  "engine": "123", "agent": "123", "agent_id": "123", "last_modified_time": 1760842800000,
                  "unit": "count", "pricing_unit": "count", "project": PROJECT, "account": "ABCDEF-ABCDEF-ABCDEF",
                  "file_name": "plan.pdf", "mime": "application/pdf"}
        if k in values:
            return values[k]
        if k in NUMERIC or k.endswith(("_count", "_tokens", "_calls")):
            return 2
        return "x"

    def __getitem__(self, key):
        return self.get(key)

    def __contains__(self, key):
        return True


@unittest.skipUnless(HAVE_BIGQUERY, "google-cloud-bigquery is not installed")
class OfflineEndpointsTest(unittest.TestCase):
    mode = "empty"

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cfg = os.path.join(cls.tmp.name, "config.yaml")
        with open(cfg, "w", encoding="utf-8") as fh:
            fh.write(CONFIG)
        with mock.patch.dict(os.environ, {"CONFIG_PATH": cfg}):
            cls.app = app_module.App(environ={"CONFIG_PATH": cfg})
        cls.param_failures = []
        cls.queries = []
        cls.app.registry.tables = cls.fake_tables
        cls.app.registry.schema = cls.fake_schema
        cls.app.gcp.query = cls.fake_query
        cls.app.gcp.request = cls.fake_request
        cls.server = app_module.make_server(cls.app, "127.0.0.1", 0)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    @staticmethod
    def fake_tables(project, dataset, quota_project, max_bytes):
        if dataset == "ge_analytics":
            return schema_mod.group_tables([(t, "BASE TABLE") for t in TABLES])
        if dataset == "billing_detailed_usage":
            return schema_mod.group_tables([(BILLING_TABLE, "BASE TABLE")])
        raise GcpError("not_found", status=404)

    @staticmethod
    def fake_schema(project, dataset, table, quota_project):
        if table == BILLING_TABLE:
            return {"schema": schema_mod.TableSchema.from_dicts(BILLING, ingestion_partitioned=True), "rows": 1,
                    "bytes": 1, "modified": None}
        if table not in TABLES:
            raise GcpError("not_found", status=404)
        return {"schema": schema_mod.TableSchema.from_dicts(TABLES[table]), "rows": 1, "bytes": 1, "modified": None}

    @classmethod
    def fake_query(cls, sql, params=None, **kwargs):
        cls.queries.append(sql)
        try:
            Gcp.build_params(sql, params)
        except ValueError as err:
            cls.param_failures.append((kwargs.get("module"), str(err)))
            raise GcpError("invalid", message=str(err))
        rows = [] if cls.mode == "empty" else [AnyRow(), AnyRow()]
        return QueryResult(rows, [], 0, len(rows))

    @classmethod
    def fake_request(cls, method, url, **kwargs):
        if url.endswith(":getIamPolicy"):
            return {"version": 3, "etag": "BwX1", "bindings": [
                {"role": "roles/discoveryengine.agentspaceUser", "members": ["user:alice@example.com"]}]}, {}
        if "getAncestry" in url:
            return {"ancestor": [{"resourceId": {"type": "project", "id": PROJECT}}]}, {}
        if "entries:list" in url and cls.mode == "rows":
            return {"entries": [{"timestamp": "2026-10-19T01:00:00Z",
                                 "labels": {"user_id": "alice@example.com", "client_name": "antigravity_cli",
                                            "model_id": "gemini-3.8-pro"},
                                 "jsonPayload": {"metadata": {"totalTokenCount": 1200, "promptTokenCount": 1000,
                                                              "candidatesTokenCount": 200}}}]}, {}
        return {}, {}

    def get(self, path):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        try:
            conn.request("GET", path)
            resp = conn.getresponse()
            return resp.status, json.loads(resp.read() or b"{}")
        finally:
            conn.close()

    def run_all(self):
        results = {}
        for path in CAPS_ENDPOINTS:
            # This workspace has no Caps API: the caps screens answer 503 with a remediation message.
            status, payload = self.get(path)
            self.assertEqual(status, 503, "%s -> %s" % (path, payload))
            self.assertEqual(payload["error"]["code"], "caps_api_not_configured", path)
            self.assertIn("CAPS_API_BASE_URL", payload["error"]["message"])
        for path in ENDPOINTS:
            status, payload = self.get(path)
            self.assertEqual(status, 200, "%s -> %s" % (path, payload))
            codes = {w["code"] for w in payload["meta"]["warnings"]}
            self.assertFalse(codes & {"internal_error", "query_failed"}, "%s -> %s" % (path, payload["meta"]))
            results[path] = payload["data"]
        self.assertEqual(self.param_failures, [])
        self.assertGreater(len(self.queries), 50)
        return results

    def test_all_endpoints(self):
        results = self.run_all()
        discovered = results["/api/v1/telemetry/discover"]
        self.assertEqual(discovered["activityDays"], 7)
        for tb in discovered["tables"]:
            self.assertIn(tb["catalog"]["category"], ("ai", "security", "operations", "other"))
            self.assertEqual(tb["quickAdd"]["bigquery"], {"project": PROJECT, "dataset": "ge_analytics",
                                                          "table": tb["logical"]})
            self.assertEqual(tb["core"], bool(tb["catalog"]["builtIn"]))
        codemender = next(tb for tb in discovered["tables"] if tb["logical"] == "codemender_googleapis_com_events")
        self.assertEqual(codemender["connectorId"], "conn_0000abcd")
        connectors = {c["id"]: c for c in results["/api/v1/telemetry/connectors"]["connectors"]}
        self.assertEqual(connectors["conn_0000abcd"]["catalog"]["id"], "codemender_googleapis_com_events")
        self.assertIsNone(connectors["conn_0000beef"]["catalog"])  # custom filter
        for path in ("/api/v1/telemetry/connectors/data?id=conn_0000abcd", "/api/v1/telemetry/connectors/data?id=conn_0000beef"):
            self.assertIn("topStatuses", results[path])
        if self.mode == "empty":
            # Sources succeeded without rows: lists are empty (not null) and counters are zero.
            self.assertEqual(results["/api/v1/agent-platform/gateways"]["gateways"], [])
            self.assertEqual(results["/api/v1/agent-platform/gateways"]["kpis"]["gateways"], 0)
            self.assertEqual(results["/api/v1/agent-platform/gateways/traffic"]["kpis"]["requests"], 0)
            self.assertEqual(results["/api/v1/agent-platform/gateways/traffic"]["byGateway"], [])
            self.assertEqual(results["/api/v1/agent-platform/registry"]["agents"], [])
            self.assertEqual(results["/api/v1/agent-platform/registry"]["kpis"]["total"], 0)
            self.assertEqual(results["/api/v1/model-armor/summary"]["byApp"], [])
            self.assertEqual(results["/api/v1/gemini-enterprise/summary"]["kpis"]["activeUsers"]["value"], 0)
            self.assertEqual(results["/api/v1/finops/summary"]["kpis"]["gross"], 0)
            self.assertIsNotNone(results["/api/v1/models/usage"]["tokenTrend"])
            self.assertEqual(len(results["/api/v1/telemetry/discover"]["tables"]), len(
                schema_mod.group_tables([(t, "BASE TABLE") for t in TABLES])))
        else:
            users = results["/api/v1/users"]["users"]
            self.assertTrue(users)
            status, payload = self.get("/api/v1/users/detail?uid=%s" % users[0]["uid"])
            self.assertEqual(status, 200, payload)
            self.assertFalse({w["code"] for w in payload["meta"]["warnings"]} & {"internal_error"})

    def test_forecast_without_a_source_is_null_with_a_warning(self):
        self.app.cache.clear_matching(lambda key: True)
        self.assertNotIn("FORECAST_REPLAY_DIR", self.app.environ)
        for path, field in (("exhaustion", "montecarlo"), ("scorecard", "rows"), ("caps", "cap"), ("outcomes", "weeks")):
            status, payload = self.get("/api/v1/forecast/" + path)
            self.assertEqual(status, 200, payload)
            self.assertIsNone(payload["data"][field], path)
            self.assertIn("forecast_no_source", {w["code"] for w in payload["meta"]["warnings"]}, path)

    def test_forecast_from_a_replay_directory(self):
        with tempfile.TemporaryDirectory() as replay:
            hourly, day = {}, dt.datetime(2026, 3, 2)
            for i in range(24 * 28):
                t = day + dt.timedelta(hours=i)
                if 8 <= t.hour < 20:
                    hourly[t.strftime("%Y-%m-%dT%H")] = 1000 * (3 + (i * 7) % 11)
            for name, data in (("usage_hourly.json", hourly),
                               ("merged_prs.json", {"2026-03-03": 4, "2026-03-04": 2, "2026-03-17": 3}),
                               ("user_totals.json", {"a@example.org": 10, "b@example.org": 20, "c@example.org": 5000})):
                with open(os.path.join(replay, name), "w") as fh:
                    json.dump(data, fh)
            self.app.environ["FORECAST_REPLAY_DIR"] = replay
            self.app.cache.clear_matching(lambda key: True)
            try:
                status, payload = self.get("/api/v1/forecast/exhaustion?now=2026-03-26T12:00:00Z")
                self.assertEqual(status, 200, payload)
                data = payload["data"]
                self.assertEqual(data["baseline"]["label"], "baseline")
                mc = data["montecarlo"]
                self.assertEqual(mc["label"], "montecarlo")
                self.assertIsInstance(mc["exhaustProbBeforeReset"], float)
                for name, share in (("p50", 0.5), ("p85", 0.85), ("p95", 0.95)):
                    if mc["exhaustAt"][name] is not None:
                        self.assertGreaterEqual(mc["exhaustProbBeforeReset"], share)
                self.assertIn(data["stability"]["label"], ("stable", "rising", "falling"))
                self.assertEqual(data["limitBasis"], "p85 of past pool totals")
                status, payload = self.get("/api/v1/forecast/exhaustion?now=2026-03-26T12:00:00Z&limit=1")
                self.assertEqual(payload["data"]["montecarlo"]["exhaustProbBeforeReset"], 1.0)
                self.assertEqual(payload["data"]["limitBasis"], "request")
                status, payload = self.get("/api/v1/forecast/exhaustion?pool=daily")
                self.assertEqual(status, 400)
                status, payload = self.get("/api/v1/forecast/scorecard")
                self.assertEqual(status, 200, payload)
                rows = payload["data"]["rows"]
                self.assertEqual(sorted({r["method"] for r in rows}),
                                 ["baseline", "montecarlo 7d", "montecarlo all history", "sre multiwindow"])
                self.assertEqual(len(rows), 12)
                for row in rows:
                    for bucket in row["buckets"]:
                        lo, hi = bucket["ci90"]
                        self.assertTrue(0.0 <= lo < hi <= 1.0)
                status, payload = self.get("/api/v1/forecast/caps")
                self.assertEqual(status, 200, payload)
                caps = payload["data"]
                self.assertEqual((caps["cap"], caps["users"]), (5000.0, 3))
                self.assertEqual(caps["usersOverCap"], [])
                self.assertAlmostEqual(caps["intervention"][1]["violationProbability"], 0.30)
                status, payload = self.get("/api/v1/forecast/outcomes")
                self.assertEqual(status, 200, payload)
                weeks = {w["week"]: w for w in payload["data"]["weeks"]}
                self.assertEqual(weeks["2026-03-02"]["merged"], 6)
                self.assertIsNotNone(weeks["2026-03-02"]["tokensPerMerged"])
                self.assertIsNone(weeks["2026-03-09"]["tokensPerMerged"])
                self.assertEqual(payload["meta"]["warnings"], [])
            finally:
                del self.app.environ["FORECAST_REPLAY_DIR"]
                self.app.cache.clear_matching(lambda key: True)

    def test_forecast_reports_unreadable_replay_data(self):
        with tempfile.TemporaryDirectory() as replay:
            with open(os.path.join(replay, "usage_hourly.json"), "w") as fh:
                fh.write("{not json")
            self.app.environ["FORECAST_REPLAY_DIR"] = replay
            self.app.cache.clear_matching(lambda key: True)
            try:
                status, payload = self.get("/api/v1/forecast/exhaustion")
                self.assertEqual(status, 200, payload)
                self.assertIsNone(payload["data"]["montecarlo"])
                self.assertIn("forecast_replay_unreadable", {w["code"] for w in payload["meta"]["warnings"]})
            finally:
                del self.app.environ["FORECAST_REPLAY_DIR"]
                self.app.cache.clear_matching(lambda key: True)

    def test_user_detail_in_two_parts(self):
        """The drawer asks for the core and the activity part at once, with the address of the opened row."""
        email = "alice@example.com"
        uid = uid_for(email)
        if self.mode == "empty":
            # Without the Caps API and without log rows nobody has a trace: "not found", also for a single part (a
            # part sees only some traces and relies on the uid lookup alongside, so it cannot probe an address).
            for who in (email, "nobody@example.com"):
                status, _ = self.get("/api/v1/users/detail?uid=%s&email=%s" % (uid_for(who), who))
                self.assertEqual(status, 404, who)
                for part in ("core", "activity"):
                    status, payload = self.get("/api/v1/users/detail?uid=%s&email=%s&part=%s"
                                               % (uid_for(who), who, part))
                    self.assertEqual(status, 404, (who, part, payload))
            return
        parts = {}
        for part in ("core", "activity"):
            status, payload = self.get("/api/v1/users/detail?uid=%s&email=%s&part=%s" % (uid, email, part))
            self.assertEqual(status, 200, payload)
            self.assertFalse({w["code"] for w in payload["meta"]["warnings"]} & {"internal_error", "query_failed"})
            parts[part] = payload["data"]
        core, activity = parts["core"], parts["activity"]
        self.assertEqual((core["part"], activity["part"]), ("core", "activity"))
        self.assertEqual((core["user"]["email"], activity["user"]["email"]), (email, email))
        for key in ("activity", "agents", "files", "armorEvents"):
            self.assertIsNone(core[key], key)
        for key in ("antigravity", "models", "modelTotals", "iam"):
            self.assertIsNone(activity[key], key)
        self.assertIsInstance(core["models"], list)
        self.assertIn("capPeriod", core["iam"])
        # A hint naming someone else is ignored: the uid is resolved as before.
        status, payload = self.get("/api/v1/users/detail?uid=%s&email=bob@example.com&part=core" % uid)
        self.assertEqual(status, 200, payload)
        self.assertEqual(payload["data"]["user"]["email"], email)


class OfflineEndpointsWithRowsTest(OfflineEndpointsTest):
    mode = "rows"


if __name__ == "__main__":
    unittest.main()
