"""Schema-adaptive SQL building: expressions, source CTEs and sharded tables."""

import unittest

import support  # noqa: F401  (puts src/ on sys.path)

from controlplane import schema
from controlplane.schema import Source, TableSchema

AUDIT_FIELDS = [
    {"name": "timestamp", "type": "TIMESTAMP"},
    {"name": "receiveTimestamp", "type": "TIMESTAMP"},
    {"name": "protopayload_auditlog", "type": "RECORD", "fields": [
        {"name": "serviceName", "type": "STRING"},
        {"name": "methodName", "type": "STRING"},
        {"name": "authenticationInfo", "type": "RECORD", "fields": [{"name": "principalEmail", "type": "STRING"}]},
        {"name": "status", "type": "RECORD", "fields": [{"name": "code", "type": "INTEGER"}]},
        {"name": "authorizationInfo", "type": "RECORD", "mode": "REPEATED", "fields": [
            {"name": "permission", "type": "STRING"}]},
    ]},
    {"name": "jsonPayload", "type": "JSON"},
    {"name": "labels", "type": "RECORD", "fields": [{"name": "user_id", "type": "STRING"}]},
    {"name": "textPayload", "type": "STRING"},
    {"name": "bad-name", "type": "STRING"},
]


def audit_schema(**kwargs):
    return TableSchema.from_dicts(AUDIT_FIELDS, **kwargs)


class ExpressionTest(unittest.TestCase):
    def setUp(self):
        self.s = audit_schema()

    def test_direct_columns_are_quoted_and_case_insensitive(self):
        self.assertEqual(schema.build_expr("t", self.s, "protopayload_auditlog.authenticationinfo.principalemail"),
                         ("t.`protopayload_auditlog`.`authenticationInfo`.`principalEmail`", "STRING"))
        self.assertEqual(schema.build_expr("t", self.s, "protopayload_auditlog.status.code"),
                         ("t.`protopayload_auditlog`.`status`.`code`", "INT64"))

    def test_json_column_paths(self):
        self.assertEqual(schema.build_expr("m", self.s, "jsonPayload.content.parts[0].text"),
                         ("JSON_VALUE(m.`jsonPayload`, '$.content.parts[0].text')", "STRING"))
        self.assertEqual(schema.build_expr("m", self.s, "jsonPayload"), ("JSON_VALUE(m.`jsonPayload`)", "STRING"))

    def test_string_column_treated_as_json_text(self):
        self.assertEqual(schema.build_expr("t", self.s, "textPayload.severity"),
                         ("JSON_VALUE(t.`textPayload`, '$.severity')", "STRING"))

    def test_repeated_ancestor_uses_to_json_string(self):
        self.assertEqual(schema.build_expr("t", self.s, "protopayload_auditlog.authorizationInfo.permission"),
                         ("JSON_VALUE(TO_JSON_STRING(t.`protopayload_auditlog`), '$.authorizationInfo[0].permission')",
                          "STRING"))

    def test_missing_or_invalid_paths_are_never_referenced(self):
        for candidate in ("protopayload_auditlog.nope", "nope", "labels", "protopayload_auditlog.status.code.x",
                          "bad-name", "a;DROP", "jsonPayload.a'b"):
            self.assertIsNone(schema.build_expr("t", self.s, candidate), candidate)
        self.assertIsNone(schema.build_expr("t;", self.s, "timestamp"))
        self.assertIsNone(schema.expr("t", self.s, "missing.one", "missing.two"))
        self.assertIsNone(schema.expr("t", None, "timestamp"))

    def test_coalesce_with_common_type(self):
        self.assertEqual(schema.expr("t", self.s, "missing", "labels.user_id", "protopayload_auditlog.status.code"),
                         "COALESCE(t.`labels`.`user_id`, SAFE_CAST(t.`protopayload_auditlog`.`status`.`code` AS STRING))")
        self.assertEqual(schema.expr("t", self.s, "protopayload_auditlog.status.code", cast="STRING"),
                         "SAFE_CAST(t.`protopayload_auditlog`.`status`.`code` AS STRING)")
        self.assertEqual(schema.expr("t", self.s, "labels.user_id", "labels.user_id"), "t.`labels`.`user_id`")

    def test_leaf_paths_and_types(self):
        self.assertIn("protopayload_auditlog.authenticationInfo.principalEmail", self.s.leaf_paths())
        self.assertNotIn("bad-name", self.s.leaf_paths())
        types = dict(self.s.leaf_types())
        self.assertEqual(types["protopayload_auditlog.authorizationInfo.permission"], "STRING REPEATED")
        self.assertEqual(self.s.first_timestamp(), "timestamp")


class SourceCteTest(unittest.TestCase):
    def test_plain_table_cte(self):
        src = Source("demo-project", "ge_analytics", "cloudaudit_googleapis_com_activity", "table",
                     "cloudaudit_googleapis_com_activity", audit_schema())
        self.assertEqual(src.label, "bigquery:ge_analytics.cloudaudit_googleapis_com_activity")
        self.assertEqual(src.cte("act"),
                         "act AS (SELECT * FROM `demo-project.ge_analytics.cloudaudit_googleapis_com_activity` "
                         "WHERE `timestamp` >= @start_ts AND `timestamp` < @end_ts)")

    def test_sharded_table_cte_prunes_suffixes(self):
        src = Source("demo-project", "ge_analytics", "cloudaudit_googleapis_com_data_access", "sharded",
                     "cloudaudit_googleapis_com_data_access", audit_schema(),
                     latest="cloudaudit_googleapis_com_data_access_20261019")
        self.assertTrue(src.sharded)
        self.assertEqual(src.cte("da", start="prev_start_ts"),
                         "da AS (SELECT * FROM `demo-project.ge_analytics.cloudaudit_googleapis_com_data_access_*` "
                         "WHERE _TABLE_SUFFIX BETWEEN @sfx_start AND @sfx_end AND `timestamp` >= @prev_start_ts "
                         "AND `timestamp` < @end_ts)")

    def test_ingestion_partitioned_table_adds_partition_filter(self):
        src = Source("demo-project", "billing", "export", "table", "export", audit_schema(ingestion_partitioned=True))
        cte = src.cte("bil")
        self.assertIn(
            "(_PARTITIONTIME IS NULL OR (_PARTITIONTIME >= TIMESTAMP_SUB(TIMESTAMP_TRUNC(@start_ts, DAY), INTERVAL 1 DAY) "
            "AND _PARTITIONTIME < TIMESTAMP_ADD(@end_ts, INTERVAL 3 DAY)))",
            cte,
        )
        custom = src.cte("bil", start="w_start", end="w_end")
        self.assertIn(
            "(_PARTITIONTIME IS NULL OR (_PARTITIONTIME >= TIMESTAMP_SUB(TIMESTAMP_TRUNC(@w_start, DAY), INTERVAL 1 DAY) "
            "AND _PARTITIONTIME < TIMESTAMP_ADD(@w_end, INTERVAL 3 DAY)))",
            custom,
        )

    def test_insert_id_dedup_qualify_in_source_and_union_ctes(self):
        fields_with_recv = [
            {"name": "timestamp", "type": "TIMESTAMP"},
            {"name": "receiveTimestamp", "type": "TIMESTAMP"},
            {"name": "insertId", "type": "STRING"},
            {"name": "logName", "type": "STRING"},
        ]
        src = Source("hub-proj", "ge_analytics", "inference", "table", "inference",
                     TableSchema.from_dicts(fields_with_recv, ingestion_partitioned=True))
        sql = src.cte("inf")
        self.assertIn(
            "QUALIFY `insertId` IS NULL OR `insertId` = '' OR ROW_NUMBER() OVER "
            "(PARTITION BY `insertId`, `timestamp`, `logName` ORDER BY `receiveTimestamp`) = 1",
            sql,
        )
        self.assertIn("_PARTITIONTIME < TIMESTAMP_ADD(@end_ts, INTERVAL 3 DAY)", sql)

        # Fallback ORDER BY timestamp when receiveTimestamp is absent.
        fields_no_recv = [f for f in fields_with_recv if f["name"] != "receiveTimestamp"]
        src_no_recv = Source("hub-proj", "ge_analytics", "inference", "table", "inference",
                             TableSchema.from_dicts(fields_no_recv))
        sql_no_recv = src_no_recv.cte("inf")
        self.assertIn(
            "QUALIFY `insertId` IS NULL OR `insertId` = '' OR ROW_NUMBER() OVER "
            "(PARTITION BY `insertId`, `timestamp`, `logName` ORDER BY `timestamp`) = 1",
            sql_no_recv,
        )

        # UnionSource deduplicates across branches and applies upper _PARTITIONTIME bound.
        union = schema.UnionSource([
            Source("hub-proj", "ge_analytics", "inference", "table", "inference",
                   TableSchema.from_dicts(fields_with_recv, ingestion_partitioned=True)),
            Source("spoke-proj", "ge_analytics", "inference", "table", "inference",
                   TableSchema.from_dicts(fields_with_recv, ingestion_partitioned=True)),
        ])
        usql = union.cte("u_inf")
        self.assertTrue(usql.startswith("u_inf AS (SELECT * FROM ("), usql)
        self.assertIn(" UNION ALL ", usql)
        self.assertIn(
            "QUALIFY `insertId` IS NULL OR `insertId` = '' OR ROW_NUMBER() OVER "
            "(PARTITION BY `insertId`, `timestamp`, `logName` ORDER BY `receiveTimestamp`) = 1)",
            usql,
        )
        self.assertEqual(usql.count("_PARTITIONTIME < TIMESTAMP_ADD(@end_ts, INTERVAL 3 DAY)"), 2)

    def test_project_exclude_sql_filters_excluded_projects_only(self):
        s = TableSchema.from_dicts([{"name": "timestamp", "type": "TIMESTAMP"}, {"name": "logName", "type": "STRING"}])
        src = Source("hub-proj", "ge_analytics", "da", "table", "da", s,
                     exclude_projects=("temp-bad-01", "x') OR TRUE --", "temp-bad-02"))
        sql = src.cte("da")
        self.assertNotIn(" IN (", sql.replace("NOT IN (", ""))
        self.assertIn("COALESCE(REGEXP_EXTRACT(`logName`, r'^projects/([^/]+)/'), '') NOT IN ('temp-bad-01', 'temp-bad-02')", sql)

    def test_schema_registry_tables_cache_capacity_is_org_scale(self):
        reg = schema.SchemaRegistry(FakeGcp([], {}))
        self.assertGreaterEqual(reg._tables.max_entries, 2048)  # pylint: disable=protected-access

    def test_time_column_fallback_and_errors(self):
        no_ts = TableSchema.from_dicts([{"name": "usage_start_time", "type": "TIMESTAMP"}, {"name": "cost",
                                                                                            "type": "FLOAT"}])
        src = Source("demo-project", "billing", "export", "table", "export", no_ts)
        self.assertEqual(src.time_column(), "usage_start_time")
        with self.assertRaises(ValueError):
            src.cte("bad name")
        empty = Source("demo-project", "d", "t", "table", "t", TableSchema.from_dicts([{"name": "x", "type": "STRING"}]))
        with self.assertRaises(ValueError):
            empty.cte("c")

    def test_table_ref_validation(self):
        self.assertEqual(schema.table_ref("demo-project", "ds", "t_*"), "`demo-project.ds.t_*`")
        for args in (("Bad_Project", "ds", "t"), ("demo-project", "d-s", "t"), ("demo-project", "ds", "t`; x")):
            with self.assertRaises(ValueError):
                schema.table_ref(*args)


class GroupTablesTest(unittest.TestCase):
    def test_sharded_detection(self):
        groups = schema.group_tables([
            ("cloudaudit_googleapis_com_activity_20261017", "BASE TABLE"),
            ("cloudaudit_googleapis_com_activity_20261019", "BASE TABLE"),
            ("cloudaudit_googleapis_com_activity_20261018", "BASE TABLE"),
            ("modelarmor_googleapis_com_sanitize_operations", "BASE TABLE"),
            ("events_20261019", "BASE TABLE"), ("events", "BASE TABLE"),
            ("bad name", "BASE TABLE"),
        ])
        act = groups["cloudaudit_googleapis_com_activity"]
        self.assertEqual((act["kind"], act["latest"], act["shards"]),
                         ("sharded", "cloudaudit_googleapis_com_activity_20261019", 3))
        self.assertNotIn("cloudaudit_googleapis_com_activity_20261019", groups)
        self.assertEqual(groups["modelarmor_googleapis_com_sanitize_operations"]["kind"], "table")
        self.assertEqual(groups["events"]["kind"], "table")  # a plain table wins over shards
        self.assertNotIn("bad name", groups)


class _Field:
    def __init__(self, name, field_type, mode="NULLABLE", fields=()):
        self.name, self.field_type, self.mode, self.fields = name, field_type, mode, list(fields)


class _Table:
    def __init__(self, fields):
        self.schema = fields
        self.time_partitioning = None
        self.num_rows = 10
        self.num_bytes = 2048
        self.modified = None


class _Result:
    def __init__(self, rows):
        self.rows = rows


class FakeGcp:
    def __init__(self, table_rows, tables):
        self.table_rows = table_rows
        self.tables = tables
        self.queries = []
        self.got = []

    def query(self, sql, params=None, **kwargs):
        self.queries.append(sql)
        return _Result(self.table_rows)

    def bq_client(self, quota_project):
        gcp = self

        class Client:
            def get_table(self, ref, timeout=None):
                gcp.got.append(ref)
                return gcp.tables[ref]
        return Client()


class SchemaRegistryTest(unittest.TestCase):
    def setUp(self):
        fields = [_Field("timestamp", "TIMESTAMP"), _Field("jsonPayload", "RECORD", fields=[
            _Field("useriamprincipal", "STRING")])]
        self.gcp = FakeGcp(
            [{"table_name": "discoveryengine_googleapis_com_gemini_enterprise_user_activity_20261018",
              "table_type": "BASE TABLE"},
             {"table_name": "discoveryengine_googleapis_com_gemini_enterprise_user_activity_20261019",
              "table_type": "BASE TABLE"},
             {"table_name": "cloudaudit_googleapis_com_activity", "table_type": "BASE TABLE"}],
            {"demo-project.ge_analytics.discoveryengine_googleapis_com_gemini_enterprise_user_activity_20261019":
                _Table(fields),
             "demo-project.ge_analytics.cloudaudit_googleapis_com_activity": _Table(fields)})
        self.reg = schema.SchemaRegistry(self.gcp)

    def test_information_schema_query_and_cache(self):
        self.reg.tables("demo-project", "ge_analytics", "demo-project", 10 ** 9)
        self.reg.tables("demo-project", "ge_analytics", "demo-project", 10 ** 9)
        self.assertEqual(self.gcp.queries, ["SELECT table_name, table_type FROM "
                                            "`demo-project.ge_analytics.INFORMATION_SCHEMA.TABLES`"])
        with self.assertRaises(ValueError):
            self.reg.tables("demo-project", "bad-dataset", "demo-project", 10 ** 9)

    def test_resolve_kinds(self):
        sharded = self.reg.resolve("demo-project", "ge_analytics",
                                   "discoveryengine_googleapis_com_gemini_enterprise_user_activity", "demo-project", 1)
        self.assertEqual(sharded["kind"], "sharded")
        self.assertEqual(sharded["fq"], "demo-project.ge_analytics."
                                        "discoveryengine_googleapis_com_gemini_enterprise_user_activity_*")
        plain = self.reg.resolve("demo-project", "ge_analytics", "cloudaudit_googleapis_com_activity", "demo-project", 1)
        self.assertEqual((plain["kind"], plain["fq"]),
                         ("table", "demo-project.ge_analytics.cloudaudit_googleapis_com_activity"))
        missing = self.reg.resolve("demo-project", "ge_analytics", "modelarmor_googleapis_com_sanitize_operations",
                                   "demo-project", 1)
        self.assertEqual(missing, {"kind": "missing", "fq": None})

    def test_source_uses_latest_shard_schema(self):
        src = self.reg.source("demo-project", "ge_analytics",
                              "discoveryengine_googleapis_com_gemini_enterprise_user_activity", "demo-project", 1)
        self.assertTrue(src.sharded)
        self.assertEqual(self.gcp.got, ["demo-project.ge_analytics."
                                        "discoveryengine_googleapis_com_gemini_enterprise_user_activity_20261019"])
        self.assertEqual(schema.expr("a", src.schema, "jsonPayload.useriamprincipal"),
                         "a.`jsonPayload`.`useriamprincipal`")
        self.assertIsNone(self.reg.source("demo-project", "ge_analytics", "absent_table", "demo-project", 1))


if __name__ == "__main__":
    unittest.main()
