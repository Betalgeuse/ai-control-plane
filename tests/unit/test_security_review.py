"""Regression tests of the enterprise security review (fix/security-hardening).

- failed sign-ins are counted per account (LoginThrottle) and the anonymous rate-limit key is the real client on
  Cloud Run, not the front end's address;
- stored password hashes may carry their iteration count; unknown and blocked accounts answer like a wrong password;
- deeply nested JSON bodies are a 400, not a 500;
- the AI Analyst SQL guard checks every FROM item (also after a join condition) and refuses dotted function calls;
- viewers do not receive the billing account ID through the name of the billing export table.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import pathlib
import tempfile
import threading
import types
import unittest
from unittest import mock

import support  # noqa: F401  (puts src/ on sys.path)

from controlplane import app as app_module
from controlplane import auth, config, httpkit, security
from controlplane.httpkit import ApiError
from controlplane.services import analyst, caps_wtu

BILLING_TABLE = "gcp_billing_export_resource_v1_01AB23_CD45EF_678901"
CONFIG = """workspace:
  project_id: demo-project
  audit_dataset: ge_analytics
  timezone: UTC
  billing:
    dataset: billing
    table: %s
    account_id: 01AB23-CD45EF-678901
security:
  auth_mode: google
  admins: [owner@example.com]
storage:
  backend: memory
""" % BILLING_TABLE
ENV = {"SESSION_SECRET": "s" * 48}
ADMIN_PASSWORD = "Correct-Horse-9"
VIEWER_PASSWORD = "Viewer-Battery-7"


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class LoginThrottleTest(unittest.TestCase):
    def make(self, **kwargs):
        clock = Clock()
        return security.LoginThrottle(clock=clock, **kwargs), clock

    def test_account_is_refused_after_the_per_client_limit_and_recovers(self):
        throttle, clock = self.make(per_client=3, client_window=60, per_account=100, account_window=3600)
        for _ in range(3):
            throttle.check("admin", "anon:1.1.1.1")
            throttle.fail("admin", "anon:1.1.1.1")
        with self.assertRaises(ApiError) as caught:
            throttle.check("admin", "anon:1.1.1.1")
        self.assertEqual(caught.exception.status, 429)
        self.assertEqual(dict(caught.exception.headers)["Retry-After"], "60")
        # Another client and another account are not affected by this counter.
        throttle.check("admin", "anon:2.2.2.2")
        throttle.check("bob", "anon:1.1.1.1")
        clock.now += 61
        throttle.check("admin", "anon:1.1.1.1")

    def test_account_wide_limit_counts_every_client(self):
        throttle, clock = self.make(per_client=10, client_window=900, per_account=5, account_window=3600)
        for n in range(5):
            throttle.fail("Admin ", "anon:10.0.0.%d" % n)      # the account name is normalized
        with self.assertRaises(ApiError):
            throttle.check("admin", "anon:10.0.0.99")
        self.assertGreater(throttle.retry_after("admin", "anon:10.0.0.99"), 3500)
        clock.now += 3601
        self.assertEqual(throttle.retry_after("admin", "anon:10.0.0.99"), 0)

    def test_success_clears_only_the_callers_own_counter(self):
        throttle, _clock = self.make(per_client=3, client_window=60, per_account=4, account_window=3600)
        throttle.fail("admin", "anon:1.1.1.1")
        throttle.fail("admin", "anon:1.1.1.1")
        throttle.success("admin", "anon:1.1.1.1")
        throttle.fail("admin", "anon:1.1.1.1")
        throttle.fail("admin", "anon:1.1.1.1")
        # 2 failures since the success: this client may try again, but the account has seen 4 failures in all.
        with self.assertRaises(ApiError):
            throttle.check("admin", "anon:1.1.1.1")

    def test_memory_stays_bounded(self):
        throttle, _clock = self.make()
        throttle.MAX_KEYS = 200
        for n in range(1000):
            throttle.fail("user-%d" % n, "anon:1.1.1.1")
        self.assertLessEqual(len(throttle._failures), 202)  # pylint: disable=protected-access

    def test_anonymous_key_is_the_forwarded_client_only_on_cloud_run(self):
        headers = {"X-Forwarded-For": "6.6.6.6, 203.0.113.9"}
        self.assertEqual(security.anonymous_key(headers, "169.254.1.1", {"K_SERVICE": "svc"}), "203.0.113.9")
        self.assertEqual(security.anonymous_key({}, "169.254.1.1", {"K_SERVICE": "svc"}), "169.254.1.1")
        # Elsewhere the header comes from the client itself: a visitor must not pick its own rate-limit key.
        self.assertEqual(security.anonymous_key(headers, "192.0.2.4", {}), "192.0.2.4")
        self.assertEqual(security.anonymous_key(headers, "", {}), "unknown")


class PasswordHashTest(unittest.TestCase):
    def test_written_format_still_verifies(self):
        stored = auth.hash_password("Correct-Horse-9")
        self.assertEqual(len(stored.split("$")), 3)
        self.assertTrue(auth.verify_password("Correct-Horse-9", stored))
        self.assertFalse(auth.verify_password("correct-horse-9", stored))

    def test_hash_with_its_own_iteration_count_verifies(self):
        salt = "ab" * 16
        digest = hashlib.pbkdf2_hmac("sha256", b"Correct-Horse-9", bytes.fromhex(salt), 600_000).hex()
        stored = "pbkdf2_sha256$600000$%s$%s" % (salt, digest)
        self.assertTrue(auth.verify_password("Correct-Horse-9", stored))
        self.assertFalse(auth.verify_password("wrong", stored))

    def test_iteration_count_out_of_bounds_or_malformed_is_refused(self):
        salt = "ab" * 16
        weak = hashlib.pbkdf2_hmac("sha256", b"pw-pw-pw-pw", bytes.fromhex(salt), 1).hex()
        for stored in ("pbkdf2_sha256$1$%s$%s" % (salt, weak),
                       "pbkdf2_sha256$99999999$%s$%s" % (salt, weak),
                       "pbkdf2_sha256$-5$%s$%s" % (salt, weak),
                       "pbkdf2_sha256$1e6$%s$%s" % (salt, weak),
                       "pbkdf2_sha256$600000$zz$%s" % weak,
                       "pbkdf2_sha256$600000$%s$%s$extra" % (salt, weak),
                       "md5$%s$%s" % (salt, weak)):
            self.assertFalse(auth.verify_password("pw-pw-pw-pw", stored), stored)


class JsonBodyTest(unittest.TestCase):
    def test_deeply_nested_body_is_a_bad_request(self):
        for raw in (b"[" * 60000 + b"]" * 60000, b'{"a":' * 30000 + b"1" + b"}" * 30000):
            with self.assertRaises(ApiError) as caught:
                httpkit.parse_json_object(raw)
            self.assertEqual(caught.exception.status, 400)


ALLOW = [("hub-proj-1", "ge_analytics"), ("bill-proj", "billing")]
T = "hub-proj-1.ge_analytics.t"


class AnalystGuardScopeTest(unittest.TestCase):
    def rejected(self, sql, needle=None):
        with self.assertRaises(analyst.GuardError, msg=sql) as caught:
            analyst.guard_sql(sql, ALLOW, "hub-proj-1")
        if needle:
            self.assertIn(needle, str(caught.exception), sql)

    def accepted(self, sql):
        self.assertEqual(analyst.guard_sql(sql, ALLOW, "hub-proj-1"), sql)

    def test_from_item_after_a_join_condition_is_checked(self):
        # "FROM a JOIN b ON ..., c" is a comma cross join with c: the walk used to stop at ON / USING.
        self.rejected("SELECT s.* FROM %s a JOIN %s b ON a.x = b.x, evilproj.secret.t s" % (T, T), "evilproj.secret.t")
        self.rejected("SELECT 1 FROM %s a JOIN %s b USING (x), evil-proj.secret.t s" % (T, T), "evil-proj.secret.t")
        self.rejected("SELECT 1 FROM %s a JOIN %s b ON TRUE, evilproj.secret.INFORMATION_SCHEMA.TABLES" % (T, T))
        self.rejected("SELECT 1 FROM %s a JOIN %s b ON a.x = b.x AND a.y IN (1, 2), evilproj.secret.t" % (T, T),
                      "evilproj.secret.t")
        self.rejected("SELECT 1 FROM %s a JOIN %s b ON a.x = (SELECT MAX(x) FROM %s), evilproj.secret.t" % (T, T, T),
                      "evilproj.secret.t")

    def test_keyword_spelled_field_names_do_not_end_the_from_clause(self):
        # a.payload.limit is a field of a JSON column: it must not be read as LIMIT (the end of the FROM clause).
        for field in ("limit", "where", "order", "group", "select", "union", "having", "window", "qualify"):
            self.rejected("SELECT 1 FROM %s a JOIN %s b ON a.payload.%s IS NULL, evilproj.secret.t" % (T, T, field),
                          "evilproj.secret.t")
        self.rejected("SELECT 1 FROM %s a JOIN %s b ON f(a.x).limit = 1 AND a.arr[0].where = 2, evilproj.secret.t"
                      % (T, T), "evilproj.secret.t")
        # ... and a field named like FROM or JOIN starts no FROM item.
        self.accepted("SELECT a.payload.from, a.payload.join.x, a.payload.table.y FROM %s a WHERE a.p.select = 1" % T)
        # DISTINCT FROM is a comparison only after IS [NOT].
        self.accepted("SELECT DISTINCT a.x FROM %s a WHERE a.x IS NOT DISTINCT FROM a.y" % T)

    def test_tokens_the_guard_and_bigquery_could_read_differently_are_refused(self):
        # An escape sequence in a backtick identifier can spell the dots of a table path.
        self.rejected("SELECT * FROM `evilproj\\x2esecret\\x2et`", "escape sequences")
        self.rejected("SELECT * FROM %s, `evilproj\\u002esecret\\u002et`" % T, "escape sequences")
        # Characters outside ASCII between tokens (zero-width space, no-break space, control characters).
        for gap in ("\u200b", "\u00a0", "\ufeff", "\x00", "\x1f", "\u2028"):
            self.rejected("SELECT * FROM %s JOIN%sevilproj.secret.t s ON TRUE" % (T, gap))
            self.rejected("SELECT * FROM%sevilproj.secret.t" % gap)
        # Non-ASCII text inside string literals, comments and backtick identifiers is fine.
        self.accepted("SELECT x AS `합계` FROM %s WHERE y = '서울\u200b' -- 주석\n LIMIT 5" % T)
        # After FROM, JOIN or a comma of a FROM clause only a table, a parenthesis or UNNEST may follow.
        for item in ("[%s]" % T, "'%s'" % T, "@t", "*", "1"):
            self.rejected("SELECT 1 FROM %s" % item)
            self.rejected("SELECT 1 FROM %s a, %s" % (T, item))

    def test_from_item_after_table_modifiers_is_checked(self):
        for middle in ("FOR SYSTEM_TIME AS OF CURRENT_TIMESTAMP()", "TABLESAMPLE SYSTEM (10 PERCENT)",
                       "PIVOT (SUM(x) FOR q IN ('a', 'b')) p", "AS a"):
            self.rejected("SELECT * FROM %s %s, evilproj.secret.t" % (T, middle), "evilproj.secret.t")
        self.rejected("SELECT * FROM UNNEST([1, 2]) x WITH OFFSET o, evilproj.secret.t", "evilproj.secret.t")
        self.rejected("SELECT EXTRACT(DAY FROM d), 1 FROM %s, evilproj.secret.t" % T, "evilproj.secret.t")

    def test_nested_and_piped_from_items_are_checked(self):
        self.rejected("SELECT * FROM %s WHERE x IN (SELECT y FROM evilproj.secret.t)" % T, "evilproj.secret.t")
        self.rejected("SELECT * FROM %s a LEFT JOIN (evilproj.secret.t b CROSS JOIN UNNEST([1]) u) ON TRUE" % T,
                      "evilproj.secret.t")
        self.rejected("WITH a AS (SELECT 1 x) SELECT * FROM a, (SELECT * FROM a JOIN a b USING (x), evilproj.secret.t)",
                      "evilproj.secret.t")
        self.rejected("SELECT * FROM %s |> JOIN evilproj.secret.t s ON TRUE" % T, "evilproj.secret.t")
        self.rejected("SELECT * FROM (FROM evilproj.secret.t |> SELECT *)", "evilproj.secret.t")
        self.rejected("SELECT 1 FROM %s WHERE a IS DISTINCT FROM b UNION ALL SELECT 1 FROM x.y.z" % T, "x.y.z")
        self.rejected("SELECT * FROM (GRAPH evilproj.secret.g MATCH (n) RETURN n.x)")
        self.rejected("SELECT 1 FROM %s) UNION ALL (SELECT 1 FROM x.y.z" % T, "unbalanced")

    def test_table_arguments_and_table_functions_are_refused(self):
        self.rejected("SELECT * FROM ML.PREDICT(MODEL a.b.c, TABLE evilproj.secret.t)")
        self.rejected("SELECT * FROM EXTERNAL_QUERY('conn', 'select 1')", "table functions")
        self.rejected("SELECT * FROM %s, some_ds.some_tvf(1)" % T, "table functions")

    def test_dotted_function_calls_are_refused(self):
        # Also a function of an allowed dataset: user-defined and remote functions run outside the guard's view.
        for call in ("evilproj.ds.fn(x)", "`hub-proj-1.ge_analytics.fn`(x)", "ge_analytics.fn(x)",
                     "`hub-proj-1`.ge_analytics.fn(x)", "SAFE.evilproj.ds.fn(x)", "AI.GENERATE('hello')"):
            self.rejected("SELECT %s FROM %s" % (call, T), "functions are not allowed")
        self.rejected("SELECT `evilproj.ds.fn`(x) FROM %s" % T)

    def test_ordinary_analyst_queries_still_pass(self):
        self.accepted("SELECT a, b FROM `%s` WHERE ts > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 30 DAY) "
                      "GROUP BY a, b ORDER BY a, b LIMIT 10" % T)
        self.accepted("SELECT a.x, SAFE.PARSE_JSON(a.y), NET.HOST(a.u), SAFE_DIVIDE(1, 2), HLL_COUNT.EXTRACT(a.s) "
                      "FROM %s a JOIN `hub-proj-1.ge_analytics.u` b ON a.x = b.x, UNNEST(a.arr) AS e WITH OFFSET o "
                      "LEFT JOIN bill-proj.billing.costs c USING (x) "
                      "WHERE EXTRACT(DAY FROM a.ts) = 1 AND a.z IS NOT DISTINCT FROM b.z" % T)
        self.accepted("WITH c AS (SELECT * FROM `hub-proj-1.ge_analytics.t_*` WHERE _TABLE_SUFFIX > '2026'), "
                      "d AS (SELECT x, COUNT(*) n FROM c GROUP BY x) SELECT * FROM c JOIN d USING (x), d AS d2 "
                      "QUALIFY ROW_NUMBER() OVER (PARTITION BY c.x ORDER BY d.n) = 1")
        self.accepted("SELECT * FROM (SELECT 1 x UNION ALL SELECT 2) s, (%s a CROSS JOIN UNNEST([1, 2]) u)" % T)
        self.accepted("SELECT ARRAY(SELECT x FROM UNNEST(arr) x ORDER BY x)[OFFSET(0)], STRUCT(1 AS a, 2 AS b) "
                      "FROM %s" % T)
        self.accepted("SELECT COUNT(DISTINCT TO_JSON_STRING(STRUCT(insertId, timestamp))) "
                      "FROM `hub-proj-1.ge_analytics.INFORMATION_SCHEMA.TABLES` t, `hub-proj-1`.ge_analytics.x y")
        self.accepted("SELECT JSON_VALUE(TO_JSON_STRING(p), '$.a, b FROM x.y.z') FROM ge_analytics.t -- , evil.x.y\n"
                      " WHERE a IN (1, 2)")
        self.accepted("SELECT `table`, model FROM %s ORDER BY `table` DESC" % T)

    def test_ground_truth_queries_of_the_evaluation_set_pass(self):
        # The evaluation set's reference queries (templates: the harness fills the placeholders the same way).
        root = pathlib.Path(__file__).resolve().parents[2] / "eval" / "analyst" / "ground_truth"
        values = {"P": "hub-proj-1", "A": "ge_analytics", "BP": "bill-proj", "BDS": "billing", "BTABLE": "costs",
                  "BILL": "`bill-proj.billing.costs`", "MA": "`hub-proj-1.ge_analytics.modelarmor`", "TZ": "Asia/Seoul",
                  "EXCLUDED_RE": "code assist|duet ai", "start": "2026-01-01", "end": "2026-01-31", "n": "5",
                  "label": "service.description", "model_a_re": "gemini 3", "model_b_re": "gemini 2"}
        files = sorted(root.glob("*.sql"))
        self.assertTrue(files)
        for path in files:
            sql = path.read_text(encoding="utf-8")
            for name, value in values.items():
                sql = sql.replace("{%s}" % name, value)
            self.assertNotRegex(sql, r"\{[A-Za-z_]+\}", path.name)
            try:
                analyst.guard_sql(sql, ALLOW, "hub-proj-1")
            except analyst.GuardError as err:
                self.fail("%s: %s" % (path.name, err))


class BillingIdMaskTest(unittest.TestCase):
    def test_export_table_name_and_account_id_are_masked(self):
        self.assertEqual(security.mask_billing_ids(BILLING_TABLE), "gcp_billing_export_resource_v1_XXXXXX_XXXXXX_XXXXXX")
        self.assertEqual(security.mask_billing_ids("bigquery:billing.%s" % BILLING_TABLE),
                         "bigquery:billing.gcp_billing_export_resource_v1_XXXXXX_XXXXXX_XXXXXX")
        self.assertEqual(security.mask_billing_ids("account 01AB23-CD45EF-678901"), "account XXXXXX-XXXXXX-XXXXXX")
        self.assertEqual(security.mask_billing_ids("my_custom_cost_table"), "my_custom_cost_table")
        self.assertIsNone(security.mask_billing_ids(None))

    def test_viewer_settings_view_masks_the_table(self):
        settings = support.make_settings()
        settings["workspace"]["billing"].update({"dataset": "billing", "table": BILLING_TABLE,
                                                 "account_id": "01AB23-CD45EF-678901"})
        masked = config.mask_settings_for_viewer(settings)
        self.assertEqual(masked["workspace"]["billing"]["account_id"], "***")
        self.assertNotIn("01AB23", json.dumps(masked))
        self.assertEqual(settings["workspace"]["billing"]["table"], BILLING_TABLE)   # the original is untouched


class WtuAnchorParameterTest(unittest.TestCase):
    def test_anchor_project_must_be_a_project_id(self):
        ctx = types.SimpleNamespace(params={"wtuAnchorProject": "../v1/admin/api-keys"}, body=None)
        with self.assertRaises(ApiError) as caught:
            caps_wtu.cycle_preview(ctx, support.make_settings())
        self.assertEqual(caught.exception.status, 400)


class FrontendUrlGuardTest(unittest.TestCase):
    JS = pathlib.Path(__file__).resolve().parents[2] / "src" / "web" / "assets" / "js"

    def test_url_attributes_drop_what_the_browser_drops_before_the_scheme_check(self):
        text = (self.JS / "core" / "dom.js").read_text(encoding="utf-8")
        body = text[text.index("function safeUrlAttr"):text.index("function setAttrs")]
        self.assertIn(r".replace(/[\t\n\r]+/g, '')", body)
        self.assertIn(r"/^[\u0000-\u0020]+|[\u0000-\u0020]+$/g", body)
        self.assertLess(body.index(".replace("), body.index("https?:"))   # cleaned before the scheme is looked at

    def test_sign_out_redirect_must_be_a_path_of_this_origin(self):
        text = (self.JS / "main.js").read_text(encoding="utf-8")
        body = text[text.index("async function signOut"):]
        body = body[:body.index("window.location.replace(safe")]
        self.assertIn(r"/[\u0000-\u001f\u007f]/.test(target)", body)
        self.assertIn("new URL(target, window.location.origin).origin === window.location.origin", body)


class Browser:
    """A minimal cookie-keeping client of the test server (CSRF token from /api/v1/auth/state)."""

    def __init__(self, port, forwarded=None):
        self.port = port
        self.cookies = {}
        self.forwarded = forwarded
        self.csrf = None

    def request(self, method, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        headers = {}
        if self.cookies:
            headers["Cookie"] = "; ".join("%s=%s" % kv for kv in self.cookies.items())
        if self.forwarded:
            headers["X-Forwarded-For"] = self.forwarded
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["X-CSRF-Token"] = self.csrf or ""
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        for cookie in resp.msg.get_all("Set-Cookie") or []:
            name, _, value = cookie.split(";", 1)[0].partition("=")
            if value:
                self.cookies[name.strip()] = value.strip()
            else:
                self.cookies.pop(name.strip(), None)
        retry = resp.getheader("Retry-After")
        conn.close()
        parsed = json.loads(raw) if raw[:1] == b"{" else raw
        if isinstance(parsed, dict) and isinstance(parsed.get("data"), dict) and parsed["data"].get("csrfToken"):
            self.csrf = parsed["data"]["csrfToken"]
        return resp.status, parsed, retry

    def open(self):
        status, payload, _ = self.request("GET", "/api/v1/auth/state")
        assert status == 200, status
        self.csrf = payload["data"]["csrfToken"]
        return self

    def login(self, username, password):
        return self.request("POST", "/api/v1/auth/login", {"username": username, "password": password})


class PasswordSignInHttpTest(unittest.TestCase):
    """The whole path on the real application: Cloud Run-style forwarded addresses, the built-in admin, a viewer."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cfg = os.path.join(cls.tmp.name, "config.yaml")
        with open(cfg, "w", encoding="utf-8") as fh:
            fh.write(CONFIG)
        # Local development opt-in: without it (and without ADMIN_INITIAL_PASSWORD) the built-in admin has no password.
        environ = dict(ENV, CONFIG_PATH=cfg, ALLOW_DEFAULT_ADMIN_PASSWORD="true")
        with mock.patch.dict(os.environ, {"CONFIG_PATH": cfg}):
            cls.app = app_module.App(environ=environ)
        cls.server = app_module.make_server(cls.app, "127.0.0.1", 0)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        # The built-in admin leaves the initial password, then creates one viewer account with a password.
        admin = Browser(cls.port).open()
        status, _payload, _ = admin.login("admin", "admin")
        assert status == 200, status
        status, _payload, _ = admin.request("POST", "/api/v1/auth/change-password",
                                            {"currentPassword": "admin", "newPassword": ADMIN_PASSWORD})
        assert status == 200, status
        status, _payload, _ = admin.request("POST", "/api/v1/access/users",
                                            {"email": "viewer1", "role": "viewer", "password": VIEWER_PASSWORD})
        assert status == 200, status
        cls.admin = admin

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    def setUp(self):
        # Each test starts with empty failure counters (the application object is shared by the class).
        self.app.login_throttle = security.LoginThrottle()

    def test_wrong_passwords_lock_the_account_and_the_right_one_does_not_open_it(self):
        browser = Browser(self.port).open()
        for attempt in range(10):
            status, payload, _ = browser.login("viewer1", "guess-%d" % attempt)
            self.assertEqual((status, payload["error"]["code"]), (401, "unauthenticated"), attempt)
        status, payload, retry = browser.login("viewer1", "guess-10")
        self.assertEqual((status, payload["error"]["code"]), (429, "rate_limited"))
        self.assertGreater(int(retry), 0)
        # While locked, even the correct password is refused: the lock is not a way to test passwords.
        status, _payload, _ = browser.login("viewer1", VIEWER_PASSWORD)
        self.assertEqual(status, 429)
        self.assertNotIn("cp_session", browser.cookies)
        # Another account signs in from the same client.
        status, payload, _ = Browser(self.port).open().login("admin", ADMIN_PASSWORD)
        self.assertEqual(status, 200)
        self.assertEqual(payload["data"]["user"]["role"], "admin")

    def test_unknown_and_blocked_accounts_answer_like_a_wrong_password(self):
        def block(auth_state):
            auth_state.setdefault("blocked", {})["viewer1"] = {"at": "2026-01-01T00:00:00Z", "by": "admin"}
        self.app.settings.mutate_auth(block, "admin")
        self.addCleanup(self.app.settings.mutate_auth, lambda a: a.get("blocked", {}).pop("viewer1", None), "admin")
        self.assertTrue(self.app.settings.is_blocked("viewer1"))
        browser = Browser(self.port).open()
        blocked_wrong = browser.login("viewer1", "not-the-password")
        unknown = browser.login("nobody-here", "not-the-password")
        self.assertEqual(blocked_wrong[0], 401)
        self.assertEqual(blocked_wrong[:2], unknown[:2])      # same status and same body: nothing to tell them apart
        # The owner of the password is told why the sign-in is refused.
        status, payload, _ = browser.login("viewer1", VIEWER_PASSWORD)
        self.assertEqual((status, payload["error"]["code"]), (403, "forbidden"))

    def test_unknown_account_runs_the_same_password_check(self):
        with mock.patch.object(auth, "verify_password", wraps=auth.verify_password) as verify:
            Browser(self.port).open().login("nobody-here", "not-the-password")
        self.assertEqual(verify.call_count, 1)

    def test_wrong_current_password_counts_as_a_failed_sign_in(self):
        browser = Browser(self.port).open()
        self.assertEqual(browser.login("viewer1", VIEWER_PASSWORD)[0], 200)
        for attempt in range(10):
            status, payload, _ = browser.request("POST", "/api/v1/auth/change-password",
                                                 {"currentPassword": "guess-%d" % attempt, "newPassword": "New-Pass-123"})
            self.assertEqual((status, payload["error"]["message"]), (400, auth.CURRENT_PASSWORD_INCORRECT))
        status, payload, _ = browser.request("POST", "/api/v1/auth/change-password",
                                             {"currentPassword": VIEWER_PASSWORD, "newPassword": "New-Pass-123"})
        self.assertEqual((status, payload["error"]["code"]), (429, "rate_limited"))

    def test_on_cloud_run_each_visitor_has_its_own_sign_in_budget(self):
        # On Cloud Run every connection comes from the front end; visitors differ by the address it appends.
        self.app.limiter = security.RateLimiter(dict(security.RATE_LIMITS, login=3))
        self.addCleanup(setattr, self.app, "limiter", security.RateLimiter())
        with mock.patch.dict(self.app.environ, {"K_SERVICE": "ai-control-plane"}):
            noisy = Browser(self.port, forwarded="198.51.100.7").open()
            statuses = [noisy.login("account-%d" % n, "x" * 12)[0] for n in range(5)]
            self.assertEqual(statuses, [401, 401, 401, 429, 429])
            # A client cannot escape its bucket by prepending addresses: only the last entry is the front end's.
            spoof = Browser(self.port, forwarded="203.0.113.50, 198.51.100.7").open()
            self.assertEqual(spoof.login("account-9", "x" * 12)[0], 429)
            other = Browser(self.port, forwarded="198.51.100.8").open()
            self.assertEqual(other.login("admin", ADMIN_PASSWORD)[0], 200)

    def test_viewer_does_not_receive_the_billing_account_id(self):
        viewer = Browser(self.port).open()
        self.assertEqual(viewer.login("viewer1", VIEWER_PASSWORD)[0], 200)
        status, boot, _ = viewer.request("GET", "/api/v1/bootstrap")
        self.assertEqual(status, 200)
        billing = boot["data"]["workspace"]["billing"]
        self.assertEqual(boot["data"]["session"]["role"], "viewer")
        self.assertEqual(billing["accountId"], "")
        self.assertEqual(billing["table"], "gcp_billing_export_resource_v1_XXXXXX_XXXXXX_XXXXXX")
        status, settings, _ = viewer.request("GET", "/api/v1/settings")
        self.assertEqual(status, 200)
        for payload in (boot, settings):
            text = json.dumps(payload)
            self.assertNotIn("01AB23", text)
            self.assertNotIn("CD45EF", text)
        # Administrators keep the real values.
        status, boot, _ = self.admin.request("GET", "/api/v1/bootstrap")
        self.assertEqual(status, 200)
        self.assertEqual(boot["data"]["workspace"]["billing"]["table"], BILLING_TABLE)
        self.assertEqual(boot["data"]["workspace"]["billing"]["accountId"], "01AB23-CD45EF-678901")


if __name__ == "__main__":
    unittest.main()
