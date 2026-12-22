"""Write-path cutover to the Caps API (S4): every switched route against the offline fake Caps API.

Covers the Caps API requirement (503 caps_api_not_configured without the client), the status adapter's shape, each write's Caps calls
(dryRun always explicit), the control plane's own audit entry with the administrator as the actor and the Caps request
ids (D5), cache invalidation and fresh reads after a write, 410 Gone for the scheduler / Pub/Sub entry points, policy
sync from the settings page, budgets and spend caps, the users access action, and the D1 (credit caps), D3 (review
queue) and D4 (organization unit budgets) logic."""

import copy
import datetime as dt
import unittest
from unittest import mock

import support
from fake_caps_api import API_KEY, FakeCapsState, fact, start_fake_caps

from controlplane import app as app_module
from controlplane.caps_client import CapsClient
from controlplane.httpkit import ApiError
from controlplane.security import Identity, uid_for
from controlplane.settings_store import MemoryStore, SettingsManager, aux_docs
from controlplane.services import (budgets, caps_budgets, caps_governance, chargeback, governance, org_model,
                                   system, users)

ALICE = "alice@example.com"
BOB = "bob@example.com"
CAROL = "carol@example.com"
NOW = dt.datetime(2026, 11, 20, 3, 0, tzinfo=dt.timezone.utc)
SALES = "u_00000000aa"
COMPANY = "u_00000000a0"


class StubOrg:
    """OrgModel surface used by chargeback and budgets: Company > Sales; alice is in Sales."""

    def __init__(self):
        self.version, self.updated_at, self.updated_by, self.source = 1, None, None, {}
        self.units = {COMPANY: {"id": COMPANY, "name": "Company", "parent": None, "path": "Company",
                                "costCenter": "", "depth": 0},
                      SALES: {"id": SALES, "name": "Sales", "parent": COMPANY, "path": "Company/Sales",
                              "costCenter": "CC-1", "depth": 1}}
        self.members = {ALICE: SALES}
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
        return [COMPANY, SALES]

    def unit_for(self, person, project, labels=None, label_key=""):  # pylint: disable=unused-argument
        if person in self.members:
            return self.members[person], "member"
        return org_model.UNASSIGNED, "unassigned"


class CapsWriteBase(unittest.TestCase):
    GOVERNANCE = {}
    CAPS_STATE = {}

    def setUp(self):
        self.server, self.state, self.base = start_fake_caps(FakeCapsState(**self.CAPS_STATE))
        self.client = CapsClient(self.base, API_KEY, environ={}, sleep=lambda s: None)
        self.audit = []
        self.patchers = [mock.patch.object(governance, "utcnow", return_value=NOW),
                         mock.patch.object(governance, "dev_tools_logging_status",
                                           return_value={"checked": False, "missingLocations": [],
                                                         "enabledLocations": []}),
                         mock.patch.object(governance, "license_credits", return_value={}),
                         mock.patch.object(org_model, "load", side_effect=lambda c: StubOrg())]
        for p in self.patchers:
            p.start()
        self.seed()

    def tearDown(self):
        for p in self.patchers:
            p.stop()
        self.server.shutdown()
        self.server.server_close()

    def seed(self):
        a = self.state.atoms
        # alice: 1,200 tokens of a Gemini model this month; bob: a little.
        a.append(fact(ALICE, "antigravity", "gemini-3.8-flash", "2026-11-17T05:00:00Z", requests=3, input_tokens=1000,
                      output_tokens=200))
        a.append(fact(BOB, "antigravity", "gemini-3.8-flash", "2026-11-18T05:00:00Z", requests=1, input_tokens=10,
                      output_tokens=5))

    def settings(self, **governance_values):
        values = {"enforcement_backend": "iam_deny", "credit_source": "fixed"}
        values.update(self.GOVERNANCE)
        values.update(governance_values)
        s = support.make_settings(governance=values)
        s["modules"].update({"antigravity": True, "users": True, "chargeback": True})
        s["security"]["admins"] = ["admin@example.com"]
        return s

    def ctx(self, body=None, params=None, settings=None, role="admin", auth_mode="iap", caps=True):
        settings = settings or self.settings()
        ctx = support.FakeCtx(settings=settings, body=body, params=params, role=role)
        ctx.identity = Identity("admin@example.com", role, auth_mode, "%s:admin@example.com" % auth_mode)
        mgr = SettingsManager(copy.deepcopy(settings), MemoryStore())
        ctx.app.settings = mgr
        ctx.settings = mgr.snapshot()[0]
        if caps:
            ctx.app.caps_client = self.client
        ctx.rest = self._rest
        test = self

        class Gcp:   # services.base.Ctx (made by system._apply_policy_change) writes audit entries through app.gcp
            @staticmethod
            def request(method, url, **kwargs):
                return test._rest(method, url, **kwargs), {}
        ctx.app.gcp = Gcp()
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
        raise AssertionError("unexpected REST call %s %s" % (method, url))

    def writes(self, method=None, prefix=""):
        return [(m, p, b) for m, p, b in self.state.writes if (method is None or m == method) and p.startswith(prefix)]

    def last_audit(self, action):
        hits = [e for e in self.audit if e.get("action") == action]
        self.assertTrue(hits, "no audit entry %s in %s" % (action, [e.get("action") for e in self.audit]))
        return hits[-1]

    def assert_actor_audit(self, action, calls=1):
        entry = self.last_audit(action)
        self.assertEqual(entry["actor"], "admin@example.com")   # the human administrator, not the Caps key
        self.assertEqual(entry["via"], "caps_api")
        self.assertGreaterEqual(len(entry["capsCalls"]), calls)
        for call in entry["capsCalls"]:
            self.assertRegex(call["requestId"] or "", r"^req_\d{4}$")
        return entry


# ---------------------------------------------------------------------------------------------------------------
# Dispatch and 410 Gone
# ---------------------------------------------------------------------------------------------------------------

class DispatchTest(CapsWriteBase):
    def test_every_caps_route_requires_the_client(self):
        routes = app_module.ROUTER.routes
        required = [("GET", "/api/v1/governance/antigravity/status"),
                    ("GET", "/api/v1/governance/antigravity/billing-report"),
                    ("POST", "/api/v1/governance/antigravity/user-action"),
                    ("POST", "/api/v1/governance/antigravity/enforce"),
                    ("POST", "/api/v1/governance/antigravity/review"),
                    ("POST", "/api/v1/governance/antigravity/exceptions"),
                    ("POST", "/api/v1/governance/antigravity/exceptions/delete"),
                    ("GET", "/api/v1/governance/antigravity/enforcement"),
                    ("GET", "/api/v1/governance/audit-log"),
                    ("GET", "/api/v1/budgets"), ("POST", "/api/v1/budgets"),
                    ("GET", "/api/v1/budgets/spend-caps"), ("POST", "/api/v1/budgets/spend-caps/apply"),
                    ("POST", "/api/v1/budgets/spend-caps/lift")]
        for key in required:
            fn = routes[key][0]
            self.assertTrue(hasattr(fn, "caps") and not hasattr(fn, "local"), key)
            with self.assertRaises(ApiError) as err:
                fn(self.ctx(body={}, caps=False))
            self.assertEqual((err.exception.code, err.exception.status), ("caps_api_not_configured", 503), key)
            self.assertIn("CAPS_API_BASE_URL", err.exception.message)
        self.assertIs(routes[("GET", "/api/v1/budgets")][0].caps, caps_budgets.get_budgets)
        self.assertEqual(self.state.calls, [])
        # period-preview stays a computation (Caps policy defaults when configured)
        self.assertIs(routes[("GET", "/api/v1/governance/antigravity/period-preview")][0],
                      caps_governance.period_preview)

    def test_access_action_needs_the_client(self):
        ctx = self.ctx(body={"uid": uid_for(ALICE), "action": "block_all"}, caps=False)
        with self.assertRaises(ApiError) as err:
            users.access_action(ctx)
        self.assertEqual(err.exception.status, 503)

    def test_scheduler_and_pubsub_entry_points_answer_410(self):
        sched = self.ctx(body={}, auth_mode="scheduler")
        with self.assertRaises(ApiError) as err:
            caps_governance.enforce(sched)
        self.assertEqual((err.exception.code, err.exception.status), ("gone", 410))
        self.assertIn("Caps API", err.exception.message)
        with self.assertRaises(ApiError) as err:
            caps_governance.usage_event(self.ctx(body={"message": {}}, auth_mode="scheduler"))
        self.assertEqual(err.exception.status, 410)
        route = app_module.ROUTER.routes[("POST", caps_governance.USAGE_EVENT_ROUTE)][0]
        with self.assertRaises(ApiError) as err:
            route(self.ctx(body={}, auth_mode="scheduler"))
        self.assertEqual(err.exception.status, 410)
        for path in ("/api/v1/governance/antigravity/cap", "/api/v1/governance/antigravity/setup"):
            with self.assertRaises(ApiError) as err:
                app_module.ROUTER.routes[("POST", path)][0](self.ctx(body={}))
            self.assertEqual(err.exception.status, 410, path)
        self.assertEqual(self.state.writes, [])   # nothing was enforced

    def test_scheduler_enforce_answers_410_without_the_client(self):
        route = app_module.ROUTER.routes[("POST", app_module.ENFORCE_PATH)][0]
        with self.assertRaises(ApiError) as err:
            route(self.ctx(body={}, auth_mode="scheduler", caps=False))
        self.assertEqual((err.exception.code, err.exception.status), ("gone", 410))
        with self.assertRaises(ApiError) as err:
            route(self.ctx(body={"dryRun": True}, caps=False))
        self.assertEqual((err.exception.code, err.exception.status), ("caps_api_not_configured", 503))


# ---------------------------------------------------------------------------------------------------------------
# Status adapter
# ---------------------------------------------------------------------------------------------------------------

STATUS_KEYS = {"policy", "usageSource", "gates", "population", "users", "plan", "manualActions", "reviewQueue",
               "exceptions", "totals", "enforcement", "prerequisites"}
POLICY_KEYS = {"currency", "currencySetting", "period", "window", "periodSetting", "windowSetting", "cycleDays",
               "cycleStart", "resetTimezone", "resetTime", "resetWeekday", "resetDay", "windowStart", "windowEnd",
               "nextReset", "periodEnd", "enforcementMode", "enforcementBackend", "tokenCap", "requestCap", "costCap",
               "changeBudget", "capModel", "creditPerUserMonth", "pricing"}
USER_KEYS = {"uid", "email", "state", "reason", "restoreAt", "plannedAction", "tokens", "requests", "estimatedCost",
             "costPartial", "capUsage", "overCapReasons", "overCap", "caps", "exception", "suspension", "byModel",
             "resetAt", "costBasis"}
PLAN_KEYS = {"aborted", "abortReason", "withheldRestores", "deferredBlocks", "changeBudget", "block", "restore",
             "disallow", "review", "manual"}


class StatusAdapterTest(CapsWriteBase):
    def setUp(self):
        super().setUp()
        self.state.policy.update(token_cap=1000, currency="USD")

    def test_status_keeps_the_local_payload_shape_with_typed_empties(self):
        out = caps_governance.status(self.ctx())
        self.assertTrue(STATUS_KEYS <= set(out), STATUS_KEYS - set(out))
        self.assertTrue(POLICY_KEYS <= set(out["policy"]), POLICY_KEYS - set(out["policy"]))
        self.assertTrue(PLAN_KEYS <= set(out["plan"]))
        self.assertEqual(out["manualActions"], [])        # never null while Caps answers
        self.assertIsInstance(out["reviewQueue"], list)
        self.assertEqual(out["prerequisites"]["markerRoles"], [])
        self.assertEqual(out["prerequisites"]["permissions"], {})
        self.assertIn("metadataLogging", out["prerequisites"])
        users_by = {u["email"]: u for u in out["users"]}
        for u in out["users"]:
            self.assertTrue(USER_KEYS <= set(u), USER_KEYS - set(u))
            self.assertEqual(u["uid"], uid_for(u["email"]))   # the control plane's uid, not the Caps one
        self.assertIs(users_by[ALICE]["overCap"], True)
        self.assertEqual(users_by[ALICE]["overCapReasons"], ["tokens"])
        self.assertEqual(users_by[ALICE]["costBasis"], "list_price")
        self.assertEqual(out["policy"]["currency"], "USD")
        self.assertEqual(out["usageSource"], "caps_api")
        self.assertEqual({g["id"][:2] for g in out["gates"]}, {"G1", "G2", "G3", "G4", "G5", "G6", "G7"})

    def test_policy_currency_comes_from_caps_not_an_old_acp_override(self):
        out = caps_governance.status(self.ctx(settings=self.settings(currency="KRW")))
        self.assertEqual(out["policy"]["currency"], "USD")
        self.assertEqual(out["policy"]["currencySetting"], "USD")
        payload = system.settings_payload(self.ctx(settings=self.settings(currency="KRW")))
        self.assertEqual(payload["effective"]["governance"]["antigravity"]["currency"], "USD")

    def test_states_map_from_caps_statuses(self):
        self.state.suspensions[ALICE] = {"until": "2026-12-01T00:00:00Z"}
        self.state.blocks[BOB] = {"services": ["antigravity"], "until": None, "reason": "x", "source": "manual"}
        self.state.blocks[CAROL] = {"services": ["antigravity"], "until": "2026-11-23T00:00:00Z", "reason": "r",
                                    "source": "manual"}
        out = caps_governance.status(self.ctx())
        states = {u["email"]: u["state"] for u in out["users"]}
        self.assertEqual(states, {ALICE: governance.CAPPED, BOB: governance.BLOCKED, CAROL: governance.CAPPED})
        carol = next(u for u in out["users"] if u["email"] == CAROL)
        self.assertEqual(carol["restoreAt"], "2026-11-23T00:00:00Z")
        self.assertTrue(carol["hold"])                    # a time-limited block lifts at its end only
        bob_exc = next(e for e in out["exceptions"] if e["email"] == BOB)
        self.assertEqual((bob_exc["type"], bob_exc["scope"]), ("block", "permanent"))

    def test_unreachable_caps_gives_unknowns_with_a_warning(self):
        self.state.fail(503, times=20)
        ctx = self.ctx()
        out = caps_governance.status(ctx)
        self.assertIsNone(out["users"])
        self.assertIsNone(out["reviewQueue"])
        self.assertTrue(any(w["code"] == "caps_api_unavailable" for w in ctx.warnings))

    def test_reads_after_a_write_ask_caps_for_fresh_data(self):
        # For FRESH_AFTER_WRITE seconds status reads pass fresh=true (another Caps instance may hold the old status).
        caps_governance.status(self.ctx())
        ctx = self.ctx(body={"email": ALICE, "type": "allow", "scope": "permanent"})
        caps_governance.exception_save(ctx)
        self.state.calls.clear()
        caps_governance.status(self.ctx())
        users_calls = [q for m, p, q in self.state.calls if p == "/v1/caps/users"]
        self.assertTrue(users_calls)
        self.assertEqual(users_calls[0].get("fresh"), "true")

    def test_users_drawer_reads_the_caps_state(self):
        self.state.blocks[ALICE] = {"services": ["antigravity"], "until": None, "reason": "", "source": "manual"}
        ctx = self.ctx()
        payload, internal = users.iam_context(ctx)
        iam = users.iam_for(ALICE, payload, internal, ctx=ctx, blocked_map={})
        self.assertEqual(iam["state"], governance.BLOCKED)


# ---------------------------------------------------------------------------------------------------------------
# Exceptions, drawer actions and review (D3)
# ---------------------------------------------------------------------------------------------------------------

class ExceptionWritesTest(CapsWriteBase):
    def test_allow_rule_for_the_period_restores_a_suspended_person(self):
        self.state.suspensions[ALICE] = {"until": "2026-12-01T00:00:00Z"}
        ctx = self.ctx(body={"email": ALICE, "type": "allow", "scope": "period", "note": "launch week"})
        out = caps_governance.exception_save(ctx)
        put = self.writes("PUT", "/v1/caps/users/")[-1]
        self.assertEqual(put[2]["type"], "allow")
        self.assertEqual(put[2]["until"], "2026-12-01T00:00:00Z")    # the Caps window end
        self.assertEqual(put[2]["note"], "launch week")
        self.assertEqual(self.writes("POST", "/v1/users/%s/unblock" % ALICE)[-1][0], "POST")
        self.assertEqual(out["change"], {"action": "restore", "previousState": governance.CAPPED,
                                         "newState": governance.EA})
        self.assertEqual(out["exception"]["scope"], "period")
        entry = self.assert_actor_audit("exception_save", calls=2)
        self.assertEqual(entry["target"], ALICE)
        self.assertGreater(ctx.app.invalidations, 0)

    def test_limit_rule_sends_snake_case_caps(self):
        ctx = self.ctx(body={"email": BOB, "type": "limit", "tokenCap": 5000, "costCap": 1.5})
        out = caps_governance.exception_save(ctx)
        body = self.writes("PUT", "/v1/caps/users/")[-1][2]
        self.assertEqual(body, {"type": "limit", "note": "", "token_cap": 5000, "cost_cap": 1.5})
        self.assertIsNone(out["change"])
        self.assertIsNone(out["run"])     # manual mode: no run
        self.assertEqual(self.state.enforce_bodies, [])

    def test_limit_rule_in_auto_mode_runs_enforcement_for_real(self):
        ctx = self.ctx(body={"email": BOB, "type": "limit", "tokenCap": 5},
                       settings=self.settings(enforcement_mode="auto"))
        self.state.policy["enforcement_mode"] = "auto"
        out = caps_governance.exception_save(ctx)
        self.assertEqual(self.state.enforce_bodies[-1], {"dryRun": False})
        self.assertTrue(out["run"]["started"])

    def test_block_rule_is_a_caps_rule_and_an_immediate_block(self):
        ctx = self.ctx(body={"email": CAROL, "type": "block", "note": "left the company"})
        out = caps_governance.exception_save(ctx)
        self.assertEqual(self.writes("PUT", "/v1/caps/users/")[-1][2]["type"], "block")
        self.assertEqual(self.writes("POST", "/v1/users/%s/block" % CAROL)[-1][2]["reason"], "left the company")
        self.assertEqual(out["change"]["newState"], governance.BLOCKED)
        self.assert_actor_audit("exception_save", calls=2)

    def test_delete_block_rule_restores_access(self):
        caps_governance.exception_save(self.ctx(body={"email": CAROL, "type": "block"}))
        out = caps_governance.exception_delete(self.ctx(body={"email": CAROL}))
        self.assertTrue(self.writes("POST", "/v1/users/%s/unblock" % CAROL))
        self.assertEqual(out["change"]["action"], "allow")
        self.assertNotIn(CAROL, self.state.blocks)
        self.assertNotIn(CAROL, self.state.rules)

    def test_delete_block_rule_without_restore_keeps_the_block_until_the_period_end(self):
        caps_governance.exception_save(self.ctx(body={"email": CAROL, "type": "block"}))
        caps_governance.exception_delete(self.ctx(body={"email": CAROL, "restoreAccess": False}))
        self.assertEqual(self.writes("DELETE")[-1][1], "/v1/caps/users/%s" % CAROL)
        self.assertEqual(self.state.blocks[CAROL]["until"], "2026-12-01T00:00:00Z")

    def test_delete_limit_rule(self):
        caps_governance.exception_save(self.ctx(body={"email": BOB, "type": "limit", "requestCap": 3}))
        caps_governance.exception_delete(self.ctx(body={"email": BOB}))
        self.assertNotIn(BOB, self.state.rules)
        self.assert_actor_audit("exception_delete")

    def test_delete_without_rule_is_404(self):
        with self.assertRaises(ApiError) as err:
            caps_governance.exception_delete(self.ctx(body={"email": BOB}))
        self.assertEqual(err.exception.code, "not_found")

    def test_caps_unavailable_fails_closed_and_audits_the_failure(self):
        self.state.fail(503, times=1, path_prefix="/v1/caps/users/", method="PUT")
        with self.assertRaises(ApiError) as err:
            caps_governance.exception_save(self.ctx(body={"email": BOB, "type": "allow"}))
        self.assertEqual(err.exception.status, 503)
        entry = self.last_audit("exception_save")
        self.assertEqual(entry["result"], "failed")
        self.assertEqual(entry["capsCalls"][0]["status"], 503)

    def test_caller_mistakes_keep_their_meaning(self):
        self.state.fail(400, times=1, path_prefix="/v1/caps/users/", method="PUT")
        with self.assertRaises(ApiError) as err:
            caps_governance.exception_save(self.ctx(body={"email": BOB, "type": "allow"}))
        self.assertEqual(err.exception.code, "bad_request")

    def test_validation_matches_the_local_path(self):
        for body in ({"email": BOB, "type": "nope"}, {"email": BOB, "type": "limit"},
                     {"email": "not-an-email", "type": "allow"}):
            with self.assertRaises(ApiError):
                caps_governance.exception_save(self.ctx(body=body))
        self.assertEqual(self.state.writes, [])


class UserActionTest(CapsWriteBase):
    def test_disallow_then_allow(self):
        out = caps_governance.user_action(self.ctx(body={"uid": uid_for(ALICE), "action": "disallow"}))
        self.assertEqual((out["email"], out["previousState"], out["newState"]),
                         (ALICE, governance.EA, governance.BLOCKED))
        self.assertIn(ALICE, self.state.blocks)
        self.assert_actor_audit("disallow", calls=2)
        out = caps_governance.user_action(self.ctx(body={"uid": uid_for(ALICE), "action": "allow"}))
        self.assertEqual(out["newState"], governance.EA)
        self.assertNotIn(ALICE, self.state.blocks)

    def test_allow_a_suspended_person_adds_an_allow_rule_until_the_period_end(self):
        self.state.suspensions[ALICE] = {"until": "2026-12-01T00:00:00Z"}
        caps_governance.user_action(self.ctx(body={"uid": uid_for(ALICE), "action": "allow"}))
        self.assertEqual(self.state.rules[ALICE]["type"], "allow")
        self.assertEqual(self.state.rules[ALICE]["until"], "2026-12-01T00:00:00Z")
        self.assertNotIn(ALICE, self.state.suspensions)

    def test_conflicts_and_notify_only(self):
        with self.assertRaises(ApiError) as err:
            caps_governance.user_action(self.ctx(body={"uid": uid_for(ALICE), "action": "allow"}))
        self.assertEqual(err.exception.code, "conflict")
        self.state.policy["enforcement_backend"] = "notify_only"
        with self.assertRaises(ApiError) as err:
            caps_governance.user_action(self.ctx(body={"uid": uid_for(ALICE), "action": "disallow"}))
        self.assertEqual(err.exception.code, "conflict")
        self.assertEqual(self.state.writes, [])


class ReviewQueueTest(CapsWriteBase):
    """D3: the review queue stays in the control plane; approval blocks through the Caps API until the reset."""

    def setUp(self):
        super().setUp()
        self.state.policy.update(token_cap=1000, enforcement_mode="manual")

    def test_over_cap_people_wait_in_the_review_queue(self):
        out = caps_governance.status(self.ctx())
        self.assertEqual([r["email"] for r in out["reviewQueue"]], [ALICE])
        self.assertEqual(out["plan"]["review"], [uid_for(ALICE)])
        self.assertEqual(out["plan"]["block"], [])

    def test_approve_blocks_until_the_reset_and_shows_suspended(self):
        out = caps_governance.review(self.ctx(body={"decision": "suspend", "uids": [uid_for(ALICE), uid_for(BOB)]}))
        by = {r["email"]: r for r in out["results"]}
        self.assertEqual(by[ALICE]["status"], "applied")
        self.assertEqual(by[BOB]["status"], "skipped")            # not over the cap
        block = self.writes("POST", "/v1/users/%s/block" % ALICE)[-1][2]
        self.assertEqual(block["until"], "2026-12-01T00:00:00Z")
        entry = self.assert_actor_audit("review_suspend")
        self.assertEqual(entry["result"], "partial")
        status = caps_governance.status(self.ctx())
        alice = next(u for u in status["users"] if u["email"] == ALICE)
        self.assertEqual(alice["state"], governance.CAPPED)
        self.assertEqual(status["reviewQueue"], [])

    def test_allow_from_the_queue_and_restore(self):
        self.state.suspensions[ALICE] = {"until": "2026-12-01T00:00:00Z"}
        out = caps_governance.review(self.ctx(body={"decision": "allow", "uids": [uid_for(ALICE)]}))
        self.assertEqual(out["results"][0]["message"], "Restored for the rest of the period.")
        self.assertEqual(self.state.rules[ALICE]["type"], "allow")
        self.assertNotIn(ALICE, self.state.suspensions)

    def test_batch_limit_and_notify_only(self):
        with self.assertRaises(ApiError):
            caps_governance.review(self.ctx(body={"decision": "suspend", "uids": ["0" * 16] * 101}))
        self.state.policy["enforcement_backend"] = "notify_only"
        out = caps_governance.review(self.ctx(body={"decision": "suspend", "uids": [uid_for(ALICE)]}))
        self.assertEqual(out["results"][0]["status"], "skipped")
        self.assertEqual(self.writes("POST"), [])

    def test_unavailable_midway_marks_the_rest_failed(self):
        self.state.atoms.append(fact(CAROL, "antigravity", "gemini-3.8-flash", "2026-11-17T06:00:00Z", requests=2,
                                     input_tokens=2000, output_tokens=0))
        payload = caps_governance.status(self.ctx())
        queue = [r["uid"] for r in payload["reviewQueue"]]
        self.assertEqual(len(queue), 2)
        real = self.client.write_ex
        calls = []

        def flaky(method, path, body=None, headers=None):
            calls.append(path)
            if len(calls) == 2:
                from controlplane.caps_client import CapsApiError
                raise CapsApiError(503, "down", "down")
            return real(method, path, body, headers)
        with mock.patch.object(self.client, "write_ex", side_effect=flaky):
            out = caps_governance.review(self.ctx(body={"decision": "suspend", "uids": queue}))
        statuses = sorted(r["status"] for r in out["results"])
        self.assertEqual(statuses, ["applied", "failed"])


# ---------------------------------------------------------------------------------------------------------------
# Enforcement runs
# ---------------------------------------------------------------------------------------------------------------

class EnforceTest(CapsWriteBase):
    def setUp(self):
        super().setUp()
        self.state.policy.update(token_cap=1000, enforcement_mode="auto")

    def test_run_now_always_sends_dry_run_false(self):
        out = caps_governance.enforce(self.ctx(body={}))
        self.assertEqual(self.state.enforce_bodies, [{"dryRun": False}])
        self.assertEqual(out["mode"], "apply")
        self.assertEqual(out["plan"]["block"], [uid_for(ALICE)])     # Caps emails -> control plane uids
        self.assertEqual(out["changes"][0]["action"], "block")
        self.assertIn(ALICE, self.state.suspensions)
        self.assert_actor_audit("enforce_run")
        self.assertTrue(out["auditLogged"])

    def test_dry_run_is_passed_through_and_not_audited(self):
        out = caps_governance.enforce(self.ctx(body={"dryRun": True}))
        self.assertEqual(self.state.enforce_bodies, [{"dryRun": True}])
        self.assertEqual(out["mode"], "dry_run")
        self.assertEqual(self.state.suspensions, {})
        self.assertFalse([e for e in self.audit if e.get("action") == "enforce_run"])

    def test_bad_dry_run_value(self):
        with self.assertRaises(ApiError):
            caps_governance.enforce(self.ctx(body={"dryRun": "yes"}))


# ---------------------------------------------------------------------------------------------------------------
# Credit caps (D1)
# ---------------------------------------------------------------------------------------------------------------

class CreditCapsTest(CapsWriteBase):
    GOVERNANCE = {"cap_model": "credit_budget", "credit_per_user_month": 4.0, "paid_budget_month": 0,
                  "token_cap": 0, "request_cap": 0, "cost_cap": 0, "enforcement_mode": "auto",
                  "reset_weekday": 0, "reset_time": "00:00", "reset_timezone": "UTC"}

    def setUp(self):
        super().setUp()
        self.state.policy.update(enforcement_mode="auto", period="weekly")   # the synced Caps policy

    def seed(self):
        a = self.state.atoms
        # USD 1 per week of credit. alice: USD 2 of Gemini this week (over); bob: well inside the credit.
        a.append(fact(ALICE, "antigravity", "gemini-3.8-flash", "2026-11-17T05:00:00Z", requests=4,
                      input_tokens=2000000, output_tokens=0))
        a.append(fact(BOB, "antigravity", "gemini-3.8-flash", "2026-11-18T05:00:00Z", requests=1, input_tokens=1000,
                      output_tokens=0))
        # Gemini Platform usage is out of scope for the Antigravity credit ledger.
        a.append(fact(BOB, "gemini_platform", "gemini-3.8-pro", "2026-11-18T06:00:00Z", requests=1,
                      input_tokens=9000000, output_tokens=0))

    def test_ledgers_from_caps_usage(self):
        out = caps_governance.status(self.ctx())
        by = {u["email"]: u for u in out["users"]}
        self.assertEqual(out["policy"]["capModel"], "credit_budget")
        self.assertEqual(out["policy"]["period"], "weekly")
        self.assertIs(by[ALICE]["overCap"], True)
        self.assertEqual(by[ALICE]["overCapReasons"][:1], ["budget"])
        self.assertAlmostEqual(by[ALICE]["credit"]["creditWeek"], 1.0)
        self.assertAlmostEqual(by[ALICE]["credit"]["paidMonth"], 1.0)
        self.assertIs(by[BOB]["overCap"], False)
        self.assertAlmostEqual(by[BOB]["credit"]["costMonth"], 0.001)     # Gemini Platform usage not counted
        self.assertEqual(by[ALICE]["resetAt"], "2026-11-23T00:00:00Z")      # the next weekly reset
        self.assertEqual(out["plan"]["block"], [uid_for(ALICE)])
        usage_calls = [q for m, p, q in self.state.calls if p == "/v1/usage/users"]
        self.assertTrue(usage_calls and all(q.get("surface") == "antigravity" for q in usage_calls))

    def test_credit_run_blocks_until_the_restore_time_and_runs_caps(self):
        out = caps_governance.credit_run(self.ctx(), dry_run=False)
        block = self.writes("POST", "/v1/users/%s/block" % ALICE)[-1][2]
        self.assertEqual(block["until"], "2026-11-23T00:00:00Z")
        self.assertEqual(self.state.enforce_bodies[-1], {"dryRun": False})
        self.assertEqual([c["email"] for c in out["changes"] if c["action"] == "block"], [ALICE])
        entry = self.assert_actor_audit("enforce_run", calls=2)
        self.assertEqual(entry["capModel"], "credit_budget")
        # Afterwards alice is suspended (a time-limited block) and nobody is planned again.
        status = caps_governance.status(self.ctx())
        alice = next(u for u in status["users"] if u["email"] == ALICE)
        self.assertEqual(alice["state"], governance.CAPPED)
        self.assertEqual(status["plan"]["block"], [])

    def test_credit_dry_run_changes_nothing(self):
        caps_governance.credit_run(self.ctx(), dry_run=True)
        self.assertEqual(self.writes("POST", "/v1/users/"), [])
        self.assertEqual(self.state.enforce_bodies[-1], {"dryRun": True})

    def test_maintenance_tick_runs_credit_caps_in_auto_mode(self):
        from controlplane.services import maintenance
        ctx = self.ctx()
        ctx.app.caps_client = self.client
        out = {}
        with mock.patch.object(maintenance, "_system_ctx", return_value=ctx):
            maintenance._caps_credit(ctx.app, ctx.settings, "system:maintenance", "manual", out)
        self.assertEqual(out["caps_credit"]["suspended"], 1)
        self.assertIn(ALICE, self.state.blocks)

    def test_credit_terms_from_a_rule_stay_in_the_control_plane(self):
        out = caps_governance.exception_save(self.ctx(body={"email": ALICE, "type": "limit", "paidBudget": 50}))
        self.assertEqual(self.writes("PUT", "/v1/caps/users/"), [])     # nothing the Caps API can hold
        self.assertEqual(out["exception"]["paidBudget"], 50)


# ---------------------------------------------------------------------------------------------------------------
# Organization unit budgets (D4)
# ---------------------------------------------------------------------------------------------------------------

class UnitBudgetTest(CapsWriteBase):
    def seed(self):
        # alice (Company/Sales): USD 3 of a paid (non-Gemini) model this month.
        self.state.atoms.append(fact(ALICE, "antigravity", "claude-sonnet-5-5", "2026-11-17T05:00:00Z", requests=2,
                                     input_tokens=3000000, output_tokens=0))
        self.state.atoms.append(fact(BOB, "antigravity", "claude-sonnet-5-5", "2026-11-17T05:00:00Z", requests=1,
                                     input_tokens=1000, output_tokens=0))

    def save_budget(self, ctx, action, amount=1.0):
        node = {"scope": "unit", "unitId": SALES, "monthlyPaidUsd": amount, "action": action, "thresholds": [100]}
        aux_docs(ctx.app).mutate(budgets.DOC, lambda doc: doc.update(nodes=[node], version=1))

    def test_used_up_unit_budget_suspends_its_members_in_auto_mode(self):
        self.state.policy["enforcement_mode"] = "auto"
        ctx = self.ctx()
        self.save_budget(ctx, "suspend")
        out = caps_governance.status(ctx)
        alice = next(u for u in out["users"] if u["email"] == ALICE)
        self.assertIn("unit_budget", alice["overCapReasons"])
        self.assertEqual(alice["unitBudget"]["suspend"], [SALES])
        self.assertIn(uid_for(ALICE), out["plan"]["block"])
        self.assertNotIn(uid_for(BOB), out["plan"]["block"])            # Unassigned: no budget
        units = {u["unitId"]: u for u in out["budgets"]["units"]}
        self.assertTrue(units[SALES]["usedUp"])                          # rolled up from the Caps chargeback

    def test_review_action_sends_members_to_the_review_queue(self):
        self.state.policy["enforcement_mode"] = "auto"
        ctx = self.ctx()
        self.save_budget(ctx, "review")
        out = caps_governance.status(ctx)
        alice = next(u for u in out["users"] if u["email"] == ALICE)
        self.assertTrue(alice["forceReview"])
        self.assertEqual([r["email"] for r in out["reviewQueue"]], [ALICE])
        review_ctx = self.ctx(body={"decision": "suspend", "uids": [uid_for(ALICE)]})
        review_ctx.app = ctx.app            # the same budgets document
        out = caps_governance.review(review_ctx)
        self.assertEqual(out["results"][0]["status"], "applied")
        self.assertIn(ALICE, self.state.blocks)


# ---------------------------------------------------------------------------------------------------------------
# Policy sync, settings page, enforcement status, audit log
# ---------------------------------------------------------------------------------------------------------------

class PolicySyncTest(CapsWriteBase):
    def test_settings_save_sends_only_the_changed_fields_before_saving(self):
        ctx = self.ctx(body={"section": "governance", "values": {"token_cap": 2000, "enforcement_mode": "auto"}})
        out = system.settings_post(ctx)
        put = self.writes("PUT", "/v1/caps/policy")[-1][2]
        self.assertEqual(put, {"enforcement_mode": "auto", "token_cap": 2000})
        self.assertEqual(ctx.app.settings.snapshot()[0]["governance"]["antigravity"]["token_cap"], 2000)
        self.assert_actor_audit("caps_policy_sync")
        self.assertEqual(self.state.enforce_bodies[-1], {"dryRun": False})    # auto mode applies at once
        self.assertTrue(out["enforcement"]["started"])

    def test_surface_flags_map_to_caps_services(self):
        ctx = self.ctx(body={"section": "governance", "values": {"deny_ge_app": True}})
        system.settings_post(ctx)
        put = self.writes("PUT", "/v1/caps/policy")[-1][2]
        self.assertEqual(put["default_block_services"], ["antigravity", "gemini_enterprise"])
        self.assertEqual(put["metered_surfaces"], ["antigravity", "gemini_enterprise"])

    def test_caps_failure_leaves_the_settings_unchanged(self):
        self.state.fail(503, times=1, path_prefix="/v1/caps/policy")
        ctx = self.ctx(body={"section": "governance", "values": {"token_cap": 7}})
        with self.assertRaises(ApiError) as err:
            system.settings_post(ctx)
        self.assertEqual(err.exception.status, 503)
        self.assertNotEqual(ctx.app.settings.snapshot()[0]["governance"]["antigravity"]["token_cap"], 7)

    def test_allow_swap_is_refused(self):
        ctx = self.ctx(body={"section": "governance", "values": {"enforcement_backend": "iam_allow_swap"}})
        with self.assertRaises(ApiError) as err:
            system.settings_post(ctx)
        self.assertEqual(err.exception.code, "bad_request")
        self.assertEqual(self.state.writes, [])

    def test_non_policy_keys_do_not_call_caps(self):
        system.settings_post(self.ctx(body={"section": "governance", "values": {"max_log_entries": 5000}}))
        self.assertEqual(self.writes("PUT", "/v1/caps/policy"), [])

    def test_reset_returns_caps_fields_to_the_defaults(self):
        ctx = self.ctx(body={"section": "governance", "keys": ["token_cap"]})
        system.settings_reset(ctx)
        put = self.writes("PUT", "/v1/caps/policy")[-1][2]
        self.assertEqual(set(put), {"token_cap"})

    def test_policy_body_parity_defaults(self):
        body = caps_governance.policy_body(self.settings(currency="usd")["governance"]["antigravity"], "UTC")
        self.assertEqual(body["metered_surfaces"], ["antigravity"])
        self.assertEqual(body["currency"], "USD")
        credit = caps_governance.policy_body(self.settings(cap_model="credit_budget")["governance"]["antigravity"])
        self.assertEqual((credit["period"], credit["cost_cap"]), ("weekly", 0.0))

    def test_bootstrap_flag(self):
        ctx = self.ctx()
        self.assertTrue(system._caps_mode(ctx))
        self.assertFalse(system._caps_mode(self.ctx(caps=False)))


class EnforcementAndAuditTest(CapsWriteBase):
    def test_enforcement_status_and_viewer_redaction(self):
        ctx = self.ctx()
        st = ctx.app.settings

        def record(state):
            state["deny"] = {"attachments": ["cloudresourcemanager.googleapis.com/projects/demo-project"],
                             "policyId": "ai-control-plane-caps"}
        st.mutate_governance(record, "admin@example.com")
        urls = []
        ctx.rest = lambda method, url, **kw: urls.append(url) or {"name": "policies/x/denypolicies/ai-control-plane-caps"}
        out = caps_governance.enforcement_status(ctx)
        self.assertEqual(out["backend"], "iam_deny")
        self.assertIsNone(out["deny"])
        self.assertEqual(out["leftover"]["policyId"], "ai-control-plane-caps")
        self.assertEqual(out["leftover"]["found"], ["cloudresourcemanager.googleapis.com/projects/demo-project"])
        self.assertEqual(urls, ["https://iam.googleapis.com/v2/policies/cloudresourcemanager.googleapis.com%2Fprojects"
                                "%2Fdemo-project/denypolicies/ai-control-plane-caps"])
        self.assertFalse(out["spendCaps"]["enabled"])      # follows governance.antigravity.spend_caps (off)
        viewer = caps_governance.enforcement_viewer_view(out)
        self.assertEqual(set(viewer["spendCaps"]), {"enabled", "accountConfigured", "error", "adminOnly"})

    def _record_leftover(self, ctx):
        def record(state):
            state["deny"] = {"attachments": ["cloudresourcemanager.googleapis.com/projects/demo-project",
                                             "cloudresourcemanager.googleapis.com/projects/other-project"],
                             "policyId": "ai-control-plane-caps"}
        ctx.app.settings.mutate_governance(record, "admin@example.com")

    def test_leftover_deny_policy_not_found_everywhere_is_cleared(self):
        from controlplane.gcp import GcpError
        ctx = self.ctx()
        self._record_leftover(ctx)

        def missing(method, url, **kw):
            raise GcpError("not_found", status=404)
        ctx.rest = missing
        out = caps_governance.enforcement_status(ctx)
        self.assertIsNone(out["leftover"])
        self.assertNotIn("partial_data", {w["code"] for w in ctx.warnings})
        self.assertIsNone(governance.governance_state(ctx).get("deny"))   # the record is gone

    def test_leftover_deny_policy_that_cannot_be_read_stays_unverified(self):
        from controlplane.gcp import GcpError
        ctx = self.ctx()
        self._record_leftover(ctx)

        def denied(method, url, **kw):
            raise GcpError("denied", status=403)
        ctx.rest = denied
        out = caps_governance.enforcement_status(ctx)
        self.assertEqual(out["leftover"]["found"], [])
        self.assertEqual(len(out["leftover"]["unverified"]), 2)
        self.assertIn("could not be checked", " ".join(w["message"] for w in ctx.warnings))
        self.assertIsNotNone(governance.governance_state(ctx).get("deny"))   # kept until verified

    def test_audit_log_merges_both_trails(self):
        caps_governance.exception_save(self.ctx(body={"email": BOB, "type": "allow"}))
        out = caps_governance.audit_log(self.ctx(params={"limit": "10"}))
        tools = {i["tool"] for i in out["items"]}
        self.assertEqual(tools, {"control-plane", "caps-api"})
        own = next(i for i in out["items"] if i["tool"] == "control-plane")
        self.assertEqual(own["actor"], "admin@example.com")
        caps_rows = [i for i in out["items"] if i["tool"] == "caps-api"]
        self.assertTrue(all(i["actor"] == "key:acp-bff" for i in caps_rows))


# ---------------------------------------------------------------------------------------------------------------
# Budgets, spend caps and the users access action
# ---------------------------------------------------------------------------------------------------------------

class BudgetsTest(CapsWriteBase):
    GOVERNANCE = {"spend_caps": True}

    def nodes(self):
        return [{"scope": "project", "project": "demo-project", "monthlyPaidUsd": 25, "action": "hard_cap"},
                {"scope": "unit", "unitId": SALES, "monthlyPaidUsd": 10, "action": "review"}]

    def test_save_syncs_project_caps_and_keeps_units_local(self):
        ctx = self.ctx(body={"nodes": self.nodes()})
        with mock.patch.object(governance, "write_audit", wraps=governance.write_audit):
            out = caps_budgets.save_budgets(ctx)
        put = self.writes("PUT", "/v1/caps/projects/")[-1]
        self.assertEqual(put[1], "/v1/caps/projects/demo-project")
        self.assertEqual(put[2], {"monthly_usd": 25.0, "action": "hard_cap", "apply": False, "dryRun": False})
        self.assertEqual(out["capsSync"], {"put": 1, "deleted": 0, "unchanged": 0, "kept": [], "localOnly": []})
        self.assertEqual(len(budgets.load(ctx).nodes), 2)
        self.assert_actor_audit("caps_project_caps_sync")
        # idempotent
        caps_budgets.save_budgets(self.ctx(body={"nodes": self.nodes()}, settings=ctx.settings))
        ctx2 = self.ctx(body={"nodes": self.nodes()})
        ctx2.app = ctx.app
        out = caps_budgets.save_budgets(ctx2)
        self.assertEqual(out["capsSync"]["unchanged"], 1)
        # removing the project budget deletes the Caps project cap
        ctx3 = self.ctx(body={"nodes": self.nodes()[1:]})
        ctx3.app = ctx.app
        caps_budgets.save_budgets(ctx3)
        self.assertEqual(self.writes("DELETE")[-1][1], "/v1/caps/projects/demo-project")

    def test_save_fails_closed(self):
        self.state.fail(503, times=1, path_prefix="/v1/caps/projects/")
        ctx = self.ctx(body={"nodes": self.nodes()})
        with self.assertRaises(ApiError) as err:
            caps_budgets.save_budgets(ctx)
        self.assertEqual(err.exception.status, 503)
        self.assertEqual(budgets.load(ctx).nodes, [])

    def test_get_budgets_keeps_the_local_shape_and_compares(self):
        ctx = self.ctx(body={"nodes": self.nodes()})
        caps_budgets.save_budgets(ctx)
        self.state.project_caps["demo-project"]["monthly_usd"] = 99
        self.client.invalidate()
        ctx.warnings.clear()
        out = caps_budgets.get_budgets(ctx)
        for key in ("version", "nodes", "month", "currency", "status", "actions", "defaultThresholds", "spendCaps"):
            self.assertIn(key, out)
        self.assertEqual(out["capsProjects"]["differ"], ["demo-project"])
        self.assertTrue(any(w["code"] == "partial_data" for w in ctx.warnings))
        text = " ".join(str(w.get("message") or "") for w in ctx.warnings)
        self.assertIn("1 project budget(s) differ from the Caps API project caps and 0 project cap(s) exist only in "
                      "the Caps API. Saving the budgets syncs the differing ones; manage the caps that exist only in "
                      "the Caps API there, or add a matching project budget here.", text)
        self.assertNotIn("Save the budgets to sync them", text)

    def test_spend_caps_get_apply_lift(self):
        ctx = self.ctx(body={"nodes": self.nodes()})
        caps_budgets.save_budgets(ctx)
        status = caps_budgets.get_spend_caps(ctx)
        for key in ("enabled", "accountConfigured", "error", "currency", "caps", "desired", "plan"):
            self.assertIn(key, status)
        self.assertEqual(status["desired"], {"demo-project": 25.0})
        ctx.body = {"dryRun": False}
        out = caps_budgets.apply_spend_caps(ctx)
        last = self.writes("PUT", "/v1/caps/projects/")[-1][2]
        self.assertEqual((last["apply"], last["dryRun"]), (True, False))
        self.assertEqual(out["results"][0]["status"], "configured")
        ctx.body = {"project": "demo-project"}
        self.assertEqual(caps_budgets.lift_spend_cap(ctx)["status"], "lifted")
        ctx.body = {"project": "other-project"}
        self.assertEqual(caps_budgets.lift_spend_cap(ctx)["status"], "not_found")
        self.assert_actor_audit("spend_cap_lift")

    def test_notify_and_review_budgets_never_create_a_caps_hard_cap(self):
        nodes = [{"scope": "project", "project": "demo-project", "monthlyPaidUsd": 25, "action": "notify"},
                 {"scope": "unit", "unitId": SALES, "monthlyPaidUsd": 10, "action": "review"},
                 {"scope": "unit", "unitId": COMPANY, "monthlyPaidUsd": 10, "action": "suspend"}]
        out = caps_budgets.save_budgets(self.ctx(body={"nodes": nodes}))
        puts = self.writes("PUT", "/v1/caps/projects/")
        self.assertEqual([(p, b["action"]) for _, p, b in puts], [("/v1/caps/projects/demo-project", "notify")])
        self.assertFalse(any(b.get("action", "hard_cap") == "hard_cap" for _, _, b in puts))
        self.assertEqual(self.state.project_caps["demo-project"]["action"], "notify")
        self.assertEqual(out["capsSync"]["localOnly"], [])

    def test_hard_cap_budget_without_spend_caps_stays_local(self):
        ctx = self.ctx(body={"nodes": self.nodes()}, settings=self.settings(spend_caps=False))
        out = caps_budgets.save_budgets(ctx)
        self.assertEqual(self.writes("PUT", "/v1/caps/projects/"), [])        # zero Caps calls for it
        self.assertEqual(out["capsSync"]["localOnly"], ["demo-project"])
        self.assertEqual(len(budgets.load(ctx).nodes), 2)                      # still saved for alerts
        ctx.body = {"dryRun": False}
        with self.assertRaises(ApiError) as err:
            caps_budgets.apply_spend_caps(ctx)
        self.assertEqual(err.exception.code, "not_configured")
        self.assertEqual(self.writes("PUT", "/v1/caps/projects/"), [])

    def test_turning_spend_caps_off_removes_the_caps_hard_cap(self):
        ctx = self.ctx(body={"nodes": self.nodes()})
        caps_budgets.save_budgets(ctx)
        self.assertEqual(self.state.project_caps["demo-project"]["action"], "hard_cap")
        off = self.ctx(body={"nodes": self.nodes()}, settings=self.settings(spend_caps=False))
        off.app = ctx.app
        caps_budgets.save_budgets(off)
        self.assertNotIn("demo-project", self.state.project_caps)
        self.assertEqual(self.writes("DELETE")[-1][1], "/v1/caps/projects/demo-project")

    # Money-critical (live E2E 2026-12-03): a budgets save must never delete a Caps project cap it did not write.
    def _caps_cap(self, project, amount, action="hard_cap"):
        self.state.project_caps[project] = {"project_id": project, "monthly_usd": amount, "amount": amount,
                                            "currency": "USD", "action": action, "services": None, "exceptions": None}
        self.client.invalidate()

    def _save(self, nodes, app=None, settings=None):
        ctx = self.ctx(body={"nodes": nodes}, settings=settings) if settings else self.ctx(body={"nodes": nodes})
        if app is not None:
            ctx.app = app
        return ctx, caps_budgets.save_budgets(ctx)

    def test_removing_a_local_only_budget_never_deletes_a_caps_created_cap(self):
        # hard_cap budget with spend caps off stays local; meanwhile someone creates a Caps project cap directly
        ctx, _ = self._save(self.nodes(), settings=self.settings(spend_caps=False))
        self._caps_cap("demo-project", 40)
        _, out = self._save(self.nodes()[1:], app=ctx.app)
        self.assertEqual(self.writes("DELETE"), [])
        self.assertIn("demo-project", self.state.project_caps)
        self.assertEqual(out["capsSync"]["kept"], ["demo-project"])

    def test_cap_changed_in_caps_after_the_budget_wrote_it_is_kept(self):
        ctx, _ = self._save(self.nodes())
        self._caps_cap("demo-project", 99)          # changed in the Caps API afterwards
        ctx2, out = self._save(self.nodes()[1:], app=ctx.app)
        self.assertEqual(self.writes("DELETE"), [])
        self.assertEqual(self.state.project_caps["demo-project"]["monthly_usd"], 99)
        self.assertEqual(out["capsSync"]["kept"], ["demo-project"])
        self.assertTrue(any(w["code"] == "caps_kept" for w in ctx2.warnings))

    def test_matching_cap_created_in_caps_before_the_budget_is_not_adopted(self):
        self._caps_cap("demo-project", 25)          # identical cap already existed: budgets wrote nothing
        ctx, out = self._save(self.nodes())
        self.assertEqual(out["capsSync"]["unchanged"], 1)
        self.assertEqual(self.writes("PUT", "/v1/caps/projects/"), [])
        _, out = self._save(self.nodes()[1:], app=ctx.app)
        self.assertEqual(self.writes("DELETE"), [])
        self.assertIn("demo-project", self.state.project_caps)

    def test_cap_written_by_budgets_and_unchanged_is_deleted(self):
        ctx, _ = self._save(self.nodes())
        _, again = self._save(self.nodes(), app=ctx.app)   # unchanged save keeps ownership
        self.assertEqual(again["capsSync"]["unchanged"], 1)
        _, out = self._save(self.nodes()[1:], app=ctx.app)
        self.assertEqual(out["capsSync"]["deleted"], 1)
        self.assertNotIn("demo-project", self.state.project_caps)

    def test_legacy_document_without_record_falls_back_to_previous_node_value(self):
        from controlplane.settings_store import aux_docs
        ctx, _ = self._save(self.nodes())

        def drop_record(doc):
            doc.pop("capsWritten", None)
            return True
        aux_docs(ctx.app).mutate(budgets.DOC, drop_record)
        self.assertIsNone(budgets.load(ctx).caps_written)
        _, out = self._save(self.nodes()[1:], app=ctx.app)   # Caps value 25 == previous node 25 -> deleted
        self.assertEqual(out["capsSync"]["deleted"], 1)

    def test_every_project_cap_put_sends_its_action(self):
        caps_budgets.save_budgets(self.ctx(body={"nodes": self.nodes()}))
        for _, _, body in self.writes("PUT", "/v1/caps/projects/"):
            self.assertIn(body.get("action"), ("hard_cap", "notify"))

    def test_spend_caps_apply_defaults_to_dry_run(self):
        ctx = self.ctx(body={"nodes": self.nodes()})
        caps_budgets.save_budgets(ctx)
        ctx.body = {}
        out = caps_budgets.apply_spend_caps(ctx)
        self.assertTrue(out["dryRun"])
        self.assertTrue(self.writes("PUT", "/v1/caps/projects/")[-1][2]["dryRun"])


class AccessActionTest(CapsWriteBase):
    def test_block_all_and_unblock_all(self):
        ctx = self.ctx(body={"email": ALICE, "action": "block_all"})
        out = users.access_action(ctx)
        body = self.writes("POST", "/v1/users/%s/block" % ALICE)[-1][2]
        self.assertEqual(body["services"], ["antigravity", "gemini_platform", "gemini_enterprise"])
        self.assertTrue(out["aiBlocked"])
        self.assertTrue(ctx.app.settings.is_blocked(ALICE))      # dashboard sign-in blocked too
        self.assert_actor_audit("block_all")
        ctx2 = self.ctx(body={"email": ALICE, "action": "unblock_all"})
        ctx2.app = ctx.app
        users.access_action(ctx2)
        self.assertNotIn(ALICE, self.state.blocks)
        self.assertFalse(ctx.app.settings.is_blocked(ALICE))

    def test_refuses_self_and_admins(self):
        with self.assertRaises(ApiError):
            users.access_action(self.ctx(body={"email": "admin@example.com", "action": "block_all"}))
        self.assertEqual(self.state.writes, [])


# ---------------------------------------------------------------------------------------------------------------
# Chargeback from the Caps API (S7)
# ---------------------------------------------------------------------------------------------------------------

class ChargebackTest(CapsWriteBase):
    def seed(self):
        a = self.state.atoms
        a.append(fact(ALICE, "antigravity", "gemini-3.8-flash", "2026-11-03T05:00:00Z", requests=2,
                      input_tokens=12000000, output_tokens=0))      # USD 12 Gemini: USD 10 credit
        a.append(fact(ALICE, "antigravity", "claude-sonnet-5-5", "2026-11-04T05:00:00Z", requests=1,
                      input_tokens=2000000, output_tokens=0))       # USD 2 paid
        for i in range(7):
            a.append(fact("user%d@example.com" % i, "antigravity", "gemini-3.8-flash", "2026-11-05T05:00:00Z",
                          requests=1, input_tokens=1000, output_tokens=0))

    def test_caps_billing_drives_the_chargeback_with_pages(self):
        self.state.page_size = 3
        ctx = self.ctx(params={"month": "2026-11"})
        model = chargeback.build(ctx, "2026-11")
        pages = [q for m, p, q in self.state.calls if p == "/v1/billing/users"]
        self.assertGreaterEqual(len(pages), 3)
        self.assertTrue(all(int(q["limit"]) <= 500 for q in pages))
        alice = next(u for u in model["users"] if u["person"] == ALICE)
        # Chargeback follows Regular quota billing (no regular quota traffic here): no credit is deducted.
        self.assertEqual((alice["cost"], alice["credit"], alice["chargeable"]), (14.0, 0.0, 14.0))
        self.assertEqual(alice["unitId"], SALES)
        self.assertEqual(model["summary"]["costBasis"], "list_price")
        self.assertEqual(model["summary"]["usageSource"], "caps_api")
        self.assertEqual(len(model["users"]), 8)

    def test_other_surfaces_are_taken_out(self):
        self.state.atoms.append(fact(BOB, "gemini_platform", "gemini-3.8-pro", "2026-11-06T05:00:00Z", requests=1,
                                     input_tokens=5000000, output_tokens=0, project="other-proj"))
        self.state.atoms.append(fact(BOB, "antigravity", "claude-sonnet-5-5", "2026-11-06T05:00:00Z", requests=1,
                                     input_tokens=1000000, output_tokens=0, project="demo-project"))
        # 1. Caps API v1.5.0 scopes ?surface=antigravity server-side cleanly (no other-proj pollution, no warning).
        ctx = self.ctx()
        model = chargeback.build(ctx, "2026-11")
        bob = next(u for u in model["users"] if u["person"] == BOB)
        self.assertEqual(bob["cost"], 1.0)
        self.assertNotIn("other-proj", {p["project"] for p in model["summary"]["projects"]})

        # 2. Legacy Caps API v1.4.12 (ignores ?surface=): ACP filters client-side, drops other-proj, and warns.
        self.state.legacy_v1412 = True
        self.client.invalidate()
        ctx_legacy = self.ctx()
        model_legacy = chargeback.build(ctx_legacy, "2026-11")
        bob_legacy = next(u for u in model_legacy["users"] if u["person"] == BOB)
        self.assertEqual(bob_legacy["cost"], 1.0)
        self.assertNotIn("other-proj", {p["project"] for p in model_legacy["summary"]["projects"]})
        self.assertTrue(any(w["code"] == "scope_filtered" for w in ctx_legacy.warnings))

    def test_governance_billing_report_uses_the_caps_ledger_in_the_local_shape(self):
        from controlplane.services import caps_chargeback
        route = app_module.ROUTER.routes[("GET", "/api/v1/governance/antigravity/billing-report")][0]
        self.assertIs(route.caps, caps_chargeback.governance_billing_report)
        ctx = self.ctx(params={"month": "2026-11"})
        out = route(ctx)
        for key in ("month", "start", "end", "complete", "timezone", "currency", "pricing", "capModel",
                    "creditPerUserMonthUsd", "creditPerUser", "creditPerWeek", "usageSource", "users", "totals"):
            self.assertIn(key, out)
        self.assertEqual(out["month"], "2026-11")
        for key in ("cost", "chargeable", "credit", "gemini", "other", "requests", "tokens"):
            self.assertIn(key, out["totals"])
        alice = next(u for u in out["users"] if u["email"] == ALICE)
        for key in ("uid", "email", "requests", "tokens", "promptTokens", "cachedTokens", "outputTokens", "cost",
                    "credit", "chargeable", "costPartial", "gemini", "other", "budget", "byModel", "byProject"):
            self.assertIn(key, alice)
        self.assertEqual(alice["uid"], uid_for(ALICE))
        self.assertEqual((alice["cost"], alice["credit"], alice["chargeable"]), (14.0, 10.0, 4.0))
        self.assertEqual((alice["gemini"], alice["other"]), (12.0, 2.0))
        for m in alice["byModel"]:
            for key in ("model", "cost", "tokens", "requests", "costShare", "promptTokens", "cachedTokens",
                        "outputTokens", "costPartial", "credit"):
                self.assertIn(key, m)
        # the same ledger as the chargeback pages (which charge the cost under the quota basis, without credit)
        model = chargeback.build(self.ctx(), "2026-11")
        cb_alice = next(u for u in model["users"] if u["person"] == ALICE)
        self.assertEqual(cb_alice["chargeable"], alice["cost"])
        self.assertTrue(all(q.get("month") == "2026-11" for m, p, q in self.state.calls if p == "/v1/billing/users"))

    def test_governance_billing_report_other_and_credit_per_user(self):
        # Live E2E 2026-12-03: Caps rounds the person cost to cents (60.56) while model costs are not (60.557913);
        # "other" showed 0.002087 for a Gemini-only user, and creditPerUser was null although Caps applied $10.
        from controlplane.services import caps_chargeback
        report = {"month": "2026-12", "complete": False, "currency": "USD", "users": [
            {"email": "alice@example.com", "cost": 60.56, "credit": 10.0, "chargeable": 50.56,
             "byModel": [{"model": "gemini-4-argon", "cost": 59.911671}, {"model": "gemini-3.1-pro", "cost": 0.646242}]},
            {"email": "admin@example.com", "cost": 0.37, "credit": 0.37, "chargeable": 0.0,
             "byModel": [{"model": "gemini-4-hydrogen", "cost": 0.372665}]},
            {"email": "carol@example.com", "cost": 5.0, "credit": 1.0, "chargeable": 4.0,
             "byModel": [{"model": "claude-opus-5", "cost": 4.0}, {"model": "gemini-4-neon", "cost": 1.0}]}],
            "totals": {"cost": 65.93, "chargeable": 54.56, "requests": 0, "tokens": 0}}
        with mock.patch.object(caps_chargeback, "billing_report", return_value=report):
            out = caps_chargeback.governance_billing_report(self.ctx(params={"month": "2026-11"}))
        by = {u["email"]: u for u in out["users"]}
        self.assertEqual((by["alice@example.com"]["gemini"], by["alice@example.com"]["other"]), (60.56, 0.0))
        self.assertEqual((by["admin@example.com"]["gemini"], by["admin@example.com"]["other"]), (0.37, 0.0))
        self.assertEqual((by["carol@example.com"]["gemini"], by["carol@example.com"]["other"]), (1.0, 4.0))
        self.assertAlmostEqual(out["totals"]["gemini"] + out["totals"]["other"], 65.93, places=6)
        # the test workspace sets credit_per_user_month 10; without it the Caps ledger cap (alice) is used
        self.assertEqual((out["creditPerUser"], out["creditPerUserSource"]), (10.0, "settings"))
        self.assertEqual(caps_chargeback.caps_credit_per_user({}, out["users"]), (10.0, "caps_observed"))

    def test_caps_credit_per_user_sources(self):
        from controlplane.services import caps_chargeback as cc
        self.assertEqual(cc.caps_credit_per_user({"credit_per_user_month": 15}, []), (15.0, "settings"))
        ag = {"credit_per_user_month": 0, "credit_source": "license",
              "credit_by_tier": ["SUBSCRIPTION_TIER_ENTERPRISE=10", "SUBSCRIPTION_TIER_CONSUMPTION_ONLY=0"]}
        self.assertEqual(cc.caps_credit_per_user(ag, []), (10.0, "license_tier"))
        ag["credit_by_tier"].append("SUBSCRIPTION_TIER_SEARCH_AND_ASSISTANT=15")
        self.assertEqual(cc.caps_credit_per_user(ag, []), (None, None))   # tiers differ: unknown per person
        users = [{"credit": 10.0, "gemini": 60.0}, {"credit": 2.0, "gemini": 2.0}]
        self.assertEqual(cc.caps_credit_per_user(ag, users), (10.0, "caps_observed"))

    def test_governance_billing_report_project_filter(self):
        from controlplane.services import caps_chargeback
        caps_chargeback.governance_billing_report(self.ctx(params={"month": "2026-11", "project": "demo-project"}))
        q = [q for m, p, q in self.state.calls if p == "/v1/billing/users"][-1]
        self.assertEqual(q.get("project"), "demo-project")

    def test_local_credit_ledger_is_not_stacked(self):
        ctx = self.ctx(settings=self.settings(cap_model="credit_budget", credit_per_user_month=99))
        model = chargeback.build(ctx, "2026-11")
        alice = next(u for u in model["users"] if u["person"] == ALICE)
        # Neither the control plane's 99 nor the Caps credit: chargeback follows the quota basis only.
        self.assertEqual((alice["credit"], alice["chargeable"]), (0.0, 14.0))

    def test_non_antigravity_only_users_are_dropped_from_chargeback(self):
        from controlplane.services import caps_chargeback
        other_user = "vertexonly@example.com"
        self.state.atoms.append(fact(other_user, "gemini_platform", "gemini-3.8-pro", "2026-11-06T05:00:00Z",
                                     requests=5, input_tokens=500000, output_tokens=10000))
        # 1. Caps API v1.5.0 scopes ?surface=antigravity server-side.
        ctx = self.ctx(params={"month": "2026-11"})
        report = caps_chargeback.governance_billing_report(ctx)
        emails = {u["email"] for u in report["users"]}
        self.assertIn(ALICE, emails)
        self.assertNotIn(other_user, emails)

        # 2. Legacy Caps API v1.4.12 (ignores ?surface=): ACP drops non-Antigravity user and warns scope_filtered.
        self.state.legacy_v1412 = True
        self.client.invalidate()
        ctx_legacy = self.ctx(params={"month": "2026-11"})
        report_legacy = caps_chargeback.governance_billing_report(ctx_legacy)
        emails_legacy = {u["email"] for u in report_legacy["users"]}
        self.assertIn(ALICE, emails_legacy)
        self.assertNotIn(other_user, emails_legacy)
        self.assertTrue(any(w["code"] == "scope_filtered" for w in ctx_legacy.warnings))

    def test_requests_only_non_antigravity_rows_are_dropped(self):
        from controlplane.services import caps_chargeback
        ge_only = "geonly@example.com"
        orig = self.client.get_all

        def fake_get_all(path, params=None, **kw):
            reply = orig(path, params, **kw)
            if path == "/v1/billing/users":
                data = dict(reply.data)
                data["data"] = list(data.get("data") or []) + [{
                    "email": ge_only, "requests": 6, "input_tokens": 0, "output_tokens": 0,
                    "cached_tokens": 0, "total_tokens": 0, "cost": 0.0, "credit_applied": 0.0,
                    "chargeable": 0.0, "cost_partial": False, "by_model": [], "projects": [],
                }]
                reply = type(reply)(data=data, stale=reply.stale, age_seconds=reply.age_seconds)
            return reply

        ctx = self.ctx(params={"month": "2026-11"})
        with mock.patch.object(self.client, "get_all", side_effect=fake_get_all):
            report = caps_chargeback.governance_billing_report(ctx)
        emails = {u["email"] for u in report["users"]}
        self.assertIn(ALICE, emails)
        self.assertNotIn(ge_only, emails)
        self.assertTrue(any(w["code"] == "scope_filtered" for w in ctx.warnings))


class CapsGovernanceTelemetryAndHistoryTest(CapsWriteBase):
    """Status lastRun, 30-day telemetry lookback across period resets, and historical Antigravity usage lookup."""

    def test_status_populates_last_run_and_scheduler_run_from_caps_audit(self):
        self.state.audit.extend([
            {"id": "aud_1", "timestamp": "2026-11-28T05:00:05Z", "action": "caps.enforce",
             "actor": "enforcement-job", "auth_type": "job", "target": "global",
             "details": {"at": "2026-11-28T05:00:01Z", "trigger": "scheduler", "mode": "apply",
                         "result": "success", "suspended": 1, "blocked": 0, "restored": 2, "review": 0}},
            {"id": "aud_2", "timestamp": "2026-11-28T05:10:05Z", "action": "user.rule_updated",
             "actor": "key:acp-bff", "auth_type": "api_key", "target": ALICE, "details": {}},
        ])
        payload, _ = caps_governance.compute_status(
            self.ctx(), now=dt.datetime(2026, 11, 28, 6, 0, tzinfo=dt.timezone.utc))
        last = payload["enforcement"]["lastRun"]
        sched = payload["enforcement"]["scheduler"]["lastRun"]
        self.assertIsNotNone(last)
        self.assertEqual(last["at"], "2026-11-28T05:00:01Z")
        self.assertEqual(last["result"], "success")
        self.assertEqual(last["trigger"], "scheduler")
        self.assertEqual((last["blocked"], last["restored"], last["disallowed"]), (1, 2, 0))
        self.assertEqual(sched, last)

    def test_status_detects_recent_telemetry_when_new_month_window_is_empty(self):
        # Period rolled over to Dec 1: current window has 0 logs, but Nov 28 has Antigravity logs within 30 days.
        self.state.window = ("2026-12-01T00:00:00Z", "2027-01-01T00:00:00Z")
        self.state.atoms = [
            fact(ALICE, "antigravity", "gemini-3.8-flash", "2026-11-28T03:00:00Z",
                 requests=12, input_tokens=50000, output_tokens=5000),
        ]
        payload, _ = caps_governance.compute_status(
            self.ctx(), now=dt.datetime(2026, 12, 1, 10, 0, tzinfo=dt.timezone.utc))
        self.assertEqual(payload["users"], [])
        prereq = payload["prerequisites"]
        self.assertTrue(prereq["telemetryDetected"])
        self.assertEqual(prereq["recentRequests"], 12)
        self.assertEqual(prereq["recentUsers"], 1)
        self.assertEqual(prereq["lastActivityAt"], "2026-11-28T03:00:00Z")
        self.assertEqual(prereq["inferenceLog"], caps_governance.DEFAULT_INFERENCE_LOG)

    def test_status_reports_telemetry_false_when_no_logs_in_30_days(self):
        self.state.window = ("2026-12-01T00:00:00Z", "2027-01-01T00:00:00Z")
        self.state.atoms = []
        payload, _ = caps_governance.compute_status(
            self.ctx(), now=dt.datetime(2026, 12, 1, 10, 0, tzinfo=dt.timezone.utc))
        prereq = payload["prerequisites"]
        self.assertIs(prereq["telemetryDetected"], False)
        self.assertEqual(prereq["recentRequests"], 0)
        self.assertIsNone(prereq["lastActivityAt"])

    def test_historical_usage_reads_past_month_and_filters_to_antigravity(self):
        self.state.atoms = [
            fact(ALICE, "antigravity", "gemini-3.8-flash", "2026-11-20T05:00:00Z",
                 requests=10, input_tokens=100000, output_tokens=20000, project="demo-project"),
            fact(BOB, "gemini_platform", "gemini-3.8-pro", "2026-11-20T05:00:00Z",
                 requests=50, input_tokens=200000, output_tokens=40000, project="demo-project"),
        ]
        now = dt.datetime(2026, 12, 1, 10, 0, tzinfo=dt.timezone.utc)
        with mock.patch.object(governance, "utcnow", return_value=now):
            out = caps_governance.historical_usage(self.ctx(params={"month": "2026-11"}))
        self.assertEqual(out["period"], "2026-11")
        self.assertEqual((out["start"], out["end"]), ("2026-11-01", "2026-11-30"))
        self.assertEqual(out["totals"]["users"], 1)
        self.assertEqual(out["totals"]["requests"], 10)
        self.assertEqual(len(out["users"]), 1)
        self.assertEqual(out["users"][0]["email"], ALICE)
        self.assertEqual(out["users"][0]["uid"], uid_for(ALICE))
        self.assertEqual(out["users"][0]["lastActive"], "2026-11-20T05:00:00Z")

    def test_historical_usage_validates_inputs(self):
        now = dt.datetime(2026, 12, 1, 10, 0, tzinfo=dt.timezone.utc)
        with mock.patch.object(governance, "utcnow", return_value=now):
            for bad in ({"month": "2026-13"}, {"month": "2027-01"}, {"month": "2020-01"},
                        {"days": "0"}, {"days": "999"}, {"days": "abc"},
                        {"start": "2026-11-10"}, {"start": "2026-11-10", "end": "2026-11-01"},
                        {"start": "2026-11-01", "end": "2026-12-05"},
                        {"start": "2025-01-01", "end": "2026-11-01"}):
                with self.assertRaises(ApiError) as cm:
                    caps_governance.historical_usage(self.ctx(params=bad))
                self.assertEqual(cm.exception.code, "bad_request", bad)

    def test_policy_update_custom_period_always_includes_cycle_fields(self):
        ag = {"period": "custom", "window": "calendar", "cycle_days": 14, "cycle_start": "2026-11-01"}
        # Switching only 'period' to 'custom' must also send cycle_days and cycle_start.
        body = caps_governance.policy_update(ag, ["period"], "UTC")
        self.assertEqual(body["period"], "custom")
        self.assertEqual(body["cycle_days"], 14)
        self.assertEqual(body["cycle_start"], "2026-11-01")
        # Updating only 'cycle_days' while period is 'custom' also keeps period and cycle_start coherent.
        body2 = caps_governance.policy_update(ag, ["cycle_days"], "UTC")
        self.assertEqual(body2["period"], "custom")
        self.assertEqual(body2["cycle_days"], 14)
        self.assertEqual(body2["cycle_start"], "2026-11-01")

    def test_suspended_restore_at_clamped_in_status_and_single_user_iam(self):
        # Policy window ends Dec 1, but stale suspension record has restore_at Dec 31.
        self.state.window = ("2026-11-01T00:00:00Z", "2026-12-01T00:00:00Z")
        self.state.suspensions[ALICE] = {"restore_at": "2026-12-31T00:00:00Z", "reasons": ["tokens"]}
        payload, _ = caps_governance.compute_status(
            self.ctx(), now=dt.datetime(2026, 11, 20, 12, 0, tzinfo=dt.timezone.utc))
        u = next(row for row in payload["users"] if row["email"] == ALICE)
        self.assertEqual(u["suspension"]["until"], "2026-12-01T00:00:00Z")
        self.assertEqual(u["restoreAt"], "2026-12-01T00:00:00Z")

        # User drawer single_user_iam must clamp both suspension.until and restoreAt identically.
        single = caps_governance.single_user_iam(self.ctx(), ALICE, fresh=True)
        self.assertIsNotNone(single)
        self.assertEqual(single["iamState"]["suspension"]["until"], "2026-12-01T00:00:00Z")
        self.assertEqual(single["iamState"]["restoreAt"], "2026-12-01T00:00:00Z")

    def test_save_group_partial_update_preserves_name_description_and_priority(self):
        from controlplane.services import caps_groups
        # Create group with custom display name, description, and priority 10.
        caps_groups.save_group(self.ctx(body={
            "id": "vip-devs", "name": "VIP Developers", "description": "Core AI team",
            "priority": 10, "members": [ALICE],
        }))
        # Partial update changing only capRule must not overwrite name, description, or priority.
        res = caps_groups.save_group(self.ctx(body={
            "id": "vip-devs", "update": True,
            "capRule": {"type": "limit", "pool": "per_member", "costCap": 250.0},
        }))
        grp = res["group"]
        self.assertEqual(grp["name"], "VIP Developers")
        self.assertEqual(grp["description"], "Core AI team")
        self.assertEqual(grp["priority"], 10)
        self.assertEqual(grp["capRule"]["costCap"], 250.0)

    def test_caps_projects_uses_fresh_after_write(self):
        # Simulate a recent write on the CapsClient.
        self.client.last_write_at = self.client._clock()
        seen = []
        orig_get = self.client.get

        def spy_get(path, params=None, fresh=False):
            if path == caps_budgets.PROJECTS_PATH:
                seen.append((dict(params or {}), fresh))
            return orig_get(path, params=params, fresh=fresh)

        with mock.patch.object(self.client, "get", side_effect=spy_get):
            caps_budgets.spend_caps_status(self.ctx())
        self.assertTrue(seen)
        self.assertTrue(seen[-1][1])
        self.assertIs(seen[-1][0].get("fresh"), True)


if __name__ == "__main__":
    unittest.main()
