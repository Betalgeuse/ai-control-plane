"""Console side of the customer features of the next Caps API: strictest group caps and warning levels, cap increase
requests, failed calls and Google-logged cost, the shared WTU reset, and a Caps API without BigQuery. An older Caps API
(1.4 to 1.9.0) must look and behave as before. Offline: the fake Caps API, or a fake log reader."""

import datetime as dt
import http.client
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

import support
import test_caps_contract as contract
from fake_caps_api import API_KEY, FakeCapsState, fact, start_fake_caps
from test_caps_writes import ALICE, BOB, CapsWriteBase
from test_frontend_i18n import KO_PATH, _extract_ko_keys

from controlplane import app as app_module
from controlplane import config, security, timeutil
from controlplane.caps_client import CapsClient
from controlplane.httpkit import ApiError
from controlplane.services import (caps_chargeback, caps_control, caps_governance, caps_groups, caps_policy, caps_requests,
                                   caps_usage, caps_wtu, chargeback, finops, governance, models, pricing_sync, system, users)

SA = "batch-runner@demo-project.iam.gserviceaccount.com"
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
JS_ROOT = os.path.abspath(os.path.join(ROOT, "src", "web", "assets", "js"))


def contract_text():
    with open(contract.SPEC_PATH, encoding="utf-8") as fh:
        return fh.read()


class Base(CapsWriteBase):
    CAPS_STATE = {"v191": True}

    def save(self, values, token=None):
        body = {"section": "governance", "values": values}
        if token:
            body["previewToken"] = token
        return system.settings_post(self.ctx(body=body))

    def preview(self, values):
        return system.policy_preview(self.ctx(body={"values": values}))

    def puts(self):
        return [b for m, p, b in self.state.writes if (m, p) == ("PUT", "/v1/caps/policy")]

    def refused(self, code, fn, *args):
        with self.assertRaises(ApiError) as err:
            fn(*args)
        self.assertEqual(err.exception.code, code, err.exception.message)
        return err.exception

    def ranged(self, **params):
        ctx = self.ctx(params=params)
        ctx.range = timeutil.parse_range({"start": "2026-11-01", "end": "2026-11-20"}, "UTC", 20)
        return ctx


# ---------------------------------------------------------------------------------------------------------------
# 1. Policy fields
# ---------------------------------------------------------------------------------------------------------------

class PolicyFieldsTest(Base):
    def test_strictest_is_saved_only_with_the_confirmed_impact(self):
        self.state.preview_extra = {"would_suspend": [{"email": ALICE, "principal_type": "user", "cost": 12.0,
                                                       "limit": 10.0, "currency": "USD", "projects": [], "services": []}]}
        self.refused("preview_required", self.save, {"group_resolution": "strictest"})
        self.assertEqual(self.puts(), [])
        shown = self.preview({"group_resolution": "strictest"})
        self.assertEqual((shown["required"], shown["riskyFields"]), (True, ["group_resolution"]))
        self.assertEqual([r["email"] for r in shown["wouldSuspend"]], [ALICE])
        self.save({"group_resolution": "strictest"}, shown["token"])
        self.assertEqual(self.puts()[-1]["group_resolution"], "strictest")
        self.assertIn("if_policy_revision", self.puts()[-1])

    def test_a_confirmation_for_one_choice_does_not_cover_the_other(self):
        token = self.preview({"group_resolution": "strictest"})["token"]
        self.state.policy["group_resolution"] = "strictest"
        self.client.invalidate()
        self.refused("preview_stale", self.save, {"group_resolution": "priority"}, token)

    def test_going_back_to_priority_is_checked_as_well(self):
        # The first group can leave a limit to a default cap that is lower than what the other group sets.
        self.assertEqual(caps_policy.risky_fields({"group_resolution": "strictest"}, {"group_resolution": "priority"}),
                         ["group_resolution"])
        self.assertEqual(caps_policy.risky_fields({}, {"group_resolution": "priority"}), [])

    def test_warning_levels_need_no_preview_and_empty_means_default(self):
        self.save({"user_warning_thresholds": [90, 50]})
        self.assertEqual(self.puts()[-1], {"user_warning_thresholds": [50, 90]})
        self.save({"user_warning_thresholds": []})
        self.assertEqual(self.puts()[-1], {"user_warning_thresholds": []})
        self.assertFalse(self.preview({"user_warning_thresholds": [70]})["required"])

    def test_other_saves_never_mention_the_new_fields(self):
        self.save({"token_cap": 0})
        self.assertEqual(set(self.puts()[-1]) & {"group_resolution", "user_warning_thresholds"}, set())

    def test_values_are_validated(self):
        for bad in ({"group_resolution": "lowest"}, {"user_warning_thresholds": [0]}, {"user_warning_thresholds": [101]},
                    {"user_warning_thresholds": [1, 2, 3, 4, 5, 6]}, {"user_warning_thresholds": "75"},
                    {"user_warning_thresholds": [75.5]}, {"user_warning_thresholds": [True]}):
            self.refused("bad_request", self.save, bad)
        self.assertEqual(self.puts(), [])

    def test_status_and_settings_show_the_stored_values(self):
        self.state.policy.update(group_resolution="strictest", user_warning_thresholds=[70])
        policy = caps_governance.status(self.ctx())["policy"]
        self.assertEqual((policy["groupResolution"], policy["userWarningThresholds"]), ("strictest", [70]))
        self.assertTrue(policy["features"]["groupResolution"] and policy["features"]["warningThresholds"]
                        and policy["features"]["capRequests"])
        shown = caps_governance.policy_settings(self.ctx())["governance"]["antigravity"]
        self.assertEqual((shown["group_resolution"], shown["user_warning_thresholds"]), ("strictest", [70]))

    def test_strictest_prediction_for_people_without_a_cap_row(self):
        groups = {"a": {"capRule": {"type": "limit", "pool": "per_member", "costCap": 50.0, "tokenCap": 0}},
                  "b": {"capRule": {"type": "limit", "pool": "per_member", "costCap": 20.0, "tokenCap": 900}},
                  "vip": {"capRule": {"type": "allow"}},
                  "off": {"capRule": {"type": "block"}},
                  "pool": {"capRule": {"type": "limit", "pool": "shared", "costCap": 1.0}}}

        def resolve(ids, how):
            return caps_governance._effective_group_caps([{"id": i} for i in ids], groups, 100, 7, 5.0, False, how)
        self.assertEqual(resolve(["a", "b"], "strictest"), (900, 7, 20.0, "group:b"))
        self.assertEqual(resolve(["vip", "a", "pool"], "strictest"), (100, 7, 50.0, "group:a"))
        self.assertEqual(resolve(["a", "off"], "strictest"), (100, 7, 5.0, "group:off"))
        self.assertEqual(resolve(["vip"], "strictest"), (100, 7, 5.0, "group:vip"))
        self.assertEqual(resolve([], "strictest"), (100, 7, 5.0, "policy"))
        for how in (None, "priority"):
            self.assertEqual(resolve(["a", "b"], how), (0, 7, 50.0, "group:a"))
        groups["b"]["capRule"]["costCap"] = 50.0
        self.assertEqual(resolve(["a", "b"], "strictest")[3], "group:a+group:b")

    def test_a_cap_of_two_groups_names_both(self):
        meta = caps_governance.derive_policy_source_meta(
            {"rule_source": "group:a+group:b", "effective_source": "group", "matched_group_id": "a",
             "matched_group_name": "Alpha", "matched_group_priority": 10},
            groups_by_id={"a": {"name": "Alpha", "priority": 10}, "b": {"name": "Beta", "priority": 20}},
            cap_limits={"tokenCap": 1, "requestCap": 0, "costCap": 0.0})
        self.assertEqual((meta["matchedGroupId"], meta["matchedGroupName"], meta["matchedGroupPriority"]),
                         ("a", "Alpha, Beta", None))

    def test_bulk_clear_keeps_a_rule_that_strictest_caps_would_replace(self):
        groups = {"vip": {"capRule": {"type": "allow"}}, "b": {"capRule": {"type": "limit", "pool": "per_member",
                                                                            "tokenCap": 100}}}
        row = {"rule": {"type": "limit", "token_cap": 9000}, "usage": {"requests": 3, "total_tokens": 1200}}
        fallback = ({"group_resolution": "strictest"}, groups, {ALICE: [{"id": "vip"}, {"id": "b"}]})
        self.assertTrue(caps_groups._over_without_rule(ALICE, row, fallback))
        self.assertFalse(caps_groups._over_without_rule(ALICE, row, ({},) + fallback[1:]))


class OlderCapsApiTest(Base):
    CAPS_STATE = {"v190": True}

    def sent(self):
        return {name for body in self.puts() for name in body}

    def test_new_policy_fields_are_never_sent(self):
        for values in ({"group_resolution": "strictest"}, {"user_warning_thresholds": [70]},
                       {"group_resolution": "strictest", "token_cap": 0}):
            self.refused("caps_upgrade_required", self.save, values)
            self.refused("caps_upgrade_required", self.preview, values)
        self.assertEqual(self.puts(), [])

    def test_what_it_does_anyway_is_accepted_and_left_out(self):
        self.save({"group_resolution": "priority", "user_warning_thresholds": [], "token_cap": 0})
        self.assertEqual(self.sent() & {"group_resolution", "user_warning_thresholds"}, set())

    def test_a_reset_of_the_section_leaves_them_out(self):
        ctx = self.ctx(body={"section": "governance", "reset": True})
        shown = system.policy_preview(ctx)
        self.assertNotIn("user_warning_thresholds", shown["fields"])

    def test_an_unreadable_health_answer_refuses_the_new_fields(self):
        self.state.fail(503, times=6, path_prefix="/v1/health")
        self.refused("unavailable", self.save, {"group_resolution": "strictest"})
        self.assertEqual(self.puts(), [])

    def test_no_new_control_and_no_new_value_is_reported(self):
        out = caps_governance.status(self.ctx())
        for name in ("groupResolution", "warningThresholds", "capRequests"):
            self.assertNotIn(name, out["features"])
        self.assertNotIn("groupResolution", out["policy"])
        self.assertIsNone(out["policy"]["capsUsageSource"])
        alice = next(u for u in out["users"] if u["email"] == ALICE)
        self.assertEqual((alice["failedRequests"], alice["providerMetering"]), (None, None))
        self.assertEqual((out["totals"]["failedRequests"], out["totals"]["providerMetering"]), (None, None))

    def test_requests_are_not_offered(self):
        out = caps_requests.list_requests(self.ctx())
        self.assertEqual((out["supported"], out["items"], out["openCount"]), (False, [], None))
        self.assertEqual(self.state.count("GET", "/v1/cap-requests"), 0)
        self.refused("caps_upgrade_required", caps_requests.approve, self.ctx(body={"id": "cr_1"}))
        self.assertEqual(self.state.writes, [])

    def test_404_and_405_mean_unsupported_when_health_was_unreadable(self):
        with mock.patch.object(caps_requests, "_available", return_value=True):
            self.assertFalse(caps_requests.list_requests(self.ctx())["supported"])   # the fake answers 404
            self.client.invalidate()
            self.state.fail(405, path_prefix="/v1/cap-requests")
            self.assertFalse(caps_requests.list_requests(self.ctx())["supported"])


class LegacyCapsApiTest(OlderCapsApiTest):
    """The same promises against a Caps API before 1.9.0, which names no capabilities at all."""

    CAPS_STATE = {}


# ---------------------------------------------------------------------------------------------------------------
# 2. Cap increase requests
# ---------------------------------------------------------------------------------------------------------------

KEY = "0123456789abcdef0123456789abcdef"


class CapRequestsTest(Base):
    def setUp(self):
        super().setUp()
        self.rid = self.state.add_request(ALICE, {"cost_cap": 40.0})

    def act(self, fn, **body):
        return fn(self.ctx(body=dict({"id": self.rid}, **body)))

    def test_list_filter_and_open_count(self):
        self.state.add_request(BOB, {"token_cap": 5000}, status="rejected", duration="permanent")
        out = caps_requests.list_requests(self.ctx())
        self.assertEqual((out["supported"], out["openCount"], out["nextCursor"]), (True, 1, None))
        item = out["items"][0]
        self.assertEqual((item["email"], item["requested"], item["status"], item["currency"]),
                         (ALICE, {"costCap": 40.0}, "open", "USD"))
        self.assertEqual(item["current"], {"costCap": 10.0, "tokenCap": 0, "requestCap": 0})   # zero is not "unknown"
        self.assertIsNone(item["approved"])
        got = caps_requests.list_requests(self.ctx(params={"status": "all"}))
        self.assertEqual([i["email"] for i in got["items"]], [BOB, ALICE])
        got = caps_requests.list_requests(self.ctx(params={"status": "rejected"}))
        self.assertEqual([i["requested"] for i in got["items"]], [{"tokenCap": 5000}])
        self.refused("bad_request", caps_requests.list_requests, self.ctx(params={"status": "x"}))

    def test_no_limit_and_unknown_are_told_apart(self):
        self.state.cap_requests[self.rid]["current"] = {"cost_cap": None, "token_cap": 5, "currency": "USD"}
        self.assertEqual(caps_requests.list_requests(self.ctx())["items"][0]["current"], {"costCap": 0, "tokenCap": 5})
        self.state.cap_requests[self.rid]["current"] = None
        self.client.invalidate()
        item = caps_requests.list_requests(self.ctx())["items"][0]
        self.assertEqual((item["current"], item["currency"]), ({}, None))

    def test_pages(self):
        self.state.add_request(BOB, {"token_cap": 5000})
        self.state.page_size = 1
        first = caps_requests.list_requests(self.ctx())
        second = caps_requests.list_requests(self.ctx(params={"cursor": first["nextCursor"]}))
        self.assertEqual([i["email"] for i in first["items"] + second["items"]], [BOB, ALICE])
        self.assertIsNone(second["nextCursor"])

    def test_approve_with_another_amount(self):
        out = self.act(caps_requests.approve, approved={"costCap": 25}, duration="permanent", note="ok", idempotencyKey=KEY)
        self.assertEqual((out["request"]["status"], out["request"]["approved"]), ("approved", {"costCap": 25.0}))
        self.assertEqual(self.state.writes[-1], ("POST", "/v1/cap-requests/%s/approve" % self.rid,
                                                 {"approved": {"cost_cap": 25.0}, "duration": "permanent", "note": "ok"}))
        self.assertEqual(self.state.headers_seen[-1][2], KEY)
        entry = self.audit[-1]
        self.assertEqual((entry["action"], entry["result"], entry["target"]), ("cap_request_approve", "success", ALICE))
        self.assertEqual(caps_requests.list_requests(self.ctx())["openCount"], 0)

    def test_retry_with_the_same_key_is_the_same_decision(self):
        first = self.act(caps_requests.approve, approved={"costCap": 25}, idempotencyKey=KEY)
        again = self.act(caps_requests.approve, approved={"costCap": 25}, idempotencyKey=KEY)
        self.assertEqual(first["request"], again["request"])
        err = self.refused("conflict", lambda: self.act(caps_requests.approve, approved={"costCap": 30}, idempotencyKey=KEY))
        self.assertTrue(err.details["reload"])
        self.assertEqual(self.state.rules[ALICE]["cost_cap"], 25.0)

    def test_the_second_decision_is_told_to_reload(self):
        self.act(caps_requests.reject, note="not now")
        for fn in (caps_requests.approve, caps_requests.reject, caps_requests.cancel):
            err = self.refused("conflict", lambda fn=fn: self.act(fn))
            self.assertEqual((err.message, err.details),
                             (caps_requests.DECIDED, {"reload": True, "code": "cap_request_already_decided"}))
        self.assertNotIn(ALICE, self.state.rules)
        self.assertEqual(self.audit[-1]["result"], "failed")

    def test_approving_never_lifts_a_block_and_says_so(self):
        self.state.rules[ALICE] = {"type": "block", "note": "left the project"}
        err = self.refused("conflict", lambda: self.act(caps_requests.approve))
        self.assertEqual((err.message, err.details), (caps_requests.BLOCKED, {"code": "user_block_rule_active"}))
        self.assertEqual(self.state.rules[ALICE]["type"], "block")
        self.assertIn("user_block_rule_active", contract_text())

    def test_a_missing_request(self):
        self.rid = "cr_missing"
        self.assertTrue(self.refused("not_found", lambda: self.act(caps_requests.cancel)).details["reload"])

    def test_cancel_and_reject_send_no_approval_fields(self):
        self.act(caps_requests.cancel, approved={"costCap": 1}, duration="permanent")
        self.assertEqual(self.state.writes[-1][2], {})
        self.assertEqual(self.state.cap_requests[self.rid]["status"], "cancelled")

    def test_invalid_input_never_reaches_the_caps_api(self):
        for body in ({"id": "../policy"}, {"id": "a/b"}, {"id": ""}, {"id": 5}, {"approved": {"costCap": 0}},
                     {"approved": {}}, {"approved": 7}, {"approved": {"costCap": -1}}, {"approved": {"costCap": True}},
                     {"approved": {"tokenCap": 1.5}}, {"duration": "forever"}, {"idempotencyKey": "short"},
                     {"idempotencyKey": "x\r\nAuthorization: y"}, {"note": "x" * 201}):
            self.refused("bad_request", lambda body=body: self.act(caps_requests.approve, **body))
        self.assertEqual(self.state.writes, [])

    def test_an_amount_below_the_cap_is_explained(self):
        err = self.refused("bad_request", lambda: self.act(caps_requests.approve, approved={"costCap": 5}))
        self.assertIn("below the current cap", err.message)
        self.assertEqual(self.state.cap_requests[self.rid]["status"], "open")

    def test_a_service_account_needs_the_confirmation(self):
        self.rid = self.state.add_request(SA, {"cost_cap": 40.0})
        err = self.refused("service_account_confirmation_required", lambda: self.act(caps_requests.approve))
        self.assertEqual(err.details["service_accounts"][0]["email"], SA)
        self.act(caps_requests.approve, confirmServiceAccountImpact=True)
        self.assertIs(self.state.writes[-1][2]["confirm_service_account_impact"], True)

    def test_an_unknown_result_is_not_called_a_failure(self):
        self.client.write_timeout = 0.2
        self.state.delay = 0.6
        with mock.patch.object(caps_requests, "_available", return_value=True):
            err = self.refused("unavailable", lambda: self.act(caps_requests.approve, idempotencyKey=KEY))
        self.assertTrue(err.details["resultUnknown"])
        self.state.delay = 0.0

    def test_an_outage_of_the_list_is_an_error_and_not_an_empty_list(self):
        self.state.fail(503, times=6, path_prefix="/v1/cap-requests")
        self.refused("unavailable", caps_requests.list_requests, self.ctx())


class ContractTest(Base):
    """What this module and the policy editor send is in the OpenAPI document of the Caps API."""

    def test_calls_are_declared(self):
        spec = contract.load_spec()
        ops = contract.operations(spec)
        for endpoint in caps_requests.ENDPOINTS:
            self.assertIn(endpoint, ops)
        ids = [self.state.add_request(ALICE, {"cost_cap": 40.0}) for _ in range(3)]
        caps_requests.list_requests(self.ctx(params={"status": "all", "email": ALICE}))
        caps_requests.approve(self.ctx(body={"id": ids[0], "approved": {"costCap": 50, "tokenCap": 5, "requestCap": 5},
                                             "duration": "period_end", "note": "n", "confirmServiceAccountImpact": True}))
        caps_requests.reject(self.ctx(body={"id": ids[1], "note": "n"}))
        caps_requests.cancel(self.ctx(body={"id": ids[2], "note": "n"}))
        self.save({"user_warning_thresholds": [70]})
        self.save({"group_resolution": "strictest"}, self.preview({"group_resolution": "strictest"})["token"])
        for method, path, query in self.state.calls:
            hit = contract.match(ops, method, path)
            self.assertIsNotNone(hit, path)
            self.assertEqual(set(query) - ops[hit], set())
        for method, path, body in self.state.writes:
            props = contract.body_properties(spec, *contract.match(ops, method, path))
            if props is not None:
                self.assertEqual(set(body) - props, set(), path)
        amounts = spec["components"]["schemas"]["CapRequestAmounts"]["properties"]
        self.assertEqual({theirs for _ours, theirs, _whole, _hi in caps_requests.CAPS}, set(amounts))
        self.assertEqual({theirs: hi for _ours, theirs, _whole, hi in caps_requests.CAPS},
                         {name: spec_["maximum"] for name, spec_ in amounts.items()})
        states = spec["components"]["schemas"]["CapRequest"]["properties"]
        self.assertEqual(states["status"]["enum"], list(caps_requests.STATUSES))
        self.assertEqual(states["duration"]["enum"], list(caps_requests.DURATIONS))


class CapRequestRoutesTest(unittest.TestCase):
    """The HTTP pipeline: role, CSRF and rate limit of the request routes are the ones of every other cap change."""

    @classmethod
    def setUpClass(cls):
        cls.caps, cls.state, base = start_fake_caps(FakeCapsState(v191=True))
        cls.tmp = tempfile.TemporaryDirectory()
        cfg = os.path.join(cls.tmp.name, "config.yaml")
        with open(cfg, "w", encoding="utf-8") as fh:
            fh.write("workspace:\n  project_id: demo-project\nstorage:\n  backend: memory\nsecurity:\n  auth_mode: local\n")
        with mock.patch.dict(os.environ, {"CONFIG_PATH": cfg}):
            cls.app = app_module.App(environ={"CONFIG_PATH": cfg})
        cls.app.caps_client = CapsClient(base, API_KEY, environ={})
        cls.server = app_module.make_server(cls.app, "127.0.0.1", 0)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        for server in (cls.server, cls.caps):
            server.shutdown()
            server.server_close()
        cls.tmp.cleanup()

    def call(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers or {})
            resp = conn.getresponse()
            return resp.status, dict(resp.getheaders()), json.loads(resp.read() or b"{}")
        finally:
            conn.close()

    def session(self):
        _status, headers, payload = self.call("GET", "/api/v1/bootstrap")
        return {"Content-Type": "application/json", "Cookie": headers["Set-Cookie"].split(";")[0],
                "X-CSRF-Token": payload["data"]["session"]["csrfToken"]}

    PATH = "/api/v1/governance/antigravity/cap-requests"

    def test_viewers_and_guests_can_neither_read_nor_decide(self):
        rid = self.state.add_request(ALICE, {"cost_cap": 40.0})
        head = self.session()
        for role, mode in (("viewer", "google"), ("viewer", security.GUEST_MODE)):
            who = security.Identity("viewer@example.com", role, mode, "t:%s" % mode)
            with mock.patch.object(app_module, "authenticate", return_value=who):
                self.assertEqual(self.call("GET", self.PATH)[0], 403)
                for action in ("approve", "reject", "cancel"):
                    status, _h, payload = self.call("POST", "%s/%s" % (self.PATH, action), {"id": rid}, head)
                    self.assertEqual((status, payload["error"]["code"]), (403, "forbidden"))
        self.assertEqual(self.state.cap_requests[rid]["status"], "open")

    def test_a_decision_needs_the_csrf_token(self):
        rid = self.state.add_request(ALICE, {"cost_cap": 40.0})
        status, _h, payload = self.call("POST", self.PATH + "/approve", {"id": rid}, {"Content-Type": "application/json"})
        self.assertEqual((status, payload["error"]["code"]), (403, "csrf_failed"))
        self.assertEqual(self.state.cap_requests[rid]["status"], "open")

    def test_an_administrator_decides(self):
        rid = self.state.add_request(ALICE, {"cost_cap": 40.0})
        status, _h, payload = self.call("POST", self.PATH + "/approve", {"id": rid, "idempotencyKey": KEY}, self.session())
        self.assertEqual((status, payload["data"]["request"]["status"]), (200, "approved"))
        status, _h, payload = self.call("GET", self.PATH + "?status=approved")
        self.assertIn(rid, [i["id"] for i in payload["data"]["items"]])

    def test_every_route_has_the_options_of_a_cap_change(self):
        routes = app_module.ROUTER.routes
        want = {k: routes[("POST", "/api/v1/governance/antigravity/exceptions")][1].get(k)
                for k in ("admin", "rate", "module")}
        for action in ("approve", "reject", "cancel"):
            opts = routes[("POST", "%s/%s" % (self.PATH, action))][1]
            self.assertEqual({k: opts.get(k) for k in want}, want)
        self.assertTrue(routes[("GET", self.PATH)][1]["admin_read"])
        self.assertFalse(routes[("GET", self.PATH)][1].get("cache"))


# ---------------------------------------------------------------------------------------------------------------
# 3. Failed calls, consumed quota and Google-logged cost
# ---------------------------------------------------------------------------------------------------------------

CAROL = "carol@example.com"


class MeteringTest(Base):
    def seed(self):
        super().seed()
        day = "2026-11-17T06:00:00Z"
        self.state.atoms += [
            fact(BOB, "antigravity", "gemini-3.8-pro", day, requests=2, input_tokens=100, output_tokens=50, wtu=1234,
                 google_cost=0.5, failed=3),
            fact(CAROL, "antigravity", "gemini-retired", day, requests=0, failed=4)]

    def test_helpers_tell_unknown_from_zero(self):
        self.assertEqual(caps_usage.metering({}), {"failedRequests": None, "providerMetering": None})
        self.assertEqual(caps_usage.metering({"failed_requests": 0, "provider_metering": {}}),
                         {"failedRequests": 0, "providerMetering": {"requests": 0, "tokens": 0, "wtu": 0, "costUsd": 0.0}})
        self.assertEqual(caps_usage.sum_metering([]), {"failedRequests": None, "providerMetering": None})
        self.assertEqual(caps_usage.sum_metering([{"failedRequests": None}, {"failedRequests": 0}])["failedRequests"], 0)
        self.assertEqual(caps_usage.metering({"failed_requests": True, "provider_metering": "x"}),
                         {"failedRequests": None, "providerMetering": None})

    def test_cost_basis_label(self):
        self.assertEqual(caps_usage.cost_basis("server_reported"), "server_reported")
        self.assertEqual(caps_usage.cost_basis("override"), "contract_price")
        self.assertEqual(caps_usage.cost_basis("official_sku"), "list_price")

    def check_bob(self, row):
        self.assertEqual(row["failedRequests"], 3)
        self.assertEqual(row["providerMetering"], {"requests": 2, "tokens": 150, "wtu": 1234, "costUsd": 0.5})
        model = next(m for m in row["byModel"] if m["model"] == "gemini-3.8-pro")
        self.assertEqual((model["costBasis"], model["cost"], model["failedRequests"]), ("server_reported", 0.5, 3))

    def test_antigravity_page(self):
        out = caps_governance.status(self.ctx())
        rows = {u["email"]: u for u in out["users"]}
        self.check_bob(rows[BOB])
        self.assertEqual((rows[ALICE]["failedRequests"], rows[ALICE]["providerMetering"]["wtu"]), (0, 0))
        self.assertEqual((rows[CAROL]["requests"], rows[CAROL]["failedRequests"]), (0, 4))
        self.assertEqual((out["totals"]["failedRequests"], out["totals"]["providerMetering"]["wtu"]), (7, 1234))
        self.assertEqual(out["totals"]["requests"], 6)   # 3 + 1 + 2: failed calls are not requests

    def test_history(self):
        out = caps_governance.historical_usage(self.ctx(params={"start": "2026-11-01", "end": "2026-11-20"}))
        rows = {u["email"]: u for u in out["users"]}
        self.check_bob(rows[BOB])
        self.assertEqual(rows[CAROL]["failedRequests"], 4)
        self.assertEqual((out["totals"]["users"], out["totals"]["requests"], out["totals"]["failedRequests"]), (2, 6, 7))
        self.assertIsNotNone(out["totals"]["estimatedCost"])   # who only had failed calls does not make it unknown
        by_model = {m["model"]: m for m in out["byModel"]}
        self.assertEqual((by_model["gemini-retired"]["failedRequests"], by_model["gemini-retired"]["users"]), (4, 0))

    def test_users_page_and_drawer(self):
        with mock.patch.object(users, "user_table", return_value={
                "users": {BOB: {}}, "available": [], "sourced": True}):
            listed = users.list_users(self.ranged())
        self.check_bob(listed["users"][0])
        drawer = users.detail(self.ranged(uid=security.uid_for(BOB), email=BOB, part="core"))
        self.assertEqual(drawer["modelTotals"]["failedRequests"], 3)
        self.assertEqual(drawer["modelTotals"]["providerMetering"]["wtu"], 1234)

    def test_model_page_shows_failed_only_models_without_adding_them_to_the_catalog(self):
        ctx = self.ranged()
        with mock.patch.object(models.monitoring, "invocation_counts", return_value={}), \
                mock.patch.object(models, "model_flags", return_value=({}, {})) as flags, \
                mock.patch.object(pricing_sync, "effective_token_rates", return_value=({}, "USD", {"rate": 1.0})):
            data = models.usage_data(ctx, ctx.range)
            out = models.build_usage(ctx, ctx.range, data)
        rows = {m["key"]: m for m in out["models"]}
        self.assertEqual((rows["gemini-3.8-pro"]["failedRequests"], rows["gemini-3.8-pro"]["cost"]), (3, 0.5))
        self.assertEqual(rows["gemini-3.8-pro"]["providerMetering"]["wtu"], 1234)
        self.assertEqual((rows["gemini-retired"]["failedRequests"], rows["gemini-retired"]["tokens"]["total"]), (4, 0))
        self.assertNotIn("gemini-retired", flags.call_args[0][1])
        self.assertIn("gemini-3.8-pro", flags.call_args[0][1])
        self.assertEqual(out["totals"]["failedRequests"], 7)

    def test_facts_pass_the_fields_through(self):
        rows = caps_usage.model_facts(self.ranged(), self.ranged().range)["rows"]
        row = next(r for r in rows if r["model"] == "gemini-3.8-pro")
        self.assertEqual((row["failedRequests"], row["providerMetering"]["costUsd"]), (3, 0.5))

    def test_credit_caps_keep_the_figures(self):
        merged = caps_governance._merged_models([
            {"by_model": [{"model": "m", "total_tokens": 1, "estimated_cost": 1.0, "failed_requests": 1,
                           "provider_metering": {"requests": 1, "wtu": 5, "cost_usd": 0.1}}]},
            {"by_model": [{"model": "m", "total_tokens": 1, "estimated_cost": 1.0, "failed_requests": 2,
                           "provider_metering": {"requests": 1, "wtu": 6, "cost_usd": 0.2}}]}])["by_model"][0]
        self.assertEqual((merged["failed_requests"], merged["provider_metering"]),
                         (3, {"requests": 2, "wtu": 11, "cost_usd": 0.3}))


class SameBasisEverywhereTest(Base):
    """One call that Google priced itself must read "Google-logged cost" on every page, export and report, together with
    its WTU and the failed calls. The answers of the fake Caps API have the fields of the real one (see the schemas in
    test_the_fake_answers_with_declared_fields); no console helper is replaced."""

    BOB_METERING = {"requests": 2, "tokens": 150, "wtu": 1234, "costUsd": 0.5}

    def seed(self):
        day = "2026-11-17T06:00:00Z"
        self.state.atoms += [
            fact(BOB, "antigravity", "gemini-3.8-pro", day, requests=2, input_tokens=100, output_tokens=50, wtu=1234,
                 google_cost=0.5, failed=3),
            fact(CAROL, "antigravity", "gemini-retired", day, requests=0, failed=4),
            fact(SA, "antigravity", "gemini-3.8-pro", day, requests=1, input_tokens=10, output_tokens=5, wtu=7,
                 google_cost=0.25)]
        self.state.groups["eng"] = {"id": "eng", "name": "Engineering", "priority": 10, "members": [BOB, CAROL, ALICE],
                                    "synced_members": [], "excluded": [], "google_group": None, "description": ""}

    def models_of(self, call, **params):
        rates = {"gemini-3.8-pro": {"input": 1.0, "output": 2.0, "cached": 0.1, "source": "list"},
                 "gemini-3.8-flash": {"input": 1.0, "output": 2.0, "cached": 0.1, "source": "list"}}
        with mock.patch.object(models.monitoring, "invocation_counts", return_value={}), \
                mock.patch.object(pricing_sync, "effective_token_rates", return_value=(rates, "USD", {"rate": 1.0})):
            return call(self.ranged(**params))

    def test_models_page_and_drawer(self):
        rows = {m["key"]: m for m in self.models_of(models.usage)["models"]}
        pro = rows["gemini-3.8-pro"]
        self.assertEqual((pro["costBasis"], pro["quotaBreakdown"]["costBasis"], pro["cost"]),
                         ("server_reported", "server_reported", 0.75))
        self.assertEqual([(s["cost"], s["amount"]) for s in pro["skus"]], [(0.75, 165)])   # no list-price lines
        self.assertEqual(rows["gemini-retired"]["failedRequests"], 4)
        drawer = self.models_of(models.detail, model="gemini-3.8-pro")
        self.assertEqual(drawer["model"]["costBasis"], "server_reported")
        self.assertEqual({u["costBasis"] for u in drawer["topUsers"]}, {"server_reported"})

    def test_a_new_model_without_a_list_price_shows_its_logged_cost(self):
        self.state.atoms.append(fact(BOB, "antigravity", "gemini-9-new", "2026-11-17T06:00:00Z", input_tokens=10,
                                     output_tokens=5, wtu=1, google_cost=0.9))
        rows = {m["key"]: m for m in self.models_of(models.usage)["models"]}
        self.assertEqual([(s["cost"], s["amount"]) for s in rows["gemini-9-new"]["skus"]], [(0.9, 15)])

    def test_failed_calls_alone_have_no_price_basis(self):
        rows = {m["key"]: m for m in self.models_of(models.usage)["models"]}
        self.assertEqual((rows["gemini-retired"]["costBasis"], rows["gemini-retired"]["skus"]), (None, []))
        listed = {u["email"]: u for u in users.list_users(self.ranged())["users"]}
        status = {u["email"]: u for u in caps_governance.status(self.ctx())["users"]}
        history = {u["email"]: u for u in caps_governance.historical_usage(
            self.ctx(params={"start": "2026-11-01", "end": "2026-11-20"}))["users"]}
        for found in (listed, status, history):
            self.assertEqual((found[CAROL]["costBasis"], found[BOB]["costBasis"]), (None, "server_reported"))
        drawer = users.detail(self.ranged(uid=security.uid_for(CAROL), email=CAROL, part="core"))
        self.assertIsNone(drawer["modelTotals"]["costBasis"])

    def test_a_model_priced_in_two_ways_is_mixed_and_a_list_price_stays(self):
        self.state.atoms += [
            fact(ALICE, "antigravity", "gemini-3.8-pro", "2026-11-16T06:00:00Z", input_tokens=1000, output_tokens=1000),
            fact(ALICE, "antigravity", "gemini-3.8-flash", "2026-11-16T06:00:00Z", input_tokens=1000, output_tokens=10)]
        rows = {m["key"]: m for m in self.models_of(models.usage)["models"]}
        self.assertEqual((rows["gemini-3.8-pro"]["costBasis"], rows["gemini-3.8-flash"]["costBasis"]),
                         ("mixed", "list_price"))
        self.assertEqual({s["cost"] for s in rows["gemini-3.8-pro"]["skus"]}, {None})   # would not add up to the cost
        self.assertTrue(all(s["cost"] is not None for s in rows["gemini-3.8-flash"]["skus"]))

    def test_a_contract_price_is_named_on_the_models_page(self):
        data = {"currency": "USD", "platformTokens": True, "rows": [
            {"model": "gemini-3.8-pro", "surface": surface, "project": "p", "day": dt.date(2026, 11, 17), "requests": 1,
             "input": 10, "output": 5, "cached": 0, "total": 15, "cost": 3.0, "cost_basis": "override",
             **caps_usage.metering({})} for surface in ("antigravity", "gemini_platform")]}
        with mock.patch.object(models, "_caps_model_facts", return_value=data):
            row = self.models_of(models.usage)["models"][0]
        self.assertEqual((row["costBasis"], row["cost"]), ("contract_price", 6.0))

    def test_users_page_lists_who_only_had_failed_calls_without_counting_them_active(self):
        listed = users.list_users(self.ranged())
        rows = {u["email"]: u for u in listed["users"]}
        self.assertEqual(set(rows), {BOB, CAROL})
        self.assertEqual({m["email"] for m in listed["userModels"]}, {BOB, CAROL, SA})
        self.assertEqual((rows[CAROL]["failedRequests"], rows[CAROL]["antigravityRequests"]), (4, 0))
        self.assertEqual((rows[BOB]["costBasis"], rows[BOB]["providerMetering"]), ("server_reported", self.BOB_METERING))
        self.assertEqual((listed["kpis"]["activeUsers"], listed["kpis"]["antigravityUsers"]), (1, 1))
        self.assertEqual(listed["serviceAccounts"][0]["costBasis"], "server_reported")
        self.assertEqual(users.find_email(self.ranged(), security.uid_for(CAROL), self.ranged().range), CAROL)

    def test_failed_antigravity_calls_do_not_list_anyone_while_the_module_is_off(self):
        settings = self.settings()
        settings["modules"]["antigravity"] = False
        ctx = self.ctx(settings=settings)
        ctx.range = self.ranged().range
        self.assertNotIn(CAROL, users.user_table(ctx, ctx.range)["users"])

    def test_drawer_of_one_person(self):
        out = users.detail(self.ranged(uid=security.uid_for(BOB), email=BOB, part="core"))
        self.assertEqual(out["modelTotals"]["costBasis"], "server_reported")
        self.assertEqual(out["iam"]["quotaBreakdown"]["costBasis"], "server_reported")
        project = out["projectsBreakdown"]["projects"][0]
        self.assertEqual((project["quotaBreakdown"]["costBasis"], out["projectsBreakdown"]["quotaBreakdown"]["costBasis"]),
                         ("server_reported", "server_reported"))
        self.assertEqual((project["failedRequests"], project["providerMetering"]), (3, self.BOB_METERING))

    def test_people_without_usage_do_not_make_the_total_mixed(self):
        out = caps_governance.status(self.ctx())
        self.assertGreater(len(out["users"]), 1)
        self.assertEqual(out["totals"]["quotaBreakdown"]["costBasis"], "server_reported")
        carol = next(u for u in out["users"] if u["email"] == CAROL)
        self.assertIsNone(carol["byModel"][0]["costBasis"])

    def test_service_account_row(self):
        row = next(r for r in caps_governance.status(self.ctx())["serviceAccounts"] if r["email"] == SA)
        self.assertEqual((row["costBasis"], row["byModel"][0]["costBasis"]), ("server_reported", "server_reported"))
        self.assertEqual((row["quotaBreakdown"]["overageTokens"], row["quotaBreakdown"]["overageCost"]), (15, 0.25))
        self.assertEqual(row["providerMetering"]["wtu"], 7)

    def test_monthly_report(self):
        out = caps_chargeback.governance_billing_report(self.ctx(params={"month": "2026-11"}))
        self.assertEqual((out["costBasis"], out["pricing"]["costBasis"], out["totals"]["quotaBreakdown"]["costBasis"]),
                         ("server_reported",) * 3)
        self.assertEqual([u["email"] for u in out["users"]], [BOB])
        for row in (out["users"][0], out["users"][0]["byModel"][0], out["totals"]):
            self.assertEqual((row["failedRequests"], row["providerMetering"]), (3, self.BOB_METERING))

    def test_chargeback(self):
        model = chargeback.build(self.ctx(), "2026-11")
        self.assertEqual(model["summary"]["costBasis"], "server_reported")
        row = model["users"][0]
        self.assertEqual((row["person"], row["failedRequests"], row["providerMetering"]), (BOB, 3, self.BOB_METERING))
        self.assertEqual(row["byModel"][0]["providerMetering"], self.BOB_METERING)

    def test_project_details(self):
        out = caps_control.project_caps(self.ctx())
        project = next(p for p in out["projects"] if p["projectId"] == "demo-project")
        self.assertEqual((project["failedRequests"], project["providerMetering"]["wtu"]), (7, 1241))
        people = {u["email"]: u for u in project["users"]}
        self.assertEqual((people[BOB]["failedRequests"], people[BOB]["providerMetering"]), (3, self.BOB_METERING))
        self.assertEqual(people[BOB]["models"][0]["providerMetering"], self.BOB_METERING)
        self.assertEqual((people[CAROL]["failedRequests"], people[CAROL]["requests"]), (4, 0))
        self.assertEqual({m["model"]: m["failedRequests"] for m in project["topModels"]},
                         {"gemini-3.8-pro": 3, "gemini-retired": 4})
        group = next(g for g in project["groups"] if g["groupId"] == "eng")
        self.assertEqual((group["failedRequests"], group["providerMetering"]["wtu"], group["memberCount"]), (7, 1234, 1))

    def test_history_by_project(self):
        out = caps_governance.historical_usage(self.ctx(params={"start": "2026-11-01", "end": "2026-11-20"}))
        project = out["byProject"][0]
        self.assertEqual((project["failedRequests"], project["providerMetering"]["wtu"]), (7, 1241))
        self.assertEqual(project["users"], 2)    # Bob and the service account, not who only had failed calls

    def test_failed_calls_without_a_model_are_kept_in_the_history(self):
        rows = self.state.user_rows
        with mock.patch.object(self.state, "user_rows", side_effect=lambda atoms: [
                dict(r, by_model=[]) if r["email"] == CAROL else r for r in rows(atoms)]):
            out = caps_governance.historical_usage(self.ctx(params={"start": "2026-11-01", "end": "2026-11-20"}))
        self.assertEqual({u["email"]: u["failedRequests"] for u in out["users"]}[CAROL], 4)

    def test_group_details(self):
        group = next(g for g in caps_groups.list_groups(self.ctx())["groups"] if g["id"] == "eng")
        self.assertEqual(group["quotaBreakdown"]["costBasis"], "server_reported")
        self.assertEqual((group["failedRequests"], group["providerMetering"]), (7, self.BOB_METERING))
        people = {m["email"]: m for m in group["memberUsage"]}
        self.assertEqual((people[BOB]["failedRequests"], people[CAROL]["failedRequests"]), (3, 4))
        self.assertEqual({m["model"]: m["failedRequests"] for m in group["models"]},
                         {"gemini-3.8-pro": 3, "gemini-retired": 4})

    def test_the_fake_answers_with_declared_fields(self):
        schemas = contract.load_spec()["components"]["schemas"]

        def props(name):
            item = schemas[name]
            found = dict(item.get("properties") or {})
            for part in item.get("allOf") or ():
                found.update(part.get("properties") or props(part["$ref"].rsplit("/", 1)[1]))
            return found
        user = self.state.user_rows(self.state.atoms)[0]
        fields = {"cost_basis", "failed_requests", "provider_metering"}
        for name, row, wanted in (("UsageFact", self.state.facts(self.state.atoms, ["model"], "day")[0], fields),
                                  ("ModelUsage", user["by_model"][0], fields), ("UserUsage", user, fields - {"cost_basis"})):
            self.assertLessEqual(wanted, set(row), name)
            self.assertLessEqual(wanted, set(props(name)), name)
        self.assertNotIn("failed_requests", props("GroupCap"))    # so the console adds up the members


# ---------------------------------------------------------------------------------------------------------------
# 4 and 5. WTU clock and usage source
# ---------------------------------------------------------------------------------------------------------------

class WtuClockTest(Base):
    def test_the_period_preview_follows_the_pool_the_caps_api_named(self):
        now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        main, side = now - dt.timedelta(days=2), now - dt.timedelta(days=1)

        def pool(edition, start, active, source):
            return {"edition": edition, "location": "global", "window_start": caps_wtu._iso(start), "active": active,
                    "clock_source": source, "utilization_pct": 1.0}
        item = {"project_id": "demo-project", "clock_anchor": "standard|global",
                "pools": [pool("plus", side, True, "live"), pool("standard", main, True, "extrapolated")]}
        reply = mock.Mock(data={"data": [item]})
        with mock.patch.object(self.client, "get", return_value=reply):
            out = caps_wtu.cycle_preview(self.ctx(params={"tz": "Asia/Seoul"}), self.settings())
            self.assertEqual((out["periods"][0]["start"], out["source"], out["timezone"]),
                             (caps_wtu._iso(main), "wtu_extrapolated", "Asia/Seoul"))
            item["clock_anchor"] = None   # an older Caps API names none
            out = caps_wtu.cycle_preview(self.ctx(params={}), self.settings())
            self.assertEqual(out["periods"][0]["start"], caps_wtu._iso(side))


class UsageSourceTest(Base):
    def test_logging_mode_is_reported(self):
        self.state.usage_source = "logging"
        self.assertEqual(caps_governance.status(self.ctx())["policy"]["capsUsageSource"], "logging")
        status = caps_governance.caps_api_status(self.ctx())
        self.assertEqual(caps_governance._public_caps_status(self.ctx(), status)["usageSource"], "logging")
        self.assertNotIn("usageSource", caps_governance._public_caps_status(self.ctx(), status, admin=False))

    def test_unknown_values_are_not_passed_on(self):
        self.state.usage_source = "<b>x</b>"
        self.assertIsNone(caps_governance.status(self.ctx())["policy"]["capsUsageSource"])

    def test_the_scale_notice_reaches_the_page(self):
        ctx = self.ctx()
        caps_usage.note_warnings(ctx, "/v1/usage/users", {"warnings": [
            {"code": "logging_mode_scale_limit", "message": "m"}, {"code": "other", "message": "n"}, "x"]})
        self.assertEqual([w["code"] for w in ctx.warnings], ["logging_mode_scale_limit", "other"])


# ---------------------------------------------------------------------------------------------------------------
# 7. The console's own log reader (cost estimate without a billing export)
# ---------------------------------------------------------------------------------------------------------------

DAY = dt.date(2026, 11, 17)


class ExternalDenyChangeTest(Base):
    """A second Caps API that manages the same project removed suspensions: the page has to say so (Caps API 1.10.0)."""
    PROJECT = "cloudresourcemanager.googleapis.com/projects/demo-project"
    OTHER = "cloudresourcemanager.googleapis.com/projects/demo-spoke"

    def run_seen(self, minutes_ago, people, points, first=None, **details):
        """One caps.enforce audit entry, with external_deny_changes as declared in ExternalDenyChanges."""
        at = lambda m: (governance.utcnow() - dt.timedelta(minutes=m)).strftime("%Y-%m-%dT%H:%M:%SZ")
        found = {"people": people, "attachments": points, "first_seen_at": at(first or minutes_ago),
                 "last_seen_at": at(minutes_ago)}
        self.state.audit.append({
            "id": "aud_%d" % len(self.state.audit), "timestamp": at(minutes_ago), "action": "caps.enforce",
            "actor": "enforcement-job", "auth_type": "job", "target": "global",
            "details": dict({"at": at(minutes_ago), "trigger": "scheduler", "result": "success"},
                            **({"external_deny_changes": found} if people else {}), **details)})

    def of_status(self):
        return caps_governance.status(self.ctx())["enforcement"]["externalDenyChanges"]

    def test_runs_of_the_last_day_are_added_up(self):
        self.run_seen(24 * 60 + 1, [BOB], [self.OTHER])                    # too long ago
        self.run_seen(90, [ALICE], [self.PROJECT], first=120)
        self.run_seen(30, [ALICE, SA], [self.PROJECT, self.OTHER], first=60)
        for _ in range(8):
            self.run_seen(5, [], [])                                      # later runs without a finding do not hide it
        named = caps_governance.enforcement_status(self.ctx())["externalDenyChanges"]
        self.assertEqual((named["people"], named["attachments"]), (2, [self.PROJECT, self.OTHER]))
        started = dt.datetime.fromisoformat(named["firstSeenAt"].replace("Z", "+00:00"))
        ended = dt.datetime.fromisoformat(named["lastSeenAt"].replace("Z", "+00:00"))
        self.assertEqual(ended - started, dt.timedelta(minutes=90))
        self.assertEqual(self.of_status(), dict(named, attachments=2))

    def test_project_ids_are_for_administrators(self):
        self.run_seen(30, [ALICE], [self.PROJECT])
        self.assertNotIn(self.PROJECT, json.dumps(self.of_status()))
        data = caps_governance.enforcement_status(self.ctx())
        shown = caps_governance.enforcement_viewer_view(data)["externalDenyChanges"]
        self.assertEqual((shown["people"], shown["attachments"]), (1, 1))
        self.assertEqual(data["externalDenyChanges"]["attachments"], [self.PROJECT])    # the cached answer is untouched

    def test_nothing_seen_or_unreadable_shows_nothing(self):
        self.run_seen(5, [], [])
        self.assertIsNone(self.of_status())
        for odd in ("x", {}, {"last_seen_at": "x"}, None):
            self.state.audit[-1]["details"]["external_deny_changes"] = odd
            self.assertIsNone(caps_governance.external_deny_changes({"data": self.state.audit + [None, "x"]}))
        self.assertIsNone(caps_governance.external_deny_changes(None))

    def test_the_log_being_unreadable_keeps_the_card(self):
        self.state.fail(503, times=20, path_prefix="/v1/audit-logs")
        ctx = self.ctx()
        out = caps_governance.enforcement_status(ctx)
        self.assertIsNone(out["externalDenyChanges"])
        self.assertTrue(out["backend"])

    def test_the_fields_are_declared(self):
        schema = contract.load_spec()["components"]["schemas"]["ExternalDenyChanges"]
        self.assertEqual(set(schema["required"]), {"people", "attachments", "first_seen_at", "last_seen_at"})
        self.assertEqual({schema["properties"][k]["type"] for k in ("people", "attachments")}, {"array"})


def entry(model="gemini-3.8-flash", tokens=(1_000_000, 100_000), **meta):
    return {"timestamp": "2026-11-17T05:00:00Z", "labels": {"model_id": model}, "jsonPayload": {"metadata": dict({
        "promptTokenCount": tokens[0], "candidatesTokenCount": tokens[1], "totalTokenCount": sum(tokens)}, **meta)}}


class OwnReaderTest(unittest.TestCase):
    RATES = {"gemini-3.8-flash": {"input": 0.3, "output": 2.5, "cached": 0.03, "label": "Flash", "source": "catalog"}}

    def estimate(self, entries, rates=None, fx=1.0, currency="USD"):
        ctx = support.FakeCtx(settings=support.make_settings(governance={"usage_source": "logging"}))
        ctx.app.cache = None
        rng = timeutil.parse_range({"start": "2026-11-17", "end": "2026-11-17"}, "UTC", 1)
        with mock.patch.object(governance, "_logging_usage_project", return_value=(entries, False, None)), \
                mock.patch("controlplane.services.monitoring.token_counts", return_value=({}, True)), \
                mock.patch.object(pricing_sync, "effective_token_rates",
                                  return_value=(rates or self.RATES, currency, {"rate": fx})):
            return finops.token_estimated_spend(ctx, rng, "all", currency)

    def test_outcome_rules(self):
        cases = (({}, (0.0, False)), ({"status": "OK"}, (0.0, False)), ({"status": " ok "}, (0.0, False)),
                 ({"status": "ERROR"}, (0.0, True)), ({"status": "ERROR", "quotaUnitsConsumedWtu": "7"}, (0.0, False)),
                 ({"status": "ERROR", "estimatedPaygCostUsd": 0.2}, (0.2, False)),
                 ({"status": "ERROR", "estimatedPaygCostUsd": 0}, (0.0, True)),
                 ({"estimatedPaygCostUsd": "nan"}, (0.0, False)), ({"estimatedPaygCostUsd": -1}, (0.0, False)),
                 ({"estimatedPaygCostUsd": float("inf")}, (0.0, False)), ({"estimatedPaygCostUsd": "0.5"}, (0.5, False)))
        for meta, want in cases:
            self.assertEqual(governance.agy_outcome(meta), want, meta)

    def test_failed_calls_are_not_counted(self):
        out = self.estimate([entry(), entry(status="ERROR")])
        self.assertEqual(out["meta"]["tokens"]["total"], 1_100_000)
        self.assertAlmostEqual(out["daily"][DAY]["gross"], 0.55)

    def test_google_logged_cost_replaces_the_list_price_per_row(self):
        out = self.estimate([entry(), entry(estimatedPaygCostUsd=0.9)])
        self.assertEqual(out["meta"]["tokens"], {"input": 2_000_000, "output": 200_000, "cached": 0, "total": 2_200_000})
        self.assertAlmostEqual(out["daily"][DAY]["gross"], 0.55 + 0.9)
        line = next(s for s in out["skus"] if s["priceSource"] == "server_reported")
        self.assertEqual((line["tokens"], line["unitPricePerMillion"]), (1_100_000, None))
        self.assertAlmostEqual(sum(out["services"].values()), sum(s["cost"] for s in out["skus"]))

    def test_it_is_converted_to_the_display_currency(self):
        rates = {"gemini-3.8-flash": dict(self.RATES["gemini-3.8-flash"], input=300.0, output=2500.0)}
        out = self.estimate([entry(estimatedPaygCostUsd=0.9)], rates=rates, fx=1000.0, currency="KRW")
        self.assertAlmostEqual(out["daily"][DAY]["gross"], 900.0)

    def test_a_contract_price_wins(self):
        rates = {"gemini-3.8-flash": dict(self.RATES["gemini-3.8-flash"], source="override", input=1.0, output=1.0)}
        out = self.estimate([entry(estimatedPaygCostUsd=0.9)], rates=rates)
        self.assertAlmostEqual(out["daily"][DAY]["gross"], 1.1)
        self.assertEqual([s for s in out["skus"] if s["priceSource"] == "server_reported"], [])

    def test_a_model_without_a_price_still_has_its_logged_cost(self):
        out = self.estimate([entry(model="gemini-9-new", estimatedPaygCostUsd=0.9)])
        self.assertEqual(out["meta"]["unpricedModels"], [])
        self.assertAlmostEqual(out["daily"][DAY]["gross"], 0.9)

    def test_bigquery_applies_the_same_rules(self):
        cost, failed = governance.agy_outcome_sql({"cost_usd": "C", "wtu": "W", "status": "S"})
        self.assertIn("IS_INF(C)", cost)
        self.assertLess(cost.index("IS_NAN(C)"), cost.index("ROUND(C"))    # not finite is ruled out before rounding
        self.assertIn("IFNULL(NULLIF(UPPER(TRIM(S)), ''), 'OK') != 'OK'", failed)
        self.assertIn("IFNULL(W, 0) <= 0", failed)
        self.assertEqual(governance.agy_outcome_sql({}), ("0.0", "FALSE"))   # a table from before these columns
        ctx = support.FakeCtx(settings=support.make_settings(governance={"usage_source": "bigquery"}))
        src = mock.Mock(label="bigquery:x")
        src.cte.return_value = "s AS (SELECT 1)"
        fields = {"model": "m", "total": "tt", "prompt": "p", "candidates": "c", "ts": "ts", "cost_usd": "C", "wtu": "W",
                  "status": "S"}
        row = {"day": DAY, "model": "x", "tokens": 30, "prompt": 20, "cand": 10, "r_cost": 0.4, "r_tokens": 15,
               "r_prompt": 10, "r_cand": 5}
        with mock.patch.object(ctx, "audit_source", return_value=src), \
                mock.patch.object(governance, "agy_fields", return_value=fields), \
                mock.patch.object(ctx, "query", return_value=[row]) as query:
            now = dt.datetime(2026, 11, 18, tzinfo=dt.timezone.utc)
            out, _label = finops._agy_daily_model_tokens(ctx, now - dt.timedelta(days=2), now, "UTC")
        sql = query.call_args[0][0]
        self.assertIn("AND NOT %s" % failed, sql)
        self.assertIn("SUM(IF(cost > 0, tokens, 0))", sql)
        self.assertEqual(out[(DAY, "x")], {"tokens": 30, "prompt": 20, "cand": 10, "reported": {
            "tokens": 15, "prompt": 10, "cand": 5, "costUsd": 0.4}})


# ---------------------------------------------------------------------------------------------------------------
# Scripts, configuration and the page
# ---------------------------------------------------------------------------------------------------------------

class ScriptsAndConfigTest(unittest.TestCase):
    def read(self, *parts):
        with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
            return fh.read()

    def test_the_hub_upgrade_leaves_the_usage_source_of_the_caps_api_alone(self):
        """deploy.sh never installs the Caps API; it only upgrades one in place. --update-env-vars keeps every variable it
        does not name, so USAGE_SOURCE survives as long as nothing here sets, clears or replaces the environment."""
        text = self.read("scripts", "deploy.sh")
        body = text[text.index("maybe_upgrade_hub_caps_api() {"):text.index("\nmaybe_upgrade_hub_caps_api ||")]
        updates = re.findall(r"gcloud run (?:services|jobs) update .*?--quiet", body, re.S)
        self.assertGreaterEqual(len(updates), 2)
        for cmd in updates:
            self.assertIn("--update-env-vars", cmd)
        for word in ("--set-env-vars", "--clear-env-vars", "--remove-env-vars", "--env-vars-file", "USAGE_SOURCE"):
            self.assertNotIn(word, body)

    def test_defaults(self):
        ag = config.DEFAULTS["governance"]["antigravity"]
        self.assertEqual((ag["group_resolution"], ag["user_warning_thresholds"]), ("", []))

    def test_every_server_sentence_of_the_new_module_is_translated(self):
        keys = set(_extract_ko_keys(KO_PATH.read_text(encoding="utf-8")))
        for text in (caps_requests.DECIDED, caps_requests.CLASHED, caps_requests.BLOCKED, caps_requests.UNREADABLE,
                     "This request no longer exists.", "Enter an approved amount above zero."):
            self.assertIn(text, keys)
        src = self.read("src", "web", "assets", "js", "pages", "_cap_requests.js")
        for block in re.findall(r"^const \w+_LABELS = \{(.*?)\};$", src, re.S | re.M):
            for label in re.findall(r": '([^']+)'", block):
                self.assertIn(label, keys)

    def test_no_invented_self_service_page(self):
        """The console has no page of a person's own usage, so nobody can file a request here for anyone."""
        self.assertNotIn(("POST", "/api/v1/governance/antigravity/cap-requests"), app_module.ROUTER.routes)


GJS = """
class Node {}
const mk = (tag) => Object.assign(new Node(), {
  tag, children: [], attrs: {}, style: { setProperty() {} }, dataset: {}, listeners: {}, textContent: '', isConnected: true,
  classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
  setAttribute(k, v) { this.attrs[k] = String(v); }, getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; },
  hasAttribute(k) { return k in this.attrs; }, removeAttribute(k) { delete this.attrs[k]; },
  addEventListener(k, f) { (this.listeners[k] = this.listeners[k] || []).push(f); }, removeEventListener() {},
  appendChild(c) { this.children.push(c); return c; }, append(...c) { c.forEach((x) => this.appendChild(x)); },
  replaceChildren(...c) { this.children = [...c]; }, querySelector() { return null; }, querySelectorAll() { return []; },
  focus() {}, showModal() {}, close() {}, remove() {}, closest() { return null; }, matches() { return false; },
  get firstChild() { return this.children[0] || null; },
});
globalThis.Node = globalThis.Element = globalThis.HTMLElement = Node;
globalThis.document = {
  documentElement: mk('html'), body: mk('body'), createElement: mk, createElementNS: (n, t) => mk(t),
  createTextNode: (t) => Object.assign(new Node(), { textContent: String(t), children: [] }),
  createDocumentFragment: () => mk('f'), querySelector: () => null, querySelectorAll: () => [], getElementById: () => null,
  addEventListener() {}, title: '',
};
Object.assign(globalThis, {   // window is globalThis in gjs
  location: { origin: 'http://x', hash: '', search: '' }, addEventListener() {}, dispatchEvent() {},
  matchMedia: () => ({ matches: false, addEventListener() {} }), localStorage: { getItem: () => null, setItem() {} },
});
globalThis.navigator = { platform: 'Linux', userAgent: 'gjs', language: 'en' };
globalThis.requestAnimationFrame = () => 0;
const ok = (c, m) => { if (!c) throw new Error('ASSERT: ' + m); };
const text = (e) => (e ? (e.textContent || '') + (e.children || []).map(text).join(' ') : '');
const find = (e, f) => (f(e) ? e : (e.children || []).map((c) => find(c, f)).find(Boolean));
const root = 'file://' + JS_ROOT + '/';
const shared = await import(root + 'pages/_shared.js');
const accounts = await import(root + 'pages/_accounts.js');
const reqs = await import(root + 'pages/_cap_requests.js');
const wtu = await import(root + 'pages/wtu.js');
const comp = await import(root + 'core/components.js');
const { fmt, setTimezone } = await import(root + 'core/format.js');
const { toCsv } = await import(root + 'core/dom.js');

// Metering: unknown and zero stay silent under an amount, and are "dash" and "0" in a table.
const none = { failedRequests: null, providerMetering: null };
const zero = { failedRequests: 0, providerMetering: { requests: 0, tokens: 0, wtu: 0, costUsd: 0 } };
const some = { failedRequests: 3, providerMetering: { requests: 2, tokens: 9, wtu: 1234, costUsd: 0.5 } };
ok(shared.meteringLine(none) === null && shared.meteringLine(zero) === null && shared.meteringLine(null) === null, 'silent');
ok(/WTU/.test(text(shared.meteringLine(some))) && /3 failed/.test(text(shared.meteringLine(some))), 'line');
ok(shared.meteringColumns([none, {}]).length === 0, 'an older Caps API gets no columns');
const cols = shared.meteringColumns([none, zero, some]);
ok(cols.length === 3, 'columns');
ok(text(cols[0].render(zero)) + cols[0].render(zero) !== '' && String(cols[0].render(zero)) === '0', 'zero is 0');
ok(text(cols[1].render(none)) === '\\u2014', 'null is a dash');
ok(toCsv(cols, [none, zero, some]).split('\\r\\n').slice(1).join('|') === ',,|0,0,0|3,1234,0.5', 'csv ' + toCsv(cols, [none, zero, some]));
ok(text(shared.costBasisBadge('server_reported')) === 'Google-logged cost', 'badge');
ok(shared.ruleSourceLabel('group:a+group:b', [{ id: 'a', name: 'Alpha', priority: 5 }]) === 'Groups: Alpha (#5), b', 'two groups');
ok(shared.ruleSourceLabel('group:a', [{ id: 'a', name: 'Alpha' }]) === 'Group: Alpha', 'one group');

// exportOnly columns are not on the page.
const tbl = comp.dataTable({ columns: [{ key: 'a', label: 'AAA' }, { key: 'b', label: 'BBB', exportOnly: true }], rows: [{ a: 1, b: 2 }], searchable: false });
ok(text(tbl).includes('AAA') && !text(tbl).includes('BBB'), 'exportOnly');
const bar = comp.tabs([{ id: 'x', label: 'X', count: 1 }, { id: 'y', label: 'Y' }], 'x', () => {});
bar.setCount('x', 7, 'warning'); bar.setCount('nope', 1);
ok(text(bar).includes('7'), 'tab count');

// Warning levels and what the editor sends.
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
ok(same(accounts.parseLevels('90, 75,75'), [75, 90]) && same(accounts.parseLevels(' '), []) && same(accounts.parseLevels('70%'), [70]), 'levels');
['0', '101', 'x', '7.5', '1 2 3 4 5 6', '-5'].forEach((bad) => ok(accounts.parseLevels(bad) === null, 'bad level ' + bad));
ok(accounts.groupWarningFields({}, {}) === null, 'hidden for an older Caps API');
const f = { groupResolution: true, warningThresholds: true };
const fields = accounts.groupWarningFields({ groupResolution: 'priority', userWarningThresholds: [75, 90] }, f);
ok(same(fields.read(), { values: {} }), 'unchanged values are not sent');
const select = find(fields.el, (e) => e.tag === 'select');
select.listeners.change[0]({ target: { value: 'strictest' } });
const input = find(fields.el, (e) => e.tag === 'input');
input.value = '';
ok(same(fields.read(), { values: { group_resolution: 'strictest', user_warning_thresholds: [] } }), 'changed values');
input.value = '120';
ok(fields.read().error, 'invalid level');

// Requests.
let n = 0;
const key = reqs.keyKeeper(() => { n += 1; return 'k' + n; });
ok(key({ a: 1 }) === 'k1' && key({ a: 1 }) === 'k1' && key({ a: 2 }) === 'k2', 'one key per decision');
ok(same(reqs.readApproval({ costCap: '12.5' }), { approved: { costCap: 12.5 } }), 'amount');
[{ costCap: '0' }, { costCap: '' }, { costCap: 'x' }, { tokenCap: '1.5' }, { costCap: '-1' }, {}].forEach((v) => ok(reqs.readApproval(v).error, JSON.stringify(v)));
ok(reqs.capAmounts({ tokenCap: 0, costCap: null }, 'USD') === 'Token cap: No limit', 'zero is no limit: ' + reqs.capAmounts({ tokenCap: 0 }, 'USD'));
const row = { id: 'cr_1', email: 'a@example.com', requested: { costCap: 5 }, current: { costCap: 1 }, currency: 'USD', reason: '<img src=x>', status: 'open' };
const columns = reqs.requestColumns(() => {});
const actions = columns[columns.length - 1];
ok(actions.render(row).children.length === 3 && actions.render({ ...row, status: 'approved' }) === null, 'actions only while open');
ok(find(columns[2].render(row), (e) => (e.textContent || '').includes('<img src=x>')) && !find(columns[2].render(row), (e) => e.tag === 'img'), 'server text stays text');

// WTU: an active pool with an estimated clock; the reset names the display time zone.
setTimezone('Asia/Seoul');
ok(wtu.zonedTime('2026-12-24T00:00:00Z') === fmt.dateTime('2026-12-24T00:00:00Z') + ' (Asia/Seoul)' && /09:00/.test(wtu.zonedTime('2026-12-24T00:00:00Z')), wtu.zonedTime('2026-12-24T00:00:00Z'));
ok(wtu.zonedTime(null) === '\\u2014', 'no reset');
const pool = (extra) => text(wtu.poolCard({ project: 'p', location: 'global', active: true, clock_source: 'live', next_reset: '2026-12-24T00:00:00Z', utilization_pct: 0, usage_wtu: 0, limit_wtu: 10, ...extra }, '2026-12-23T00:00:00Z'));
ok(/Shared reset for everyone/.test(pool({})) && /Asia\\/Seoul/.test(pool({})) && !/estimated/.test(pool({})), 'live pool');
ok(/Extrapolated/.test(pool({ clock_source: 'extrapolated' })) && /estimated from the 7-day cycle/.test(pool({ clock_source: 'extrapolated' })), 'estimated clock');
const agy = await import(root + 'pages/antigravity.js');
const seen = { people: 2, attachments: ['projects/<b>one</b>', 'projects/two'], firstSeenAt: '2026-12-23T00:00:00Z', lastSeenAt: '2026-12-23T01:00:00Z' };
ok(agy.externalChangeBanner(null) === null && agy.externalChangeBanner({}) === null, 'nothing seen');
ok(/2 attachment points/.test(text(agy.externalChangeBanner(seen))) && /<b>one<\\/b>/.test(text(agy.externalChangeBanner(seen))) && !find(agy.externalChangeBanner(seen), (e) => e.tag === 'b'), 'names as text');
ok(/3 attachment points/.test(text(agy.externalChangeBanner({ ...seen, attachments: 3 }))) && !/two/.test(text(agy.externalChangeBanner({ ...seen, attachments: 3 }))), 'only a number for readers');
await import(root + 'pages/users.js');
await import(root + 'pages/models.js');
ok(same(shared.sumMetering([none, zero, some, some]), { failedRequests: 6, providerMetering: { requests: 4, tokens: 18, wtu: 2468, costUsd: 1 } }), 'sum');
ok(same(shared.sumMetering([undefined, none]), none), 'unknown stays unknown');
const cb = await import(root + 'pages/chargeback.js');
ok(/Google-logged cost/.test(text(cb.basisLine({}, { costBasis: 'server_reported' }))), 'chargeback basis');
ok(!/price|cost/i.test(text(cb.basisLine({}, {}))), 'a month closed before says nothing');
const projects = (p) => text(shared.userProjectsCard({ projectsBreakdown: { currency: 'USD', projects: [{ project: 'p1', requests: 1, tokens: 2, estimatedCost: 3, ...p }] } }));
ok(/3 failed/.test(projects(some)) && /WTU/.test(projects(some)) && !/WTU|failed/.test(projects(none)), 'projects of a person');

// Reading the list again and again keeps one listener on the page, and leaving it stops the read that is running.
const started = [];
globalThis.AbortController = class { constructor() { this.signal = { aborted: false, addEventListener() {}, removeEventListener() {} }; started.push(this.signal); } abort() { this.signal.aborted = true; } };
globalThis.fetch = () => new Promise(() => {});
const leave = [];
const list = reqs.capRequestsCard({ signal: { aborted: false, addEventListener(k, f) { leave.push(f); } } });
const status = find(list, (e) => e.tag === 'select');
['approved', 'all', 'open'].forEach((v) => status.listeners.change[0]({ target: { value: v } }));
ok(leave.length === 1, 'listeners: ' + leave.length);
const running = started.filter((x) => !x.aborted);
leave[0]();
ok(started.length >= 4 && running.length > 0 && running.every((x) => x.aborted), 'the page abort stops the read');

// A Caps API without BigQuery cannot count Gemini Enterprise: say so next to the switch that denies it.
const settings = await import(root + 'pages/settings.js');
const { store } = await import(root + 'core/state.js');
const toggle = (usageSource) => { store.boot = { capsApi: { usageSource } }; return text(settings.geAppToggle({ value: false, set() {}, editable: true }).el); };
ok(/without BigQuery/.test(toggle('logging')) && !/without BigQuery/.test(toggle('bigquery')) && !/without BigQuery/.test(toggle(null)), 'usage source note');
print('GJS_FEATURES_OK');
"""


class PageTest(unittest.TestCase):
    def test_page_functions(self):
        gjs = shutil.which("gjs")
        if not gjs:
            self.skipTest("gjs not available")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "features.mjs")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(GJS.replace("JS_ROOT", json.dumps(JS_ROOT)))
            proc = subprocess.run([gjs, "-m", path], text=True, capture_output=True, timeout=60)
        self.assertIn("GJS_FEATURES_OK", proc.stdout, proc.stderr[-3000:])


if __name__ == "__main__":
    unittest.main()
