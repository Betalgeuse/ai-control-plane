"""Contract test: every Caps API operation the control plane calls exists in the Caps OpenAPI document (v1.4.9, copied
to tests/unit/fixtures/caps_api_openapi.yaml), and every query parameter it sends is declared for that operation."""

import os
import re
import unittest

import yaml

import support
from fake_caps_api import API_KEY, FakeCapsState, fact, start_fake_caps

from controlplane import timeutil
from controlplane.caps_client import CapsClient
from controlplane.services import (caps_budgets, caps_chargeback, caps_control, caps_governance, caps_groups,
                                   caps_identity, caps_policy, caps_requests, caps_usage, caps_wtu)

SPEC_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "caps_api_openapi.yaml")
# Writes exercised by the client tests (test_caps_client.py).
CLIENT_WRITES = (("PUT", "/v1/caps/policy"), ("POST", "/v1/users/{email}/block"))
# Body fields the Caps API v1.4.9/v1.7.2 implementation accepts beyond the v1.6.0 OpenAPI fixture (custom periods and
# runtime workspace_timezone sync).
KNOWN_UNDECLARED = {("PUT", "/v1/caps/policy"): {"cycle_days", "cycle_start", "workspace_timezone"}}
# Every Caps API operation the control plane calls (S2 reads, S4 writes, S7 chargeback, groups).
DECLARED = tuple(caps_usage.ENDPOINTS) + tuple(caps_governance.ENDPOINTS) + tuple(caps_groups.ENDPOINTS) + \
    tuple(caps_budgets.ENDPOINTS) + tuple(caps_chargeback.ENDPOINTS) + tuple(caps_control.ENDPOINTS) + \
    tuple(caps_wtu.ENDPOINTS) + tuple(caps_identity.ENDPOINTS) + tuple(caps_policy.ENDPOINTS) + \
    tuple(caps_requests.ENDPOINTS)


def load_spec():
    with open(SPEC_PATH, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def operations(spec):
    """{(METHOD, template): {query parameter names}} with $ref parameters resolved."""
    shared = (spec.get("components") or {}).get("parameters") or {}
    out = {}
    for template, item in (spec.get("paths") or {}).items():
        for method, op in (item or {}).items():
            if method.lower() not in ("get", "put", "post", "delete", "patch") or not isinstance(op, dict):
                continue
            names = set()
            for param in (item.get("parameters") or []) + (op.get("parameters") or []):
                if isinstance(param, dict) and "$ref" in param:
                    param = shared.get(param["$ref"].rsplit("/", 1)[-1]) or {}
                if isinstance(param, dict) and param.get("in") == "query":
                    names.add(param.get("name"))
            out[(method.upper(), template)] = names
    return out


def body_properties(spec, method, template):
    """The declared request body property names of an operation (None when it declares no object schema)."""
    op = spec["paths"][template][method.lower()]
    schema = (((op.get("requestBody") or {}).get("content") or {}).get("application/json") or {}).get("schema") or {}
    if "$ref" in schema:
        schema = spec["components"]["schemas"][schema["$ref"].rsplit("/", 1)[-1]]
    props = schema.get("properties")
    return set(props) if isinstance(props, dict) else None


def match(ops, method, path):
    """The (METHOD, template) a concrete path matches, or None."""
    for (m, template), _ in ops.items():
        if m != method:
            continue
        rx = "^" + re.sub(r"\\\{[^/]+?\\\}", "[^/]+", re.escape(template)) + "$"
        if re.match(rx, path):
            return (m, template)
    return None


class CapsContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = load_spec()
        cls.ops = operations(cls.spec)

    def test_fixture_is_the_v1_8_2_contract(self):
        self.assertEqual(self.spec["info"]["version"], "1.10.1")
        self.assertIn("/v1/wtu/pools", self.spec["paths"])
        self.assertIn("/v1/caps/users", self.spec["paths"])

    def test_declared_endpoints_exist(self):
        for method, template in DECLARED + CLIENT_WRITES:
            self.assertIn((method, template), self.ops, "%s %s is not in the Caps OpenAPI document" % (method,
                                                                                                     template))

    def test_every_call_made_by_the_adapters_is_in_the_contract(self):
        server, state, base = start_fake_caps(FakeCapsState())
        try:
            state.atoms.append(fact("alice@example.com", "antigravity", "gemini-3.8-flash", "2026-11-03T05:00:00Z",
                                    requests=1, input_tokens=10, output_tokens=5, client="antigravity_cli"))
            ctx = support.FakeCtx(params={"project": support.PROJECT})
            ctx.app.caps_client = CapsClient(base, API_KEY, environ={})
            rng = timeutil.parse_range({"start": "2026-11-01", "end": "2026-11-07"}, "UTC", 14)
            long_rng = timeutil.parse_range({"start": "2026-01-01", "end": "2026-10-31"}, "UTC", 14)
            ctx.range = rng
            caps_usage.user_rows(ctx, rng)
            caps_usage.user_rows(ctx, rng, email="alice@example.com")
            caps_usage.user_detail_row(ctx, rng, "alice@example.com", surface="antigravity")
            caps_usage.user_projects(ctx, rng, "alice@example.com")
            caps_usage.user_groups(ctx, "alice@example.com")
            caps_usage.usage_object(ctx, rng)
            caps_usage.client_facts(ctx, rng, "alice@example.com")
            caps_usage.model_facts(ctx, rng)
            caps_usage.facts(ctx, long_rng, "model")
            caps_usage.price_rows(ctx, 1.0)
            ctx.app.caps_client.write("PUT", "/v1/caps/policy", {"cost_cap": 1})
            ctx.app.caps_client.write("POST", "/v1/users/%s/block" % CapsClient.quote("alice@example.com"), {})
        finally:
            server.shutdown()
            server.server_close()
        self.assertTrue(state.calls)
        seen = set()
        for method, path, query in state.calls:
            hit = match(self.ops, method, path)
            self.assertIsNotNone(hit, "%s %s is not in the Caps OpenAPI document" % (method, path))
            undeclared = set(query) - self.ops[hit]
            self.assertEqual(undeclared, set(), "%s %s sends undeclared query parameters" % hit)
            seen.add(hit)
        for endpoint in caps_usage.ENDPOINTS:
            self.assertIn(endpoint, seen, "declared endpoint never exercised: %s %s" % endpoint)



class CapsWriteContractTest(unittest.TestCase):
    """Every call of the S4 write paths, groups, the S7 chargeback and the S5 migration script, made against the fake,
    is an operation of the Caps OpenAPI document; query parameters and request body fields are declared there; every
    declared endpoint is exercised; enforcement runs always send an explicit dryRun."""

    def test_every_write_path_call_is_in_the_contract(self):
        import importlib.util
        import io
        import test_caps_writes as tw
        from controlplane.security import uid_for
        from controlplane.services import chargeback, system, users

        spec = load_spec()
        ops = operations(spec)
        case = tw.CapsWriteBase("run")
        case.setUp()
        try:
            state = case.state
            state.policy.update(token_cap=1000, enforcement_mode="manual")
            ctx = case.ctx
            caps_governance.status(ctx())
            caps_governance.historical_usage(ctx(params={"days": "30", "project": "demo-project"}))
            caps_governance.exception_save(ctx(body={"email": tw.BOB, "type": "limit", "tokenCap": 9}))
            caps_governance.exception_save(ctx(body={"email": tw.CAROL, "type": "block", "note": "x"}))
            caps_governance.exception_delete(ctx(body={"email": tw.CAROL, "restoreAccess": False}))
            caps_governance.exception_delete(ctx(body={"email": tw.BOB}))
            caps_governance.review(ctx(body={"decision": "suspend", "uids": [uid_for(tw.ALICE)]}))
            caps_governance.review(ctx(body={"decision": "allow", "uids": [uid_for(tw.ALICE)]}))
            caps_governance.user_action(ctx(body={"uid": uid_for(tw.ALICE), "action": "disallow"}))
            caps_governance.user_action(ctx(body={"uid": uid_for(tw.ALICE), "action": "allow"}))
            caps_governance.enforce(ctx(body={}))
            caps_governance.enforce(ctx(body={"dryRun": True}))
            caps_governance.enforcement_status(ctx())
            caps_governance.audit_log(ctx(params={"limit": "5"}))
            caps_governance.caps_api_status(ctx())   # the health probe (GET /v1/health)
            system.settings_post(ctx(body={"section": "governance",
                                           "values": {"token_cap": 1200, "period": "weekly", "cap_scope": "total",
                                                      "exclude_included_quota": True}}))
            # Priority-based groups & bulk actions
            caps_groups.save_group(ctx(body={"id": "vip-eng", "name": "VIP Engineering", "priority": 10,
                                             "members": [tw.ALICE], "googleGroup": "vip@example.com",
                                             "capRule": {"type": "limit", "pool": "per_member", "costCap": 200}}))
            caps_groups.list_groups(ctx())
            caps_groups.discover_iam_groups(ctx())
            caps_groups.save_group(ctx(body={"id": "vip-eng", "update": True, "name": "VIP Eng Updated",
                                             "priority": 20, "members": [tw.ALICE, tw.BOB]}))
            caps_groups.update_members(ctx(body={"id": "vip-eng", "target": "members", "add": [tw.CAROL]}))
            caps_groups.update_members(ctx(body={"id": "vip-eng", "target": "exclusions", "add": [tw.CAROL]}))
            caps_groups.sync_group(ctx(body={"id": "vip-eng"}))
            caps_groups.save_group_cap(ctx(body={"id": "vip-eng",
                                                 "capRule": {"type": "limit", "pool": "shared", "costCap": 500,
                                                             "scope": "per_project",
                                                             "projectCaps": {"demo-project": {"costCap": 250}},
                                                             "reconcile": True}}))
            caps_groups.group_action(ctx(body={"id": "vip-eng", "action": "block", "reason": "audit"}))
            caps_groups.group_action(ctx(body={"id": "vip-eng", "action": "unblock", "reason": "clear"}))
            caps_groups.save_group_cap(ctx(body={"id": "vip-eng", "remove": True}))
            caps_groups.delete_group(ctx(body={"id": "vip-eng"}))
            users.access_action(ctx(body={"email": tw.ALICE, "action": "block_all"}))
            bctx = ctx(body={"nodes": [{"scope": "project", "project": "demo-project", "monthlyPaidUsd": 5,
                                        "action": "hard_cap"}]}, settings=case.settings(spend_caps=True))
            caps_budgets.save_budgets(bctx)
            caps_budgets.get_budgets(bctx)
            caps_budgets.get_spend_caps(bctx)
            bctx.body = {"dryRun": False}
            caps_budgets.apply_spend_caps(bctx)
            bctx.body = {"project": "demo-project"}
            caps_budgets.lift_spend_cap(bctx)
            bctx.body = {"nodes": []}
            caps_budgets.save_budgets(bctx)
            caps_governance.enable_vertex_logging(ctx(body={"projectId": "demo-project"}))
            chargeback.build(ctx(), "2026-11")
            caps_chargeback.governance_billing_report(ctx(params={"month": "2026-11", "project": "demo-project"}))
            mspec = importlib.util.spec_from_file_location(
                "migrate_acp_to_caps", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..",
                                                    "scripts", "migrate_acp_to_caps.py"))
            mod = importlib.util.module_from_spec(mspec)
            mspec.loader.exec_module(mod)
            policy, rows, projects = mod.caps_state(case.client)
            plan = mod.build_plan({"governance": {"suspensions": [{"email": "z@example.com",
                                                                  "until": "2999-01-01T00:00:00Z"}]}},
                                  {}, policy, rows, projects, apply_policy=True)
            self.assertEqual(mod.apply_plan(case.client, plan, out=io.StringIO()), 0)
        finally:
            case.tearDown()
        seen = set()
        for method, path, query in state.calls:
            hit = match(ops, method, path)
            self.assertIsNotNone(hit, "%s %s is not in the Caps OpenAPI document" % (method, path))
            self.assertEqual(set(query) - ops[hit], set(), "%s %s sends undeclared query parameters" % hit)
            seen.add(hit)
        for method, path, body in state.writes:
            hit = match(ops, method, path)
            props = body_properties(spec, *hit)
            if props is not None and isinstance(body, dict):
                extra = set(body) - props - KNOWN_UNDECLARED.get(hit, set())
                self.assertEqual(extra, set(), "%s %s sends undeclared body fields" % hit)
            if hit == ("POST", "/v1/caps/enforce"):
                self.assertIn("dryRun", body)          # never rely on the Caps default (a dry run)
        for endpoint in tuple(caps_governance.ENDPOINTS) + tuple(caps_groups.ENDPOINTS) + \
                tuple(caps_budgets.ENDPOINTS) + tuple(caps_chargeback.ENDPOINTS):
            self.assertIn(endpoint, seen, "declared endpoint never exercised: %s %s" % endpoint)
        self.assertIn({"dryRun": False}, state.enforce_bodies)


if __name__ == "__main__":
    unittest.main()
