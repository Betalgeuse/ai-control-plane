"""scripts/migrate_acp_to_caps.py (S5) and scripts/acp_freeze_enforcement.sh (S3) against fakes: the offline fake
Caps API and a fake gcloud on PATH. Nothing here talks to Google Cloud."""

import datetime as dt
import importlib.util
import io
import json
import os
import stat
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr

import support  # noqa: F401  (puts src/ on sys.path)
from fake_caps_api import API_KEY, FakeCapsState, start_fake_caps

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
MIGRATE = os.path.join(ROOT, "scripts", "migrate_acp_to_caps.py")
FREEZE = os.path.join(ROOT, "scripts", "acp_freeze_enforcement.sh")
NOW = dt.datetime.now(dt.timezone.utc)


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def load_migrate():
    spec = importlib.util.spec_from_file_location("migrate_acp_to_caps", MIGRATE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def settings_doc(currency="", mode="auto"):
    later = iso(NOW + dt.timedelta(days=5))
    earlier = iso(NOW - dt.timedelta(days=1))
    return {
        "overrides": {"governance": {"antigravity": {"cap_model": "period", "token_cap": 1000, "cost_cap": 5,
                                                     "currency": currency, "period": "monthly",
                                                     "reset_timezone": "UTC", "enforcement_mode": mode,
                                                     "enforcement_backend": "iam_deny"}}},
        "governance": {
            "exceptions": [
                {"email": "allow@example.com", "type": "allow", "until": later, "note": "launch"},
                {"email": "limit@example.com", "type": "limit", "tokenCap": 500, "costCap": 2800.0,
                 "paidBudget": 20, "until": None, "note": ""},
                {"email": "credit@example.com", "type": "limit", "paidBudget": 30, "creditMonth": 10},
                {"email": "block@example.com", "type": "block", "until": None, "note": "left"},
                {"email": "old@example.com", "type": "allow", "until": earlier},
            ],
            "suspensions": [
                {"email": "susp@example.com", "since": earlier, "until": later, "trigger": "auto"},
                {"email": "approved@example.com", "since": earlier, "until": later, "trigger": "review",
                 "approved": True},
                {"email": "ended@example.com", "since": earlier, "until": earlier, "trigger": "auto"},
            ],
            "deny": {"policyId": "ai-control-plane-caps",
                     "attachments": ["cloudresourcemanager.googleapis.com/projects/demo-project"]},
        },
    }


BUDGETS = {"nodes": [
    {"id": "b_1", "scope": "project", "project": "demo-project", "monthlyPaidUsd": 25, "action": "hard_cap",
     "thresholds": [100]},
    {"id": "b_2", "scope": "unit", "unitId": "u_00000000aa", "monthlyPaidUsd": 10, "action": "suspend",
     "thresholds": [100]},
]}


class MigrateTest(unittest.TestCase):
    def setUp(self):
        self.mod = load_migrate()
        self.server, self.state, self.base = start_fake_caps(FakeCapsState())
        self.tmp = tempfile.TemporaryDirectory()
        os.makedirs(os.path.join(self.tmp.name, "aux"))
        self.settings_path = os.path.join(self.tmp.name, "settings.json")
        self.write(settings_doc())
        with open(os.path.join(self.tmp.name, "aux", "budgets.json"), "w", encoding="utf-8") as fh:
            json.dump(BUDGETS, fh)
        self.env = {"CAPS_API_BASE_URL": self.base, "CAPS_API_KEY": API_KEY}

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def write(self, doc):
        with open(self.settings_path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)

    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stderr(err):
            code = self.mod.main(["--settings", self.settings_path] + list(args), environ=self.env, out=out)
        text = out.getvalue() + err.getvalue()
        self.assertNotIn(API_KEY, text)          # the key is never printed
        return code, out.getvalue(), err.getvalue()

    def test_dry_run_prints_the_plan_and_sends_nothing(self):
        code, out, _ = self.run_main()
        self.assertEqual(code, 0)
        self.assertEqual(self.state.writes, [])
        self.assertIn("dry run: nothing was sent", out)
        self.assertIn("PUT    /v1/caps/users/allow%40example.com", out)
        self.assertIn("POST   /v1/users/susp%40example.com/block", out)
        self.assertIn("pass --apply-policy", out)
        self.assertIn("unit budget u_00000000aa stays in the control plane", out)
        self.assertIn("acp_freeze_enforcement.sh --delete", out)

    def test_plan_contents(self):
        doc = settings_doc()
        plan = self.mod.build_plan(doc, BUDGETS, {"currency": "USD"}, {}, {})
        by = {(s["method"], s["path"]): s for s in plan["steps"]}
        allow = by[("PUT", "/v1/caps/users/allow%40example.com")]["body"]
        self.assertEqual(allow["type"], "allow")
        self.assertIn("until", allow)
        limit = by[("PUT", "/v1/caps/users/limit%40example.com")]["body"]
        self.assertEqual((limit["token_cap"], limit["cost_cap"]), (500, 2800.0))   # same currency (empty = Caps)
        self.assertEqual(by[("PUT", "/v1/caps/users/block%40example.com")]["body"]["type"], "block")
        self.assertIn(("POST", "/v1/users/block%40example.com/block"), by)
        susp = by[("POST", "/v1/users/susp%40example.com/block")]["body"]
        self.assertEqual(susp["until"], doc["governance"]["suspensions"][0]["until"])
        self.assertIn(("POST", "/v1/users/approved%40example.com/block"), by)
        self.assertNotIn(("POST", "/v1/users/ended%40example.com/block"), by)
        self.assertNotIn(("PUT", "/v1/caps/users/old%40example.com"), by)          # expired rule
        self.assertNotIn(("PUT", "/v1/caps/users/credit%40example.com"), by)       # credit terms only
        project = by[("PUT", "/v1/caps/projects/demo-project")]["body"]
        self.assertEqual(project, {"monthly_usd": 25.0, "action": "hard_cap", "apply": False, "dryRun": False})
        self.assertFalse(any(s["path"] == "/v1/caps/policy" for s in plan["steps"]))

    def test_cost_caps_in_another_currency(self):
        doc = settings_doc(currency="KRW")
        plan = self.mod.build_plan(doc, {}, {"currency": "USD"}, {}, {})
        limit = next(s for s in plan["steps"] if s["target"] == "limit@example.com")
        self.assertNotIn("cost_cap", limit["body"])
        self.assertIn("--cost-fx", limit["warning"])
        plan = self.mod.build_plan(doc, {}, {"currency": "USD"}, {}, {}, cost_fx=1400.0)
        limit = next(s for s in plan["steps"] if s["target"] == "limit@example.com")
        self.assertEqual(limit["body"]["cost_cap"], 2.0)

    def test_apply_then_rerun_is_idempotent(self):
        code, out, _ = self.run_main("--apply")
        self.assertEqual(code, 0, out)
        self.assertIn("allow@example.com", self.state.rules)
        self.assertEqual(self.state.rules["block@example.com"]["type"], "block")
        self.assertIn("susp@example.com", self.state.blocks)
        self.assertIsNotNone(self.state.blocks["susp@example.com"]["until"])
        self.assertIn("demo-project", self.state.project_caps)
        self.assertRegex(out, r"applied \d+/\d+ PUT /v1/caps/users/allow%40example.com \(request req_\d{4}\)")
        policy_writes = [w for w in self.state.writes if w[1] == "/v1/caps/policy"]
        self.assertEqual(policy_writes, [])                  # never without --apply-policy
        before = len(self.state.writes)
        code, out, _ = self.run_main("--apply")
        self.assertEqual(code, 0)
        self.assertIn("0 call(s)", out)
        self.assertEqual(len(self.state.writes), before)

    def test_apply_policy_overwrites_only_when_asked(self):
        code, _, _ = self.run_main("--apply", "--apply-policy")
        self.assertEqual(code, 0)
        put = [w for w in self.state.writes if w[1] == "/v1/caps/policy"]
        self.assertEqual(len(put), 1)
        self.assertEqual(put[0][2]["token_cap"], 1000)
        self.assertEqual(put[0][2]["metered_surfaces"], ["antigravity"])
        self.assertEqual(put[0][2]["enforcement_mode"], "auto")

    def test_a_service_is_never_newly_turned_on_by_the_script(self):
        ag = {"overrides": {"governance": {"antigravity": {"deny_agent_platform": True, "token_cap": 1000}}}}
        plan = self.mod.build_plan(ag, {}, dict(self.state.policy), {}, {}, apply_policy=True)
        put = next(s for s in plan["steps"] if s["path"] == "/v1/caps/policy")
        self.assertNotIn("default_block_services", put["body"])
        self.assertNotIn("metered_surfaces", put["body"])
        self.assertIn("gemini_platform", next(s["reason"] for s in plan["skipped"] if s["what"] == "policy services"))
        # Already on in the Caps policy: nothing is added, so the policy is written as before.
        policy = dict(self.state.policy, default_block_services=["antigravity", "gemini_platform"])
        plan = self.mod.build_plan(ag, {}, policy, {}, {}, apply_policy=True)
        put = next(s for s in plan["steps"] if s["path"] == "/v1/caps/policy")
        self.assertEqual(put["body"]["default_block_services"], ["antigravity", "gemini_platform"])

    def test_a_failed_call_stops_with_exit_1(self):
        self.state.fail(503, times=1, path_prefix="/v1/caps/users/")
        code, out, _ = self.run_main("--apply")
        self.assertEqual(code, 1)
        self.assertIn("FAILED 1/", out)

    def test_input_errors(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(self.mod.main(["--settings", "/nope/settings.json"], environ=self.env, out=out), 2)
            self.assertEqual(self.mod.main(["--settings", self.settings_path], environ={}, out=out), 2)
        self.assertIn("CAPS_API_KEY", err.getvalue())

    def test_gcs_locations(self):
        seen = []

        def reader(bucket, obj):
            seen.append((bucket, obj))
            if obj.endswith("settings.json"):
                return json.dumps(settings_doc()).encode("utf-8")
            return None
        self.assertEqual(self.mod.default_budgets_location("gs://b/control-plane/settings.json"),
                         "gs://b/control-plane/aux/budgets.json")
        out = io.StringIO()
        code = self.mod.main(["--settings", "gs://b/control-plane/settings.json"], environ=self.env,
                             gcs_reader=reader, out=out)
        self.assertEqual(code, 0)
        self.assertEqual(seen, [("b", "control-plane/settings.json"), ("b", "control-plane/aux/budgets.json")])

    def test_json_output(self):
        code, out, _ = self.run_main("--json")
        self.assertEqual(code, 0)
        plan = json.loads(out.split("dry run:")[0])
        self.assertIn("steps", plan)


class FreezeScriptTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log = os.path.join(self.tmp.name, "gcloud.log")
        self.gcloud = os.path.join(self.tmp.name, "gcloud")
        with open(self.gcloud, "w", encoding="utf-8") as fh:
            fh.write("#!/usr/bin/env bash\necho \"$*\" >> \"%s\"\n" % self.log)
        os.chmod(self.gcloud, os.stat(self.gcloud).st_mode | stat.S_IEXEC)
        self.settings = os.path.join(self.tmp.name, "settings.json")
        with open(self.settings, "w", encoding="utf-8") as fh:
            json.dump(settings_doc(mode="auto"), fh)

    def tearDown(self):
        self.tmp.cleanup()

    def run_script(self, *args):
        env = dict(os.environ, GCLOUD=self.gcloud)
        return subprocess.run(["bash", FREEZE, "--project", "demo-project", "--settings", self.settings] + list(args),
                              capture_output=True, text=True, env=env, timeout=60, check=False)

    def calls(self):
        if not os.path.exists(self.log):
            return []
        with open(self.log, encoding="utf-8") as fh:
            return [line.strip() for line in fh if line.strip()]

    def mode(self):
        with open(self.settings, encoding="utf-8") as fh:
            return json.load(fh)["overrides"]["governance"]["antigravity"]["enforcement_mode"]

    def test_dry_run_prints_and_runs_nothing(self):
        res = self.run_script()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.calls(), [])
        self.assertEqual(self.mode(), "auto")
        out = res.stdout
        self.assertIn("(dry run)", out)
        self.assertIn("scheduler jobs pause ai-control-plane-enforcer --location=asia-northeast3", out)
        self.assertIn("pubsub subscriptions modify-push-config ai-control-plane-agy-usage-push --push-endpoint=",
                      out)
        self.assertNotIn("delete", "\n".join(line for line in out.splitlines() if line.startswith("+")))
        self.assertIn("pass --delete", out)

    def test_dry_run_with_delete_lists_the_deletions(self):
        res = self.run_script("--delete", "--sink-projects", "linked-project1")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.calls(), [])
        out = res.stdout
        self.assertIn("scheduler jobs delete ai-control-plane-enforcer", out)
        self.assertIn("pubsub subscriptions delete ai-control-plane-agy-usage-push", out)
        self.assertIn("logging sinks delete ai-control-plane-agy-usage --project=linked-project1", out)
        self.assertIn("iam policies delete ai-control-plane-caps "
                      "--attachment-point=cloudresourcemanager.googleapis.com%2Fprojects%2Fdemo-project", out)

    def test_apply_runs_only_the_reversible_steps(self):
        res = self.run_script("--apply")
        self.assertEqual(res.returncode, 0, res.stderr)
        calls = self.calls()
        self.assertEqual(self.mode(), "manual")
        self.assertTrue(any(c.startswith("scheduler jobs pause ai-control-plane-enforcer") for c in calls))
        self.assertTrue(any(c.startswith("pubsub subscriptions modify-push-config") for c in calls))
        self.assertFalse(any(" delete " in " %s " % c for c in calls))

    def test_invalid_arguments(self):
        env = dict(os.environ, GCLOUD=self.gcloud)
        res = subprocess.run(["bash", FREEZE], capture_output=True, text=True, env=env, timeout=60, check=False)
        self.assertEqual(res.returncode, 2)
        res = self.run_script("--service", "Bad Name")
        self.assertEqual(res.returncode, 2)
        self.assertEqual(self.calls(), [])


# Fake gcloud for the gs:// settings document and the deny policy deletions: the object lives in FAKE_OBJECT with its
# generation in FAKE_OBJECT.gen; `storage cp ... --if-generation-match=N` fails (precondition) unless N is current,
# FAKE_CONCURRENT_WRITE bumps the generation after the first read (a concurrent save), and `iam policies delete` answers
# per attachment point from FAKE_DENY (JSON: point -> "ok" | "notfound" | "error"); with FAKE_MUTATE_FILE, every
# deletion also adds an attachment point to that settings file (another writer recording a new point meanwhile).
FAKE_GCS_GCLOUD = """#!/usr/bin/env python3
import json, os, shutil, sys
args = sys.argv[1:]
with open(os.environ["FAKE_GCLOUD_LOG"], "a", encoding="utf-8") as fh:
    fh.write(" ".join(args) + "\\n")
obj = os.environ["FAKE_OBJECT"]
gen_file = obj + ".gen"
gen = int(open(gen_file).read())
if args[:3] == ["storage", "objects", "describe"]:
    print(gen)
    sys.exit(0)
if args[:2] == ["storage", "cat"]:
    want = args[2].rsplit("#", 1)[1] if "#" in args[2] else str(gen)
    if want != str(gen):
        sys.exit("no such generation")
    sys.stdout.write(open(obj, encoding="utf-8").read())
    if os.environ.get("FAKE_CONCURRENT_WRITE") == "1":
        open(gen_file, "w").write(str(gen + 1))
    sys.exit(0)
if args[:2] == ["storage", "cp"]:
    match = [a for a in args if a.startswith("--if-generation-match=")]
    if not match or match[0].split("=", 1)[1] != str(gen):
        sys.exit("ERROR: HTTPError 412: At least one of the pre-conditions you specified did not hold.")
    shutil.copyfile(args[2], obj)
    open(gen_file, "w").write(str(gen + 1))
    sys.exit(0)
if args[:3] == ["iam", "policies", "delete"]:
    if os.environ.get("FAKE_MUTATE_FILE"):
        doc = json.load(open(os.environ["FAKE_MUTATE_FILE"], encoding="utf-8"))
        doc["governance"]["deny"]["attachments"].append("cloudresourcemanager.googleapis.com/projects/new-project")
        json.dump(doc, open(os.environ["FAKE_MUTATE_FILE"], "w", encoding="utf-8"))
    point = [a for a in args if a.startswith("--attachment-point=")][0].split("=", 1)[1].replace("%2F", "/")
    answer = json.loads(os.environ.get("FAKE_DENY", "{}")).get(point, "ok")
    if answer == "notfound":
        sys.exit("ERROR: (gcloud.iam.policies.delete) NOT_FOUND: Requested entity was not found.")
    if answer == "error":
        sys.exit("ERROR: (gcloud.iam.policies.delete) PERMISSION_DENIED: Permission denied.")
sys.exit(0)
"""


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


class FreezeDenyRecordTest(unittest.TestCase):
    """--delete --apply removes the recorded deny attachment points (governance.deny) from the settings document once
    the policy is gone at every recorded point (deleted or NOT_FOUND), with a generation precondition, so a concurrent
    save is never overwritten; a failed deletion keeps the record, and a dry run only says what it would do."""

    POINTS = ["cloudresourcemanager.googleapis.com/projects/demo-project",
              "cloudresourcemanager.googleapis.com/projects/linked-project1"]

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log = os.path.join(self.tmp.name, "gcloud.log")
        self.gcloud = os.path.join(self.tmp.name, "gcloud")
        with open(self.gcloud, "w", encoding="utf-8") as fh:
            fh.write(FAKE_GCS_GCLOUD)
        os.chmod(self.gcloud, os.stat(self.gcloud).st_mode | stat.S_IEXEC)
        self.obj = os.path.join(self.tmp.name, "object.json")
        doc = settings_doc(mode="manual")
        doc["governance"]["deny"]["attachments"] = list(self.POINTS)
        with open(self.obj, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        with open(self.obj + ".gen", "w", encoding="utf-8") as fh:
            fh.write("41")

    def tearDown(self):
        self.tmp.cleanup()

    def run_script(self, *args, settings="gs://demo-bucket/control-plane/settings.json", **env_extra):
        env = dict(os.environ, GCLOUD=self.gcloud, FAKE_GCLOUD_LOG=self.log, FAKE_OBJECT=self.obj, **env_extra)
        return subprocess.run(["bash", FREEZE, "--project", "demo-project", "--settings", settings] + list(args),
                              capture_output=True, text=True, env=env, timeout=60, check=False)

    def calls(self):
        if not os.path.exists(self.log):
            return []
        with open(self.log, encoding="utf-8") as fh:
            return [line.strip() for line in fh if line.strip()]

    def doc(self):
        with open(self.obj, encoding="utf-8") as fh:
            return json.load(fh)

    def generation(self):
        with open(self.obj + ".gen", encoding="utf-8") as fh:
            return int(fh.read())

    def test_deleted_or_not_found_everywhere_clears_the_record_with_a_precondition(self):
        res = self.run_script("--delete", "--apply", FAKE_DENY=json.dumps({self.POINTS[1]: "notfound"}))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertNotIn("deny", self.doc()["governance"])
        # Everything else in the document is kept.
        self.assertEqual(len(self.doc()["governance"]["exceptions"]), 5)
        self.assertIn("not found (already gone)", res.stdout)
        self.assertIn("removed governance.deny (2 attachment point(s))", res.stdout)
        calls = self.calls()
        self.assertIn("storage cat gs://demo-bucket/control-plane/settings.json#41 --project=demo-project", calls)
        writes = [c for c in calls if c.startswith("storage cp ")]
        self.assertEqual(len(writes), 1, calls)
        self.assertTrue(writes[0].endswith("gs://demo-bucket/control-plane/settings.json --if-generation-match=41 "
                                           "--project=demo-project"), writes[0])
        self.assertEqual(self.generation(), 42)
        # Deletions run before the record is touched.
        first_write = calls.index(writes[0])
        self.assertTrue(all(i < first_write for i, c in enumerate(calls) if c.startswith("iam policies delete")))

    def test_a_failed_deletion_keeps_the_record(self):
        res = self.run_script("--delete", "--apply", FAKE_DENY=json.dumps({self.POINTS[0]: "error"}))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("failed: ERROR: (gcloud.iam.policies.delete) PERMISSION_DENIED", res.stdout)
        self.assertIn("kept: the policy could not be confirmed gone at every recorded point", res.stdout)
        self.assertEqual(self.doc()["governance"]["deny"]["attachments"], self.POINTS)
        self.assertFalse([c for c in self.calls() if c.startswith("storage cp ")])
        self.assertEqual(self.generation(), 41)

    def test_a_concurrent_save_is_never_overwritten(self):
        res = self.run_script("--delete", "--apply", FAKE_CONCURRENT_WRITE="1")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("changed since it was read or the write was refused", res.stderr)
        self.assertEqual(self.doc()["governance"]["deny"]["attachments"], self.POINTS)

    def test_a_changed_record_is_left_alone(self):
        local = os.path.join(self.tmp.name, "local.json")
        with open(self.obj, encoding="utf-8") as src, open(local, "w", encoding="utf-8") as dst:
            dst.write(src.read())
        res = self.run_script("--delete", "--apply", settings=local, FAKE_MUTATE_FILE=local)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("kept: the recorded attachment points changed since this script read them", res.stdout)
        self.assertEqual(len(load_json(local)["governance"]["deny"]["attachments"]), 4)  # 2 recorded + 1 per deletion

    def test_dry_run_only_says_what_it_would_do(self):
        res = self.run_script("--delete")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("## 6. Remove the recorded attachment points (governance.deny)", res.stdout)
        self.assertIn("with --apply, once the policy is deleted or NOT_FOUND at all 2 point(s): remove governance.deny",
                      res.stdout)
        self.assertFalse([c for c in self.calls() if c.startswith(("storage cp", "iam policies delete"))])
        self.assertEqual(self.doc()["governance"]["deny"]["attachments"], self.POINTS)
        self.assertEqual(self.generation(), 41)
        # --delete also lists the topic and the enforcement job of the retired engine.
        self.assertIn("pubsub topics delete ai-control-plane-agy-usage --project=demo-project", res.stdout)
        self.assertIn("run jobs delete ai-control-plane-enforcer --region=asia-northeast3", res.stdout)

    def test_local_settings_file_is_cleared_too(self):
        local = os.path.join(self.tmp.name, "local.json")
        with open(self.obj, encoding="utf-8") as src, open(local, "w", encoding="utf-8") as dst:
            dst.write(src.read())
        res = self.run_script("--delete", "--apply", settings=local)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertNotIn("deny", load_json(local)["governance"])
        self.assertFalse([c for c in self.calls() if c.startswith("storage ")])


if __name__ == "__main__":
    unittest.main()
