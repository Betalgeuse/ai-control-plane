"""Install result report + administrator hand-off guide (scripts/lib/guide.sh, scripts/lib/install_guide.py).

Every installer run ends with install-report-YYYYMMDD-HHMM.md (or .json) in the starting directory: on success, on
blockers found by the preflight and on any error in the middle of the install. These tests cover the catalog
classification, owner grouping and mail drafts, secret masking, the re-run command and the scripts end to end against
the fake gcloud of test_scripts / test_preflight (and the fake Caps API of test_scripts).
"""

import glob
import json
import os
import shlex
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest

import support  # noqa: F401  (puts src/ on sys.path, isolates install reports)
import test_preflight
import test_scripts

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts", "lib"))
import install_guide  # noqa: E402  pylint: disable=wrong-import-position,import-error

ISSUED_LIKE = "gcpai_really_secret_value_123456"


def setUpModule():  # pylint: disable=invalid-name
    test_scripts.setUpModule()


def tearDownModule():  # pylint: disable=invalid-name
    test_scripts.tearDownModule()


def _esc(value):
    return str(value).replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n")


def write_state(tmp, events, args=(), product="acp", entry="install", mode="install"):
    state = os.path.join(tmp, "state")
    os.makedirs(state, exist_ok=True)
    lines = [("meta", "product", product), ("meta", "entry", entry), ("meta", "mode", mode),
             ("meta", "root", "/opt/ai-control-plane")]
    lines += [("arg", a) for a in args]
    lines += list(events)
    with open(os.path.join(state, "events.tsv"), "w", encoding="utf-8") as fh:
        for ev in lines:
            fh.write("\t".join(_esc(x) for x in ev) + "\n")
    return state


def reports(directory):
    return sorted(glob.glob(os.path.join(directory, "install-report-*")))


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


class CatalogTest(unittest.TestCase):
    def test_classify_maps_raw_gcloud_errors_to_the_catalog(self):
        cases = [
            ("ERROR: (gcloud.storage.buckets.create) HTTPError 412: Request violates constraint "
             "'constraints/gcp.resourceLocations'", "resource_location_denied"),
            ("Constraint constraints/gcp.restrictNonCmekServices violated for projects/p", "cmek_required"),
            ("ERROR: Request is prohibited by organization's policy. vpcServiceControlsUniqueIdentifier: X",
             "vpcsc_perimeter"),
            ("ERROR: (gcloud.run.deploy) PERMISSION_DENIED: Permission 'run.services.create' denied on resource",
             "permission_denied"),
            ("Cloud Billing is not enabled on project p", "billing_disabled"),
            ("RESOURCE_EXHAUSTED: Quota exceeded for quota metric 'Write requests'", "quota_exceeded"),
            ("could not enable required API run.googleapis.com on p", "api_not_enabled"),
            ("SERVICE_DISABLED: Cloud Build API has not been used in project 123", "api_not_enabled"),
            ("container image build failed for p: Logs are available at "
             "[https://console.cloud.google.com/cloud-build/builds/abc?project=1]", "cloud_build_failed"),
            ("Caps API https://x is not reachable or not healthy (GET /v1/health returned HTTP 503)",
             "caps_api_unhealthy"),
            ("the Caps API refused the key (GET /v1/caps/policy returned HTTP 401)", "caps_api_key_rejected"),
            ("account admin@example.org lacks required permissions on project p: or individual roles: roles/run.admin",
             "caller_missing_roles"),
            ("ERROR: (gcloud.run.deploy) violates constraint constraints/run.allowedIngress", "ingress_internal_only"),
            ("ERROR: Operation denied by org policy: ['constraints/compute.vmExternalIpAccess']", "org_policy_denied"),
            ("--vpc-network needs --vpc-subnet", "vpc_egress_subnet"),
            ("unknown argument: --frobnicate", "invalid_input"),
            ("something odd happened", "unknown"),
        ]
        for text, want in cases:
            self.assertEqual(install_guide.classify(text)[0], want, text)
        _, params = install_guide.classify("PERMISSION_DENIED: Permission 'iam.serviceAccounts.create' denied")
        self.assertEqual(params["permission"], "iam.serviceAccounts.create")
        _, params = install_guide.classify("lacks required permissions on project p ... or individual roles: "
                                           "roles/run.admin roles/iam.serviceAccountAdmin)")
        self.assertEqual(params["roles"], "roles/run.admin roles/iam.serviceAccountAdmin")

    def test_every_catalog_entry_renders_and_has_an_owner(self):
        for gid in install_guide.CATALOG:
            for product in ("acp", "caps"):
                with tempfile.TemporaryDirectory() as tmp:
                    state = write_state(tmp, [("ctx", "project", "p1"), ("block", gid, "detail")], product=product)
                    model = install_guide.build_model(install_guide.load_state(state), 1)
                item = model["blockers"][0]
                self.assertEqual(item["id"], gid)
                self.assertIn(item["owner"], install_guide.OWNERS)
                for text in [item["cause"]] + item["actions"] + item["verify"]:
                    self.assertNotIn("{", text.replace("${", "").replace("{{", "").replace("%{", ""), (gid, text))
                for lang in ("ko", "en"):
                    install_guide.render_markdown(install_guide.build_model(install_guide.load_state(state), 1, lang), lang)

    def test_secrets_are_masked_in_text_and_arguments(self):
        # Fake values are assembled at run time so that no literal token pattern sits in the source.
        oauth = "ya" + "29." + "abcdefghijklmnop"
        text = ("key=%s Authorization: Bearer %s pass" "word=hunter22 AI" "za%s "
                "https://user:pw@example.org/x" % (ISSUED_LIKE, oauth, "B" * 30))
        masked = install_guide.mask(text)
        for secret in (ISSUED_LIKE, oauth, "hunter22", "B" * 30, "user:pw@"):
            self.assertNotIn(secret, masked)
        args = install_guide.mask_args(["--project", "p", "--caps-api-key", ISSUED_LIKE, "--admin-password=s3cret!",
                                        "--kms-key", "projects/p/locations/l/keyRings/r/cryptoKeys/k",
                                        "--rotate-caps-api-key", "--region", "asia-northeast3"])
        self.assertEqual(args, ["--project", "p", "--caps-api-key", "****", "--admin-password=****", "--kms-key",
                                "projects/p/locations/l/keyRings/r/cryptoKeys/k", "--rotate-caps-api-key", "--region",
                                "asia-northeast3"])


class ModelTest(unittest.TestCase):
    def model(self, events, exit_code=1, args=(), mode="install", lang="ko", product="acp"):
        with tempfile.TemporaryDirectory() as tmp:
            state = write_state(tmp, events, args=args, mode=mode, product=product)
            return install_guide.build_model(install_guide.load_state(state), exit_code, lang)

    def test_owner_grouping_and_mail_drafts(self):
        events = [("ctx", "project", "cust-proj"), ("ctx", "account", "installer@example.org"),
                  ("ctx", "region", "asia-northeast3"), ("ctx", "project_number", "123456789012"),
                  ("blockj", json.dumps({"id": "cmek_required", "detail": "cmek", "params": {
                      "services": "storage.googleapis.com, bigquery.googleapis.com"}})),
                  ("blockj", json.dumps({"id": "vpcsc_perimeter", "detail": "vpcsc", "params": {
                      "services": "storage.googleapis.com,run.googleapis.com", "perimeter": "corp_perimeter",
                      "policy_id": "998877"}})),
                  ("block", "caller_missing_roles", "missing", "roles=roles/run.admin roles/iam.serviceAccountAdmin"),
                  ("block", "build_pool_denied", "no docker"),
                  ("stopped", "blockers")]
        m = self.model(events)
        self.assertEqual(m["status"], "blocked")
        self.assertIn("⛔ 중단(조치 필요 4)", m["status_text"])
        owners = [mail["owner"] for mail in m["mails"]]
        self.assertEqual(owners, ["org_policy_admin", "security_vpcsc", "project_owner"])  # installer gets no mail
        org, sec, owner = m["mails"]
        self.assertIn("조직 정책 관리자", org["subject"])
        self.assertIn("gcloud org-policies set-policy cmek-exception.yaml", org["body"])
        self.assertIn("name: projects/cust-proj/policies/gcp.restrictNonCmekServices", org["body"])
        self.assertIn("installer@example.org", org["body"])
        # The VPC-SC request names the identity, the services and the methods.
        self.assertIn("user:installer@example.org", sec["body"])
        self.assertIn("serviceName: run.googleapis.com", sec["body"])
        self.assertIn('method: "*"', sec["body"])
        self.assertIn("perimeters update corp_perimeter --policy=998877", sec["body"])
        self.assertIn("projects/123456789012", sec["body"])
        self.assertIn("accessLevel 을 사내 액세스 수준으로, method 를 필요한 것으로 좁히세요", sec["body"])
        box = install_guide.render_box(dict(m, auto=["조직 정책 자동 대응: 도메인 제한 공유 사용 중: allUsers 바인딩을 건너뜁니다. "
                                                    + "긴 설명 " * 40]), "/tmp/r.md")
        auto_line = [ln for ln in box.splitlines() if ln.startswith("   · ")][0]
        self.assertTrue(auto_line.endswith("…") or auto_line.endswith("다.") or auto_line.endswith("사용 중"), auto_line)
        self.assertLessEqual(len(auto_line), 120)
        self.assertIn('--role="roles/run.admin"', owner["body"])
        self.assertIn('--role="roles/iam.serviceAccountAdmin"', owner["body"])
        self.assertEqual(m["progress"]["created"], "none")
        text = install_guide.render_markdown(m)
        for needle in ("## 4. 담당자별 요청 메일 초안", "받는 사람: 보안(VPC-SC) 담당", "확인 방법", "롤백 불필요"):
            self.assertIn(needle, text)

    def test_resume_command_keeps_the_arguments_and_masks_secrets(self):
        args = ["--project", "cust-proj", "--org-name", "ACME Korea (주) 'HQ'", "--admins", "a@example.org,b@example.org",
                "--admin-password", "hunter22", "--preflight-only", "--lang", "ko"]
        m = self.model([("block", "billing_disabled", "x")], args=args)
        cmd = m["resume"]["install"]
        # The follow-up command names the release of the checkout (never raw/main), as the Caps API installer does.
        ref = install_guide.pinned_ref({"meta": {}}, "acp")
        self.assertRegex(ref, r"^v\d+\.\d+\.\d+")
        prefix = "ACP_REF=%s bash <(curl -fsSL %s) " % (
            ref, install_guide.PRODUCTS["acp"]["install_url"].replace("{ref}", ref))
        self.assertNotIn("raw/main", cmd)
        self.assertTrue(cmd.startswith(prefix), cmd)
        rebuilt = shlex.split(cmd[len(prefix):])
        self.assertEqual(rebuilt, ["--project", "cust-proj", "--org-name", "ACME Korea (주) 'HQ'", "--admins",
                                   "a@example.org,b@example.org", "--admin-password", "****", "--lang", "ko"])
        self.assertTrue(m["resume"]["preflight"].endswith("--preflight-only"))
        self.assertNotIn("hunter22", json.dumps(m, ensure_ascii=False))

    def test_success_dry_run_and_preflight_statuses(self):
        self.assertEqual(self.model([("auto", "granted roles")], exit_code=0)["status_text"], "✅ 완료")
        warn = self.model([("warn", "org policies unreadable")], exit_code=0)
        self.assertEqual(warn["status_text"], "⚠ 완료(경고 1)")
        # Blockers the install continued past (--skip-preflight-blockers) are warnings of a finished install.
        skipped = self.model([("block", "cmek_required", "x")], exit_code=0)
        self.assertEqual(skipped["status"], "warn")
        self.assertEqual(skipped["blockers"], [])
        pf = self.model([("block", "cmek_required", "x")], exit_code=2, mode="preflight")
        self.assertEqual(pf["status_text"], "⛔ 설치 불가(조치 필요 1)")
        self.assertEqual(pf["progress"]["created"], "none")
        en = self.model([], exit_code=0, lang="en")
        self.assertEqual(en["status_text"], "✅ Completed")

    def test_warnings_only_preflight_is_ready_not_an_error(self):
        # A read-only check that ends with exit 1 (warnings) is a result: no blocker, no "unclassified error".
        events = [("warn", "warning %d" % i) for i in range(5)] + [("meta", "exit_intended", "1")]
        m = self.model(events, exit_code=1, mode="preflight", args=["--project", "p1", "--preflight-only"])
        self.assertEqual(m["status_text"], "⚠ 설치 가능(경고 5)")
        self.assertEqual(m["blockers"], [])
        box = install_guide.render_box(m, "/tmp/r.md")
        self.assertIn("· … 외 1건 (리포트 참고)", box)
        self.assertIn("설치 명령:", box)
        self.assertNotIn("조치 후 재실행", box)
        self.assertNotIn("--preflight-only", box.split("설치 명령:")[1].splitlines()[1])
        self.assertIn("## 5. 설치 명령 (그대로 복사)", install_guide.render_markdown(m))
        # An install that exits 1 without such a marker is still an error.
        self.assertEqual(self.model([("warn", "w")], exit_code=1)["status"], "blocked")

    def test_next_command_label_follows_the_status(self):
        ok = self.model([], exit_code=0)
        self.assertIn("재실행(업그레이드) 명령:", install_guide.render_box(ok, ""))
        self.assertIn("## 5. 재실행(업그레이드) 명령", install_guide.render_markdown(ok))
        bad = self.model([("block", "billing_disabled", "x")], exit_code=1)
        self.assertIn("조치 후 재실행 명령:", install_guide.render_box(bad, ""))
        dry = self.model([], exit_code=0, mode="dry-run", args=["--project", "p1", "--dry-run"])
        self.assertIn("설치 명령:", install_guide.render_box(dry, ""))
        self.assertNotIn("--dry-run", dry["resume"]["install"])

    def test_unclassified_error_keeps_the_last_log_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = write_state(tmp, [("error", "something odd happened"), ("step", "5/8 Secrets")])
            with open(os.path.join(state, "run.log"), "w", encoding="utf-8") as fh:
                fh.write("\n".join("line %d token=%s" % (i, ISSUED_LIKE) for i in range(60)) + "\n")
            path, model = install_guide.write_report(state, 1, "md", "ko", tmp)
            text = read(path)
        self.assertEqual(model["blockers"][0]["id"], "unknown")
        self.assertEqual(len(model["log_tail"]), 40)
        self.assertIn("line 59", text)
        self.assertNotIn("line 19 ", text)
        self.assertNotIn(ISSUED_LIKE, text)
        self.assertIn("'5/8 Secrets' 단계까지 진행", text)
        self.assertIn("scripts/teardown.sh", text)


def bash_env(tmp, extra=None):
    """PATH with the organization-policy fake gcloud of test_preflight and a docker that is not running."""
    bindir = os.path.join(tmp, "bin")
    os.makedirs(bindir, exist_ok=True)
    for name, body in (("gcloud", test_preflight.FAKE_GCLOUD), ("docker", "#!/bin/sh\nexit 1\n")):
        path = os.path.join(bindir, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(body)
        os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)
    reports_dir = os.path.join(tmp, "reports")
    os.makedirs(reports_dir, exist_ok=True)
    env = dict(os.environ, PATH=bindir + os.pathsep + "/usr/bin:/bin", INSTALL_GUIDE_REPORT_DIR=reports_dir)
    env.pop("INSTALL_GUIDE_STATE", None)
    env.pop("INSTALL_GUIDE_OWNER_PID", None)
    env.update(extra or {})
    return env, reports_dir


DENIED = ('{"status":"denied","missing_perms":["iam.serviceAccounts.create","run.services.create"],'
          '"missing_roles":["roles/iam.serviceAccountAdmin","roles/run.admin"]}')
CMEK_VPCSC = {
    "FAKE_POLICIES": json.dumps({"gcp.restrictNonCmekServices": {"listPolicy": {"deniedValues": [
        "storage.googleapis.com", "bigquery.googleapis.com"]}}}),
    "FAKE_STORAGE_ERROR": "ERROR: Request is prohibited by organization's policy. vpcServiceControlsUniqueIdentifier: "
                          "AbC123",
}


def preflight_harness(preflight_only):
    return textwrap.dedent('''\
        set -euo pipefail
        source "%s/scripts/lib/common.sh"
        guide_init acp install --project cust-proj --region asia-northeast3 --caps-api-url https://caps.example.org
        PREFLIGHT_ONLY=%d
        DRY_RUN=%d
        [[ "$PREFLIGHT_ONLY" == "1" ]] && guide_mode preflight
        PROJECT_ID=cust-proj
        guide_ctx account installer@example.org
        guide_ctx project cust-proj
        guide_ctx region asia-northeast3
        guide_ctx project_number 123456789012
        _check_project_permissions() { printf '%%s\\n' '%s'; }
        preflight_caller_permissions deploy cust-proj installer@example.org 1 1 1 1 1
        preflight_org_policies cust-proj asia-northeast3 asia-northeast3
        [[ "$PREFLIGHT_ONLY" == "1" ]] && guide_preflight_exit
        echo "SHOULD NOT GET HERE"
    ''' % (ROOT, 1 if preflight_only else 0, 1 if preflight_only else 0, DENIED))


class ShellPreflightTest(unittest.TestCase):
    def run_harness(self, preflight_only):
        with tempfile.TemporaryDirectory() as tmp:
            env, reports_dir = bash_env(tmp, CMEK_VPCSC)
            res = subprocess.run(["bash", "-c", preflight_harness(preflight_only)], capture_output=True, text=True,
                                 env=env, check=False, cwd=tmp)
            found = reports(reports_dir)
            self.assertEqual(len(found), 1, (res.stdout, res.stderr))
            return res, read(found[0]), found[0]

    def test_blocker_stops_the_install_with_a_report_and_creates_nothing(self):
        res, text, path = self.run_harness(preflight_only=False)
        self.assertEqual(res.returncode, 1, res.stderr)
        self.assertNotIn("SHOULD NOT GET HERE", res.stdout)
        self.assertIn("⛔ 중단(조치 필요 1)", text)
        self.assertIn("`caller_missing_roles`", text)
        self.assertIn('--role="roles/run.admin"', text)
        self.assertIn("설치 리소스는 아무것도 만들지 않았습니다", text)
        self.assertIn("받는 사람: 프로젝트 소유자", text)
        # The terminal summary names the report and the re-run command.
        self.assertIn(path, res.stderr)
        self.assertIn("조치 후 재실행", res.stderr)
        self.assertIn("--caps-api-url https://caps.example.org", res.stderr)

    def test_preflight_only_collects_every_blocker_and_exits_2(self):
        res, text, _ = self.run_harness(preflight_only=True)
        self.assertEqual(res.returncode, 2, res.stderr)
        self.assertIn("⛔ 설치 불가(조치 필요 3)", text)
        for gid in ("caller_missing_roles", "cmek_required", "vpcsc_perimeter"):
            self.assertIn("`%s`" % gid, text)
        for owner in ("받는 사람: 조직 정책 관리자", "받는 사람: 보안(VPC-SC) 담당", "받는 사람: 프로젝트 소유자"):
            self.assertIn(owner, text)
        self.assertIn("identities:\n    - user:installer@example.org", text)
        self.assertIn("읽기 전용 점검/드라이런", text)
        self.assertNotIn("SHOULD NOT GET HERE", res.stdout)


class ScriptReportTest(unittest.TestCase):
    """deploy.sh / install.sh end to end against the fake gcloud and the fake Caps API of test_scripts."""

    CONFIG = test_scripts.CapsApiRealRunTest.CONFIG

    def deploy(self, *args, dry=False, **fake):
        test_scripts.FAKE_CAPS.reset()
        with tempfile.TemporaryDirectory() as tmp:
            env, log = test_scripts.fake_env(tmp, **fake)
            reports_dir = os.path.join(tmp, "reports")
            os.makedirs(reports_dir)
            env["INSTALL_GUIDE_REPORT_DIR"] = reports_dir
            path = os.path.join(tmp, "deploy.env")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(self.CONFIG)
            argv = ["--config", path, *args] + (["--dry-run"] if dry else [])
            res = test_scripts.run_script(os.path.join(ROOT, "scripts/deploy.sh"), argv, env)
            calls = test_scripts.read_log(log)
            found = reports(reports_dir)
            self.assertEqual(len(found), 1, (res.stdout[-2000:], res.stderr[-2000:]))
            return res, calls, found[0], read(found[0])

    def assert_no_secrets(self, *texts):
        for secret in [test_scripts.CAPS_BOOTSTRAP_KEY] + list(test_scripts.FAKE_CAPS.issued):
            for text in texts:
                self.assertNotIn(secret, text)

    def test_success_report(self):
        res, _, path, text = self.deploy()
        self.assertEqual(res.returncode, 0, res.stderr[-3000:])
        self.assertIn("Deployment complete: demo-hub-proj", res.stdout)
        self.assertRegex(text, r"상태: \*\*(✅ 완료|⚠ 완료\(경고 \d+\))\*\*")
        self.assertIn("막힌 항목이 없습니다.", text)
        self.assertIn("scripts/teardown.sh --project demo-hub-proj", text)
        self.assertIn(path, res.stderr)
        self.assert_no_secrets(text, res.stdout, res.stderr)

    def test_mid_install_gcloud_error_is_classified_with_progress(self):
        err = ("ERROR: (gcloud.iam.service-accounts.create) PERMISSION_DENIED: Permission "
               "'iam.serviceAccounts.create' denied on resource (or it may not exist).")
        res, _, _, text = self.deploy(FAKE_FAIL="iam service-accounts create",
                                      FAKE_SAY_ERR=json.dumps({"^iam service-accounts create": err}))
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("⛔ 중단(조치 필요 1)", text)
        self.assertIn("`permission_denied`", text)
        self.assertIn("iam.serviceAccounts.create", text)
        self.assertIn("'3/8 Service accounts and IAM", text)
        self.assertIn("scripts/teardown.sh --project demo-hub-proj", text)
        self.assertIn("scripts/deploy.sh --config", text)
        self.assert_no_secrets(text, res.stdout, res.stderr)

    def test_caps_api_down_is_a_blocker_before_anything_is_created(self):
        test_scripts.FAKE_CAPS.reset()
        res, calls, _, text = self.deploy(CAPS_API_BASE_URL="http://127.0.0.1:9")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("`caps_api_unhealthy`", text)
        self.assertIn("curl -sS http://127.0.0.1:9/v1/health", text)
        self.assertIn("설치 리소스는 아무것도 만들지 않았습니다", text)
        self.assertNotIn("run deploy", calls)

    def test_json_format_and_english(self):
        res, _, path, text = self.deploy("--report-format", "json", "--lang", "en", dry=True)
        self.assertEqual(res.returncode, 0, res.stderr[-3000:])
        self.assertTrue(path.endswith(".json"))
        doc = json.loads(text)
        self.assertEqual(doc["schema"], "install-guide/v1")
        self.assertEqual(doc["mode"], "dry-run")
        self.assertIn("Dry run", doc["status_text"])
        self.assertIn("--report-format", doc["resume"]["args_masked"])

    def test_install_preflight_only_creates_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = os.path.join(tmp, "ws")
            test_scripts.copy_scripts(ws, *test_scripts.SCRIPT_FILES)
            env, log = test_scripts.fake_env(tmp)
            start = os.path.join(tmp, "start")
            os.makedirs(start)
            env.pop("INSTALL_GUIDE_REPORT_DIR", None)
            res = subprocess.run(["bash", os.path.join(ws, "scripts/install.sh"), "--preflight-only", "--project",
                                  "demo-hub-proj", "--caps-api-url", os.environ["CAPS_API_BASE_URL"], "-y"],
                                 cwd=start, capture_output=True, text=True, env=env, check=False)
            calls = test_scripts.read_log(log)
            found = reports(start)  # the report lands in the directory the installer was started from
            self.assertEqual(len(found), 1, (res.stdout[-2000:], res.stderr[-2000:]))
            text = read(found[0])
            self.assertFalse(glob.glob(os.path.join(ws, "deploy.*.env")))
        self.assertIn(res.returncode, (0, 1, 2), res.stderr[-3000:])
        self.assertIn("Preflight finished for demo-hub-proj", res.stdout)
        mutating = ("services enable", " create ", "add-iam-policy-binding", "run deploy", "billing projects link",
                    "set-policy", "versions add", "builds submit", "set-iam-policy", "update ")
        for line in calls.splitlines():
            for verb in mutating:
                self.assertNotIn(verb, " %s " % line, line)
        self.assertIn("설치 사전 점검 리포트", text)
        self.assertIn("아무 리소스도 만들거나 바꾸지 않았습니다", text)
        self.assertIn("--preflight-only", text)

    def test_preflight_install_command_keeps_caps_api_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = write_state(
                tmp,
                [("ctx", "project", "demo-hub"), ("ctx", "caps_project", "demo-caps")],
                args=["--preflight-only", "--project", "demo-hub",
                      "--caps-api-url", "https://caps.example.org",
                      "--caps-api-project", "demo-caps"],
                mode="preflight",
            )
            m = install_guide.build_model(install_guide.load_state(state), 0, "ko")
            self.assertIn("--caps-api-project demo-caps", m["resume"]["install"])
            self.assertIn("--caps-api-project demo-caps", m["resume"]["preflight"])
            self.assertEqual(m["resume"]["install"].count("--caps-api-project"), 1)

            # Even when --caps-api-project came from saved settings / env (ctx only), include it in the install command.
            state_ctx = write_state(
                tmp + "_ctx",
                [("ctx", "project", "demo-hub"), ("ctx", "caps_project", "demo-caps")],
                args=["--preflight-only", "--project", "demo-hub",
                      "--caps-api-url", "https://caps.example.org"],
                mode="preflight",
            )
            m_ctx = install_guide.build_model(install_guide.load_state(state_ctx), 0, "ko")
            self.assertIn("--caps-api-project demo-caps", m_ctx["resume"]["install"])
            self.assertIn("--caps-api-project demo-caps", m_ctx["resume"]["preflight"])


if __name__ == "__main__":
    unittest.main()
