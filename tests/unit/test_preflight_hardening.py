"""Pre-install checks under constrained customer environments (scripts/lib/common.sh, guide.sh, install_guide.py).

Every case runs the real shell functions against a fake gcloud (and, for the IAM permission test, a loopback fake of
cloudresourcemanager testIamPermissions). What is asserted for each environment:

  * a blocker is found before anything is created, with the cause, the owner and a copyable fix in Korean;
  * a check that cannot be decided (no read access, no answer) is reported as "확인 불가" with how to verify it and is
    never printed as passed;
  * what the installer can handle itself is handled, and nothing ends silently.
"""

import http.server
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import textwrap
import threading
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts", "lib"))
import install_guide  # noqa: E402  pylint: disable=wrong-import-position

HUB = "demo-hub-proj"
HUB_NUMBER = "123456789012"
RUNTIME_SA = "ai-control-plane-sa@%s.iam.gserviceaccount.com" % HUB
BUILD_SA = "ai-control-plane-build@%s.iam.gserviceaccount.com" % HUB

# A fake gcloud driven by FAKE_* variables (JSON). Every call is appended to FAKE_GCLOUD_LOG.
FAKE_GCLOUD = textwrap.dedent('''\
    #!/usr/bin/env python3
    import json, os, re, sys
    args = sys.argv[1:]
    line = " ".join(args)
    log = os.environ.get("FAKE_GCLOUD_LOG")
    if log:
        with open(log, "a", encoding="utf-8") as fh:
            fh.write(line + "\\n")
    def env_json(name, default):
        return json.loads(os.environ.get(name) or default)
    for pattern, (code, out, err) in env_json("FAKE_RULES", "{}").items():
        if re.search(pattern, line):
            sys.stdout.write(out)
            sys.stderr.write(err)
            sys.exit(code)
    policies = env_json("FAKE_POLICIES", "{}")
    unreadable = env_json("FAKE_UNREADABLE", "{}")
    if args[:2] == ["config", "get-value"]:
        key = args[2] if len(args) > 2 else ""
        print({"account": os.environ.get("FAKE_ACCOUNT", "installer@example.org"),
               "project": "demo-hub-proj",
               "auth/impersonate_service_account": os.environ.get("FAKE_IMPERSONATE", "")}.get(key, ""))
        sys.exit(0)
    if args[:2] == ["auth", "print-access-token"]:
        print(os.environ.get("FAKE_TOKEN", "fake-token"))
        sys.exit(0)
    if args[:1] == ["version"]:
        print("Google Cloud SDK " + os.environ.get("FAKE_GCLOUD_VERSION", "500.0.0"))
        sys.exit(0)
    if args[:2] == ["projects", "get-ancestors"]:
        orgs = env_json("FAKE_ORGS", "{}")
        project = args[2]
        if project in env_json("FAKE_ANCESTRY_DENIED", "[]"):
            sys.stderr.write("ERROR: (gcloud.projects.get-ancestors) PERMISSION_DENIED\\n")
            sys.exit(1)
        org = orgs.get(project, orgs.get("*", ""))
        print(json.dumps(([{"id": project, "type": "project"}] + ([{"id": org, "type": "organization"}] if org else []))))
        sys.exit(0)
    if args[:2] == ["projects", "describe"]:
        project = args[2]
        info = env_json("FAKE_PROJECTS", "{}").get(project)
        if info is None and "FAKE_PROJECTS" in os.environ:
            sys.stderr.write("ERROR: (gcloud.projects.describe) PERMISSION_DENIED: The caller does not have permission\\n")
            sys.exit(1)
        info = info or {"number": "123456789012", "state": "ACTIVE", "id": project}
        fmt = next((a for a in args if a.startswith("--format")), "")
        if "projectId" in fmt:
            print(info.get("id", project))
        elif "projectNumber,lifecycleState" in fmt:
            print("%s\\t%s" % (info["number"], info.get("state", "ACTIVE")))
        elif "lifecycleState" in fmt:
            print(info.get("state", "ACTIVE"))
        else:
            print(info["number"])
        sys.exit(0)
    if args[:3] == ["run", "regions", "list"]:
        regions = os.environ.get("FAKE_REGIONS")
        if regions is None:
            sys.stderr.write("ERROR: (gcloud.run.regions.list) SERVICE_DISABLED\\n")
            sys.exit(1)
        print("\\n".join(regions.split()))
        sys.exit(0)
    if args[:3] == ["access-context-manager", "policies", "list"]:
        if os.environ.get("FAKE_ACM_DENIED"):
            sys.stderr.write("ERROR: (gcloud.access-context-manager.policies.list) PERMISSION_DENIED: no access\\n")
            sys.exit(1)
        print(json.dumps([{"name": "accessPolicies/999"}]))
        sys.exit(0)
    if args[:3] == ["access-context-manager", "perimeters", "list"]:
        print(os.environ.get("FAKE_PERIMETERS", "[]"))
        sys.exit(0)
    if args[:3] == ["iam", "service-accounts", "describe"]:
        sys.exit(0 if args[3] in env_json("FAKE_SAS", "[]") else 1)
    if "describe" in args and "--effective" in args:
        constraint = next(a for a in args if a.startswith("constraints/"))[len("constraints/"):]
        if constraint in unreadable:
            sys.stderr.write(unreadable[constraint] + "\\n")
            sys.exit(1)
        print(json.dumps(policies.get(constraint, {"constraint": "constraints/" + constraint})))
        sys.exit(0)
    sys.exit(0)
''')


class _CrmHandler(http.server.BaseHTTPRequestHandler):
    """cloudresourcemanager testIamPermissions: answers with the permissions the server's table grants the project."""

    def do_POST(self):  # pylint: disable=invalid-name
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        m = re.match(r"^/v1/projects/([^:]+):testIamPermissions$", self.path)
        project = m.group(1) if m else ""
        table = self.server.grants
        self.server.seen.append((project, self.headers.get("Authorization", "")))
        if project in self.server.fail:
            self.send_response(self.server.fail[project])
            self.end_headers()
            return
        granted = table.get(project, table.get("*", "ALL"))
        asked = body.get("permissions") or []
        answer = asked if granted == "ALL" else [p for p in asked if p in granted]
        data = json.dumps({"permissions": answer}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # pylint: disable=invalid-name
        """Caps API health (the end-to-end preflight checks it before anything else)."""
        ok = self.path == "/v1/health"
        data = json.dumps({"status": "ok", "service": "gcp-ai-usage-caps-api", "version": "1.6.3"}).encode("utf-8")
        self.send_response(200 if ok else 404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):  # pylint: disable=arguments-differ
        return


class Harness(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.bin = os.path.join(self.tmp.name, "bin")
        os.makedirs(self.bin)
        self.write_bin("gcloud", FAKE_GCLOUD)
        self.write_bin("docker", "#!/bin/sh\nexit 1\n")
        self.log = os.path.join(self.tmp.name, "calls.log")
        self.server = http.server.HTTPServer(("127.0.0.1", 0), _CrmHandler)
        self.server.grants, self.server.fail, self.server.seen = {}, {}, []
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.crm = "http://127.0.0.1:%d" % self.server.server_address[1]

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def write_bin(self, name, body):
        path = os.path.join(self.bin, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(body)
        os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
        return path

    def env(self, **extra):
        env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ.get("PATH", ""), FAKE_GCLOUD_LOG=self.log,
                   ACP_CRM_ENDPOINT=self.crm, INSTALL_GUIDE_TEE="0", INSTALL_GUIDE_REPORT_DIR=self.tmp.name)
        for key in ("INSTALL_GUIDE_STATE", "INSTALL_GUIDE_OWNER_PID", "ACP_REF", "PROJECT_NUMBER", "VPC_NETWORK",
                    "VPC_SUBNET", "IMAGE", "CLOUD_BUILD_WORKER_POOL", "PREFLIGHT_STRICT"):
            env.pop(key, None)
        for key, value in extra.items():
            if value is None:
                env.pop(key, None)
            else:
                env[key] = value if isinstance(value, str) else json.dumps(value)
        return env

    def bash(self, body, env=None, guide=False, mode="install", args=()):
        """Runs BODY with common.sh sourced. With guide=True the install report is written (JSON) and returned."""
        head = 'set -euo pipefail\nsource "%s/scripts/lib/common.sh"\n' % ROOT
        if guide:
            head += "INSTALL_GUIDE_FORMAT=json\nguide_init acp install %s --report-format json\n" % " ".join(args)
            if mode == "preflight":
                head += "PREFLIGHT_ONLY=1; DRY_RUN=1; guide_mode preflight\n"
        for old in os.listdir(self.tmp.name):   # one report per run: the one this run writes
            if old.startswith("install-report-"):
                os.remove(os.path.join(self.tmp.name, old))
        res = subprocess.run(["bash", "-c", head + textwrap.dedent(body)], capture_output=True, text=True,
                             env=env or self.env(), check=False, stdin=subprocess.DEVNULL)
        report = None
        if guide:
            found = sorted(f for f in os.listdir(self.tmp.name) if f.startswith("install-report-") and f.endswith(".json"))
            if found:
                with open(os.path.join(self.tmp.name, found[-1]), encoding="utf-8") as fh:
                    report = json.load(fh)
        return res, report

    def calls(self):
        if not os.path.exists(self.log):
            return []
        with open(self.log, encoding="utf-8") as fh:
            return fh.read().splitlines()

    def org_policies(self, policies=None, region="asia-northeast3", dsloc=None, **extra):
        env = self.env(FAKE_POLICIES=policies or {}, PROJECT_NUMBER=HUB_NUMBER, **extra)
        body = '''
            preflight_org_policies %s "%s" "%s"
            echo "RESULT DRS=$ORGPOL_DRS POOL=$ORGPOL_NO_DEFAULT_POOL VPCSC=$VPCSC_RESTRICTED"
        ''' % (HUB, region, dsloc or region)
        return self.bash(body, env)[0]


class OrgPolicyCoverageTest(Harness):
    def test_one_unreadable_constraint_is_reported_unverified_not_passed(self):
        res = self.org_policies(FAKE_UNREADABLE={
            "run.allowedIngress": "ERROR: (gcloud) PERMISSION_DENIED: The caller does not have permission"})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("[확인 불가] 조직 정책 1개(run.allowedIngress[Cloud Run 외부 접속 허용 여부])", res.stderr)
        self.assertIn("roles/orgpolicy.policyViewer", res.stderr)
        self.assertIn("확인 방법: gcloud org-policies list --project %s" % HUB, res.stderr)
        self.assertNotIn("run.allowedIngress: 외부 접속 허용", res.stdout)
        # The constraints that were read still get their verdict.
        self.assertIn("gcp.resourceLocations: 제한 없음", res.stdout)

    def test_disabled_policy_api_is_unverified_with_the_enable_command(self):
        err = "ERROR: (gcloud) SERVICE_DISABLED: Organization Policy API has not been used in project 1 before or it is disabled"
        every = ["gcp.resourceLocations", "iam.allowedPolicyMemberDomains", "run.allowedIngress", "run.allowedVPCEgress",
                 "run.allowedBinaryAuthorizationPolicies", "gcp.restrictNonCmekServices", "serviceuser.services",
                 "cloudbuild.allowedWorkerPools", "storage.publicAccessPrevention", "storage.uniformBucketLevelAccess",
                 "iam.disableServiceAccountKeyCreation", "iam.automaticIamGrantsForDefaultServiceAccounts",
                 "iam.disableServiceAccountCreation", "gcp.restrictServiceUsage", "gcp.restrictCmekCryptoKeyProjects",
                 "cloudbuild.disableCreateDefaultServiceAccount", "run.managed.requireInvokerIam",
                 "iam.managed.allowedPolicyMembers", "iam.managed.disableServiceAccountCreation"]
        res = self.org_policies(FAKE_UNREADABLE={name: err for name in every})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("[확인 불가] 조직 정책 전체", res.stderr)
        self.assertIn("gcloud services enable cloudresourcemanager.googleapis.com orgpolicy.googleapis.com", res.stderr)
        self.assertNotIn("[OK]   gcp.resourceLocations", res.stdout)
        self.assertNotIn("도메인 제한 공유: 없음", res.stdout)

    def test_a_constraint_this_project_does_not_know_is_not_a_finding(self):
        res = self.org_policies(FAKE_UNREADABLE={
            "iam.managed.disableServiceAccountCreation": "ERROR: (gcloud.org-policies.describe) NOT_FOUND: constraint not found"})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn("조직 정책 1개", res.stderr)

    def test_service_account_creation_disabled_blocks_only_while_the_accounts_are_missing(self):
        policies = {"iam.disableServiceAccountCreation": {"booleanPolicy": {"enforced": True}}}
        res = self.org_policies(policies, PREFLIGHT_NEEDED_SAS="%s,%s" % (RUNTIME_SA, BUILD_SA), FAKE_SAS=[RUNTIME_SA])
        self.assertEqual(res.returncode, 1)
        self.assertIn("[중단] iam.disableServiceAccountCreation", res.stderr)
        self.assertIn(BUILD_SA, res.stderr)
        self.assertNotIn(RUNTIME_SA + ",", res.stderr.split("[중단] iam.disableServiceAccountCreation")[1].splitlines()[0])
        self.assertNotIn("RESULT", res.stdout)
        res = self.org_policies(policies, PREFLIGHT_NEEDED_SAS="%s,%s" % (RUNTIME_SA, BUILD_SA),
                                FAKE_SAS=[RUNTIME_SA, BUILD_SA])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("이미 있어 그대로 재사용", res.stdout)

    def test_managed_service_account_creation_constraint_blocks_too(self):
        policies = {"iam.managed.disableServiceAccountCreation": {"spec": {"rules": [{"enforce": True}]}}}
        res = self.org_policies(policies, PREFLIGHT_NEEDED_SAS=RUNTIME_SA)
        self.assertEqual(res.returncode, 1)
        self.assertIn("[중단] iam.managed.disableServiceAccountCreation", res.stderr)

    def test_service_account_block_reaches_the_report_with_owner_fix_and_verify(self):
        env = self.env(FAKE_POLICIES={"iam.disableServiceAccountCreation": {"booleanPolicy": {"enforced": True}}},
                       PROJECT_NUMBER=HUB_NUMBER, PREFLIGHT_NEEDED_SAS=RUNTIME_SA)
        res, report = self.bash('''
            guide_ctx project %s; guide_ctx region asia-northeast3; PROJECT_ID=%s
            preflight_org_policies %s asia-northeast3 asia-northeast3
            guide_preflight_exit
        ''' % (HUB, HUB, HUB), env, guide=True, mode="preflight", args=("--project", HUB, "--preflight-only"))
        self.assertEqual(res.returncode, 2, res.stderr)
        block = next(b for b in report["blockers"] if b["id"] == "sa_creation_denied")
        self.assertEqual(block["owner_label"], "조직 정책 관리자")
        self.assertIn(RUNTIME_SA, block["cause"])
        actions = "\n".join(block["actions"])
        self.assertIn("name: projects/%s/policies/iam.disableServiceAccountCreation" % HUB, actions)
        self.assertIn("gcloud iam service-accounts create ai-control-plane-sa --project %s" % HUB, actions)
        self.assertIn("gcloud org-policies describe iam.disableServiceAccountCreation --project %s --effective" % HUB,
                      "\n".join(block["verify"]))
        self.assertEqual(report["mails"][0]["owner_label"], "조직 정책 관리자")

    def test_restrict_service_usage_blocks_required_apis_and_warns_for_optional_ones(self):
        res = self.org_policies({"gcp.restrictServiceUsage": {"listPolicy": {"deniedValues": [
            "run.googleapis.com", "cloudscheduler.googleapis.com"]}}})
        self.assertEqual(res.returncode, 1)
        self.assertIn("[중단] gcp.restrictServiceUsage: 필수 API 사용이 금지되어 있습니다: run.googleapis.com", res.stderr)
        self.assertIn("gcp.restrictServiceUsage: cloudscheduler.googleapis.com 금지", res.stderr)
        # An allow-list that leaves a required API out blocks as well ("is:" prefixes are understood).
        res = self.org_policies({"gcp.restrictServiceUsage": {"listPolicy": {"allowedValues": [
            "is:run.googleapis.com", "is:storage.googleapis.com"]}}})
        self.assertEqual(res.returncode, 1)
        self.assertIn("secretmanager.googleapis.com", res.stderr)
        self.assertNotIn("필수 API 사용이 금지되어 있습니다: run.googleapis.com", res.stderr)

    def test_restrict_service_usage_report_names_that_constraint_in_the_fix(self):
        env = self.env(FAKE_POLICIES={"gcp.restrictServiceUsage": {"listPolicy": {"deniedValues": ["run.googleapis.com"]}}},
                       PROJECT_NUMBER=HUB_NUMBER)
        res, report = self.bash('''
            guide_ctx project %s; PROJECT_ID=%s
            preflight_org_policies %s asia-northeast3 asia-northeast3
            guide_preflight_exit
        ''' % (HUB, HUB, HUB), env, guide=True, mode="preflight")
        self.assertEqual(res.returncode, 2, res.stderr)
        block = next(b for b in report["blockers"] if b["id"] == "required_api_denied")
        self.assertIn("gcp.restrictServiceUsage", block["title"])
        self.assertIn("projects/%s/policies/gcp.restrictServiceUsage" % HUB, "\n".join(block["actions"]))
        self.assertIn("      - run.googleapis.com", "\n".join(block["actions"]))

    def test_us_multi_region_dataset_is_blocked_under_a_regional_restriction(self):
        policies = {"gcp.resourceLocations": {"listPolicy": {"allowedValues": ["in:asia-northeast3-locations"]}}}
        res = self.org_policies(policies, region="asia-northeast3", dsloc="US")
        self.assertEqual(res.returncode, 1)
        self.assertIn("BigQuery 위치 'us' 가 허용되지 않습니다", res.stderr)
        self.assertIn("--dataset-location", res.stderr)
        self.assertNotIn("리전 'asia-northeast3' 가 허용되지 않습니다", res.stderr)

    def test_eu_multi_region_under_europe_locations_is_undecided_not_blocked(self):
        policies = {"gcp.resourceLocations": {"listPolicy": {"allowedValues": ["in:europe-locations"]}}}
        res = self.org_policies(policies, region="europe-west1", dsloc="EU")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("[주의] gcp.resourceLocations: BigQuery 위치 'eu' 허용 여부를 확정할 수 없습니다", res.stderr)
        self.assertNotIn("[중단]", res.stderr)

    def test_default_service_account_constraints_do_not_affect_the_dedicated_accounts(self):
        res = self.org_policies({
            "iam.automaticIamGrantsForDefaultServiceAccounts": {"booleanPolicy": {"enforced": True}},
            "cloudbuild.disableCreateDefaultServiceAccount": {"booleanPolicy": {"enforced": True}},
            "gcp.restrictCmekCryptoKeyProjects": {"listPolicy": {"allowedValues": ["projects/kms-proj"]}}})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("iam.automaticIamGrantsForDefaultServiceAccounts(기본 서비스 계정 자동 권한 부여 금지: 전용 런타임·빌드 서비스 "
                      "계정을 쓰므로 영향 없음)", res.stdout)
        self.assertIn("cloudbuild.disableCreateDefaultServiceAccount", res.stdout)
        self.assertIn("gcp.restrictCmekCryptoKeyProjects 적용됨: 이 설치는 CMEK 키를 쓰지 않으므로 영향 없음", res.stdout)

    def test_the_image_build_really_names_the_dedicated_build_account(self):
        # The claim above holds only while the build config names the build service account.
        with open(os.path.join(ROOT, "scripts", "deploy.sh"), encoding="utf-8") as fh:
            deploy = fh.read()
        self.assertIn("serviceAccount: 'projects/${PROJECT_ID}/serviceAccounts/${BUILD_SA}'", deploy)
        self.assertNotIn("-compute@developer.gserviceaccount.com", deploy)
        self.assertNotIn("keys create", deploy)


class VpcServiceControlsCoverageTest(Harness):
    def test_project_outside_any_organization_cannot_be_in_a_perimeter(self):
        res = self.org_policies({})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("조직에 속하지 않은 프로젝트라 서비스 경계에 들어갈 수 없습니다", res.stdout)
        self.assertNotIn("[확인 불가] VPC", res.stderr)

    def test_readable_access_policy_without_the_project_is_a_pass(self):
        res = self.org_policies({}, FAKE_ORGS={"*": "111222333"}, FAKE_PERIMETERS=[
            {"name": "accessPolicies/999/servicePerimeters/other", "title": "other",
             "status": {"resources": ["projects/999"], "restrictedServices": ["storage.googleapis.com"]}}])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("강제(enforced) 서비스 경계에 들어 있지 않습니다", res.stdout)
        self.assertIn("VPCSC=\n", res.stdout + "\n")

    def test_unreadable_access_context_manager_is_unverified_with_how_to_check(self):
        res = self.org_policies({}, FAKE_ORGS={"*": "111222333"}, FAKE_ACM_DENIED="1")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("[확인 불가] VPC 서비스 제어 경계 소속 여부를 확인하지 못했습니다", res.stderr)
        self.assertIn("gcloud access-context-manager perimeters list", res.stderr)
        self.assertIn("프로젝트 번호 %s" % HUB_NUMBER, res.stderr)
        self.assertNotIn("서비스 경계에 들어 있지 않습니다", res.stdout)

    def test_dry_run_perimeter_warns_and_does_not_block_or_adapt(self):
        res = self.org_policies({}, FAKE_ORGS={"*": "111222333"}, FAKE_PERIMETERS=[
            {"name": "accessPolicies/999/servicePerimeters/pilot", "title": "pilot", "useExplicitDryRunSpec": True,
             "status": {"resources": [], "restrictedServices": []},
             "spec": {"resources": ["projects/" + HUB_NUMBER],
                      "restrictedServices": ["storage.googleapis.com", "bigquery.googleapis.com"]}}])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("[주의] VPC 서비스 제어(dry-run): 이 프로젝트는 dry-run 경계 'pilot'", res.stderr)
        self.assertIn("storage, bigquery", res.stderr)
        self.assertIn("protoPayload.metadata.dryRun=true", res.stderr)
        self.assertIn("VPCSC=\n", res.stdout + "\n")   # nothing is restricted yet: the build is not changed

    def test_caller_outside_the_perimeter_is_a_blocker_for_the_security_team(self):
        env = self.env(PROJECT_NUMBER=HUB_NUMBER, FAKE_ORGS={"*": "111222333"}, FAKE_PERIMETERS=[
            {"name": "accessPolicies/999/servicePerimeters/prod", "title": "prod",
             "status": {"resources": ["projects/" + HUB_NUMBER], "restrictedServices": ["storage.googleapis.com"]}}],
            FAKE_RULES={"^storage buckets list": [1, "", "ERROR: Request is prohibited by organization's policy. "
                                                         "vpcServiceControlsUniqueIdentifier: abc"]})
        res, report = self.bash('''
            guide_ctx project %s; guide_ctx account installer@example.org; PROJECT_ID=%s
            preflight_org_policies %s asia-northeast3 asia-northeast3
            guide_preflight_exit
        ''' % (HUB, HUB, HUB), env, guide=True, mode="preflight")
        self.assertEqual(res.returncode, 2, res.stderr)
        block = next(b for b in report["blockers"] if b["id"] == "vpcsc_perimeter")
        self.assertEqual(block["owner_label"], "보안(VPC-SC) 담당")
        actions = "\n".join(block["actions"])
        self.assertIn("- user:installer@example.org", actions)
        self.assertIn("projects/" + HUB_NUMBER, actions)
        self.assertIn("perimeters update prod --policy=999", actions)


class CallerPermissionsTest(Harness):
    BODY = '''
        guide_ctx project %s; PROJECT_ID=%s
        preflight_caller_permissions deploy %s "$(gcloud config get-value account)" 1 1 1 1 1
        guide_preflight_exit
    ''' % (HUB, HUB, HUB)

    def test_owner_passes_with_an_explicit_ok(self):
        res, report = self.bash(self.BODY, guide=True, mode="preflight")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("[OK]   설치 계정 installer@example.org: 필요한 프로젝트 권한 확인", res.stdout)
        self.assertEqual(report["unverified"], [])
        self.assertEqual(report["status"], "pf_ok")

    def test_non_owner_gets_each_missing_role_with_its_grant_command(self):
        # Editor-like: can create resources but cannot set IAM policies or create custom roles.
        self.server.grants[HUB] = [
            "serviceusage.services.enable", "serviceusage.services.use", "resourcemanager.projects.getIamPolicy",
            "iam.serviceAccounts.create", "iam.serviceAccounts.actAs", "storage.buckets.create",
            "secretmanager.secrets.create", "run.services.create", "cloudbuild.builds.create",
            "artifactregistry.repositories.create", "artifactregistry.repositories.uploadArtifacts",
            "bigquery.datasets.create", "bigquery.datasets.update", "logging.sinks.create",
            "cloudscheduler.jobs.create"]
        res, report = self.bash(self.BODY, guide=True, mode="preflight")
        self.assertEqual(res.returncode, 2, res.stderr)
        block = next(b for b in report["blockers"] if b["id"] == "caller_missing_roles")
        self.assertEqual(block["owner_label"], "프로젝트 소유자")
        for role in ("roles/resourcemanager.projectIamAdmin", "roles/iam.serviceAccountAdmin", "roles/iam.roleAdmin",
                     "roles/storage.admin", "roles/secretmanager.admin", "roles/run.admin", "roles/artifactregistry.admin",
                     "roles/iap.admin"):
            self.assertIn('gcloud projects add-iam-policy-binding %s --member="user:installer@example.org" --role="%s" '
                          "--condition=None" % (HUB, role), "\n".join(block["actions"]), role)
        self.assertNotIn("roles/cloudscheduler.admin", "\n".join(block["actions"]))   # that permission is held
        self.assertIn("3) 소유자 권한을 줄 수 없는 조직이라면 부족한 역할만 요청하세요", res.stderr)
        self.assertIn("gcloud projects get-iam-policy %s" % HUB, "\n".join(block["verify"]))
        # Read-only: nothing was granted.
        self.assertFalse([c for c in self.calls() if "add-iam-policy-binding" in c])

    def test_iam_admin_without_operational_roles_is_handled_automatically_and_announced_in_preflight(self):
        self.server.grants[HUB] = ["resourcemanager.projects.getIamPolicy", "resourcemanager.projects.setIamPolicy"]
        res, report = self.bash(self.BODY, guide=True, mode="preflight")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(report["blockers"], [])
        self.assertTrue(any("부족한 배포 역할 부여" in a and "roles/run.admin" in a for a in report["auto"]), report["auto"])
        self.assertFalse([c for c in self.calls() if "add-iam-policy-binding" in c])   # preflight grants nothing

    def test_permission_test_failure_is_unverified_never_a_pass(self):
        self.server.fail[HUB] = 500
        res, report = self.bash(self.BODY, guide=True, mode="preflight")
        self.assertEqual(res.returncode, 1, res.stderr)   # not ready: something could not be verified
        self.assertIn("[확인 불가] 설치 계정 installer@example.org 의 프로젝트 %s 권한을 확인하지 못했습니다 (권한 테스트 API 응답 500)"
                      % HUB, res.stderr)
        self.assertNotIn("필요한 프로젝트 권한 확인", res.stdout)
        self.assertEqual(len(report["unverified"]), 1)
        self.assertIn("gcloud projects get-iam-policy %s" % HUB, report["unverified"][0]["how"])
        self.assertEqual(report["blockers"], [])
        self.assertIn("확인 불가 1", report["status_text"])

    def test_missing_access_token_is_unverified(self):
        res, report = self.bash(self.BODY, self.env(FAKE_TOKEN=""), guide=True, mode="preflight")
        self.assertEqual(res.returncode, 1, res.stderr)
        self.assertIn("gcloud 액세스 토큰을 얻지 못함", report["unverified"][0]["text"])

    def test_impersonated_service_account_is_the_principal_that_is_checked_and_named(self):
        sa = "installer-sa@ops-proj.iam.gserviceaccount.com"
        self.server.grants[HUB] = ["serviceusage.services.enable"]
        res, report = self.bash(self.BODY, self.env(FAKE_IMPERSONATE=sa), guide=True, mode="preflight")
        self.assertEqual(res.returncode, 2, res.stderr)
        self.assertIn("gcloud 가 서비스 계정 %s 를 사칭 중입니다" % sa, res.stdout)
        block = next(b for b in report["blockers"] if b["id"] == "caller_missing_roles")
        self.assertIn('--member="serviceAccount:%s"' % sa, "\n".join(block["actions"]))
        self.assertNotIn("user:installer@example.org", "\n".join(block["actions"]))
        self.assertEqual(report["context"]["account"], sa)

    def test_a_non_service_account_value_is_not_taken_for_impersonation(self):
        res, _ = self.bash('caller_effective_account someone@example.org', self.env(FAKE_IMPERSONATE="other@example.org"))
        self.assertEqual(res.stdout.strip(), "someone@example.org")

    def test_the_crm_endpoint_override_accepts_loopback_only(self):
        # A non-loopback override is ignored (the access token only ever goes to Google or the loopback test fake).
        with open(os.path.join(ROOT, "scripts", "lib", "common.sh"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertEqual(text.count(r'if not re.match(r"^http://(127\.0\.0\.1|localhost):[0-9]{1,5}$", crm):'), 2)
        self.assertEqual(text.count('crm = "https://cloudresourcemanager.googleapis.com"'), 2)


class EnvironmentTest(Harness):
    def restricted_path(self, hide):
        """A PATH holding every program of the system directories except HIDE (plus the fake gcloud)."""
        for folder in ("/usr/bin", "/bin"):
            for name in os.listdir(folder):
                dest = os.path.join(self.bin, name)
                if name in hide or os.path.lexists(dest):
                    continue
                os.symlink(os.path.join(folder, name), dest)
        return self.bin

    def test_missing_bq_stops_with_a_korean_guide_before_any_cloud_call(self):
        res, report = self.bash("preflight_environment gcloud bq python3\necho REACHED",
                                self.env(PATH=self.restricted_path({"bq"})), guide=True)
        self.assertEqual(res.returncode, 1)
        self.assertNotIn("REACHED", res.stdout)
        self.assertIn("bq 명령을 찾을 수 없습니다", res.stderr)
        self.assertIn("gcloud components install bq", res.stderr)
        self.assertIn("Google Cloud Shell", res.stderr)
        self.assertIn("클라우드 리소스는 아무것도 만들거나 바꾸지 않았습니다", res.stderr)
        self.assertEqual(report["blockers"][0]["id"], "tool_missing")
        self.assertEqual(report["blockers"][0]["owner_label"], "설치자")
        self.assertEqual([c for c in self.calls() if not c.startswith(("version", "storage buckets --help"))], [])

    def test_missing_curl_and_gcloud_are_named(self):
        res, _ = self.bash("preflight_environment curl", self.env(PATH=self.restricted_path({"curl"})))
        self.assertEqual(res.returncode, 1)
        self.assertIn("curl 을 찾을 수 없습니다", res.stderr)
        os.remove(os.path.join(self.bin, "gcloud"))
        res, _ = self.bash("preflight_environment gcloud", self.env(PATH=self.restricted_path({"gcloud", "curl"})))
        self.assertEqual(res.returncode, 1)
        self.assertIn("gcloud(Google Cloud CLI)를 찾을 수 없습니다", res.stderr)

    def test_old_python_is_refused_with_the_minimum_version(self):
        real = subprocess.run(["bash", "-c", "command -v python3"], capture_output=True, text=True, check=True).stdout.strip()
        self.write_bin("python3", '#!/bin/sh\ncase "$*" in *"version_info >= (3, 7)"*) exit 1;; esac\nexec %s "$@"\n' % real)
        res, _ = self.bash("preflight_environment python3\necho REACHED")
        self.assertEqual(res.returncode, 1)
        self.assertIn("python3 버전이 너무 낮습니다(3.7 이상 필요)", res.stderr)
        self.assertNotIn("REACHED", res.stdout)

    def test_gcloud_without_storage_commands_asks_for_an_update(self):
        res, _ = self.bash("preflight_environment gcloud\necho REACHED", self.env(
            FAKE_GCLOUD_VERSION="380.0.0", FAKE_RULES={"^storage buckets --help": [2, "", "ERROR: Invalid choice: 'storage'"]}))
        self.assertEqual(res.returncode, 1)
        self.assertIn("설치된 gcloud(380.0.0)에 'gcloud storage' 명령이 없습니다(구버전). gcloud components update", res.stderr)

    def test_a_complete_environment_passes(self):
        res, _ = self.bash("preflight_environment gcloud python3\necho REACHED")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("REACHED", res.stdout)

    def test_scripts_use_no_bash_4_only_syntax(self):
        # macOS ships bash 3.2: associative arrays, mapfile/readarray, ${var,,} / ${var^^}, |& , &>> and negative
        # array subscripts do not exist there.
        bad = re.compile(r"declare -A|local -A|\bmapfile\b|\breadarray\b|\$\{[A-Za-z_][A-Za-z0-9_]*(,,|\^\^)\}|\|&|&>>|"
                         r"\$\{[A-Za-z_][A-Za-z0-9_]*\[-[0-9]+\]\}|\bcoproc\b|wait -n")
        for rel in ("scripts/install.sh", "scripts/deploy.sh", "scripts/prepare.sh", "scripts/teardown.sh",
                    "scripts/lib/common.sh", "scripts/lib/guide.sh"):
            with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
                text = fh.read()
            # Python heredocs inside the shell files are not bash.
            shell = re.sub(r"<<'(PY[A-Z]*)'\n.*?\n\1\n", "\n", text, flags=re.S)
            hits = [ln for ln in shell.splitlines() if bad.search(ln) and not ln.lstrip().startswith("#")]
            self.assertEqual(hits, [], rel)


class ProjectAndRegionTest(Harness):
    def test_project_pending_deletion_is_a_blocker_with_the_undelete_command(self):
        env = self.env(FAKE_PROJECTS={HUB: {"number": HUB_NUMBER, "state": "DELETE_REQUESTED"}})
        res, report = self.bash('''
            guide_ctx project %s; PROJECT_ID=%s
            preflight_project_state %s
            guide_preflight_exit
        ''' % (HUB, HUB, HUB), env, guide=True, mode="preflight")
        self.assertEqual(res.returncode, 2, res.stderr)
        self.assertIn("삭제 요청 상태(DELETE_REQUESTED)", res.stderr)
        block = report["blockers"][0]
        self.assertEqual(block["id"], "project_not_active")
        self.assertIn("gcloud projects undelete %s" % HUB, "\n".join(block["actions"]))
        self.assertIn("lifecycleState", "\n".join(block["verify"]))

    def test_active_project_and_unexpected_output_pass(self):
        res, _ = self.bash("preflight_project_state %s; echo REACHED" % HUB)
        self.assertEqual(res.returncode, 0, res.stderr)
        res, _ = self.bash("preflight_project_state %s; echo REACHED" % HUB,
                           self.env(FAKE_RULES={"^projects describe": [0, "123456789012\n", ""]}))
        self.assertIn("REACHED", res.stdout)

    REGIONS = "asia-northeast1 asia-northeast2 asia-northeast3 asia-southeast1 us-central1 us-east1 europe-west1"

    def test_mistyped_region_is_blocked_with_the_closest_names(self):
        res, report = self.bash('''
            guide_ctx project %s; PROJECT_ID=%s
            preflight_region %s asia-northeast33
            guide_preflight_exit
        ''' % (HUB, HUB, HUB), self.env(FAKE_REGIONS=self.REGIONS), guide=True, mode="preflight")
        self.assertEqual(res.returncode, 2, res.stderr)
        self.assertIn("'asia-northeast33' 은(는) 이 프로젝트에서 Cloud Run 을 쓸 수 있는 리전이 아닙니다", res.stderr)
        block = report["blockers"][0]
        self.assertEqual(block["id"], "region_unavailable")
        self.assertIn("asia-northeast3", block["cause"])
        self.assertIn("gcloud run regions list --project %s" % HUB, "\n".join(block["actions"]))

    def test_offered_region_passes(self):
        res, _ = self.bash("preflight_region %s asia-northeast3" % HUB, self.env(FAKE_REGIONS=self.REGIONS))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("[OK]   리전 asia-northeast3: Cloud Run 사용 가능", res.stdout)

    def test_unreadable_region_list_accepts_a_known_region_and_flags_an_unknown_one(self):
        res, report = self.bash("preflight_region %s asia-northeast3; guide_preflight_exit" % HUB, guide=True,
                                mode="preflight")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(report["unverified"], [])
        res, report = self.bash("preflight_region %s mars-north1; guide_preflight_exit" % HUB, guide=True, mode="preflight")
        self.assertEqual(res.returncode, 1, res.stderr)
        self.assertIn("[확인 불가] 리전 mars-north1", res.stderr)
        self.assertIn("gcloud run regions list --project %s" % HUB, report["unverified"][-1]["how"])
        self.assertEqual(report["blockers"], [])

    def test_project_number_is_resolved_to_its_id(self):
        env = self.env(FAKE_PROJECTS={HUB_NUMBER: {"number": HUB_NUMBER, "id": HUB}})
        res, _ = self.bash('echo "ID=$(resolve_project_ref %s)"' % HUB_NUMBER, env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("ID=" + HUB, res.stdout)
        self.assertIn("프로젝트 번호 '%s' 를 프로젝트 ID '%s' 로 바꿔 진행합니다" % (HUB_NUMBER, HUB), res.stderr)
        res, _ = self.bash('echo "ID=$(resolve_project_ref %s)"' % HUB, env)
        self.assertIn("ID=" + HUB, res.stdout)

    def test_unresolvable_project_number_explains_number_versus_id(self):
        res, _ = self.bash('X="$(resolve_project_ref 999999999999)"; echo REACHED', self.env(FAKE_PROJECTS={}))
        self.assertEqual(res.returncode, 1)
        self.assertNotIn("REACHED", res.stdout)
        self.assertIn("'999999999999' 는 프로젝트 번호로 보이는데", res.stderr)
        self.assertIn("gcloud projects describe 999999999999 --format='value(projectId)'", res.stderr)
        res, _ = self.bash('validate_project_id 999999999999 --project')
        self.assertEqual(res.returncode, 1)
        self.assertIn("프로젝트 번호로 보입니다", res.stderr)

    def test_region_format_message_explains_zone_and_multi_region(self):
        with open(os.path.join(ROOT, "scripts", "deploy.sh"), encoding="utf-8") as fh:
            deploy = fh.read()
        self.assertIn("영역(asia-northeast3-a)이나 멀티 리전(US, asia)이 아닌 리전 이름을 넣으세요", deploy)
        self.assertIn("""REGION="$(trim_ws "${REGION:-asia-northeast3}" | tr '[:upper:]' '[:lower:]')\"""", deploy)


class LinkedProjectsTest(Harness):
    def linked(self, csv, **extra):
        env = self.env(PROJECT_NUMBER=HUB_NUMBER, **extra)
        return self.bash('''
            guide_ctx project %s; PROJECT_ID=%s
            preflight_linked_projects %s installer@example.org %s "%s"
            echo REACHED
            guide_preflight_exit
        ''' % (HUB, HUB, HUB, RUNTIME_SA, csv), env, guide=True, mode="preflight")

    def test_no_linked_projects_makes_no_calls(self):
        res, _ = self.linked("")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.calls(), [])

    def test_inaccessible_linked_project_warns_with_owner_and_command_but_never_stops_the_hub(self):
        res, report = self.linked("spoke-ok-proj,spoke-gone-proj", FAKE_PROJECTS={
            HUB: {"number": HUB_NUMBER}, "spoke-ok-proj": {"number": "222"}})
        self.assertEqual(res.returncode, 1, res.stderr)   # warnings only
        self.assertIn("REACHED", res.stdout)
        self.assertIn("[OK]   연결 프로젝트 spoke-ok-proj: 조회·IAM 설정·로그 수집 준비 권한 확인", res.stdout)
        warning = next(w for w in report["warnings"] if "spoke-gone-proj" in w)
        self.assertIn("[담당: 연결 프로젝트 소유자]", warning)
        self.assertIn('gcloud projects add-iam-policy-binding spoke-gone-proj --member="serviceAccount:%s"' % RUNTIME_SA,
                      warning)
        self.assertEqual(report["blockers"], [])

    def test_linked_project_without_iam_admin_names_both_fixes(self):
        self.server.grants["spoke-ro-proj"] = ["bigquery.datasets.create"]
        res, report = self.linked("spoke-ro-proj")
        self.assertEqual(res.returncode, 1, res.stderr)
        warning = next(w for w in report["warnings"] if "spoke-ro-proj" in w)
        self.assertIn("IAM 정책 설정 권한이 없어", warning)
        self.assertIn("roles/resourcemanager.projectIamAdmin", warning)
        self.assertIn('--member="user:installer@example.org"', warning)
        self.assertIn('--member="serviceAccount:%s" --role="roles/viewer"' % RUNTIME_SA, warning)

    def test_unanswered_permission_test_on_a_linked_project_is_unverified(self):
        self.server.fail["spoke-x-proj"] = 503
        res, report = self.linked("spoke-x-proj")
        self.assertEqual(res.returncode, 1, res.stderr)
        self.assertTrue(any("연결 프로젝트 spoke-x-proj: 설치 계정의 권한" in u["text"] for u in report["unverified"]))
        self.assertFalse(any("spoke-x-proj: 조회·IAM 설정" in line for line in res.stdout.splitlines()))

    def test_linked_project_of_another_organization_warns_about_domain_restricted_sharing(self):
        res, report = self.linked("spoke-other-org", FAKE_ORGS={HUB: "111", "spoke-other-org": "222"},
                                  FAKE_ACM_DENIED="1")
        warning = next(w for w in report["warnings"] if "다른 조직" in w)
        self.assertIn("허브(111)와 다른 조직(222)", warning)
        self.assertIn("iam.allowedPolicyMemberDomains", warning)
        self.assertIn("gcloud organizations describe 111 --format='value(owner.directoryCustomerId)'", warning)
        self.assertIn("조직 정책 관리자", warning)

    def test_hub_and_linked_project_in_different_perimeters_names_the_rules_to_add(self):
        perimeters = [
            {"name": "accessPolicies/999/servicePerimeters/hub", "title": "hub-perimeter",
             "status": {"resources": ["projects/" + HUB_NUMBER], "restrictedServices": ["bigquery.googleapis.com"]}},
            {"name": "accessPolicies/999/servicePerimeters/spoke", "title": "spoke-perimeter",
             "status": {"resources": ["projects/222"], "restrictedServices": ["bigquery.googleapis.com"]}}]
        res, report = self.linked("spoke-a-proj,spoke-b-proj", FAKE_ORGS={"*": "111"}, FAKE_PERIMETERS=perimeters,
                                  FAKE_PROJECTS={HUB: {"number": HUB_NUMBER}, "spoke-a-proj": {"number": "222"},
                                                 "spoke-b-proj": {"number": "333"}})
        self.assertEqual(res.returncode, 1, res.stderr)
        text = "\n".join(report["warnings"])
        self.assertIn("허브 %s(hub-perimeter)와 연결 프로젝트 spoke-a-proj(spoke-perimeter)의 서비스 경계가 다릅니다" % HUB, text)
        self.assertIn("연결 프로젝트 경계 'spoke-perimeter' 에 serviceAccount:%s 의 인그레스 규칙" % RUNTIME_SA, text)
        self.assertIn("허브 경계 'hub-perimeter' 에 projects/222 로 나가는 이그레스 규칙", text)
        self.assertIn("연결 프로젝트 spoke-b-proj(경계 밖)", text)
        self.assertIn("[담당: 보안(VPC-SC) 담당]", text)

    def test_same_perimeter_is_silent_and_unreadable_perimeters_are_unverified(self):
        perimeters = [{"name": "accessPolicies/999/servicePerimeters/all", "title": "all",
                       "status": {"resources": ["projects/" + HUB_NUMBER, "projects/222"], "restrictedServices": []}}]
        projects = {HUB: {"number": HUB_NUMBER}, "spoke-a-proj": {"number": "222"}}
        res, report = self.linked("spoke-a-proj", FAKE_ORGS={"*": "111"}, FAKE_PERIMETERS=perimeters,
                                  FAKE_PROJECTS=projects)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(report["warnings"], [])
        res, report = self.linked("spoke-a-proj", FAKE_ORGS={"*": "111"}, FAKE_ACM_DENIED="1", FAKE_PROJECTS=projects)
        self.assertEqual(res.returncode, 1, res.stderr)
        self.assertTrue(any("같은 VPC 서비스 제어 경계인지 확인하지 못했습니다" in u["text"] for u in report["unverified"]))


class ReportTest(Harness):
    def model(self, events, exit_code=0, mode="install", product="acp", args=()):
        state = tempfile.mkdtemp(dir=self.tmp.name)
        rows = [("meta", "product", product), ("meta", "entry", "install"), ("meta", "mode", mode),
                ("ctx", "project", HUB), ("ctx", "account", "installer@example.org")]
        rows += [("arg", a) for a in args] + list(events)
        with open(os.path.join(state, "events.tsv"), "w", encoding="utf-8") as fh:
            for row in rows:
                fh.write("\t".join(row) + "\n")
        return install_guide.build_model(install_guide.load_state(state), exit_code, "ko")

    def test_preflight_and_dry_run_say_will_be_handled_not_was_handled(self):
        events = [("auto", "조직 정책 자동 대응: 도메인 제한 공유")]
        for mode in ("preflight", "dry-run"):
            m = self.model(events, mode=mode)
            text = install_guide.render_markdown(m) + install_guide.render_box(m, "")
            self.assertIn("설치 시 자동으로 처리할 것", text, mode)
            self.assertNotIn("자동으로 처리한 것", text, mode)
        m = self.model(events, mode="install")
        text = install_guide.render_markdown(m) + install_guide.render_box(m, "")
        self.assertIn("자동으로 처리한 것", text)
        self.assertNotIn("설치 시 자동으로 처리할 것", text)
        en = install_guide.render_markdown(self.model(events, mode="preflight"), "en")
        self.assertIn("Will be handled automatically on install", en)

    def test_follow_up_commands_pin_the_release_of_the_checkout_never_main(self):
        with open(os.path.join(ROOT, "src", "controlplane", "__init__.py"), encoding="utf-8") as fh:
            version = re.search(r'__version__ = "([^"]+)"', fh.read()).group(1)
        for mode, code in (("preflight", 0), ("install", 0), ("install", 1)):
            m = self.model([], exit_code=code, mode=mode, args=("--project", HUB))
            for key in ("install", "preflight"):
                self.assertIn("ACP_REF=v%s bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/v%s/scripts/"
                              "install.sh) --project %s" % (version, version, HUB), m["resume"][key], (mode, key))
                self.assertNotIn("raw/main", m["resume"][key])
            self.assertNotIn("raw/main", install_guide.render_markdown(m) + install_guide.render_box(m, ""))

    def test_an_explicit_ref_of_the_run_wins_over_the_checkout_version(self):
        m = self.model([("meta", "ref", "v9.9.9")], args=("--project", HUB))
        self.assertIn("ACP_REF=v9.9.9 bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/v9.9.9/",
                      m["resume"]["install"])
        m = self.model([("meta", "ref", "bad ref;rm")], args=("--project", HUB))
        self.assertNotIn("bad ref", m["resume"]["install"])

    def test_unverified_items_have_their_own_section_and_are_not_ready(self):
        events = [("unverified", "조직 정책 전체 를 읽지 못해 판정하지 못했습니다", "gcloud org-policies list --project p")]
        m = self.model(events, mode="preflight")
        self.assertEqual(m["status"], "pf_warn")
        self.assertEqual(m["status_text"], "⚠ 설치 가능(확인 불가 1)")
        md = install_guide.render_markdown(m)
        self.assertIn("## 확인하지 못한 항목 (통과로 보지 않음)", md)
        self.assertIn("확인 방법: `gcloud org-policies list --project p`", md)
        self.assertIn("확인하지 못한 항목(통과 아님) (1)", install_guide.render_box(m, ""))
        m = self.model(events + [("warn", "주의 1건")], mode="preflight")
        self.assertEqual(m["status_text"], "⚠ 설치 가능(경고 1) · 확인 불가 1")

    def test_guide_preflight_exit_is_1_with_only_unverified_items(self):
        res, report = self.bash('guide_unverified "판정 불가" "gcloud x"\nguide_preflight_exit', guide=True, mode="preflight")
        self.assertEqual(res.returncode, 1)
        self.assertEqual(report["unverified"], [{"text": "판정 불가", "how": "gcloud x"}])
        self.assertEqual(report["exit_code"], 1)

    def test_custom_constraint_denial_is_classified_with_its_name_and_owner(self):
        gid, params = install_guide.classify(
            "ERROR: (gcloud.run.deploy) FAILED_PRECONDITION: Operation denied by custom org policies: "
            "[customConstraints/custom.denyPublicRun]: Cloud Run services must be internal")
        self.assertEqual(gid, "custom_org_policy_denied")
        self.assertEqual(params["constraint"], "custom.denyPublicRun")
        m = self.model([("error", "Operation denied by custom org policies: [customConstraints/custom.denyPublicRun]")],
                       exit_code=1)
        block = m["blockers"][0]
        self.assertEqual(block["id"], "custom_org_policy_denied")
        self.assertEqual(block["owner_label"], "조직 정책 관리자")
        self.assertIn("gcloud org-policies describe-custom-constraint custom.denyPublicRun", "\n".join(block["actions"]))
        self.assertIn("사전 점검으로 예측할 수 없습니다", block["impact"])

    def test_runtime_denials_of_the_new_constraints_are_classified(self):
        self.assertEqual(install_guide.classify(
            "FAILED_PRECONDITION: Service account creation is not allowed on this project.")[0], "sa_creation_denied")
        gid, params = install_guide.classify("Request violates constraint constraints/gcp.restrictServiceUsage: "
                                             "run.googleapis.com")
        self.assertEqual(gid, "required_api_denied")
        m = self.model([("error", "Request violates constraint constraints/gcp.restrictServiceUsage: run.googleapis.com")],
                       exit_code=1)
        self.assertIn("gcp.restrictServiceUsage", m["blockers"][0]["title"])
        # A predefined constraint the preflight does not model keeps the generic organization-policy guide and its name.
        gid, params = install_guide.classify("violates constraint constraints/compute.vmExternalIpAccess")
        self.assertEqual((gid, params["constraint"]), ("org_policy_denied", "constraints/compute.vmExternalIpAccess"))

    def test_every_catalog_entry_has_cause_impact_owner_action_and_verify(self):
        for gid, entry in install_guide.CATALOG.items():
            self.assertEqual(len(entry["title"]), 2, gid)
            self.assertTrue(entry["cause"][0] and entry["impact"][0], gid)
            self.assertIn(entry["owner"], install_guide.OWNERS, gid)
            self.assertTrue(entry["actions"], gid)
            self.assertTrue(entry["verify"], gid)
            self.assertTrue(re.search("[가-힣]", entry["title"][0] + entry["cause"][0]), gid)


class InstallerEntryTest(Harness):
    def test_bad_ref_is_refused_before_anything_is_downloaded(self):
        res = subprocess.run(["bash", os.path.join(ROOT, "scripts", "install.sh"), "--project", HUB],
                             capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL,
                             env=self.env(ACP_REF="--upload-pack=x"))
        self.assertEqual(res.returncode, 1)
        self.assertIn("ACP_REF 는 브랜치나 릴리스 태그 이름이어야 합니다", res.stderr)
        self.assertEqual(self.calls(), [])

    def test_installer_downloads_the_pinned_ref_and_explains_a_blocked_network(self):
        with open(os.path.join(ROOT, "scripts", "install.sh"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn('REPO_REF="${ACP_REF:-main}"', text)
        self.assertIn('CLONE_REF_ARGS=(--branch "$REPO_REF")', text)
        self.assertIn('fetch --depth 1 --quiet origin "$REPO_REF"', text)
        self.assertIn("사내망/프록시에서 github.com 이 막혀 있다면", text)
        self.assertIn("릴리스 압축 파일을 반입해 풀고 그 안의 scripts/install.sh 를 실행하세요", text)

    def test_streamed_install_of_a_pinned_ref_clones_exactly_that_ref(self):
        # A fake git records the clone; the installer then stops because the fake clone holds no scripts.
        git_log = os.path.join(self.tmp.name, "git.log")
        self.write_bin("git", '#!/bin/sh\necho "$*" >> "%s"\nexit 1\n' % git_log)
        with open(os.path.join(ROOT, "scripts", "install.sh"), encoding="utf-8") as fh:
            script = fh.read()
        home = os.path.join(self.tmp.name, "home")
        os.makedirs(home)
        res = subprocess.run(["bash", "-s", "--", "--project", HUB], input=script, capture_output=True, text=True,
                             check=False, env=self.env(ACP_REF="v2.7.4", HOME=home, ACP_INSTALL_DIR=os.path.join(home, "acp")))
        self.assertEqual(res.returncode, 1)
        with open(git_log, encoding="utf-8") as fh:
            self.assertIn("clone --depth 1 --branch v2.7.4 https://github.com/ldu1225/ai-control-plane.git", fh.read())
        self.assertIn("(v2.7.4) 를 내려받지 못했습니다", res.stderr)
        self.assertIn("git ls-remote --tags", res.stderr)


class TeardownFlagsTest(Harness):
    def teardown_script(self, *args, stdin=subprocess.DEVNULL, **extra):
        self.write_bin("bq", "#!/bin/sh\nexit 1\n")
        return subprocess.run(["bash", os.path.join(ROOT, "scripts", "teardown.sh"), *args], capture_output=True,
                              text=True, check=False, stdin=stdin, env=self.env(**extra), cwd=self.tmp.name)

    def test_without_a_terminal_and_without_yes_it_stops_with_the_reason_and_deletes_nothing(self):
        res = self.teardown_script("--project", HUB)
        self.assertEqual(res.returncode, 1)
        self.assertIn("터미널이 없는 실행(CI·파이프)이라 확인 입력을 받을 수 없습니다", res.stderr)
        self.assertIn("--yes", res.stderr)
        self.assertFalse([c for c in self.calls() if " delete " in " %s " % c or "remove-iam-policy-binding" in c])

    def test_yes_and_short_y_run_without_a_prompt(self):
        for flag in ("--yes", "-y"):
            res = self.teardown_script("--project", HUB, flag)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("Kept on purpose", res.stdout)

    def test_dry_run_needs_no_confirmation_and_changes_nothing(self):
        res = self.teardown_script("--project", HUB, "--dry-run")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse([c for c in self.calls() if " delete " in " %s " % c])

    def test_wrong_confirmation_cancels_in_korean(self):
        res = subprocess.run(["bash", os.path.join(ROOT, "scripts", "teardown.sh"), "--project", HUB],
                             capture_output=True, text=True, check=False, input="other-project\n",
                             env=self.env(ACP_FORCE_PROMPT="1"), cwd=self.tmp.name)
        self.assertEqual(res.returncode, 1)
        self.assertIn("입력한 프로젝트 ID 가 일치하지 않아 취소했습니다. 아무것도 삭제하지 않았습니다", res.stderr)


class DatasetLocationTest(Harness):
    def test_dataset_creation_failure_stops_and_never_falls_back_to_the_us_multi_region(self):
        bq_log = os.path.join(self.tmp.name, "bq.log")
        self.write_bin("bq", '#!/bin/sh\necho "$*" >> "%s"\ncase "$*" in *" mk "*) '
                             'echo "BigQuery error in mk operation: Location asia-northeast3 violates constraint '
                             'constraints/gcp.resourceLocations" >&2; exit 1;; esac\nexit 1\n' % bq_log)
        res, _ = self.bash('DRY_RUN=0; ensure_ai_log_sink %s ge_analytics asia-northeast3 acp-ai-logs; echo REACHED' % HUB)
        self.assertEqual(res.returncode, 1)
        self.assertNotIn("REACHED", res.stdout)
        with open(bq_log, encoding="utf-8") as fh:
            calls = fh.read()
        self.assertIn("--location asia-northeast3 mk --dataset", calls)
        self.assertNotIn("--location US", calls)
        self.assertIn("다른 위치(US 등)에 대신 만들지 않았습니다", res.stderr)
        self.assertIn("--dataset-location", res.stderr)
        self.assertIn("violates constraint constraints/gcp.resourceLocations", res.stderr)   # the real cause is shown

    def test_linked_project_dataset_failure_is_reported_not_swallowed(self):
        self.write_bin("bq", "#!/bin/sh\nexit 1\n")
        res, _ = self.bash('DRY_RUN=0; prepare_linked_project_telemetry spoke-a-proj ge_analytics asia-northeast3 '
                           'acp-ai-logs true false false false asia-northeast3; echo REACHED')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("REACHED", res.stdout)
        self.assertIn("연결 프로젝트 spoke-a-proj: 감사 로그 데이터세트 spoke-a-proj:ge_analytics 를 asia-northeast3 에 만들지 못해",
                      res.stderr)
        self.assertIn("[담당: 연결 프로젝트 소유자]", res.stderr)


class SecretReplicationTest(Harness):
    BODY = 'DRY_RUN=0; ORGPOL_LOCATIONS_RESTRICTED=%s; ensure_secret_created acp-session %s asia-northeast3 && echo CREATED'

    def test_no_automatic_replication_where_resource_locations_are_restricted(self):
        env = self.env(FAKE_RULES={"^secrets describe": [1, "", ""],
                                   "^secrets create .*user-managed": [1, "", "ERROR: PERMISSION_DENIED: nope"]})
        res, _ = self.bash(self.BODY % ("1", HUB), env)
        self.assertNotIn("CREATED", res.stdout)
        self.assertFalse([c for c in self.calls() if "--replication-policy=automatic" in c])
        self.assertIn("자동 복제(Google 이 위치 선택)로 대체하지 않았습니다", res.stderr)
        self.assertIn("PERMISSION_DENIED: nope", res.stderr)   # the real cause is shown, not hidden

    def test_location_violation_never_falls_back_even_when_the_policy_was_not_read(self):
        env = self.env(FAKE_RULES={"^secrets describe": [1, "", ""], "^secrets create .*user-managed": [
            1, "", "ERROR: Constraint constraints/gcp.resourceLocations violated for projects/x"]})
        res, _ = self.bash(self.BODY % ("0", HUB), env)
        self.assertNotIn("CREATED", res.stdout)
        self.assertFalse([c for c in self.calls() if "--replication-policy=automatic" in c])

    def test_unrestricted_project_falls_back_loudly(self):
        env = self.env(FAKE_RULES={"^secrets describe": [1, "", ""],
                                   "^secrets create .*user-managed": [1, "", "ERROR: location not supported"]})
        res, _ = self.bash(self.BODY % ("0", HUB), env)
        self.assertIn("CREATED", res.stdout)
        self.assertTrue([c for c in self.calls() if "--replication-policy=automatic" in c])
        self.assertIn("자동 복제(Google 이 저장 위치 선택)로 만들었습니다", res.stderr)

    def test_regional_creation_is_the_normal_path(self):
        res, _ = self.bash(self.BODY % ("1", HUB), self.env(FAKE_RULES={"^secrets describe": [1, "", ""]}))
        self.assertIn("CREATED", res.stdout)
        created = [c for c in self.calls() if c.startswith("secrets create")]
        self.assertEqual(len(created), 1)
        self.assertIn("--replication-policy=user-managed --locations=asia-northeast3", created[0])


# gcloud verbs that change something. A read-only preflight must make none of these calls.
MUTATING = re.compile(r"\b(create|delete|update|enable|disable|add-iam-policy-binding|remove-iam-policy-binding|"
                      r"set-iam-policy|set-policy|deploy|submit|link|undelete|versions add|rm|cp|mk)\b")


class EndToEndPreflightTest(Harness):
    """scripts/deploy.sh --preflight-only as a customer runs it: every check wired in, nothing changed."""

    def preflight(self, *args, **extra):
        self.write_bin("bq", '#!/bin/sh\necho "bq $*" >> "$FAKE_GCLOUD_LOG"\nexit 1\n')
        env = self.env(CAPS_ALLOW_LOOPBACK_HTTP="1", CAPS_API_KEY="gcpai_test_preflight_key",
                       ACP_RETRY_SLEEP="0", PROJECT_NUMBER=None, **extra)
        for old in os.listdir(self.tmp.name):
            if old.startswith("install-report-"):
                os.remove(os.path.join(self.tmp.name, old))
        res = subprocess.run(
            ["bash", os.path.join(ROOT, "scripts", "deploy.sh"), "--preflight-only", "--project", HUB,
             "--caps-api-url", self.crm, "--report-format", "json", *args],
            capture_output=True, text=True, check=False, env=env, cwd=self.tmp.name, stdin=subprocess.DEVNULL)
        found = [f for f in os.listdir(self.tmp.name) if f.startswith("install-report-") and f.endswith(".json")]
        report = None
        if found:
            with open(os.path.join(self.tmp.name, found[0]), encoding="utf-8") as fh:
                report = json.load(fh)
        return res, report

    READY = {"FAKE_REGIONS": ProjectAndRegionTest.REGIONS,
             "FAKE_RULES": {"^billing projects describe": [0, "True\n", ""]}}

    def assert_read_only(self):
        changed = [c for c in self.calls() if MUTATING.search(c) and "--help" not in c]
        self.assertEqual(changed, [])
        self.assertFalse(os.path.exists(os.path.join(ROOT, "deploy.%s.env" % HUB)))

    def test_ready_environment_is_exit_0_with_no_warning_and_no_unverified_item(self):
        res, report = self.preflight(**self.READY)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(report["status"], "pf_ok")
        self.assertEqual(report["blockers"], [])
        self.assertEqual(report["warnings"], [])
        self.assertEqual(report["unverified"], [])
        for needle in ("[OK]   리전 asia-northeast3: Cloud Run 사용 가능", "[OK]   설치 계정 installer@example.org",
                       "[OK]   결제 계정 연결됨", "조직에 속하지 않은 프로젝트라 서비스 경계에 들어갈 수 없습니다"):
            self.assertIn(needle, res.stdout)
        self.assert_read_only()

    def test_constrained_environment_reports_every_blocker_in_one_run_and_changes_nothing(self):
        res, report = self.preflight(
            "--region", "asia-northeast33", "--link-projects", "spoke-gone-proj", "--ingress", "all",
            FAKE_REGIONS=ProjectAndRegionTest.REGIONS,
            FAKE_RULES={"^billing projects describe": [0, "False\n", ""]},
            FAKE_PROJECTS={HUB: {"number": HUB_NUMBER}},
            FAKE_POLICIES={"iam.disableServiceAccountCreation": {"booleanPolicy": {"enforced": True}},
                           "run.allowedIngress": {"listPolicy": {"allowedValues": ["internal"]}}})
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
        ids = [b["id"] for b in report["blockers"]]
        for expected in ("region_unavailable", "billing_disabled", "sa_creation_denied", "ingress_internal_only"):
            self.assertIn(expected, ids)
        owners = {b["id"]: b["owner_label"] for b in report["blockers"]}
        self.assertEqual(owners["billing_disabled"], "결제 관리자")
        self.assertEqual(owners["ingress_internal_only"], "조직 정책 관리자")
        sa_block = next(b for b in report["blockers"] if b["id"] == "sa_creation_denied")
        for account in ("ai-control-plane-sa@", "ai-control-plane-signin@", "ai-control-plane-build@"):
            self.assertIn(account, sa_block["cause"])
        self.assertTrue(any("spoke-gone-proj" in w for w in report["warnings"]))
        self.assertEqual({m["owner_label"] for m in report["mails"]}, {"조직 정책 관리자", "결제 관리자"})
        # Started from a checkout with scripts/deploy.sh: the follow-up command is that local script (never raw/main).
        self.assertIn("scripts/deploy.sh --project %s" % HUB, report["resume"]["install"])
        self.assertNotIn("--preflight-only", report["resume"]["install"])
        self.assertNotIn("raw/main", json.dumps(report))
        self.assertEqual(report["progress"]["created"], "none")
        self.assert_read_only()

    def test_unreadable_environment_is_exit_1_and_names_what_could_not_be_verified(self):
        self.server.fail[HUB] = 403
        res, report = self.preflight(FAKE_ORGS={"*": "111222333"}, FAKE_ACM_DENIED="1", FAKE_UNREADABLE={
            "run.allowedIngress": "ERROR: PERMISSION_DENIED: The caller does not have permission"})
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertEqual(report["blockers"], [])
        text = "\n".join(u["text"] for u in report["unverified"])
        for needle in ("설치 계정 installer@example.org 의 '%s' 권한을 확인하지 못했습니다" % HUB, "결제 연결 상태를 읽지 못했습니다",
                       "조직 정책 1개(run.allowedIngress", "VPC 서비스 제어 경계 소속 여부를 확인하지 못했습니다"):
            self.assertIn(needle, text)
        self.assertTrue(all(u["how"].startswith("gcloud ") for u in report["unverified"]), report["unverified"])
        self.assertIn("확인 불가 %d" % len(report["unverified"]), report["status_text"])
        self.assert_read_only()


if __name__ == "__main__":
    unittest.main()
