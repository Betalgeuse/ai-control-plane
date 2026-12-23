"""v2.11.2 Enterprise A Landing-Zone IaC, CMEK, Invoker IAM, Ingress, Preflight & Teardown tests.

Strictly offline; uses synthetic identifiers only (demo-*, example.org).
Secret-like tokens are assembled dynamically at runtime so prepublish_scan.py stays clean.
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import tempfile
import textwrap
import unittest

import support  # noqa: F401
import test_scripts

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
HUB = "demo-hub-proj"
HUB_SA = f"ai-control-plane-sa@{HUB}.iam.gserviceaccount.com"
BUILD_SA = f"ai-control-plane-build@{HUB}.iam.gserviceaccount.com"
SCHED_SA = f"ai-control-plane-scheduler@{HUB}.iam.gserviceaccount.com"
BRIDGE_SA = f"ai-control-plane-signin@{HUB}.iam.gserviceaccount.com"
ENFORCER_SA = f"ai-control-plane-enforcer@{HUB}.iam.gserviceaccount.com"
KMS_KEY = f"projects/{HUB}/locations/asia-northeast3/keyRings/corp-ring/cryptoKeys/acp-key"
CENTRAL_KMS_KEY = "projects/demo-kms-host/locations/asia-northeast3/keyRings/corp-ring/cryptoKeys/acp-key"
DS_KMS_KEY = "projects/demo-kms-host/locations/us/keyRings/corp-ring/cryptoKeys/bq-key"


def _read(rel: str) -> str:
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


def _write_exec(path: str, body: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(body)
    os.chmod(path, os.stat(path).st_mode | stat.S_IRWXU)


def setUpModule():  # pylint: disable=invalid-name
    test_scripts.setUpModule()


def tearDownModule():  # pylint: disable=invalid-name
    test_scripts.tearDownModule()


def _make_preflight_env(tmp: str, policies=None, errors=None, extra=None):
    bindir = os.path.join(tmp, "bin")
    os.makedirs(bindir, exist_ok=True)
    log_path = os.path.join(tmp, "gcloud.log")
    gcloud_stub = textwrap.dedent("""\
        #!/usr/bin/env python3
        import json, os, sys
        args = sys.argv[1:]
        with open(os.environ["PF_LOG"], "a", encoding="utf-8") as fh:
            fh.write(" ".join(args) + "\\n")
        policies = json.loads(os.environ.get("PF_POLICIES", "{}"))
        errors = json.loads(os.environ.get("PF_ERRORS", "{}"))
        if args[:2] == ["services", "enable"]:
            sys.exit(0)
        if args[:2] == ["storage", "buckets"]:
            sys.exit(0)
        if args[:2] == ["projects", "get-ancestors"]:
            print("[]")
            sys.exit(0)
        if args[:2] == ["org-policies", "describe"]:
            cname = args[2][len("constraints/"):]
            if cname in errors:
                sys.stderr.write(errors[cname] + "\\n")
                sys.exit(1)
            print(json.dumps(policies.get(cname, {"name": f"projects/p/policies/{cname}"})))
            sys.exit(0)
        if args[:3] == ["resource-manager", "org-policies", "describe"]:
            sys.stderr.write("ERROR: v1 org-policies must not be called\\n")
            sys.exit(99)
        sys.exit(0)
    """)
    _write_exec(os.path.join(bindir, "gcloud"), gcloud_stub)
    _write_exec(os.path.join(bindir, "docker"), "#!/bin/sh\nexit 1\n")
    env = dict(
        os.environ,
        PATH=bindir + os.pathsep + "/usr/bin:/bin",
        PF_LOG=log_path,
        PF_POLICIES=json.dumps(policies or {}),
        PF_ERRORS=json.dumps(errors or {}),
        ACP_RETRY_SLEEP="0",
        INSTALL_GUIDE="0",
    )
    env.update(extra or {})
    return env, log_path


class InvokerIamAndOidcAudienceTest(unittest.TestCase):
    """P0 #1 & #2: Caps API roles/run.invoker grant, CAPS_API_INVOKER_IAM, root OIDC audience, CLOUD_RUN_INVOKER_IAM."""

    def test_deploy_grants_caps_api_invoker_and_sets_root_oidc_audience(self):
        test_scripts.FAKE_CAPS.reset(health=200)
        key = "gcpai_" + "invoker_test_" + "123456"
        with tempfile.TemporaryDirectory() as tmp:
            env, log = test_scripts.fake_env(
                tmp,
                CAPS_API_PROJECT="demo-caps-proj",
                CAPS_API_REGION="us-central1",
                CAPS_API_KEY=key,
                ACP_RETRY_SLEEP="0",
            )
            cfg = os.path.join(tmp, "deploy.env")
            with open(cfg, "w", encoding="utf-8") as fh:
                fh.write(test_scripts.CapsApiRealRunTest.CONFIG)
            res = test_scripts.run_script(os.path.join(ROOT, "scripts/deploy.sh"), ["--config", cfg], env)
            calls = test_scripts.read_log(log).splitlines()

        self.assertEqual(res.returncode, 0, msg=(res.stdout[-1500:], res.stderr[-1500:]))
        inv_calls = [
            c for c in calls
            if c.startswith("run services add-iam-policy-binding gcp-ai-usage-caps-api ")
            and "--project demo-caps-proj" in c
            and "--region us-central1" in c
            and f"serviceAccount:{HUB_SA}" in c
            and "roles/run.invoker" in c
        ]
        self.assertEqual(len(inv_calls), 1, calls)

        maint_calls = [c for c in calls if "scheduler jobs create http ai-control-plane-maintenance" in c]
        self.assertEqual(len(maint_calls), 1, calls)
        # Base URL from stub is custom PUBLIC_BASE_URL https://dashboard.invalid; audience must be root BASE_URL
        # (matching --uri https://dashboard.invalid/api/v1/system/maintenance with zero path suffix).
        expected_aud = "https://dashboard.invalid"
        self.assertIn(f"--oidc-token-audience={expected_aud}", maint_calls[0])
        self.assertNotIn(f"--oidc-token-audience={expected_aud}/", maint_calls[0])
        with open(os.path.join(ROOT, "scripts", "deploy.sh"), encoding="utf-8") as fh:
            dep_txt = fh.read()
        self.assertIn('--oidc-token-audience="${BASE_URL}"', dep_txt)
        self.assertNotIn('--oidc-token-audience="${RUN_URL}"', dep_txt)

        main_deploys = [c for c in calls if c.startswith("run deploy ai-control-plane ")]
        self.assertTrue(main_deploys, calls)
        self.assertIn("CAPS_API_INVOKER_IAM=auto", main_deploys[-1])
        self.assertIn("CLOUD_RUN_INVOKER_IAM=false", main_deploys[-1])

    def test_cross_project_caps_invoker_permission_denied_warns_with_manual_command(self):
        test_scripts.FAKE_CAPS.reset(health=200)
        key = "gcpai_" + "invoker_perm_" + "123456"
        with tempfile.TemporaryDirectory() as tmp:
            env, _ = test_scripts.fake_env(
                tmp,
                CAPS_API_PROJECT="demo-caps-proj",
                CAPS_API_KEY=key,
                ACP_RETRY_SLEEP="0",
                FAKE_FAIL_RE=r"^run services add-iam-policy-binding gcp-ai-usage-caps-api ",
                FAKE_SAY_ERR=json.dumps({
                    "^run services add-iam-policy-binding gcp-ai-usage-caps-api ": "ERROR: PERMISSION_DENIED"
                }),
            )
            cfg = os.path.join(tmp, "deploy.env")
            with open(cfg, "w", encoding="utf-8") as fh:
                fh.write(test_scripts.CapsApiRealRunTest.CONFIG)
            res = test_scripts.run_script(os.path.join(ROOT, "scripts/deploy.sh"), ["--config", cfg], env)

        self.assertEqual(res.returncode, 0, msg=res.stderr[-1500:])
        self.assertIn("gcloud run services add-iam-policy-binding gcp-ai-usage-caps-api --project demo-caps-proj", res.stderr)
        self.assertIn("roles/run.invoker", res.stderr)

    def test_require_invoker_iam_and_drs_sets_true_on_both_env_vars(self):
        test_scripts.FAKE_CAPS.reset(health=200)
        key = "gcpai_" + "invoker_iap_" + "123456"
        say = {
            "^org-policies describe constraints/run\\.managed\\.requireInvokerIam ": json.dumps(
                {"spec": {"rules": [{"enforce": True}]}}
            ),
            "^org-policies describe constraints/iam\\.managed\\.allowedPolicyMembers ": json.dumps(
                {"spec": {"rules": [{"enforce": True}]}}
            ),
        }
        with tempfile.TemporaryDirectory() as tmp:
            env, log = test_scripts.fake_env(
                tmp,
                CAPS_API_KEY=key,
                ACP_RETRY_SLEEP="0",
                FAKE_SAY=json.dumps(say),
            )
            cfg = os.path.join(tmp, "deploy.env")
            with open(cfg, "w", encoding="utf-8") as fh:
                fh.write(test_scripts.CapsApiRealRunTest.CONFIG)
            res = test_scripts.run_script(os.path.join(ROOT, "scripts/deploy.sh"), ["--config", cfg], env)
            calls = test_scripts.read_log(log).splitlines()

        self.assertEqual(res.returncode, 0, msg=(res.stdout[-1500:], res.stderr[-1500:]))
        main_deploys = [c for c in calls if c.startswith("run deploy ai-control-plane ")]
        self.assertEqual(len(main_deploys), 1, main_deploys)
        self.assertIn("--iap", main_deploys[0])
        self.assertIn("CAPS_API_INVOKER_IAM=true", main_deploys[0])
        self.assertIn("CLOUD_RUN_INVOKER_IAM=true", main_deploys[0])

    def test_allow_unauthenticated_verifies_allusers_and_falls_back_to_iap_when_dropped(self):
        test_scripts.FAKE_CAPS.reset(health=200)
        key = "gcpai_" + "allusers_drop_" + "123456"
        say = {
            "^run services get-iam-policy ai-control-plane ": json.dumps({"bindings": []}),
        }
        with tempfile.TemporaryDirectory() as tmp:
            env, log = test_scripts.fake_env(
                tmp,
                CAPS_API_KEY=key,
                ACP_RETRY_SLEEP="0",
                FAKE_FAIL_RE=r"^run deploy ai-control-plane .*--no-invoker-iam-check",
                FAKE_SAY=json.dumps(say),
            )
            cfg = os.path.join(tmp, "deploy.env")
            with open(cfg, "w", encoding="utf-8") as fh:
                fh.write(test_scripts.CapsApiRealRunTest.CONFIG)
            res = test_scripts.run_script(os.path.join(ROOT, "scripts/deploy.sh"), ["--config", cfg], env)
            calls = test_scripts.read_log(log).splitlines()

        self.assertEqual(res.returncode, 0, msg=(res.stdout[-1500:], res.stderr[-1500:]))
        main_deploys = [c for c in calls if c.startswith("run deploy ai-control-plane ")]
        self.assertEqual(len(main_deploys), 3, main_deploys)
        self.assertIn("--allow-unauthenticated", main_deploys[1])
        self.assertIn("CLOUD_RUN_INVOKER_IAM=false", main_deploys[1])
        self.assertIn("--iap", main_deploys[2])
        self.assertIn("CLOUD_RUN_INVOKER_IAM=true", main_deploys[2])
        self.assertIn("allUsers was NOT bound", res.stderr)

    def test_allow_unauthenticated_succeeds_when_allusers_bound(self):
        test_scripts.FAKE_CAPS.reset(health=200)
        key = "gcpai_" + "allusers_ok_" + "123456"
        say = {
            "^run services get-iam-policy ai-control-plane ": json.dumps(
                {"bindings": [{"role": "roles/run.invoker", "members": ["allUsers"]}]}
            ),
        }
        with tempfile.TemporaryDirectory() as tmp:
            env, log = test_scripts.fake_env(
                tmp,
                CAPS_API_KEY=key,
                ACP_RETRY_SLEEP="0",
                FAKE_FAIL_RE=r"^run deploy ai-control-plane .*--no-invoker-iam-check",
                FAKE_SAY=json.dumps(say),
            )
            cfg = os.path.join(tmp, "deploy.env")
            with open(cfg, "w", encoding="utf-8") as fh:
                fh.write(test_scripts.CapsApiRealRunTest.CONFIG)
            res = test_scripts.run_script(os.path.join(ROOT, "scripts/deploy.sh"), ["--config", cfg], env)
            calls = test_scripts.read_log(log).splitlines()

        self.assertEqual(res.returncode, 0, msg=(res.stdout[-1500:], res.stderr[-1500:]))
        main_deploys = [c for c in calls if c.startswith("run deploy ai-control-plane ")]
        self.assertEqual(len(main_deploys), 2, main_deploys)
        self.assertIn("--allow-unauthenticated", main_deploys[1])
        self.assertIn("CLOUD_RUN_INVOKER_IAM=false", main_deploys[1])


class CmekAndBuildBucketTest(unittest.TestCase):
    """P0 #3 & P1 #3: CMEK flags, central KMS safety, propagation retries, build bucket isolation, 50-version lifecycle."""

    def test_ensure_cmek_central_kms_pregrant_safe_and_skips_local_api_enable(self):
        with tempfile.TemporaryDirectory() as tmp:
            bindir = os.path.join(tmp, "bin")
            os.makedirs(bindir)
            log_path = os.path.join(tmp, "calls.log")
            gcloud_stub = textwrap.dedent("""\
                #!/usr/bin/env python3
                import json, os, sys
                args = sys.argv[1:]
                line = " ".join(args)
                with open(os.environ["LOG"], "a", encoding="utf-8") as fh:
                    fh.write(line + "\\n")
                if args[:3] == ["kms", "keys", "get-iam-policy"]:
                    # GCS is already pre-granted; others return empty so add-iam-policy-binding is attempted.
                    print(json.dumps({"bindings": [{
                        "role": "roles/cloudkms.cryptoKeyEncrypterDecrypter",
                        "members": ["serviceAccount:service-123456789012@gs-project-accounts.iam.gserviceaccount.com"],
                    }]}))
                    sys.exit(0)
                if args[:3] == ["kms", "keys", "add-iam-policy-binding"]:
                    sys.stderr.write("ERROR: PERMISSION_DENIED: caller lacks roles/cloudkms.admin on central project\\n")
                    sys.exit(1)
                if args[:2] == ["storage", "service-agent"]:
                    print("service-123456789012@gs-project-accounts.iam.gserviceaccount.com")
                    sys.exit(0)
                if args[:3] == ["scheduler", "cmek-config", "describe"]:
                    print("")
                    sys.exit(0)
                sys.exit(0)
            """)
            bq_stub = textwrap.dedent("""\
                #!/usr/bin/env python3
                import os, sys
                with open(os.environ["LOG"], "a", encoding="utf-8") as fh:
                    fh.write("bq " + " ".join(sys.argv[1:]) + "\\n")
                if "--encryption_service_account" in sys.argv:
                    print("bq-123456789012@bigquery-encryption.iam.gserviceaccount.com")
                sys.exit(0)
            """)
            _write_exec(os.path.join(bindir, "gcloud"), gcloud_stub)
            _write_exec(os.path.join(bindir, "bq"), bq_stub)
            env = dict(os.environ, PATH=bindir + os.pathsep + "/usr/bin:/bin", LOG=log_path, ACP_RETRY_SLEEP="0")
            script = textwrap.dedent(f"""\
                set -euo pipefail
                source "{ROOT}/scripts/lib/common.sh"
                PROJECT_NUMBER=123456789012
                KMS_KEY="{CENTRAL_KMS_KEY}"
                DATASET_KMS_KEY=""
                ensure_cmek "{HUB}" asia-northeast3 asia-northeast3 "{HUB}" 0
            """)
            res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, check=False)
            calls = pathlib.Path(log_path).read_text(encoding="utf-8").splitlines()

        self.assertEqual(res.returncode, 0, msg=(res.stdout, res.stderr))
        self.assertFalse(any("services enable cloudkms.googleapis.com" in c for c in calls), calls)
        # GCS was already pre-granted, so add-iam-policy-binding must NOT be called for gs-project-accounts.
        self.assertFalse(
            any("add-iam-policy-binding" in c and "gs-project-accounts" in c for c in calls),
            calls,
        )
        # Cloud Scheduler CMEK config was updated.
        self.assertTrue(
            any(f"scheduler cmek-config update --location=asia-northeast3 --kms-key-name={CENTRAL_KMS_KEY}" in c for c in calls),
            calls,
        )
        self.assertIn("assuming a KMS administrator pre-granted it", res.stderr)

    def test_deploy_applies_cmek_to_all_resources_and_isolates_build_bucket(self):
        test_scripts.FAKE_CAPS.reset(health=200)
        key = "gcpai_" + "cmek_full_" + "123456"
        with tempfile.TemporaryDirectory() as tmp:
            env, log = test_scripts.fake_env(
                tmp,
                CAPS_API_KEY=key,
                ACP_RETRY_SLEEP="0",
                BUILD_SOURCE="upload",
                FAKE_SAY=json.dumps({
                    "^storage service-agent": "service-123456789012@gs-project-accounts.iam.gserviceaccount.com",
                    "^scheduler cmek-config describe": "",
                    "^logging sinks describe ai-control-plane-ai-logs": "serviceAccount:service-123456789012@gcp-sa-logging.iam.gserviceaccount.com",
                }),
            )
            # Stateful bq stub: `show --dataset` returns 1 before `mk`, then `show --format=prettyjson` returns {}.
            bq_marker = os.path.join(tmp, "bq_created")
            bq_stub = textwrap.dedent(f"""\
                #!/usr/bin/env python3
                import os, sys
                args = sys.argv[1:]
                with open(os.environ["FAKE_GCLOUD_LOG"], "a", encoding="utf-8") as fh:
                    fh.write("bq " + " ".join(args) + "\\n")
                if "mk" in args and "--dataset" in args:
                    open("{bq_marker}", "w").write("1")
                    sys.exit(0)
                if "--encryption_service_account" in args:
                    print("bq-123456789012@bigquery-encryption.iam.gserviceaccount.com")
                    sys.exit(0)
                if "show" in args:
                    if os.path.exists("{bq_marker}"):
                        print('{{"access":[]}}')
                        sys.exit(0)
                    sys.exit(1)
                sys.exit(0)
            """)
            _write_exec(os.path.join(tmp, "fakebin", "bq"), bq_stub)
            cfg = os.path.join(tmp, "deploy.env")
            # Remove IMAGE so upload build path executes and exercises build bucket + AR repo.
            base_cfg = "\n".join(
                ln for ln in test_scripts.CapsApiRealRunTest.CONFIG.splitlines() if not ln.startswith("IMAGE=")
            ) + f'\nCREATE_LOG_SINK="true"\n'
            with open(cfg, "w", encoding="utf-8") as fh:
                fh.write(base_cfg)
            res = test_scripts.run_script(
                os.path.join(ROOT, "scripts/deploy.sh"),
                ["--config", cfg, "--kms-key", KMS_KEY, "--ingress", "internal-and-cloud-load-balancing"],
                env,
            )
            calls = test_scripts.read_log(log).splitlines()

        self.assertEqual(res.returncode, 0, msg=(res.stdout[-2000:], res.stderr[-2000:]))
        # Settings bucket: CMEK + versioning + lifecycle rule.
        sb_create = [c for c in calls if f"storage buckets create gs://{HUB}-ai-control-plane-settings " in c]
        self.assertEqual(len(sb_create), 1, calls)
        self.assertIn(f"--default-encryption-key={KMS_KEY}", sb_create[0])
        self.assertTrue(any(f"storage buckets update gs://{HUB}-ai-control-plane-settings --lifecycle-file=" in c for c in calls))

        # Dedicated build staging bucket: CMEK + lifecycle + objectViewer (NEVER objectAdmin on SETTINGS_BUCKET).
        bb_name = f"{HUB}-ai-control-plane-build"
        bb_create = [c for c in calls if f"storage buckets create gs://{bb_name} " in c]
        self.assertEqual(len(bb_create), 1, calls)
        self.assertIn(f"--default-encryption-key={KMS_KEY}", bb_create[0])
        self.assertTrue(any(f"storage buckets update gs://{bb_name} --lifecycle-file=" in c for c in calls))
        self.assertTrue(any(
            f"storage buckets add-iam-policy-binding gs://{bb_name}" in c
            and BUILD_SA in c and "roles/storage.objectViewer" in c
            for c in calls
        ), calls)
        self.assertFalse(any(
            f"gs://{HUB}-ai-control-plane-settings" in c and BUILD_SA in c
            for c in calls
        ), calls)
        self.assertFalse(any(BUILD_SA in c and "roles/storage.objectAdmin" in c for c in calls), calls)

        # AR repo: CMEK.
        ar_create = [c for c in calls if "artifacts repositories create ai-control-plane " in c]
        self.assertEqual(len(ar_create), 1, calls)
        self.assertIn(f"--kms-key={KMS_KEY}", ar_create[0])

        # Secrets: replication-policy-file (CMEK).
        sec_creates = [c for c in calls if c.startswith("secrets create ")]
        self.assertTrue(sec_creates, calls)
        for sc in sec_creates:
            self.assertIn("--replication-policy-file=", sc)

        # BigQuery dataset: --default_kms_key.
        bq_mk = [c for c in calls if c.startswith("bq ") and " mk --dataset " in c]
        self.assertTrue(bq_mk, calls)
        self.assertTrue(any(f"--default_kms_key={KMS_KEY}" in c for c in bq_mk), bq_mk)

        # Cloud Run main + bridge: --key + --ingress.
        run_deploys = [c for c in calls if c.startswith("run deploy ") and "--help" not in c]
        self.assertGreaterEqual(len(run_deploys), 2, run_deploys)
        for rd in run_deploys:
            self.assertIn(f"--key {KMS_KEY}", rd)
            self.assertIn("--ingress internal-and-cloud-load-balancing", rd)

        # Scheduler CMEK config.
        self.assertTrue(any(f"scheduler cmek-config update --location=asia-northeast3 --kms-key-name={KMS_KEY}" in c for c in calls))

    def test_kms_propagation_retries_succeed_on_bucket_and_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            bindir = os.path.join(tmp, "bin")
            os.makedirs(bindir)
            cnt_file = os.path.join(tmp, "cnt")
            gcloud_stub = textwrap.dedent(f"""\
                #!/usr/bin/env python3
                import os, sys
                args = sys.argv[1:]
                if args[:2] == ["secrets", "describe"]:
                    sys.exit(1)
                if args[:2] == ["secrets", "create"]:
                    n = int(open("{cnt_file}").read()) if os.path.exists("{cnt_file}") else 0
                    n += 1
                    open("{cnt_file}", "w").write(str(n))
                    if n < 3:
                        sys.stderr.write("ERROR: PERMISSION_DENIED: Permission 'cloudkms.cryptoKeyVersions.useToEncrypt' denied on cryptoKey\\n")
                        sys.exit(1)
                    sys.exit(0)
                sys.exit(0)
            """)
            _write_exec(os.path.join(bindir, "gcloud"), gcloud_stub)
            env = dict(os.environ, PATH=bindir + os.pathsep + "/usr/bin:/bin", ACP_RETRY_SLEEP="0")
            script = textwrap.dedent(f"""\
                set -euo pipefail
                source "{ROOT}/scripts/lib/common.sh"
                REGION_KMS_KEY="{KMS_KEY}"
                ensure_secret_created demo-sec "{HUB}" asia-northeast3
            """)
            res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, check=False)
            self.assertEqual(res.returncode, 0, msg=(res.stdout, res.stderr))
            self.assertEqual(pathlib.Path(cnt_file).read_text(encoding="utf-8").strip(), "3")

    def test_prepare_sh_accepts_kms_flags_and_passes_default_kms_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            env, log = test_scripts.fake_env(tmp, ACP_RETRY_SLEEP="0")
            res = test_scripts.run_script(
                os.path.join(ROOT, "scripts/prepare.sh"),
                ["--project", HUB, "--dataset-location", "us", "--dataset-kms-key", DS_KMS_KEY, "--dry-run"],
                env,
            )
            self.assertEqual(res.returncode, 0, msg=(res.stdout, res.stderr))
            self.assertIn(DS_KMS_KEY, res.stdout + res.stderr)
            self.assertIn(f"--default_kms_key={DS_KMS_KEY}", res.stdout + res.stderr)

    def test_settings_bucket_lifecycle_json_matches_terraform_50_versions(self):
        deploy = _read("scripts/deploy.sh")
        self.assertIn('"numNewerVersions":50,"isLive":false', deploy)
        self.assertIn('"age":7', deploy)


class PreflightV2AndIngressTest(unittest.TestCase):
    """P1 #1 & #2 & P0 #3 preflight: v2 org-policies, INVALID_ARGUMENT != absent, CEL warnings, ingress auto-adapt, CMEK_SERVICES."""

    def test_queries_all_constraints_via_v2_and_never_maps_invalid_argument_to_absent(self):
        with tempfile.TemporaryDirectory() as tmp:
            env, log_path = _make_preflight_env(
                tmp,
                errors={
                    "gcp.restrictNonCmekServices": "ERROR: (gcloud.org-policies.describe) INVALID_ARGUMENT: conditional rule cannot be represented",
                    "iam.allowedPolicyMemberDomains": "ERROR: INVALID_ARGUMENT: bad filter",
                },
            )
            script = f'set -euo pipefail; source "{ROOT}/scripts/lib/common.sh"; preflight_org_policies "{HUB}" asia-northeast3 asia-northeast3'
            res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, check=False)
            calls = pathlib.Path(log_path).read_text(encoding="utf-8").splitlines()

        self.assertEqual(res.returncode, 0, msg=(res.stdout, res.stderr))
        self.assertFalse(any(c.startswith("resource-manager org-policies") for c in calls), calls)
        self.assertTrue(any(c.startswith("org-policies describe constraints/gcp.restrictNonCmekServices ") for c in calls))
        self.assertIn("[확인 불가]", res.stderr)
        self.assertIn("gcp.restrictNonCmekServices", res.stderr)
        self.assertIn("iam.allowedPolicyMemberDomains", res.stderr)
        self.assertNotIn("도메인 제한 공유: 없음", res.stdout)

    def test_conditional_cel_rules_in_managed_and_legacy_emit_warning_not_silent_pass(self):
        policies = {
            "run.managed.requireInvokerIam": {
                "spec": {"rules": [{"enforce": True, "condition": {"expression": "resource.matchTag('1/env', 'prod')"}}]}
            },
            "iam.managed.allowedPolicyMembers": {
                "spec": {"rules": [{"enforce": True, "condition": {"expression": "resource.matchTag('1/env', 'prod')"}}]}
            },
            "gcp.restrictNonCmekServices": {
                "spec": {"rules": [
                    {"values": {"deniedValues": ["storage.googleapis.com"]}, "condition": {"expression": "true"}}
                ]}
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            env, _ = _make_preflight_env(tmp, policies=policies)
            script = textwrap.dedent(f"""\
                set -euo pipefail
                source "{ROOT}/scripts/lib/common.sh"
                preflight_org_policies "{HUB}" asia-northeast3 asia-northeast3
                echo "FLAGS DRS=$ORGPOL_DRS INV=$ORGPOL_REQUIRE_INVOKER_IAM"
            """)
            res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, check=False)

        self.assertEqual(res.returncode, 0, msg=(res.stdout, res.stderr))
        # Conditional rules must NOT flip unconditional flags or print "[OK] 도메인 제한 공유: 없음".
        self.assertIn("FLAGS DRS=0 INV=0", res.stdout)
        self.assertNotIn("도메인 제한 공유: 없음", res.stdout)
        for cname in ("run.managed.requireInvokerIam", "iam.managed.allowedPolicyMembers", "gcp.restrictNonCmekServices"):
            self.assertIn(f"[주의] {cname}: 조건부(CEL)", res.stderr)

    def test_cmek_services_list_and_preflight_with_kms_key(self):
        common = _read("scripts/lib/common.sh")
        m = re.search(r"CMEK_SERVICES = \{[^}]+\}", common)
        self.assertIsNotNone(m)
        self.assertIn("cloudscheduler.googleapis.com", m.group(0))
        self.assertNotIn("cloudbuild.googleapis.com", m.group(0))

        policies = {
            "gcp.restrictNonCmekServices": {
                "spec": {"rules": [{"values": {"deniedValues": ["is:cloudscheduler.googleapis.com", "storage.googleapis.com"]}}]}
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            # Without --kms-key: blocks and recommends --kms-key (NOT allowAll: true).
            env_no, _ = _make_preflight_env(tmp, policies=policies)
            res_no = subprocess.run(
                ["bash", "-c", f'set -euo pipefail; source "{ROOT}/scripts/lib/common.sh"; preflight_org_policies "{HUB}" asia-northeast3'],
                capture_output=True, text=True, env=env_no, check=False,
            )
            self.assertEqual(res_no.returncode, 1)
            self.assertIn("cloudscheduler.googleapis.com", res_no.stderr)
            self.assertIn("--kms-key", res_no.stderr)
            self.assertNotIn("allowAll", res_no.stderr)

            # With --kms-key: auto-handled, exits 0.
            env_yes, _ = _make_preflight_env(tmp, policies=policies, extra={"KMS_KEY": KMS_KEY})
            res_yes = subprocess.run(
                ["bash", "-c", f'set -euo pipefail; source "{ROOT}/scripts/lib/common.sh"; preflight_org_policies "{HUB}" asia-northeast3'],
                capture_output=True, text=True, env=env_yes, check=False,
            )
            self.assertEqual(res_yes.returncode, 0, msg=(res_yes.stdout, res_yes.stderr))
            self.assertIn("CMEK 를 자동 적용", res_yes.stdout)

    def test_ingress_auto_adaptation_and_conflict(self):
        policies = {
            "run.allowedIngress": {
                "spec": {"rules": [{"values": {"allowedValues": ["internal", "internal-and-cloud-load-balancing"]}}]}
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            env, _ = _make_preflight_env(tmp, policies=policies)
            res = subprocess.run(
                ["bash", "-c", f'set -euo pipefail; source "{ROOT}/scripts/lib/common.sh"; preflight_org_policies "{HUB}" asia-northeast3; echo "ING=$ORGPOL_INGRESS"'],
                capture_output=True, text=True, env=env, check=False,
            )
            self.assertEqual(res.returncode, 0, msg=(res.stdout, res.stderr))
            self.assertIn("ING=internal-and-cloud-load-balancing", res.stdout)

            # Explicit disallowed --ingress=all is blocked.
            env_bad, _ = _make_preflight_env(tmp, policies=policies, extra={"INGRESS": "all"})
            res_bad = subprocess.run(
                ["bash", "-c", f'set -euo pipefail; source "{ROOT}/scripts/lib/common.sh"; preflight_org_policies "{HUB}" asia-northeast3'],
                capture_output=True, text=True, env=env_bad, check=False,
            )
            self.assertEqual(res_bad.returncode, 1)
            self.assertIn("--ingress=all", res_bad.stderr)


class ZeroTombstoneTeardownTest(unittest.TestCase):
    """P0 #4: gcloud resource-manager folders, conditional bindings, refuse SA delete on failure, --force-delete-sa, extra cleanup."""

    def test_folder_scope_uses_resource_manager_folders_and_never_gcloud_folders(self):
        teardown_src = _read("scripts/teardown.sh")
        non_comment = "\n".join(ln for ln in teardown_src.splitlines() if not ln.lstrip().startswith("#"))
        self.assertNotRegex(non_comment, r'\bgcloud\s+folders\b')
        self.assertIn("gcloud resource-manager folders", teardown_src)

        with tempfile.TemporaryDirectory() as tmp:
            ws = os.path.join(tmp, "ws")
            test_scripts.copy_scripts(ws, *test_scripts.SCRIPT_FILES)
            cfg = os.path.join(tmp, "deploy.env")
            with open(cfg, "w", encoding="utf-8") as fh:
                fh.write(
                    f'PROJECT_ID="{HUB}"\n'
                    'SCOPE_TYPE="folder"\n'
                    'SCOPE_IDS="123456789"\n'
                    f'CAPS_API_PROJECT="{HUB}"\n'
                    'SCAN_PROJECTS="demo-spoke-a"\n'
                )
            env, log = test_scripts.fake_env(
                tmp,
                ACP_RETRY_SLEEP="0",
                FAKE_EXISTING=f"gs://{HUB}-ai-control-plane-build,ai-control-plane-ai-logs",
                FAKE_SAY=json.dumps({
                    "^resource-manager folders get-iam-policy 123456789 ": "roles/browser",
                }),
            )
            res = test_scripts.run_script(
                os.path.join(ws, "scripts/teardown.sh"),
                ["--config", cfg, "--yes", "--delete-data"],
                env,
            )
            calls = test_scripts.read_log(log).splitlines()

        self.assertEqual(res.returncode, 0, msg=(res.stdout[-1500:], res.stderr[-1500:]))
        self.assertFalse(any(c.startswith("folders ") for c in calls), calls)
        self.assertTrue(any("resource-manager folders get-iam-policy 123456789" in c for c in calls), calls)
        self.assertTrue(any(
            "resource-manager folders remove-iam-policy-binding 123456789" in c and "--all" in c
            for c in calls
        ), calls)
        # Build staging bucket deleted.
        self.assertTrue(any(f"storage rm --recursive --all-versions gs://{HUB}-ai-control-plane-build" in c for c in calls), calls)
        # Same-project Caps API invoker binding removed BEFORE SA deletion.
        inv_rm = next((i for i, c in enumerate(calls) if "run services remove-iam-policy-binding gcp-ai-usage-caps-api" in c), None)
        sa_del = next((i for i, c in enumerate(calls) if c.startswith(f"iam service-accounts delete {HUB_SA}")), None)
        self.assertIsNotNone(inv_rm, calls)
        self.assertIsNotNone(sa_del, calls)
        self.assertLess(inv_rm, sa_del)
        # Linked-project sink deleted on --delete-data.
        self.assertTrue(any("logging sinks delete ai-control-plane-ai-logs --project demo-spoke-a" in c for c in calls), calls)

    def test_refuses_to_delete_sa_when_binding_removal_fails_unless_forced(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = os.path.join(tmp, "ws")
            test_scripts.copy_scripts(ws, *test_scripts.SCRIPT_FILES)
            cfg = os.path.join(tmp, "deploy.env")
            with open(cfg, "w", encoding="utf-8") as fh:
                fh.write(f'PROJECT_ID="{HUB}"\nSCOPE_TYPE="folder"\nSCOPE_IDS="987654"\n')
            fail_re = r"^resource-manager folders remove-iam-policy-binding 987654 "
            env, log = test_scripts.fake_env(
                tmp,
                ACP_RETRY_SLEEP="0",
                FAKE_SAY=json.dumps({"^resource-manager folders get-iam-policy 987654 ": "roles/browser"}),
                FAKE_FAIL_RE=fail_re,
                FAKE_SAY_ERR=json.dumps({fail_re: "ERROR: PERMISSION_DENIED"}),
            )
            res = test_scripts.run_script(os.path.join(ws, "scripts/teardown.sh"), ["--config", cfg, "--yes"], env)
            calls = test_scripts.read_log(log).splitlines()

            self.assertNotEqual(res.returncode, 0)
            self.assertIn("refusing to delete", res.stderr)
            self.assertFalse(any(c.startswith(f"iam service-accounts delete {HUB_SA}") for c in calls), calls)
            # Other SAs with no binding failures are still deleted.
            self.assertTrue(any(c.startswith(f"iam service-accounts delete {BRIDGE_SA}") for c in calls), calls)

            # With --force-delete-sa, HUB_SA is deleted.
            open(log, "w", encoding="utf-8").close()
            res_force = test_scripts.run_script(
                os.path.join(ws, "scripts/teardown.sh"), ["--config", cfg, "--yes", "--force-delete-sa"], env
            )
            calls_force = test_scripts.read_log(log).splitlines()
            self.assertEqual(res_force.returncode, 0, msg=res_force.stderr[-1500:])
            self.assertTrue(any(c.startswith(f"iam service-accounts delete {HUB_SA}") for c in calls_force), calls_force)

    def test_conditional_project_binding_removed_with_all(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = os.path.join(tmp, "ws")
            test_scripts.copy_scripts(ws, *test_scripts.SCRIPT_FILES)
            cfg = os.path.join(tmp, "deploy.env")
            with open(cfg, "w", encoding="utf-8") as fh:
                fh.write(f'PROJECT_ID="{HUB}"\n')
            # Simulate --condition=None failing because only a conditional binding exists; --all succeeds.
            fail_re = r"^projects remove-iam-policy-binding .*--condition=None"
            env, log = test_scripts.fake_env(
                tmp,
                ACP_RETRY_SLEEP="0",
                FAKE_ROLES="roles/bigquery.jobUser",
                FAKE_FAIL_RE=fail_re,
                FAKE_SAY_ERR=json.dumps({fail_re: "ERROR: Policy modification failed. For a binding with condition, specify --condition or --all"}),
            )
            res = test_scripts.run_script(os.path.join(ws, "scripts/teardown.sh"), ["--config", cfg, "--yes"], env)
            calls = test_scripts.read_log(log).splitlines()

        self.assertEqual(res.returncode, 0, msg=(res.stdout[-1500:], res.stderr[-1500:]))
        self.assertTrue(any(
            f"projects remove-iam-policy-binding {HUB}" in c and HUB_SA in c and "--all" in c
            for c in calls
        ), calls)
        self.assertTrue(any(c.startswith(f"iam service-accounts delete {HUB_SA}") for c in calls), calls)


class TerraformAndDocsTest(unittest.TestCase):
    """Terraform Caps API invoker, CMEK IAM wiring, syntax/fmt, and docs/security.md accuracy."""

    def test_terraform_invoker_and_cmek_variables_and_resources(self):
        tf = _read("terraform/main.tf")
        variables = _read("terraform/variables.tf")
        for var in ("caps_api_service_name", "caps_api_region", "caps_api_project", "grant_caps_api_invoker", "manage_kms_iam"):
            self.assertIn(f'variable "{var}"', variables)
        self.assertIn('resource "google_cloud_run_v2_service_iam_member" "caps_api_invoker"', tf)
        self.assertIn('resource "google_project_service_identity" "cmek"', tf)
        self.assertIn('resource "google_kms_crypto_key_iam_member" "cmek_gcs"', tf)
        self.assertIn('resource "google_kms_crypto_key_iam_member" "cmek_agents"', tf)
        self.assertIn("CAPS_API_INVOKER_IAM", tf)
        self.assertIn("CLOUD_RUN_INVOKER_IAM", tf)
        # Only google_storage_bucket.settings should depend on cmek_gcs.
        self.assertEqual(tf.count("google_kms_crypto_key_iam_member.cmek_gcs"), 1)

    def test_docs_security_terraform_iam_note_accurate(self):
        doc = _read("docs/security.md")
        self.assertNotIn("Terraform은 `roles/iap.admin`, `roles/bigquery.user`, `roles/logging.configWriter`, 커스텀 역할을\n  부여하지 않습니다.", doc)
        self.assertIn("Terraform도 `roles/bigquery.user`, `roles/logging.configWriter`를 프로젝트에 부여", doc)
        self.assertIn("`roles/iap.admin`을 부여합니다", doc)

    def test_bash_32_compatibility_and_no_emojis_in_owned_scripts(self):
        for rel in ("scripts/deploy.sh", "scripts/prepare.sh", "scripts/teardown.sh", "scripts/lib/common.sh"):
            src = _read(rel)
            # No Bash 4+ associative arrays or mapfile in shell lines (outside Python heredocs).
            self.assertNotRegex(src, r"(?m)^\s*declare\s+-A\b", rel)
            self.assertNotRegex(src, r"(?m)^\s*(mapfile|readarray)\b", rel)
            res = subprocess.run(["bash", "-n", os.path.join(ROOT, rel)], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, msg=(rel, res.stderr))


if __name__ == "__main__":
    unittest.main()
