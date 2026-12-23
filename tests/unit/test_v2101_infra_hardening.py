"""v2.10.1 infrastructure & script hardening regression tests (DEF-D-05, 06, 09, 14, 16, 23-29).

All tests are strictly offline and use synthetic identifiers only (example.org, demo-*).
Secret-like tokens are assembled dynamically at runtime so prepublish_scan.py stays clean.
"""

from __future__ import annotations

import datetime as dt
import importlib.util
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from contextlib import redirect_stderr

import support  # noqa: F401
import test_scripts

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
if os.path.join(ROOT, "scripts", "lib") not in sys.path:
    sys.path.insert(0, os.path.join(ROOT, "scripts", "lib"))

import install_guide  # noqa: E402  pylint: disable=import-error,wrong-import-position

from controlplane.caps_client import CapsApiError, CapsReply  # noqa: E402


def _load_module(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _read(rel: str) -> str:
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


def _write_exec(path: str, body: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(body)
    os.chmod(path, os.stat(path).st_mode | stat.S_IRWXU)


def _make_oauth_json(directory: str, filename: str = "client.json") -> tuple[str, str]:
    secret = "GOCSPX-" + "demo_oauth_val_" + "1234567890"
    path = os.path.join(directory, filename)
    doc = {
        "web": {
            "client_id": "123456789012-democlient.apps.googleusercontent.com",
            "client_secret": secret,
            "redirect_uris": [
                "https://dashboard.invalid/auth/google/callback",
                "https://iap.googleapis.com/v1/oauth/clientIds/"
                "123456789012-democlient.apps.googleusercontent.com:handleRedirect",
            ],
        }
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh)
    return path, secret


def _extract_loc_match():
    """Extracts GROUPS, EU_REGIONS, KNOWN_GROUPS, and loc_match from scripts/lib/common.sh."""
    src = _read("scripts/lib/common.sh")
    m = re.search(
        r"(GROUPS = \{.*?\ndef loc_match\(loc, value\):.*?\n    return False\n)",
        src,
        re.DOTALL,
    )
    assert m is not None, "loc_match block not found in scripts/lib/common.sh"
    ns = {"re": re}
    exec(compile(m.group(1), "common.sh:loc_match", "exec"), ns)  # noqa: S102  pylint: disable=exec-used
    return ns["loc_match"]


def _extract_deploy_fn(name: str) -> str:
    text = _read("scripts/deploy.sh")
    m = re.search(r"^(%s\(\) \{\n.*?\n\})$" % re.escape(name), text, re.MULTILINE | re.DOTALL)
    assert m is not None, f"{name}() not found in scripts/deploy.sh"
    return m.group(1)


def setUpModule():  # pylint: disable=invalid-name
    test_scripts.setUpModule()


def tearDownModule():  # pylint: disable=invalid-name
    test_scripts.tearDownModule()


class DefD05DeployUpgradeAndProtectTest(unittest.TestCase):
    """DEF-D-05: BUILD_SA helper for --image upgrades, v1.9.0 pin, caps_protect_runtime after upgrade."""

    def test_pinned_release_and_ordering_contracts(self):
        deploy = _read("scripts/deploy.sh")
        # A release tag together with the full commit it must resolve to, and the release the README asks for.
        tags = re.findall(r'^readonly CAPS_UPGRADE_TAG="v(\d+\.\d+\.\d+)"$', deploy, re.M)
        self.assertEqual(len(tags), 1, tags)
        self.assertEqual(len(re.findall(r'^readonly CAPS_UPGRADE_COMMIT="[0-9a-f]{40}"$', deploy, re.M)), 1)
        named = re.findall(r"Caps API v?(\d+\.\d+\.\d+)", _read("README.md"))
        newest = max(named, key=lambda v: [int(n) for n in v.split(".")])
        self.assertEqual(tags[0], newest)
        self.assertIn("ensure_build_sa()", deploy)
        fn_body = _extract_deploy_fn("maybe_upgrade_hub_caps_api")
        self.assertIn('local min_ver="1.9.0"', fn_body)
        self.assertIn("ensure_build_sa", fn_body)
        self.assertIn("roles/iam.serviceAccountUser", fn_body)
        self.assertIn("roles/iam.serviceAccountTokenCreator", fn_body)

        upgrade_call = deploy.index("maybe_upgrade_hub_caps_api ||")
        protect_call = deploy.index("\n  caps_protect_runtime\n")
        key_rm = deploy.index('rm -f "$CAPS_KEY_FILE"')
        self.assertLess(upgrade_call, protect_call)
        self.assertLess(protect_call, key_rm)

    def test_upgrade_with_image_creates_build_sa_and_protects_runtime_after(self):
        """With --image passed and an older same-project Caps API, deploy.sh creates BUILD_SA, builds & upgrades
        Caps API, and calls PUT /v1/caps/protected-service-accounts AFTER the upgrade with the still-alive key file."""
        test_scripts.FAKE_CAPS.reset(
            health_seq=[
                (200, {"status": "ok", "service": "gcp-ai-usage-caps-api", "version": "1.7.2"}),
                (200, {"status": "ok", "service": "gcp-ai-usage-caps-api", "version": "1.9.0"}),
            ]
        )
        test_scripts.FAKE_CAPS.protect_status = 200
        self.addCleanup(setattr, test_scripts.FAKE_CAPS, "protect_status", 404)
        key = "gcpai_" + "d05_order_key_123456"
        say = {"^run services describe gcp-ai-usage-caps-api ": '{"metadata":{"name":"gcp-ai-usage-caps-api"}}'}
        with tempfile.TemporaryDirectory() as tmp:
            env, log = test_scripts.fake_env(
                tmp,
                CAPS_API_PROJECT="demo-hub-proj",
                CAPS_API_KEY=key,
                FAKE_SAY=json.dumps(say),
            )
            cfg = os.path.join(tmp, "deploy.env")
            with open(cfg, "w", encoding="utf-8") as fh:
                fh.write(test_scripts.CapsApiRealRunTest.CONFIG)
            res = test_scripts.run_script(os.path.join(ROOT, "scripts/deploy.sh"), ["--config", cfg], env)
            calls = test_scripts.read_log(log).splitlines()

        self.assertEqual(res.returncode, 0, msg=(res.stdout[-2000:], res.stderr[-2000:]))
        build_sa_create = next(
            (i for i, c in enumerate(calls) if c.startswith("iam service-accounts create ai-control-plane-build ")),
            None,
        )
        caps_build = next((i for i, c in enumerate(calls) if c.startswith("builds submit ")), None)
        caps_update = next(
            (i for i, c in enumerate(calls) if c.startswith("run services update gcp-ai-usage-caps-api ")),
            None,
        )
        self.assertIsNotNone(build_sa_create, calls)
        self.assertIsNotNone(caps_build, calls)
        self.assertIsNotNone(caps_update, calls)
        self.assertLess(build_sa_create, caps_build)
        self.assertLess(caps_build, caps_update)

        reqs = list(test_scripts.FAKE_CAPS.requests)
        health_indices = [i for i, r in enumerate(reqs) if r[0] == "GET" and r[1] == "/v1/health"]
        put_indices = [i for i, r in enumerate(reqs) if r[0] == "PUT" and "/protected-service-accounts/" in r[1]]
        self.assertEqual(len(health_indices), 2, reqs)
        self.assertEqual(len(put_indices), 1, reqs)
        self.assertGreater(put_indices[0], health_indices[1], reqs)
        self.assertEqual(reqs[put_indices[0]][2], "Bearer " + key)
        self.assertNotIn(key, res.stdout + res.stderr)


class DefD06InstallConflictAndAccessModeTest(unittest.TestCase):
    """DEF-D-06: install.sh skips deploy.<pid>.env write on conflict; explicit --access-mode is preserved."""

    def test_conflicting_region_does_not_create_or_pollute_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = os.path.join(tmp, "ws")
            test_scripts.copy_scripts(ws, *test_scripts.SCRIPT_FILES)
            svc = test_scripts.running_service_json("us-central1")
            env, _ = test_scripts.fake_env(
                tmp,
                FAKE_SAY=json.dumps({"^run services list": svc}),
                ACP_SAVE_ENV_ON_DRY_RUN="1",
                INSTALL_GUIDE_REPORT_DIR=tmp,
                CAPS_API_BASE_URL=None,
            )
            snap = os.path.join(ws, "deploy.demo-hub-proj.env")
            res = test_scripts.run_script(
                os.path.join(ws, "scripts/install.sh"),
                ["--project", "demo-hub-proj", "--region", "asia-northeast3", "--dry-run"],
                env,
                cwd=tmp,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertFalse(os.path.exists(snap), "snapshot must not be created on conflict")

            # Existing snapshot must stay untouched on conflicting --region / --settings-bucket / --session-secret.
            original = (
                'PROJECT_ID="demo-hub-proj"\n'
                'REGION="us-central1"\n'
                'SETTINGS_BUCKET="demo-hub-proj-control-plane"\n'
                'SESSION_SECRET_NAME="control-plane-session-secret"\n'
            )
            with open(snap, "w", encoding="utf-8") as fh:
                fh.write(original)
            for bad_args in (
                ["--region", "asia-northeast3"],
                ["--settings-bucket", "demo-other-bucket"],
                ["--session-secret", "other-session-secret"],
            ):
                res = test_scripts.run_script(
                    os.path.join(ws, "scripts/install.sh"),
                    ["--project", "demo-hub-proj", *bad_args, "--dry-run"],
                    env,
                    cwd=tmp,
                )
                self.assertNotEqual(res.returncode, 0, bad_args)
                with open(snap, encoding="utf-8") as fh:
                    self.assertEqual(fh.read(), original, bad_args)

    def test_explicit_access_mode_preserved_with_oauth_client_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            oauth_path, secret = _make_oauth_json(tmp)
            ws = os.path.join(tmp, "ws")
            test_scripts.copy_scripts(ws, *test_scripts.SCRIPT_FILES)
            env, _ = test_scripts.fake_env(tmp, ACP_SAVE_ENV_ON_DRY_RUN="1")
            snap = os.path.join(ws, "deploy.demo-hub-proj.env")

            for mode in ("google", "password"):
                if os.path.exists(snap):
                    os.remove(snap)
                res = test_scripts.run_script(
                    os.path.join(ws, "scripts/install.sh"),
                    [
                        "--project", "demo-hub-proj",
                        "--access-mode", mode,
                        "--oauth-client-json", oauth_path,
                        "--dry-run",
                    ],
                    env,
                    cwd=tmp,
                )
                self.assertEqual(res.returncode, 0, msg=(mode, res.stdout[-1000:], res.stderr[-1000:]))
                with open(snap, encoding="utf-8") as fh:
                    saved = fh.read()
                self.assertIn(f'ACCESS_MODE="{mode}"', saved, mode)
                self.assertNotIn('ACCESS_MODE="google_oauth"', saved, mode)
                self.assertIn(f"access mode: {mode}", res.stdout, mode)
                self.assertNotIn(secret, saved + res.stdout + res.stderr)

            # Without --access-mode, --oauth-client-json still defaults to google_oauth.
            if os.path.exists(snap):
                os.remove(snap)
            res = test_scripts.run_script(
                os.path.join(ws, "scripts/install.sh"),
                ["--project", "demo-hub-proj", "--oauth-client-json", oauth_path, "--dry-run"],
                env,
                cwd=tmp,
            )
            self.assertEqual(res.returncode, 0, msg=(res.stdout[-1000:], res.stderr[-1000:]))
            with open(snap, encoding="utf-8") as fh:
                self.assertIn('ACCESS_MODE="google_oauth"', fh.read())
            self.assertIn("access mode: google_oauth", res.stdout)


class DefD09LocMatchTest(unittest.TestCase):
    """DEF-D-09: multi-region and EU-vs-Europe location matching in common.sh."""

    def setUp(self):
        self.loc_match = _extract_loc_match()

    def test_multi_region_not_contained_in_single_region(self):
        self.assertFalse(self.loc_match("us", "in:us-central1-locations"))
        self.assertFalse(self.loc_match("us", "us-central1-locations"))
        self.assertFalse(self.loc_match("us", "us-central1"))
        self.assertFalse(self.loc_match("asia", "in:asia-northeast3-locations"))
        self.assertFalse(self.loc_match("eu", "in:europe-west1-locations"))
        self.assertTrue(self.loc_match("us", "in:us-locations"))
        self.assertTrue(self.loc_match("us", "us"))
        self.assertTrue(self.loc_match("eu", "in:eu-locations"))
        self.assertTrue(self.loc_match("us-central1", "in:us-locations"))

    def test_non_eu_europe_regions_excluded_from_eu_locations(self):
        # UK and Switzerland are in Europe, not the EU.
        self.assertFalse(self.loc_match("europe-west2", "in:eu-locations"))
        self.assertFalse(self.loc_match("europe-west6", "in:eu-locations"))
        self.assertTrue(self.loc_match("europe-west2", "in:europe-locations"))
        self.assertTrue(self.loc_match("europe-west6", "in:europe-locations"))
        # EU member regions match in:eu-locations.
        for eu_reg in ("europe-west1", "europe-west3", "europe-west4", "europe-west8",
                       "europe-west9", "europe-west10", "europe-west12",
                       "europe-north1", "europe-north2", "europe-central2", "europe-southwest1"):
            self.assertTrue(self.loc_match(eu_reg, "in:eu-locations"), eu_reg)
        self.assertIsNone(self.loc_match("eu", "in:europe-locations"))
        self.assertIsNone(self.loc_match("asia-northeast3", "in:kr-locations"))
        self.assertFalse(self.loc_match("asia-northeast3", "in:eu-locations"))


class DefD14MaskingAndPrepublishTest(unittest.TestCase):
    """DEF-D-14: JSON masking validity, expanded secret patterns, --session-secret, prepublish_scan."""

    def test_write_report_json_preserves_valid_json_with_quoted_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "state")
            os.makedirs(state)
            detail = 'payload {"password": "hunter22_secret", "refresh_token": "rt_secret_9999", "id_token": "eyJabc.def.ghi"}'
            events = [
                ("meta", "product", "acp"),
                ("meta", "entry", "deploy"),
                ("meta", "mode", "install"),
                ("ctx", "project", "demo-proj"),
                ("block", "unknown", detail),
            ]
            with open(os.path.join(state, "events.tsv"), "w", encoding="utf-8") as fh:
                for ev in events:
                    fh.write("\t".join(x.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n") for x in ev) + "\n")
            path, _ = install_guide.write_report(state, 1, "json", "en", tmp)
            with open(path, encoding="utf-8") as fh:
                raw = fh.read()
            parsed = json.loads(raw)  # must remain valid JSON (no eaten backslashes)
            self.assertEqual(parsed["schema"], "install-guide/v1")
            for secret in ("hunter22_secret", "rt_secret_9999", "eyJabc.def.ghi"):
                self.assertNotIn(secret, raw)

    def test_mask_and_mask_args_coverage(self):
        ghp = "gh" + "p_" + "A" * 36
        gocspx = "GOC" + "SPX-" + "B" * 24
        ref_tok = "1//" + "0" + "C" * 32
        trunc_pem = "-----BEGIN " + "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw"
        single_pem = "-----BEGIN RSA " + "PRIVATE KEY-----\\nMIIEowIBAAKCAQEAxyz"
        sample = (
            f"gh={ghp} oa={gocspx} rt={ref_tok} refresh_token=tok_ref_1234 "
            f"id_token=tok_id_5678 admin_key=adm_9999 bootstrap_key=boot_8888\n"
            f"{trunc_pem}\nkept line\n{single_pem}"
        )
        masked = install_guide.mask(sample)
        for secret in (ghp, gocspx, ref_tok, "tok_ref_1234", "tok_id_5678", "adm_9999", "boot_8888",
                       "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw", "MIIEowIBAAKCAQEAxyz"):
            self.assertNotIn(secret, masked)
        self.assertIn("kept line", masked)

        args = install_guide.mask_args([
            "--session-secret", "ai-control-plane-session-secret",
            "--session-secret=custom-session-secret",
            "--admin-key", "adm_secret_1234",
            "--bootstrap-key=boot_secret_1234",
            "--kms-secret", "kms_secret_val",
            "--kms-key", "projects/demo/locations/l/keyRings/r/cryptoKeys/k",
        ])
        self.assertEqual(args, [
            "--session-secret", "ai-control-plane-session-secret",
            "--session-secret=custom-session-secret",
            "--admin-key", "****",
            "--bootstrap-key=****",
            "--kms-secret", "****",
            "--kms-key", "projects/demo/locations/l/keyRings/r/cryptoKeys/k",
        ])

    def test_prepublish_scan_detects_deploy_env_and_gcpai_keys(self):
        scan = _load_module("prepublish_scan_v2101", "scripts/prepublish_scan.py")
        self.assertTrue(scan.is_local_config_name("deploy.demo-proj.env"))
        self.assertTrue(scan.is_local_config_name("deploy.env"))
        self.assertFalse(scan.is_local_config_name("deploy.env.example"))
        self.assertFalse(scan.is_local_config_name("deploy.foo.example.env"))

        fake_key = "gcpai_" + "0123456789ab_" + "X" * 32
        probs, _ = scan.check_text("README.md", f"export CAPS_API_KEY={fake_key}\n")
        self.assertTrue(any("Caps API key" in p for p in probs), probs)
        # Even inside tests/, a new/real-looking gcpai_ key is flagged.
        probs_t, _ = scan.check_text("tests/unit/test_new.py", f"K = '{fake_key}'\n")
        self.assertTrue(any("Caps API key" in p for p in probs_t), probs_t)
        # Existing repository itself passes cleanly.
        res = subprocess.run(["python3", "-B", os.path.join(ROOT, "scripts/prepublish_scan.py")],
                             cwd=ROOT, capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


class DefD16TestShTryFinallyTest(unittest.TestCase):
    """DEF-D-16: test.sh --mutate wraps every mutating lifecycle in try/finally cleanup."""

    def test_mutate_blocks_have_try_finally_and_valid_python(self):
        text = _read("scripts/test.sh")
        m = re.search(r"python3 - <<'PYLIVE'\n(.*?)\nPYLIVE", text, re.DOTALL)
        assert m is not None
        py_src = m.group(1)
        compile(py_src, "scripts/test.sh:PYLIVE", "exec")
        mutate_src = py_src[py_src.index("if do_mutate:"):]
        self.assertGreaterEqual(mutate_src.count("try:"), 4)
        self.assertGreaterEqual(mutate_src.count("finally:"), 4)
        for cleanup_path in ("/api/v1/access/users/delete", "/api/v1/settings/reset",
                             "/api/v1/telemetry/sources/override", "/api/v1/telemetry/connectors/delete",
                             "/api/v1/telemetry/routing/routes/action"):
            self.assertIn(cleanup_path, mutate_src)


class DefD23ImpersonationChainTest(unittest.TestCase):
    """DEF-D-23: gcloud_impersonated_account picks last SA, trims whitespace, checks env first."""

    def _run(self, env_val=None, cfg_val=""):
        with tempfile.TemporaryDirectory() as tmp:
            bindir = os.path.join(tmp, "bin")
            os.makedirs(bindir)
            _write_exec(os.path.join(bindir, "gcloud"), f"#!/bin/sh\nprintf '%s\\n' '{cfg_val}'\n")
            env = dict(os.environ, PATH=bindir + os.pathsep + "/usr/bin:/bin", INSTALL_GUIDE="0")
            env.pop("CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT", None)
            if env_val is not None:
                env["CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT"] = env_val
            cmd = f'set -euo pipefail; source "{ROOT}/scripts/lib/common.sh"; gcloud_impersonated_account'
            res = subprocess.run(["bash", "-c", cmd], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, res.stderr)
            return res.stdout

    def test_chain_returns_last_and_prefers_env(self):
        sa1 = "first@demo-a.iam.gserviceaccount.com"
        sa2 = "second@demo-b.iam.gserviceaccount.com"
        self.assertEqual(self._run(env_val=f" {sa1} , {sa2} ", cfg_val="cfg@demo-c.iam.gserviceaccount.com"), sa2)
        self.assertEqual(self._run(env_val="(unset)", cfg_val=f"{sa1},{sa2}"), sa2)
        self.assertEqual(self._run(env_val="", cfg_val="(unset)"), "")
        self.assertEqual(self._run(env_val="not-a-sa@example.org"), "")


class DefD24DiscoverAndEmptyArraysTest(unittest.TestCase):
    """DEF-D-24: acp_discover_existing scans full stderr for SERVICE_DISABLED; empty arrays safe."""

    def test_discover_existing_multiline_service_disabled_returns_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            bindir = os.path.join(tmp, "bin")
            os.makedirs(bindir)
            _write_exec(os.path.join(bindir, "gcloud"), textwrap.dedent("""\
                #!/bin/sh
                echo "ERROR: PERMISSION_DENIED: Cloud Run API SERVICE_DISABLED in project demo-proj" >&2
                echo "If you enabled this API recently, wait a few minutes." >&2
                echo "help link: https://console.cloud.google.com/" >&2
                exit 1
            """))
            env = dict(os.environ, PATH=bindir + os.pathsep + "/usr/bin:/bin", INSTALL_GUIDE="0")
            cmd = f'set -euo pipefail; source "{ROOT}/scripts/lib/common.sh"; acp_discover_existing demo-proj ai-control-plane ""'
            res = subprocess.run(["bash", "-c", cmd], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(res.stdout.strip(), "STATUS\tnone")

    def test_empty_array_guards_present(self):
        deploy = _read("scripts/deploy.sh")
        self.assertIn('for _i in ${EXISTING_KEYS[@]+"${!EXISTING_KEYS[@]}"}; do', deploy)
        self.assertIn('guide_ctx projects "${SUMMARY_LINES[*]-}"', deploy)
        install = _read("scripts/install.sh")
        self.assertIn('PREP_ALL="$(IFS=\',\'; echo "${PREP_LIST[*]-}")"', install)


class DefD25DeployAndTeardownTest(unittest.TestCase):
    """DEF-D-25: duplicate CLI_LOG_PROMPTS, iap IAP_OAUTH_CLIENT, enforcer-only tz drift, teardown fixes."""

    def test_no_duplicate_cli_log_prompts(self):
        deploy = _read("scripts/deploy.sh")
        self.assertEqual(deploy.count('[[ -n "$CLI_LOG_PROMPTS" ]] && GE_PROMPT_LOGGING="$CLI_LOG_PROMPTS"'), 1)

    def test_iap_mode_sets_iap_oauth_client_and_caps_api_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            oauth_path, secret = _make_oauth_json(tmp)
            env, log = test_scripts.fake_env(tmp, CAPS_API_PROJECT="demo-caps-proj")
            cfg = os.path.join(tmp, "deploy.env")
            with open(cfg, "w", encoding="utf-8") as fh:
                fh.write(
                    'PROJECT_ID="demo-hub-proj"\n'
                    'ACCESS_MODE="iap"\n'
                    'IAP_MEMBERS="user:admin@example.org"\n'
                    'IMAGE="asia-northeast3-docker.pkg.dev/demo-hub-proj/acp/acp:test"\n'
                    'CREATE_LOG_SINK="false"\n'
                    'ENABLE_DATA_ACCESS_LOGS="false"\n'
                    'ENABLE_GE_OBSERVABILITY="false"\n'
                    'PUBLIC_BASE_URL="https://dashboard.invalid"\n'
                )
            res = test_scripts.run_script(
                os.path.join(ROOT, "scripts/deploy.sh"),
                ["--config", cfg, "--iap-oauth-client-json", oauth_path],
                env,
            )
            calls = test_scripts.read_log(log).splitlines()
        self.assertEqual(res.returncode, 0, msg=(res.stdout[-2000:], res.stderr[-2000:]))
        deploys = [c for c in calls if c.startswith("run deploy ai-control-plane --")]
        self.assertTrue(any("##CAPS_API_PROJECT=demo-caps-proj" in c for c in deploys), deploys)
        updates = [c for c in calls if c.startswith("run services update ai-control-plane ")]
        self.assertTrue(any("IAP_OAUTH_CLIENT=custom" in c for c in updates), updates)
        self.assertNotIn(secret, res.stdout + res.stderr + "\n".join(calls))

    def test_enforcer_only_timezone_drift_is_aligned(self):
        fn_body = _extract_deploy_fn("maybe_align_hub_caps_timezone")
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "gcloud.log")
            _write_exec(os.path.join(tmp, "gcloud"), textwrap.dedent(f"""\
                #!/usr/bin/env bash
                printf "%s\\n" "$*" >> "{log_path}"
                if [[ "$1 $2 $3" == "run services describe" ]]; then
                  echo '{{"metadata":{{"name":"gcp-ai-usage-caps-api"}},"spec":{{"template":{{"spec":{{"containers":[{{"env":[{{"name":"WORKSPACE_TIMEZONE","value":"Asia/Seoul"}}]}}]}}}}}}}}'
                  exit 0
                fi
                if [[ "$1 $2 $3" == "run jobs describe" ]]; then
                  echo '{{"metadata":{{"name":"gcp-ai-usage-caps-api-enforcer"}},"spec":{{"template":{{"spec":{{"template":{{"spec":{{"containers":[{{"env":[{{"name":"WORKSPACE_TIMEZONE","value":"UTC"}}]}}]}}}}}}}}}}}}'
                  exit 0
                fi
                exit 0
            """))
            harness = os.path.join(tmp, "run.sh")
            _write_exec(harness, textwrap.dedent(f"""\
                #!/usr/bin/env bash
                set -euo pipefail
                source "{ROOT}/scripts/lib/common.sh"
                info() {{ printf "INFO: %s\\n" "$*"; }}
                warn() {{ printf "WARN: %s\\n" "$*" >&2; }}
                guide_auto() {{ :; }}
                _retry_sleep_common() {{ :; }}
                {fn_body}
                maybe_align_hub_caps_timezone
            """))
            env = dict(
                os.environ,
                PATH=tmp + os.pathsep + os.environ.get("PATH", ""),
                DRY_RUN="0",
                CAPS_UPGRADED_THIS_RUN="0",
                PROJECT_ID="demo-hub-proj",
                REGION="asia-northeast3",
                CAPS_API_PROJECT="demo-hub-proj",
                CAPS_API_SERVICE="gcp-ai-usage-caps-api",
                CAPS_API_BASE_URL="https://gcp-ai-usage-caps-api-12345.asia-northeast3.run.app",
                WORKSPACE_TIMEZONE="Asia/Seoul",
                CAPS_HEALTH_TIMEZONE="",
            )
            res = subprocess.run(["bash", harness], env=env, capture_output=True, text=True, check=False)
            with open(log_path, encoding="utf-8") as fh:
                calls = fh.read().splitlines()
        self.assertEqual(res.returncode, 0, msg=(res.stdout, res.stderr))
        self.assertFalse(any(c.startswith("run services update ") for c in calls), calls)
        self.assertTrue(any(c.startswith("run jobs update gcp-ai-usage-caps-api-enforcer ") for c in calls), calls)

    def test_teardown_restores_linked_projects_and_encodes_attachment_point(self):
        policy = json.dumps({
            "bindings": [
                {"role": "projects/demo-spoke-a/roles/CustomAntigravityCapBlocked",
                 "members": ["user:capped-spoke@example.org"]},
            ]
        })
        with tempfile.TemporaryDirectory() as tmp:
            env, log = test_scripts.fake_env(tmp, FAKE_POLICY=policy)
            cfg = os.path.join(tmp, "deploy.env")
            with open(cfg, "w", encoding="utf-8") as fh:
                fh.write('PROJECT_ID="demo-hub-proj"\nSCAN_PROJECTS="demo-spoke-a"\nENFORCEMENT_BACKEND="iam_deny"\n')
            res = test_scripts.run_script(os.path.join(ROOT, "scripts/teardown.sh"), ["--config", cfg, "--yes"], env)
            calls = test_scripts.read_log(log).splitlines()
        self.assertEqual(res.returncode, 0, msg=(res.stdout, res.stderr))
        self.assertTrue(
            any("projects add-iam-policy-binding demo-spoke-a --member user:capped-spoke@example.org" in c
                for c in calls),
            calls,
        )
        self.assertTrue(
            any("--attachment-point=cloudresourcemanager.googleapis.com%2Fprojects%2Fdemo-spoke-a" in c
                for c in calls),
            calls,
        )


class DefD26MigrateScriptTest(unittest.TestCase):
    """DEF-D-26: rule_blocks strip, /v1/caps/projects pagination, block until, finite cost_fx."""

    def setUp(self):
        self.mod = _load_module("migrate_v2101", "scripts/migrate_acp_to_caps.py")

    def test_strip_rule_blocks_and_block_until(self):
        later = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        doc = {
            "governance": {
                "exceptions": [
                    {"email": "  spaced@example.org  ", "type": "block", "until": later, "note": "temp"},
                ],
                "suspensions": [
                    {"email": "spaced@example.org", "until": later, "trigger": "auto"},
                ],
            }
        }
        plan = self.mod.build_plan(doc, {}, {"currency": "USD"}, {}, {})
        posts = [s for s in plan["steps"] if s["method"] == "POST"]
        self.assertEqual(len(posts), 1, plan["steps"])  # duplicate suspension suppressed
        self.assertEqual(posts[0]["body"].get("until"), later)
        puts = [s for s in plan["steps"] if s["method"] == "PUT"]
        self.assertEqual(puts[0]["body"].get("until"), later)

    def test_caps_state_paginates_projects_and_rejects_truncation(self):
        class FakeClient:
            def __init__(self, truncated=False):
                self.truncated = truncated
                self.calls = []

            def get(self, path, params=None, fresh=False):
                self.calls.append(("get", path))
                return CapsReply({"currency": "USD"})

            def get_all(self, path, params=None, data_key="data", max_pages=20, fresh=False):
                self.calls.append(("get_all", path, max_pages))
                if path == "/v1/caps/projects":
                    return CapsReply({
                        "data": [
                            {"project_id": "demo-p1", "configured": {"monthly_usd": 10, "action": "notify"}},
                            {"project_id": "demo-p2", "configured": {"monthly_usd": 20, "action": "hard_cap"}},
                        ],
                        "truncated": self.truncated,
                    })
                return CapsReply({"data": [], "truncated": False})

        c = FakeClient()
        _, _, projects = self.mod.caps_state(c)
        self.assertEqual(sorted(projects), ["demo-p1", "demo-p2"])
        self.assertIn(("get_all", "/v1/caps/projects", 40), c.calls)

        with self.assertRaises(CapsApiError):
            self.mod.caps_state(FakeClient(truncated=True))

    def test_non_finite_cost_fx_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            sp = os.path.join(tmp, "settings.json")
            with open(sp, "w", encoding="utf-8") as fh:
                json.dump({"governance": {}}, fh)
            for bad in ("inf", "-inf", "nan", "0", "-5"):
                err = io.StringIO()
                with redirect_stderr(err):
                    rc = self.mod.main(
                        ["--settings", sp, f"--cost-fx={bad}"],
                        environ={"CAPS_API_BASE_URL": "https://caps.example.org", "CAPS_API_KEY": "k"},
                        out=io.StringIO(),
                    )
                self.assertEqual(rc, 2, (bad, err.getvalue()))
            for bad_val in (float("inf"), float("nan"), 0.0, -1.0):
                with self.assertRaises(self.mod.InputError):
                    self.mod.build_plan({}, {}, {}, {}, {}, cost_fx=bad_val)


class DefD27ReleaseBundleTest(unittest.TestCase):
    """DEF-D-27: release_bundle.sh resolves relative --out against caller PWD."""

    def test_relative_out_from_outside_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            caller = os.path.join(tmp, "caller")
            os.makedirs(caller)
            res = subprocess.run(
                ["bash", os.path.join(ROOT, "scripts/release_bundle.sh"), "--out", "rel-dist"],
                cwd=caller,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            out_dir = os.path.join(caller, "rel-dist")
            files = sorted(os.listdir(out_dir))
            self.assertTrue(any(f.endswith(".tar.gz") for f in files), files)
            self.assertTrue(any(f.endswith(".tar.gz.sha256") for f in files), files)
            self.assertFalse(os.path.exists(os.path.join(ROOT, "rel-dist")))


class DefD28FlagGuardsAndGuideFlushTest(unittest.TestCase):
    """DEF-D-28: missing flag values do not crash under set -e/-u; guide.sh flushes tee cleanly."""

    def test_missing_flag_values_exit_cleanly(self):
        for flag in ("--project", "--region", "--service", "--admin"):
            res = subprocess.run(["bash", os.path.join(ROOT, "scripts/test.sh"), flag],
                                 capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 2, (flag, res.stderr))
            self.assertIn("needs a value", res.stderr)
            self.assertNotIn("shift", res.stderr)

        for flag in ("--project", "--region", "--job-region", "--service", "--settings", "--sink-projects"):
            res = subprocess.run(["bash", os.path.join(ROOT, "scripts/acp_freeze_enforcement.sh"), flag],
                                 capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 2, (flag, res.stderr))
            self.assertIn("needs a value", res.stderr)
            self.assertNotIn("shift", res.stderr)

        for flag in ("--report-format", "--lang"):
            cmd = f'set -euo pipefail; source "{ROOT}/scripts/lib/guide.sh"; guide__scan_flags {flag}; echo OK'
            res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, (flag, res.stderr))
            self.assertEqual(res.stdout.strip(), "OK")


class DefD29ClassifierTest(unittest.TestCase):
    """DEF-D-29: vpcsc_perimeter tightening, CHECK_MAP, conflict extractor, api_not_enabled, ServiceNotAllowed."""

    def test_prohibited_by_org_policy_without_vpcsc_is_not_vpcsc(self):
        gid, _ = install_guide.classify("ERROR: Request is prohibited by organization's policy.")
        self.assertEqual(gid, "org_policy_denied")
        gid_v, _ = install_guide.classify(
            "ERROR: Request is prohibited by organization's policy. vpcServiceControlsUniqueIdentifier: abc123"
        )
        self.assertEqual(gid_v, "vpcsc_perimeter")

    def test_check_map_includes_restrict_service_usage_and_sa_creation(self):
        self.assertEqual(install_guide.catalog_for_check("orgpolicy.gcp.restrictServiceUsage"), "required_api_denied")
        self.assertEqual(install_guide.catalog_for_check("orgpolicy.iam.disableServiceAccountCreation"),
                         "sa_creation_denied")
        self.assertEqual(install_guide.catalog_for_check("orgpolicy.customConstraints"), "custom_org_policy_denied")
        self.assertEqual(install_guide.catalog_for_check("config.region"), "region_unavailable")
        for _, target in install_guide.CHECK_MAP:
            self.assertIn(target, install_guide.CATALOG)

    def test_existing_deployment_conflict_extracts_params(self):
        msg = (
            "error: ai-control-plane already runs in demo-hub-proj (us-central1) and this run would change: "
            "REGION: us-central1 -> asia-northeast3; SETTINGS_BUCKET: old-bucket -> new-bucket; "
            "SESSION_SECRET_NAME: old-sec -> new-sec. That would install a second dashboard."
        )
        gid, params = install_guide.classify(msg)
        self.assertEqual(gid, "existing_deployment_conflict")
        self.assertEqual(params["service"], "ai-control-plane")
        self.assertEqual(params["project"], "demo-hub-proj")
        self.assertEqual(params["existing_region"], "us-central1")
        self.assertEqual(params["existing_bucket"], "old-bucket")
        self.assertEqual(params["existing_secret"], "old-sec")

    def test_api_not_enabled_prefers_structured_service_and_filters_non_service_hosts(self):
        err = (
            'ERROR: SERVICE_DISABLED: {"@type": "type.googleapis.com/google.rpc.ErrorInfo", '
            '"metadata": {"service": "cloudbuild.googleapis.com"}} '
            "unrelated storage.googleapis.com oauth2.googleapis.com"
        )
        gid, params = install_guide.classify(err)
        self.assertEqual(gid, "api_not_enabled")
        self.assertEqual(params["apis"], "cloudbuild.googleapis.com")

        # Without structured service, still excludes type.googleapis.com.
        err2 = 'SERVICE_DISABLED: "@type": "type.googleapis.com/google.rpc.Help" run.googleapis.com is disabled'
        _, params2 = install_guide.classify(err2)
        self.assertEqual(params2["apis"], "run.googleapis.com")

    def test_iap_service_not_allowed_rule_and_catalog(self):
        for sample in (
            "https://accounts.google.com/info/servicerestricted?application=995920231026&source=scrip",
            "ERROR: ServiceNotAllowed when signing in via Cloud Run IAP",
            "Redirected with source=scrip during OAuth login",
        ):
            gid, _ = install_guide.classify(sample)
            self.assertEqual(gid, "iap_service_not_allowed", sample)
        entry = install_guide.CATALOG["iap_service_not_allowed"]
        self.assertIn(entry["owner"], install_guide.OWNERS)
        self.assertIn("--oauth-client-json", "\n".join(entry["actions"]))
        # Hint line from iap_access_report must not hijack classify_lines on unrelated errors.
        lines = [
            "  ServiceNotAllowed (application=995920231026) 발생 시:",
            "ERROR: Cloud Billing is not enabled on project demo-proj",
        ]
        gid_l, _ = install_guide.classify_lines(lines)
        self.assertEqual(gid_l, "billing_disabled")
        self.assertEqual(install_guide.classify_lines([lines[0]])[0], "unknown")

# ============================================================================
# Terraform / CI / Dockerfile / docs hardening (DEF-D-01, 03, 30)
# ============================================================================

import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

import yaml

ACP_ROOT = pathlib.Path(__file__).resolve().parents[2]


def _acp_read(rel: str) -> str:
    return (ACP_ROOT / rel).read_text(encoding="utf-8")


def _acp_hcl_block(text: str, header: str) -> str:
    idx = text.find(header)
    if idx < 0:
        raise AssertionError(f"HCL block not found: {header}")
    brace = text.index("{", idx)
    depth = 0
    for pos in range(brace, len(text)):
        if text[pos] == "{":
            depth += 1
        elif text[pos] == "}":
            depth -= 1
            if depth == 0:
                return text[idx : pos + 1]
    raise AssertionError(f"Unclosed HCL block: {header}")


class TestAcpTerraformCiAndDocs(unittest.TestCase):
    """Covers DEF-D-01, DEF-D-03, and DEF-D-30 for AI Control Plane."""

    def test_deletion_protection_variable_and_cloud_run_service(self) -> None:
        vars_tf = _acp_read("terraform/variables.tf")
        main_tf = _acp_read("terraform/main.tf")
        var_blk = _acp_hcl_block(vars_tf, 'variable "deletion_protection"')
        self.assertRegex(var_blk, r"type\s*=\s*bool")
        self.assertRegex(var_blk, r"default\s*=\s*false")
        svc_blk = _acp_hcl_block(main_tf, 'resource "google_cloud_run_v2_service" "dashboard"')
        self.assertRegex(svc_blk, r"deletion_protection\s*=\s*var\.deletion_protection")

    def test_depends_on_apis_and_iap_service_identity(self) -> None:
        main_tf = _acp_read("terraform/main.tf")
        self.assertIn('source  = "hashicorp/google-beta"', main_tf)
        iap_id = _acp_hcl_block(main_tf, 'resource "google_project_service_identity" "iap"')
        self.assertIn("provider   = google-beta", iap_id)
        self.assertIn('service    = "iap.googleapis.com"', iap_id)
        self.assertIn("google_project_service.apis", iap_id)

        for hdr in (
            'resource "google_service_account" "dashboard_sa"',
            'resource "google_project_iam_member" "read"',
            'resource "google_bigquery_dataset_iam_member" "billing_reader"',
            'resource "google_project_iam_member" "quota_consumer"',
            'resource "google_organization_iam_member" "ancestor_policy_reader"',
            'resource "google_project_iam_member" "governance"',
            'resource "google_storage_bucket" "settings"',
            'data "google_secret_manager_secret" "caps_api_key"',
            'resource "google_secret_manager_secret_iam_member" "caps_api_key_accessor"',
            'resource "google_cloud_run_v2_service_iam_member" "iap_invoker"',
            'resource "google_iap_web_cloud_run_service_iam_member" "access"',
        ):
            blk = _acp_hcl_block(main_tf, hdr)
            self.assertIn("google_project_service.apis", blk, f"{hdr} missing apis depends_on")

        for hdr in (
            'resource "google_cloud_run_v2_service_iam_member" "iap_invoker"',
            'resource "google_iap_web_cloud_run_service_iam_member" "access"',
        ):
            self.assertIn("google_project_service_identity.iap", _acp_hcl_block(main_tf, hdr))

        lock_path = ACP_ROOT / "terraform/.terraform.lock.hcl"
        if lock_path.exists():
            lock_hcl = lock_path.read_text(encoding="utf-8")
            for prov in ("registry.terraform.io/hashicorp/google", "registry.terraform.io/hashicorp/google-beta"):
                blk = _acp_hcl_block(lock_hcl, f'provider "{prov}"')
                self.assertIn('constraints = ">= 7.0.0, < 8.0.0"', blk, prov)
                self.assertIn("hashes = [", blk, prov)

    def test_terraform_fmt_and_variables_validate(self) -> None:
        tf = shutil.which("terraform") or str(pathlib.Path.home() / ".local/bin/terraform")
        if not pathlib.Path(tf).exists():
            self.skipTest("terraform binary not installed")
        tf_dir = ACP_ROOT / "terraform"
        fmt = subprocess.run([tf, "fmt", "-check", "-diff", str(tf_dir)], capture_output=True, text=True, check=False)
        self.assertEqual(fmt.returncode, 0, fmt.stdout + fmt.stderr)
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copy(tf_dir / "variables.tf", pathlib.Path(tmp) / "variables.tf")
            (pathlib.Path(tmp) / "out.tf").write_text('output "dp" { value = var.deletion_protection }\n', encoding="utf-8")
            self.assertEqual(subprocess.run([tf, "init", "-backend=false", "-input=false"], cwd=tmp, capture_output=True, check=False).returncode, 0)
            self.assertEqual(subprocess.run([tf, "validate"], cwd=tmp, capture_output=True, check=False).returncode, 0)

    def test_ci_workflow_dockerfile_and_install_requirements_doc(self) -> None:
        wf_raw = _acp_read(".github/workflows/tests.yml")
        wf = yaml.safe_load(wf_raw)
        self.assertIn("concurrency", wf)
        self.assertIn("timeout-minutes", wf["jobs"]["unit"])
        self.assertIn("scripts/*.sh", wf_raw)
        self.assertIn("scripts/lib/*.sh", wf_raw)
        self.assertIn("scripts/git-hooks/pre-push", wf_raw)

        dockerfile = _acp_read("Dockerfile")
        self.assertNotIn("ai-control-plane:2.3.0", dockerfile)

        doc = _acp_read("docs/install-requirements.md")
        self.assertIn("docs/install-environment-guide.md", doc)
        self.assertNotIn("Caps API 저장소의 `docs/install-requirements.md`", doc)



class HeredocInsideCommandSubstitutionTest(unittest.TestCase):
    """bash 5.2 (Cloud Shell) drops the here-document of an `if` / `while` command inside a multi-line "$( ... )"."""

    def test_no_condition_with_a_heredoc_inside_command_substitution(self):
        bad = []
        for name in ("deploy.sh", "install.sh", "teardown.sh", os.path.join("lib", "common.sh")):
            path = os.path.join(ROOT, "scripts", name)
            if not os.path.exists(path):
                continue
            opened = None                                                 # indentation of the line that opened "$("
            with open(path, encoding="utf-8") as fh:
                lines = fh.read().split("\n")
            for no, line in enumerate(lines, 1):
                if opened is None and re.search(r'\$\($', line.rstrip()):
                    opened = len(line) - len(line.lstrip())
                elif opened is not None and re.match(r"^ {%d}\)" % opened, line):
                    opened = None
                elif opened is not None and re.match(r"\s*(if|elif|while|until)\b.*<<", line):
                    bad.append("%s:%d" % (name, no))
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
