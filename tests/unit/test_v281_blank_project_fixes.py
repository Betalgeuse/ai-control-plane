"""Regression tests for v2.8.1 blank-project live deployment fixes:

- P0-0: Cloud Run IAP ServiceNotAllowed (application=995920231026) preflight detection,
        --oauth-client-json / --iap-oauth-client-json wiring & secret masking, and /login UX.
- P2-8: Org-policy transient network retry, ACM error trimming, balanced summary truncation,
        and preserving runtime-relevant unverified items on successful installs.
- P2-9: telemetry_routed location routing (TELEMETRY_DATASET_LOCATION) and 404 WARNING suppression.
- Bonus: SERVICE_DISABLED API propagation retries after Step 1/8.
"""

from __future__ import annotations

import json
import logging
import os
import re
import stat
import subprocess
import sys
import tempfile
import textwrap
import types
import unittest
from unittest import mock

import support  # noqa: F401  (puts src/ on sys.path and isolates install reports)

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts", "lib"))
import install_guide  # noqa: E402  pylint: disable=wrong-import-position

import controlplane  # noqa: E402  pylint: disable=wrong-import-position
from controlplane.cache import TTLCache  # noqa: E402  pylint: disable=wrong-import-position
from controlplane.gcp import Gcp, GcpError  # noqa: E402  pylint: disable=wrong-import-position
from controlplane.schema import SchemaRegistry  # noqa: E402  pylint: disable=wrong-import-position
from controlplane.services import telemetry  # noqa: E402  pylint: disable=wrong-import-position


def _fake_secret(suffix="testsecret0001"):
    # Assembled dynamically so prepublish_scan does not flag a literal GOCSPX token.
    return "GOCSPX-" + suffix


FAKE_PROJ_NUM = "123456789012"
FAKE_BASE_URL = "https://ai-control-plane-" + FAKE_PROJ_NUM + ".asia-northeast3.run.app"
FAKE_CALLBACK_URL = FAKE_BASE_URL + "/auth/google/callback"


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _write_exec(path, body):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(body)
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)


def _make_oauth_json(tmp, filename, redirect_uris, kind="web", secret_suffix="AbCdEf1234567890xyz"):
    payload = {
        kind: {
            "client_id": "123456789012-abcdefg.apps.googleusercontent.com",
            "client_secret": _fake_secret(secret_suffix),
            "redirect_uris": redirect_uris,
        }
    }
    path = os.path.join(tmp, filename)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
    return path, payload[kind]["client_secret"]


class IapPreflightAndOAuthWiringTest(unittest.TestCase):
    def _run_shell(self, script, extra_env=None, fake_gcloud_body=None):
        with tempfile.TemporaryDirectory() as tmp:
            bindir = os.path.join(tmp, "bin")
            os.makedirs(bindir, exist_ok=True)
            gcloud_body = fake_gcloud_body or textwrap.dedent("""\
                #!/usr/bin/env python3
                import json, os, sys
                args = sys.argv[1:]
                log = os.environ.get("FAKE_GCLOUD_LOG")
                if log:
                    with open(log, "a", encoding="utf-8") as fh:
                        fh.write(" ".join(args) + "\\n")
                if args[:2] == ["projects", "describe"]:
                    print("123456789012")
                    sys.exit(0)
                if args[:2] == ["projects", "get-iam-policy"]:
                    owners = [m for m in os.environ.get("FAKE_OWNER_MEMBERS", "").split(",") if m]
                    bindings = [{"role": "roles/owner", "members": owners}] if owners else []
                    print(json.dumps({"bindings": bindings}))
                    sys.exit(0)
                if args[:2] == ["projects", "get-ancestors"]:
                    org = os.environ.get("FAKE_ORG_ID", "")
                    out = [{"id": args[2], "type": "project"}]
                    if org:
                        out.append({"id": org, "type": "organization"})
                    print(json.dumps(out))
                    sys.exit(0)
                if args[:2] == ["organizations", "describe"]:
                    print(os.environ.get("FAKE_ORG_DOMAIN", ""))
                    sys.exit(0)
                if args[:3] == ["resource-manager", "org-policies", "describe"] or args[:2] == ["org-policies", "describe"]:
                    is_legacy = args[0] == "resource-manager"
                    constraint = args[3] if is_legacy else args[2]
                    short = constraint.replace("constraints/", "")
                    pols = json.loads(os.environ.get("FAKE_POLICIES", "{}"))
                    if short in pols:
                        print(json.dumps(pols[short]))
                        sys.exit(0)
                    sys.stderr.write("ERROR: NOT_FOUND\\n")
                    sys.exit(1)
                if args[:2] == ["access-context-manager", "policies"]:
                    print("[]")
                    sys.exit(0)
                if args[:3] == ["iap", "settings", "get"]:
                    sys.stderr.write("ERROR: NOT_FOUND\\n")
                    sys.exit(1)
                if args[:3] == ["iap", "settings", "set"]:
                    sf = args[3] if len(args) > 3 and not args[3].startswith("-") else ""
                    dump = os.environ.get("FAKE_IAP_SETTINGS_DUMP")
                    if sf and dump and os.path.exists(sf):
                        with open(sf, "r", encoding="utf-8") as src, open(dump, "w", encoding="utf-8") as dst:
                            dst.write(src.read())
                    print("Updated IAP settings.")
                    sys.exit(0)
                print("")
                sys.exit(0)
            """)
            _write_exec(os.path.join(bindir, "gcloud"), gcloud_body)
            _write_exec(os.path.join(bindir, "docker"), "#!/bin/sh\nexit 1\n")
            env = dict(os.environ, PATH=bindir + os.pathsep + "/usr/bin:/bin", ACP_RETRY_SLEEP="0")
            env["INSTALL_GUIDE_REPORT_DIR"] = tmp
            env.pop("INSTALL_GUIDE_STATE", None)
            env.pop("INSTALL_GUIDE_OWNER_PID", None)
            if extra_env:
                env.update(extra_env)
            res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, cwd=tmp, check=False)
            return res, tmp

    def test_preflight_warns_when_deployer_domain_differs_from_org_domain(self):
        script = textwrap.dedent(f"""\
            set -euo pipefail
            source "{ROOT}/scripts/lib/common.sh"
            IAP_ORG_DOMAIN="corp.example.com"
            IAP_OAUTH_CLIENT=""
            OAUTH_CLIENT_JSON=""
            IAP_OAUTH_CLIENT_JSON=""
            ORGPOL_DRS=0
            ORGPOL_MULTI_ORG=0
            CAPS_API_BASE_URL="https://caps.example.org"
            CAPS_API_PROJECT="demo-hub-proj"
            preflight_iap_signin_risk demo-hub-proj {FAKE_PROJ_NUM} asia-northeast3 ai-control-plane google \
              {FAKE_BASE_URL} partner@other.example.org partner@other.example.org ""
        """)
        res, _ = self._run_shell(script)
        self.assertEqual(res.returncode, 0, res.stderr)
        combined = res.stdout + res.stderr
        self.assertIn("[주의]", combined)
        self.assertIn("application=995920231026&source=scrip", combined)
        self.assertIn("ServiceNotAllowed", combined)
        self.assertIn("Access to additional services without individual control", combined)
        self.assertIn(FAKE_CALLBACK_URL, combined)
        self.assertIn("https://console.cloud.google.com/auth/clients/create?project=demo-hub-proj", combined)
        self.assertIn("--oauth-client-json", combined)

    def test_preflight_warns_when_deployer_domain_differs_from_owner_domain(self):
        script = textwrap.dedent(f"""\
            set -euo pipefail
            source "{ROOT}/scripts/lib/common.sh"
            IAP_ORG_DOMAIN=""
            IAP_OAUTH_CLIENT=""
            OAUTH_CLIENT_JSON=""
            IAP_OAUTH_CLIENT_JSON=""
            ORGPOL_DRS=0
            ORGPOL_MULTI_ORG=0
            preflight_iap_signin_risk demo-hub-proj {FAKE_PROJ_NUM} asia-northeast3 ai-control-plane google \
              {FAKE_BASE_URL} installer@partner.example.org installer@partner.example.org ""
        """)
        res, _ = self._run_shell(script, extra_env={"FAKE_OWNER_MEMBERS": "user:owner@corp.example.com"})
        self.assertEqual(res.returncode, 0, res.stderr)
        combined = res.stdout + res.stderr
        self.assertIn("[주의]", combined)
        self.assertIn("corp.example.com", combined)
        self.assertIn("partner.example.org", combined)
        self.assertIn("/auth/google/callback", combined)

    def test_preflight_detects_multi_org_managed_drs_and_warns(self):
        policies = {
            "iam.managed.allowedPolicyMembers": {
                "spec": {
                    "rules": [{
                        "enforce": True,
                        "parameters": {
                            "allowedPrincipalSets": [
                                "//cloudresourcemanager.googleapis.com/organizations/111111111111",
                                "//cloudresourcemanager.googleapis.com/organizations/222222222222",
                            ]
                        }
                    }]
                }
            }
        }
        script = textwrap.dedent(f"""\
            set -euo pipefail
            source "{ROOT}/scripts/lib/common.sh"
            PREFLIGHT_ONLY=1
            PROJECT_NUMBER="123456789012"
            IAP_ORG_DOMAIN="corp.example.com"
            IAP_OAUTH_CLIENT=""
            OAUTH_CLIENT_JSON=""
            IAP_OAUTH_CLIENT_JSON=""
            preflight_org_policies demo-hub-proj asia-northeast3 asia-northeast3
            echo "MULTI_ORG=$ORGPOL_MULTI_ORG"
            preflight_iap_signin_risk demo-hub-proj {FAKE_PROJ_NUM} asia-northeast3 ai-control-plane google \
              {FAKE_BASE_URL} admin@corp.example.com admin@corp.example.com ""
        """)
        res, _ = self._run_shell(script, extra_env={
            "FAKE_POLICIES": json.dumps(policies),
            "FAKE_ORG_ID": "111111111111",
        })
        self.assertEqual(res.returncode, 0, res.stderr)
        combined = res.stdout + res.stderr
        self.assertIn("MULTI_ORG=1", combined)
        self.assertIn("[주의]", combined)
        self.assertIn("iam.managed.allowedPolicyMembers", combined)
        self.assertIn("https://console.cloud.google.com/auth/clients/create?project=demo-hub-proj", combined)

    def test_preflight_warns_when_drs_enforced_and_org_domain_empty(self):
        script = textwrap.dedent(f"""\
            set -euo pipefail
            source "{ROOT}/scripts/lib/common.sh"
            IAP_ORG_DOMAIN=""
            IAP_OAUTH_CLIENT=""
            OAUTH_CLIENT_JSON=""
            IAP_OAUTH_CLIENT_JSON=""
            ORGPOL_DRS=1
            ORGPOL_MULTI_ORG=0
            preflight_iap_signin_risk demo-hub-proj {FAKE_PROJ_NUM} asia-northeast3 ai-control-plane iap \
              {FAKE_BASE_URL} admin@corp.example.com admin@corp.example.com ""
        """)
        res, _ = self._run_shell(script)
        self.assertEqual(res.returncode, 0, res.stderr)
        combined = res.stdout + res.stderr
        self.assertIn("[주의]", combined)
        self.assertIn("ServiceNotAllowed", combined)
        self.assertIn("https://iap.googleapis.com/v1/oauth/clientIds/<CLIENT_ID>:handleRedirect", combined)
        self.assertNotIn("/auth/google/callback", combined)
        self.assertIn("--access-mode iap --oauth-client-json", combined)

    def test_preflight_does_not_suppress_iap_warning_for_stale_oauth_client_json(self):
        # Stale OAUTH_CLIENT_JSON from an earlier google_oauth deploy.env must not silence google/iap warnings.
        for mode, extra_env in (
            ("google", 'OAUTH_CLIENT_JSON="/tmp/stale_client.json"; GOOGLE_OAUTH_CLIENT_ID=""'),
            ("iap", 'OAUTH_CLIENT_JSON="/tmp/stale_client.json"; GOOGLE_OAUTH_CLIENT_ID="123.apps.googleusercontent.com"'),
        ):
            script = textwrap.dedent(f"""\
                set -euo pipefail
                source "{ROOT}/scripts/lib/common.sh"
                IAP_ORG_DOMAIN="corp.example.com"
                IAP_OAUTH_CLIENT=""
                IAP_OAUTH_CLIENT_JSON=""
                ORGPOL_DRS=0
                ORGPOL_MULTI_ORG=0
                {extra_env}
                preflight_iap_signin_risk demo-hub-proj {FAKE_PROJ_NUM} asia-northeast3 ai-control-plane "{mode}" \
                  {FAKE_BASE_URL} partner@other.example.org partner@other.example.org ""
            """)
            res, _ = self._run_shell(script)
            self.assertEqual(res.returncode, 0, res.stderr)
            combined = res.stdout + res.stderr
            self.assertIn("ServiceNotAllowed", combined, f"Expected warning in mode={mode}")
            if mode == "iap":
                self.assertIn("https://iap.googleapis.com/v1/oauth/clientIds/<CLIENT_ID>:handleRedirect", combined)
                self.assertNotIn("/auth/google/callback", combined)
            else:
                self.assertIn(FAKE_CALLBACK_URL, combined)

    def test_preflight_silent_when_same_org_or_custom_oauth_configured(self):
        for mode, account, env_assign in (
            ("google", "admin@corp.example.com", 'IAP_ORG_DOMAIN="corp.example.com"; ORGPOL_DRS=0; ORGPOL_MULTI_ORG=0; IAP_OAUTH_CLIENT=""; IAP_OAUTH_CLIENT_JSON=""; GOOGLE_OAUTH_CLIENT_ID=""'),
            ("google", "partner@other.example.org", 'IAP_ORG_DOMAIN="corp.example.com"; ORGPOL_DRS=1; ORGPOL_MULTI_ORG=1; IAP_OAUTH_CLIENT="custom"; IAP_OAUTH_CLIENT_JSON=""; GOOGLE_OAUTH_CLIENT_ID=""'),
            ("google", "partner@other.example.org", 'IAP_ORG_DOMAIN="corp.example.com"; ORGPOL_DRS=1; ORGPOL_MULTI_ORG=1; IAP_OAUTH_CLIENT=""; IAP_OAUTH_CLIENT_JSON="/tmp/client.json"; GOOGLE_OAUTH_CLIENT_ID=""'),
            ("google", "partner@other.example.org", 'IAP_ORG_DOMAIN="corp.example.com"; ORGPOL_DRS=1; ORGPOL_MULTI_ORG=1; IAP_OAUTH_CLIENT=""; IAP_OAUTH_CLIENT_JSON=""; GOOGLE_OAUTH_CLIENT_ID="123456789012-abcdefg.apps.googleusercontent.com"'),
            ("iap", "partner@other.example.org", 'IAP_ORG_DOMAIN="corp.example.com"; ORGPOL_DRS=1; ORGPOL_MULTI_ORG=1; IAP_OAUTH_CLIENT=""; IAP_OAUTH_CLIENT_JSON="/tmp/client.json"; GOOGLE_OAUTH_CLIENT_ID=""'),
        ):
            script = textwrap.dedent(f"""\
                set -euo pipefail
                source "{ROOT}/scripts/lib/common.sh"
                OAUTH_CLIENT_JSON=""
                {env_assign}
                preflight_iap_signin_risk demo-hub-proj {FAKE_PROJ_NUM} asia-northeast3 ai-control-plane "{mode}" \
                  {FAKE_BASE_URL} "{account}" "{account}" ""
            """)
            res, _ = self._run_shell(script)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertNotIn("ServiceNotAllowed", res.stdout + res.stderr)

    def test_validate_oauth_client_json_checks_web_type_and_redirect_uri(self):
        with tempfile.TemporaryDirectory() as tmp:
            expected = FAKE_CALLBACK_URL
            good_path, _ = _make_oauth_json(tmp, "good_web.json", [expected], kind="web")
            missing_redir_path, _ = _make_oauth_json(tmp, "missing_uri.json", ["https://other.example.org/callback"], kind="web")
            desktop_path, _ = _make_oauth_json(tmp, "desktop.json", [expected], kind="installed")

            # 1. Valid Web OAuth JSON with matching redirect URI -> prints client_id, no WARN_URI
            script_ok = textwrap.dedent(f"""\
                set -euo pipefail
                source "{ROOT}/scripts/lib/common.sh"
                CID="$(validate_oauth_client_json "{good_path}" "{expected}")"
                echo "CID=$CID"
            """)
            res_ok, _ = self._run_shell(script_ok)
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            self.assertIn("CID=123456789012-abcdefg.apps.googleusercontent.com", res_ok.stdout)
            self.assertNotIn("WARN_URI", res_ok.stderr)

            # 2. Valid Web OAuth JSON missing expected redirect URI -> emits WARN_URI on stderr
            script_warn = textwrap.dedent(f"""\
                set -euo pipefail
                source "{ROOT}/scripts/lib/common.sh"
                validate_oauth_client_json "{missing_redir_path}" "{expected}"
            """)
            res_warn, _ = self._run_shell(script_warn)
            self.assertEqual(res_warn.returncode, 0, res_warn.stderr)
            self.assertIn("WARN_URI|" + expected, res_warn.stderr)

            # 3. Desktop/installed JSON -> rejected with Korean explanation
            script_bad = textwrap.dedent(f"""\
                set -euo pipefail
                source "{ROOT}/scripts/lib/common.sh"
                validate_oauth_client_json "{desktop_path}" "{expected}"
            """)
            res_bad, _ = self._run_shell(script_bad)
            self.assertNotEqual(res_bad.returncode, 0)
            self.assertIn("웹 애플리케이션", res_bad.stdout + res_bad.stderr)

    def test_validate_oauth_client_json_rejects_delimiter_injection_and_control_chars(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad_cases = [
                ("inject_delim.json", "123.apps.googleusercontent.com##ADMIN_EMAILS=evil@example.org", _fake_secret("ok12345")),
                ("inject_shell.json", "$(id).apps.googleusercontent.com", _fake_secret("ok12345")),
                ("inject_newline_cid.json", "123.apps.googleusercontent.com\nEXTRA=1", _fake_secret("ok12345")),
                ("inject_ctrl_secret.json", "123456789012-abcdefg.apps.googleusercontent.com", _fake_secret("bad\nsecret")),
                ("inject_nul_secret.json", "123456789012-abcdefg.apps.googleusercontent.com", _fake_secret("bad\x00secret")),
            ]
            for fname, cid, csec in bad_cases:
                p = os.path.join(tmp, fname)
                with open(p, "w", encoding="utf-8") as fh:
                    json.dump({"web": {"client_id": cid, "client_secret": csec, "redirect_uris": [FAKE_CALLBACK_URL]}}, fh)
                script = textwrap.dedent(f"""\
                    set -euo pipefail
                    source "{ROOT}/scripts/lib/common.sh"
                    validate_oauth_client_json "{p}" "{FAKE_CALLBACK_URL}"
                """)
                res, _ = self._run_shell(script)
                self.assertNotEqual(res.returncode, 0, f"Expected rejection for {fname}: {res.stdout}\n{res.stderr}")

    def test_configure_iap_custom_oauth_scrubs_secret_on_error_and_cleans_tmpdir_on_sigterm(self):
        import signal
        import time

        with tempfile.TemporaryDirectory() as tmp:
            oauth_path, raw_secret = _make_oauth_json(tmp, "iap_err.json", [FAKE_CALLBACK_URL], secret_suffix="LeakCheck998877")
            other_tok = _fake_secret("ExtraErrTok1122")
            tmpdir_record = os.path.join(tmp, "tmpdir_path.txt")

            # Part A: gcloud iap settings set fails and echoes both raw_secret and another GOCSPX token on stderr.
            failing_gcloud = textwrap.dedent(f"""\
                #!/usr/bin/env python3
                import os, sys
                args = sys.argv[1:]
                if args[:3] == ["iap", "settings", "set"]:
                    sf = args[3]
                    with open("{tmpdir_record}", "w", encoding="utf-8") as fh:
                        fh.write(os.path.dirname(sf))
                    sys.stderr.write("ERROR: rejected {raw_secret} and {other_tok}\\n")
                    sys.exit(1)
                sys.exit(0)
            """)
            script_fail = textwrap.dedent(f"""\
                set -euo pipefail
                source "{ROOT}/scripts/lib/common.sh"
                DRY_RUN=0
                configure_iap_custom_oauth "demo-hub-proj" "asia-northeast3" "ai-control-plane-signin" "{oauth_path}"
            """)
            res_fail, _ = self._run_shell(script_fail, fake_gcloud_body=failing_gcloud)
            self.assertNotEqual(res_fail.returncode, 0)
            combined_fail = res_fail.stdout + res_fail.stderr
            self.assertNotIn(raw_secret, combined_fail)
            self.assertNotIn(other_tok, combined_fail)
            self.assertIn("GOCSPX-****", combined_fail)
            created_dir = _read(tmpdir_record).strip()
            self.assertTrue(created_dir)
            self.assertFalse(os.path.exists(created_dir), f"Expected temp dir {created_dir} to be removed")

            # Part B: SIGTERM during long-running gcloud iap settings set still cleans up tmpdir via trap.
            sig_record = os.path.join(tmp, "sig_tmpdir.txt")
            bindir = os.path.join(tmp, "sigbin")
            os.makedirs(bindir, exist_ok=True)
            _write_exec(os.path.join(bindir, "gcloud"), textwrap.dedent(f"""\
                #!/usr/bin/env python3
                import os, sys, time
                args = sys.argv[1:]
                if args[:3] == ["iap", "settings", "set"]:
                    with open("{sig_record}", "w", encoding="utf-8") as fh:
                        fh.write(os.path.dirname(args[3]))
                    time.sleep(30)
                sys.exit(0)
            """))
            env = dict(os.environ, PATH=bindir + os.pathsep + "/usr/bin:/bin",
                       ACP_RETRY_SLEEP="0", INSTALL_GUIDE_REPORT_DIR=tmp)
            env.pop("INSTALL_GUIDE_STATE", None)
            env.pop("INSTALL_GUIDE_OWNER_PID", None)
            proc = subprocess.Popen(["bash", "-c", script_fail], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    env=env, cwd=tmp, start_new_session=True)
            try:
                deadline = time.time() + 10.0
                while not os.path.exists(sig_record) or not _read(sig_record).strip():
                    if time.time() > deadline:
                        self.fail("Timed out waiting for fake gcloud to start")
                    time.sleep(0.05)
                sig_dir = _read(sig_record).strip()
                self.assertTrue(os.path.exists(os.path.join(sig_dir, "iap-settings.yaml")))
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=10)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()
            # Subshell EXIT/TERM trap runs asynchronously after parent bash exits on SIGTERM.
            clean_deadline = time.time() + 3.0
            while os.path.exists(sig_dir) and time.time() < clean_deadline:
                time.sleep(0.05)
            self.assertFalse(os.path.exists(sig_dir), f"Expected SIGTERM trap to clean up {sig_dir}")

    def test_configure_iap_custom_oauth_wires_settings_and_never_leaks_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            oauth_path, raw_secret = _make_oauth_json(tmp, "iap_web.json", ["https://example.org/auth/google/callback"])
            dump_path = os.path.join(tmp, "iap_settings_dump.yaml")
            log_path = os.path.join(tmp, "gcloud.log")
            script = textwrap.dedent(f"""\
                set -euo pipefail
                source "{ROOT}/scripts/lib/common.sh"
                DRY_RUN=0
                configure_iap_custom_oauth "demo-hub-proj" "asia-northeast3" "ai-control-plane-signin" "{oauth_path}"
                echo "IAP_OAUTH_CLIENT=$IAP_OAUTH_CLIENT"
            """)
            res, _ = self._run_shell(script, extra_env={
                "FAKE_IAP_SETTINGS_DUMP": dump_path,
                "FAKE_GCLOUD_LOG": log_path,
            })
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("IAP_OAUTH_CLIENT=custom", res.stdout)
            # Raw secret must NEVER appear in stdout, stderr, or gcloud command line args
            self.assertNotIn(raw_secret, res.stdout)
            self.assertNotIn(raw_secret, res.stderr)
            gcloud_log = _read(log_path)
            self.assertIn("iap settings set", gcloud_log)
            self.assertNotIn(raw_secret, gcloud_log)
            # Temp YAML passed to gcloud contained both clientId and clientSecret (and is removed afterwards)
            yaml_body = _read(dump_path)
            self.assertIn("123456789012-abcdefg.apps.googleusercontent.com", yaml_body)
            self.assertIn(raw_secret, yaml_body)

    def test_install_sh_and_deploy_sh_expose_oauth_flags_and_mask_secrets_in_preflight(self):
        help_install = subprocess.run(["bash", os.path.join(ROOT, "scripts/install.sh"), "--help"],
                                      capture_output=True, text=True, check=False)
        self.assertEqual(help_install.returncode, 0, help_install.stderr)
        self.assertIn("--oauth-client-json", help_install.stdout)
        self.assertIn("--iap-oauth-client-json", help_install.stdout)

        help_deploy = subprocess.run(["bash", os.path.join(ROOT, "scripts/deploy.sh"), "--help"],
                                     capture_output=True, text=True, check=False)
        self.assertEqual(help_deploy.returncode, 0, help_deploy.stderr)
        self.assertIn("--oauth-client-json", help_deploy.stdout)
        self.assertIn("--iap-oauth-client-json", help_deploy.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            expected_cb = FAKE_CALLBACK_URL
            oauth_path, raw_secret = _make_oauth_json(tmp, "client_web.json", [expected_cb],
                                                      secret_suffix="PreflightSecret99999")
            bindir = os.path.join(tmp, "bin")
            os.makedirs(bindir, exist_ok=True)
            core_proj_log = os.path.join(tmp, "core_project.log")
            fake_gcloud = textwrap.dedent(f"""\
                #!/usr/bin/env python3
                import json, os, sys
                args = sys.argv[1:]
                with open("{core_proj_log}", "a", encoding="utf-8") as fh:
                    fh.write(os.environ.get("CLOUDSDK_CORE_PROJECT", "") + "|" + " ".join(args) + "\\n")
                if args[:1] == ["version"]:
                    print("Google Cloud SDK 500.0.0")
                    sys.exit(0)
                if args[:2] == ["config", "get-value"]:
                    key = args[2] if len(args) > 2 else ""
                    print({{"account": "partner@other.example.org", "project": "wrong-default"}}.get(key, ""))
                    sys.exit(0)
                if args[:2] == ["projects", "describe"]:
                    fmt = next((a for a in args if a.startswith("--format")), "")
                    if "projectNumber,lifecycleState" in fmt:
                        print("123456789012\\tACTIVE")
                    elif "projectId" in fmt:
                        print("demo-hub-proj")
                    else:
                        print("123456789012")
                    sys.exit(0)
                if args[:2] == ["projects", "get-ancestors"]:
                    print(json.dumps([{{"id": "demo-hub-proj", "type": "project"}}]))
                    sys.exit(0)
                if args[:3] == ["billing", "projects", "describe"]:
                    print("True\\tbillingAccounts/012345-6789AB-CDEF01")
                    sys.exit(0)
                if args[:3] == ["run", "regions", "list"]:
                    print("asia-northeast3\\nus-central1")
                    sys.exit(0)
                if args[:3] == ["run", "services", "list"]:
                    print("[]")
                    sys.exit(0)
                if args[:2] == ["services", "list"]:
                    print("run.googleapis.com\\norgpolicy.googleapis.com")
                    sys.exit(0)
                if args[:3] == ["resource-manager", "org-policies", "describe"] or args[:2] == ["org-policies", "describe"]:
                    sys.stderr.write("ERROR: NOT_FOUND\\n")
                    sys.exit(1)
                if args[:2] == ["auth", "print-access-token"]:
                    print("fake-token")
                    sys.exit(0)
                print("")
                sys.exit(0)
            """)
            fake_curl = textwrap.dedent("""\
                #!/usr/bin/env python3
                import sys
                args = sys.argv[1:]
                out_file = None
                write_out = ""
                for i, a in enumerate(args):
                    if a == "-o" and i + 1 < len(args):
                        out_file = args[i + 1]
                    elif a == "-w" and i + 1 < len(args):
                        write_out = args[i + 1]
                body = '{"status":"ok","version":"1.7.0"}'
                if out_file:
                    with open(out_file, "w", encoding="utf-8") as fh:
                        fh.write(body)
                if write_out:
                    sys.stdout.write(write_out.replace("%{http_code}", "200"))
                elif not out_file:
                    sys.stdout.write(body)
                sys.exit(0)
            """)
            _write_exec(os.path.join(bindir, "gcloud"), fake_gcloud)
            _write_exec(os.path.join(bindir, "curl"), fake_curl)
            _write_exec(os.path.join(bindir, "docker"), "#!/bin/sh\nexit 1\n")
            reports_dir = os.path.join(tmp, "reports")
            os.makedirs(reports_dir, exist_ok=True)
            env = dict(os.environ, PATH=bindir + os.pathsep + "/usr/bin:/bin",
                       INSTALL_GUIDE_REPORT_DIR=reports_dir, ACP_RETRY_SLEEP="0")
            env.pop("INSTALL_GUIDE_STATE", None)
            env.pop("INSTALL_GUIDE_OWNER_PID", None)
            res = subprocess.run(
                ["bash", os.path.join(ROOT, "scripts/deploy.sh"),
                 "--project", "demo-hub-proj",
                 "--region", "asia-northeast3",
                 "--caps-api-url", "https://caps.example.org",
                 "--oauth-client-json", oauth_path,
                 "--preflight-only"],
                capture_output=True, text=True, env=env, cwd=tmp, check=False,
            )
            combined = res.stdout + res.stderr
            self.assertIn("google_oauth", combined)
            self.assertNotIn("ServiceNotAllowed", combined)
            self.assertNotIn(raw_secret, combined)
            proj_lines = [ln.split("|", 1)[0] for ln in _read(core_proj_log).splitlines() if "|" in ln]
            self.assertIn("demo-hub-proj", proj_lines)
            md_files = [os.path.join(reports_dir, f) for f in os.listdir(reports_dir) if f.endswith(".md")]
            self.assertTrue(md_files, combined)
            self.assertNotIn(raw_secret, _read(md_files[0]))


class OrgPolicyRetryAndVpcScCleanupTest(unittest.TestCase):
    def test_org_policy_fetch_retries_transient_network_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            bindir = os.path.join(tmp, "bin")
            os.makedirs(bindir, exist_ok=True)
            counter_file = os.path.join(tmp, "attempts.txt")
            fake_gcloud = textwrap.dedent(f"""\
                #!/usr/bin/env python3
                import json, os, sys
                args = sys.argv[1:]
                if args[:2] == ["projects", "describe"]:
                    print("123456789012")
                    sys.exit(0)
                if args[:2] == ["projects", "get-ancestors"]:
                    print(json.dumps([{{"id": "demo-hub-proj", "type": "project"}}]))
                    sys.exit(0)
                if args[:3] == ["resource-manager", "org-policies", "describe"]:
                    constraint = args[3]
                    if constraint == "constraints/iam.allowedPolicyMemberDomains":
                        n = 0
                        if os.path.exists("{counter_file}"):
                            with open("{counter_file}", encoding="utf-8") as fh:
                                n = int(fh.read().strip() or "0")
                        n += 1
                        with open("{counter_file}", "w", encoding="utf-8") as fh:
                            fh.write(str(n))
                        if n < 3:
                            sys.stderr.write("ERROR: (gcloud.resource-manager.org-policies.describe) HTTPSConnectionPool: Temporary failure in name resolution\\n")
                            sys.exit(1)
                        print(json.dumps({{"listPolicy": {{"allowedValues": ["C01234567"]}}}}))
                        sys.exit(0)
                    sys.stderr.write("ERROR: NOT_FOUND\\n")
                    sys.exit(1)
                if args[:2] == ["org-policies", "describe"]:
                    sys.stderr.write("ERROR: NOT_FOUND\\n")
                    sys.exit(1)
                print("")
                sys.exit(0)
            """)
            _write_exec(os.path.join(bindir, "gcloud"), fake_gcloud)
            _write_exec(os.path.join(bindir, "docker"), "#!/bin/sh\nexit 1\n")
            env = dict(os.environ, PATH=bindir + os.pathsep + "/usr/bin:/bin",
                       ACP_RETRY_SLEEP="0", INSTALL_GUIDE_REPORT_DIR=tmp)
            env.pop("INSTALL_GUIDE_STATE", None)
            env.pop("INSTALL_GUIDE_OWNER_PID", None)
            script = textwrap.dedent(f"""\
                set -euo pipefail
                source "{ROOT}/scripts/lib/common.sh"
                PREFLIGHT_ONLY=1
                preflight_org_policies demo-hub-proj asia-northeast3 asia-northeast3
                echo "ORGPOL_DRS=$ORGPOL_DRS"
            """)
            res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, cwd=tmp, check=False)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("ORGPOL_DRS=1", res.stdout)
            self.assertEqual(_read(counter_file).strip(), "3")

    def test_acm_error_trimmed_of_whitespace_and_stray_quote(self):
        with tempfile.TemporaryDirectory() as tmp:
            bindir = os.path.join(tmp, "bin")
            os.makedirs(bindir, exist_ok=True)
            fake_gcloud = textwrap.dedent("""\
                #!/usr/bin/env python3
                import json, sys
                args = sys.argv[1:]
                if args[:2] == ["projects", "describe"]:
                    print("123456789012")
                    sys.exit(0)
                if args[:2] == ["projects", "get-ancestors"]:
                    print(json.dumps([{"id": "demo-hub-proj", "type": "project"}, {"id": "111111111111", "type": "organization"}]))
                    sys.exit(0)
                if args[:3] == ["resource-manager", "org-policies", "describe"] or args[:2] == ["org-policies", "describe"]:
                    sys.stderr.write("ERROR: NOT_FOUND\\n")
                    sys.exit(1)
                if args[:3] == ["access-context-manager", "policies", "list"]:
                    sys.stderr.write("ERROR: (gcloud.access-context-manager.policies.list) PERMISSION_DENIED:\\n    The user is not authorized!'\\n")
                    sys.exit(1)
                print("")
                sys.exit(0)
            """)
            _write_exec(os.path.join(bindir, "gcloud"), fake_gcloud)
            _write_exec(os.path.join(bindir, "docker"), "#!/bin/sh\nexit 1\n")
            env = dict(os.environ, PATH=bindir + os.pathsep + "/usr/bin:/bin",
                       ACP_RETRY_SLEEP="0", INSTALL_GUIDE_REPORT_DIR=tmp)
            env.pop("INSTALL_GUIDE_STATE", None)
            env.pop("INSTALL_GUIDE_OWNER_PID", None)
            script = textwrap.dedent(f"""\
                set -euo pipefail
                source "{ROOT}/scripts/lib/common.sh"
                PREFLIGHT_ONLY=1
                PROJECT_NUMBER="123456789012"
                preflight_org_policies demo-hub-proj asia-northeast3 asia-northeast3
            """)
            res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, cwd=tmp, check=False)
            self.assertEqual(res.returncode, 0, res.stderr)
            combined = res.stdout + res.stderr
            self.assertIn("The user is not authorized!)", combined)
            self.assertNotIn("authorized!')", combined)
            self.assertNotIn(":    The user", combined)

    def test_install_guide_short_balances_parentheses_and_masks_gocspx(self):
        long_text = "VPC-SC 확인 불가 (Access Context Manager 액세스 정책 조회 실패: The user is not authorized!)"
        short = install_guide._short(long_text, width=48)
        self.assertEqual(short.count("("), short.count(")"), f"Unbalanced parens in {short!r}")
        self.assertTrue(short.endswith("…)"), f"Expected balanced ellipsis closure, got {short!r}")

        masked = install_guide.mask("oauth=" + _fake_secret("1234567890ABCDEF"))
        self.assertIn("GOCSPX-****", masked)
        self.assertNotIn("1234567890ABCDEF", masked)

    def test_install_guide_preserves_runtime_unverified_items_on_exit_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "state")
            os.makedirs(state)
            rows = [
                ("meta", "product", "acp"),
                ("meta", "mode", "install"),
                ("arg", "--project"),
                ("arg", "demo-hub-proj"),
                ("ctx", "project", "demo-hub-proj"),
                ("unverified",
                 "VPC 서비스 제어 경계 소속 여부를 확인하지 못했습니다 (Access Context Manager 액세스 정책 조회 실패: The user is not authorized!)",
                 "gcloud access-context-manager perimeters list --policy=<ACCESS_POLICY_ID>"),
                ("unverified",
                 "결제 상태 미확인",
                 "gcloud billing projects describe demo-hub-proj"),
                ("step", "8/8 Schedule & readiness"),
            ]
            with open(os.path.join(state, "events.tsv"), "w", encoding="utf-8") as fh:
                for row in rows:
                    fh.write("\t".join(row) + "\n")
            with open(os.path.join(state, "run.log"), "w", encoding="utf-8"):
                pass

            path_ko, model_ko = install_guide.write_report(state, 0, "md", "ko", tmp)
            text_ko = _read(path_ko)
            box_ko = install_guide.render_box(model_ko, path_ko)

            self.assertEqual(model_ko["status"], "ok")
            self.assertEqual(model_ko["blockers"], [])
            self.assertEqual(len(model_ko["unverified"]), 1)
            self.assertIn("VPC 서비스 제어", model_ko["unverified"][0]["text"])
            self.assertIn("확인하지 못한 항목 (런타임 참고)", text_ko)
            self.assertIn("확인하지 못한 항목(런타임 참고)", box_ko)
            self.assertNotIn("결제 상태 미확인", text_ko)

            path_en, model_en = install_guide.write_report(state, 0, "md", "en", tmp)
            text_en = _read(path_en)
            box_en = install_guide.render_box(model_en, path_en, "en")
            self.assertIn("Unverified items (runtime notes)", text_en)
            self.assertIn("Unverified (runtime notes)", box_en)

    def test_install_sh_saves_google_oauth_mode_and_never_writes_client_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            oauth_path, raw_secret = _make_oauth_json(
                tmp, "client_web.json",
                [FAKE_CALLBACK_URL],
                secret_suffix="InstallSaveCheck8888",
            )
            # Run install.sh with a tiny stub repo copy that intercepts deploy.sh invocation so we can inspect
            # the exact deploy.<project>.env written by install.sh and args forwarded to deploy.sh.
            repo_stub = os.path.join(tmp, "repo")
            os.makedirs(os.path.join(repo_stub, "scripts", "lib"), exist_ok=True)
            for rel in ("scripts/install.sh", "scripts/lib/common.sh", "scripts/lib/guide.sh", "scripts/lib/install_guide.py"):
                dst = os.path.join(repo_stub, rel)
                with open(os.path.join(ROOT, rel), encoding="utf-8") as src, open(dst, "w", encoding="utf-8") as out:
                    out.write(src.read())
                if rel.endswith(".sh"):
                    os.chmod(dst, os.stat(dst).st_mode | stat.S_IEXEC)
            captured_args = os.path.join(tmp, "deploy_args.txt")
            _write_exec(os.path.join(repo_stub, "scripts/deploy.sh"), textwrap.dedent(f"""\
                #!/usr/bin/env bash
                printf '%s\\n' "$@" > "{captured_args}"
                exit 0
            """))
            bindir = os.path.join(tmp, "bin")
            os.makedirs(bindir, exist_ok=True)
            _write_exec(os.path.join(bindir, "gcloud"), textwrap.dedent("""\
                #!/usr/bin/env python3
                import sys
                args = sys.argv[1:]
                if args[:2] == ["config", "get-value"]:
                    print("installer@example.org" if (len(args) > 2 and args[2] == "account") else "demo-hub-proj")
                elif args[:2] == ["projects", "describe"]:
                    print("123456789012\\tACTIVE")
                elif args[:3] == ["run", "services", "list"]:
                    print("[]")
                sys.exit(0)
            """))
            env = dict(os.environ, PATH=bindir + os.pathsep + "/usr/bin:/bin",
                       INSTALL_GUIDE_REPORT_DIR=tmp, ACP_RETRY_SLEEP="0")
            env.pop("INSTALL_GUIDE_STATE", None)
            env.pop("INSTALL_GUIDE_OWNER_PID", None)
            res = subprocess.run(
                ["bash", os.path.join(repo_stub, "scripts/install.sh"),
                 "--project", "demo-hub-proj",
                 "--region", "asia-northeast3",
                 "--caps-api-url", "https://caps.example.org",
                 "--oauth-client-json", "client_web.json"],
                capture_output=True, text=True, env=env, cwd=tmp, check=False,
            )
            self.assertEqual(res.returncode, 0, f"install.sh failed:\n{res.stdout}\n{res.stderr}")
            env_file = os.path.join(repo_stub, "deploy.demo-hub-proj.env")
            self.assertTrue(os.path.exists(env_file), f"missing {env_file}")
            env_text = _read(env_file)
            self.assertIn('ACCESS_MODE="google_oauth"', env_text)
            self.assertIn(f'OAUTH_CLIENT_JSON="{oauth_path}"', env_text)
            self.assertNotIn(raw_secret, env_text)
            self.assertNotIn("GOCSPX-", env_text)
            self.assertNotIn(raw_secret, res.stdout + res.stderr)
            args_text = _read(captured_args)
            self.assertIn("--oauth-client-json", args_text)
            self.assertIn(oauth_path, args_text)


class ServiceDisabledPropagationRetryTest(unittest.TestCase):
    def test_common_run_retry_and_retry_quiet_retry_service_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            bindir = os.path.join(tmp, "bin")
            os.makedirs(bindir, exist_ok=True)
            fake_gcloud = textwrap.dedent("""\
                #!/usr/bin/env python3
                import os, sys
                counter = os.environ["COUNTER_FILE"]
                n = 0
                if os.path.exists(counter):
                    with open(counter, encoding="utf-8") as fh:
                        n = int(fh.read().strip() or "0")
                n += 1
                with open(counter, "w", encoding="utf-8") as fh:
                    fh.write(str(n))
                if n < 3:
                    sys.stderr.write("ERROR: (gcloud.run.services.describe) PERMISSION_DENIED: Service has not been used before or it is disabled. If you enabled this API recently, wait a few minutes for the action to propagate. reason: SERVICE_DISABLED\\n")
                    sys.exit(1)
                print("PROPAGATED_OK")
                sys.exit(0)
            """)
            _write_exec(os.path.join(bindir, "gcloud"), fake_gcloud)
            for fn_call in (
                "run gcloud run services describe foo",
                "retry gcloud run services describe foo",
                "retry_quiet gcloud run services describe foo",
            ):
                counter = os.path.join(tmp, "cnt_" + fn_call.split()[0])
                env = dict(os.environ, PATH=bindir + os.pathsep + "/usr/bin:/bin",
                           COUNTER_FILE=counter, ACP_RETRY_SLEEP="0", INSTALL_GUIDE_REPORT_DIR=tmp)
                env.pop("INSTALL_GUIDE_STATE", None)
                env.pop("INSTALL_GUIDE_OWNER_PID", None)
                script = textwrap.dedent(f"""\
                    set -euo pipefail
                    source "{ROOT}/scripts/lib/common.sh"
                    DRY_RUN=0
                    {fn_call}
                """)
                res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, cwd=tmp, check=False)
                self.assertEqual(res.returncode, 0, f"{fn_call} failed: {res.stdout}\n{res.stderr}")
                self.assertIn("PROPAGATED_OK", res.stdout)
                self.assertEqual(_read(counter).strip(), "3")

    def test_deploy_run_gcloud_helper_retries_service_disabled(self):
        deploy_src = _read(os.path.join(ROOT, "scripts/deploy.sh"))
        self.assertIn("is_service_disabled_error", deploy_src)
        self.assertIn("Cloud Run API 활성화 전파 지연(SERVICE_DISABLED)", deploy_src)


class TelemetryRoutedLocationAnd404Test(unittest.TestCase):
    def test_gcp_query_passes_location_and_suppresses_404_warning_when_quiet(self):
        class FakeApiCallError(Exception):
            def __init__(self, code, message, errors=None):
                super().__init__(message)
                self.code = code
                self.message = message
                self.errors = errors or [{"reason": "notFound"}]

        class FakeQueryJobConfig:
            def __init__(self, **kwargs):
                self.kwargs = kwargs

        fake_gexc = types.ModuleType("google.api_core.exceptions")
        fake_gexc.GoogleAPICallError = FakeApiCallError
        fake_api_core = types.ModuleType("google.api_core")
        fake_api_core.exceptions = fake_gexc
        fake_bq = types.ModuleType("google.cloud.bigquery")
        fake_bq.QueryJobConfig = FakeQueryJobConfig
        fake_cloud = types.ModuleType("google.cloud")
        fake_cloud.bigquery = fake_bq
        fake_google = types.ModuleType("google")
        fake_google.api_core = fake_api_core
        fake_google.cloud = fake_cloud

        captured = {}

        class FakeBqClient:
            def query(self, sql, **kwargs):
                captured["sql"] = sql
                captured["kwargs"] = kwargs
                raise FakeApiCallError(404, "Dataset demo-project:telemetry_routed was not found in location asia-northeast3")

        gcp = Gcp()
        patched_mods = {
            "google": fake_google,
            "google.api_core": fake_api_core,
            "google.api_core.exceptions": fake_gexc,
            "google.cloud": fake_cloud,
            "google.cloud.bigquery": fake_bq,
        }
        with mock.patch.dict(sys.modules, patched_mods), mock.patch.object(gcp, "bq_client", return_value=FakeBqClient()):
            with self.assertLogs("controlplane.gcp", level=logging.DEBUG) as logs_quiet:
                with self.assertRaises(GcpError) as cm:
                    gcp.query("SELECT 1", {}, quota_project="demo-project", module="schema",
                              max_bytes=10**9, location="asia-northeast3", quiet_not_found=True)
            self.assertEqual(cm.exception.kind, "not_found")
            self.assertEqual(captured["kwargs"].get("location"), "asia-northeast3")
            self.assertEqual([r for r in logs_quiet.records if r.levelno >= logging.WARNING], [])

            with self.assertLogs("controlplane.gcp", level=logging.WARNING) as logs_loud:
                with self.assertRaises(GcpError) as cm2:
                    gcp.query("SELECT 1", {}, quota_project="demo-project", module="schema",
                              max_bytes=10**9, location="asia-northeast3", quiet_not_found=False)
            self.assertEqual(cm2.exception.kind, "not_found")
            self.assertTrue(any(r.levelno == logging.WARNING for r in logs_loud.records))

    def test_schema_registry_tables_forwards_location_and_quiet_not_found(self):
        calls = []

        class FakeGcp:
            def query(self, sql, params=None, **kwargs):
                calls.append((sql, kwargs))
                raise GcpError("not_found", status=404, message="missing")

        reg = SchemaRegistry(FakeGcp())
        with self.assertRaises(GcpError):
            reg.tables("demo-project", "telemetry_routed", "demo-project", 10**9,
                       location="asia-northeast3", quiet_not_found=True)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][1].get("location"), "asia-northeast3")
        self.assertTrue(calls[0][1].get("quiet_not_found"))

    def test_discover_tables_skips_uncreated_telemetry_routed_on_live_blank_project(self):
        LiveGcp = type("Gcp", (), {})
        table_calls = []

        class FakeRegistry:
            _supports_query_opts = True

            def tables(self, project, dataset, quota_project, max_bytes, **kwargs):
                table_calls.append((project, dataset, kwargs))
                return {}

        class FakeApp:
            cache = TTLCache(64)
            environ = {"TELEMETRY_DATASET_LOCATION": "asia-northeast3"}

        class LiveCtx(support.FakeCtx):
            def __init__(self):
                super().__init__(settings=support.make_settings(
                    telemetry={"routing": {"dataset_location": "asia-northeast3"}}
                ))
                self.gcp = LiveGcp()
                self.app = FakeApp()
                self.registry = FakeRegistry()
                self.max_bytes = 10**9

            def rest(self, method, url, **kwargs):
                if url.endswith("/datasets"):
                    return {"datasets": [{"datasetReference": {"datasetId": "ge_analytics"}}]}
                if url.endswith("/datasets/telemetry_routed"):
                    raise GcpError("not_found", status=404, message="not found")
                return {}

        ctx = LiveCtx()
        res = telemetry._discover_tables(ctx, {}, {})
        self.assertIsNotNone(res)
        queried_datasets = [ds for _, ds, _ in table_calls]
        self.assertIn("ge_analytics", queried_datasets)
        self.assertNotIn("telemetry_routed", queried_datasets)

    def test_discover_tables_passes_location_and_quiet_not_found_for_telemetry_routed(self):
        table_calls = []

        class FakeRegistry:
            _supports_query_opts = True

            def tables(self, project, dataset, quota_project, max_bytes, **kwargs):
                table_calls.append((project, dataset, kwargs))
                if dataset == "telemetry_routed":
                    raise GcpError("not_found", status=404, message="not found")
                return {}

        ctx = support.FakeCtx(settings=support.make_settings(
            telemetry={"routing": {"dataset_location": "asia-northeast3"}}
        ))
        ctx.registry = FakeRegistry()
        ctx.max_bytes = 10**9

        telemetry._discover_tables(ctx, {}, {})
        by_ds = {ds: kw for _, ds, kw in table_calls}
        self.assertEqual(by_ds["telemetry_routed"], {"location": "asia-northeast3", "quiet_not_found": True})
        self.assertEqual(by_ds["ge_analytics"], {})


class LoginUiAndVersionContractsTest(unittest.TestCase):
    def test_login_js_and_ko_js_have_iap_switch_troubleshooting_and_admin_help(self):
        login_js = _read(os.path.join(ROOT, "src/web/assets/js/login.js"))
        ko_js = _read(os.path.join(ROOT, "src/web/assets/js/i18n/ko.js"))

        for marker in (
            "function switchAccountLink()",
            "function iapTroubleshootingHelp()",
            "function adminPasswordHelp()",
            "_gcp_iap",
            "clear_login_cookie",
            "Switch Google account",
            "ServiceNotAllowed",
            "application=995920231026",
            "Access to additional services without individual control",
            "ai-control-plane-admin-password",
            "Settings > Access control",
        ):
            self.assertIn(marker, login_js)

        for ko_marker in (
            '"Switch Google account": "다른 Google 계정으로 로그인"',
            "ai-control-plane-admin-password",
            "application=995920231026",
            "개별 제어가 없는 추가 서비스 액세스",
        ):
            self.assertIn(ko_marker, ko_js)

        # Ensure no banned strings or emojis slipped into login.js
        for banned in ("admin / admin", 'or "admin")', "defaultAdminPassword", "innerHTML"):
            self.assertNotIn(banned, login_js)
        self.assertIsNone(re.search(r"[\U0001F300-\U0001FAFF]", login_js))

    def test_version_bumped_to_2_8_1(self):
        ver_tuple = tuple(int(p) for p in controlplane.__version__.split(".")[:3])
        self.assertGreaterEqual(ver_tuple, (2, 8, 1))
        changelog = _read(os.path.join(ROOT, "CHANGELOG.md"))
        readme_ko = _read(os.path.join(ROOT, "README.md"))
        readme_en = _read(os.path.join(ROOT, "README.en.md"))
        self.assertIn("## 2.8.1", changelog)
        self.assertIn(f"release-v{controlplane.__version__}", readme_ko)
        self.assertIn(f"ai-control-plane:{controlplane.__version__}", readme_ko)
        self.assertIn(f"release-v{controlplane.__version__}", readme_en)
        self.assertIn(f"ai-control-plane:{controlplane.__version__}", readme_en)


if __name__ == "__main__":
    unittest.main()
