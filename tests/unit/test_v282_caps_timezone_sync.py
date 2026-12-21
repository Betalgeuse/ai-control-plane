"""v2.8.2 regression tests: Caps API timezone sync API, admin metadata masking, installer auto-alignment, and docs."""

from __future__ import annotations

import http.client
import http.server
import json
import os
import re
import stat
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

import support  # noqa: F401  (puts src/ on sys.path)

import controlplane
from controlplane import app as app_module
from controlplane.caps_client import CapsClient
from controlplane.services import caps_governance, governance

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
API_KEY = "gcpai_v282_test_key_not_a_secret"


class _StubCapsState:
    """Minimal configurable fake Caps API for v1.7.2+ and legacy (< 1.7.2) timezone sync scenarios."""

    def __init__(self, *, mode="v172", health_tz="UTC", usage_tz="UTC", version="1.7.2",
                 hub_project="hub-caps-proj", hub_region="asia-northeast3",
                 service_name="gcp-ai-usage-caps-api"):
        self.mode = mode  # "v172" | "legacy_ignore" | "legacy_400" | "legacy_empty_400"
        self.health_tz = health_tz
        self.usage_tz = usage_tz
        self.version = version
        self.hub_project = hub_project
        self.hub_region = hub_region
        self.service_name = service_name
        self.policy = {
            "object": "cap_policy",
            "cost_cap": 0.0,
            "token_cap": 0,
            "request_cap": 0,
            "currency": "USD",
            "period": "monthly",
            "window": "calendar",
            "reset_timezone": health_tz or usage_tz or "UTC",
            "enforcement_mode": "manual",
        }
        if mode == "v172" and health_tz:
            self.policy["workspace_timezone"] = health_tz
        self.calls = []
        self.writes = []


def _start_stub_caps(state: _StubCapsState):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):  # noqa: A002  pylint: disable=redefined-builtin
            return

        def _send(self, code, payload):
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Request-Id", "req_tz_%d" % (len(state.calls) + 1))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):  # noqa: N802
            path = self.path.split("?", 1)[0]
            state.calls.append(("GET", self.path))
            if self.headers.get("Authorization") != "Bearer " + API_KEY:
                self._send(401, {"error": {"code": "unauthorized", "message": "bad key"}})
                return
            if path == "/v1/health":
                payload = {
                    "status": "ok",
                    "service": "gcp-ai-usage-caps-api",
                    "version": state.version,
                    "hub_project": state.hub_project,
                    "hub_region": state.hub_region,
                    "service_name": state.service_name,
                    "managed_projects": ["demo-project"],
                }
                if state.mode == "v172" and state.health_tz:
                    payload["workspace_timezone"] = state.health_tz
                self._send(200, payload)
            elif path == "/v1/caps/policy":
                self._send(200, dict(state.policy))
            elif path == "/v1/usage/users":
                self._send(200, {
                    "object": "list",
                    "data": [],
                    "has_more": False,
                    "next_cursor": None,
                    "range": {"timezone": state.usage_tz},
                })
            else:
                self._send(404, {"error": {"code": "not_found", "message": path}})

        def do_PUT(self):  # noqa: N802
            path = self.path.split("?", 1)[0]
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
            state.calls.append(("PUT", self.path))
            state.writes.append((path, body))
            if self.headers.get("Authorization") != "Bearer " + API_KEY:
                self._send(401, {"error": {"code": "unauthorized", "message": "bad key"}})
                return
            if path == "/v1/caps/policy":
                if state.mode == "legacy_400" and "workspace_timezone" in body:
                    self._send(400, {"error": {"code": "bad_request", "message": "Unknown field: workspace_timezone"}})
                    return
                if state.mode == "legacy_empty_400":
                    # Simulates legacy Caps API stripping unknown workspace_timezone and rejecting empty patch
                    known = {k: v for k, v in body.items() if k != "workspace_timezone"}
                    if not known:
                        self._send(400, {"error": {"code": "bad_request", "message": "No policy fields to update."}})
                        return
                if state.mode == "legacy_ignore":
                    # Legacy < 1.7.2 updates reset_timezone only and ignores workspace_timezone
                    if "reset_timezone" in body:
                        state.policy["reset_timezone"] = body["reset_timezone"]
                    self._send(200, dict(state.policy))
                    return
                # v1.7.2+: accepts and persists workspace_timezone & reset_timezone
                if "workspace_timezone" in body:
                    state.policy["workspace_timezone"] = body["workspace_timezone"]
                    state.health_tz = body["workspace_timezone"]
                    state.usage_tz = body["workspace_timezone"]
                if "reset_timezone" in body:
                    state.policy["reset_timezone"] = body["reset_timezone"]
                self._send(200, dict(state.policy))
                return
            self._send(404, {"error": {"code": "not_found", "message": path}})

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, "http://127.0.0.1:%d" % server.server_address[1]


class _RoleVerifier:
    def __init__(self):
        self.email_by_token = {"tok-admin": "admin@example.com", "tok-viewer": "viewer@example.com"}

    def verify(self, token, audience):  # pylint: disable=unused-argument
        return self.email_by_token[token]


class CapsTimezoneSyncHttpTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        cfg = os.path.join(self.tmp.name, "config.yaml")
        with open(cfg, "w", encoding="utf-8") as fh:
            fh.write(
                "workspace:\n"
                "  project_id: demo-project\n"
                "  timezone: Asia/Seoul\n"
                "storage:\n"
                "  backend: memory\n"
                "security:\n"
                "  auth_mode: iap\n"
                "  iap_audience: /projects/1/global/backendServices/1\n"
                "  admins:\n"
                "    - admin@example.com\n"
            )
        self.app = app_module.App(environ={"CONFIG_PATH": cfg})
        self.app.verifier = _RoleVerifier()
        self.server = app_module.make_server(self.app, "127.0.0.1", 0)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.caps_servers = []

    def tearDown(self):
        for srv in self.caps_servers:
            srv.shutdown()
            srv.server_close()
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def attach_caps(self, state: _StubCapsState):
        srv, base = _start_stub_caps(state)
        self.caps_servers.append(srv)
        self.app.caps_client = CapsClient(base, API_KEY, environ={}, sleep=lambda _: None)
        self.app.cache.clear()
        return base

    def call(self, method, path, *, role="admin", body=None, csrf=None, cookie=None):
        token = "tok-admin" if role == "admin" else "tok-viewer"
        headers = {"X-Goog-IAP-JWT-Assertion": token}
        if cookie:
            headers["Cookie"] = cookie
        if csrf is not None:
            headers["X-CSRF-Token"] = csrf
        raw = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            raw = json.dumps(body).encode("utf-8")
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            conn.request(method, path, body=raw, headers=headers)
            resp = conn.getresponse()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, json.loads(resp.read() or b"{}")
        finally:
            conn.close()

    def csrf_for(self, role="admin"):
        status, headers, payload = self.call("GET", "/api/v1/bootstrap", role=role)
        self.assertEqual(status, 200)
        cookie = headers["set-cookie"].split(";")[0]
        return payload["data"]["session"]["csrfToken"], cookie

    def test_auth_csrf_validation_and_unconfigured_guards(self):
        # 1) Missing CSRF token -> 403 csrf_failed
        status, _, payload = self.call("POST", "/api/v1/system/caps-timezone", role="admin", body={})
        self.assertEqual((status, payload["error"]["code"]), (403, "csrf_failed"))

        # 2) Viewer with valid CSRF token -> 403 forbidden
        v_csrf, v_cookie = self.csrf_for("viewer")
        status, _, payload = self.call("POST", "/api/v1/system/caps-timezone", role="viewer", body={},
                                       csrf=v_csrf, cookie=v_cookie)
        self.assertEqual((status, payload["error"]["code"]), (403, "forbidden"))

        # 3) Admin when Caps API is unconfigured -> 503 caps_api_not_configured
        a_csrf, a_cookie = self.csrf_for("admin")
        status, _, payload = self.call("POST", "/api/v1/system/caps-timezone", role="admin", body={},
                                       csrf=a_csrf, cookie=a_cookie)
        self.assertEqual((status, payload["error"]["code"]), (503, "caps_api_not_configured"))

        # 4) Admin with invalid timezone -> 400 bad_request
        self.attach_caps(_StubCapsState(mode="v172", health_tz="UTC"))
        for bad in ("Mars/Olympus", "UTC; rm -rf /", "../Etc/UTC", 12345):
            status, _, payload = self.call("POST", "/api/v1/system/caps-timezone", role="admin",
                                           body={"timezone": bad}, csrf=a_csrf, cookie=a_cookie)
            self.assertEqual((status, payload["error"]["code"]), (400, "bad_request"), bad)

    def test_sync_succeeds_against_v172_caps_api_and_audits(self):
        state = _StubCapsState(mode="v172", health_tz="UTC", version="1.7.2",
                               hub_project="hub-caps-proj", hub_region="asia-northeast3",
                               service_name="gcp-ai-usage-caps-api")
        self.attach_caps(state)
        a_csrf, a_cookie = self.csrf_for("admin")

        audits = []
        with mock.patch.object(governance, "write_audit",
                               side_effect=lambda ctx, action, entry: audits.append((action, entry)) or True):
            status, _, payload = self.call("POST", "/api/v1/system/caps-timezone", role="admin",
                                           body={}, csrf=a_csrf, cookie=a_cookie)

        self.assertEqual(status, 200, payload)
        data = payload["data"]
        self.assertTrue(data["synced"])
        self.assertEqual(data["timezone"], "Asia/Seoul")
        self.assertEqual(state.writes, [("/v1/caps/policy", {
            "workspace_timezone": "Asia/Seoul",
            "reset_timezone": "Asia/Seoul",
        })])
        caps_api = data["capsApi"]
        self.assertEqual(caps_api["timezone"], "Asia/Seoul")
        self.assertEqual(caps_api["workspaceTimezone"], "Asia/Seoul")
        self.assertFalse(caps_api["timezoneMismatch"])
        self.assertEqual(caps_api["hubProject"], "hub-caps-proj")
        self.assertEqual(caps_api["hubRegion"], "asia-northeast3")
        self.assertEqual(caps_api["serviceName"], "gcp-ai-usage-caps-api")
        self.assertEqual(self.app.caps_client.caps_timezone, "Asia/Seoul")
        self.assertEqual(self.app.caps_client.caps_timezone_hint, "Asia/Seoul")
        self.assertTrue(any(act == "caps_timezone.synced" and ent.get("timezone") == "Asia/Seoul"
                            for act, ent in audits), audits)

    def test_legacy_caps_api_ignore_returns_fallback_command_and_recheck_detects_cli_update(self):
        state = _StubCapsState(mode="legacy_ignore", health_tz=None, usage_tz="UTC", version="1.7.1",
                               hub_project="hub-caps-proj", hub_region="asia-northeast3",
                               service_name="gcp-ai-usage-caps-api")
        self.attach_caps(state)
        a_csrf, a_cookie = self.csrf_for("admin")

        status, _, payload = self.call("POST", "/api/v1/system/caps-timezone", role="admin",
                                       body={}, csrf=a_csrf, cookie=a_cookie)
        self.assertEqual(status, 200, payload)
        data = payload["data"]
        self.assertFalse(data["synced"])
        self.assertEqual(data["reason"], "caps_api_env_required")
        self.assertEqual(data["targetTimezone"], "Asia/Seoul")
        self.assertEqual(data["currentTimezone"], "UTC")
        self.assertEqual(
            data["command"],
            "gcloud run services update gcp-ai-usage-caps-api --project hub-caps-proj --region asia-northeast3 "
            "--update-env-vars=WORKSPACE_TIMEZONE=Asia/Seoul && "
            "gcloud run jobs update gcp-ai-usage-caps-api-enforcer --project hub-caps-proj --region asia-northeast3 "
            "--update-env-vars=WORKSPACE_TIMEZONE=Asia/Seoul",
        )
        self.assertEqual(data["capsApi"]["timezone"], "UTC")
        self.assertTrue(data["capsApi"]["timezoneMismatch"])
        # Defect #2 regression: legacy (< 1.7.2) PUT must NOT send reset_timezone, leaving policy["reset_timezone"]
        # intact so a cold/restarted ACP instance still detects the UTC vs Asia/Seoul mismatch.
        self.assertEqual(state.writes, [("/v1/caps/policy", {"workspace_timezone": "Asia/Seoul"})])
        self.assertEqual(state.policy["reset_timezone"], "UTC")

        # Simulate a cold/restarted ACP instance (fresh CapsClient with no cached timezone + empty app cache)
        cold_client = CapsClient(self.app.caps_client.base_url, API_KEY, environ={}, sleep=lambda _: None)
        self.app.caps_client = cold_client
        self.app.cache.clear()
        cold_status, _, cold_payload = self.call("GET", "/api/v1/health", role="admin")
        self.assertEqual(cold_status, 200)
        self.assertEqual(cold_payload["data"]["capsApi"]["timezone"], "UTC")
        self.assertTrue(cold_payload["data"]["capsApi"]["timezoneMismatch"])

        # Re-check BEFORE running CLI command must still report mismatch
        with mock.patch("controlplane.services.system.run_health", wraps=app_module.system.run_health):
            h_status, _, h_payload = self.call("GET", "/api/v1/health?refresh=1", role="admin")
        self.assertEqual(h_status, 200)
        self.assertEqual(h_payload["data"]["capsApi"]["timezone"], "UTC")
        self.assertTrue(h_payload["data"]["capsApi"]["timezoneMismatch"])

        # Now simulate operator running the gcloud command (Caps API live usage timezone changes to Asia/Seoul)
        state.usage_tz = "Asia/Seoul"
        h_status2, _, h_payload2 = self.call("GET", "/api/v1/health?refresh=1", role="admin")
        self.assertEqual(h_status2, 200)
        self.assertEqual(h_payload2["data"]["capsApi"]["timezone"], "Asia/Seoul")
        self.assertFalse(h_payload2["data"]["capsApi"]["timezoneMismatch"])

    def test_legacy_caps_api_400_unknown_field_returns_fallback_command(self):
        for mode in ("legacy_400", "legacy_empty_400"):
            state = _StubCapsState(mode=mode, health_tz=None, usage_tz="UTC", version="1.5.0",
                                   hub_project="hub-caps-proj", hub_region="us-central1",
                                   service_name="gcp-ai-usage-caps-api")
            self.attach_caps(state)
            a_csrf, a_cookie = self.csrf_for("admin")

            status, _, payload = self.call("POST", "/api/v1/system/caps-timezone", role="admin",
                                           body={}, csrf=a_csrf, cookie=a_cookie)
            self.assertEqual(status, 200, (mode, payload))
            data = payload["data"]
            self.assertFalse(data["synced"], mode)
            self.assertEqual(data["reason"], "caps_api_env_required", mode)
            self.assertEqual(state.policy["reset_timezone"], "UTC", mode)
            self.assertIn("--project hub-caps-proj --region us-central1", data["command"])
            self.assertIn("--update-env-vars=WORKSPACE_TIMEZONE=Asia/Seoul", data["command"])

    def test_fallback_command_rejects_shell_injection_in_health_identifiers(self):
        state = _StubCapsState(
            mode="legacy_ignore",
            health_tz=None,
            usage_tz="UTC",
            version="1.7.1",
            hub_project="evil;rm -rf /",
            hub_region="$(whoami)",
            service_name="caps`id`",
        )
        self.attach_caps(state)
        a_csrf, a_cookie = self.csrf_for("admin")

        status, _, payload = self.call("POST", "/api/v1/system/caps-timezone", role="admin",
                                       body={}, csrf=a_csrf, cookie=a_cookie)
        self.assertEqual(status, 200, payload)
        cmd = payload["data"]["command"]
        for bad in ("evil", "rm -rf", "$(whoami)", "`id`", ";"):
            self.assertNotIn(bad, cmd)
        self.assertIn("gcloud run services update gcp-ai-usage-caps-api --project <CAPS_PROJECT_ID> --region <CAPS_REGION>", cmd)

    def test_health_and_bootstrap_admin_metadata_isolated_from_viewers_across_cache_order(self):
        state = _StubCapsState(mode="v172", health_tz="UTC", version="1.7.2",
                               hub_project="hub-secret-proj", hub_region="asia-northeast3",
                               service_name="gcp-ai-usage-caps-api")
        self.attach_caps(state)

        # Order A: Admin warms /api/v1/health cache first -> Viewer reads cached response
        st_a, _, p_a = self.call("GET", "/api/v1/health", role="admin")
        self.assertEqual(st_a, 200)
        self.assertEqual(set(p_a["data"]["capsApi"]), {
            "configured", "reachable", "version", "timezone", "timezoneMismatch",
            "workspaceTimezone", "hubProject", "hubRegion", "serviceName",
        })
        self.assertEqual(p_a["data"]["capsApi"]["hubProject"], "hub-secret-proj")
        self.assertEqual(p_a["data"]["capsApi"]["workspaceTimezone"], "Asia/Seoul")

        st_v, _, p_v = self.call("GET", "/api/v1/health", role="viewer")
        self.assertEqual(st_v, 200)
        self.assertEqual(set(p_v["data"]["capsApi"]), {
            "configured", "reachable", "version", "timezone", "timezoneMismatch",
        })
        self.assertNotIn("hubProject", p_v["data"]["capsApi"])

        # Order B: Viewer warms /api/v1/health cache first -> Admin still gets full metadata
        self.app.cache.clear()
        st_v2, _, p_v2 = self.call("GET", "/api/v1/health", role="viewer")
        self.assertEqual(st_v2, 200)
        self.assertEqual(set(p_v2["data"]["capsApi"]), {
            "configured", "reachable", "version", "timezone", "timezoneMismatch",
        })

        st_a2, _, p_a2 = self.call("GET", "/api/v1/health", role="admin")
        self.assertEqual(st_a2, 200)
        self.assertEqual(p_a2["data"]["capsApi"]["hubProject"], "hub-secret-proj")
        self.assertEqual(p_a2["data"]["capsApi"]["hubRegion"], "asia-northeast3")
        self.assertEqual(p_a2["data"]["capsApi"]["serviceName"], "gcp-ai-usage-caps-api")
        self.assertEqual(p_a2["data"]["capsApi"]["workspaceTimezone"], "Asia/Seoul")

        # Bootstrap follows the exact same admin vs viewer split
        _, _, b_a = self.call("GET", "/api/v1/bootstrap", role="admin")
        _, _, b_v = self.call("GET", "/api/v1/bootstrap", role="viewer")
        self.assertEqual(b_a["data"]["capsApi"]["hubProject"], "hub-secret-proj")
        self.assertEqual(set(b_v["data"]["capsApi"]), {
            "configured", "reachable", "version", "timezone", "timezoneMismatch",
        })

    def test_direct_caps_timezone_command_region_fallback_from_base_url(self):
        cmd = caps_governance._caps_timezone_command(  # pylint: disable=protected-access
            "gcp-ai-usage-caps-api",
            "demo-hub",
            None,
            "Asia/Seoul",
            base_url="https://gcp-ai-usage-caps-api-12345.asia-northeast3.run.app",
        )
        self.assertIn("--project demo-hub --region asia-northeast3 --update-env-vars=WORKSPACE_TIMEZONE=Asia/Seoul", cmd)


class DeployCapsTimezoneAlignTest(unittest.TestCase):
    """Tests maybe_align_hub_caps_timezone() extracted from scripts/deploy.sh with mocked gcloud."""

    @staticmethod
    def _extract_fn():
        with open(os.path.join(ROOT, "scripts", "deploy.sh"), encoding="utf-8") as fh:
            text = fh.read()
        m = re.search(r"^(maybe_align_hub_caps_timezone\(\) \{\n.*?\n\})$", text, re.MULTILINE | re.DOTALL)
        assert m is not None, "maybe_align_hub_caps_timezone() not found in scripts/deploy.sh"
        return m.group(1)

    def _run_align(self, *, env_vars, fake_gcloud_script):
        fn_body = self._extract_fn()
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "gcloud.log")
            gcloud_path = os.path.join(tmp, "gcloud")
            with open(gcloud_path, "w", encoding="utf-8") as fh:
                fh.write("#!/usr/bin/env bash\n")
                fh.write(f'printf "%s\\n" "$*" >> "{log_path}"\n')
                fh.write(fake_gcloud_script + "\n")
            os.chmod(gcloud_path, stat.S_IRWXU)

            harness = os.path.join(tmp, "run.sh")
            common_sh = os.path.join(ROOT, "scripts", "lib", "common.sh")
            with open(harness, "w", encoding="utf-8") as fh:
                fh.write("#!/usr/bin/env bash\nset -euo pipefail\n")
                fh.write(f'source "{common_sh}"\n')
                fh.write('info() { printf "INFO: %s\\n" "$*"; }\n')
                fh.write('warn() { printf "WARN: %s\\n" "$*" >&2; }\n')
                fh.write('guide_auto() { :; }\n')
                fh.write('_retry_sleep_common() { :; }\n')
                fh.write(fn_body + "\n")
                fh.write("maybe_align_hub_caps_timezone\n")
            os.chmod(harness, stat.S_IRWXU)

            run_env = os.environ.copy()
            run_env["PATH"] = tmp + ":" + run_env.get("PATH", "")
            defaults = {
                "DRY_RUN": "0",
                "CAPS_UPGRADED_THIS_RUN": "0",
                "PROJECT_ID": "hub-proj",
                "REGION": "asia-northeast3",
                "CAPS_API_PROJECT": "hub-proj",
                "CAPS_API_SERVICE": "gcp-ai-usage-caps-api",
                "CAPS_API_BASE_URL": "https://gcp-ai-usage-caps-api-12345.asia-northeast3.run.app",
                "WORKSPACE_TIMEZONE": "Asia/Seoul",
                "CAPS_HEALTH_TIMEZONE": "",
            }
            defaults.update(env_vars)
            run_env.update(defaults)
            res = subprocess.run(["bash", harness], env=run_env, capture_output=True, text=True, check=False)
            if os.path.exists(log_path):
                with open(log_path, encoding="utf-8") as fh:
                    calls = fh.read().splitlines()
            else:
                calls = []
            return res, calls

    def test_same_project_unset_env_updates_service_and_enforcer_job(self):
        fake = r'''
if [[ "$1 $2 $3" == "run services describe" ]]; then
  echo '{"metadata":{"name":"gcp-ai-usage-caps-api"},"spec":{"template":{"spec":{"containers":[{"env":[{"name":"PROJECT_ID","value":"hub-proj"}]}]}}}}'
  exit 0
fi
if [[ "$1 $2 $3" == "run jobs describe" ]]; then
  echo '{"metadata":{"name":"gcp-ai-usage-caps-api-enforcer"}}'
  exit 0
fi
exit 0
'''
        res, calls = self._run_align(env_vars={}, fake_gcloud_script=fake)
        self.assertEqual(res.returncode, 0, msg=(res.stdout, res.stderr))
        self.assertIn(
            "run services update gcp-ai-usage-caps-api --project hub-proj --region asia-northeast3 "
            "--update-env-vars=WORKSPACE_TIMEZONE=Asia/Seoul --quiet",
            calls,
        )
        self.assertIn(
            "run jobs update gcp-ai-usage-caps-api-enforcer --project hub-proj --region asia-northeast3 "
            "--update-env-vars=WORKSPACE_TIMEZONE=Asia/Seoul --quiet",
            calls,
        )

    def test_same_project_mismatched_utc_updates_service_and_enforcer_job(self):
        fake = r'''
if [[ "$1 $2 $3" == "run services describe" ]]; then
  echo '{"metadata":{"name":"gcp-ai-usage-caps-api"},"spec":{"template":{"spec":{"containers":[{"env":[{"name":"WORKSPACE_TIMEZONE","value":"UTC"}]}]}}}}'
  exit 0
fi
if [[ "$1 $2 $3" == "run jobs describe" ]]; then
  exit 0
fi
exit 0
'''
        res, calls = self._run_align(env_vars={}, fake_gcloud_script=fake)
        self.assertEqual(res.returncode, 0, msg=(res.stdout, res.stderr))
        self.assertTrue(any(c.startswith("run services update gcp-ai-usage-caps-api ") for c in calls), calls)
        self.assertTrue(any(c.startswith("run jobs update gcp-ai-usage-caps-api-enforcer ") for c in calls), calls)
        self.assertIn("UTC -> Asia/Seoul", res.stdout)

    def test_same_project_already_aligned_skips_update(self):
        fake = r'''
if [[ "$1 $2 $3" == "run services describe" ]]; then
  echo '{"metadata":{"name":"gcp-ai-usage-caps-api"},"spec":{"template":{"spec":{"containers":[{"env":[{"name":"WORKSPACE_TIMEZONE","value":"Asia/Seoul"}]}]}}}}'
  exit 0
fi
exit 0
'''
        res, calls = self._run_align(env_vars={}, fake_gcloud_script=fake)
        self.assertEqual(res.returncode, 0, msg=(res.stdout, res.stderr))
        self.assertFalse(any(" update " in c for c in calls), calls)
        self.assertIn("already aligned (Asia/Seoul)", res.stdout)

    def test_same_project_permission_error_warns_best_effort_without_failing(self):
        fake = r'''
if [[ "$1 $2 $3" == "run services describe" ]]; then
  echo '{"metadata":{"name":"gcp-ai-usage-caps-api"},"spec":{"template":{"spec":{"containers":[{"env":[{"name":"WORKSPACE_TIMEZONE","value":"UTC"}]}]}}}}'
  exit 0
fi
if [[ "$1 $2 $3" == "run services update" ]]; then
  echo "PERMISSION_DENIED" >&2
  exit 1
fi
exit 0
'''
        res, calls = self._run_align(env_vars={}, fake_gcloud_script=fake)
        self.assertEqual(res.returncode, 0, msg=(res.stdout, res.stderr))
        self.assertIn("could not update WORKSPACE_TIMEZONE", res.stderr)
        self.assertIn("gcloud run services update gcp-ai-usage-caps-api --project hub-proj", res.stderr)
        # Finding #3 regression: run() fails fast on PERMISSION_DENIED (1 attempt, never 6x retry stall).
        svc_updates = [c for c in calls if c.startswith("run services update")]
        self.assertEqual(len(svc_updates), 1, calls)
        self.assertFalse(any(c.startswith("run jobs update") for c in calls), calls)

    def test_same_project_service_disabled_retries_via_run_and_succeeds(self):
        fake = r'''
COUNT_FILE="$(dirname "$0")/sd_count"
if [[ "$1 $2 $3" == "run services describe" ]]; then
  echo '{"metadata":{"name":"gcp-ai-usage-caps-api"},"spec":{"template":{"spec":{"containers":[{"env":[{"name":"WORKSPACE_TIMEZONE","value":"UTC"}]}]}}}}'
  exit 0
fi
if [[ "$1 $2 $3" == "run services update" ]]; then
  n=0
  [[ -f "$COUNT_FILE" ]] && n="$(cat "$COUNT_FILE")"
  n=$((n + 1))
  printf '%s' "$n" >"$COUNT_FILE"
  if [[ "$n" -eq 1 ]]; then
    echo "ERROR: SERVICE_DISABLED: Cloud Run Admin API has not been used in project hub-proj before or it is disabled." >&2
    exit 1
  fi
  exit 0
fi
exit 1
'''
        res, calls = self._run_align(env_vars={}, fake_gcloud_script=fake)
        self.assertEqual(res.returncode, 0, msg=(res.stdout, res.stderr))
        svc_updates = [c for c in calls if c.startswith("run services update")]
        self.assertEqual(len(svc_updates), 2, calls)
        self.assertIn("WORKSPACE_TIMEZONE updated to Asia/Seoul", res.stdout)

    def test_cross_project_mismatch_prints_warning_and_exact_command(self):
        res, calls = self._run_align(
            env_vars={
                "CAPS_API_PROJECT": "remote-caps-proj",
                "CAPS_HEALTH_TIMEZONE": "UTC",
                "WORKSPACE_TIMEZONE": "Asia/Seoul",
            },
            fake_gcloud_script="exit 0",
        )
        self.assertEqual(res.returncode, 0)
        self.assertEqual(calls, [])
        self.assertIn("[주의]", res.stderr)
        self.assertIn("UTC", res.stderr)
        self.assertIn("Asia/Seoul", res.stderr)
        self.assertIn(
            "gcloud run services update gcp-ai-usage-caps-api --project remote-caps-proj --region asia-northeast3 "
            "--update-env-vars=WORKSPACE_TIMEZONE=Asia/Seoul && "
            "gcloud run jobs update gcp-ai-usage-caps-api-enforcer --project remote-caps-proj --region asia-northeast3 "
            "--update-env-vars=WORKSPACE_TIMEZONE=Asia/Seoul",
            res.stderr,
        )

    def test_dry_run_skips_all_alignment_calls(self):
        res, calls = self._run_align(env_vars={"DRY_RUN": "1"}, fake_gcloud_script="exit 0")
        self.assertEqual(res.returncode, 0)
        self.assertEqual(calls, [])

    def test_deploy_sh_bash_syntax_and_bash32_compatibility(self):
        deploy_path = os.path.join(ROOT, "scripts", "deploy.sh")
        res = subprocess.run(["bash", "-n", deploy_path], capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr)
        fn_body = self._extract_fn()
        self.assertIn("run gcloud run services update", fn_body)
        self.assertIn("run gcloud run jobs update", fn_body)
        self.assertNotIn("retry gcloud run", fn_body)
        for bash4_only in ("declare -A", "mapfile", "readarray", "${WORKSPACE_TIMEZONE,,}", "${WORKSPACE_TIMEZONE^^}", "|&"):
            self.assertNotIn(bash4_only, fn_body)


class Version282ConsistencyTest(unittest.TestCase):
    def test_version_bumped_to_2_8_2_and_docs_aligned(self):
        v = controlplane.__version__
        self.assertGreaterEqual(tuple(int(x) for x in v.split(".")), (2, 8, 2))
        for rel, needle in (
            ("CHANGELOG.md", "## 2.8.2"),
            ("README.md", "release-v%s" % v),
            ("README.md", "ai-control-plane:%s" % v),
            ("README.md", "/api/v1/system/caps-timezone"),
            ("README.en.md", "release-v%s" % v),
            ("README.en.md", "ai-control-plane:%s" % v),
            ("README.en.md", "/api/v1/system/caps-timezone"),
            ("TUTORIAL.md", "WORKSPACE_TIMEZONE"),
            ("docs/install-requirements.md", "maybe_align_hub_caps_timezone"),
            ("deploy.env.example", "same-project Caps API auto-aligned"),
            ("terraform/variables.tf", "ai-control-plane:%s" % v),
            ("terraform/terraform.tfvars.example", "ai-control-plane:%s" % v),
        ):
            with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn(needle, text, f"Missing {needle!r} in {rel}")


if __name__ == "__main__":
    unittest.main()
