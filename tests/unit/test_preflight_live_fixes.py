"""Regressions found by running the pre-install checks and the installer against real Google Cloud projects (2026-12-18).

Each case pins a behaviour that was observed live (the evidence is referenced in docs/install-requirements.md,
"실환경 검증") or a supply-chain property of the installer that must not regress.
"""

import os
import re
import subprocess
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


class CapsAutoUpgradeSourceTest(unittest.TestCase):
    """The hub Caps API auto-upgrade builds one verified release: a tag plus the commit that tag must be."""

    def setUp(self):
        self.deploy = read("scripts/deploy.sh")
        start = self.deploy.index("maybe_upgrade_hub_caps_api() {")
        self.body = self.deploy[start:self.deploy.index("\nmaybe_upgrade_hub_caps_api ||", start)]

    def test_no_moving_branch_is_downloaded_anywhere(self):
        for text in (self.deploy, read("scripts/lib/common.sh"), read("scripts/install.sh")):
            self.assertNotIn("archive/refs/heads/", text)
        self.assertNotIn("refs/heads/main", self.body)
        self.assertNotRegex(self.body, r"clone', '--depth', '1', '\$\{caps_repo\}")

    def test_release_tag_and_commit_are_pinned_constants(self):
        tag = re.search(r'^readonly CAPS_UPGRADE_TAG="(v\d+\.\d+\.\d+)"$', self.deploy, re.M)
        commit = re.search(r'^readonly CAPS_UPGRADE_COMMIT="([0-9a-f]{40})"$', self.deploy, re.M)
        self.assertIsNotNone(tag)
        self.assertIsNotNone(commit)
        # No environment override: changing the pinned release is a reviewed change of this file.
        self.assertNotRegex(self.deploy, r"CAPS_UPGRADE_(TAG|COMMIT)=\"?\$\{")

    def test_archive_path_downloads_the_tag_and_verifies_the_commit(self):
        self.assertIn('"${caps_repo}/archive/refs/tags/${caps_tag}.tar.gz"', self.body)
        self.assertIn("git get-tar-commit-id", self.body)
        self.assertLess(self.body.index("git get-tar-commit-id"), self.body.index('tar -xzf "${caps_tmp}/caps.tar.gz"'))
        self.assertIn('[[ "$got_commit" != "$caps_commit" ]]', self.body)

    def test_git_build_clones_the_tag_and_fails_on_another_commit(self):
        self.assertIn("'--branch', '${caps_tag}', '${caps_repo}.git'", self.body)
        self.assertIn("rev-parse HEAD", self.body)
        self.assertIn("${caps_commit}", self.body)
        git_build = self.body[self.body.index("Git-source build (--no-source)"):]
        self.assertLess(git_build.index("rev-parse HEAD"), git_build.index("args: ['build', '-t', '${caps_img}', '.']"))

    def test_the_run_prints_which_release_it_takes(self):
        self.assertIn("tag ${caps_tag}, commit ${caps_commit}", self.body)
        self.assertIn("릴리스 태그 ${caps_tag}", self.body)
        self.assertIn("AUTO_UPGRADE_CAPS_API=false", self.body)

    def test_commit_check_script_accepts_only_the_pinned_commit(self):
        """The shell line the build step runs, executed here against a real local repository."""
        line = next(l for l in self.body.splitlines() if "rev-parse HEAD" in l)
        script = re.search(r"args: \['-c', '(.*)'\]$", line).group(1).replace("\\$\\$", "$")
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.org", GIT_COMMITTER_NAME="t",
                       GIT_COMMITTER_EMAIL="t@example.org", HOME=tmp)
            src = os.path.join(tmp, "src")
            subprocess.run(["git", "init", "-q", src], check=True, env=env)
            subprocess.run(["git", "-C", src, "commit", "-q", "--allow-empty", "-m", "x"], check=True, env=env)
            head = subprocess.run(["git", "-C", src, "rev-parse", "HEAD"], check=True, env=env, capture_output=True,
                                  text=True).stdout.strip()
            good = script.replace("${caps_tag}", "v9.9.9").replace("${caps_commit}", head)
            bad = script.replace("${caps_tag}", "v9.9.9").replace("${caps_commit}", "0" * 40)
            self.assertEqual(subprocess.run(["bash", "-c", good], cwd=tmp, env=env, capture_output=True).returncode, 0)
            res = subprocess.run(["bash", "-c", bad], cwd=tmp, env=env, capture_output=True, text=True)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("is not the pinned commit", res.stderr)


class HelpIsNotAnInstallTest(unittest.TestCase):
    def test_help_writes_no_install_report(self):
        for script in ("deploy.sh", "prepare.sh", "install.sh", "teardown.sh"):
            with tempfile.TemporaryDirectory() as tmp:
                env = dict(os.environ, INSTALL_GUIDE_REPORT_DIR=tmp, HOME=tmp)
                res = subprocess.run(["bash", os.path.join(ROOT, "scripts", script), "--help"], env=env, cwd=tmp,
                                     capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
                self.assertEqual(res.returncode, 0, (script, res.stderr[-500:]))
                self.assertNotIn("설치 결과", res.stdout + res.stderr, script)
                self.assertEqual([f for f in os.listdir(tmp) if f.startswith("install-report")], [], script)


if __name__ == "__main__":
    unittest.main()


# A gcloud that behaves like the real one on a project where run.googleapis.com was never enabled (observed live):
# `gcloud run regions list` asks "Would you like to enable and retry? (y/N)" on stderr and waits for an answer when
# prompts are on and stdin is a terminal; with prompts disabled (or stdin closed) it fails at once.
PROMPTING_GCLOUD = r'''#!/usr/bin/env python3
import os, sys
args = sys.argv[1:]
if args[:3] == ["run", "regions", "list"]:
    if os.environ.get("CLOUDSDK_CORE_DISABLE_PROMPTS") != "1" and sys.stdin.isatty():
        sys.stderr.write("API [run.googleapis.com] not enabled on project [p]. Would you like to enable and retry "
                         "(this will take a few minutes)? (y/N)?  ")
        sys.stderr.flush()
        sys.stdin.readline()          # the real command waits here
    sys.stderr.write("ERROR: (gcloud.run.regions.list) Cloud Run Admin API has not been used in project p before "
                     "or it is disabled.\n")
    sys.exit(1)
if args[:2] == ["config", "get-value"]:
    print("")
    sys.exit(0)
sys.exit(1)
'''


class TerminalPromptTest(unittest.TestCase):
    """Live regression (acp-pf-tty-4787, commit c20edca): in a terminal, on a project without Cloud Run, the region
    check waited forever on an invisible gcloud question. The fake-gcloud tests ran with stdin closed and could not
    see it, so these cases give the shell function a real pseudo-terminal."""

    def run_in_terminal(self, body, timeout=25):
        import pty
        with tempfile.TemporaryDirectory() as tmp:
            bindir = os.path.join(tmp, "bin")
            os.makedirs(bindir)
            path = os.path.join(bindir, "gcloud")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(PROMPTING_GCLOUD)
            os.chmod(path, 0o755)
            env = dict(os.environ, PATH=bindir + os.pathsep + os.environ.get("PATH", ""), INSTALL_GUIDE="0",
                       INSTALL_GUIDE_TEE="0", INSTALL_GUIDE_REPORT_DIR=tmp, HOME=tmp)
            env.pop("CLOUDSDK_CORE_DISABLE_PROMPTS", None)
            master, slave = pty.openpty()
            try:
                script = 'set -uo pipefail\nsource "%s/scripts/lib/common.sh"\n%s' % (ROOT, body)
                proc = subprocess.Popen(["bash", "-c", script], stdin=slave, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, env=env, text=True, start_new_session=True)
                try:
                    out, err = proc.communicate(timeout=timeout)
                except subprocess.TimeoutExpired:
                    import signal
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.communicate()
                    self.fail("the check was still waiting after %d s (an unanswered gcloud prompt)" % timeout)
                return proc.returncode, out, err
            finally:
                os.close(master)
                os.close(slave)

    def test_fake_gcloud_really_blocks_like_the_real_one(self):
        """Guards the test itself: without the fix's protections the stand-in gcloud does wait."""
        import pty
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "gcloud")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(PROMPTING_GCLOUD)
            os.chmod(path, 0o755)
            env = dict(os.environ)
            env.pop("CLOUDSDK_CORE_DISABLE_PROMPTS", None)
            master, slave = pty.openpty()
            try:
                proc = subprocess.Popen([path, "run", "regions", "list"], stdin=slave, stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL, env=env, start_new_session=True)
                with self.assertRaises(subprocess.TimeoutExpired):
                    proc.wait(timeout=3)
                proc.kill()
                proc.wait()
            finally:
                os.close(master)
                os.close(slave)

    def test_region_check_does_not_wait_on_the_enable_api_question(self):
        rc, out, err = self.run_in_terminal('preflight_region p asia-northeast3; echo "DONE rc=$?"')
        self.assertIn("DONE rc=0", out)          # a region this release knows: accepted without the live list

    def test_unknown_region_is_reported_unverified_without_waiting(self):
        rc, out, err = self.run_in_terminal('preflight_region p asia-northeast33; echo "DONE rc=$?"')
        self.assertIn("DONE rc=0", out)
        self.assertIn("확인 불가", out + err)

    def test_every_region_list_call_is_prompt_free(self):
        for rel in ("scripts/lib/common.sh", "scripts/deploy.sh", "scripts/prepare.sh", "scripts/teardown.sh"):
            for line in read(rel).splitlines():
                stripped = line.strip()
                if stripped.startswith("#") or "gcloud run regions list" not in stripped:
                    continue
                if re.search(r"(^|[\"$(\s])gcloud run regions list --project \"\$", stripped):   # an executed call
                    self.assertIn("CLOUDSDK_CORE_DISABLE_PROMPTS=1", stripped, rel)
                    self.assertIn("</dev/null", stripped, rel)


class CapsKeyReadinessTest(unittest.TestCase):
    """Live finding (acp-pf-sa-4787): the read-only check said nothing about a missing Caps API key and the install
    then stopped at the key step with an unclassified error."""

    @classmethod
    def setUpClass(cls):
        import sys
        sys.path.insert(0, os.path.join(ROOT, "scripts", "lib"))
        import install_guide
        cls.g = install_guide

    def classify(self, text):
        return next((gid for gid, rx in self.g.RULES if rx.search(text)), None)

    def test_install_errors_are_classified(self):
        self.assertEqual(self.classify("error: no Caps API key: ai-control-plane-caps-api-key holds none yet. Either "
                                       "pass --caps-api-project CAPS_PROJECT"), "caps_api_key_missing")
        self.assertEqual(self.classify("error: cannot read gcp-ai-usage-caps-api-bootstrap-key in caps-proj as "
                                       "a@example.org: PERMISSION_DENIED"), "caps_bootstrap_unreadable")

    def test_catalog_entries_have_owner_fix_and_verify(self):
        for gid in ("caps_api_key_missing", "caps_bootstrap_unreadable"):
            entry = self.g.CATALOG[gid]
            self.assertIn(entry["owner"], self.g.OWNERS)
            self.assertTrue(entry["actions"])
            self.assertTrue(entry["verify"])
        self.assertIn("--caps-api-project", "\n".join(self.g.CATALOG["caps_api_key_missing"]["actions"]))
        self.assertIn("roles/secretmanager.secretAccessor",
                      "\n".join(self.g.CATALOG["caps_bootstrap_unreadable"]["actions"]))

    def test_preflight_only_reports_both_as_blockers(self):
        deploy = read("scripts/deploy.sh")
        start = deploy.index('if [[ "$PREFLIGHT_ONLY" == "1" ]]; then\n  # Read-only check of Caps API key readiness')
        block = deploy[start:deploy.index("guide_preflight_exit", start)]
        self.assertIn("guide_block caps_bootstrap_unreadable", block)
        self.assertIn("guide_block caps_api_key_missing", block)
        self.assertEqual(block.count("preflight_stop "), 2)
        self.assertNotIn('warn "cannot read ${CAPS_BOOTSTRAP_SECRET}', block)


class RegionRecheckTest(unittest.TestCase):
    def test_region_is_rechecked_after_the_apis_are_enabled_and_before_the_bucket(self):
        deploy = read("scripts/deploy.sh")
        enable = deploy.index('enable_project_apis "$PROJECT_ID" "$NEED_IAP" "$NEED_SCHED" 0')
        recheck = deploy.index('confirm_region_after_enable "$PROJECT_ID" "$REGION"')
        bucket = deploy.index('gcloud storage buckets create "gs://${SETTINGS_BUCKET}"')
        self.assertLess(enable, recheck)
        self.assertLess(recheck, bucket)


class SecondRoundLiveFixesTest(unittest.TestCase):
    """Regressions from second-round live GCP runs (2026-12-18):
    1. nobill-acp-pf (PTY): `gcloud secrets describe` hung waiting for an invisible API-enable prompt.
    2. svc-acp-pf-after-verbatim: `inheritFromParent: true` + `allowedValues: [run.googleapis.com]` applied to a
       denylist (`deniedValues`) blocked every other API in the project.
    3. svc-acp-reinstall-after-partial: `bq mk` saying 'already exists' after a transient `bq show` error should reuse
       the dataset instead of dying with a resourceLocations hint.
    """

    def test_entry_scripts_disable_gcloud_prompts_globally(self):
        for rel in ("scripts/deploy.sh", "scripts/prepare.sh", "scripts/install.sh", "scripts/teardown.sh"):
            self.assertIn("export CLOUDSDK_CORE_DISABLE_PROMPTS=1", read(rel), rel)
        deploy = read("scripts/deploy.sh")
        start = deploy.index('if [[ "$PREFLIGHT_ONLY" == "1" ]]; then\n  # Read-only check of Caps API key readiness')
        block = deploy[start:deploy.index("guide_preflight_exit", start)]
        for line in block.splitlines():
            stripped = line.strip()
            if (stripped.startswith(("if ", "elif ")) and "gcloud secrets " in stripped
                    and ("describe " in stripped or "versions access " in stripped)):
                self.assertIn("</dev/null", stripped)

    def test_required_api_denied_leads_with_allow_all_and_warns_about_denylist(self):
        import sys
        sys.path.insert(0, os.path.join(ROOT, "scripts", "lib"))
        import install_guide
        actions = "\n".join(install_guide.CATALOG["required_api_denied"]["actions"])
        self.assertIn("allowAll: true", actions)
        self.assertIn("allowedValues:", actions)
        self.assertLess(actions.index("allowAll: true"), actions.index("allowedValues:"))
        self.assertIn("금지 목록 정책에 쓰면", actions)

    def test_dataset_mk_already_exists_is_reused(self):
        common = read("scripts/lib/common.sh")
        idx = common.index("could not create the BigQuery dataset")
        window = common[idx - 500:idx]
        self.assertIn('grep -qi "already exists"', window)
