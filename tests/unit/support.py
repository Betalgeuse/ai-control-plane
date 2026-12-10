"""Shared helpers for the unit tests (standard library only).

Importing this module puts src/ on sys.path so that `controlplane` can be imported.
"""

from __future__ import annotations

import copy
import os
import sys

SRC = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "src"))
if SRC not in sys.path:
    sys.path.insert(0, SRC)

# Script tests run scripts/deploy.sh from this checkout. With the default BUILD_SOURCE=auto, every run that builds an
# image would ask GitHub (git ls-remote) whether the checkout is public; the uploaded source keeps them offline and
# deterministic. The Git source has its own tests (test_scripts.BuildSourceTest, with a fake git).
os.environ.setdefault("BUILD_SOURCE", "upload")
# Every installer run ends with an install report (install-report-*.md in the starting directory); script tests write
# theirs to a temporary directory instead of the checkout.
if not os.environ.get("INSTALL_GUIDE_REPORT_DIR"):
    import atexit
    import shutil
    import tempfile
    os.environ["INSTALL_GUIDE_REPORT_DIR"] = tempfile.mkdtemp(prefix="acp-test-reports-")
    atexit.register(shutil.rmtree, os.environ["INSTALL_GUIDE_REPORT_DIR"], True)

from controlplane import config  # noqa: E402  pylint: disable=wrong-import-position
from controlplane.cache import TTLCache  # noqa: E402  pylint: disable=wrong-import-position
from controlplane.security import Identity  # noqa: E402  pylint: disable=wrong-import-position
from controlplane.services import caps_governance as _caps_governance  # noqa: E402  pylint: disable=wrong-import-position

# Automatic-mode enforcement runs start in the background in production; tests observe them synchronously
# (test_caps_qa_fixes.AsyncAutoEnforcementTest covers the background path).
_caps_governance.ASYNC_AUTO_ENFORCEMENT = False

PROJECT = "demo-project"
ACCESS_ROLE = "roles/discoveryengine.agentspaceUser"
CAP_MARKER = "projects/%s/roles/CustomAntigravityCapBlocked" % PROJECT
ADMIN_MARKER = "projects/%s/roles/CustomAntigravityAdminBlocked" % PROJECT
LEGACY_MARKER = "projects/%s/roles/CustomAntigravityRestrictedUser" % PROJECT


# Fixed period caps (cap_model "period"); credit caps have their own tests (test_credit_caps*.py).
TEST_CAP_POLICY = {"cap_model": "period", "period": "daily", "token_cap": 500000, "request_cap": 1000,
                   "reset_timezone": "UTC"}


def make_settings(**sections):
    """Effective settings for a configured demo workspace, with optional section overrides.

    The governance section starts from TEST_CAP_POLICY (daily caps of 500k tokens and 1000 requests) so the
    cap tests do not depend on the shipped defaults, which leave caps off until an administrator sets one."""
    settings = copy.deepcopy(config.DEFAULTS)
    settings["workspace"]["project_id"] = PROJECT
    settings["workspace"]["timezone"] = "UTC"
    settings["governance"]["antigravity"].update(TEST_CAP_POLICY)
    for section, values in sections.items():
        if section == "governance":
            settings["governance"]["antigravity"].update(values)
        else:
            settings[section].update(values)
    return config.finalize(settings)


class FakeApp:
    def __init__(self):
        self.cache = TTLCache(64)
        self.settings = None
        self.invalidations = 0

    def invalidate_governance(self):
        self.invalidations += 1

    def on_settings_changed(self):
        self.cache.clear()


class FakeCtx:
    """Minimal stand-in for services.base.Ctx: no network, synchronous task execution."""

    def __init__(self, settings=None, body=None, params=None, role="admin"):
        self.app = FakeApp()
        self.settings = settings or make_settings()
        self.body = body or {}
        self.params = params or {}
        self.version = 1
        self.range = None
        self.identity = Identity("admin@example.com", role, "iap", "iap:admin@example.com")
        self.warnings = []
        self.sources = set()

    @property
    def ws(self):
        return self.settings["workspace"]

    @property
    def project(self):
        return self.ws["project_id"]

    @property
    def selected_project(self):
        raw = (self.params.get("project") or "all").strip().lower()
        return raw if (raw and raw != "all" and config.valid_project(raw)) else "all"

    @property
    def all_projects(self):
        out = [self.project]
        for p in self.ws.get("projects") or []:
            if p and p not in out:
                out.append(p)
        return out

    @property
    def projects(self):
        all_p = self.all_projects
        sel = self.selected_project
        if sel != "all" and sel in all_p:
            return [sel]
        return all_p

    @property
    def active_project(self):
        sel = self.selected_project
        return sel if (sel != "all" and sel in self.all_projects) else self.project

    @property
    def project_details(self):
        return [{"id": p, "name": p, "displayName": p, "parent": None, "sameOrg": None,
                 "source": "hub" if p == self.project else "pinned"} for p in self.all_projects]

    @property
    def quota_project(self):
        return self.project

    @property
    def tz_name(self):
        return self.ws.get("timezone") or "UTC"

    @property
    def audit_dataset(self):
        return self.ws["audit_dataset"]

    @property
    def excluded_patterns(self):
        return list(self.settings["model_catalog"]["excluded_sku_patterns"])

    def child(self, rng=None):
        c = FakeCtx(settings=self.settings, body=dict(self.body), params=dict(self.params), role=self.identity.role)
        c.app = self.app
        c.version = self.version
        c.identity = self.identity
        c.range = rng if rng is not None else self.range
        return c

    def absorb(self, other):
        for w in other.warnings:
            self.warn(w["source"], w["code"], w["message"])
        self.sources |= other.sources

    def warn(self, source, code, message):
        self.warnings.append({"source": source, "code": code, "message": message})

    def warn_error(self, source, err, what):
        self.warnings.append({"source": source, "code": getattr(err, "kind", "error"), "message": what})

    def add_source(self, label):
        self.sources.add(label)

    def run(self, tasks):
        results = {}
        for name, fn in tasks.items():
            try:
                results[name] = (True, fn())
            except Exception as err:  # pylint: disable=broad-except
                results[name] = (False, err)
        return results

    run_composite = run

    def memo(self, name, key, fn, ttl=None):  # pylint: disable=unused-argument
        return fn(self)

    def audit_dataset_ready(self):
        return False

    def audit_source(self, logical, optional=False):  # pylint: disable=unused-argument
        return None

    def billing_source(self, warn_unconfigured=False):  # pylint: disable=unused-argument
        return None

    def rest(self, method, url, **kwargs):  # pragma: no cover - tests patch the callers
        raise AssertionError("unexpected REST call %s %s" % (method, url))

    def query(self, sql, params, module, **kwargs):  # pragma: no cover - tests patch the callers
        raise AssertionError("unexpected query for module %s" % module)
