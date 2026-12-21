"""v2.9.0: Caps API 1.8.0 deny capacity surfaced in the enforcement card."""

from __future__ import annotations

import os
import unittest

import controlplane
from controlplane.services import caps_governance

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


class CapacityViewTest(unittest.TestCase):
    def test_capacity_view_sanitizes_caps_payload(self):
        raw = {"per_resource_principal_limit": 2500, "min_capacity": 5000, "overflow_enabled": True,
               "overflow_tag_key": "123/gcp-ai-caps", "overflow_hosts": ["cloudresourcemanager.googleapis.com/organizations/123"],
               "shard_principals": 400, "sharded_attachments": {"cloudresourcemanager.googleapis.com/projects/p": 7},
               "known_ancestors": {"p": ["x"]}}
        view = caps_governance._capacity_view(raw)  # pylint: disable=protected-access
        self.assertEqual(view["min_capacity"], 5000)
        self.assertTrue(view["overflow_enabled"])
        self.assertEqual(view["sharded_attachments"], {"cloudresourcemanager.googleapis.com/projects/p": 7})
        self.assertNotIn("known_ancestors", view)

    def test_capacity_view_absent_for_older_caps_api(self):
        self.assertIsNone(caps_governance._capacity_view(None))  # pylint: disable=protected-access
        self.assertIsNone(caps_governance._capacity_view("x"))  # pylint: disable=protected-access


class Version290Test(unittest.TestCase):
    def test_version_and_texts(self):
        self.assertEqual(controlplane.__version__, "2.9.0")
        with open(os.path.join(ROOT, "CHANGELOG.md"), encoding="utf-8") as fh:
            self.assertIn("## 2.9.0", fh.read())
        with open(os.path.join(ROOT, "src/web/assets/js/pages/antigravity.js"), encoding="utf-8") as fh:
            js = fh.read()
        self.assertNotIn("An attachment point lists at most 2,500 people", js.split("G6_DENY_CAPACITY", 1)[1][:400])
        self.assertIn("capacityLabel(e.capacity)", js)
        with open(os.path.join(ROOT, "src/web/assets/js/i18n/ko.js"), encoding="utf-8") as fh:
            ko = fh.read()
        self.assertIn('"{n} people per project": "프로젝트당 {n}명"', ko)


if __name__ == "__main__":
    unittest.main()
