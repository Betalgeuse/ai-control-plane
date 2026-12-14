"""period = wtu_cycle (caps reset with the Gemini Enterprise weekly quota): settings validation, the Caps policy body and
the local weekly approximation used for predictions."""

import unittest

import support  # noqa: F401  (sys.path)

from controlplane import config, timeutil
from controlplane.services import caps_governance


class WtuCyclePolicyTests(unittest.TestCase):
    def test_settings_validators_accept_wtu_fields(self):
        v = config.VALIDATORS
        self.assertEqual(v["governance.antigravity.period"]("wtu_cycle"), "wtu_cycle")
        self.assertEqual(v["governance.antigravity.wtu_edition"]("plus"), "plus")
        self.assertEqual(v["governance.antigravity.wtu_anchor_project"](""), "")
        self.assertEqual(v["governance.antigravity.wtu_anchor_project"]("My-Project-1"), "my-project-1")
        with self.assertRaises(config.Invalid):
            v["governance.antigravity.wtu_edition"]("ultra")
        with self.assertRaises(config.Invalid):
            v["governance.antigravity.wtu_anchor_project"]("bad project")

    def test_policy_body_carries_wtu_fields(self):
        ag = {"period": "wtu_cycle", "window": "rolling", "wtu_edition": "plus", "wtu_anchor_project": "proj-a1",
              "cost_cap": 15}
        body = caps_governance.policy_body(ag, "Asia/Seoul")
        self.assertEqual(body["period"], "wtu_cycle")
        self.assertEqual(body["window"], "calendar")
        self.assertEqual(body["wtu_edition"], "plus")
        self.assertEqual(body["wtu_anchor_project"], "proj-a1")
        upd = caps_governance.policy_update(ag, ["period"], "Asia/Seoul")
        self.assertEqual(set(upd), {"period", "window", "wtu_anchor_project", "wtu_edition"})
        upd = caps_governance.policy_update(ag, ["wtu_edition"], "Asia/Seoul")
        self.assertIn("wtu_edition", upd)

    def test_other_periods_send_no_wtu_fields(self):
        body = caps_governance.policy_body({"period": "weekly"}, "UTC")
        self.assertNotIn("wtu_edition", body)

    def test_local_approximation_is_weekly(self):
        start, _ = timeutil.governance_window("wtu_cycle", "calendar", tz="UTC")
        wstart, _ = timeutil.governance_window("weekly", "calendar", tz="UTC")
        self.assertEqual(start, wstart)
        self.assertEqual(len(timeutil.governance_periods("wtu_cycle", "calendar", count=2)), 2)


if __name__ == "__main__":
    unittest.main()
