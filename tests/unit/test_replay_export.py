"""The replay export keeps only rounded aggregates."""

import datetime as dt
import importlib.util
import os
import unittest

import support  # noqa: F401  (puts src/ on sys.path)

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tools", "replay_export.py")
spec = importlib.util.spec_from_file_location("replay_export", TOOL)
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

D = dt.date


class ReplayExportTest(unittest.TestCase):
    def test_values_round_to_the_nearest_thousand_and_range_is_inclusive(self):
        raw = {"2026-10-28T23": 5000, "2026-10-29T00": 1499, "2026-10-29T01": 1500, "2026-12-23T15": 123456,
               "2026-12-24T00": 9000}
        self.assertEqual(tool.round_hourly(raw, D(2026, 10, 29), D(2026, 12, 23)),
                         {"2026-10-29T00": 1000, "2026-10-29T01": 2000, "2026-12-23T15": 123000})

    def test_merges_count_per_utc_day(self):
        stamps = ["2026-11-01T23:59:59Z", "2026-11-02T00:00:00Z", "2026-11-02T10:00:00+09:00", "2026-12-30T00:00:00Z"]
        self.assertEqual(tool.count_by_day(stamps, D(2026, 11, 1), D(2026, 12, 23)),
                         {"2026-11-01": 1, "2026-11-02": 2})


if __name__ == "__main__":
    unittest.main()
