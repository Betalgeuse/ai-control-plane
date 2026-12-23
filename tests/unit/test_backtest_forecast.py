"""The backtest tool is deterministic and covers the full limit x pool x method grid."""

import contextlib
import importlib.util
import io
import json
import os
import random
import tempfile
import unittest

import support  # noqa: F401  (puts src/ on sys.path)

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tools", "backtest_forecast.py")


def load_tool():
    spec = importlib.util.spec_from_file_location("backtest_forecast", TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def synthetic_replay(path):
    rng = random.Random(5)
    hourly = {}
    for day in range(1, 29):
        for hour in range(8, 20):
            if rng.random() < 0.8:
                hourly["2026-03-%02dT%02d" % (day, hour)] = rng.randint(100, 5000)
    with open(os.path.join(path, "usage_hourly.json"), "w") as f:
        json.dump(hourly, f)


class BacktestToolTest(unittest.TestCase):
    def test_grid_is_complete_and_reproducible(self):
        tool = load_tool()
        with tempfile.TemporaryDirectory() as d:
            synthetic_replay(d)
            out1, out2 = os.path.join(d, "a.md"), os.path.join(d, "b.md")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(tool.main(["--replay", d, "--n", "30", "--out", out1]), 0)
                self.assertEqual(tool.main(["--replay", d, "--n", "30", "--out", out2]), 0)
            with open(out1) as f1, open(out2) as f2:
                text1, text2 = f1.read(), f2.read()
            self.assertEqual(text1, text2)
            rows = [l for l in text1.splitlines() if l.startswith("| weekly") or l.startswith("| rolling")]
            table = [r for r in rows if "montecarlo" in r or "baseline" in r]
            self.assertGreaterEqual(len(table), 18)
            for pool in ("weekly", "rolling 5h"):
                for limit in ("median", "p70", "p85"):
                    self.assertEqual(sum(1 for r in table[:18] if r.startswith("| %s" % pool) and "| %s |" % limit in r), 3)

    def test_prior_mode_skips_early_pools_and_cli_rejects_bad_n(self):
        tool = load_tool()
        with tempfile.TemporaryDirectory() as d:
            synthetic_replay(d)
            hourly = tool.load(d)
            fixed = tool.run(hourly, 20, 0, "fixed")
            prior = tool.run(hourly, 20, 0, "prior")
            self.assertEqual(len(fixed), len(prior))
            for f, p in zip(fixed, prior):
                if f["pool"].startswith("weekly"):
                    self.assertLess(p["scored_pools"], f["scored_pools"])
            for bad in ("0", "-3"):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    tool.main(["--replay", d, "--n", bad, "--out", os.path.join(d, "x.md")])


if __name__ == "__main__":
    unittest.main()
