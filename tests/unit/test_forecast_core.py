"""Rules of the forecast engine, one test per rule. Pure functions, no network, no clock."""

import datetime as dt
import json
import unittest

import support  # noqa: F401  (puts src/ on sys.path)

from controlplane import forecast_core as fc

UTC = dt.timezone.utc
T0 = dt.datetime(2026, 3, 2, 0, tzinfo=UTC)  # a Monday, on the hour


def flat(value, hours, start=T0):
    return {start + dt.timedelta(hours=i): value for i in range(hours)}


class LinearBaselineTest(unittest.TestCase):
    def test_linear_matches_hand_computed_example(self):
        # 24 h at 10 tokens/h -> rate 10/h. used 500 of 1000 -> 50 h to empty.
        hourly = flat(10, 24)
        now = T0 + dt.timedelta(hours=24)
        with self.subTest("exhaustion = now + (limit - used) / rate"):
            r = fc.linear_forecast(hourly, 500, 1000, now, now + dt.timedelta(hours=60))
            self.assertEqual(r["burn_rate_per_hour"], 10.0)
            self.assertEqual(r["projected_exhaustion_at"], now + dt.timedelta(hours=50))
            self.assertTrue(r["at_risk"])
            self.assertAlmostEqual(r["projected_usage_pct_at_reset"], (500 + 10 * 60) / 1000 * 100)
        with self.subTest("not at risk when the pool resets first"):
            r = fc.linear_forecast(hourly, 500, 1000, now, now + dt.timedelta(hours=40))
            self.assertFalse(r["at_risk"])
        with self.subTest("unknown reset counts as at risk"):
            self.assertTrue(fc.linear_forecast(hourly, 500, 1000, now, None)["at_risk"])
        with self.subTest("no date beyond the 14-day horizon"):
            r = fc.linear_forecast(hourly, 0, 10**9, now, None)
            self.assertIsNone(r["projected_exhaustion_at"])
            self.assertFalse(r["at_risk"])
        with self.subTest("only the last 24 h count"):
            h = flat(1000, 24)
            h.update(flat(10, 24, T0 + dt.timedelta(hours=24)))
            r = fc.linear_forecast(h, 0, 1000, T0 + dt.timedelta(hours=48), None)
            self.assertEqual(r["burn_rate_per_hour"], 10.0)
        with self.subTest("already over the limit"):
            r = fc.linear_forecast(hourly, 1000, 1000, now, now + dt.timedelta(hours=5))
            self.assertEqual(r["projected_exhaustion_at"], now)
            self.assertTrue(r["at_risk"])
        with self.subTest("idle: no rate, no date"):
            r = fc.linear_forecast({}, 0, 1000, now, None)
            self.assertIsNone(r["projected_exhaustion_at"])
            self.assertFalse(r["at_risk"])

    def test_baseline_is_labelled_baseline(self):
        hourly = flat(10, 48)
        now = T0 + dt.timedelta(hours=48)
        self.assertEqual(fc.linear_forecast(hourly, 0, 1000, now, None)["label"], "baseline")
        self.assertNotEqual(fc.montecarlo_forecast(hourly, 0, 1000, now, None, n=10)["label"], "baseline")


class MonteCarloTest(unittest.TestCase):
    def test_no_date_without_probability(self):
        # Mixed history: some hours big, most small, so probability lands strictly between 0 and 1.
        hourly = {T0 + dt.timedelta(hours=i): (100 if i % 7 == 0 else 1) for i in range(24 * 14)}
        now = T0 + dt.timedelta(hours=24 * 14)
        reset = now + dt.timedelta(hours=48)
        for limit in (50, 300, 600, 2000, 10**7):
            with self.subTest(limit=limit):
                r = fc.montecarlo_forecast(hourly, 0, limit, now, reset, n=400, seed=3)
                p = r["exhaust_prob_before_reset"]
                self.assertIsInstance(p, float)
                for name, share in (("p50", 0.5), ("p85", 0.85), ("p95", 0.95)):
                    date = r["exhaust_at"][name]
                    if date is not None:
                        self.assertGreaterEqual(p, share)
                    else:
                        self.assertLess(p, share)
        with self.subTest("a limit that is reached never is dated"):
            r = fc.montecarlo_forecast(hourly, 0, 10**7, now, reset, n=100)
            self.assertEqual(r["exhaust_prob_before_reset"], 0.0)
            self.assertEqual(r["exhaust_at"], {"p50": None, "p85": None, "p95": None})
        with self.subTest("no history: no probability and no date"):
            r = fc.montecarlo_forecast({}, 0, 100, now, reset, n=10)
            self.assertIsNone(r["exhaust_prob_before_reset"])
            self.assertEqual(r["exhaust_at"], {"p50": None, "p85": None, "p95": None})

    def test_rejects_non_positive_n(self):
        hourly = flat(10, 24 * 8)
        now = T0 + dt.timedelta(hours=24 * 8)
        for n in (0, -5):
            with self.subTest(n=n), self.assertRaises(ValueError):
                fc.montecarlo_forecast(hourly, 0, 100, now, None, n=n)

    def test_deterministic_history_gives_exact_date(self):
        # Every past hour is 10 tokens, so every run burns 10/h: 100 tokens go in exactly 10 h.
        hourly = flat(10, 24 * 8)
        now = T0 + dt.timedelta(hours=24 * 8)
        r = fc.montecarlo_forecast(hourly, 0, 100, now, now + dt.timedelta(hours=20), n=50)
        self.assertEqual(r["exhaust_prob_before_reset"], 1.0)
        self.assertEqual(r["exhaust_at"]["p50"], now + dt.timedelta(hours=10))
        short = fc.montecarlo_forecast(hourly, 0, 100, now, now + dt.timedelta(hours=9), n=50)
        self.assertEqual(short["exhaust_prob_before_reset"], 0.0)

    def test_outliers_kept(self):
        # One huge hour at 12:00 among otherwise tiny hours. Trimming it would make exhaustion
        # impossible (every other hour is 1 token against a 5000 limit).
        hourly = flat(1, 24 * 8)
        spike = T0 + dt.timedelta(days=3, hours=12)
        hourly[spike] = 1_000_000
        now = T0 + dt.timedelta(hours=24 * 8)
        r = fc.montecarlo_forecast(hourly, 0, 5000, now, now + dt.timedelta(hours=24), n=400, seed=1)
        self.assertGreater(r["exhaust_prob_before_reset"], 0.0)
        caps = fc.percentile_caps({"a": 1, "b": 2, "c": 3, "heavy": 10_000}, q=1.0)
        self.assertEqual(caps["cap"], 10_000)
        self.assertEqual(caps["n_users"], 4)

    def test_seed_reproducibility(self):
        hourly = {T0 + dt.timedelta(hours=i): (40 if i % 5 == 0 else 3) for i in range(24 * 10)}
        now = T0 + dt.timedelta(hours=24 * 10)
        args = (hourly, 0, 480, now, now + dt.timedelta(hours=48))
        a = fc.montecarlo_forecast(*args, n=300, seed=11)
        b = fc.montecarlo_forecast(*args, n=300, seed=11)
        c = fc.montecarlo_forecast(*args, n=300, seed=12)
        self.assertEqual(a, b)
        self.assertNotEqual(a["exhaust_prob_before_reset"], c["exhaust_prob_before_reset"])


class PercentileTest(unittest.TestCase):
    def test_nearest_rank(self):
        values = list(range(1, 21))
        self.assertEqual(fc.nearest_rank(values, 0.85), 17)  # rank ceil(17.0); interpolation gives 17.15
        self.assertEqual(fc.nearest_rank(values, 0.5), 10)
        self.assertEqual(fc.nearest_rank(values, 1.0), 20)
        self.assertEqual(fc.nearest_rank(values, 0.0), 1)
        self.assertEqual(fc.nearest_rank(list(range(1, 11)), 0.7), 7)  # 0.7 * 10 is 7.000000000000001 in floats
        self.assertEqual(fc.nearest_rank([5, 1, 3], 0.5), 3)
        self.assertIsNone(fc.nearest_rank([], 0.5))
        with self.assertRaises(ValueError):
            fc.nearest_rank([1], 1.5)
        caps = fc.percentile_caps({u: i for i, u in enumerate("abcdefghij", 1)}, q=0.85)
        self.assertEqual(caps["cap"], 9)
        self.assertEqual(caps["users_over_cap"], ["j"])

    def test_intervention_uses_book_numbers(self):
        self.assertAlmostEqual(fc.intervention(0), 0.15)
        self.assertAlmostEqual(fc.intervention(50), 0.30)
        self.assertAlmostEqual(fc.intervention(70), 0.50)
        self.assertEqual(fc.intervention(85), 1.0)
        self.assertEqual(fc.intervention(95), 1.0)
        self.assertAlmostEqual(fc.intervention(50, sla_pct=95), 0.10)


class StabilityTest(unittest.TestCase):
    def history(self, prev, last):
        h = flat(prev, 168)
        h.update(flat(last, 168, T0 + dt.timedelta(hours=168)))
        return h, T0 + dt.timedelta(hours=336)

    def test_stability_labels(self):
        for prev, last, label in ((100, 200, "rising"), (100, 50, "falling"), (100, 110, "stable"),
                                  (100, 125, "stable"), (100, 126, "rising"),
                                  (100, 75, "stable"), (100, 74, "falling")):
            with self.subTest(prev=prev, last=last):
                h, now = self.history(prev, last)
                r = fc.stability(h, now)
                self.assertEqual(r["label"], label)
                self.assertAlmostEqual(r["ratio"], last / prev)
        with self.subTest("under 14 days of history"):
            self.assertEqual(fc.stability(flat(1, 100), T0 + dt.timedelta(hours=100))["label"], "unknown")
        with self.subTest("idle week before an active one"):
            h = flat(5, 168, T0 + dt.timedelta(hours=168))
            h[T0] = 0
            r = fc.stability(h, T0 + dt.timedelta(hours=336))
            self.assertEqual((r["ratio"], r["label"]), (None, "rising"))


class CalibrationTest(unittest.TestCase):
    def test_brier_known_values(self):
        self.assertEqual(fc.calibration([(1.0, True), (0.0, False)])["brier"], 0.0)
        self.assertEqual(fc.calibration([(1.0, False), (0.0, True)])["brier"], 1.0)
        self.assertAlmostEqual(fc.calibration([(0.5, True), (0.5, False)])["brier"], 0.25)
        self.assertAlmostEqual(fc.calibration([(0.8, True), (0.8, True), (0.8, False)])["brier"],
                               (0.04 + 0.04 + 0.64) / 3)
        self.assertIsNone(fc.calibration([])["brier"])
        with self.subTest("a baseline boolean counts as 0 or 1"):
            self.assertEqual(fc.calibration([(True, True), (False, True)])["brier"], 0.5)
        with self.subTest("buckets"):
            r = fc.calibration([(0.1, False), (0.15, True), (0.9, True), (1.0, True)])
            self.assertEqual([(b["lo"], b["n"]) for b in r["buckets"]], [(0.0, 2), (0.8, 2)])
            self.assertEqual(r["buckets"][0]["observed_rate"], 0.5)
            self.assertEqual(r["buckets"][1]["observed_rate"], 1.0)
            self.assertAlmostEqual(r["buckets"][1]["predicted_mean"], 0.95)
        with self.assertRaises(ValueError):
            fc.calibration([(1.2, True)])


class BetaIntervalTest(unittest.TestCase):
    def test_uniform_posterior_quantiles(self):
        self.assertAlmostEqual(fc.beta_quantile(0, 0, 0.05), 0.05, places=5)
        self.assertAlmostEqual(fc.beta_quantile(0, 0, 0.95), 0.95, places=5)

    def test_known_intervals(self):
        for k, n, lo, hi in ((12, 17, 0.50, 0.84), (2, 5, 0.15, 0.73), (24, 86, 0.21, 0.37)):
            with self.subTest(k=k, n=n):
                got = fc.beta_quantile(k, n, 0.05), fc.beta_quantile(k, n, 0.95)
                self.assertAlmostEqual(got[0], lo, delta=0.01)
                self.assertAlmostEqual(got[1], hi, delta=0.01)

    def test_every_bucket_has_ci90(self):
        r = fc.calibration([(0.1, False), (0.15, True), (0.9, True), (1.0, True)])
        for b in r["buckets"]:
            lo, hi = b["ci90"]
            self.assertTrue(0.0 <= lo < hi <= 1.0)


class SreMultiwindowTest(unittest.TestCase):
    NOW = T0 + dt.timedelta(hours=200)

    def usage(self, per_hour_by_age):
        return {self.NOW - dt.timedelta(hours=a): v for a, v in per_hour_by_age.items()}

    def alarm(self, hourly):
        return fc.sre_multiwindow(hourly, self.NOW, 168.0, 168)

    def test_one_hour_rule(self):
        self.assertTrue(self.alarm(self.usage({1: 15.0})))
        self.assertFalse(self.alarm(self.usage({1: 14.0})))

    def test_six_hour_rule(self):
        self.assertTrue(self.alarm(self.usage({a: 6.5 for a in range(1, 7)})))
        self.assertFalse(self.alarm(self.usage({a: 5.5 for a in range(1, 7)})))

    def test_three_day_rule_needs_the_short_window(self):
        self.assertTrue(self.alarm(self.usage({a: 1.1 for a in range(1, 73)})))
        cooled = {a: 1.2 for a in range(7, 73)} | {a: 0.5 for a in range(1, 7)}
        self.assertFalse(self.alarm(self.usage(cooled)))

    def test_rolling_period_scales_the_allowed_rate(self):
        hourly = self.usage({1: 15.0})
        self.assertTrue(fc.sre_multiwindow(hourly, self.NOW, 5.0, 5))
        self.assertFalse(fc.sre_multiwindow(hourly, self.NOW, 5000.0, 5))


class CostPerOutcomeTest(unittest.TestCase):
    def test_cost_null_on_zero_merges(self):
        monday = dt.date(2026, 3, 2)
        tokens = {monday: 600, monday + dt.timedelta(days=2): 400, monday + dt.timedelta(days=7): 900}
        merged = {monday + dt.timedelta(days=1): 4}
        rows = fc.cost_per_outcome(tokens, merged)
        self.assertEqual([r["week"] for r in rows], [monday, monday + dt.timedelta(days=7)])
        self.assertEqual(rows[0]["tokens_per_merged"], 250.0)
        self.assertIsNone(rows[1]["tokens_per_merged"])
        json.dumps(rows, default=str, allow_nan=False)  # no inf or nan anywhere
        self.assertEqual(fc.cost_per_outcome({}, {}), [])
        self.assertIsNone(fc.cost_per_outcome({monday: 5}, {})[0]["tokens_per_merged"])


if __name__ == "__main__":
    unittest.main()
