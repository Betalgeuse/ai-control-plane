#!/usr/bin/env python3
"""Replay backtest: baseline (straight line) vs Monte Carlo forecast of quota exhaustion.

    python3 tools/backtest_forecast.py --replay <dir> [--out docs/forecast/backtest.md] [--n 2000]

<dir>/usage_hourly.json maps "YYYY-MM-DDTHH" (UTC) to tokens used in that hour. Offline, fixed
seed, standard library only.

Grid: limit (median, p70, p85 of per-pool totals) x pool (weekly, rolling 5h). Three methods are
scored on identical points: the baseline, Monte Carlo with a 7-day lookback, and Monte Carlo over
all prior history.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.join(ROOT, "src"))

from controlplane import forecast_core as fc  # noqa: E402

UTC = dt.timezone.utc
HOUR = dt.timedelta(hours=1)
WEEK_HOURS = 168
POOL_HOURS = 5
STEP_HOURS = 6
MIN_HISTORY = HOUR * WEEK_HOURS
LIMITS = (("median", 0.5), ("p70", 0.7), ("p85", 0.85))
METHODS = ("baseline", "montecarlo 7d", "montecarlo all history")
ALL_HISTORY_HOURS = 10**6


def load(replay_dir: str) -> dict[dt.datetime, float]:
    with open(os.path.join(replay_dir, "usage_hourly.json")) as f:
        raw = json.load(f)
    return {dt.datetime.strptime(k, "%Y-%m-%dT%H").replace(tzinfo=UTC): float(v) for k, v in raw.items()}


def span_sum(hourly, start: dt.datetime, end: dt.datetime) -> float:
    total, t = 0.0, start
    while t < end:
        total += hourly.get(t, 0.0)
        t += HOUR
    return total


def weekly_pools(hourly) -> list[tuple[dt.datetime, dt.datetime]]:
    """Complete Monday 00:00 UTC weeks inside the data."""
    first, last = min(hourly), max(hourly) + HOUR
    start = first.replace(hour=0)
    start += dt.timedelta(days=(7 - start.weekday()) % 7)
    if start < first:
        start += dt.timedelta(days=7)
    pools = []
    while start + HOUR * WEEK_HOURS <= last:
        pools.append((start, start + HOUR * WEEK_HOURS))
        start += HOUR * WEEK_HOURS
    return pools


def rolling_pools(hourly) -> list[tuple[dt.datetime, dt.datetime]]:
    """A 5-hour pool opens at the first hour with usage after the previous pool closed.

    Definition (ours, the replay has no pool clock): the quota window is 5 hours long, starts at
    the first used hour once the previous window has ended (idle in between), and does not extend.
    Only windows that closed inside the data are used.
    """
    last = max(hourly) + HOUR
    pools, closes = [], min(hourly)
    for t in sorted(hourly):
        if hourly[t] > 0 and t >= closes:
            closes = t + HOUR * POOL_HOURS
            if closes <= last:
                pools.append((t, closes))
    return pools


def points_for(kind: str, pool: tuple[dt.datetime, dt.datetime], first: dt.datetime):
    """Forecast times inside one pool, every 6h on the 00/06/12/18 UTC grid.

    Weekly pools are scored from the end of day one (the baseline needs 24h of usage).
    Rolling pools are scored at grid times that land 1 to 4 hours into the window.
    Every point needs 7 days of earlier history so all three methods see the same data.
    """
    start, end = pool
    t = start + HOUR * (24 if kind == "weekly" else 1)
    out = []
    while t < end:
        if t.hour % STEP_HOURS == 0 and t - first >= MIN_HISTORY:
            out.append(t)
        t += HOUR
    return out


def score(rows: list[tuple[bool, float]]) -> dict:
    """rows: (truth, probability). Misses and false alarms use p >= 0.5."""
    cal = fc.calibration([(p, truth) for truth, p in rows])
    hit = [(truth, p >= 0.5) for truth, p in rows]
    return {
        "points": len(rows),
        "accuracy": sum(t == a for t, a in hit) / len(rows) if rows else None,
        "brier": cal["brier"],
        "misses": sum(t and not a for t, a in hit),
        "false_alarms": sum(a and not t for t, a in hit),
        "buckets": cal["buckets"],
    }


def run(hourly, n: int, seed: int) -> list[dict]:
    first = min(hourly)
    results = []
    for kind, pools in (("weekly (Mon 00 UTC)", weekly_pools(hourly)), ("rolling 5h", rolling_pools(hourly))):
        short = kind.split()[0]
        totals = [span_sum(hourly, s, e) for s, e in pools]
        for limit_name, q in LIMITS:
            limit = fc.nearest_rank(totals, q)
            rows = {m: [] for m in METHODS}
            weeks_seen = set()
            idx = 0
            for (start, end), total in zip(pools, totals):
                truth = total >= limit
                for now in points_for(short, (start, end), first):
                    used = span_sum(hourly, start, now)
                    if used >= limit:
                        continue
                    idx += 1
                    weeks_seen.add(start.date() - dt.timedelta(days=start.weekday()))
                    base = fc.linear_forecast(hourly, used, limit, now, end)
                    mc7 = fc.montecarlo_forecast(hourly, used, limit, now, end, 168, n, seed + idx)
                    mca = fc.montecarlo_forecast(hourly, used, limit, now, end, ALL_HISTORY_HOURS, n, seed + idx)
                    rows["baseline"].append((truth, 1.0 if base["at_risk"] else 0.0))
                    rows["montecarlo 7d"].append((truth, mc7["exhaust_prob_before_reset"]))
                    rows["montecarlo all history"].append((truth, mca["exhaust_prob_before_reset"]))
            for m in METHODS:
                results.append({"pool": kind, "limit_name": limit_name, "limit": limit, "pools": len(pools),
                                "weeks": len(weeks_seen), "method": m, **score(rows[m])})
    return results


def fmt(x, spec):
    return "n/a" if x is None else format(x, spec)


def render(results: list[dict], n: int, seed: int, hourly) -> str:
    first, last = min(hourly), max(hourly)
    weekly_totals = ", ".join(f"{span_sum(hourly, a, b) / 1e6:.0f}" for a, b in weekly_pools(hourly))
    lines = [
        "# Forecast backtest",
        "",
        "Generated by `tools/backtest_forecast.py --replay <dir>`. Offline, fixed seed "
        f"({seed}), {n} Monte Carlo runs per point. Do not edit by hand.",
        "",
        f"Replay data: hourly token totals, {first:%Y-%m-%d} to {last:%Y-%m-%d} UTC, {len(hourly)} active hours.",
        "",
        "## Result",
        "",
        "Brier score: lower is better (0 is perfect, 0.25 is a constant 50% guess). Accuracy, misses and "
        "false alarms treat a probability of 0.5 or more as an alarm; the baseline alarms when its "
        "projected exhaustion falls before the reset. A miss is exhaustion with no alarm. A false alarm "
        "is an alarm with no exhaustion. `Weeks` is the number of calendar weeks with at least one "
        "scored point. Every row of one pool and limit scores the same points.",
        "",
        "| Pool | Limit | Limit (M tokens) | Method | Accuracy | Brier | Misses | False alarms | Points | Weeks |",
        "|---|---|---:|---|---:|---:|---:|---:|---:|---:|",
    ]
    for r in results:
        lines.append(
            f"| {r['pool']} | {r['limit_name']} | {r['limit'] / 1e6:.1f} | {r['method']} | "
            f"{fmt(r['accuracy'], '.2f')} | {fmt(r['brier'], '.3f')} | {r['misses']} | {r['false_alarms']} | "
            f"{r['points']} | {r['weeks']} |")
    lines += ["", "## Winner by Brier score", "",
              "| Pool | Limit | Best method | Brier | Baseline Brier |", "|---|---|---|---:|---:|"]
    for i in range(0, len(results), len(METHODS)):
        group = results[i:i + len(METHODS)]
        scored = [g for g in group if g["brier"] is not None]
        if not scored:
            continue
        best = min(scored, key=lambda g: round(g["brier"], 3))
        base = group[0]
        tie = best["method"] != "baseline" and round(best["brier"], 3) == round(base["brier"], 3)
        name = "tie with baseline" if tie else best["method"]
        lines.append(f"| {best['pool']} | {best['limit_name']} | {name} | {fmt(best['brier'], '.3f')} "
                     f"| {fmt(base['brier'], '.3f')} |")
    lines += ["", "## Calibration of the 7-day Monte Carlo", "",
              "Predicted probability bucket, mean predicted, observed rate, count.", ""]
    for r in results:
        if r["method"] != "montecarlo 7d" or not r["buckets"]:
            continue
        lines.append(f"**{r['pool']}, limit {r['limit_name']}**")
        lines.append("")
        lines += ["| Bucket | Mean predicted | Observed | n |", "|---|---:|---:|---:|"]
        for b in r["buckets"]:
            lines.append(f"| {b['lo']:.1f}-{b['hi']:.1f} | {b['predicted_mean']:.2f} | {b['observed_rate']:.2f} | {b['n']} |")
        lines.append("")
    lines += [
        "## Definitions",
        "",
        "- **Limit.** The quota for a pool. Its value is the nearest-rank median, 70th or 85th percentile of the "
        "totals of all complete pools in the replay data. The limit is therefore fitted on the whole data, "
        "including the pool being forecast. It is a fixed policy value here, not something a method sees.",
        "- **Weekly pool.** A complete week from Monday 00:00 UTC. The reset is the next Monday 00:00 UTC. "
        "Forecasts run every 6 hours (00, 06, 12, 18 UTC) from the end of day one.",
        "- **Rolling 5h pool (our definition, the replay data has no pool clock).** A window of 5 hours that "
        "opens at the first hour with usage after the previous window has ended and does not extend while "
        "it is open. Usage is hourly, so the opening hour counts in full. The reset is 5 hours after the "
        "opening. Forecasts run on the same 6-hour grid, at the grid times that fall 1 to 4 hours into a "
        "window, so a window is scored once or not at all.",
        "- **Point.** One forecast made at one time in one pool. Points with at least the full limit already "
        "used are skipped, since every method is trivially right. Points with less than 7 days of earlier "
        "history are skipped, so all methods see the same data.",
        "- **Truth.** The pool's final total reached the limit.",
        "- **Baseline.** The straight line from the last 24 hours, as the Caps API draws it.",
        "- **Monte Carlo 7d / all history.** Each remaining hour is drawn from the same hour of day in the last "
        "7 days or in all earlier history.",
        f"- **Weekly totals** (M tokens, oldest first): {weekly_totals}. Usage grew a lot over the period, "
        "so the early weeks are far below the limit and history older than a week describes a different "
        "regime. That is the likely reason the all-history Monte Carlo scores worst on the weekly pool (an "
        "inference, not tested here).",
        "- **Caveats.** One data set from one person, a few weeks long. The weekly rows score few distinct "
        "weeks and their points within a week are correlated, so differences of a few hundredths in Brier "
        "score are not evidence.",
        "",
    ]
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--replay", required=True, help="directory holding usage_hourly.json")
    ap.add_argument("--out", default=os.path.join(ROOT, "docs", "forecast", "backtest.md"))
    ap.add_argument("--n", type=int, default=2000, help="Monte Carlo runs per point")
    ap.add_argument("--seed", type=int, default=0)
    args = ap.parse_args(argv)
    hourly = load(args.replay)
    text = render(run(hourly, args.n, args.seed), args.n, args.seed, hourly)
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w") as f:
        f.write(text)
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
