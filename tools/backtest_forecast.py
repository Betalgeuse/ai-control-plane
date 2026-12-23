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


MIN_PRIOR_POOLS = 3
LIMIT_MODES = ("fixed", "prior")


def pool_limit(totals: list[float], i: int, q: float, mode: str) -> float | None:
    """Limit for pool i. fixed: percentile of every pool's total (in-sample).
    prior: percentile of the pools strictly before pool i, None when fewer than 3 exist."""
    if mode == "fixed":
        return fc.nearest_rank(totals, q)
    return fc.nearest_rank(totals[:i], q) if i >= MIN_PRIOR_POOLS else None


def run(hourly, n: int, seed: int, limit_mode: str = "fixed") -> list[dict]:
    first = min(hourly)
    results = []
    for kind, pools in (("weekly (Mon 00 UTC)", weekly_pools(hourly)), ("rolling 5h", rolling_pools(hourly))):
        short = kind.split()[0]
        totals = [span_sum(hourly, s, e) for s, e in pools]
        for limit_name, q in LIMITS:
            rows = {m: [] for m in METHODS}
            weeks_seen = set()
            limits_used = []
            idx = 0
            for i, ((start, end), total) in enumerate(zip(pools, totals)):
                limit = pool_limit(totals, i, q, limit_mode)
                if limit is None:
                    continue
                limits_used.append(limit)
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
            lo, hi = (min(limits_used), max(limits_used)) if limits_used else (None, None)
            for m in METHODS:
                results.append({"pool": kind, "limit_name": limit_name, "limit_lo": lo, "limit_hi": hi,
                                "pools": len(pools), "scored_pools": len(limits_used),
                                "weeks": len(weeks_seen), "method": m, **score(rows[m])})
    return results


def fmt(x, spec):
    return "n/a" if x is None else format(x, spec)


def mode_section(results: list[dict], title: str, intro: str) -> list[str]:
    lines = [f"## {title}", "", intro, "",
             "| Pool | Limit | Limit (M tokens) | Method | Accuracy | Brier | Misses | False alarms | Points | Weeks |",
             "|---|---|---:|---|---:|---:|---:|---:|---:|---:|"]
    for r in results:
        lines.append(
            f"| {r['pool']} | {r['limit_name']} | {limit_cell(r)} | {r['method']} | "
            f"{fmt(r['accuracy'], '.2f')} | {fmt(r['brier'], '.3f')} | {r['misses']} | {r['false_alarms']} | "
            f"{r['points']} | {r['weeks']} |")
    lines += ["", "Winner by Brier score:", "",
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
    lines += ["", "Calibration of the 7-day Monte Carlo (bucket, mean predicted, observed rate, count):", ""]
    for r in results:
        if r["method"] != "montecarlo 7d" or not r["buckets"]:
            continue
        lines += [f"**{r['pool']}, limit {r['limit_name']}**", "",
                  "| Bucket | Mean predicted | Observed | n |", "|---|---:|---:|---:|"]
        for b in r["buckets"]:
            lines.append(f"| {b['lo']:.1f}-{b['hi']:.1f} | {b['predicted_mean']:.2f} | {b['observed_rate']:.2f} | {b['n']} |")
        lines.append("")
    return lines


def limit_cell(r: dict) -> str:
    if r["limit_lo"] is None:
        return "n/a"
    if r["limit_lo"] == r["limit_hi"]:
        return f"{r['limit_lo'] / 1e6:.1f}"
    return f"{r['limit_lo'] / 1e6:.1f} to {r['limit_hi'] / 1e6:.1f}"


def render(fixed: list[dict], prior: list[dict], n: int, seed: int, hourly) -> str:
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
        "Brier score: lower is better (0 is perfect, 0.25 is a constant 50% guess). Accuracy, misses and "
        "false alarms treat a probability of 0.5 or more as an alarm; the baseline alarms when its "
        "projected exhaustion falls before the reset. A miss is exhaustion with no alarm. A false alarm "
        "is an alarm with no exhaustion. `Weeks` is the number of calendar weeks with at least one "
        "scored point. Every row of one pool and limit scores the same points.",
        "",
        "The two result sections differ only in how the limit is chosen. In the fixed mode the limit is a "
        "percentile of the totals of all complete pools, the pool being scored and later pools included. "
        "That is in-sample: no method sees the limit's source data, but the limit is tuned to this data "
        "set. In the prior mode each pool gets its own limit, the same percentile of the pools strictly "
        "before it, and a pool with fewer than 3 earlier pools is skipped, so the limit never uses the "
        "future. Prior mode scores fewer pools and is the stricter test.",
        "",
    ]
    lines += mode_section(fixed, "Result, fixed limit (in-sample)",
                          "Limit from all complete pools. Default mode.")
    lines += mode_section(prior, "Result, prior-pools limit (out-of-sample)",
                          "Limit from the pools strictly before the scored pool; at least 3 required. "
                          "A range in the limit column means the limit changes from pool to pool.")
    lines += [
        "## Definitions",
        "",
        "- **Limit.** The quota for a pool: the nearest-rank median, 70th or 85th percentile of pool totals. "
        "Which pools feed the percentile depends on the mode (see above).",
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


def positive_int(value: str) -> int:
    n = int(value)
    if n <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return n


def render_prior_only(text: str) -> str:
    head, rest = text.split("## Result, fixed limit", 1)
    _, prior = rest.split("## Result, prior-pools limit", 1)
    return head + "## Result, prior-pools limit" + prior


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--replay", required=True, help="directory holding usage_hourly.json")
    ap.add_argument("--out", default=os.path.join(ROOT, "docs", "forecast", "backtest.md"))
    ap.add_argument("--n", type=positive_int, default=2000, help="Monte Carlo runs per point (> 0)")
    ap.add_argument("--limit-mode", choices=LIMIT_MODES, default="fixed",
                    help="which table to print; the report file always holds both")
    ap.add_argument("--seed", type=int, default=0)
    args = ap.parse_args(argv)
    hourly = load(args.replay)
    fixed = run(hourly, args.n, args.seed, "fixed")
    prior = run(hourly, args.n, args.seed, "prior")
    text = render(fixed, prior, args.n, args.seed, hourly)
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w") as f:
        f.write(text)
    print(text if args.limit_mode == "fixed" else render_prior_only(text))
    return 0


if __name__ == "__main__":
    sys.exit(main())
