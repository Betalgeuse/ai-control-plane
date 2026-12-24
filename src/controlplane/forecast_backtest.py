"""Pool definitions and scoring shared by the backtest tool and the scorecard endpoint.

Pure functions over ``hourly`` (see forecast_core). A pool is a ``(start, end)`` pair of UTC datetimes.
"""

from __future__ import annotations

import datetime as dt

from . import forecast_core as fc

UTC = dt.timezone.utc
HOUR = dt.timedelta(hours=1)
WEEK_HOURS = 168
POOL_HOURS = 5
STEP_HOURS = 6
MIN_HISTORY = HOUR * WEEK_HOURS
LIMITS = (("median", 0.5), ("p70", 0.7), ("p85", 0.85))
METHODS = ("baseline", "montecarlo 7d", "montecarlo all history", "sre multiwindow")
ALL_HISTORY_HOURS = 10**6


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
                    alarm = fc.sre_multiwindow(hourly, now, limit, WEEK_HOURS if short == "weekly" else POOL_HOURS)
                    rows["sre multiwindow"].append((truth, 1.0 if alarm else 0.0))
            lo, hi = (min(limits_used), max(limits_used)) if limits_used else (None, None)
            for m in METHODS:
                results.append({"pool": kind, "limit_name": limit_name, "limit_lo": lo, "limit_hi": hi,
                                "pools": len(pools), "scored_pools": len(limits_used),
                                "weeks": len(weeks_seen), "method": m, **score(rows[m])})
    return results
