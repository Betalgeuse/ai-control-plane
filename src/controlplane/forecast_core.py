"""Probabilistic quota-exhaustion forecast: pure functions, standard library only, no I/O.

Data shape used throughout:

* ``hourly``: ``Mapping[datetime, float]``, tokens consumed in the hour that starts at the key.
  Keys are timezone-aware UTC datetimes on the hour. A missing key inside the observed span means
  "nothing consumed" (idle hour). Hours before the earliest key are unknown, not zero.
* ``used`` / ``limit``: tokens consumed so far in the pool, and the pool's quota.
* ``now`` / ``reset``: timezone-aware datetimes. ``now`` is expected on an hour boundary; a partial
  hour is ignored. ``reset`` is when the pool refills (``None`` means unknown).

Conventions for "book" and "ours":

* "Book" rules come from *Actionable Agile Metrics for Predictability*; the chapter is cited next to
  the rule.
* "Design decision (ours)" marks a choice the book does not make. Those are ours and are open to
  change.
"""

from __future__ import annotations

import datetime as dt
import math
import random
from collections import defaultdict
from collections.abc import Iterable, Mapping

HOUR = dt.timedelta(hours=1)

# The Caps API stops projecting beyond about two weeks, where a linear extrapolation is noise.
FORECAST_HORIZON_HOURS = 14 * 24

# Design decision (ours): the stability threshold. The book asks for a stable system before
# forecasting (ch.17) but gives no number.
STABILITY_THRESHOLD = 0.25

# Design decision (ours): buckets for the calibration table.
CALIBRATION_BINS = 5


def _floor_hour(t: dt.datetime) -> dt.datetime:
    return t.replace(minute=0, second=0, microsecond=0)


def _ceil_hour(t: dt.datetime) -> dt.datetime:
    f = _floor_hour(t)
    return f if f == t else f + HOUR


def nearest_rank(values: Iterable[float], q: float) -> float | None:
    """Nearest-rank percentile: the value at rank ``ceil(q * n)`` of the sorted values.

    No interpolation, no trimming, and every value counts, outliers included.
    Design decision (ours): nearest-rank over interpolation, so a reported percentile is always an
    observed value. The book (ch.10) asks that outliers stay in the data (kept here) but does not
    fix the percentile method. Returns ``None`` for an empty input.
    """
    if not 0.0 <= q <= 1.0:
        raise ValueError("q must be within [0, 1]")
    ordered = sorted(values)
    if not ordered:
        return None
    # round() guards against float noise such as 0.7 * 10 == 7.000000000000001.
    rank = max(1, math.ceil(round(q * len(ordered), 9)))
    return ordered[rank - 1]


def linear_forecast(
    hourly: Mapping[dt.datetime, float],
    used: float,
    limit: float,
    now: dt.datetime,
    reset: dt.datetime | None,
    hours: int = 24,
) -> dict:
    """The baseline: a straight-line projection, as the Caps API makes it.

    Burn rate is the usage of the last ``hours`` hours divided by ``hours``. Exhaustion is
    ``now + (limit - used) / rate``. ``at_risk`` is true when that falls before ``reset`` (or when
    ``reset`` is unknown). Beyond a 14-day horizon no date is given.

    This is the thing the probabilistic forecast is compared against. It returns a date without a
    probability, which is why it is labelled ``"baseline"`` and is not offered as a forecast.
    """
    end = _floor_hour(now)
    window = sum(hourly.get(end - HOUR * k, 0.0) for k in range(1, hours + 1)) if hours > 0 else 0.0
    rate = window / hours if hours > 0 else None
    out = {
        "label": "baseline",
        "burn_rate_per_hour": rate,
        "basis_hours": hours,
        "projected_exhaustion_at": None,
        "projected_usage_pct_at_reset": None,
        "at_risk": False,
    }
    if rate is None or limit <= 0:
        return out
    if reset is not None and reset > now:
        hours_left = (reset - now).total_seconds() / 3600.0
        out["projected_usage_pct_at_reset"] = min(999.0, (used + rate * hours_left) / limit * 100.0)
    if used >= limit:
        out["projected_exhaustion_at"] = now
        out["at_risk"] = True
    elif rate > 0:
        hours_to_empty = (limit - used) / rate
        if hours_to_empty <= FORECAST_HORIZON_HOURS:
            exhaust = now + dt.timedelta(hours=hours_to_empty)
            out["projected_exhaustion_at"] = exhaust
            out["at_risk"] = reset is None or exhaust < reset
    return out


def _samples_by_hour_of_day(
    hourly: Mapping[dt.datetime, float], now: dt.datetime, lookback_hours: int
) -> tuple[list[list[float]], int]:
    """Past hourly values grouped by hour of day, from the lookback window clipped to the data."""
    if not hourly:
        return [[] for _ in range(24)], 0
    end = _floor_hour(now)
    first = min(hourly)
    start = max(first, end - HOUR * lookback_hours)
    by_hod: list[list[float]] = [[] for _ in range(24)]
    total = 0
    t = start
    while t < end:
        by_hod[t.hour].append(hourly.get(t, 0.0))
        total += 1
        t += HOUR
    return by_hod, total


def montecarlo_forecast(
    hourly: Mapping[dt.datetime, float],
    used: float,
    limit: float,
    now: dt.datetime,
    reset: dt.datetime | None,
    lookback_hours: int = 168,
    n: int = 2000,
    seed: int = 0,
) -> dict:
    """Probability that the pool is exhausted before ``reset``, with exhaustion-time percentiles.

    Each future hour is drawn at random from the same hour of day within the last
    ``lookback_hours`` of history, ``n`` times over, until the pool runs out or ``reset`` arrives.
    Book ch.15 asks for a distribution, not one date, and leaves the sampling method open.
    Design decision (ours): sample by hour of day; sample past hours as they are (no trimming);
    when ``reset`` is unknown, simulate a 14-day horizon; ignore a final partial hour before reset.

    ``exhaust_at`` holds the p50, p85 and p95 of the exhaustion time over all ``n`` runs, where a
    run that never exhausts counts as "later than everything". A percentile is ``None`` when fewer
    than that share of runs reached the limit, so a date is only ever given with a probability of at
    least that size. ``exhaust_prob_before_reset`` is always present next to the dates. It is
    ``None`` (and every date ``None``) only when there is no history to sample from.
    """
    if n <= 0:
        raise ValueError("n must be greater than 0")
    out = {
        "label": "montecarlo",
        "exhaust_prob_before_reset": None,
        "exhaust_at": {"p50": None, "p85": None, "p95": None},
        "n": n,
        "seed": seed,
        "lookback_hours": lookback_hours,
        "samples": 0,
    }
    if limit <= 0:
        return out
    base = _ceil_hour(now)
    if used >= limit:
        out["exhaust_prob_before_reset"] = 1.0
        out["exhaust_at"] = {"p50": now, "p85": now, "p95": now}
        return out
    by_hod, total = _samples_by_hour_of_day(hourly, now, lookback_hours)
    out["samples"] = total
    if total == 0:
        return out
    pooled = [v for lst in by_hod for v in lst]
    horizon_end = reset if reset is not None else base + dt.timedelta(hours=FORECAST_HORIZON_HOURS)
    future_hours = 0
    while base + HOUR * (future_hours + 1) <= horizon_end:
        future_hours += 1
    # An hour of day without samples (lookback shorter than a day) falls back to every sampled hour.
    pools = [by_hod[(base + HOUR * k).hour] or pooled for k in range(future_hours)]

    rand = random.Random(seed).random
    hit_hours: list[float] = []
    for _ in range(n):
        s = used
        for k in range(future_hours):
            pool = pools[k]
            v = pool[int(rand() * len(pool))]
            if s + v >= limit:
                hit_hours.append(k + (limit - s) / v)
                break
            s += v
    hit_hours.sort()
    out["exhaust_prob_before_reset"] = len(hit_hours) / n
    for name, q in (("p50", 0.5), ("p85", 0.85), ("p95", 0.95)):
        rank = max(1, math.ceil(round(q * n, 9)))
        if rank <= len(hit_hours):
            out["exhaust_at"][name] = base + dt.timedelta(hours=hit_hours[rank - 1])
    return out


def stability(hourly: Mapping[dt.datetime, float], now: dt.datetime) -> dict:
    """Last 7 days of usage against the 7 days before them.

    ``label`` is ``rising`` above +25%, ``falling`` below -25%, else ``stable``. The +-25%
    threshold is our rule, not the book's. The book (ch.17) only says to forecast from a stable
    system. ``unknown`` (our addition) means there are not 14 days of history to compare.
    """
    end = _floor_hour(now)
    week = HOUR * 168
    if not hourly or min(hourly) > end - 2 * week:
        return {"ratio": None, "label": "unknown", "last_7d": None, "previous_7d": None}
    last = sum(hourly.get(end - HOUR * k, 0.0) for k in range(1, 169))
    prev = sum(hourly.get(end - week - HOUR * k, 0.0) for k in range(1, 169))
    if prev == 0:
        label = "rising" if last > 0 else "stable"
        return {"ratio": None, "label": label, "last_7d": last, "previous_7d": prev}
    ratio = last / prev
    if ratio > 1 + STABILITY_THRESHOLD:
        label = "rising"
    elif ratio < 1 - STABILITY_THRESHOLD:
        label = "falling"
    else:
        label = "stable"
    return {"ratio": ratio, "label": label, "last_7d": last, "previous_7d": prev}


def beta_quantile(k: int, n: int, q: float) -> float:
    """Quantile ``q`` of Beta(1 + k, 1 + n - k): the posterior of a rate after ``k`` hits in ``n`` trials.

    Uniform prior; our choice. Exact with the stdlib, no sampling: for integer a, b the Beta CDF is
    ``I_x(a, b) = P(Binomial(a + b - 1, x) >= a)``. The quantile is found by bisection to 1e-6.
    """
    a, trials = 1 + k, n + 1

    def cdf(x: float) -> float:
        return sum(math.comb(trials, j) * x**j * (1 - x) ** (trials - j) for j in range(a, trials + 1))

    lo, hi = 0.0, 1.0
    while hi - lo > 1e-6:
        mid = (lo + hi) / 2
        if cdf(mid) < q:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def calibration(rows: Iterable[tuple[float | bool, bool]]) -> dict:
    """Brier score and a predicted-probability table for ``(probability, outcome)`` rows.

    A baseline boolean prediction counts as probability 1.0 (``True``) or 0.0 (``False``).
    ``brier`` is the mean squared error between probability and outcome (0 is perfect, 0.25 is
    what a constant 0.5 scores). Each bucket gives the mean predicted probability, the observed rate
    and the count, plus ``ci90``, the 5% and 95% quantiles of Beta(1 + k, 1 + n - k) for k observed hits
    in n rows (uniform prior; our choice). Buckets are ``CALIBRATION_BINS`` equal-width bins (our choice); empty ones are
    left out.
    """
    pairs = []
    for p, outcome in rows:
        p = float(p)
        if not 0.0 <= p <= 1.0:
            raise ValueError("probability must be within [0, 1]")
        pairs.append((p, 1.0 if outcome else 0.0))
    if not pairs:
        return {"n": 0, "brier": None, "buckets": []}
    brier = sum((p - o) ** 2 for p, o in pairs) / len(pairs)
    grouped: dict[int, list[tuple[float, float]]] = defaultdict(list)
    for p, o in pairs:
        grouped[min(int(p * CALIBRATION_BINS), CALIBRATION_BINS - 1)].append((p, o))
    buckets = []
    for i in sorted(grouped):
        g = grouped[i]
        buckets.append({
            "lo": i / CALIBRATION_BINS,
            "hi": (i + 1) / CALIBRATION_BINS,
            "n": len(g),
            "predicted_mean": sum(p for p, _ in g) / len(g),
            "observed_rate": sum(o for _, o in g) / len(g),
            "ci90": [beta_quantile(k := int(sum(o for _, o in g)), len(g), 0.05),
                     beta_quantile(k, len(g), 0.95)],
        })
    return {"n": len(pairs), "brier": brier, "buckets": buckets}


def percentile_caps(totals_by_user: Mapping[str, float], q: float = 0.85) -> dict:
    """A per-user cap at the nearest-rank ``q`` percentile of per-user totals.

    Every user counts, heavy outliers included. The book (ch.10-12) sets service-level targets at
    the 85th percentile. Using it as a usage cap is our application of it.
    """
    cap = nearest_rank(totals_by_user.values(), q)
    over = sorted(u for u, v in totals_by_user.items() if cap is not None and v > cap)
    return {"q": q, "cap": cap, "n_users": len(totals_by_user), "users_over_cap": over}


def intervention(age_pct_reached: float, sla_pct: float = 85.0) -> float:
    """Chance an in-flight item still breaks an SLA, given its age reached a percentile.

    Book ch.12 (p.197-198): with an 85th-percentile SLA a new item breaks it 15% of the time. Once
    its age reaches the 50th percentile that is 30%, and at the 70th it is 50%.
    The general formula ``(1 - sla) / (1 - reached)`` is our derivation. It reproduces those three
    numbers. At or past the SLA percentile the item has already broken it, so the result is 1.0.
    Percentiles are given as 0-100.
    """
    if not 0.0 <= age_pct_reached <= 100.0 or not 0.0 < sla_pct <= 100.0:
        raise ValueError("percentiles must be within [0, 100]")
    if age_pct_reached >= sla_pct:
        return 1.0
    return (1 - sla_pct / 100.0) / (1 - age_pct_reached / 100.0)


def cost_per_outcome(
    tokens_by_day: Mapping[dt.date, float], merged_by_day: Mapping[dt.date, int]
) -> list[dict]:
    """Tokens spent per merged change, per ISO week (Monday start), oldest week first.

    ``tokens_per_merged`` is ``None`` for a week with no merges, never infinity.
    """
    weeks: dict[dt.date, list[float]] = defaultdict(lambda: [0.0, 0])
    for day, tokens in tokens_by_day.items():
        weeks[day - dt.timedelta(days=day.weekday())][0] += tokens
    for day, merged in merged_by_day.items():
        weeks[day - dt.timedelta(days=day.weekday())][1] += merged
    return [
        {
            "week": week,
            "tokens": tokens,
            "merged": merged,
            "tokens_per_merged": tokens / merged if merged > 0 else None,
        }
        for week, (tokens, merged) in sorted(weeks.items())
    ]


SRE_RULES = ((1, 14.4, None), (6, 6.0, None), (72, 1.0, 6))


def sre_multiwindow(hourly, now: dt.datetime, limit: float, period_hours: int) -> bool:
    """Alarm by the SRE multiwindow, multi-burn-rate method (SRE Workbook, "Alerting on SLOs").

    Budget is the pool ``limit`` over ``period_hours`` (168 weekly, 5 rolling). The burn rate over the last
    ``w`` hours is ``(usage in w hours / w) / (limit / period_hours)``. Alarm when any rule fires: burn rate
    over 1h above 14.4; over 6h above 6; or over 72h above 1 together with over 6h above 1.

    Weakened from the book: the data is hourly, so the 5-minute and 30-minute short windows are dropped.
    The 6h window is the short window of the 72h rule (1/12 of 72h). The 1h and 6h rules fire alone.
    """
    if limit <= 0 or period_hours <= 0:
        raise ValueError("limit and period_hours must be positive")
    allowed = limit / period_hours

    def burn(w: int) -> float:
        used = sum(hourly.get(now - dt.timedelta(hours=i), 0.0) for i in range(1, w + 1))
        return used / w / allowed

    return any(burn(w) > rate and (short is None or burn(short) > 1.0) for w, rate, short in SRE_RULES)
