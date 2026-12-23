"""Quota-exhaustion forecast: probability of running out before the next reset, a calibration scorecard against the
straight-line baseline, per-user percentile caps and cost per merged change.

Four read-only handlers over ``forecast_core``. Usage comes from ``replay_source`` (a replay directory or the Caps API).
A figure with no source is null with a warning; a source that answered with no usage gives zeros and empty lists.
"""

from __future__ import annotations

import datetime as dt
import logging

from .. import forecast_backtest as bt
from .. import forecast_core as fc
from .. import replay_source as src
from ..httpkit import ApiError
from ..security import uid_for
from .base import iso, parse_rfc3339, to_float

LOG = logging.getLogger("controlplane.forecast")
POOLS = ("weekly", "rolling5h")
LIMIT_QUANTILE = 0.85      # default limit when none is given: the 85th percentile of past pool totals
SCORECARD_RUNS = 300       # Monte Carlo runs per point for the scorecard (the backtest tool uses 2000)
SCORECARD_SEED = 0
CAP_QUANTILE = 0.85
MC_RUNS = 2000
MC_SEED = 0


def _camel(key):
    head, *tail = str(key).split("_")
    return head + "".join(part.capitalize() for part in tail)


def _dates(value):
    """JSON-ready copy: datetimes and dates become ISO strings and snake_case keys become camelCase."""
    if isinstance(value, dict):
        return {_camel(k): _dates(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_dates(v) for v in value]
    if isinstance(value, dt.datetime):
        return iso(value)
    if isinstance(value, dt.date):
        return value.isoformat()
    return value


def _now(ctx, hourly, source):
    raw = (ctx.params.get("now") or "").strip()
    if raw:
        stamp = parse_rfc3339(raw if "T" in raw else raw + "T00:00:00Z")
        if stamp is None:
            raise ApiError("bad_request", "Parameter 'now' must be an RFC 3339 time.")
        return stamp.astimezone(dt.timezone.utc).replace(minute=0, second=0, microsecond=0)
    if source == "replay":
        return max(hourly) + bt.HOUR
    return dt.datetime.now(dt.timezone.utc).replace(minute=0, second=0, microsecond=0)


def _pool_param(ctx):
    pool = (ctx.params.get("pool") or "weekly").strip().lower()
    if pool not in POOLS:
        raise ApiError("bad_request", "Parameter 'pool' must be one of: %s." % ", ".join(POOLS))
    return pool


def _current_pool(hourly, now, pool):
    """(start, reset) of the pool open at ``now``, or None when no rolling window is open."""
    if pool == "weekly":
        start = (now - dt.timedelta(days=now.weekday())).replace(hour=0)
        return start, start + bt.HOUR * bt.WEEK_HOURS
    closes = None
    start = None
    for t in sorted(h for h in hourly if h < now):
        if hourly[t] > 0 and (closes is None or t >= closes):
            start, closes = t, t + bt.HOUR * bt.POOL_HOURS
    if closes is not None and start < now < closes:
        return start, closes
    return None


def _limit(ctx, hourly, pool):
    """(limit, how it was chosen) or (None, None) after a warning."""
    raw = (ctx.params.get("limit") or "").strip()
    if raw:
        value = to_float(raw)
        if value is None or value <= 0:
            raise ApiError("bad_request", "Parameter 'limit' must be a positive number of tokens.")
        return value, "request"
    pools = bt.weekly_pools(hourly) if pool == "weekly" else bt.rolling_pools(hourly)
    totals = [bt.span_sum(hourly, s, e) for s, e in pools]
    if ctx.app is not None and totals and src.replay_dir(ctx.app.environ):
        return fc.nearest_rank(totals, LIMIT_QUANTILE), "p85 of past pool totals"
    ctx.warn(src.SOURCE, "forecast_limit_missing", "The pool limit is unknown: pass limit=<tokens>.")
    return None, None


def exhaustion(ctx):
    pool = _pool_param(ctx)
    out = {"pool": pool, "limit": None, "limitBasis": None, "used": None, "now": None, "reset": None,
           "stability": None, "baseline": None, "montecarlo": None}
    usage = src.load_usage(ctx)
    if usage is None:
        return out
    hourly = usage["hourly"]
    now = _now(ctx, hourly, usage["source"])
    out["now"] = iso(now)
    out["stability"] = _dates(fc.stability(hourly, now))
    window = _current_pool(hourly, now, pool)
    if window is None:
        ctx.warn(src.SOURCE, "forecast_no_open_pool", "No 5-hour window is open at this time, so there is nothing to forecast.")
        return out
    start, reset = window
    limit, basis = _limit(ctx, hourly, pool)
    out.update({"reset": iso(reset), "limit": limit, "limitBasis": basis})
    used = bt.span_sum(hourly, start, now)
    out["used"] = used
    if limit is None:
        return out
    out["baseline"] = _dates(fc.linear_forecast(hourly, used, limit, now, reset))
    out["montecarlo"] = _dates(fc.montecarlo_forecast(hourly, used, limit, now, reset, 168, MC_RUNS, MC_SEED))
    return _dates(out)


def scorecard(ctx):
    pool = _pool_param(ctx)
    out = {"pool": pool, "mode": "prior", "rows": None}
    usage = src.load_usage(ctx)
    if usage is None:
        return out
    hourly = usage["hourly"]
    results = bt.run(hourly, SCORECARD_RUNS, SCORECARD_SEED, "prior")
    kind = "weekly" if pool == "weekly" else "rolling"
    out["rows"] = [{"limit": r["limit_name"], "method": r["method"], "points": r["points"], "weeks": r["weeks"],
                    "accuracy": r["accuracy"], "brier": r["brier"], "misses": r["misses"],
                    "falseAlarms": r["false_alarms"], "buckets": r["buckets"]}
                   for r in results if r["pool"].startswith(kind)]
    return _dates(out)


def caps(ctx):
    out = {"q": CAP_QUANTILE, "cap": None, "users": None, "usersOverCap": None,
           "intervention": [{"agePct": age, "violationProbability": fc.intervention(age)}
                            for age in (0, 50, 70, 85)]}
    totals = _user_totals(ctx)
    if totals is None:
        return out
    res = fc.percentile_caps(totals, out["q"])
    out.update({"cap": res["cap"], "users": res["n_users"],
                "usersOverCap": [uid_for(u) for u in res["users_over_cap"]]})
    return _dates(out)


def _user_totals(ctx):
    directory = src.replay_dir(ctx.app.environ)
    if directory:
        try:
            totals = src.load_user_totals(directory)
        except src.ReplayError as err:
            LOG.warning("forecast replay unreadable: %s", err)
            ctx.warn(src.SOURCE, "forecast_replay_unreadable", "The replay data could not be read.")
            return None
        if totals is None:
            ctx.warn(src.SOURCE, "forecast_users_unavailable", "The replay data has no per-user totals.")
        else:
            ctx.add_source("replay:user_totals")
        return totals
    from ..services import caps_usage
    got = caps_usage.user_rows(ctx, ctx.range)
    if got is None:
        ctx.warn(src.SOURCE, "forecast_no_source",
                 "The forecast has no usage source: set FORECAST_REPLAY_DIR or configure the Caps API.")
        return None
    return {email: to_float(row.get("total_tokens")) or 0.0 for email, row in got["rows"].items()}


def outcomes(ctx):
    out = {"weeks": None}
    usage = src.load_usage(ctx)
    if usage is None:
        return out
    merged = None
    if usage["replay"]:
        try:
            merged = src.load_merged(usage["replay"])
        except src.ReplayError as err:
            LOG.warning("forecast replay unreadable: %s", err)
            ctx.warn(src.SOURCE, "forecast_replay_unreadable", "The replay data could not be read.")
    if merged is None:
        ctx.warn(src.SOURCE, "forecast_merges_unavailable", "No merged pull request counts are available.")
        return out
    tokens = {}
    for hour, value in usage["hourly"].items():
        tokens[hour.date()] = tokens.get(hour.date(), 0.0) + value
    out["weeks"] = _dates(fc.cost_per_outcome(tokens, merged))
    return out
