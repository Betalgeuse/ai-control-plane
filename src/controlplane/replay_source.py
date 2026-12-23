"""Where the forecast module reads usage from: a replay directory, else the Caps API.

``FORECAST_REPLAY_DIR`` names a directory with ``usage_hourly.json`` (``{"YYYY-MM-DDTHH": tokens}``, UTC) and
optionally ``merged_prs.json`` (``{"YYYY-MM-DD": count}``) and ``user_totals.json`` (``{"user": tokens}``). With it set
nothing else is read and no network call is made. Without it, hourly usage comes from the Caps API usage facts
(``services.caps_usage``). With neither, ``load_usage`` warns and returns ``None``.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import os

from . import caps_client
from .services import caps_usage
from .services.base import parse_rfc3339, to_float

LOG = logging.getLogger("controlplane.forecast")
ENV_VAR = "FORECAST_REPLAY_DIR"
SOURCE = "forecast"
UTC = dt.timezone.utc
HOUR = dt.timedelta(hours=1)


class ReplayError(ValueError):
    """A replay file is missing or malformed."""


def replay_dir(environ):
    value = (environ.get(ENV_VAR) or "").strip()
    return value or None


def _read_json(directory, name):
    path = os.path.join(directory, name)
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as err:
        raise ReplayError("%s could not be read: %s" % (name, err)) from err


def _number(value, name):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value or value < 0:
        raise ReplayError("%s holds a value that is not a non-negative number" % name)
    return float(value)


def load_hourly(directory):
    raw = _read_json(directory, "usage_hourly.json")
    if not isinstance(raw, dict) or not raw:
        raise ReplayError("usage_hourly.json is missing or empty")
    out = {}
    for key, value in raw.items():
        try:
            hour = dt.datetime.strptime(key, "%Y-%m-%dT%H").replace(tzinfo=UTC)
        except (TypeError, ValueError) as err:
            raise ReplayError("usage_hourly.json has a key that is not YYYY-MM-DDTHH: %r" % (key,)) from err
        out[hour] = _number(value, "usage_hourly.json")
    return out


def load_merged(directory):
    """{date: merged count} or None when the replay has no merged_prs.json."""
    raw = _read_json(directory, "merged_prs.json")
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ReplayError("merged_prs.json must be an object")
    try:
        return {dt.date.fromisoformat(k): int(_number(v, "merged_prs.json")) for k, v in raw.items()}
    except ValueError as err:
        raise ReplayError("merged_prs.json has a key that is not YYYY-MM-DD") from err


def load_user_totals(directory):
    """{user: tokens} or None when the replay has no user_totals.json."""
    raw = _read_json(directory, "user_totals.json")
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ReplayError("user_totals.json must be an object")
    return {str(k): _number(v, "user_totals.json") for k, v in raw.items()}


def caps_hourly(ctx):
    """Hourly tokens for the request range from the Caps API usage facts, or None after a warning."""
    got = caps_usage.facts(ctx, ctx.range, "surface")
    if got is None:
        return None
    if got["granularity"] != "hour":
        ctx.warn(caps_usage.source_label(caps_usage.FACTS_PATH), "forecast_needs_hourly",
                 "The forecast needs hourly usage, so the range must be at most 93 days.")
        return None
    hourly = {}
    for _day, item in got["rows"]:
        stamp = parse_rfc3339(item.get("bucket_start"))
        if stamp is None:
            continue
        hour = stamp.astimezone(UTC).replace(minute=0, second=0, microsecond=0)
        hourly[hour] = hourly.get(hour, 0.0) + (to_float(item.get("total_tokens")) or 0.0)
    return hourly


def load_usage(ctx):
    """``{"hourly", "source", "replay"}`` for this request, or None after a warning (never raises on bad data)."""
    directory = replay_dir(ctx.app.environ)
    if directory:
        try:
            hourly = load_hourly(directory)
        except ReplayError as err:
            LOG.warning("forecast replay unreadable: %s", err)
            ctx.warn(SOURCE, "forecast_replay_unreadable", "The replay data could not be read.")
            return None
        ctx.add_source("replay:usage_hourly")
        return {"hourly": hourly, "source": "replay", "replay": directory}
    hourly = caps_hourly(ctx) if _caps_configured(ctx) else None
    if hourly is None:
        if not _caps_configured(ctx):
            ctx.warn(SOURCE, "forecast_no_source",
                     "The forecast has no usage source: set FORECAST_REPLAY_DIR or configure the Caps API.")
        return None
    return {"hourly": hourly, "source": "caps_api", "replay": None}


def _caps_configured(ctx):
    return caps_client.client_for(ctx) is not None
