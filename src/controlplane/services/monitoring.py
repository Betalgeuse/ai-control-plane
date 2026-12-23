"""Cloud Monitoring time series helpers (per-model token counts and invocations)."""

from __future__ import annotations

import datetime as dt
import logging
import urllib.parse

from ..gcp import GcpError
from . import base as _base
from .base import iso, parse_rfc3339, to_int

LOG = logging.getLogger("controlplane.monitoring")

TOKEN_METRIC = "aiplatform.googleapis.com/publisher/online_serving/token_count"
INVOCATION_METRIC = "aiplatform.googleapis.com/publisher/online_serving/model_invocation_count"
MONITORING_URL = "https://monitoring.googleapis.com/v3/projects/%s/timeSeries"
MAX_MONITORING_PROJECTS = 10


def _point_value(point):
    value = point.get("value") or {}
    if "int64Value" in value:
        return to_int(value["int64Value"])
    if "doubleValue" in value:
        try:
            return float(value["doubleValue"])
        except (TypeError, ValueError):
            return 0
    return 0


def _project_time_series(ctx, project, metric, group_by, start, end, max_pages=20, _truncated=None):
    project = str(project or "").strip()
    if not project:
        return []
    url = MONITORING_URL % urllib.parse.quote(project, safe="")
    params = [
        ("filter", 'metric.type="%s"' % metric),
        ("interval.startTime", iso(start)),
        ("interval.endTime", iso(end)),
        ("aggregation.alignmentPeriod", "86400s"),
        ("aggregation.perSeriesAligner", "ALIGN_SUM"),
        ("aggregation.crossSeriesReducer", "REDUCE_SUM"),
        ("pageSize", "1000"),
    ]
    params += [("aggregation.groupByFields", g) for g in group_by]
    out = []
    token = None
    from .. import timeutil
    tz = timeutil.get_zone(ctx.tz_name)
    for _ in range(max_pages):
        page_params = list(params) + ([("pageToken", token)] if token else [])
        payload, _ = _base.request_get(ctx, url, params=page_params, timeout=45)
        for series in payload.get("timeSeries") or []:
            labels = {"resource.label.project_id": project}
            labels.update({"resource.label." + k: v for k, v in ((series.get("resource") or {}).get("labels") or {}).items()})
            labels.update({"metric.label." + k: v for k, v in ((series.get("metric") or {}).get("labels") or {}).items()})
            points = []
            for point in series.get("points") or []:
                end_time = parse_rfc3339((point.get("interval") or {}).get("endTime"))
                if end_time is None:
                    continue
                day = (end_time - dt.timedelta(seconds=1)).astimezone(tz).date()
                points.append((day, _point_value(point)))
            out.append((labels, points))
        token = payload.get("nextPageToken")
        if not token:
            break
    if token:
        if _truncated is not None:
            _truncated.append(project)
        else:
            ctx.warn("monitoring:%s:%s" % (project, metric), "truncated",
                     "Cloud Monitoring series for %s exceeded the %d-page limit; results may be incomplete."
                     % (metric.rsplit("/", 1)[-1], max_pages))
    return out


def time_series(ctx, metric, group_by, start, end, max_pages=20):
    """Daily ALIGN_SUM/REDUCE_SUM series across scanned projects. Returns list of (labels dict, [(day, value)])."""
    projects, total_projects, truncated = _base.rest_fanout_projects(ctx, limit=MAX_MONITORING_PROJECTS)
    if truncated:
        _base.warn_rest_truncated(ctx, "monitoring:%s" % metric, len(projects), total_projects,
                                  "Cloud Monitoring (%s)" % metric.rsplit("/", 1)[-1])

    projects = [str(p).strip() for p in projects if isinstance(p, str) and p.strip()]
    if not projects:
        primary = str(getattr(ctx, "project", "") or "").strip()
        if not primary:
            return []
        projects = [primary]

    def load():
        trunc_projects = []
        if len(projects) == 1:
            return _project_time_series(ctx, projects[0], metric, group_by, start, end, max_pages=max_pages,
                                        _truncated=trunc_projects), [], trunc_projects
        tasks = {proj: (lambda p=proj: _project_time_series(ctx, p, metric, group_by, start, end, max_pages=max_pages,
                                                            _truncated=trunc_projects))
                 for proj in projects}
        res = ctx.run(tasks)
        out = []
        failed = []
        for proj in projects:
            ok, value = res[proj]
            if not ok:
                if proj == ctx.project:
                    raise value
                failed.append((proj, value))
                continue
            out.extend(value)
        return out, failed, sorted(set(trunc_projects))

    cache = getattr(getattr(ctx, "app", None), "cache", None)
    if cache is not None:
        key = ("mon_ts", ctx.version, tuple(projects), metric, tuple(group_by), iso(start), iso(end), max_pages)
        ttl = int(ctx.settings["server"].get("cache_ttl_seconds") or 120)
        kwargs = {"cacheable": lambda r: not r[1]}
        if _base._is_refresh_requested(ctx):  # pylint: disable=protected-access
            kwargs["fresh"] = True
        val, _ = cache.get_or_compute(key, ttl, load, **kwargs)
        out, failed, trunc_projects = val
    else:
        out, failed, trunc_projects = load()
    for proj in trunc_projects:
        ctx.warn("monitoring:%s:%s" % (proj, metric), "truncated",
                 "Cloud Monitoring series for %s exceeded the %d-page limit; results may be incomplete."
                 % (metric.rsplit("/", 1)[-1], max_pages))
    if failed:
        if len(failed) <= 3:
            for proj, err in failed:
                if isinstance(err, GcpError):
                    ctx.warn_error("monitoring:%s:%s" % (proj, metric), err, "Cloud Monitoring (%s)" % proj)
                else:
                    ctx.warn("monitoring:%s:%s" % (proj, metric), "upstream_unavailable",
                             "Cloud Monitoring could not be read for project %s." % proj)
        else:
            sample = ", ".join(p for p, _ in failed[:5])
            ctx.warn("monitoring:%s" % metric, "upstream_unavailable",
                     "Cloud Monitoring could not be read for %d project(s) (%s)." % (len(failed), sample))
    return out


def token_counts(ctx, start, end):
    """Returns ({model_user_id: {"input": {day: v}, "output": {...}, "cached": {...}, "total": {...}}}, split)."""
    split = True
    try:
        series = time_series(ctx, TOKEN_METRIC, ["resource.label.model_user_id", "metric.label.type"], start, end)
    except GcpError as err:
        if err.kind != "invalid":
            raise
        split = False
        series = time_series(ctx, TOKEN_METRIC, ["resource.label.model_user_id"], start, end)
    out = {}
    for labels, points in series:
        model = labels.get("resource.label.model_user_id")
        if not model:
            continue
        kind = (labels.get("metric.label.type") or "").lower()
        bucket = "cached" if "cach" in kind else ("input" if "input" in kind else ("output" if "output" in kind
                                                                                   else "other"))
        entry = out.setdefault(model, {"input": {}, "output": {}, "cached": {}, "other": {}, "total": {}})
        for day, value in points:
            entry[bucket][day] = entry[bucket].get(day, 0) + value
            entry["total"][day] = entry["total"].get(day, 0) + value
    return out, split


def invocation_counts(ctx, start, end):
    """Returns {model_user_id: {"invocations": n, "errors": n, "daily": {day: n}, "dailyErrors": {day: n}}}."""
    series = time_series(ctx, INVOCATION_METRIC, ["resource.label.model_user_id", "metric.label.response_code"],
                         start, end)
    out = {}
    for labels, points in series:
        model = labels.get("resource.label.model_user_id")
        if not model:
            continue
        code = str(labels.get("metric.label.response_code") or "").strip()
        is_error = bool(code) and not code.startswith("2") and code.upper() not in ("OK", "0")
        entry = out.setdefault(model, {"invocations": 0, "errors": 0, "daily": {}, "dailyErrors": {}})
        for day, value in points:
            entry["invocations"] += value
            entry["daily"][day] = entry["daily"].get(day, 0) + value
            if is_error:
                entry["errors"] += value
                entry["dailyErrors"][day] = entry["dailyErrors"].get(day, 0) + value
    return out


def active_months(ctx, days=180):
    """Set of YYYY-MM strings with non-zero Gemini Platform token metrics in Cloud Monitoring (1 reduced series)."""
    from .. import timeutil
    today = timeutil.today_in(ctx.tz_name)
    rng = timeutil.DateRange(today - dt.timedelta(days=max(30, int(days)) - 1), today, "day", ctx.tz_name)
    series = time_series(ctx, TOKEN_METRIC, [], rng.start_ts(), rng.end_ts(), max_pages=2)
    months = set()
    for _labels, points in series:
        for day, value in points:
            if value and value > 0:
                months.add(day.strftime("%Y-%m"))
    return months


# ---------------------------------------------------------------------------
# Per-series reads and distributions (per-agent views)
# ---------------------------------------------------------------------------

DESCRIPTORS_URL = "https://monitoring.googleapis.com/v3/projects/%s/metricDescriptors"


def metric_types(ctx, project, prefix, max_pages=5):
    """{metric type: {"kind", "valueType"}} for the metric descriptors of `project` whose type starts with `prefix`."""
    project = str(project or "").strip()
    if not project:
        return {}
    params = [("filter", 'metric.type = starts_with("%s")' % prefix), ("pageSize", "1000")]
    out = {}
    token = None
    for _ in range(max_pages):
        page_params = list(params) + ([("pageToken", token)] if token else [])
        payload, _ = ctx.gcp.request("GET", DESCRIPTORS_URL % urllib.parse.quote(project, safe=""),
                                     quota_project=ctx.quota_project, params=page_params, timeout=30)
        for desc in payload.get("metricDescriptors") or []:
            if isinstance(desc, dict) and desc.get("type"):
                out[desc["type"]] = {"kind": desc.get("metricKind"), "valueType": desc.get("valueType")}
        token = payload.get("nextPageToken")
        if not token:
            break
    if token:
        ctx.warn("monitoring:%s:descriptors" % project, "truncated",
                 "Cloud Monitoring metric descriptors for %s exceeded the %d-page limit; results may be incomplete."
                 % (project, max_pages))
    return out


def _aligned_value(point):
    value = point.get("value") or {}
    if isinstance(value.get("distributionValue"), dict):
        return value["distributionValue"]
    return _point_value(point)


def aligned_series(ctx, project, flt, start, end, aligner, max_pages=10):
    """Daily aligned series of one project with no cross-series reduction, so that callers can group by any label.

    `flt` is a Monitoring filter built from validated identifiers only. Returns
    [{"metric": {label: value}, "resource": {label: value}, "points": [(local day, number | distribution dict)]}];
    distribution metrics yield the raw distributionValue of each day (see Distribution)."""
    project = str(project or "").strip()
    if not project:
        return []
    from .. import timeutil
    tz = timeutil.get_zone(ctx.tz_name)
    params = [("filter", flt), ("interval.startTime", iso(start)), ("interval.endTime", iso(end)),
              ("aggregation.alignmentPeriod", "86400s"), ("aggregation.perSeriesAligner", aligner),
              ("pageSize", "1000")]
    out = []
    token = None
    for _ in range(max_pages):
        page_params = list(params) + ([("pageToken", token)] if token else [])
        payload, _ = ctx.gcp.request("GET", MONITORING_URL % urllib.parse.quote(project, safe=""),
                                     quota_project=ctx.quota_project, params=page_params, timeout=45)
        for series in payload.get("timeSeries") or []:
            points = []
            for point in series.get("points") or []:
                end_time = parse_rfc3339((point.get("interval") or {}).get("endTime"))
                if end_time is None:
                    continue
                points.append(((end_time - dt.timedelta(seconds=1)).astimezone(tz).date(), _aligned_value(point)))
            out.append({"metric": dict((series.get("metric") or {}).get("labels") or {}),
                        "resource": dict((series.get("resource") or {}).get("labels") or {}), "points": points})
        token = payload.get("nextPageToken")
        if not token:
            break
    if token:
        ctx.warn("monitoring:%s" % project, "truncated",
                 "Cloud Monitoring aligned series for %s exceeded the %d-page limit; results may be incomplete."
                 % (project, max_pages))
    return out


def _bucket_bounds(options, index):
    """(lower, upper) bounds of histogram bucket `index`; None marks an open end (underflow or overflow bucket)."""
    if isinstance(options.get("explicitBuckets"), dict):
        bounds = [float(b) for b in options["explicitBuckets"].get("bounds") or []]
        lower = bounds[index - 1] if 0 < index <= len(bounds) else None
        upper = bounds[index] if index < len(bounds) else None
        return lower, upper
    if isinstance(options.get("exponentialBuckets"), dict):
        opt = options["exponentialBuckets"]
        finite = to_int(opt.get("numFiniteBuckets"))
        growth = float(opt.get("growthFactor") or 0)
        scale = float(opt.get("scale") or 0)
        if index == 0:
            return None, scale
        return scale * growth ** (index - 1), (scale * growth ** index if index <= finite else None)
    if isinstance(options.get("linearBuckets"), dict):
        opt = options["linearBuckets"]
        finite = to_int(opt.get("numFiniteBuckets"))
        width = float(opt.get("width") or 0)
        offset = float(opt.get("offset") or 0)
        if index == 0:
            return None, offset
        return offset + width * (index - 1), (offset + width * index if index <= finite else None)
    return None, None


class Distribution:
    """Sum of Cloud Monitoring distribution values: sample count, sum and merged histogram buckets.

    Percentiles are estimates: linear interpolation inside the bucket that holds the requested rank. All metrics
    read here are non-negative (durations, token counts, scores), so the underflow bucket starts at zero."""

    __slots__ = ("count", "total", "buckets")

    def __init__(self):
        self.count = 0
        self.total = 0.0
        self.buckets = {}

    def add(self, value):
        """Adds one distributionValue (dict). Other values are ignored."""
        if not isinstance(value, dict):
            return self
        count = to_int(value.get("count"))
        if count <= 0:
            return self
        try:
            mean = float(value.get("mean") or 0)
        except (TypeError, ValueError):
            mean = 0.0
        self.count += count
        self.total += mean * count
        options = value.get("bucketOptions") or {}
        for index, raw in enumerate(value.get("bucketCounts") or []):
            n = to_int(raw)
            if n > 0:
                key = _bucket_bounds(options, index)
                self.buckets[key] = self.buckets.get(key, 0) + n
        return self

    def merge(self, other):
        self.count += other.count
        self.total += other.total
        for key, n in other.buckets.items():
            self.buckets[key] = self.buckets.get(key, 0) + n
        return self

    def mean(self):
        return self.total / self.count if self.count else None

    def percentile(self, q):
        """Estimated q-quantile (0 < q <= 1), or None without samples."""
        if self.count <= 0:
            return None
        items = sorted(self.buckets.items(), key=lambda kv: float("-inf") if kv[0][0] is None else kv[0][0])
        total = sum(n for _, n in items)
        if total <= 0:
            return self.mean()
        target = q * total
        seen = 0
        for (lower, upper), n in items:
            if seen + n >= target:
                if lower is None and upper is None:
                    return self.mean()
                if upper is None:
                    return lower
                if lower is None:
                    lower = 0.0 if upper > 0 else upper
                return lower + (upper - lower) * max(0.0, min(1.0, (target - seen) / n))
            seen += n
        return self.mean()
