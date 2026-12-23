"""Gemini Enterprise WTU pools and per-person quota status, read from the Caps API (v1.6 WTU endpoints).

- GET /api/v1/governance/antigravity/wtu: every managed project's weekly WTU pool (usage, limit, next refill, refill
  schedule, burn-rate forecast) plus the cap policy's settlement window (to show whether caps follow the pool clock,
  period = wtu_cycle). `?as_of=` forwards a point-in-time view.
- GET /api/v1/governance/antigravity/quota-status?email=: one person's self-service quota status (personal cap, pools,
  reset times, limiting factor, warning level, block reason and contact).

Both are plain reads; Caps API failures surface as the usual caps_api_* errors (503) handled by the page.
"""

from __future__ import annotations

import datetime as dt
import re

from .. import config, identity
from ..caps_client import CapsApiError, api_error_for
from ..httpkit import ApiError
from . import caps_governance

POOLS_PATH = "/v1/wtu/pools"
QUOTA_STATUS_PATH = "/v1/users/{email}/quota-status"
ENDPOINTS = (("GET", POOLS_PATH), ("GET", QUOTA_STATUS_PATH))
_AS_OF_RE = re.compile(
    r"^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])"
    r"[Tt](?:[01]\d|2[0-3]):[0-5]\d(?::[0-5]\d)?(?:\.\d{1,9})?"
    r"(?:[Zz]|[+-](?:[01]\d|2[0-3]):[0-5]\d)\Z"
)
_EMAIL_RE = re.compile(r"^[^@\s]{1,128}@[A-Za-z0-9.-]{1,253}\Z")


def _params(ctx) -> dict:
    return getattr(ctx, "params", None) or {}


def _display_tz(params, settings) -> str:
    """The IANA zone a WTU cycle preview is shown in: the page's `tz` parameter (the setting being edited), else the
    Caps current_window.timezone / saved cap reset zone, else the workspace zone, else UTC. Invalid values fall through."""
    from .. import timeutil
    ag = ((settings or {}).get("governance") or {}).get("antigravity") or {}
    workspace = (settings or {}).get("workspace") or {}
    for cand in (params.get("tz"), ag.get("_caps_window_timezone"), ag.get("reset_timezone"), workspace.get("timezone")):
        if isinstance(cand, str) and cand and timeutil.valid_timezone(cand):
            return cand
    return "UTC"


def pools(ctx):
    """GET /api/v1/governance/antigravity/wtu?as_of=&fresh="""
    client = caps_governance._require_client(ctx)  # pylint: disable=protected-access
    params = _params(ctx)
    query = {"include": "users"}
    as_of = str(params.get("as_of") or "").strip()
    if as_of:
        if not _AS_OF_RE.match(as_of) or _parse(as_of) is None:
            raise ApiError("bad_request", "as_of must be an RFC 3339 time, e.g. 2026-12-04T09:00:00Z.")
        query["as_of"] = as_of
    fresh = (
        str(params.get("fresh") or "").strip().lower() in ("1", "true", "yes")
        or str(params.get("refresh") or "").strip().lower() in ("1", "true", "yes")
    )
    if fresh:
        query["fresh"] = "true"
    batch = {
        "pools": lambda: client.get(POOLS_PATH, query, fresh=fresh or bool(as_of)),
        "policy": lambda: client.get(caps_governance.POLICY_PATH, fresh=fresh),
    }
    res = client.run_parallel(batch)
    ok, data = res.get("pools", (False, None))
    if not ok:
        if isinstance(data, CapsApiError) and data.status == 404:
            raise ApiError("not_found", "The connected Caps API has no WTU endpoints yet. Upgrade it to v1.6 or later.")
        raise api_error_for(data) if isinstance(data, CapsApiError) else ApiError("unavailable", "WTU pools could not be read.")
    pools_payload = getattr(data, "data", data) or {}
    pol_ok, pol = res.get("policy", (False, None))
    policy = getattr(pol, "data", pol) if pol_ok else None
    window = (policy or {}).get("current_window") or {}
    return {
        "asOf": as_of or None,
        "projects": pools_payload.get("data") or [],
        "summary": pools_payload.get("summary") or {},
        "truncated": bool(pools_payload.get("truncated")),
        "policy": {
            "period": (policy or {}).get("period"),
            "costCap": (policy or {}).get("cost_cap"),
            "currency": (policy or {}).get("currency"),
            "enforcementMode": (policy or {}).get("enforcement_mode"),
            "windowStart": window.get("start"),
            "nextReset": window.get("next_reset"),
            "windowSource": window.get("source"),
            "anchorProject": window.get("anchor_project"),
            "anchorEdition": window.get("anchor_edition"),
        } if policy else None,
    }


def pools_viewer_view(data):
    """GET /api/v1/governance/antigravity/wtu for viewers and guests: summary-only view that omits per-project
    IDs, per-user lists, and anchorProject without mutating the cached payload."""
    if not isinstance(data, dict):
        return data
    out = dict(data)
    out["projects"] = []
    out["adminOnly"] = True
    summary = data.get("summary")
    if isinstance(summary, dict):
        out["summary"] = {
            k: v for k, v in summary.items()
            if k not in ("users", "projects", "by_project", "byProject", "anchor_project", "anchorProject")
        }
    policy = data.get("policy")
    if isinstance(policy, dict):
        pol = dict(policy)
        pol["anchorProject"] = None
        out["policy"] = pol
    return out


def quota_status(ctx):
    """GET /api/v1/governance/antigravity/quota-status?email="""
    client = caps_governance._require_client(ctx)  # pylint: disable=protected-access
    raw = str(_params(ctx).get("email") or "").strip().lower()
    parsed = identity.parse(raw)
    if parsed is not None and parsed.kind == identity.WORKFORCE:
        email = parsed.key
    elif _EMAIL_RE.match(raw):
        email = raw
    else:
        raise ApiError("bad_request", "Enter a valid email address.")
    try:
        reply = client.get(QUOTA_STATUS_PATH.replace("{email}", client.quote(email)), {"fresh": "true"}, fresh=True)
    except CapsApiError as err:
        if err.status == 404:
            raise ApiError("not_found", "The connected Caps API has no quota status endpoint yet. Upgrade it to v1.6 "
                                        "or later.") from err
        raise api_error_for(err) from err
    return getattr(reply, "data", reply)


WEEK = dt.timedelta(days=7)


def _parse(ts):
    if not ts:
        return None
    text = str(ts).strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    # Truncate sub-microsecond fractional digits (up to 9 allowed by RFC 3339) for Python fromisoformat.
    text = re.sub(r"\.(\d{6})\d+", r".\1", text)
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed


def _iso(t):
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if t else None


def cycle_preview(ctx, settings):
    """GET .../period-preview?period=wtu_cycle: the current and next cap periods aligned to the Gemini Enterprise WTU
    pool of the anchor project ({"periods", "source", "anchorProject", "edition", ...}). Falls back to a weekly calendar
    preview (source=fallback_weekly) while no pool clock is known or the Caps API has no WTU endpoints."""
    params = _params(ctx)
    ag = ((settings or {}).get("governance") or {}).get("antigravity") or {}
    edition = str(params.get("wtuEdition") or ag.get("wtu_edition") or "auto").lower()
    location = str(params.get("wtuLocation") if params.get("wtuLocation") is not None
                   else ag.get("wtu_location") or "").strip().lower()
    anchor = str(params.get("wtuAnchorProject") if params.get("wtuAnchorProject") is not None
                 else ag.get("wtu_anchor_project") or "").strip().lower()
    if anchor and not config.valid_project(anchor):
        raise ApiError("bad_request", "Parameter 'wtuAnchorProject' must be a project ID.")
    now = dt.datetime.now(dt.timezone.utc)
    pool, project = None, anchor or None
    client = caps_governance._require_client(ctx)  # pylint: disable=protected-access
    try:
        reply = client.get(POOLS_PATH, {"project": anchor} if anchor else {})
        data = getattr(reply, "data", reply) or {}
        items = data.get("data") or []
        if not anchor and items:
            items = [next((it for it in items if it.get("pools")), items[0])]
        for item in items:
            cands = [p for p in item.get("pools") or [] if p.get("window_start")]
            if edition in ("plus", "standard"):
                cands = [p for p in cands if p.get("edition") == edition] or cands
            if location:
                cands = [p for p in cands if str(p.get("location") or "").strip().lower() == location] or cands
            cands.sort(key=lambda p: (not p.get("active"), p.get("edition") != "plus",
                                      -(p.get("utilization_pct") or 0.0)))
            if cands:
                # The Caps API names the pool its clock follows (the main one: a small side pool never takes it over).
                named = [p for p in cands if "%s|%s" % (p.get("edition"), p.get("location")) == item.get("clock_anchor")]
                pool, project = (named or cands)[0], item.get("project_id")
                break
    except CapsApiError:
        pool = None
    start = _parse((pool or {}).get("window_start"))
    if start is not None:
        weeks = int((now - start) // WEEK)
        if weeks >= 1:
            start += weeks * WEEK
        periods = [{"start": _iso(start + i * WEEK), "end": _iso(start + (i + 1) * WEEK)} for i in range(3)]
        # The pool clock is an absolute instant (UTC); `timezone` is the zone the page renders it in. It used to be
        # fixed to UTC, so the preview read 15:05 while the header (workspace zone) read 00:05 the next day (QA WS4-02).
        return {"period": "wtu_cycle", "window": "calendar", "timezone": _display_tz(params, settings),
                "now": _iso(now), "rolling": False,
                "source": "wtu_" + str(pool.get("clock_source") or "live"), "anchorProject": project,
                "edition": pool.get("edition"), "location": pool.get("location"),
                "utilizationPct": pool.get("utilization_pct"), "periods": periods}
    from . import governance
    import types
    view = types.SimpleNamespace(params=dict(params, period="weekly", window="calendar"), settings=settings)
    out = governance.period_preview(view)
    out.update(period="wtu_cycle", source="fallback_weekly", anchorProject=project, edition=None)
    return out
