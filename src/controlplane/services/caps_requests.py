"""Cap increase requests of the Caps API (/v1/cap-requests): the list for administrators and their decisions.

- GET  /api/v1/governance/antigravity/cap-requests?status=&email=&cursor=   one page plus the number of open requests
- POST /api/v1/governance/antigravity/cap-requests/approve  {id, approved?, duration?, note?, idempotencyKey?}
- POST /api/v1/governance/antigravity/cap-requests/reject | cancel  {id, note?, idempotencyKey?}

Administrators only, with the CSRF, rate limit and audit checks of every other cap change (the route table in app.py). The
Caps API decides everything else: it applies an approval through its normal cap rule, refuses an amount below the current
cap, lets exactly one of two decisions win and restores the earlier rule when a cap for one period ends.

The page makes one idempotency key per decision and keeps it while it retries, so a decision whose answer was lost is not
made twice. People file requests through the Caps API; this console has no page of its own for them.
"""

from __future__ import annotations

import re

from ..caps_client import CapsApiError, CapsClient
from ..httpkit import ApiError
from ..security import uid_for
from . import caps_governance, caps_identity, governance
from .base import to_int

LIST_PATH = "/v1/cap-requests"
ACTION_PATHS = {"approve": "/v1/cap-requests/{request_id}/approve", "reject": "/v1/cap-requests/{request_id}/reject",
                "cancel": "/v1/cap-requests/{request_id}/cancel"}
ENDPOINTS = (("GET", LIST_PATH),) + tuple(("POST", path) for path in ACTION_PATHS.values())

STATUSES = ("open", "approved", "rejected", "cancelled")
DURATIONS = ("period_end", "permanent")
CAPS = (("costCap", "cost_cap", False, 1e9), ("tokenCap", "token_cap", True, 10 ** 12),
        ("requestCap", "request_cap", True, 10 ** 9))
PAGE = 100
_ID_RE = re.compile(r"^[A-Za-z0-9_\-]{1,64}\Z")
_KEY_RE = re.compile(r"^[A-Za-z0-9_\-]{8,64}\Z")
_EMAIL_MAX = 320

DECIDED = ("This request was already decided, or another administrator is deciding it right now. The list shows its "
           "current state.")
CLASHED = "This decision clashed with an earlier one, so it was not applied. Check the request in the list."
BLOCKED = ("This person is blocked by a rule. Lift the block first; an approved request does not unblock anyone, so "
           "nothing was changed.")
UNREADABLE = "The cap increase requests could not be read from the Caps API. Try again later."
# HTTP 409 codes of the Caps API that mean "look at the list again" (the rest keep their own meaning).
_CONFLICTS = {"cap_request_already_decided": DECIDED, "conflict": CLASHED}


def _amounts(raw):
    raw = raw if isinstance(raw, dict) else {}
    return {ours: raw[theirs] for ours, theirs, _whole, _hi in CAPS
            if isinstance(raw.get(theirs), (int, float)) and not isinstance(raw.get(theirs), bool)}


def _text(value, limit=500):
    return value[:limit] if isinstance(value, str) and value else None


def _view(raw):
    """One request in the page's shape. Unknown states are passed on, so a newer Caps API stays readable."""
    raw = raw if isinstance(raw, dict) else {}
    email = str(raw.get("email") or "").strip()
    current = raw.get("current") if isinstance(raw.get("current"), dict) else {}
    return {"id": str(raw.get("id") or ""), "email": email, "uid": uid_for(email) if email else None,
            "principalType": caps_governance.principal_type(email), "status": _text(raw.get("status"), 40),
            "requested": _amounts(raw.get("requested")), "current": _amounts(
                # The Caps API writes "no limit" as null here; a missing `current` stays unknown.
                {name: current[name] or 0 for _ours, name, _whole, _hi in CAPS if name in current}),
            "currency": _text(current.get("currency"), 3), "approved": _amounts(raw.get("approved")) or None,
            "reason": _text(raw.get("reason")), "note": _text(raw.get("note")), "duration": _text(raw.get("duration"), 40),
            "createdAt": raw.get("created_at"), "createdBy": _text(raw.get("created_by"), 320),
            "decidedAt": raw.get("decided_at"), "decidedBy": _text(raw.get("decided_by"), 320),
            "restoreAt": raw.get("restore_at"), "restoreStatus": _text(raw.get("restore_status"), 40)}


def _available(ctx):
    """False only when the Caps API answered and does not name the feature; an unreachable one is a read error."""
    feats = caps_identity.features(ctx)
    return not feats["known"] or caps_identity.CAP_REQUESTS in feats["capabilities"]


def list_requests(ctx):
    params = getattr(ctx, "params", None) or {}
    status = str(params.get("status") or "open").strip().lower()
    if status not in STATUSES + ("all",):
        raise ApiError("bad_request", "Parameter 'status' must be open, approved, rejected, cancelled or all.")
    email, cursor = str(params.get("email") or "").strip(), str(params.get("cursor") or "").strip()
    if len(email) > _EMAIL_MAX or len(cursor) > 512:
        raise ApiError("bad_request", "The request filter is too long.")
    empty = {"supported": False, "status": status, "items": [], "openCount": None, "nextCursor": None}
    client = caps_governance._require_client(ctx)  # pylint: disable=protected-access
    if not _available(ctx):
        return empty
    query = {"status": None if status == "all" else status, "email": email.lower() or None, "limit": PAGE,
             "cursor": cursor or None}
    try:
        reply = client.get(LIST_PATH, query, fresh=str(params.get("fresh") or "") == "1")
    except CapsApiError as err:
        if err.status in (404, 405):   # the health answer was not readable, and it is an older Caps API
            return empty
        if err.status == 400:
            raise ApiError("bad_request", "Caps API: %s" % err.message) from err
        raise ApiError("unavailable", UNREADABLE) from err
    data = reply.data if isinstance(reply.data, dict) else {}
    caps_governance._note(ctx, LIST_PATH, reply)  # pylint: disable=protected-access
    items = [_view(r) for r in data.get("data") or () if isinstance(r, dict) and _ID_RE.match(str(r.get("id") or ""))]
    count = data.get("open_count")
    return {"supported": True, "status": status, "items": items,
            "openCount": max(0, to_int(count)) if isinstance(count, int) and not isinstance(count, bool) else None,
            "nextCursor": (data.get("next_cursor") or None) if data.get("has_more") else None}


def _approval(body):
    """The optional fields of an approval. Zero means "no limit" in a cap rule, so it is refused here: an approval grants
    an amount, and removing a cap is a different decision."""
    out = {}
    raw = body.get("approved")
    if raw is not None:
        if not isinstance(raw, dict):
            raise ApiError("bad_request", "Field 'approved' must be an object with the approved cap.")
        caps = {theirs: governance._optional_cap(raw, ours, whole, hi)  # pylint: disable=protected-access
                for ours, theirs, whole, hi in CAPS}
        caps = {name: value for name, value in caps.items() if value is not None}
        if not caps or any(value <= 0 for value in caps.values()):
            raise ApiError("bad_request", "Enter an approved amount above zero.")
        out["approved"] = caps
    duration = body.get("duration")
    if duration is not None:
        if duration not in DURATIONS:
            raise ApiError("bad_request", "Field 'duration' must be 'period_end' or 'permanent'.")
        out["duration"] = duration
    return out


def _decide(ctx, action):
    given = ctx.body if isinstance(ctx.body, dict) else {}
    rid = given.get("id")
    if not isinstance(rid, str) or not _ID_RE.match(rid):
        raise ApiError("bad_request", "Field 'id' must be the id of a cap increase request.")
    key = given.get("idempotencyKey")
    if key is not None and not (isinstance(key, str) and _KEY_RE.match(key)):
        raise ApiError("bad_request", "Field 'idempotencyKey' must be 8 to 64 letters, digits, - or _.")
    body = _approval(given) if action == "approve" else {}
    note = governance._note(given.get("note"))  # pylint: disable=protected-access
    if note:
        body["note"] = note
    if not _available(ctx):
        raise ApiError("caps_upgrade_required", caps_identity.NEWER_MESSAGE)
    fw = caps_governance.Forwarder(ctx)
    template = ACTION_PATHS[action]
    rec = {"method": "POST", "path": template, "target": rid}
    fw.calls.append(rec)
    audit = "cap_request_%s" % action
    try:
        data, rec["requestId"] = fw.client.write_ex("POST", template.replace("{request_id}", CapsClient.quote(rid)),
                                                    fw.confirmed(body), headers={"Idempotency-Key": key} if key else None)
        rec["status"] = 200
    except CapsApiError as err:
        rec.update(status=err.status, code=err.code, requestId=err.request_id)
        failed = fw.fail(audit, rid, err)
        if err.status == 409 and err.code == "user_block_rule_active":
            raise ApiError("conflict", BLOCKED, details={"code": "user_block_rule_active"}) from err
        if err.status == 409 and err.code in _CONFLICTS:
            raise ApiError("conflict", _CONFLICTS[err.code], details={"reload": True, "code": err.code}) from err
        if err.status == 404:
            raise ApiError("not_found", "This request no longer exists.", details={"reload": True}) from err
        if err.status == 405:
            raise ApiError("caps_upgrade_required", caps_identity.NEWER_MESSAGE) from err
        raise failed
    item = _view(data)
    caps_governance.after_write(ctx)
    logged = fw.audit(audit, {"result": "success", "target": item["email"] or rid, "request": rid,
                              "requested": item["requested"] or None, "approved": item["approved"],
                              "duration": item["duration"], "note": note or None})
    return {"request": item, "auditLogged": logged}


def approve(ctx):
    return _decide(ctx, "approve")


def reject(ctx):
    return _decide(ctx, "reject")


def cancel(ctx):
    return _decide(ctx, "cancel")
