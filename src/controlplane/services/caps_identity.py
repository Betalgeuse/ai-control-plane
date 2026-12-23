"""What the connected Caps API can do, and which service accounts it must never suspend.

Two questions the write paths and pages ask before they touch a service account:

- features(ctx): the capabilities the Caps API names on GET /v1/health (1.9.0+). An older Caps API ignores unknown
  policy fields and answers 200, so support is read from this list and never guessed from the answer of a write.
- protection_of(ctx, email, row): whether an identity is protected (the Caps API's own accounts, Google-managed service
  agents, registered accounts, and the identity this control plane runs as) and why.

The control plane registers its own runtime identity with the Caps API (ensure_self_protected): at startup, on every
maintenance tick, and again right before a policy change that lets Gemini Platform be blocked. Without that entry a cap
could suspend the control plane itself. The identity is the one the deployment really runs as: on Cloud Run the metadata
server says so; elsewhere RUNTIME_SERVICE_ACCOUNT does. An account with the same name in another project is not protected.
"""

from __future__ import annotations

import logging
import os
import threading
import time
import urllib.request

from .. import caps_client, identity
from ..caps_client import CapsApiError, CapsClient
from ..httpkit import ApiError

LOG = logging.getLogger("controlplane.caps_identity")

SERVICE_ACCOUNT_CAPS = "service_account_caps"
BATCH_BLOCK = "block_batch_prediction"
PROJECT_ACCOUNTS = "project_cap_service_accounts"   # a project cap can leave service accounts running
POLICY_PREVIEW = "policy_preview"
PROTECTED_ACCOUNTS = "protected_service_accounts"
RULE_ACTIONS = "rule_actions"   # rules hold on_limit and the other fields of caps_rules.py
GROUP_RESOLUTION = "group_resolution"   # policy: which cap applies to a person in several groups
WARNING_THRESHOLDS = "user_warning_thresholds"   # policy: warning levels of a person's quota status
CAP_REQUESTS = "cap_requests"   # people ask for a higher cap (/v1/cap-requests)

PROTECTED_PATH = "/v1/caps/protected-service-accounts"
PROTECTED_ENTRY_PATH = "/v1/caps/protected-service-accounts/{email}"
ENDPOINTS = (("GET", PROTECTED_PATH), ("PUT", PROTECTED_ENTRY_PATH))

METADATA_EMAIL_URL = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/email"
CONFIRMED_TTL = 300
RETRY_TTL = 30
SELF_NOTE = "AI Control Plane runtime service account (registered by the control plane)."

NEWER_MESSAGE = "The connected Caps API does not have this feature yet. Upgrade the Caps API, then try again."
UPGRADE_MESSAGE = "This needs Caps API 1.9.0 or newer. Upgrade the Caps API, then try again."
PROTECTED_MESSAGE = "%s is a protected service account, so it cannot be capped or blocked."
SUBJECTS_OFF_MESSAGE = ("The Caps API does not apply caps to service accounts. Set SERVICE_ACCOUNT_SUBJECTS=true on the "
                        "Caps API and deploy it again first.")
# protected_reason of the Caps API; the pages put it into words. console_runtime is known only here.
REASONS = ("console_runtime", "caps_control_plane", "google_managed_service_agent", "registered")

_OWN_LOCK = threading.Lock()
_OWN = {"value": None}


# ---------------------------------------------------------------------------------------------------------------
# Capabilities
# ---------------------------------------------------------------------------------------------------------------

def health_capabilities(data):
    """The capability names of a /v1/health answer, or None when it names none (older than 1.9.0)."""
    raw = (data or {}).get("capabilities")
    return sorted({str(c) for c in raw if isinstance(c, str)}) if isinstance(raw, (list, tuple)) else None


def features(ctx, fresh=False):
    """{"known", "capabilities": set, "subjects": bool|None}. known is False when the health answer could not be read:
    callers must then refuse what depends on it instead of assuming an older or newer Caps API."""
    if fresh:   # before a write: the live answer, not the probe of up to 30 seconds ago
        client = caps_client.client_for(ctx)
        if client is None:
            return {"known": False, "capabilities": set(), "subjects": None, "usageSource": None}
        try:
            reply = client.get("/v1/health", fresh=True)
        except CapsApiError:
            reply = None
        data = reply.data if (reply is not None and not reply.stale and isinstance(reply.data, dict)) else None
        subjects = (data or {}).get("service_account_subjects")
        usage_src = (data or {}).get("usage_source")
        return {"known": data is not None, "capabilities": set(health_capabilities(data) or ()),
                "subjects": subjects if isinstance(subjects, bool) else None,
                "usageSource": usage_src if isinstance(usage_src, str) else None}
    from . import caps_governance
    status = caps_governance.caps_api_status(ctx, probe=True, probe_usage_tz=False)
    caps = status.get("capabilities")
    return {"known": bool(status.get("reachable")), "capabilities": set(caps or ()),
            "subjects": status.get("serviceAccountSubjects"),
            "usageSource": status.get("usageSource")}


def public_features(feats):
    have = feats["capabilities"]
    # Named only when the Caps API has them, so the answer for an older one keeps its shape (missing = not available).
    newer = {name: True for name, cap in (("groupResolution", GROUP_RESOLUTION),
                                          ("warningThresholds", WARNING_THRESHOLDS),
                                          ("capRequests", CAP_REQUESTS)) if cap in have}
    return {**newer, "serviceAccountCaps": SERVICE_ACCOUNT_CAPS in have, "policyPreview": POLICY_PREVIEW in have,
            "protectedServiceAccounts": PROTECTED_ACCOUNTS in have, "ruleActions": RULE_ACTIONS in have,
            "batchPredictionBlock": BATCH_BLOCK in have,
            "serviceAccountSubjects": feats["subjects"]}


def account_controls(feats):
    """None when caps and blocks of a service account can be managed from here, else why not: "unknown" (the Caps API
    did not answer), "upgrade" (older than 1.9.0) or "subjects_off" (it does not apply caps to service accounts)."""
    if not feats["known"]:
        return "unknown"
    if not {SERVICE_ACCOUNT_CAPS, PROTECTED_ACCOUNTS} <= feats["capabilities"]:
        return "upgrade"
    return "subjects_off" if feats["subjects"] is False else None


def require_account_controls(ctx):
    why = account_controls(features(ctx))
    if why == "unknown":
        raise ApiError("unavailable", "The Caps API is unavailable, so the change was not applied. Try again later.")
    if why == "upgrade":
        raise ApiError("caps_upgrade_required", UPGRADE_MESSAGE)
    if why == "subjects_off":
        raise ApiError("conflict", SUBJECTS_OFF_MESSAGE)


# ---------------------------------------------------------------------------------------------------------------
# The identity this deployment runs as
# ---------------------------------------------------------------------------------------------------------------

def _account_key(value):
    found = identity.parse(value) if isinstance(value, str) else None
    return found.key if (found is not None and found.kind == identity.SERVICE_ACCOUNT) else None


def _metadata_email():
    """The attached service account according to the metadata server, or None. Only a success is remembered."""
    with _OWN_LOCK:
        if _OWN["value"]:
            return _OWN["value"]
        try:
            req = urllib.request.Request(METADATA_EMAIL_URL, headers={"Metadata-Flavor": "Google"})
            with urllib.request.urlopen(req, timeout=2) as resp:  # nosec B310 - fixed metadata server URL
                _OWN["value"] = _account_key(resp.read(320).decode("utf-8"))
        except Exception:  # pylint: disable=broad-except
            LOG.warning("the metadata server did not name the runtime service account")
        return _OWN["value"]


def own_service_account(environ=None):
    """The service account this deployment runs as, or None when it is not known. On Cloud Run only the metadata
    server counts: RUNTIME_SERVICE_ACCOUNT may be left over from an earlier deployment."""
    environ = os.environ if environ is None else environ
    if environ.get("K_SERVICE"):
        return _metadata_email()
    return _account_key(environ.get("RUNTIME_SERVICE_ACCOUNT") or "")


# ---------------------------------------------------------------------------------------------------------------
# Protection
# ---------------------------------------------------------------------------------------------------------------

def protection_of(ctx, email, row=None):
    """{"protected": bool, "reason": code|None}. The Caps API row decides; the control plane's own identity and the
    Caps API's accounts are known here as well, so they are refused even when the row could not be read."""
    key = _account_key(email)
    if key is None:
        return {"protected": False, "reason": None}
    if key == own_service_account(getattr(getattr(ctx, "app", None), "environ", None)):
        return {"protected": True, "reason": "console_runtime"}
    if isinstance(row, dict) and row.get("protected") is True:
        reason = row.get("protected_reason")
        return {"protected": True, "reason": reason if reason in REASONS else "registered"}
    from . import caps_governance
    status = caps_governance.caps_api_status(ctx, probe=False)
    if key in (_account_key(status.get("runtimeServiceAccount") or ""),
               _account_key(status.get("enforcerServiceAccount") or "")):
        return {"protected": True, "reason": "caps_control_plane"}
    return {"protected": False, "reason": None}


def protected_accounts(ctx):
    """{email: reason} of the protected service accounts that are known by name, for lists whose rows come without the
    flag. Empty when the list cannot be read or the Caps API is older than 1.9.0: a row then only lacks its lock."""
    out = {}
    client = caps_client.client_for(ctx)
    if client is not None and PROTECTED_ACCOUNTS in features(ctx)["capabilities"]:
        try:
            data = client.get_all(PROTECTED_PATH, {"limit": 500}).data
        except CapsApiError:
            data = None
        for entry in (data if isinstance(data, dict) else {}).get("data") or ():
            key = _account_key((entry or {}).get("email") or "") if isinstance(entry, dict) else None
            if key:
                out[key] = entry.get("reason") if entry.get("reason") in REASONS else "registered"
    own = own_service_account(getattr(getattr(ctx, "app", None), "environ", None))
    if own:
        out[own] = "console_runtime"
    return out


def refuse_protected(ctx, email, row=None):
    found = protection_of(ctx, email, row)
    if found["protected"]:
        raise ApiError("protected_principal", PROTECTED_MESSAGE % email, details={"reason": found["reason"]})


# ---------------------------------------------------------------------------------------------------------------
# Registering the control plane's own identity
# ---------------------------------------------------------------------------------------------------------------

def _listed(client, email):
    reply = client.get_all(PROTECTED_PATH, {"limit": 500}, fresh=True)
    if reply.stale:   # a copy from before an outage proves nothing about now
        raise CapsApiError(503, "caps_api_unavailable", "The Caps API is unavailable.")
    rows = (reply.data or {}).get("data") if isinstance(reply.data, dict) else None
    return any(isinstance(r, dict) and _account_key(r.get("email") or "") == email for r in rows or ())


def _register(client, email):
    """confirmed only when the Caps API lists the identity, read back after the write."""
    if _listed(client, email):
        return "confirmed"
    client.write("PUT", PROTECTED_ENTRY_PATH.replace("{email}", CapsClient.quote(email)), {"note": SELF_NOTE})
    return "confirmed" if _listed(client, email) else "error"


def _failure(err):
    if err.status in (401, 403):
        return "forbidden"
    if err.status == 404:
        return "unsupported"
    return "unavailable" if err.unavailable else "error"


def ensure_self_protected(app, fresh=False):
    """{"status", "email"}: confirmed | identity_unknown | unsupported | forbidden | unavailable | not_configured |
    error. Registers the identity when the Caps API does not list it yet. Never raises. fresh=True asks the Caps API
    now (before a policy change); otherwise a recent answer is reused."""
    held = getattr(app, "_caps_self_protection", None)
    if held and not fresh:
        ttl = CONFIRMED_TTL if held["result"]["status"] == "confirmed" else RETRY_TTL
        if time.monotonic() - held["at"] < ttl:
            return held["result"]
    client = getattr(app, "caps_client", None)
    email = own_service_account(getattr(app, "environ", None))
    if client is None or not client.configured:
        status = "not_configured"
    elif email is None:
        status = "identity_unknown"
    else:
        try:
            reply = client.get("/v1/health", fresh=True)
            if reply.stale:
                raise CapsApiError(503, "caps_api_unavailable", "The Caps API is unavailable.")
            have = health_capabilities(reply.data if isinstance(reply.data, dict) else None)
            status = _register(client, email) if PROTECTED_ACCOUNTS in (have or ()) else "unsupported"
        except CapsApiError as err:
            status = _failure(err)
        except Exception:  # pylint: disable=broad-except
            LOG.exception("self protection check failed")
            status = "error"
    result = {"status": status, "email": email}
    before = held["result"]["status"] if held else None
    app._caps_self_protection = {"result": result, "at": time.monotonic()}  # pylint: disable=protected-access
    if status != before:
        (LOG.info if status == "confirmed" else LOG.warning)("caps self protection status=%s", status)
    return result


def start_self_protection(app):
    """Startup: registers the identity in the background, so a slow Caps API never delays the first page."""
    thread = threading.Thread(target=ensure_self_protected, args=(app,), name="caps-self-protection", daemon=True)
    thread.start()
    return thread
