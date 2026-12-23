"""System endpoints: bootstrap, session, health checks, settings and AI engine."""

from __future__ import annotations

import copy
import logging
import os
import time

from .. import __version__, config, timeutil
from ..auth import CURRENT_PASSWORD_INCORRECT, is_approved
from ..gcp import GcpError
from ..httpkit import ApiError, csrf_cookie_name, issue_csrf_token, now_iso
from ..security import GUEST_MODE, admin_guard, is_admin_email, mask_billing_ids, mask_for_viewer, resolve_auth_mode
from .base import AUDIT_DATA_ACCESS, describe_error, discovery_host
from . import analyst, iap_access, pricing_sync, telemetry_routing

LOG = logging.getLogger("controlplane.system")

HEALTH_TTL = 300


def session_object(ctx, handler):
    token, cookie = issue_csrf_token(handler.headers, handler.is_https)
    identity = ctx.identity
    masked = identity.role != "admin" and (identity.auth_mode == GUEST_MODE or
                                           bool(ctx.settings["security"].get("mask_pii_for_viewers", False)))
    sign_in = getattr(ctx.app, "auth", None)
    must_change = bool(identity.auth_mode == "google" and sign_in is not None
                       and sign_in.must_change_password(identity.email))
    # True for an ID/password account (the built-in admin or one with a stored password hash): the account menu then
    # offers "Change password" (QA WS4-03). Google accounts without a password have nothing to change here.
    has_password = False
    if identity.auth_mode == "google" and sign_in is not None and identity.email:
        has_password = identity.email == "admin" or bool(
            (sign_in._accounts().get(identity.email) or {}).get("passwordHash"))  # pylint: disable=protected-access
    return {"email": identity.email, "role": identity.role, "authMode": identity.auth_mode, "csrfToken": token,
            "canWrite": identity.can_write, "piiMasked": masked, "name": identity.name,
            "picture": identity.picture, "mustChangePassword": must_change, "hasPassword": has_password}, cookie


def bootstrap(ctx, handler):
    from . import scope
    s = ctx.settings
    session, cookie = session_object(ctx, handler)
    ws = s["workspace"]
    persistence = ctx.app.settings.persistence()
    managed_set = scope.caps_managed_projects(ctx, probe=False)
    raw_details = list(getattr(ctx, "project_details", None) or [])
    project_details = []
    for d in raw_details:
        if not isinstance(d, dict):
            continue
        item = dict(d)
        pid = item.get("id")
        if "displayName" not in item:
            item["displayName"] = item.get("name") or pid
        item["capsManaged"] = (pid.lower() in managed_set) if (managed_set is not None and isinstance(pid, str)) else None
        project_details.append(item)
    data = {
        "product": {"name": s["product"]["name"], "tagline": s["product"]["tagline"], "version": __version__},
        "branding": {"organizationName": s["branding"]["organization_name"], "logoUrl": s["branding"]["logo_url"],
                     "accentColor": s["branding"]["accent_color"], "defaultLocale": s["branding"]["default_locale"],
                     "defaultTheme": s["branding"]["default_theme"]},
        "workspace": {"configured": config.workspace_configured(s), "projectId": ws["project_id"],
                      "projects": list(getattr(ctx, "all_projects", None) or getattr(ctx, "projects", None) or [ws["project_id"]]),
                      "excludedProjects": sorted(getattr(ctx, "excluded_projects", ()) or ()),
                      "projectDetails": project_details,
                      "scanAllProjects": bool(ws.get("scan_all_projects", True)),
                      "scopeMaxProjects": scope.max_projects(ctx),
                      "groupingCriteria": {
                          "mode": "%s_scope" % ws.get("scope_type")
                          if ws.get("scope_type") in ("folder", "organization") and ws.get("scope_ids") else
                          "primary_configured_and_crm_discovery" if ws.get("scan_all_projects", True)
                          else "primary_and_configured_only",
                          "tiers": ["hub", "pinned", "scope"]
                          if ws.get("scope_type") in ("folder", "organization") and ws.get("scope_ids") else
                          ["hub", "pinned", "discovered"],
                      },
                      "auditProject": ws.get("audit_project") or "",
                      "auditDataset": ws["audit_dataset"],
                      # The billing account ID is an administrator detail; viewers do not receive it.
                      "billing": {"projectId": config.billing_project(s), "dataset": ws["billing"]["dataset"],
                                  "table": ws["billing"]["table"] if ctx.identity.is_admin
                                  else mask_billing_ids(ws["billing"]["table"]),
                                  "accountId": ws["billing"]["account_id"] if ctx.identity.is_admin else ""},
                      "timezone": ws["timezone"], "defaultRangeDays": ws["default_range_days"],
                      "today": timeutil.today_in(ws["timezone"]).isoformat()},
        "pricingAlerts": dict(pricing_sync.pricing_alert_summary(ctx.app.settings),
                              schedule=pricing_sync.schedule_info(s)),
        "telemetryRouting": telemetry_routing.alert_summary(ctx.app) if s["modules"].get("telemetry") else None,
        # AI Analyst is shown to viewers only when they may use it (analyst.available_to).
        "modules": [{"id": m, "enabled": bool(s["modules"].get(m, False)) and
                     (m != "analyst" or analyst.available_to(ctx.identity, s))} for m in config.MODULE_IDS],
        "aiEngine": {"defaultModel": s["ai_engine"]["default_model"], "models": list(s["ai_engine"]["models"]),
                     "location": s["ai_engine"]["location"]},
        "session": session,
        "persistence": {"backend": persistence["backend"], "durable": persistence["durable"]},
        "deployment": {"service": os.environ.get("K_SERVICE", "") if ctx.identity.is_admin else "",
                       "revision": os.environ.get("K_REVISION", "") if ctx.identity.is_admin else "",
                       "region": ""},
        # Caps, rules, blocks and Antigravity usage come from the Caps API, which the control plane requires; the
        # bootstrap reads only the last health probe (GET /api/v1/health probes it), never the network.
        "capsApi": _caps_status(ctx, probe=False),
    }
    return data, [("Set-Cookie", cookie)]


def _caps_mode(ctx):
    from .. import caps_client  # local import: the client is only needed to read the feature flag
    return caps_client.client_for(ctx) is not None


_CAPS_STATUS_BASE_KEYS = ("configured", "reachable", "version", "timezone", "timezoneMismatch")


def _caps_status(ctx, probe=True, fresh=False, status=None, admin=None):
    from . import caps_governance
    if status is None:
        status = caps_governance.caps_api_status(ctx, probe=probe, fresh=fresh)
    is_admin = bool(getattr(getattr(ctx, "identity", None), "is_admin", False)) if admin is None else bool(admin)
    return caps_governance._public_caps_status(ctx, status, admin=is_admin)  # pylint: disable=protected-access


def health_viewer_view(payload):
    """Strips admin-only identifiers, diagnostic details and deployment metadata from GET /api/v1/health for viewers."""
    if not isinstance(payload, dict):
        return payload
    out = dict(payload)
    caps = out.get("capsApi")
    if isinstance(caps, dict):
        out["capsApi"] = {key: caps.get(key) for key in _CAPS_STATUS_BASE_KEYS}
    checks = out.get("checks")
    if isinstance(checks, list):
        out["checks"] = [
            {k: (None if k == "detail" else v) for k, v in item.items()}
            if isinstance(item, dict) else item
            for item in checks
        ]
    if "vertexLogging" in out:
        out["vertexLogging"] = None
    if "deployment" in out:
        out["deployment"] = None
    return out


def sync_caps_timezone(ctx, body=None):
    """POST /api/v1/system/caps-timezone: aligns the Caps API workspace timezone with this workspace."""
    from . import caps_governance
    return caps_governance.sync_caps_timezone(ctx, body)


def auth_state(ctx, handler):
    """GET /api/v1/auth/state (public): branding and sign-in state for the sign-in page."""
    s = ctx.settings
    app = ctx.app
    mode = resolve_auth_mode(s["security"]["auth_mode"], app.environ)
    token, cookie = issue_csrf_token(handler.headers, handler.is_https)
    user = None
    denied = None
    must_change = None
    sign_in = getattr(app, "auth", None)
    if mode == "google" and sign_in is not None:
        claims = sign_in.user_from_headers(handler.headers, s)
        if claims:
            role = "admin" if (claims["email"] == "admin" or claims.get("role") == "admin" or
                               is_admin_email(claims["email"], s["security"].get("admins"))) else "viewer"
            must_change = bool(sign_in.must_change_password(claims["email"]))
            user = {"email": claims["email"], "name": claims.get("name") or "", "picture": claims.get("picture") or "",
                    "role": role, "mustChangePassword": must_change}
        else:
            denied = sign_in.denied_email(handler.headers)
    data = {
        "product": {"name": s["product"]["name"], "tagline": s["product"]["tagline"], "version": __version__},
        "branding": {"organizationName": s["branding"]["organization_name"], "logoUrl": s["branding"]["logo_url"],
                     "accentColor": s["branding"]["accent_color"], "defaultLocale": s["branding"]["default_locale"],
                     "defaultTheme": s["branding"]["default_theme"]},
        "authMode": mode,
        "googleEnabled": bool(mode == "google" and sign_in is not None and sign_in.google_enabled),
        "passwordEnabled": bool(mode == "google" and sign_in is not None),
        "guestAccess": bool(mode == "google" and s["security"].get("guest_access")),
        "switchAccountUrl": sign_in.switch_account_url() if mode == "google" and sign_in is not None else None,
        "user": user,
        "deniedEmail": denied,
        "csrfToken": token,
    }
    if user is not None:
        data["mustChangePassword"] = must_change
    data["googleHint"] = _google_hint(app) if data["googleEnabled"] else None
    return data, [("Set-Cookie", cookie)]


def _google_hint(app):
    """Sign-in page guidance when Google sign-in goes through IAP: IAP's Google-managed OAuth client admits accounts
    of the project's organization only (IAP_OAUTH_CLIENT=custom lifts that). Deployment-time facts only, no calls."""
    if iap_access.resource(app) is None:
        return None
    oauth = str(app.environ.get("IAP_OAUTH_CLIENT") or "").strip().lower()
    return {"iap": True, "orgDomain": iap_access.org_domain(app) or None, "internalOnly": oauth != "custom"}


def password_login(ctx, handler):
    """POST /api/v1/auth/login (public): sign in with an account ID/email and password."""
    s = ctx.settings
    app = ctx.app
    mode = resolve_auth_mode(s["security"]["auth_mode"], app.environ)
    sign_in = getattr(app, "auth", None)
    if mode != "google" or sign_in is None:
        raise ApiError("bad_request", "Password sign-in is not enabled on this deployment.")
    body = ctx.body or {}
    username = body.get("username") if "username" in body else body.get("email")
    password = body.get("password")
    next_path = body.get("next") or "/"
    # Failed attempts are counted per account (security.LoginThrottle): a locked account answers 429 before the
    # password is looked at, so the lock cannot be used to test passwords.
    throttle = getattr(app, "login_throttle", None)
    account = str(username or "").strip().lower()
    client = getattr(ctx.identity, "rate_key", "")
    if throttle is not None and account:
        throttle.check(account, client)
    try:
        user, redirect_to, cookies = sign_in.password_login(username, password, next_path, handler.headers, s)
    except ApiError as err:
        if throttle is not None and account and err.code == "unauthenticated":
            throttle.fail(account, client)
        raise
    if throttle is not None and account:
        throttle.success(account, client)
    csrf_prefix = csrf_cookie_name(handler.is_https) + "="
    csrf_token = None
    for c in cookies:
        if isinstance(c, str) and c.startswith(csrf_prefix):
            csrf_token = c[len(csrf_prefix):].split(";", 1)[0]
            break
    if not csrf_token:
        csrf_token, csrf_cookie = issue_csrf_token(handler.headers, handler.is_https, rotate=True)
        cookies = list(cookies) + [csrf_cookie]
    return {"user": user, "mustChangePassword": bool(user.get("mustChangePassword")),
            "redirect": redirect_to, "csrfToken": csrf_token}, [("Set-Cookie", c) for c in cookies]


def _retire_initial_admin_secret(ctx):
    """Best-effort: once the built-in admin moves off the initial password, rotate the Secret Manager
    `ai-control-plane-admin-password` latest version to a retired sentinel and disable the old numeric version
    so the initial plaintext password is no longer active while Cloud Run's `:latest` mount stays healthy (QA WS1-19).
    Never raises: local environments or deployments without secretmanager.versions.* permission just log."""
    app = getattr(ctx, "app", None)
    gcp = getattr(app, "gcp", None)
    if gcp is None:
        return
    env = getattr(app, "environ", None) or {}
    project = str(getattr(ctx, "project", "") or env.get("GOOGLE_CLOUD_PROJECT") or env.get("PROJECT_ID") or "").strip()
    secret = str(env.get("ADMIN_PASSWORD_SECRET_NAME") or "ai-control-plane-admin-password").strip()
    if not project or not secret:
        return
    qp = getattr(ctx, "quota_project", project) or project
    base = "https://secretmanager.googleapis.com/v1/projects/%s/secrets/%s" % (project, secret)
    try:
        res = gcp.request("GET", base + "/versions/latest", quota_project=qp,
                          timeout=10, quiet_statuses=(403, 404))
        meta = res[0] if isinstance(res, tuple) and res else res
        old_name = str((meta or {}).get("name") or "").strip() if isinstance(meta, dict) else ""
        if not old_name or old_name.endswith("/latest"):
            return
        # Add a non-usable sentinel version first so Cloud Run's `:latest` secret mount never breaks on cold start
        # and future deploy.sh runs see an ENABLED version and never generate a new initial password.
        import base64
        sentinel_b64 = base64.b64encode(b"__RETIRED__").decode("ascii")
        gcp.request("POST", base + ":addVersion", quota_project=qp,
                    json_body={"payload": {"data": sentinel_b64}}, timeout=10, quiet_statuses=(403, 404))
        gcp.request("POST", "https://secretmanager.googleapis.com/v1/%s:disable" % old_name.lstrip("/"),
                    quota_project=qp, json_body={}, timeout=10, quiet_statuses=(403, 404, 412))
        LOG.info("retired initial admin password secret version secret=%s disabled=%s", secret, old_name)
    except Exception as err:  # pylint: disable=broad-except  (best-effort cleanup must never break password change)
        LOG.warning("could not retire initial admin password secret=%s reason=%s", secret, type(err).__name__)


def change_password(ctx, handler):
    """POST /api/v1/auth/change-password: change the signed-in account's password."""
    s = ctx.settings
    app = ctx.app
    mode = resolve_auth_mode(s["security"]["auth_mode"], app.environ)
    sign_in = getattr(app, "auth", None)
    if mode != "google" or sign_in is None:
        raise ApiError("bad_request", "Password sign-in is not enabled on this deployment.")
    was_initial_admin = (str(getattr(ctx.identity, "email", "") or "").strip().lower() == "admin"
                         and bool(sign_in.default_admin_password_active()))
    body = ctx.body or {}
    # A wrong current password counts as a failed sign-in of that account (a stolen session must not be a way to
    # guess the password without limit).
    throttle = getattr(app, "login_throttle", None)
    account = str(getattr(ctx.identity, "email", "") or "").strip().lower()
    client = getattr(ctx.identity, "rate_key", "")
    if throttle is not None and account:
        throttle.check(account, client)
    try:
        payload, cookies = sign_in.change_password(
            ctx.identity,
            body.get("currentPassword"),
            body.get("newPassword"),
            body.get("next") or "/",
            handler.headers,
            s,
        )
    except ApiError as err:
        if throttle is not None and account and err.message == CURRENT_PASSWORD_INCORRECT:
            throttle.fail(account, client)
        raise
    if was_initial_admin:
        _retire_initial_admin_secret(ctx)
    return payload, [("Set-Cookie", c) for c in cookies]


def logout(ctx, handler):
    """POST /api/v1/auth/logout: ends every session of the signed-in account (Google sign-in)."""
    mode = ctx.identity.auth_mode
    sign_in = getattr(ctx.app, "auth", None)
    if mode == "google" and sign_in is not None:
        cookies = sign_in.logout(ctx.identity, handler.headers)
        return {"redirect": "/login?signed_out=1"}, [("Set-Cookie", c) for c in cookies]
    if mode == "iap":
        return {"redirect": "/_gcp_iap/clear_login_cookie"}, []
    return {"redirect": "/"}, []


def session(ctx, handler):
    obj, cookie = session_object(ctx, handler)
    return {"session": obj}, [("Set-Cookie", cookie)]


def available_months(ctx):
    """GET /api/v1/system/available-months: accumulated YYYY-MM months per telemetry scope."""
    from . import activity_months
    return activity_months.discover(ctx)


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

def _check(check_id, label, fn):
    start = time.monotonic()
    try:
        status, detail = fn()
    except GcpError as err:
        code, message = describe_error(err, label)
        status, detail = "error", message
    except ApiError as err:
        status, detail = "error", err.message
    except Exception:  # pylint: disable=broad-except
        LOG.exception("health check failed id=%s", check_id)
        status, detail = "error", "The check failed unexpectedly."
    return {"id": check_id, "label": label, "status": status, "detail": detail,
            "latencyMs": int((time.monotonic() - start) * 1000)}


def run_health(ctx, fresh_caps=False):
    s = ctx.settings
    configured = config.workspace_configured(s)
    unconfigured = ("unconfigured", "The workspace project is not configured.")

    def bq_audit():
        if not configured:
            return unconfigured
        groups = ctx.registry.tables(getattr(ctx, "central_audit_project", "") or ctx.project, ctx.audit_dataset,
                                     ctx.quota_project, ctx.max_bytes)
        core = [t for t in groups if t.startswith(("cloudaudit_", "discoveryengine_", "modelarmor_", "businessaicode_"))]
        if not groups:
            return "ok", "Dataset %s reachable (0 tables yet; log sinks create tables on first event)" % ctx.audit_dataset
        return "ok", "%d tables found (%d core log tables)" % (len(groups), len(core))

    def bq_billing():
        if not config.billing_configured(s):
            return "unconfigured", "Billing export unconfigured (using token-based cost estimation)"
        b = s["workspace"]["billing"]
        meta = ctx.registry.schema(config.billing_project(s), b["dataset"], b["table"], ctx.quota_project)
        schema = meta["schema"]
        if not (schema.has("usage_start_time") and schema.has("cost") and schema.has("sku.description")):
            return "warning", "The table does not look like a billing export."
        detail = "Billing export table found"
        if not schema.has("resource.name"):
            detail += " (standard export; resource-level runtime cost unavailable)"
        return "ok", detail

    def discovery():
        if not configured:
            return unconfigured
        locs = [loc for loc in (s["workspace"].get("discovery_engine_locations") or ["global"])
                if config.LOCATION_RE.match(loc or "")] or ["global"]
        total, ok_locs, last_err = 0, [], None
        if len(locs) <= 1:
            loc = locs[0]
            url = "%s/v1alpha/projects/%s/locations/%s/licenseConfigs" % (discovery_host(loc), ctx.project, loc)
            data = ctx.rest("GET", url)
            ok_locs.append(loc)
            total += len(data.get("licenseConfigs") or [])
        else:
            loc_res = ctx.run({
                loc: (lambda where=loc: ctx.rest(
                    "GET", "%s/v1alpha/projects/%s/locations/%s/licenseConfigs" % (
                        discovery_host(where), ctx.project, where)))
                for loc in locs
            })
            for loc in locs:
                ok, val = loc_res[loc]
                if not ok:
                    last_err = val
                    continue
                ok_locs.append(loc)
                total += len((val or {}).get("licenseConfigs") or [])
            if not ok_locs and last_err is not None:
                raise last_err
        suffix = " (%s)" % ", ".join(ok_locs) if ok_locs != ["global"] else ""
        return "ok", "%d license configuration(s) found%s" % (total, suffix)

    def agent_engine():
        if not configured:
            return unconfigured
        regions = [r for r in s["workspace"].get("agent_engine_regions") or [] if config.LOCATION_RE.match(r or "")]
        if not regions:
            return "unconfigured", "No Agent Engine regions are configured."
        region = regions[0]
        url = "https://%s-aiplatform.googleapis.com/v1/projects/%s/locations/%s/reasoningEngines" % (
            region, ctx.project, region)
        ctx.rest("GET", url, params={"pageSize": 1})
        return "ok", "Reachable in %s" % region

    def monitoring():
        if not configured:
            return unconfigured
        url = "https://monitoring.googleapis.com/v3/projects/%s/metricDescriptors" % ctx.project
        data = ctx.rest("GET", url, params={"filter": 'metric.type = starts_with("aiplatform.googleapis.com/publisher")',
                                            "pageSize": 1})
        return "ok", ("Gemini Platform publisher metrics available" if data.get("metricDescriptors")
                      else "Reachable; no Gemini Platform publisher metrics yet")

    def logging_check():
        if not configured:
            return unconfigured
        url = "https://logging.googleapis.com/v2/projects/%s/logs" % ctx.project
        ctx.rest("GET", url, params={"pageSize": 1})
        return "ok", "Log list readable"

    def iam():
        if not configured:
            return unconfigured
        from .governance import get_policy, permission_status
        iam_res = ctx.run({"policy": lambda: get_policy(ctx), "perms": lambda: permission_status(ctx)})
        ok_p, pol = iam_res["policy"]
        if not ok_p:
            raise pol
        ok_perm, perms = iam_res["perms"]
        if not ok_perm:
            raise perms
        missing = [p for p, ok in perms.items() if ok is False]
        if missing:
            return "warning", "Policy readable; missing: %s" % ", ".join(missing)
        return "ok", "Policy readable"

    def ai_engine():
        if not configured:
            return unconfigured
        model = s["ai_engine"]["default_model"]
        loc = s["ai_engine"].get("location") or "global"
        client = ctx.app.ai.client(ctx.project, loc, ctx.quota_project)

        def _probe(target):
            try:
                client.models.get(model=target, config={"http_options": {"timeout": 12000}})
            except TypeError:
                client.models.get(model=target)

        try:
            _probe(model)
            return "ok", "%s reachable in %s" % (model, loc)
        except Exception as err:  # pylint: disable=broad-except
            status = getattr(err, "code", None) or getattr(err, "status_code", None)
            if status == 404 and type(ctx.gcp).__name__ == "Gcp" and hasattr(ctx.app.ai, "fallback_model"):
                fb = ctx.app.ai.fallback_model(s, model)
                if fb:
                    try:
                        _probe(fb)
                        return "ok", "%s reachable in %s" % (fb, loc)
                    except Exception:  # pylint: disable=broad-except
                        pass
            LOG.info("ai engine health check failed status=%s", status)
            if status in (401, 403):
                return "error", "Access to the AI engine was denied for the service identity."
            if status == 404:
                return "error", "The default model %s is not available in %s." % (model, s["ai_engine"]["location"])
            return "error", "The AI engine is temporarily unavailable."

    caps_status_holder = {"value": None}

    def caps_api():
        from . import caps_governance
        status = caps_governance.caps_api_status(ctx, probe=True, fresh=fresh_caps)
        caps_status_holder["value"] = _caps_status(ctx, status=status, admin=True)
        if not status["configured"]:
            return "error", ("Not configured: usage caps, blocks and Antigravity usage need the Caps API. Set "
                             "CAPS_API_BASE_URL and the API key secret (CAPS_API_KEY).")
        if not status["reachable"]:
            return "error", "The Caps API is unreachable or refused the key (%s)." % (status.get("error") or "error")
        if status.get("timezoneMismatch"):
            return "warning", ("Caps API %s reachable; it counts usage days in %s and this workspace in %s, so daily "
                               "totals can cover slightly different hours. Set the Caps API workspace time zone to "
                               "%s." % (status.get("version") or "", status["timezone"], s["workspace"]["timezone"],
                                        s["workspace"]["timezone"]))
        return "ok", "Caps API %s reachable" % (status.get("version") or "")

    vl_result = {"value": None}

    def vertex_logging_check():
        if not configured:
            return unconfigured
        if not _caps_mode(ctx):
            return "unconfigured", "Caps API not configured."
        from . import caps_governance
        vl = caps_governance.vertex_logging_status(ctx, ctx.project)
        vl_result["value"] = vl
        if vl is None:
            return "unconfigured", "Vertex logging status unavailable on this Caps API version or project."
        if vl.get("enabled") is True:
            return "ok", vl.get("note") or ("Vertex request logging enabled (%s)" % (vl.get("state") or "ENABLED"))
        if vl.get("enabled") is False:
            return "warning", vl.get("note") or ("Vertex request logging is %s." % (vl.get("state") or "DISABLED"))
        return "warning", vl.get("error") or vl.get("note") or "Vertex request logging state could not be read."

    def store():
        p = ctx.app.settings.persistence()
        if ctx.app.settings.load_error:
            return "error", "The settings store could not be read."
        if p["backend"] == "memory":
            return "warning", "Settings are kept in memory and are lost on restart."
        if not p["durable"]:
            return "warning", "Settings are stored on an ephemeral file system."
        return "ok", "%s (%s)" % ({"gcs": "Cloud Storage", "file": "Local file"}.get(p["backend"], p["backend"]),
                                  "durable" if p["durable"] else "ephemeral")

    checks = [("bigquery_audit", "BigQuery audit dataset", bq_audit),
              ("bigquery_billing", "BigQuery billing export", bq_billing),
              ("discovery_engine", "Discovery Engine API", discovery),
              ("agent_engine", "Agent Engine (Gemini Platform)", agent_engine),
              ("cloud_monitoring", "Cloud Monitoring", monitoring),
              ("cloud_logging", "Cloud Logging", logging_check),
              ("iam_policy", "Project IAM policy", iam),
              ("ai_engine", "AI engine", ai_engine),
              ("caps_api", "Caps API", caps_api),
              ("vertex_logging", "Vertex AI request logging", vertex_logging_check),
              ("settings_store", "Settings store", store)]
    res = ctx.run({cid: (lambda c=(cid, label, fn): _check(*c)) for cid, label, fn in checks})
    out = []
    for cid, label, _fn in checks:
        ok, value = res[cid]
        out.append(value if ok else {"id": cid, "label": label, "status": "error",
                                     "detail": "The check failed unexpectedly.", "latencyMs": 0})
    return {"checks": out, "capsApi": caps_status_holder["value"] or _caps_status(ctx, probe=False, admin=True),
            "vertexLogging": vl_result["value"]}


def health(ctx):
    ident = getattr(ctx, "identity", None)
    is_admin = bool(getattr(ident, "is_admin", False))
    wants_refresh = ctx.params.get("refresh") == "1"
    refresh = wants_refresh and is_admin
    key = ("health", ctx.version)
    if wants_refresh and not is_admin:
        # Gate cache busting strictly to administrators while still rate-limiting non-admin refresh probes.
        ctx.app.limiter.check(ctx.identity.rate_key, "refresh")
        if getattr(ident, "auth_mode", None) == GUEST_MODE:
            ctx.app.limiter.check("guest:all", "refresh")
    if refresh:
        ctx.app.limiter.check(ctx.identity.rate_key, "refresh")
        ctx.app.cache.delete(key)
        ctx.app.cache.delete(("caps_api_health",))
        gcp = getattr(ctx, "gcp", None)
        if gcp is not None and hasattr(gcp, "clear_negative_cache"):
            gcp.clear_negative_cache()
    value, cached = ctx.app.cache.get_or_compute(key, HEALTH_TTL, lambda: run_health(ctx, fresh_caps=refresh))
    if not is_admin:
        return health_viewer_view(value)
    return value


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------

def settings_payload(ctx):
    """Full settings payload. GET /api/v1/settings declares settings_viewer_view for viewers in the registry;
    the write routes that also return this payload are administrator-only."""
    effective, _ = ctx.app.settings.snapshot()
    if _caps_mode(ctx):
        # Caps mode: the cap policy shown is the Caps API policy (the source of truth), not older saved overrides.
        from . import caps_governance
        caps_governance.overlay_settings(ctx, effective)
    # defaults = built-in defaults + config.yaml + environment, i.e. what a field returns to when its saved value is reset.
    return {"effective": effective, "overrides": ctx.app.settings.overrides(),
            "defaults": copy.deepcopy(getattr(ctx.app.settings, "base", None) or {}),
            "persistence": ctx.app.settings.persistence(), "editable": ctx.identity.can_write}


def settings_viewer_view(payload):
    """Read-only settings view for viewers: the same masking for effective settings and for overrides (a value
    saved in the UI must not bypass it), and storage details reduced to whether settings persist (no bucket or
    object name, no administrator e-mail)."""
    persistence = payload.get("persistence") or {}
    return {"effective": mask_for_viewer(config.mask_settings_for_viewer(payload.get("effective") or {})),
            "overrides": mask_for_viewer(config.mask_settings_for_viewer(payload.get("overrides") or {})),
            "defaults": mask_for_viewer(config.mask_settings_for_viewer(payload.get("defaults") or {})),
            "persistence": {"backend": persistence.get("backend"), "durable": persistence.get("durable"),
                            "updatedAt": persistence.get("updatedAt")},
            "editable": False}


def settings_get(ctx):
    return settings_payload(ctx)


def _sync_removed_admins(ctx, before_settings, after_settings):
    """When security.admins / allowed_users change via /settings or /reset, demotes or removes email accounts that
    lost admin privileges from auth['accounts'] and records a revocation timestamp so sessions end immediately."""
    before_sec = (before_settings or {}).get("security") or {}
    after_sec = (after_settings or {}).get("security") or {}
    before_admins = list(before_sec.get("admins") or [])
    after_admins = list(after_sec.get("admins") or [])
    before_allowed = list(before_sec.get("allowed_users") or [])
    after_allowed = list(after_sec.get("allowed_users") or [])
    if before_admins == after_admins and before_allowed == after_allowed:
        return
    when = now_iso()
    now_ms = int(time.time() * 1000)

    def apply(auth):
        accts = auth.setdefault("accounts", {})
        revoked = auth.setdefault("revoked", {})
        candidates = {str(a).strip().lower() for a in before_admins if isinstance(a, str) and "@" in a and "*" not in a}
        candidates |= {k for k in accts if isinstance(k, str) and "@" in k and k != "admin"}
        for email in sorted(candidates):
            meta = accts.get(email)
            was_admin = is_admin_email(email, before_admins) or (isinstance(meta, dict) and meta.get("role") == "admin")
            now_admin = is_admin_email(email, after_admins)
            if was_admin and not now_admin:
                prev_rev = int(revoked.get(email, 0))
                revoked[email] = max(now_ms, prev_rev + 1)
                if isinstance(meta, dict):
                    if is_approved(email, after_settings):
                        cur = dict(meta)
                        cur["role"] = "viewer"
                        cur["updatedAt"] = when
                        accts[email] = cur
                    else:
                        accts.pop(email, None)
            elif isinstance(meta, dict) and not now_admin and not is_approved(email, after_settings):
                prev_rev = int(revoked.get(email, 0))
                revoked[email] = max(now_ms, prev_rev + 1)
                accts.pop(email, None)

    ctx.app.settings.mutate_auth(apply, ctx.identity.email)


def settings_post(ctx):
    section = ctx.body.get("section")
    values = ctx.body.get("values")
    if section == "governance" and isinstance(values, dict) and _caps_mode(ctx):
        _caps_policy_first(ctx, values)
    before_settings = ctx.app.settings.snapshot()[0] if section == "security" else None
    ctx.app.settings.update_section(section, values, ctx.identity.email, check=admin_guard(ctx.identity))
    if section == "security":
        _sync_removed_admins(ctx, before_settings, ctx.app.settings.snapshot()[0])
    ctx.app.on_settings_changed()
    LOG.info("settings updated section=%s", section if section in config.EDITABLE_SECTIONS else "invalid")
    out = settings_payload(ctx)
    if section == "governance" and isinstance(values, dict):
        _apply_policy_change(ctx, list(values), out)
    return out


def _caps_policy_first(ctx, values=None, reset_keys=None):
    """Caps mode: the governance policy change goes to the Caps API (PUT /v1/caps/policy, only the fields it changes)
    before it is saved here, so a refused or failed Caps call (HTTP 503, fail closed) leaves both unchanged. A change
    that can suspend someone must carry previewToken, the preview the administrator confirmed (caps_policy)."""
    from . import caps_governance
    ag, tz_name, keys = _policy_target(ctx, values, reset_keys)
    caps_governance.sync_policy(ctx, ag, tz_name, keys, token=ctx.body.get("previewToken"))


def policy_preview(ctx):
    """POST /api/v1/governance/antigravity/policy-preview {values} (a settings save) or {reset: true, keys}: who the
    change would suspend, extend or restore, and the token that the save must carry. Saves nothing."""
    from . import caps_governance, caps_policy
    values = ctx.body.get("values")
    if ctx.body.get("reset") is True:
        keys = ctx.body.get("keys")
        target = _policy_target(ctx, reset_keys=keys if isinstance(keys, list) and keys else None)
    elif isinstance(values, dict) and values:
        target = _policy_target(ctx, values)
    else:
        raise ApiError("bad_request", "Field 'values' must be an object of settings.")
    ag, tz_name, keys = target
    return caps_policy.preview(ctx, caps_governance.supported_body(
        ctx, caps_governance.policy_update(ag, keys, tz_name)))


def _policy_target(ctx, values=None, reset_keys=None):
    """(would-be governance.antigravity settings, workspace time zone, changed keys). values is a settings save;
    reset_keys the setting names a reset returns to their defaults (None = the whole section)."""
    from . import caps_governance
    mgr = ctx.app.settings
    effective, _ = mgr.snapshot()
    base = getattr(mgr, "base", None) or {}
    merged = copy.deepcopy(effective)
    touched = reset_keys if values is None else values
    if touched is None or caps_governance.SERVICE_KEYS & {str(k).rsplit(".", 1)[-1] for k in touched}:
        caps_governance.overlay_services(ctx, merged["governance"]["antigravity"])
    if values is not None:
        caps_governance.check_backend(values)
        changes = config.validate_section_update("governance", values, effective, base)
        keys = list(values)
    else:
        changes = {}
        for dotted in config.reset_keys("governance", reset_keys):
            if dotted == config.section_prefix("governance"):
                for name, value in (config.get_path(base, dotted) or {}).items():
                    changes["%s.%s" % (dotted, name)] = value
            else:
                changes[dotted] = config.get_path(base, dotted)
        keys = [d.rsplit(".", 1)[-1] for d in changes]
        if (config.get_path(base, "governance.antigravity.enforcement_backend") == "iam_allow_swap"
                and "governance.antigravity.enforcement_backend" in changes):
            changes.pop("governance.antigravity.enforcement_backend")   # the Caps API has no allow-policy swap
    for dotted, value in changes.items():
        config.set_path(merged, dotted, value)
    if caps_governance.SERVICE_KEYS & set(keys) and not caps_governance.block_services(merged["governance"]["antigravity"]):
        raise ApiError("bad_request", "Select at least one service for the caps.")
    return merged["governance"]["antigravity"], merged["workspace"]["timezone"], keys


def settings_reset(ctx):
    section = ctx.body.get("section")
    keys = ctx.body.get("keys")
    if section == "governance" and _caps_mode(ctx):
        _caps_policy_first(ctx, reset_keys=keys if isinstance(keys, list) and keys else None)
    before_settings = ctx.app.settings.snapshot()[0] if section in ("security", None) else None
    ctx.app.settings.reset(section, keys, ctx.identity.email, check=admin_guard(ctx.identity))
    if section in ("security", None):
        _sync_removed_admins(ctx, before_settings, ctx.app.settings.snapshot()[0])
    ctx.app.on_settings_changed()
    out = settings_payload(ctx)
    keys = ctx.body.get("keys")
    if section == "governance":
        _apply_policy_change(ctx, keys if isinstance(keys, list) and keys else ["enforcement_mode"], out)
    return out


def _apply_policy_change(ctx, keys, out):
    """Saved cap policy settings take effect at once in automatic mode (caps_governance.after_policy_change: an
    enforcement run of the Caps API), with the settings just saved. Without the Caps API nothing runs. The settings stay
    saved whatever happens here; `out["enforcement"]` reports the run."""
    if not _caps_mode(ctx):
        return
    from . import caps_governance
    from .base import Ctx
    settings, version = ctx.app.settings.snapshot()
    fresh = Ctx(ctx.app, settings, version, ctx.identity, params={}, body={})
    try:
        result = caps_governance.after_policy_change(fresh, [str(k) for k in keys if isinstance(k, str)])
    except (ApiError, GcpError) as err:
        LOG.warning("policy change not applied at once: %s", getattr(err, "code", None) or getattr(err, "kind", "error"))
        result = {"via": None, "started": False, "error": "internal"}
    if result is not None:
        out["enforcement"] = result


# ---------------------------------------------------------------------------
# AI engine
# ---------------------------------------------------------------------------

def ai_models(ctx):
    key = ("ai_models", ctx.version)

    def load():
        models, status = ctx.app.ai.catalog(ctx.settings)
        return {"defaultModel": ctx.settings["ai_engine"]["default_model"], "models": models,
                "discoveryStatus": status}
    value, _ = ctx.app.cache.get_or_compute(key, 3600, load,
                                            cacheable=lambda v: v["discoveryStatus"] != "failed")
    return value


def ai_test(ctx):
    if not config.workspace_configured(ctx.settings):
        raise ApiError("not_configured", "The workspace project is not configured.")
    model = ctx.app.ai.resolve_model(ctx.settings, ctx.body.get("model"))
    try:
        latency = ctx.app.ai.ping(ctx.settings, model)
        return {"model": model, "ok": True, "latencyMs": latency, "message": "The model responded successfully."}
    except GcpError as err:
        _code, message = describe_error(err, "The model %s" % model)
        return {"model": model, "ok": False, "latencyMs": None, "message": message}
