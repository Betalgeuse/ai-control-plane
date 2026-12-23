"""AI Control Plane HTTP application: routing, auth, CSRF, rate limiting, caching, masking, startup."""

from __future__ import annotations

import logging
import os
import secrets
import signal
import sys
import threading
import urllib.parse

from . import __version__, caps_client, config, timeutil
from .ai import AiEngine
from .auth import GoogleSignIn, PASSWORD_CHANGE_REQUIRED_MESSAGE, SESSION_COOKIE, SignInBridge, safe_next
from .cache import TTLCache
from .gcp import Gcp, GcpError
from .httpkit import MAX_DRAIN_BYTES, ApiError, BaseHandler, Router, Server, StaticSite, csrf_valid, envelope, \
    now_iso, parse_json_object, parse_query, read_cookie
from .schema import SchemaRegistry
from .security import GUEST_MODE, GUEST_READ_ONLY_MESSAGE, Identity, IapVerifier, LoginThrottle, RateLimiter, \
    anonymous_key, authenticate, guest_scrub, is_loopback_host, mask_billing_ids, mask_for_viewer, resolve_auth_mode, \
    scheduler_identity, set_uid_secret
from .settings_store import AuxDocStore, SettingsManager, UserDocStore, make_store
from .services import base as svc_base
from .services import route_snapshots
from .services import access
from .services import oauth_client
from .services import agent_activity
from .services import agent_detail
from .services import agent_gateway
from .services import (agents, analyst, finops, forecast, gateway, gemini_enterprise, governance, layouts, maintenance,
                       model_armor, models, notebooklm, overview, pricing_sync, system, telemetry, telemetry_routing,
                       users)
from .services import chargeback, org_model, scope
from .services import (caps_budgets, caps_chargeback, caps_control, caps_governance, caps_groups, caps_identity,
                       caps_requests, caps_wtu)
from .services import ge_features

LOG = logging.getLogger("controlplane.app")

WEB_ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "web"))
RANGE_PARAMS = {"start", "end", "granularity"}
# GET ?refresh=1 / ?fresh=1 on a route with refreshable=True drops its cached entry first (the page's Refresh button).
REFRESH_PARAM = "refresh"
REFRESH_PARAMS = frozenset(("refresh", "fresh"))
_DEFAULT_CACHE_PARAMS = frozenset(("project",))
# Per-route query parameter allowlist for route cache keys so arbitrary query strings cannot bust caches or bloat
# durable route snapshots (aux/rs_*.json).
ROUTE_CACHE_PARAMS = {
    "/api/v1/models/detail": frozenset(("project", "model")),
    "/api/v1/forecast/exhaustion": frozenset(("project", "pool", "limit", "now")),
    "/api/v1/forecast/scorecard": frozenset(("project", "pool")),
    "/api/v1/agent-platform/gateway": frozenset(("project", "limit")),
    "/api/v1/agent-platform/gateways/traffic": frozenset(("project", "gateway")),
    "/api/v1/agent-platform/agent": frozenset(("project", "region", "engine")),
    "/api/v1/agent-platform/agent/telemetry": frozenset(("project", "region", "engine")),
    "/api/v1/agent-platform/agent/models": frozenset(("project", "region", "engine")),
    "/api/v1/agent-platform/agent/revisions": frozenset(("project", "region", "engine")),
    "/api/v1/agent-platform/agent/traces": frozenset(("project", "region", "engine", "limit", "filter", "pageToken", "cursor")),
    "/api/v1/agent-platform/agent/trace": frozenset(("project", "region", "engine", "trace")),
    "/api/v1/agent-platform/agent/topology": frozenset(("project", "region", "engine")),
    "/api/v1/agent-platform/agent/evaluation": frozenset(("project", "region", "engine")),
    "/api/v1/model-armor/events": frozenset(("project", "verdict", "filter", "limit", "email")),
    "/api/v1/gemini-enterprise/file-uploads": frozenset(("project", "limit")),
    "/api/v1/users/detail": frozenset(("project", "uid", "part")),
    "/api/v1/governance/antigravity/usage": frozenset(("project", "start", "end", "month", "days")),
    "/api/v1/governance/antigravity/billing-report": frozenset(("project", "month")),
    "/api/v1/governance/antigravity/groups": frozenset(("project", "start", "end", "month", "days")),
    "/api/v1/governance/antigravity/project-caps": frozenset(("project", "start", "end", "month", "days")),
    "/api/v1/governance/antigravity/wtu": frozenset(("project", "as_of", "tz")),
    "/api/v1/governance/audit-log": frozenset(("project", "limit")),
    "/api/v1/finops/pricing": frozenset(("project", "currency")),
    "/api/v1/chargeback/summary": frozenset(("project", "month")),
    "/api/v1/chargeback/report": frozenset(("project", "month", "level", "unitId")),
    "/api/v1/telemetry/connectors/data": frozenset(("project", "id", "limit")),
}
# Slow first-paint pages (5-13 s cold): a cold instance answers them from the durable last-good snapshot at once and
# refreshes in the background (services/route_snapshots.py). Purged on every caps write and settings change.
SNAPSHOT_ROUTES = frozenset((
    "/api/v1/overview/summary", "/api/v1/users", "/api/v1/finops/summary", "/api/v1/models/catalog",
    "/api/v1/gemini-enterprise/summary",
    "/api/v1/notebooklm/summary", "/api/v1/system/available-months", "/api/v1/gemini-enterprise/licenses",
    "/api/v1/gemini-enterprise/features", "/api/v1/gemini-enterprise/file-uploads", "/api/v1/gemini-enterprise/dev-tools",
    "/api/v1/models/usage", "/api/v1/model-armor/summary", "/api/v1/agent-platform/deployments",
    "/api/v1/agent-platform/gateway", "/api/v1/agent-platform/gateways/traffic",
    "/api/v1/governance/antigravity/enforcement", "/api/v1/governance/antigravity/agent-activity",
))
ENFORCE_PATH = "/api/v1/governance/antigravity/enforce"
PASSWORD_CHANGE_ALLOWED_API = frozenset({
    ("GET", "/api/v1/auth/state"),
    ("POST", "/api/v1/auth/login"),
    ("POST", "/api/v1/auth/logout"),
    ("POST", "/api/v1/auth/change-password"),
    ("GET", "/api/v1/bootstrap"),
})

ROUTER = Router()


def _route(method, path, fn, **opts):
    opts.setdefault("mask", {})
    ROUTER.route(method, path, **opts)(fn)


# System
_route("GET", "/api/v1/bootstrap", system.bootstrap, handler=True, mask=False)
_route("GET", "/api/v1/session", system.session, handler=True, mask=False)
# Sign-in (Google / ID-Password) and account access
_route("GET", "/api/v1/auth/state", system.auth_state, handler=True, public=True, mask=False)
_route("POST", "/api/v1/auth/login", system.password_login, handler=True, public=True, rate="login", mask=False)
_route("POST", "/api/v1/auth/change-password", system.change_password, handler=True, rate="login", mask=False)
_route("POST", "/api/v1/auth/logout", system.logout, handler=True, mask=False)
_route("GET", "/api/v1/access", access.summary, admin_read=True, mask=False)
_route("POST", "/api/v1/access/users", access.save_user, admin=True, handler=True, mask=False)
_route("POST", "/api/v1/access/users/delete", access.delete_user, admin=True, mask=False)
_route("POST", "/api/v1/access/requests/dismiss", access.dismiss_request, admin=True, mask=False)
_route("POST", "/api/v1/access/iap", access.allow_iap, admin=True, mask=False)
_route("POST", "/api/v1/access/iap/sync", access.sync_iap, admin=True, mask=False)
_route("POST", "/api/v1/access/oauth", access.connect_oauth, admin=True, handler=True, mask=False)
_route("POST", "/api/v1/access/oauth/delete", access.disconnect_oauth, admin=True, mask=False)
_route("GET", "/api/v1/health", system.health, viewer_view=system.health_viewer_view)
_route("POST", "/api/v1/system/caps-timezone", caps_governance.require(system.sync_caps_timezone), admin=True,
       rate="governance", mask=False)
_route("GET", "/api/v1/system/available-months", system.available_months, cache=True, ttl=1800)
# Viewers get the read-only settings view (deployment identifiers hidden, storage details reduced).
_route("GET", "/api/v1/settings", system.settings_get, mask=False, viewer_view=system.settings_viewer_view)
_route("POST", "/api/v1/settings", system.settings_post, admin=True, mask=False)
_route("POST", "/api/v1/settings/reset", system.settings_reset, admin=True, mask=False)
_route("GET", "/api/v1/ai/models", system.ai_models)
_route("POST", "/api/v1/ai/test", system.ai_test, admin=True, rate="ai")
# Personal widget layouts (any signed-in person, own layout only; never cached across users)
_route("GET", "/api/v1/layouts", layouts.get_layouts, mask=False)
_route("POST", "/api/v1/layouts", layouts.save_layout, mask=False)
# Modules
_route("GET", "/api/v1/overview/summary", overview.summary, module="overview", range=True, cache=True,
       viewer_view=overview.summary_viewer_view)
_route("GET", "/api/v1/gemini-enterprise/summary", gemini_enterprise.summary, module="gemini_enterprise", range=True,
       cache=True)
_route("GET", "/api/v1/gemini-enterprise/licenses", gemini_enterprise.licenses, module="gemini_enterprise", cache=True)
_route("GET", "/api/v1/gemini-enterprise/file-uploads", gemini_enterprise.file_uploads, module="gemini_enterprise",
       range=True, cache=True, mask={"restrict": ("fileName", "fileId")})
# Feature management & model selection: the feature switches (Engine.features) and model overrides (Engine.modelConfigs)
# of every Gemini Enterprise app in one matrix, applied to many apps at once (engines.patch, one audit entry per apply),
# plus project/location-level AI developer tools & Antigravity authorized models (DevToolsConfig v1alpha, read-only).
_route("GET", "/api/v1/gemini-enterprise/features", ge_features.inventory, module="gemini_enterprise", cache=True,
       ttl=60, refreshable=True)
_route("POST", "/api/v1/gemini-enterprise/features/apply", ge_features.apply, module="gemini_enterprise", admin=True,
       rate="governance", mask=False)
_route("GET", "/api/v1/gemini-enterprise/dev-tools", ge_features.dev_tools_inventory, module="gemini_enterprise",
       cache=True, ttl=60, refreshable=True, viewer_view=ge_features.dev_tools_viewer_view)
_route("GET", "/api/v1/notebooklm/summary", notebooklm.summary, module="notebooklm", range=True, cache=True)
_route("GET", "/api/v1/forecast/exhaustion", forecast.exhaustion, module="forecast", range=True, cache=True)
_route("GET", "/api/v1/forecast/scorecard", forecast.scorecard, module="forecast", range=True, cache=True)
_route("GET", "/api/v1/forecast/caps", forecast.caps, module="forecast", range=True, cache=True)
_route("GET", "/api/v1/forecast/outcomes", forecast.outcomes, module="forecast", range=True, cache=True)
_route("GET", "/api/v1/models/usage", models.usage, module="model_usage", range=True, cache=True)
_route("GET", "/api/v1/models/detail", models.detail, module="model_usage", range=True, cache=True)
_route("GET", "/api/v1/models/catalog", models.catalog, module="model_usage", cache=True)
_route("GET", "/api/v1/agent-platform/gateway", gateway.summary, module="agent_gateway", range=True, cache=True,
       mask={"ips": ("callerIp",)})
# Agent Gateway (the product): gateways with their authorization policies, extensions, telemetry policies and
# bound workloads; traffic from the gateway request log, access decisions and metrics. The POST routes create,
# update and delete gateways and switch access authorization; each call is written to the governance audit log.
_route("GET", "/api/v1/agent-platform/gateways", agent_gateway.inventory, module="agent_gateway", cache=True, ttl=60,
       viewer_view=agent_gateway.inventory_viewer_view)
_route("GET", "/api/v1/agent-platform/gateways/traffic", agent_gateway.traffic, module="agent_gateway", range=True,
       cache=True, viewer_view=agent_gateway.traffic_viewer_view)
_route("GET", "/api/v1/agent-platform/gateways/operation", agent_gateway.operation, module="agent_gateway",
       admin_read=True, mask=False)
_route("POST", "/api/v1/agent-platform/gateways", agent_gateway.create, module="agent_gateway", admin=True,
       rate="governance", mask=False)
_route("POST", "/api/v1/agent-platform/gateways/update", agent_gateway.update, module="agent_gateway", admin=True,
       rate="governance", mask=False)
_route("POST", "/api/v1/agent-platform/gateways/delete", agent_gateway.delete, module="agent_gateway", admin=True,
       rate="governance", mask=False)
_route("POST", "/api/v1/agent-platform/gateways/access", agent_gateway.access, module="agent_gateway", admin=True,
       rate="governance", mask=False)
_route("GET", "/api/v1/agent-platform/registry", agents.registry, module="agent_registry", range=True, cache=True)
_route("GET", "/api/v1/agent-platform/deployments", agents.deployments, module="agent_deployments", range=True,
       cache=True)
# One Agent Engine deployment: telemetry, models and tools, revisions, traces, topology, evaluation. Each route
# resolves project, region and engine against the engines the workspace lists (agent_detail.target).
_route("GET", "/api/v1/agent-platform/agent", agent_detail.overview, module="agent_deployments", cache=True, ttl=60)
_route("GET", "/api/v1/agent-platform/agent/telemetry", agent_detail.telemetry, module="agent_deployments",
       range=True, cache=True)
_route("GET", "/api/v1/agent-platform/agent/models", agent_detail.models_tools, module="agent_deployments",
       range=True, cache=True)
_route("GET", "/api/v1/agent-platform/agent/revisions", agent_detail.revisions, module="agent_deployments",
       cache=True, ttl=60)
_route("GET", "/api/v1/agent-platform/agent/traces", agent_detail.traces, module="agent_deployments", range=True,
       cache=True, ttl=30, mask={"restrict": ("userId",)})
_route("GET", "/api/v1/agent-platform/agent/trace", agent_detail.trace, module="agent_deployments", cache=True,
       ttl=300, mask={"restrict": ("userId",)})
_route("GET", "/api/v1/agent-platform/agent/topology", agent_detail.topology, module="agent_deployments",
       range=True, cache=True)
_route("GET", "/api/v1/agent-platform/agent/evaluation", agent_detail.evaluation, module="agent_deployments",
       range=True, cache=True)
# Playground: an administrator sends a message to a deployed agent. It runs the agent (model and tool calls),
# so it is an administrator action with the AI rate limit, and every call is written to the audit log.
_route("POST", "/api/v1/agent-platform/agent/playground", agent_detail.playground, module="agent_deployments",
       admin=True, rate="ai", mask=False)
_route("GET", "/api/v1/model-armor/summary", model_armor.summary, module="model_armor", range=True, cache=True)
_route("GET", "/api/v1/model-armor/events", model_armor.events, module="model_armor", range=True, cache=True,
       mask={"restrict": ("text",)})
_route("GET", "/api/v1/users", users.list_users, module="users", range=True, cache=True)
# Viewers get no access action flags (viewer_view, after the role-blind cache): they cannot act, and the flags tell
# who is an administrator.
_route("GET", "/api/v1/users/detail", users.detail, module="users", range=True, cache=True,
       mask={"restrict": ("text", "fileName", "fileId")}, viewer_view=users.detail_viewer_view)
_route("POST", "/api/v1/users/access-action", users.access_action, module="users", admin=True, rate="governance",
       mask=False)
# Usage caps, blocks and enforcement run in the Caps API (the only enforcement engine); the routes below are the
# control plane's backend-for-frontend over it. Without the Caps API client (CAPS_API_BASE_URL and CAPS_API_KEY) each
# answers 503 caps_api_not_configured with a remediation message (caps_governance.require).
_CAPS = caps_governance.require
_route("GET", "/api/v1/governance/antigravity/status", _CAPS(caps_governance.status), module="antigravity", cache=True,
       ttl=60, snapshot=True, refreshable=True, viewer_view=caps_governance.status_viewer_view)
_route("GET", "/api/v1/governance/antigravity/usage", _CAPS(caps_governance.historical_usage), module="antigravity",
       cache=True, ttl=120, viewer_view=caps_governance.usage_viewer_view)
_route("GET", "/api/v1/governance/antigravity/billing-report", _CAPS(caps_chargeback.governance_billing_report),
       module="antigravity", cache=True, ttl=300)
# Retired with the local enforcement engine (410 Gone): the ad hoc cap run and the marker role setup (D2).
_route("POST", "/api/v1/governance/antigravity/cap", caps_governance.gone(caps_governance.GONE_CAP),
       module="antigravity", admin=True, rate="governance")
_route("POST", "/api/v1/governance/antigravity/user-action", _CAPS(caps_governance.user_action), module="antigravity",
       admin=True, rate="governance")
_route("POST", "/api/v1/governance/antigravity/setup", caps_governance.gone(caps_governance.GONE_SETUP),
       module="antigravity", admin=True, rate="governance")
# Per-user caps: administrator enforcement runs (Run now), manual review decisions, exception rules. A Cloud Scheduler
# call left by an older deployment (OIDC token) is refused with 410: scheduled enforcement runs in the Caps API.
_route("POST", ENFORCE_PATH, _CAPS(caps_governance.enforce), module="antigravity", admin=True, rate="governance",
       scheduler=True)
_route("POST", "/api/v1/governance/antigravity/review", _CAPS(caps_governance.review), module="antigravity",
       admin=True, rate="governance")
_route("POST", "/api/v1/governance/antigravity/exceptions", _CAPS(caps_governance.exception_save),
       module="antigravity", admin=True, rate="governance")
_route("POST", "/api/v1/governance/antigravity/exceptions/delete", _CAPS(caps_governance.exception_delete),
       module="antigravity", admin=True, rate="governance")
# Priority-based group governance (Caps API v1.4.9+ native groups with local fallback) and bulk user actions.
_route("GET", "/api/v1/governance/antigravity/iam-groups", _CAPS(caps_groups.discover_iam_groups), module="antigravity",
       admin_read=True, cache=True, ttl=120)
_route("GET", "/api/v1/governance/antigravity/caps-onboarding", _CAPS(caps_governance.caps_onboarding_plan),
       module="antigravity", admin_read=True)
_route("POST", "/api/v1/governance/antigravity/caps-onboarding/apply", _CAPS(caps_governance.caps_onboarding_apply),
       module="antigravity", admin=True, rate="governance", mask=False)
_route("POST", "/api/v1/governance/antigravity/vertex-logging/enable", _CAPS(caps_governance.enable_vertex_logging),
       module="antigravity", admin=True, rate="governance", mask=False)
_route("GET", "/api/v1/governance/antigravity/groups", _CAPS(caps_groups.list_groups), module="antigravity",
       cache=True, ttl=60, viewer_view=caps_groups.groups_viewer_view)
_route("POST", "/api/v1/governance/antigravity/groups", _CAPS(caps_groups.save_group), module="antigravity",
       admin=True, rate="governance")
_route("POST", "/api/v1/governance/antigravity/groups/delete", _CAPS(caps_groups.delete_group), module="antigravity",
       admin=True, rate="governance")
_route("POST", "/api/v1/governance/antigravity/groups/members", _CAPS(caps_groups.update_members), module="antigravity",
       admin=True, rate="governance")
_route("POST", "/api/v1/governance/antigravity/groups/sync", _CAPS(caps_groups.sync_group), module="antigravity",
       admin=True, rate="governance")
_route("POST", "/api/v1/governance/antigravity/groups/cap", _CAPS(caps_groups.save_group_cap), module="antigravity",
       admin=True, rate="governance")
_route("POST", "/api/v1/governance/antigravity/groups/action", _CAPS(caps_groups.group_action), module="antigravity",
       admin=True, rate="governance")
_route("POST", "/api/v1/governance/antigravity/bulk-action", _CAPS(caps_groups.bulk_user_action), module="antigravity",
       admin=True, rate="governance")
# Project spend caps and model access / user model rules (Caps API v1.5+).
_route("GET", "/api/v1/governance/antigravity/project-caps", _CAPS(caps_control.project_caps), module="antigravity",
       mask={"nulls": ("budget", "etag")}, cache=True, ttl=30, viewer_view=caps_control.project_caps_viewer_view,
       snapshot=True)
_route("POST", "/api/v1/governance/antigravity/project-caps", _CAPS(caps_control.save_project_cap),
       module="antigravity", admin=True, rate="governance")
_route("POST", "/api/v1/governance/antigravity/project-caps/delete", _CAPS(caps_control.delete_project_cap),
       module="antigravity", admin=True, rate="governance")
_route("POST", "/api/v1/governance/antigravity/project-caps/lift", _CAPS(caps_control.lift_project_cap),
       module="antigravity", admin=True, rate="governance")
# Retired (410 Gone): post-hoc model-rule blocking was removed from the UI because GCP IAM Deny cannot target a
# single model without blocking the whole AI service; keep the 4 routes retired so no hidden rule can silently block.
_route("GET", "/api/v1/governance/antigravity/model-control",
       caps_governance.gone(caps_governance.GONE_MODEL_CONTROL), module="antigravity")
_route("POST", "/api/v1/governance/antigravity/model-rules/group",
       caps_governance.gone(caps_governance.GONE_MODEL_CONTROL), module="antigravity", admin=True, rate="governance")
_route("POST", "/api/v1/governance/antigravity/model-rules/default",
       caps_governance.gone(caps_governance.GONE_MODEL_CONTROL), module="antigravity", admin=True, rate="governance")
_route("POST", "/api/v1/governance/antigravity/model-rules/evaluate",
       caps_governance.gone(caps_governance.GONE_MODEL_CONTROL), module="antigravity", admin=True, rate="governance")
# Who a cap policy change would suspend (saves nothing). The save is refused without the token of this answer, so it is
# available from the settings page as well when the Antigravity module is off.
_route("POST", "/api/v1/governance/antigravity/policy-preview", _CAPS(system.policy_preview), admin=True,
       rate="governance", mask=False)
# Current and next cap periods for period settings being edited (computation only, no data).
_route("GET", "/api/v1/governance/antigravity/period-preview", caps_governance.period_preview, module="antigravity",
       mask=False)
# Retired Pub/Sub push endpoint of the local real-time enforcement: a push subscription left by an older deployment
# gets 410 Gone (its own rate bucket, as before) until scripts/acp_freeze_enforcement.sh --delete removes it.
_route("POST", caps_governance.USAGE_EVENT_ROUTE, caps_governance.usage_event, module="antigravity", admin=True,
       scheduler=True, general="usage_event", mask=False)
# Caps policy (backend, services, surge guard), project caps and leftovers of the retired local engine. Viewers and
# guests get only whether spend caps are on (viewer_view, after the cache): caps are keyed by project id.
# Gemini Enterprise WTU pools (refill clock, forecast) and per-person quota status (Caps API v1.6+).
_route("GET", "/api/v1/governance/antigravity/wtu", _CAPS(caps_wtu.pools), module="antigravity", cache=True, ttl=30,
       refreshable=True, viewer_view=caps_wtu.pools_viewer_view)
_route("GET", "/api/v1/governance/antigravity/quota-status", _CAPS(caps_wtu.quota_status), module="antigravity",
       admin_read=True)
# Requests of people for a higher cap (Caps API). They hold names and reasons, so only administrators read or decide them.
_route("GET", "/api/v1/governance/antigravity/cap-requests", _CAPS(caps_requests.list_requests), module="antigravity",
       admin_read=True, mask=False)
_route("POST", "/api/v1/governance/antigravity/cap-requests/approve", _CAPS(caps_requests.approve),
       module="antigravity", admin=True, rate="governance", mask=False)
_route("POST", "/api/v1/governance/antigravity/cap-requests/reject", _CAPS(caps_requests.reject),
       module="antigravity", admin=True, rate="governance", mask=False)
_route("POST", "/api/v1/governance/antigravity/cap-requests/cancel", _CAPS(caps_requests.cancel),
       module="antigravity", admin=True, rate="governance", mask=False)
_route("GET", "/api/v1/governance/antigravity/enforcement", _CAPS(caps_governance.enforcement_status),
       module="antigravity", mask={"nulls": ("budget", "etag")}, cache=True, ttl=60,
       viewer_view=caps_governance.enforcement_viewer_view)
_route("GET", "/api/v1/governance/audit-log", _CAPS(caps_governance.audit_log), module="antigravity",
       admin_read=True, cache=True, ttl=30, viewer_view=caps_governance.audit_log_viewer_view)
_route("GET", "/api/v1/governance/antigravity/agent-activity", agent_activity.summary, module="antigravity", range=True,
       cache=True)
_route("GET", "/api/v1/finops/summary", finops.summary, module="finops", range=True, cache=True,
       viewer_view=finops.summary_viewer_view)
_route("GET", "/api/v1/finops/pricing", pricing_sync.get_pricing, module="finops", cache=True, ttl=60)
_route("POST", "/api/v1/finops/pricing/sync", pricing_sync.trigger_sync, module="finops", admin=True,
       rate="governance", scheduler=True)
_route("POST", "/api/v1/finops/pricing/ack", pricing_sync.acknowledge_alerts, module="finops", admin=True,
       rate="governance")
# guest=True: one of the few POST routes a guest may call (read-only AI analysis, rate limited).
_route("POST", "/api/v1/finops/spikes/analyze", finops.analyze_spike, module="finops", rate="ai", guest=True)
# Workspace scope: projects under the configured folder or organization (or the listed projects).
_route("GET", "/api/v1/scope/projects", scope.scope_projects, cache=True, ttl=300, mask={"restrict": ("labels",)})
_route("POST", "/api/v1/scope/projects/exclude", scope.exclude_projects, admin=True, mask=False)
# Organization chargeback: the organization tree from an HR CSV (dry run, then apply), usage cost by person, project
# and organization unit, and the month close. The CSV import is the only route with a body above 64 KB.
_route("GET", "/api/v1/org/tree", org_model.tree, module="chargeback", cache=True, ttl=60)
# The body is the JSON {"csv": text}: escaped line breaks and quotes can make it up to about twice the CSV text, so
# the body limit is above the CSV limit (org_model.MAX_CSV_BYTES, 5 MB) and the CSV check gives the precise answer.
_route("POST", "/api/v1/org/import", org_model.import_csv, module="chargeback", admin=True, rate="governance",
       max_body=2 * org_model.MAX_CSV_BYTES + 64 * 1024,
       too_large="The CSV file is larger than %d MB." % (org_model.MAX_CSV_BYTES // (1024 * 1024)))
# Click-based organization editor: the editable model with the people, groups and projects already known, and the
# JSON save of the whole model (no CSV needed).
_route("GET", "/api/v1/org/editor", org_model.editor, module="chargeback", admin_read=True)
_route("POST", "/api/v1/org/save", org_model.save_model, module="chargeback", admin=True, rate="governance",
       max_body=4 * 1024 * 1024)
_route("GET", "/api/v1/chargeback/summary", chargeback.summary, module="chargeback", cache=True, ttl=300)
_route("GET", "/api/v1/chargeback/report", chargeback.report, module="chargeback", cache=True, ttl=300)
_route("POST", "/api/v1/chargeback/close", chargeback.close, module="chargeback", admin=True, rate="governance")
# Monthly budgets of organization units and projects (5,000 budgets are about 850 KB) and the project caps of
# hard-capped projects (Caps API /v1/caps/projects). Only administrators read the project cap details.
_route("GET", "/api/v1/budgets", _CAPS(caps_budgets.get_budgets), module="chargeback", cache=True, ttl=60,
       viewer_view=caps_budgets.budgets_viewer_view)
_route("POST", "/api/v1/budgets", _CAPS(caps_budgets.save_budgets), module="chargeback", admin=True,
       rate="governance", max_body=2 * 1024 * 1024)
_route("GET", "/api/v1/budgets/spend-caps", _CAPS(caps_budgets.get_spend_caps), module="chargeback", admin_read=True)
_route("POST", "/api/v1/budgets/spend-caps/apply", _CAPS(caps_budgets.apply_spend_caps), module="chargeback",
       admin=True, rate="governance")
_route("POST", "/api/v1/budgets/spend-caps/lift", _CAPS(caps_budgets.lift_spend_cap), module="chargeback", admin=True,
       rate="governance")
# Scope picker: projects, folders and organizations the service identity can see (administrators).
_route("GET", "/api/v1/scope/candidates", scope.candidates, admin_read=True)
_route("GET", "/api/v1/telemetry/discover", telemetry.discover, module="telemetry", admin_read=True)
_route("GET", "/api/v1/telemetry/connectors", telemetry.list_connectors, module="telemetry", cache=True, ttl=60)
_route("POST", "/api/v1/telemetry/connectors", telemetry.save_connector, module="telemetry", admin=True)
_route("POST", "/api/v1/telemetry/connectors/delete", telemetry.delete_connector, module="telemetry", admin=True)
_route("POST", "/api/v1/telemetry/sources/override", telemetry.save_override, module="telemetry", admin=True)
_route("POST", "/api/v1/telemetry/profiles/refresh", telemetry.refresh_profiles, module="telemetry", admin=True,
       rate="ai")
_route("POST", "/api/v1/telemetry/groups/dashboard", telemetry.group_dashboard, module="telemetry", admin=True)
# Log Router -> BigQuery routes with cost controls (sampling, severity, exclusions, retention, daily budgets).
_route("POST", "/api/v1/telemetry/sinks", telemetry_routing.legacy_create_sink, module="telemetry", admin=True)
_route("GET", "/api/v1/telemetry/routing", telemetry_routing.get_routing, module="telemetry",
       admin_read=True, cache=True, ttl=30)
_route("POST", "/api/v1/telemetry/routing/estimate", telemetry_routing.estimate_route, module="telemetry", admin=True)
_route("POST", "/api/v1/telemetry/routing/routes", telemetry_routing.save_route, module="telemetry", admin=True,
       rate="governance")
_route("POST", "/api/v1/telemetry/routing/routes/action", telemetry_routing.route_action, module="telemetry",
       admin=True, rate="governance")
_route("POST", "/api/v1/telemetry/routing/enforce", telemetry_routing.enforce, module="telemetry", admin=True,
       rate="governance", scheduler=True)
_route("GET", "/api/v1/telemetry/connectors/data", telemetry.connector_data, module="telemetry", range=True,
       cache=True, mask={"nulls": ("payload", "message")})
# Scheduled maintenance tick: daily price check at the configured time, route budget guard, route upkeep.
_route("POST", "/api/v1/system/maintenance", maintenance.run, admin=True, rate="governance", scheduler=True)
# Results can contain free text that the dashboards withhold from viewers: administrators always, viewers
# only when an administrator allows it (analyst.available_to); guests follow the viewer policy.
_route("POST", "/api/v1/analyst/chat", analyst.chat, module="analyst", rate="ai", allow=analyst.available_to,
       deny=analyst.VIEWER_DENIED, guest=True)


class App:
    def __init__(self, environ=None):
        self.environ = os.environ if environ is None else environ
        base, self.loaded_files = config.load_base_settings(self.environ)
        resolve_auth_mode(base["security"]["auth_mode"], self.environ)  # validates early
        _refuse_unprotected_bind(base, self.environ)
        _refuse_iap_without_audience(base, self.environ)
        self.gcp = Gcp()
        self.registry = SchemaRegistry(self.gcp)
        self.ai = AiEngine(self.gcp)
        self.cache = TTLCache(1024)
        self.limiter = RateLimiter()
        # Failed password checks per account (sign-in and change-password), on top of the per-client buckets.
        self.login_throttle = LoginThrottle()
        self.verifier = IapVerifier()
        self.site = StaticSite(WEB_ROOT, __version__)
        self.router = ROUTER
        self.settings = SettingsManager(base, make_store(base, self.gcp, self.environ))
        # Caps API client: configured only when CAPS_API_BASE_URL and CAPS_API_KEY are both set. The caps, usage and
        # enforcement pages need it (503 caps_api_not_configured otherwise); its GET cache is shared by every request.
        self.caps_client = caps_client.from_settings(base, self.environ)
        self.user_docs = UserDocStore(self.settings.store)
        self.aux_docs = AuxDocStore(self.settings.store)
        mode = resolve_auth_mode(base["security"]["auth_mode"], self.environ)
        self.auth = None
        if mode == "google":
            quota_project = config.quota_project(base) or ""
            self.auth = GoogleSignIn(base, self.environ, self.settings,
                                     secret_reader=lambda version: oauth_client.read_version(self.gcp, version,
                                                                                             quota_project))
        self.bridge = None
        if base["security"].get("bridge_return_url"):
            # Sign-in bridge service: only /auth/bridge behind Identity-Aware Proxy.
            if mode != "iap":
                raise ValueError("security.bridge_return_url (BRIDGE_RETURN_URL) requires auth_mode=iap")
            self.bridge = SignInBridge(base, self.environ)
        uid_secret = (self.environ.get("UID_SECRET") or self.environ.get("SESSION_SECRET") or "").strip()
        if not uid_secret and self.environ.get("K_SERVICE"):
            uid_secret = (self.environ.get("CAPS_API_KEY") or "").strip() or secrets.token_hex(32)
        self._uid_secret = uid_secret or None
        set_uid_secret(self._uid_secret)

    def on_settings_changed(self):
        self.cache.clear()
        route_snapshots.purge(self)

    def invalidate_governance(self):
        """After a cap, block, rule, group or budget write: drops every cached answer that can show caps state, but
        keeps the routes that never read it (gateways, Model Armor, Gemini Enterprise, NotebookLM, telemetry, the
        agent pages, pricing, available months). Clearing those too sent every page back to a cold read (10-30 s
        Cloud Logging / BigQuery queries) after each administrator write."""
        self.cache.clear_matching(lambda key: not _unaffected_by_governance(key))
        route_snapshots.purge(self)


# Cached routes and memos that never read caps, blocks, rules, groups or budgets (invalidate_governance keeps them).
_GOVERNANCE_UNAFFECTED_ROUTES = ("/api/v1/agent-platform/", "/api/v1/model-armor/", "/api/v1/gemini-enterprise/",
                                 "/api/v1/notebooklm/", "/api/v1/telemetry/", "/api/v1/system/available-months",
                                 "/api/v1/finops/pricing", "/api/v1/models/catalog")
_GOVERNANCE_UNAFFECTED_MEMOS = ("agent_gateways",)


def _unaffected_by_governance(key):
    if not isinstance(key, tuple) or len(key) < 2:
        return False
    if key[0] == "route":
        return isinstance(key[1], str) and key[1].startswith(_GOVERNANCE_UNAFFECTED_ROUTES)
    if key[0] == "memo":
        return key[1] in _GOVERNANCE_UNAFFECTED_MEMOS
    return False


def _cache_key(path, params, rng, version, allowed_params=None):
    # Preserve start/end/granularity in `rest` for routes that parse custom date ranges without `range=True`
    # (e.g. /api/v1/governance/antigravity/usage and /api/v1/governance/antigravity/project-caps), while restricting
    # keys to the route's allowlist so arbitrary query params cannot bust the cache.
    allowed = allowed_params if allowed_params is not None else ROUTE_CACHE_PARAMS.get(path, _DEFAULT_CACHE_PARAMS)
    skip = (RANGE_PARAMS | REFRESH_PARAMS) if rng else REFRESH_PARAMS
    rest = tuple(sorted((k, v) for k, v in (params or {}).items() if k not in skip and k in allowed))
    window = (rng.start.isoformat(), rng.end.isoformat(), rng.granularity, rng.tz_name) if rng else None
    return ("route", path, window, rest, version)


def _is_canonical_snapshot_request(key, rng, settings):
    """True only for canonical default-parameter requests so custom filters/dates never bloat GCS aux/rs_* docs."""
    rest = key[3] if len(key) > 3 else ()
    for k, v in rest:
        if k == "project" and str(v or "").strip().lower() in ("", "all"):
            continue
        return False
    if rng is not None:
        default_days = int(((settings or {}).get("workspace") or {}).get("default_range_days") or 14)
        today = timeutil.today_in(rng.tz_name)
        if rng.granularity != "day" or rng.days != default_days or rng.end != today:
            return False
    return True


class ControlPlaneHandler(BaseHandler):
    app = None

    def handle_api(self, method, path, query):
        app = self.app
        if app.bridge is not None:
            raise ApiError("not_found", "Endpoint not found.")
        # Routes with a larger body limit (max_body) read the body only after authentication, CSRF and the
        # administrator check; their connection is not reused, so a rejection never leaves unread bytes behind.
        hit = app.router.routes.get((method, path)) if method == "POST" else None
        big = int((hit[1] if hit else {}).get("max_body") or 0)
        if big:
            self.close_connection = True
        raw = self.read_body_bytes() if (method == "POST" and not big) else b""
        fn, opts = app.router.resolve(method, path)
        app.settings.maybe_reload()
        settings, version = app.settings.snapshot()
        bearer = opts.get("scheduler") and (self.headers.get("Authorization") or "")[:7].lower() == "bearer "
        if bearer:
            # Cloud Scheduler: Google-signed OIDC token of an allowed service account (no cookies).
            identity = scheduler_identity(self.headers, settings, app.verifier, path, environ=app.environ)
        elif opts.get("public"):
            mode = resolve_auth_mode(settings["security"]["auth_mode"], app.environ)
            identity = Identity("anonymous", "viewer", mode,
                                "anon:%s" % anonymous_key(self.headers, self.client_ip(), app.environ))
        else:
            identity = authenticate(self.headers, self.client_ip(), settings, app.verifier, app.environ,
                                    sessions=app.auth, settings_mgr=app.settings)
        guest = identity.auth_mode == GUEST_MODE
        # Signed-in sessions (verified cp_session cookie) get their own general bucket (QA WS4-10).
        session_token = None
        if identity.auth_mode == "google" and not bearer and not opts.get("public"):
            session_name = ("__Host-" + SESSION_COOKIE) if self.is_https else SESSION_COOKIE
            session_token = read_cookie(self.headers, session_name)
        app.limiter.check_general(identity.rate_key, session_token,
                                  (opts.get("general") if bearer else None) or "general")
        if (not opts.get("public") and not bearer and app.auth is not None
                and (method, path) not in PASSWORD_CHANGE_ALLOWED_API
                and app.auth.must_change_password(identity.email)):
            self.send_json(403, {"error": {"code": "password_change_required",
                                           "message": PASSWORD_CHANGE_REQUIRED_MESSAGE}})
            return
        if opts.get("admin_read") and not identity.is_admin:
            raise ApiError("forbidden", "Administrator privileges are required to view or manage access settings. "
                                        "Grant Administrator permissions to this account to proceed.")
        body = None
        if method == "POST":
            if guest and not opts.get("guest"):
                raise ApiError("forbidden", GUEST_READ_ONLY_MESSAGE)
            if not bearer and not csrf_valid(self.headers, self.is_https):
                raise ApiError("csrf_failed", "CSRF validation failed. Reload the page and try again.")
            if opts.get("admin") and not identity.can_write:
                raise ApiError("forbidden", "Administrator privileges are required to change settings or run controls. "
                                            "Grant the required Administrator / IAM permissions to proceed.")
            if big:
                if opts.get("rate"):
                    app.limiter.check(identity.rate_key, opts["rate"])
                if opts.get("module") and not settings["modules"].get(opts["module"], False):
                    raise ApiError("module_disabled", "This module is disabled in the workspace settings.")
                mb = max(1, big // (1024 * 1024))
                raw = self.read_body_bytes(limit=big, drain_max=MAX_DRAIN_BYTES,
                                           too_large=opts.get("too_large") or
                                           "The upload is larger than %d MB. Use a smaller file." % mb)
            body = parse_json_object(raw)
        if opts.get("rate") and not big:
            app.limiter.check(identity.rate_key, opts["rate"])
        module = opts.get("module")
        if module:
            if not settings["modules"].get(module, False):
                raise ApiError("module_disabled", "This module is disabled in the workspace settings.")
            if not config.workspace_configured(settings):
                raise ApiError("not_configured", "The workspace is not configured. Set workspace.project_id first.")
        allow = opts.get("allow")
        if allow is not None and not allow(identity, settings):
            raise ApiError("forbidden", opts.get("deny") or "This feature is not available to your role.")
        if guest and opts.get("rate") == "ai":
            app.limiter.check("guest:all", "guest_ai")
        params = parse_query(query)
        rng = None
        if opts.get("range"):
            rng = timeutil.parse_range(params, settings["workspace"]["timezone"],
                                       settings["workspace"]["default_range_days"])
        ctx = svc_base.Ctx(app, settings, version, identity, params, body, rng)
        extra_headers = []
        cached = False
        generated = None
        try:
            if opts.get("cache") and method == "GET":
                ttl = opts.get("ttl") or int(settings["server"].get("cache_ttl_seconds") or 0)
                key = _cache_key(path, params, rng, version)
                wants_refresh = any(str(params.get(p) or "").lower() in ("1", "true", "yes") for p in REFRESH_PARAMS)
                refresh_requested = False
                if opts.get("refreshable") and wants_refresh:
                    if not identity.is_admin:
                        app.limiter.check(identity.rate_key, "refresh")
                        if guest:
                            app.limiter.check("guest:all", "refresh")
                    else:
                        app.limiter.check(identity.rate_key, "refresh")
                    refresh_requested = True
                    app.cache.delete(key)

                def compute():
                    value = fn(ctx)
                    return {"data": value, "warnings": list(ctx.warnings), "sources": sorted(ctx.sources),
                            "generatedAt": now_iso()}
                cacheable = lambda r: not any(w["code"] in svc_base.TRANSIENT_CODES for w in r["warnings"])
                # Slow first-paint routes keep a durable last-good snapshot (snapshot=True, SNAPSHOT_ROUTES),
                # written only for canonical default-parameter requests so custom queries never bloat GCS.
                snap_name = bool(opts.get("snapshot") or path in SNAPSHOT_ROUTES)
                snap_canonical = snap_name and _is_canonical_snapshot_request(key, rng, settings)
                result = None
                if snap_canonical and not refresh_requested and not app.cache.has_any(key):
                    # Cold instance: answer with the last good result saved by any instance, refresh behind it.
                    result = route_snapshots.load(app, key)
                    if result is not None:
                        cached = True
                        route_snapshots.refresh_async(app, key, ttl, compute, cacheable)
                if result is None:
                    snap_gen = route_snapshots.generation()
                    snap_shared_gen = route_snapshots.shared_generation(app) if snap_canonical else None
                    result, cached = app.cache.get_or_compute(key, ttl, compute, cacheable=cacheable)
                    if snap_name:
                        route_snapshots.mark_seen(key)
                    if snap_canonical and not cached and cacheable(result):
                        route_snapshots.save_async(app, key, result, snap_gen, shared_gen=snap_shared_gen)
                data, warnings, sources, generated = (result["data"], result["warnings"], result["sources"],
                                                      result["generatedAt"])
            else:
                out = fn(ctx, self) if opts.get("handler") else fn(ctx)
                if isinstance(out, tuple):
                    out, extra_headers = out
                data, warnings, sources = out, ctx.warnings, sorted(ctx.sources)
        except caps_client.CapsApiError as err:
            LOG.warning("unhandled caps api error path=%s status=%s code=%s", path, err.status, err.code)
            raise caps_client.api_error_for(err, saving=(method == "POST")) from err
        except GcpError as err:
            LOG.warning("unhandled upstream error path=%s kind=%s", path, err.kind)
            if err.kind == "credentials":
                raise ApiError("upstream_error", "Google Cloud credentials are unavailable.")
            raise ApiError("upstream_error", "An upstream Google Cloud service is unavailable.")
        viewer_view = opts.get("viewer_view")
        if viewer_view is not None and identity.role != "admin":
            data = viewer_view(data)
        if identity.role != "admin":
            # The billing account ID is an administrator detail (bootstrap, settings view). The standard billing export
            # table is named after it, and that name is part of the source labels and warnings of every cost answer.
            # Also redact legacy IAM deny policy IDs from cached enforcement warnings.
            sources = [mask_billing_ids(s) for s in sources]
            redacted_warnings = []
            for w in warnings:
                if isinstance(w, dict):
                    item = {k: mask_billing_ids(v) for k, v in w.items()}
                    if item.get("source") == caps_governance.LEGACY_DENY_SOURCE:
                        item["message"] = caps_governance.redact_legacy_deny_warning(item.get("message"))
                    redacted_warnings.append(item)
                else:
                    redacted_warnings.append(w)
            warnings = redacted_warnings
        mask = opts.get("mask")
        if mask is not False and not identity.can_write:
            mask_emails = guest or bool(settings["security"].get("mask_pii_for_viewers", False))
            restrict_keys = mask.get("restrict", ()) if isinstance(mask, dict) else ()
            ip_keys = mask.get("ips", ("callerIp",)) if isinstance(mask, dict) else ("callerIp",)
            null_keys = mask.get("nulls", ()) if isinstance(mask, dict) else ()
            data = mask_for_viewer(data, restrict_keys=restrict_keys, ip_keys=ip_keys, null_keys=null_keys,
                                   mask_emails=mask_emails)
            if mask_emails:
                warnings = mask_for_viewer(warnings)
        if guest:
            # Public demo: identifiers are removed from everything a guest receives, including the routes that
            # opt out of viewer masking (bootstrap, session, settings view).
            terms = settings["security"].get("guest_redact_terms") or ()
            data, warnings, sources = guest_scrub(data, terms), guest_scrub(warnings, terms), guest_scrub(sources, terms)
        payload = envelope(data, cached=cached, range_meta=rng.meta() if rng else None, sources=sources,
                           warnings=warnings, generated_at=generated)
        self.send_json(200, payload, extra_headers)

    # -- server-handled pages: sign-in page, Google sign-in flow and the access gate --------
    def handle_page(self, method, path, query):
        app = self.app
        if method != "GET" or path.startswith("/assets/") or path == "/favicon.ico":
            return False
        if app.bridge is not None:
            return self._handle_bridge(path, query)
        canonical = app.auth.canonical_host() if app.auth is not None else None
        if canonical and (self.headers.get("Host") or "").strip().lower() != canonical:
            safe_path = path if path.startswith("/") else "/" + path
            if safe_path.startswith("//"):
                safe_path = "/" + safe_path.lstrip("/")
            base_url = (app.auth.public_base_url or "").rstrip("/")
            self.send_redirect(base_url + safe_path + ("?" + query if query else ""))
            return True
        app.settings.maybe_reload()
        settings, _ = app.settings.snapshot()
        if path in ("/login", "/logout"):
            self.send_template("login.html")
            return True
        if path.startswith("/auth/"):
            allowed, _retry = app.limiter.allow(
                "login:%s" % anonymous_key(self.headers, self.client_ip(), app.environ), "login")
            if not allowed:
                self.send_redirect("/login?error=rate_limited")
                return True
            if app.auth is None:
                self.send_redirect("/login?error=unavailable")
                return True
            if path == "/auth/google/start":
                location, cookies = app.auth.start(self.headers, query)
            elif path == "/auth/google/callback":
                location, cookies = app.auth.callback(self.headers, query, settings)
            else:
                raise ApiError("not_found", "Page not found.")
            self.send_redirect(location, cookies)
            return True
        if app.auth is not None:
            claims = app.auth.user_from_headers(self.headers, settings)
            if claims is not None and app.auth.must_change_password(claims.get("email")):
                dest = "/login?change_password=1"
                nxt = safe_next(path)
                if nxt != "/":
                    dest += "&next=" + urllib.parse.quote(nxt, safe="/")
                self.send_redirect(dest)
                return True
            if not settings["security"].get("guest_access") and claims is None:
                # Every application page requires a session (unless guest access is on); static assets stay public
                # for the sign-in page.
                self.send_redirect("/login?next=" + urllib.parse.quote(safe_next(path), safe="/"))
                return True
        return False

    def _handle_bridge(self, path, query):
        """Sign-in bridge service: IAP has authenticated the caller; return an assertion to the
        dashboard. Every other page goes to the dashboard's sign-in page."""
        app = self.app
        if path != "/auth/bridge":
            self.send_redirect(app.bridge.return_url + "/login")
            return True
        settings, _ = app.settings.snapshot()
        identity = authenticate(self.headers, self.client_ip(), settings, app.verifier, app.environ)
        allowed, _retry = app.limiter.allow("login:%s" % identity.rate_key, "login")
        if not allowed:
            self.send_redirect(app.bridge.return_url + "/login?error=rate_limited")
            return True
        self.send_redirect(app.bridge.redirect_for(identity.email, query))
        return True


def _refuse_iap_without_audience(base, environ):
    """auth_mode=iap needs the audience of this service's IAP resource (IAP_AUDIENCE). On Cloud Run a missing one is
    a configuration error and the service does not start; elsewhere it starts and refuses every IAP sign-in
    (security.authenticate), so nothing is ever accepted without the audience check."""
    sec = base.get("security") or {}
    if resolve_auth_mode(sec.get("auth_mode"), environ) != "iap" or str(sec.get("iap_audience") or "").strip():
        return
    if environ.get("K_SERVICE"):
        raise ValueError("auth_mode=iap requires security.iap_audience (IAP_AUDIENCE): set it to "
                         "/projects/PROJECT_NUMBER/locations/REGION/services/SERVICE_NAME (Cloud Run IAP) or "
                         "/projects/PROJECT_NUMBER/global/backendServices/BACKEND_SERVICE_ID (load balancer)")


def _refuse_unprotected_bind(base, environ):
    """auth_mode auto means local outside Cloud Run, which suits only a server that this computer alone
    can reach. A shared deployment elsewhere (a VM, GKE, a container bound to 0.0.0.0) must choose
    google or iap; an explicit AUTH_MODE=local stays possible for development."""
    configured = (base["security"].get("auth_mode") or "auto").strip().lower()
    if configured == "auto" and resolve_auth_mode(configured, environ) == "local" and \
            not is_loopback_host(base["server"].get("host")):
        raise ValueError("auth_mode auto resolves to local outside Cloud Run, but server.host %s is reachable "
                         "from other computers; set AUTH_MODE=google or iap for a shared deployment, or "
                         "AUTH_MODE=local explicitly for development on one computer" % base["server"].get("host"))


_ACTIVE_SERVERS = set()
_ACTIVE_SERVERS_LOCK = threading.Lock()


class _AppServer(Server):
    def __init__(self, server_address, handler_cls, app):
        self._app = app
        super().__init__(server_address, handler_cls)
        with _ACTIVE_SERVERS_LOCK:
            _ACTIVE_SERVERS.add(id(self))

    def server_close(self):
        try:
            super().server_close()
        finally:
            with _ACTIVE_SERVERS_LOCK:
                _ACTIVE_SERVERS.discard(id(self))
                remaining = len(_ACTIVE_SERVERS)
            if remaining == 0 and not os.environ.get("K_SERVICE"):
                set_uid_secret(None)


def make_server(app, host, port):
    handler = type("Handler", (ControlPlaneHandler,), {"app": app, "site": app.site})
    return _AppServer((host, port), handler, app)


def _configure_logging():
    level = os.environ.get("LOG_LEVEL", "INFO").upper()
    logging.basicConfig(level=getattr(logging, level, logging.INFO), stream=sys.stdout,
                        format='level=%(levelname)s module=%(name)s msg="%(message)s"')
    for noisy in ("urllib3", "google.auth", "google.cloud", "google_genai", "httpx", "httpcore", "google.api_core"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def main():
    _configure_logging()
    try:
        app = App()
    except ValueError as err:
        LOG.critical("configuration error: %s", err)
        return 2
    settings, _ = app.settings.snapshot()
    host = settings["server"]["host"]
    port = int(settings["server"]["port"])
    mode = resolve_auth_mode(settings["security"]["auth_mode"])
    persistence = app.settings.persistence()
    LOG.info("AI Control Plane %s starting host=%s port=%d auth_mode=%s project=%s persistence=%s config=%s",
             __version__, host, port, mode, settings["workspace"]["project_id"], persistence["backend"],
             ",".join(app.loaded_files) or "defaults")
    if mode == "local":
        LOG.warning("auth_mode=local: development mode; only loopback clients are accepted (as administrators), "
                    "other clients and proxied requests are refused")
    if mode == "iap" and not settings["security"].get("iap_audience"):
        LOG.error("auth_mode=iap without security.iap_audience: every IAP sign-in is refused until IAP_AUDIENCE is set "
                  "(the audience of the signed header is always verified)")
    if mode == "google":
        LOG.info("auth_mode=google: sign-in page at /login; approved accounts only")
        if settings["security"].get("guest_access"):
            LOG.warning("guest access is on: visitors without a session browse read-only with identifiers hidden "
                        "(%d redaction terms); intended for demos", len(settings["security"].get("guest_redact_terms")
                                                                         or []))
    if not config.workspace_configured(settings):
        LOG.warning("workspace.project_id is not configured; data endpoints return not_configured")
    if not persistence["durable"]:
        LOG.warning("settings persistence backend=%s is not durable", persistence["backend"])
    if not os.path.isfile(os.path.join(WEB_ROOT, "index.html")):
        LOG.warning("web frontend not found at src/web/index.html")
    monitor = maintenance.MaintenanceMonitor(app)
    monitor.start()
    if app.caps_client.configured:
        caps_identity.start_self_protection(app)
    server = make_server(app, host, port)

    def _stop(*_args):
        monitor.stop()
        threading.Thread(target=server.shutdown, daemon=True).start()
    try:
        signal.signal(signal.SIGTERM, _stop)
    except ValueError:
        pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        monitor.stop()
        server.server_close()
        LOG.info("server stopped")
    return 0
