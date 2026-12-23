#!/usr/bin/env bash
# AI Control Plane: zero-friction one-command setup and deployment to Google Cloud Run.
#
# Quickest usage (no config file needed — auto-detects active gcloud account, billing, org & AI endpoints):
#   scripts/deploy.sh --project PROJECT_ID [--admins a@example.org] [--viewers b@example.org]
#   scripts/deploy.sh --projects proj-a,proj-b --admins a@example.org --viewers b@example.org
#   scripts/deploy.sh                         # uses deploy.env if present, otherwise active gcloud project
#
# Config-file usage (100% compatible):
#   cp deploy.env.example deploy.env
#   scripts/deploy.sh [--config deploy.env] [--dry-run]
#
# Running it again updates the deployment in place. With --project and no --config, the settings that
# scripts/install.sh saved in deploy.PROJECT_ID.env are read first; flags on the command line win.
#
# Options
#   --project ID            Google Cloud project ID to deploy into
#   --projects ID1,ID2      Deploy sequentially into multiple Google Cloud projects in one run
#   --link-projects ID1,ID2 Link secondary GCP projects for unified multi-project scanning, log routing & read IAM
#                           (alias --scan-projects; "none" clears the list deploy.env or a saved snapshot holds)
#   --prepare-linked-projects / --no-prepare-linked-projects  Onboard log sinks/APIs on the linked projects (default)
#                           or skip it
#   --auto-discover-projects / --no-auto-discover-projects  Discover readable projects of the same organization
#                           automatically (default) or not
#   --region REGION         Cloud Run, Artifact Registry & bucket region (default: asia-northeast3)
#   --admins EMAILS         Comma-separated admin emails or *@domain (default: active gcloud account; alias --admin)
#   --viewers EMAILS        Comma-separated viewer emails or *@domain; "none" clears them (aliases --viewer,
#                           --allowed-users)
#   --org-name NAME         Organization display name (default: auto-detected from GCP Org / Project)
#   --access-mode MODE      google | iap | password | google_oauth (default: google)
#   --oauth-client-json FILE  Web application OAuth client JSON downloaded from Google Cloud Console. Sets
#                           ACCESS_MODE=google_oauth automatically unless another --access-mode (e.g. google,
#                           password, iap) is explicitly passed (stores client_secret in Secret Manager only, never in
#                           deploy.*.env or logs; bypasses Cloud Run managed IAP ServiceNotAllowed)
#   --iap-oauth-client-json FILE  Web application OAuth client JSON wired directly into Cloud Run IAP via
#                           `gcloud iap settings set` (secret never written to env files or logs)
#   --service-name NAME     Cloud Run service name (default: ai-control-plane)
#   --billing-account ID    Cloud Billing account ID to link if the project is unbilled
#   --read-only             Skip IAM governance write roles (ENABLE_GOVERNANCE_ACTIONS=false)
#   --no-read-only          Grant them again (ENABLE_GOVERNANCE_ACTIONS=true, the default)
#                           Project IAM Admin is separate and opt-in: GRANT_PROJECT_IAM_ADMIN=true
#   --caps-api-url URL      Caps API base URL (required, https). Install the Caps API first: per-user usage, caps
#                           and their enforcement run there, and this dashboard reads and changes them through it
#   --caps-api-project ID   Project of the Caps API. Used once to issue this dashboard's API key with the Caps
#                           bootstrap key (CAPS_API_SERVICE-bootstrap-key, default gcp-ai-usage-caps-api-bootstrap-key)
#                           when the secret SERVICE_NAME-caps-api-key holds no key yet
#   --rotate-caps-api-key   Issue a new key (needs --caps-api-project) instead of reusing the stored one. The key is
#                           never a flag: export CAPS_API_KEY in the shell once to store a key you already have
#   --maintenance-schedule CRON  Cloud Scheduler tick for the daily price check, the telemetry route budget guard,
#                           Caps credit runs and the release of leftover marker roles (default */15 * * * *; not
#                           created in IAP mode)
#   --no-maintenance-schedule    No maintenance job (run the price check from the FinOps page)
#   --enforcement-schedule CRON, --no-enforcement-schedule, --[no-]realtime-enforcement, --enforcement-backend MODE,
#   --deny-attachment MODE, --enforcement-job-region REGION, --[no-]grant-org-roles
#                           Ignored with a warning (enforcement runs in the Caps API); accepted so older commands,
#                           deploy.env files and saved settings keep working
#   --data-access-logs / --no-data-access-logs  Enable Data Access audit logs (default) or leave them unchanged
#   --log-prompts / --no-log-prompts  Gemini Enterprise usage logs with prompt/response logging (default) or without
#                           (sensitiveLoggingEnabled)
#   --dataset NAME / --dataset-location LOC / --ge-locations LIST   Audit dataset, its location (default: --region),
#                           Gemini Enterprise locations
#   --vpc-network NAME      Send Cloud Run egress through this VPC (needed when run.allowedVPCEgress forces it;
#                           "none" clears a saved VPC network/subnet and removes VPC egress from existing services)
#   --vpc-subnet NAME       Subnet for --vpc-network (enable Private Google Access on it; "none" clears)
#   --vpc-egress MODE       Cloud Run VPC egress mode when --vpc-network is set: all-traffic (default) or
#                           private-ranges-only
#   --ingress MODE          Cloud Run ingress: all | internal-and-cloud-load-balancing | internal (auto-adapted under
#                           run.allowedIngress when omitted)
#   --kms-key auto|KEY      CMEK key for GCS buckets, Artifact Registry, secrets, BigQuery dataset, Cloud Run and
#                           Cloud Scheduler (auto creates ai-control-plane/ai-control-plane-cmek in --region)
#   --dataset-kms-key KEY   explicit CMEK key for the BigQuery dataset when --dataset-location differs from --region
#   --settings-bucket NAME  Cloud Storage bucket of the dashboard's settings (default: PROJECT-SERVICE-settings, or the
#                           bucket the running dashboard uses)
#   --session-secret NAME   Secret Manager secret that signs sessions (default: SERVICE-session-secret, or the one the
#                           running dashboard uses; a different one signs everybody out)
#   --billing-export PROJECT.DATASET.TABLE  BigQuery billing export table (alias --billing-table; default: the one the
#                           running dashboard reads, else auto-detected)
#   --allow-config-change   Go ahead although this run would move an existing dashboard to another region, settings
#                           bucket or session secret (without it the run stops with a guide)
#   --new-deployment        Deploy as a new, separate dashboard: do not inherit from (or check against) a running one
#   --sync-iap-access       On an update, add the IAP sign-in allowlist entries a first install would add (by default an
#                           update keeps the existing IAP allowlist exactly and only reports differences)
#   --image IMAGE           Deploy this prebuilt image and skip the build (REGION-docker.pkg.dev/PROJECT/REPO/NAME:TAG)
#   --worker-pool POOL      Build in this Cloud Build private pool: a pool name in --region, or
#                           projects/PROJECT/locations/REGION/workerPools/POOL ("none" clears a saved pool; default:
#                           the default pool; the source is fetched from the public Git repository when this is a clean
#                           checkout of it, so VPC Service Controls perimeters that restrict Cloud Storage do not stop
#                           the build)
#   --skip-preflight-blockers  Continue even when the organization policy preflight finds blockers
#   --preflight-only        Run every pre-install check read-only (caller roles, billing, Caps API health, organization
#                           policies, VPC Service Controls), write the install report and exit: 0 ready, 1 warnings,
#                           2 blocked. Nothing is created or changed (get approvals before install day)
#   --report-format md|json Install report format (default md): install-report-YYYYMMDD-HHMM.md in the directory the
#                           command was started from, written on success, on blockers and on any error
#   --lang ko|en            Language of the install report and its terminal summary (default ko)
#   --config FILE           Read settings from FILE (CLI flags override FILE values)
#   --dry-run               Print commands that would run without changing anything
#   -y, --yes               Accepted for scripts/install.sh compatibility (deploy.sh never prompts)
#   -h, --help              Show this help
#
# Every setting can also be put in deploy.env (see deploy.env.example for the full list).
#
# Settings come from, in this order: flags > deploy.env / the saved deploy.PROJECT_ID.env > the running dashboard
# (Cloud Run service SERVICE in any region of the project: its region, settings bucket, session secret, administrators,
# viewers, linked projects, billing export, Caps API URL, ...) > defaults. A machine without the saved snapshot
# therefore updates the existing dashboard in place instead of installing a second one.
set -euo pipefail
# Never let gcloud block on an invisible "(y/N)" prompt (e.g. "API not enabled, would you like to enable and retry?").
export CLOUDSDK_CORE_DISABLE_PROMPTS=1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# The install report goes to the directory the command was started from (install.sh passes it on).
export INSTALL_GUIDE_REPORT_DIR="${INSTALL_GUIDE_REPORT_DIR:=$PWD}"
cd "$ROOT" 2>/dev/null || cd /tmp
# shellcheck source=lib/common.sh
source "$ROOT/scripts/lib/common.sh"

CONFIG="$ROOT/deploy.env"
CONFIG_EXPLICIT=0
DRY_RUN=0
CLI_PROJECT=""
CLI_PROJECTS=""
CLI_LINK_PROJECTS=""
CLI_REGION=""
CLI_ADMINS=""
CLI_VIEWERS=""
CLI_ORG_NAME=""
CLI_ACCESS_MODE=""
CLI_OAUTH_CLIENT_JSON=""
CLI_IAP_OAUTH_CLIENT_JSON=""
CLI_SERVICE_NAME=""
CLI_BILLING_ACCOUNT=""
CLI_READ_ONLY=""
CLI_DATA_ACCESS_LOGS=""
CLI_PREPARE_LINKED=""
CLI_SCAN_ALL=""
CLI_LOG_PROMPTS=""
CLI_DATASET=""
CLI_DATASET_LOCATION=""
CLI_GE_LOCATIONS=""
CLI_CAPS_API_URL=""
CLI_CAPS_API_PROJECT=""
CLI_ROTATE_CAPS_KEY=""
IGNORED_FLAGS=()   # flags of the retired local enforcement engine: accepted, warned about, ignored
CLI_MAINTENANCE_SCHEDULE=""
CLI_VPC_NETWORK=""
CLI_VPC_SUBNET=""
CLI_VPC_EGRESS=""
CLI_INGRESS=""
CLI_KMS_KEY=""
CLI_DATASET_KMS_KEY=""
CLI_PREFLIGHT_STRICT=""
CLI_IMAGE=""
CLI_WORKER_POOL=""
CLI_SETTINGS_BUCKET=""
CLI_SESSION_SECRET=""
CLI_BILLING_EXPORT=""
ALLOW_CONFIG_CHANGE=0
NEW_DEPLOYMENT=0
CLI_SYNC_IAP=""
PREFLIGHT_ONLY=0

# Prints the comment block at the top of this file (every line after the shebang up to `set -euo pipefail`).
usage() { awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; exit "${1:-0}"; }
need_arg() { [[ $# -ge 2 && -n "$2" && "$2" != --* ]] || die "$1 needs a value"; }
resolve_deploy_file() {
  local p="$1" base="$INSTALL_GUIDE_REPORT_DIR"
  [[ "$p" == ~/* ]] && p="${HOME}/${p#~/}"
  if [[ "$p" != /* && -f "${base}/${p}" ]]; then
    printf '%s' "${base}/${p}"
  else
    printf '%s' "$p"
  fi
}

normalize_cli_args "$@"
set -- ${NORMALIZED_ARGS[@]+"${NORMALIZED_ARGS[@]}"}
ORIG_ARGS=("$@")
# Install result report + administrator hand-off guide (written when this run ends, whatever the outcome).
guide_init acp deploy "$@"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --config) need_arg "$@"; CONFIG="$2"; CONFIG_EXPLICIT=1; shift 2 ;;
    --project) need_arg "$@"; CLI_PROJECT="$2"; shift 2 ;;
    --projects) need_arg "$@"; CLI_PROJECTS="$2"; shift 2 ;;
    --link-projects|--scan-projects) need_arg "$@"; CLI_LINK_PROJECTS="$2"; shift 2 ;;
    --region) need_arg "$@"; CLI_REGION="$2"; shift 2 ;;
    --admins|--admin) need_arg "$@"; CLI_ADMINS="$2"; shift 2 ;;
    --viewers|--viewer|--allowed-users) need_arg "$@"; CLI_VIEWERS="$2"; shift 2 ;;
    --org-name) need_arg "$@"; CLI_ORG_NAME="$2"; shift 2 ;;
    --access-mode) need_arg "$@"; CLI_ACCESS_MODE="$2"; shift 2 ;;
    --oauth-client-json) need_arg "$@"; CLI_OAUTH_CLIENT_JSON="$(resolve_deploy_file "$2")"; shift 2 ;;
    --iap-oauth-client-json) need_arg "$@"; CLI_IAP_OAUTH_CLIENT_JSON="$(resolve_deploy_file "$2")"; shift 2 ;;
    --service-name) need_arg "$@"; CLI_SERVICE_NAME="$2"; shift 2 ;;
    --billing-account) need_arg "$@"; CLI_BILLING_ACCOUNT="$2"; shift 2 ;;
    --read-only) CLI_READ_ONLY="1"; shift ;;
    --no-read-only) CLI_READ_ONLY="0"; shift ;;
    --maintenance-schedule) need_arg "$@"; CLI_MAINTENANCE_SCHEDULE="$2"; shift 2 ;;
    --no-maintenance-schedule) CLI_MAINTENANCE_SCHEDULE="off"; shift ;;
    --caps-api-url) need_arg "$@"; CLI_CAPS_API_URL="$2"; shift 2 ;;
    --caps-api-project) need_arg "$@"; CLI_CAPS_API_PROJECT="$2"; shift 2 ;;
    --rotate-caps-api-key) CLI_ROTATE_CAPS_KEY="1"; shift ;;
    # Retired local enforcement engine (enforcement runs in the Caps API): accepted and ignored with a warning.
    --enforcement-schedule|--enforcement-backend|--deny-attachment|--enforcement-job-region)
      need_arg "$@"; IGNORED_FLAGS+=("$1"); shift 2 ;;
    --no-enforcement-schedule|--realtime-enforcement|--no-realtime-enforcement|--grant-org-roles|--no-grant-org-roles)
      IGNORED_FLAGS+=("$1"); shift ;;
    --data-access-logs) CLI_DATA_ACCESS_LOGS="true"; shift ;;
    --no-data-access-logs) CLI_DATA_ACCESS_LOGS="false"; shift ;;
    --log-prompts) CLI_LOG_PROMPTS="true"; shift ;;
    --no-log-prompts) CLI_LOG_PROMPTS="false"; shift ;;
    --dataset) need_arg "$@"; CLI_DATASET="$2"; shift 2 ;;
    --dataset-location) need_arg "$@"; CLI_DATASET_LOCATION="$2"; shift 2 ;;
    --ge-locations) need_arg "$@"; CLI_GE_LOCATIONS="$2"; shift 2 ;;
    --prepare-linked-projects) CLI_PREPARE_LINKED="true"; shift ;;
    --no-prepare-linked-projects) CLI_PREPARE_LINKED="false"; shift ;;
    --vpc-network) need_arg "$@"; CLI_VPC_NETWORK="$2"; shift 2 ;;
    --vpc-subnet) need_arg "$@"; CLI_VPC_SUBNET="$2"; shift 2 ;;
    --vpc-egress) need_arg "$@"; CLI_VPC_EGRESS="$2"; shift 2 ;;
    --ingress) need_arg "$@"; CLI_INGRESS="$2"; shift 2 ;;
    --kms-key) need_arg "$@"; CLI_KMS_KEY="$2"; shift 2 ;;
    --dataset-kms-key) need_arg "$@"; CLI_DATASET_KMS_KEY="$2"; shift 2 ;;
    --image) need_arg "$@"; CLI_IMAGE="$2"; shift 2 ;;
    --worker-pool) need_arg "$@"; CLI_WORKER_POOL="$2"; shift 2 ;;
    --settings-bucket) need_arg "$@"; CLI_SETTINGS_BUCKET="$2"; shift 2 ;;
    --session-secret) need_arg "$@"; CLI_SESSION_SECRET="$2"; shift 2 ;;
    --billing-export|--billing-table) need_arg "$@"; CLI_BILLING_EXPORT="$2"; shift 2 ;;
    --allow-config-change) ALLOW_CONFIG_CHANGE=1; shift ;;
    --new-deployment) NEW_DEPLOYMENT=1; shift ;;
    --sync-iap-access) CLI_SYNC_IAP="true"; shift ;;
    --skip-preflight-blockers) CLI_PREFLIGHT_STRICT="false"; shift ;;
    --auto-discover-projects) CLI_SCAN_ALL="true"; shift ;;
    --no-auto-discover-projects) CLI_SCAN_ALL="false"; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --preflight-only) PREFLIGHT_ONLY=1; DRY_RUN=1; shift ;;
    --report-format|--lang) need_arg "$@"; shift 2 ;;
    -y|--yes) shift ;;
    -h|--help) GUIDE_SKIP_REPORT=1; usage 0 ;;
    *) echo "unknown argument: $1" >&2; usage 2 ;;
  esac
done

if [[ "$PREFLIGHT_ONLY" == "1" ]]; then
  guide_mode preflight
elif [[ "$DRY_RUN" == "1" ]]; then
  guide_mode dry-run
fi

# Multi-project orchestration: invoke this script once per project and print a combined summary.
if [[ -n "$CLI_PROJECTS" ]]; then
  IFS=',' read -r -a MULTI_LIST <<<"$CLI_PROJECTS"
  SUMMARY_LINES=()
  FORWARD_ARGS=()
  idx=0
  multi_rc=0
  while [[ $idx -lt ${#ORIG_ARGS[@]} ]]; do
    arg="${ORIG_ARGS[$idx]}"
    if [[ "$arg" == "--projects" || "$arg" == "--project" ]]; then
      idx=$((idx + 2))
      continue
    fi
    FORWARD_ARGS+=("$arg")
    idx=$((idx + 1))
  done
  for raw_pid in ${MULTI_LIST[@]+"${MULTI_LIST[@]}"}; do
    pid="$(normalize_project_id "$raw_pid")"
    [[ -n "$pid" ]] || continue
    log "========================================================================"
    log "Multi-project deployment target: ${pid}"
    log "========================================================================"
    _child_rc=0
    "$0" --project "$pid" ${FORWARD_ARGS[@]+"${FORWARD_ARGS[@]}"} || _child_rc=$?
    if [[ "$_child_rc" != "0" ]]; then
      # --preflight-only checks every project and exits with the worst result; an install stops at the first failure.
      [[ "$PREFLIGHT_ONLY" == "1" ]] || exit "$_child_rc"
      [[ "$_child_rc" -gt "$multi_rc" ]] && multi_rc="$_child_rc"
    fi
    SUMMARY_LINES+=("${pid}")
  done
  guide_ctx projects "${SUMMARY_LINES[*]-}"
  if [[ "$PREFLIGHT_ONLY" == "1" ]]; then
    log "Preflight finished for ${#SUMMARY_LINES[@]} project(s): ${SUMMARY_LINES[*]-}"
    guide_exit_intended "$multi_rc"
    exit "$multi_rc"
  fi
  log "All ${#SUMMARY_LINES[@]} project deployment(s) completed: ${SUMMARY_LINES[*]-}"
  exit 0
fi

if [[ "$CONFIG_EXPLICIT" == "1" ]]; then
  [[ -f "$CONFIG" ]] || die "configuration file not found: $CONFIG"
  # shellcheck disable=SC1090
  source "$CONFIG"
elif [[ -n "$CLI_PROJECT" ]]; then
  PER_PROJ_CFG="$ROOT/deploy.$(normalize_project_id "$CLI_PROJECT").env"
  if [[ -f "$PER_PROJ_CFG" ]]; then
    # shellcheck disable=SC1090
    source "$PER_PROJ_CFG"
  fi
elif [[ -f "$CONFIG" ]]; then
  # shellcheck disable=SC1090
  source "$CONFIG"
fi
# Every variable the environment or the settings file defined (even empty): those win over the running dashboard.
ACP_PRESET_VARS=" $(compgen -v | tr '\n' ' ') "

if [[ "$CONFIG_EXPLICIT" == "1" ]]; then
  LOADED_CFG_LABEL="$(basename "$CONFIG")"
elif [[ -n "$CLI_PROJECT" ]]; then
  LOADED_CFG_LABEL="$(basename "$PER_PROJ_CFG")$([[ -f "$PER_PROJ_CFG" ]] || echo " not found")"
elif [[ -f "$CONFIG" ]]; then
  LOADED_CFG_LABEL="$(basename "$CONFIG")"
else
  LOADED_CFG_LABEL="no settings file"
fi
# Accept intuitive variable aliases so customers never hit naming mismatches.
ADMIN_EMAILS="${ADMIN_EMAILS:-${INITIAL_ADMINS:-${ADMINS:-${ADMIN_EMAIL:-}}}}"
ALLOWED_USERS="${ALLOWED_USERS:-${INITIAL_VIEWERS:-${VIEWERS:-${VIEWER_EMAILS:-}}}}"
SCAN_PROJECTS="${SCAN_PROJECTS:-${LINKED_PROJECTS:-${WORKSPACE_PROJECTS:-}}}"
SCAN_ALL_PROJECTS="${SCAN_ALL_PROJECTS:-${AUTO_DISCOVER_PROJECTS:-}}"

# Apply CLI overrides on top of config file / environment values.
[[ -n "$CLI_PROJECT" ]] && PROJECT_ID="$CLI_PROJECT"
[[ -n "$CLI_LINK_PROJECTS" ]] && SCAN_PROJECTS="$CLI_LINK_PROJECTS"
[[ -n "$CLI_REGION" ]] && REGION="$CLI_REGION"
[[ -n "$CLI_ADMINS" ]] && ADMIN_EMAILS="$CLI_ADMINS"
[[ -n "$CLI_VIEWERS" ]] && ALLOWED_USERS="$CLI_VIEWERS"
[[ -n "$CLI_ORG_NAME" ]] && ORGANIZATION_NAME="$CLI_ORG_NAME"
[[ -n "$CLI_ACCESS_MODE" ]] && ACCESS_MODE="$CLI_ACCESS_MODE"
if [[ -n "$CLI_OAUTH_CLIENT_JSON" ]]; then
  if [[ "$CLI_ACCESS_MODE" == "iap" ]]; then
    IAP_OAUTH_CLIENT_JSON="$CLI_OAUTH_CLIENT_JSON"
  elif [[ -z "$CLI_ACCESS_MODE" || "$CLI_ACCESS_MODE" == "google_oauth" ]]; then
    OAUTH_CLIENT_JSON="$CLI_OAUTH_CLIENT_JSON"
    ACCESS_MODE="google_oauth"
  else
    warn "--oauth-client-json was given with explicit --access-mode ${CLI_ACCESS_MODE}; keeping ACCESS_MODE=${CLI_ACCESS_MODE} (omit --access-mode or pass --access-mode google_oauth for direct Google OAuth, or use --iap-oauth-client-json for IAP)"
  fi
fi
[[ -n "$CLI_IAP_OAUTH_CLIENT_JSON" ]] && IAP_OAUTH_CLIENT_JSON="$CLI_IAP_OAUTH_CLIENT_JSON"
[[ -n "$CLI_SERVICE_NAME" ]] && SERVICE_NAME="$CLI_SERVICE_NAME"
[[ -n "$CLI_BILLING_ACCOUNT" ]] && BILLING_ACCOUNT_ID="$CLI_BILLING_ACCOUNT"
[[ "$CLI_READ_ONLY" == "1" ]] && ENABLE_GOVERNANCE_ACTIONS="false"
[[ "$CLI_READ_ONLY" == "0" ]] && ENABLE_GOVERNANCE_ACTIONS="true"
[[ -n "$CLI_DATA_ACCESS_LOGS" ]] && ENABLE_DATA_ACCESS_LOGS="$CLI_DATA_ACCESS_LOGS"
[[ -n "$CLI_LOG_PROMPTS" ]] && GE_PROMPT_LOGGING="$CLI_LOG_PROMPTS"
[[ -n "$CLI_PREPARE_LINKED" ]] && PREPARE_LINKED_PROJECTS="$CLI_PREPARE_LINKED"
[[ -n "$CLI_SCAN_ALL" ]] && SCAN_ALL_PROJECTS="$CLI_SCAN_ALL"
[[ -n "$CLI_CAPS_API_URL" ]] && CAPS_API_BASE_URL="$CLI_CAPS_API_URL"
[[ -n "$CLI_CAPS_API_PROJECT" ]] && CAPS_API_PROJECT="$CLI_CAPS_API_PROJECT"
[[ -n "$CLI_ROTATE_CAPS_KEY" ]] && ROTATE_CAPS_API_KEY="1"
# Flags the one-command installer forwards (install.sh); the installer's env snapshot cannot override them.
[[ -n "$CLI_DATASET" ]] && AUDIT_DATASET="$CLI_DATASET"
[[ -n "$CLI_DATASET_LOCATION" ]] && DATASET_LOCATION="$CLI_DATASET_LOCATION"
[[ -n "$CLI_GE_LOCATIONS" ]] && DISCOVERY_ENGINE_LOCATIONS="$CLI_GE_LOCATIONS"
[[ -n "$CLI_MAINTENANCE_SCHEDULE" ]] && MAINTENANCE_SCHEDULE="$CLI_MAINTENANCE_SCHEDULE"
[[ -n "$CLI_VPC_NETWORK" ]] && VPC_NETWORK="$CLI_VPC_NETWORK"
[[ -n "$CLI_VPC_SUBNET" ]] && VPC_SUBNET="$CLI_VPC_SUBNET"
[[ -n "$CLI_VPC_EGRESS" ]] && VPC_EGRESS="$CLI_VPC_EGRESS"
[[ -n "$CLI_INGRESS" ]] && INGRESS="$CLI_INGRESS"
[[ -n "$CLI_KMS_KEY" ]] && KMS_KEY="$CLI_KMS_KEY"
[[ -n "$CLI_DATASET_KMS_KEY" ]] && DATASET_KMS_KEY="$CLI_DATASET_KMS_KEY"
[[ -n "$CLI_IMAGE" ]] && IMAGE="$CLI_IMAGE"
[[ -n "$CLI_WORKER_POOL" ]] && CLOUD_BUILD_WORKER_POOL="$CLI_WORKER_POOL"
[[ -n "$CLI_PREFLIGHT_STRICT" ]] && PREFLIGHT_STRICT="$CLI_PREFLIGHT_STRICT"
[[ -n "$CLI_SETTINGS_BUCKET" ]] && SETTINGS_BUCKET="$CLI_SETTINGS_BUCKET"
[[ -n "$CLI_SESSION_SECRET" ]] && SESSION_SECRET_NAME="$CLI_SESSION_SECRET"
[[ -n "$CLI_SYNC_IAP" ]] && IAP_SYNC_ON_UPGRADE="$CLI_SYNC_IAP"
if [[ -n "$CLI_BILLING_EXPORT" ]]; then
  # PROJECT.DATASET.TABLE (or PROJECT:DATASET.TABLE, as bq prints it)
  [[ "$CLI_BILLING_EXPORT" =~ ^([a-z][a-z0-9-]{4,28}[a-z0-9])[.:]([A-Za-z0-9_]+)\.([A-Za-z0-9_-]+)$ ]] \
    || die "--billing-export must be PROJECT.DATASET.TABLE (for example my-billing-proj.billing_export.gcp_billing_export_resource_v1_XXXXXX)"
  BILLING_PROJECT_ID="${BASH_REMATCH[1]}"
  BILLING_DATASET="${BASH_REMATCH[2]}"
  BILLING_TABLE="${BASH_REMATCH[3]}"
fi
# "none" is an explicit empty value (--link-projects none, --viewers none, --vpc-network none, --vpc-subnet none,
# --worker-pool none): it clears what deploy.env or the installer's snapshot holds, where an empty flag value would be
# refused as a likely mistake.
is_none() { [[ "$(trim_ws "${1:-}" | tr '[:upper:]' '[:lower:]')" == "none" ]]; }
is_none "${SCAN_PROJECTS:-}" && SCAN_PROJECTS=""
is_none "${ALLOWED_USERS:-}" && ALLOWED_USERS=""
CLEAR_VPC_NETWORK=0
if is_none "$CLI_VPC_NETWORK" || is_none "${VPC_NETWORK:-}"; then
  CLEAR_VPC_NETWORK=1
  VPC_NETWORK=""
  if [[ -z "$CLI_VPC_SUBNET" ]] || is_none "$CLI_VPC_SUBNET"; then
    VPC_SUBNET=""
  fi
fi
is_none "${VPC_SUBNET:-}" && VPC_SUBNET=""
is_none "${CLOUD_BUILD_WORKER_POOL:-}" && CLOUD_BUILD_WORKER_POOL=""

# Caps API key handed over in the environment (CAPS_API_KEY, a one-time import; it never belongs in deploy.env): moved
# at once into a private file and taken out of the environment, so no child process (gcloud, curl) inherits it and it
# never appears on a command line or in the output. Step 1 stores it in Secret Manager; the file is deleted on exit.
CAPS_KEY_DIR="$(umask 077; mktemp -d)"
CAPS_KEY_FILE="${CAPS_KEY_DIR}/key"
guide_add_cleanup 'if [[ -f "$CAPS_KEY_FILE" ]]; then : >"$CAPS_KEY_FILE" 2>/dev/null || true; fi; rm -rf "$CAPS_KEY_DIR"'
CAPS_KEY_SOURCE=""   # env | secret | issued
if [[ -n "${CAPS_API_KEY-}" ]]; then
  (umask 077; printf '%s' "$CAPS_API_KEY" >"$CAPS_KEY_FILE")
  CAPS_KEY_SOURCE="env"
fi
unset CAPS_API_KEY

preflight_environment gcloud bq python3
ACCOUNT="$(ensure_gcloud_auth)"
# With gcloud impersonation (auth/impersonate_service_account) the calls run as that service account.
CALLER_MEMBER="$(caller_iam_member "$(caller_effective_account "$ACCOUNT")")"
guide_ctx account "$ACCOUNT"

# ------------------------------------------------------------------------------------ settings
PROJECT_ID="$(normalize_project_id "${PROJECT_ID:-}")"
if [[ -z "$PROJECT_ID" || "$PROJECT_ID" == your-* || "$PROJECT_ID" == "PROJECT_ID" ]]; then
  ACTIVE_GCP_PROJECT="$(normalize_project_id "$(gcloud config get-value project 2>/dev/null || true)")"
  [[ "$ACTIVE_GCP_PROJECT" == "(unset)" ]] && ACTIVE_GCP_PROJECT=""
  if [[ -n "$ACTIVE_GCP_PROJECT" && "$CONFIG_EXPLICIT" == "0" ]]; then
    PROJECT_ID="$ACTIVE_GCP_PROJECT"
    info "using active gcloud project: ${PROJECT_ID}"
  fi
fi

# ----------------------------------------------------------------- existing deployment (inherit, never fork silently)
# A dashboard that already runs in this project (any region) is the deployment this run updates. Settings that neither
# a flag nor the settings file gives are read from it, so a machine without the saved deploy.PROJECT_ID.env (another
# administrator's Cloud Shell, a fresh clone, an old installer) keeps its region, settings bucket, session secret,
# administrators, viewers, linked projects, billing export and Caps API instead of falling back to the defaults.
EXISTING_STATUS="none"
EXISTING_ERROR=""
EXISTING_REGIONS=""
EXISTING_REGION=""
EXISTING_KEYS=()
EXISTING_VALS=()
EXISTING_EXTRA_ENV=()       # KEY=VALUE set on the service by hand (kept on update)
EXISTING_EXTRA_SECRETS=()   # KEY=SECRET:VERSION set on the service by hand (kept on update)
EXISTING_RETIRED=()
INHERITED_KEYS=()
# existing_value KEY: the value the running dashboard has for the deploy setting KEY (empty when none).
existing_value() {
  local i
  for i in ${EXISTING_KEYS[@]+"${!EXISTING_KEYS[@]}"}; do
    [[ "${EXISTING_KEYS[$i]}" == "$1" ]] && { printf '%s' "${EXISTING_VALS[$i]}"; return 0; }
  done
  return 0
}
if [[ "$NEW_DEPLOYMENT" == "1" ]]; then
  info "--new-deployment: a running dashboard is neither inherited nor checked against"
elif [[ "$PROJECT_ID" =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ ]]; then
  _lookup_service="$(trim_ws "${SERVICE_NAME:-ai-control-plane}")"
  while IFS=$'\t' read -r _kind _key _val; do
    case "$_kind" in
      STATUS) EXISTING_STATUS="$_key"; [[ "$_key" == "error" ]] && EXISTING_ERROR="$_val" ;;
      REGIONS) EXISTING_REGIONS="$_key" ;;
      CHOSEN) EXISTING_REGION="$_key" ;;
      MAP) EXISTING_KEYS+=("$_key"); EXISTING_VALS+=("$_val") ;;
      EXTRA_ENV) EXISTING_EXTRA_ENV+=("${_key}=${_val}") ;;
      EXTRA_SECRET) EXISTING_EXTRA_SECRETS+=("${_key}=${_val}") ;;
      RETIRED) EXISTING_RETIRED+=("$_key") ;;
    esac
  done < <(acp_discover_existing "$PROJECT_ID" "$_lookup_service" "$(trim_ws "${REGION:-}")")
  if [[ "$EXISTING_STATUS" == "error" ]]; then
    warn "could not check for a running ${_lookup_service} in ${PROJECT_ID} (${EXISTING_ERROR}): settings that are not saved on this machine fall back to the defaults. [한국어] 실행 중인 기존 대시보드를 확인하지 못했습니다. 이 PC에 저장되지 않은 설정은 기본값이 됩니다. 기존 배포를 업그레이드하는 중이라면 --region / --settings-bucket / --session-secret 를 기존 값으로 지정하세요."
  elif [[ "$EXISTING_STATUS" == "found" && -n "$EXISTING_REGION" ]]; then
    info "existing deployment: ${_lookup_service} in ${EXISTING_REGION} (settings that no flag or saved file gives are inherited from it)"
    for _i in ${EXISTING_KEYS[@]+"${!EXISTING_KEYS[@]}"}; do
      _key="${EXISTING_KEYS[$_i]}"
      # A value a flag, the environment or the settings file gives wins. An empty value there means "the default"
      # (deploy.env.example), so it is filled in, except for lists where empty is a choice of its own ("none").
      case "$_key" in
        ALLOWED_USERS) [[ -n "$CLI_VIEWERS" || "$ACP_PRESET_VARS" =~ \ (ALLOWED_USERS|INITIAL_VIEWERS|VIEWERS|VIEWER_EMAILS)\  ]] && continue ;;
        SCAN_PROJECTS) [[ -n "$CLI_LINK_PROJECTS" || "$ACP_PRESET_VARS" =~ \ (SCAN_PROJECTS|LINKED_PROJECTS|WORKSPACE_PROJECTS)\  ]] && continue ;;
        SCAN_ALL_PROJECTS) [[ "$ACP_PRESET_VARS" =~ \ (SCAN_ALL_PROJECTS|AUTO_DISCOVER_PROJECTS)\  ]] && continue ;;
        VPC_NETWORK|VPC_SUBNET|VPC_EGRESS) [[ -n "$CLI_VPC_NETWORK$CLI_VPC_SUBNET" || "$ACP_PRESET_VARS" == *" ${_key} "* ]] && continue ;;
        BILLING_PROJECT_ID|BILLING_DATASET|BILLING_TABLE) [[ -n "$CLI_BILLING_EXPORT" ]] && continue ;;
      esac
      [[ -z "${!_key:-}" ]] || continue
      printf -v "$_key" '%s' "${EXISTING_VALS[$_i]}"
      INHERITED_KEYS+=("$_key")
    done
    if [[ ${#INHERITED_KEYS[@]} -gt 0 ]]; then
      for _key in "${INHERITED_KEYS[@]}"; do
        _shown="$(existing_value "$_key")"
        [[ ${#_shown} -le 90 ]] || _shown="${_shown:0:87}..."
        info "  inherited ${_key}=${_shown}"
        guide_auto "기존 배포 설정 상속: ${_key}=${_shown} (실행 중인 ${_lookup_service}, ${EXISTING_REGION})"
      done
    fi
  fi
fi

REGION="$(trim_ws "${REGION:-asia-northeast3}" | tr '[:upper:]' '[:lower:]')"
SERVICE_NAME="$(trim_ws "${SERVICE_NAME:-ai-control-plane}")"
ACCESS_MODE="$(trim_ws "${ACCESS_MODE:-google}")"
IAP_MEMBERS="${IAP_MEMBERS:-}"
BRIDGE_MEMBERS="${BRIDGE_MEMBERS:-allAuthenticatedUsers}"
GUEST_ACCESS="${GUEST_ACCESS:-false}"
GUEST_REDACT_TERMS="${GUEST_REDACT_TERMS:-}"
OAUTH_CLIENT_JSON="${OAUTH_CLIENT_JSON:-}"
IAP_OAUTH_CLIENT_JSON="${IAP_OAUTH_CLIENT_JSON:-}"
GOOGLE_OAUTH_CLIENT_ID="${GOOGLE_OAUTH_CLIENT_ID:-}"
GOOGLE_OAUTH_REDIRECT_URI="${GOOGLE_OAUTH_REDIRECT_URI:-}"
GOOGLE_OAUTH_START_URL="${GOOGLE_OAUTH_START_URL:-}"
PUBLIC_BASE_URL="${PUBLIC_BASE_URL:-}"
ORGANIZATION_NAME="${ORGANIZATION_NAME:-Your Organization}"
PRODUCT_NAME="${PRODUCT_NAME:-}"
DEFAULT_LOCALE="${DEFAULT_LOCALE:-ko}"
WORKSPACE_TIMEZONE="${WORKSPACE_TIMEZONE:-Asia/Seoul}"
AUDIT_PROJECT="$(normalize_project_id "${AUDIT_PROJECT:-}")"
AUDIT_DATASET="$(trim_ws "${AUDIT_DATASET:-ge_analytics}")"
CREATE_LOG_SINK="${CREATE_LOG_SINK:-true}"
DATASET_LOCATION_EXPLICIT=0
[[ -n "$(trim_ws "${DATASET_LOCATION:-}")" ]] && DATASET_LOCATION_EXPLICIT=1
DATASET_LOCATION="$(trim_ws "${DATASET_LOCATION:-$REGION}")"
PREPARE_LINKED_PROJECTS="${PREPARE_LINKED_PROJECTS:-true}"
# Full coverage by default: enable Data Access audit logs, Gemini Enterprise observability + prompt logging,
# and governance IAM controls out of the box so all 13 modules and health checks work immediately.
ENABLE_DATA_ACCESS_LOGS="${ENABLE_DATA_ACCESS_LOGS:-true}"
ENABLE_GE_OBSERVABILITY="${ENABLE_GE_OBSERVABILITY:-true}"
GE_PROMPT_LOGGING="${GE_PROMPT_LOGGING:-true}"
BILLING_PROJECT_ID="$(normalize_project_id "${BILLING_PROJECT_ID:-}")"
BILLING_DATASET="$(trim_ws "${BILLING_DATASET:-}")"
BILLING_TABLE="$(trim_ws "${BILLING_TABLE:-}")"
RAW_BILLING_ACCOUNT_ID="$(trim_ws "${BILLING_ACCOUNT_ID:-}")"
BILLING_ACCOUNT_ID="$(_sanitize_billing_account_id "$RAW_BILLING_ACCOUNT_ID")"
if [[ -n "$RAW_BILLING_ACCOUNT_ID" && -z "$BILLING_ACCOUNT_ID" ]]; then
  die "invalid BILLING_ACCOUNT_ID '${RAW_BILLING_ACCOUNT_ID}' (expected XXXXXX-XXXXXX-XXXXXX or billingAccounts/XXXXXX-XXXXXX-XXXXXX)"
fi
DISCOVERY_ENGINE_LOCATIONS="${DISCOVERY_ENGINE_LOCATIONS:-}"
AGENT_ENGINE_REGIONS="${AGENT_ENGINE_REGIONS:-}"
ENABLE_GOVERNANCE_ACTIONS="${ENABLE_GOVERNANCE_ACTIONS:-true}"
# Project IAM Admin for the runtime service account is opt-in (true). auto (default): never granted by this installer,
# an existing binding from an earlier install is kept and reported. false: same as auto on a new install.
GRANT_PROJECT_IAM_ADMIN="$(printf '%s' "${GRANT_PROJECT_IAM_ADMIN:-auto}" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
[[ "$GRANT_PROJECT_IAM_ADMIN" == "true" || "$GRANT_PROJECT_IAM_ADMIN" == "false" || "$GRANT_PROJECT_IAM_ADMIN" == "auto" ]] \
  || die "GRANT_PROJECT_IAM_ADMIN must be true, false or auto"
# Caps API (install it first; README): per-user Antigravity usage, caps and their enforcement (suspension, restore,
# real-time usage events, schedules, deny policies) run in the Caps API. The dashboard calls it with an API key kept in
# Secret Manager (SERVICE_NAME-caps-api-key, mounted as CAPS_API_KEY) and creates no enforcement resources itself.
CAPS_API_BASE_URL="$(trim_ws "${CAPS_API_BASE_URL:-}")"
CAPS_API_BASE_URL="${CAPS_API_BASE_URL%/}"
CAPS_API_PROJECT="$(normalize_project_id "${CAPS_API_PROJECT:-}")"
CAPS_API_SERVICE="$(trim_ws "${CAPS_API_SERVICE:-gcp-ai-usage-caps-api}")"
AUTO_UPGRADE_CAPS_API="$(trim_ws "${AUTO_UPGRADE_CAPS_API:-true}" | tr '[:upper:]' '[:lower:]')"
# The Caps API release the hub auto-upgrade (maybe_upgrade_hub_caps_api) builds: a release tag AND the commit that tag
# must be. Both are fixed in this file on purpose (no environment override): updating them is a reviewed change.
readonly CAPS_UPGRADE_TAG="v1.10.2"
readonly CAPS_UPGRADE_COMMIT="bcab63930344c8bbdea7f3c8a0f7b8c8a75fda9f"
case "$(trim_ws "${ROTATE_CAPS_API_KEY:-0}" | tr '[:upper:]' '[:lower:]')" in
  1|true|yes) ROTATE_CAPS_API_KEY=1 ;;
  *) ROTATE_CAPS_API_KEY=0 ;;
esac
CAPS_KEY_SECRET_NAME="$(trim_ws "${CAPS_KEY_SECRET_NAME:-${SERVICE_NAME}-caps-api-key}")"
CAPS_BOOTSTRAP_SECRET="${CAPS_API_SERVICE}-bootstrap-key"
# Settings of the retired local enforcement engine (older deploy.env files and saved deploy.PROJECT_ID.env snapshots):
# ignored with a warning. ENFORCEMENT_JOB_REGION is still used to look for that engine's leftovers (end of step 8).
LEGACY_ENFORCEMENT_KEYS=()
for _key in ENFORCEMENT_SCHEDULE REALTIME_ENFORCEMENT ENFORCEMENT_BACKEND DENY_ATTACHMENT ENFORCEMENT_JOB_REGION \
    GRANT_ORG_ROLES; do
  [[ -n "${!_key-}" ]] && LEGACY_ENFORCEMENT_KEYS+=("$_key")
done
LEGACY_JOB_REGION="$(trim_ws "${ENFORCEMENT_JOB_REGION-}")"
[[ "$LEGACY_JOB_REGION" =~ ^[a-z]+-[a-z]+[0-9]+$ ]] || LEGACY_JOB_REGION="$REGION"
# Scheduler tick for scheduled work: the daily official price and exchange-rate check (at pricing.sync_time, default
# 00:00 in the workspace timezone; a setting, not a cron here), the telemetry route budget guard, Caps credit runs and,
# for one more release, the release of marker roles left by the retired local enforcement engine. "off" (or "none")
# disables it.
MAINTENANCE_SCHEDULE="$(trim_ws "${MAINTENANCE_SCHEDULE:-*/15 * * * *}")"
# Earlier releases had a fixed-time price job (PRICING_SYNC_SCHEDULE); "off"/"none" there still turns scheduling off
# unless --maintenance-schedule is given.
if [[ -z "$CLI_MAINTENANCE_SCHEDULE" ]]; then
  case "$(trim_ws "${PRICING_SYNC_SCHEDULE:-}")" in off|none) MAINTENANCE_SCHEDULE="off" ;; esac
fi
case "$(printf '%s' "$MAINTENANCE_SCHEDULE" | tr '[:upper:]' '[:lower:]')" in off|none) MAINTENANCE_SCHEDULE="off" ;; esac
PRICING_SYNC_TIME="$(trim_ws "${PRICING_SYNC_TIME:-}")"
PRICING_CURRENCY="$(trim_ws "${PRICING_CURRENCY:-}" | tr '[:lower:]' '[:upper:]')"
TELEMETRY_AI_MODEL="$(trim_ws "${TELEMETRY_AI_MODEL:-}")"
TELEMETRY_DATASET="$(trim_ws "${TELEMETRY_DATASET:-}")"
AI_DEFAULT_MODEL="${AI_DEFAULT_MODEL:-}"
AI_LOCATION="${AI_LOCATION:-}"
IMAGE="$(trim_ws "${IMAGE:-}")"
# Where Cloud Build reads the image source: auto | git | upload (step 4 explains them) and an optional private pool.
BUILD_SOURCE="$(trim_ws "${BUILD_SOURCE:-auto}" | tr '[:upper:]' '[:lower:]')"
CLOUD_BUILD_WORKER_POOL="$(trim_ws "${CLOUD_BUILD_WORKER_POOL:-}")"
AR_REPOSITORY="$(trim_ws "${AR_REPOSITORY:-ai-control-plane}")"
SERVICE_ACCOUNT_ID="$(trim_ws "${SERVICE_ACCOUNT_ID:-${SERVICE_NAME:0:27}-sa}")"
SETTINGS_BUCKET="$(trim_ws "${SETTINGS_BUCKET:-}")"
BUILD_BUCKET="$(trim_ws "${BUILD_BUCKET:-}")"
INGRESS="$(trim_ws "${INGRESS:-}" | tr '[:upper:]' '[:lower:]')"
KMS_KEY="$(trim_ws "${KMS_KEY:-}")"
DATASET_KMS_KEY="$(trim_ws "${DATASET_KMS_KEY:-}")"
SESSION_SECRET_NAME="$(trim_ws "${SESSION_SECRET_NAME:-${SERVICE_NAME}-session-secret}")"
OAUTH_SECRET_NAME="$(trim_ws "${OAUTH_SECRET_NAME:-${SERVICE_NAME}-oauth-client-secret}")"
OAUTH_CONNECT_SECRET_NAME="$(trim_ws "${OAUTH_CONNECT_SECRET_NAME:-${SERVICE_NAME}-oauth-connected-secret}")"
ADMIN_SECRET_NAME="$(trim_ws "${ADMIN_SECRET_NAME:-${SERVICE_NAME}-admin-password}")"
MEMORY="${MEMORY:-1Gi}"
CPU="${CPU:-1}"
MIN_INSTANCES="${MIN_INSTANCES:-0}"
MAX_INSTANCES="${MAX_INSTANCES:-3}"

# ---------------------------------------------------------------------------------- validation
WHERE_LABEL="$( [[ -f "$CONFIG" ]] && basename "$CONFIG" || echo "--project" )"
validate_project_id "$PROJECT_ID" "$WHERE_LABEL"
export CLOUDSDK_CORE_PROJECT="$PROJECT_ID"
[[ -z "$AUDIT_PROJECT" ]] || validate_project_id "$AUDIT_PROJECT" "${WHERE_LABEL} (AUDIT_PROJECT)"
[[ -z "$BILLING_PROJECT_ID" ]] || validate_project_id "$BILLING_PROJECT_ID" "${WHERE_LABEL} (BILLING_PROJECT_ID)"
[[ "$REGION" =~ ^[a-z]+-[a-z]+[0-9]+$ ]] || die "invalid REGION '${REGION}' (for example 'asia-northeast3'). A region, not a zone (asia-northeast3-a) or a multi-region (US, asia); list them: gcloud run regions list
  [한국어 안내] --region 값 '${REGION}' 이(가) 리전 형식이 아닙니다. 영역(asia-northeast3-a)이나 멀티 리전(US, asia)이 아닌 리전 이름을 넣으세요(예: asia-northeast3). 목록: gcloud run regions list --format='value(locationId)'"

# Auto-default ADMIN_EMAILS to the active deploying gcloud account when omitted or left as template placeholder.
# Never write a service account (*.gserviceaccount.com) into ADMIN_EMAILS or user:<sa> into IAP_MEMBERS.
[[ "$ADMIN_EMAILS" != *example.com* ]] || ADMIN_EMAILS=""
_CLEAN_ADMINS="$(strip_service_account_emails "$ADMIN_EMAILS")"
if [[ "$_CLEAN_ADMINS" != "$(trim_ws "$ADMIN_EMAILS")" && -n "$(trim_ws "$ADMIN_EMAILS")" ]]; then
  warn "ignoring service account entry in ADMIN_EMAILS (${ADMIN_EMAILS}); service accounts cannot sign in via Google OAuth/IAP."
  warn "[한국어 안내] ADMIN_EMAILS에 포함된 서비스 계정(${ADMIN_EMAILS})을 제외했습니다(서비스 계정은 Google OAuth/IAP 로그인에 사용할 수 없습니다)."
  ADMIN_EMAILS="$_CLEAN_ADMINS"
fi
if [[ -z "$ADMIN_EMAILS" && "$ACCESS_MODE" != "password" ]]; then
  if is_service_account_email "$ACCOUNT"; then
    warn "active gcloud account (${ACCOUNT}) is a service account, so ADMIN_EMAILS was left empty. Pass --admins <email> for Google sign-in, or sign in with the built-in 'admin' account (password in Secret Manager ${ADMIN_SECRET_NAME}) and add admins in Settings > Access control."
    warn "[한국어 안내] 현재 활성 gcloud 계정(${ACCOUNT})이 서비스 계정이므로 ADMIN_EMAILS를 비워 두었습니다. Google 로그인 관리자를 지정하려면 --admins <이메일>을 전달하거나, 먼저 내장 'admin' 계정(Secret Manager ${ADMIN_SECRET_NAME} 비밀번호)으로 로그인한 뒤 설정 > 접근 제어에서 관리자를 추가하세요."
  else
    ADMIN_EMAILS="$ACCOUNT"
    info "ADMIN_EMAILS defaulted to active gcloud account: ${ADMIN_EMAILS}"
  fi
fi
if [[ "$ACCESS_MODE" == "iap" && -z "$IAP_MEMBERS" ]]; then
  if is_service_account_email "$ACCOUNT"; then
    warn "active gcloud account (${ACCOUNT}) is a service account, so IAP_MEMBERS was not defaulted to user:${ACCOUNT}. Pass IAP_MEMBERS (for example user:<email> or group:<email>) or --admins <email>."
    warn "[한국어 안내] 현재 활성 gcloud 계정(${ACCOUNT})이 서비스 계정이므로 IAP_MEMBERS에 user:${ACCOUNT}를 자동 설정하지 않았습니다. IAP_MEMBERS(예: user:<이메일> 또는 group:<이메일>) 또는 --admins <이메일>을 지정하세요."
  else
    IAP_MEMBERS="user:${ACCOUNT}"
    info "IAP_MEMBERS defaulted to user:${ACCOUNT}"
  fi
fi

[[ "$SERVICE_NAME" =~ ^[a-z][a-z0-9-]{1,40}[a-z0-9]$ ]] || die "SERVICE_NAME must be 3-42 lowercase letters, digits and hyphens, starting with a letter and ending with a letter or digit"
[[ "$SERVICE_ACCOUNT_ID" =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ ]] || die "SERVICE_ACCOUNT_ID '${SERVICE_ACCOUNT_ID}' must be 6-30 lowercase letters, digits and hyphens, starting with a letter and ending with a letter or digit"
[[ -n "$SETTINGS_BUCKET" ]] || SETTINGS_BUCKET="$(default_settings_bucket "$PROJECT_ID" "$SERVICE_NAME")"
[[ ${#SETTINGS_BUCKET} -le 63 ]] || die "SETTINGS_BUCKET '${SETTINGS_BUCKET}' is longer than 63 characters; set a shorter SETTINGS_BUCKET"
[[ -n "$BUILD_BUCKET" ]] || BUILD_BUCKET="$(default_build_bucket "$PROJECT_ID" "$SERVICE_NAME")"
[[ ${#BUILD_BUCKET} -le 63 ]] || die "BUILD_BUCKET '${BUILD_BUCKET}' is longer than 63 characters; set a shorter BUILD_BUCKET"
if [[ -n "$INGRESS" ]]; then
  case "$INGRESS" in
    all|internal-and-cloud-load-balancing|internal) ;;
    *) die "--ingress must be all, internal-and-cloud-load-balancing or internal (got '${INGRESS}')" ;;
  esac
fi
validate_cmek_flags 0

# An update must never quietly fork the deployment: a second dashboard in another region, another (empty or stale)
# settings bucket or another session secret (everybody signed out) is a stop with a guide unless --allow-config-change.
# Other differences from the running dashboard (flags or the saved file win) are reported as warnings.
CONFIG_CONFLICTS=()
EXISTING_IN_REGION=0
if [[ "$NEW_DEPLOYMENT" != "1" && "$EXISTING_STATUS" == "found" ]]; then
  if [[ -z "$EXISTING_REGION" ]]; then
    # Several dashboards of this name and none in the region this run names: which one to update is not guessed.
    CONFIG_CONFLICTS+=("REGION: ${SERVICE_NAME} runs in several regions (${EXISTING_REGIONS}); pass --region with the one to update (this run: ${REGION})")
  else
    [[ "$REGION" == "$EXISTING_REGION" ]] && EXISTING_IN_REGION=1
    for _key in REGION SETTINGS_BUCKET SESSION_SECRET_NAME; do
      _old="$(existing_value "$_key")"
      [[ -n "$_old" && "$_old" != "${!_key}" ]] && CONFIG_CONFLICTS+=("${_key}: ${_old} -> ${!_key}")
    done
    for _key in ADMIN_EMAILS ALLOWED_USERS SCAN_PROJECTS BILLING_PROJECT_ID BILLING_DATASET BILLING_TABLE \
        CAPS_API_BASE_URL ACCESS_MODE AUDIT_DATASET DATASET_LOCATION WORKSPACE_TIMEZONE ADMIN_SECRET_NAME \
        CAPS_KEY_SECRET_NAME SERVICE_ACCOUNT_ID VPC_NETWORK; do
      _old="$(existing_value "$_key")"
      _new="${!_key:-}"
      [[ -n "$_old" && "$(trim_ws "$_old" | tr -d ' ')" != "$(trim_ws "$_new" | tr -d ' ')" ]] || continue
      warn "this run changes ${_key} of the running dashboard: '${_old}' -> '${_new:-(empty)}' [한국어] 기존 배포와 다른 설정이 적용됩니다(플래그/저장 파일 값 우선): ${_key} '${_old}' → '${_new:-(비움)}'"
    done
  fi
  _where="$EXISTING_REGION"
  [[ -n "$_where" ]] || _where="$EXISTING_REGIONS"
  if [[ ${#CONFIG_CONFLICTS[@]} -gt 0 ]]; then
    _conflicts="$(printf '%s; ' "${CONFIG_CONFLICTS[@]}")"
    _conflicts="${_conflicts%; }"
    if [[ "$ALLOW_CONFIG_CHANGE" == "1" ]]; then
      warn "--allow-config-change: going ahead although this changes the existing deployment (${_conflicts}). A dashboard in another region is a second deployment: the one in ${EXISTING_REGIONS} keeps running until you remove it. [한국어] 기존 배포 설정 변경을 허용했습니다: ${_conflicts}"
    else
      guide_block existing_deployment_conflict "$_conflicts" "service=${SERVICE_NAME}" \
        "existing_region=${_where}" \
        "existing_bucket=$(existing_value SETTINGS_BUCKET)" "existing_secret=$(existing_value SESSION_SECRET_NAME)" \
        "changes=${_conflicts}"
      guide_stopped_by_blockers
      if [[ "$PREFLIGHT_ONLY" == "1" ]]; then
        warn "preflight: this run would change the existing deployment (${_conflicts})"
        guide_preflight_exit
      fi
      die "${SERVICE_NAME} already runs in ${PROJECT_ID} (${_where}) and this run would change: ${_conflicts}. That would install a second dashboard or switch it to another settings bucket / session secret (settings, budgets and accounts look lost; everybody is signed out). Re-run without the conflicting flags (the running dashboard's values are inherited), set them to the running values, or pass --allow-config-change (or --new-deployment for a separate dashboard) if this is intended. [한국어] 기존 배포(${_where})와 리전/설정 버킷/세션 시크릿이 달라 중단했습니다: ${_conflicts}. 충돌하는 인자를 빼고 다시 실행하면 기존 값을 상속합니다. 정말 바꾸려면 --allow-config-change 를 붙이세요."
    fi
  fi
fi
# An update keeps the IAP sign-in allowlist as it is (configure_iap_access reports what a first install would add).
IAP_UPGRADE="$EXISTING_IN_REGION"
IAP_SYNC_ON_UPGRADE="$(trim_ws "${IAP_SYNC_ON_UPGRADE:-false}" | tr '[:upper:]' '[:lower:]')"
# Persist what was inherited in the per-project snapshot, so later runs on this machine read it from there.
if [[ ${#INHERITED_KEYS[@]} -gt 0 && "$DRY_RUN" != "1" && "$CONFIG_EXPLICIT" != "1" && -n "$CLI_PROJECT" ]]; then
  _pairs=("PROJECT_ID=${PROJECT_ID}")
  for _key in "${INHERITED_KEYS[@]}"; do
    _pairs+=("${_key}=$(existing_value "$_key")")
  done
  if [[ ! -f "$PER_PROJ_CFG" ]]; then
    printf '# AI Control Plane settings for %s, inherited from the running dashboard by scripts/deploy.sh (git-ignored).\n' "$PROJECT_ID" >"$PER_PROJ_CFG"
  fi
  acp_update_snapshot "$PER_PROJ_CFG" "${_pairs[@]}" \
    && info "saved the inherited settings in $(basename "$PER_PROJ_CFG")" \
    || warn "could not save the inherited settings in $(basename "$PER_PROJ_CFG")"
fi
case "$ACCESS_MODE" in
  google|password) ;;
  google_oauth)
    if [[ -n "$OAUTH_CLIENT_JSON" && -f "$OAUTH_CLIENT_JSON" ]]; then
      :
    elif [[ -n "$GOOGLE_OAUTH_CLIENT_ID" ]]; then
      [[ -z "$OAUTH_CLIENT_JSON" ]] || warn "OAUTH_CLIENT_JSON (${OAUTH_CLIENT_JSON}) not found locally; reusing existing GOOGLE_OAUTH_CLIENT_ID (${GOOGLE_OAUTH_CLIENT_ID}) and Secret Manager secret ${OAUTH_SECRET_NAME}"
    else
      die "ACCESS_MODE=google_oauth needs --oauth-client-json FILE (or OAUTH_CLIENT_JSON: downloaded Web application OAuth client JSON)"
    fi ;;
  iap) [[ -n "$IAP_MEMBERS" ]] || die "ACCESS_MODE=iap needs IAP_MEMBERS (for example group:ai-governance@example.com)" ;;
  *) die "ACCESS_MODE must be google, google_oauth, iap or password" ;;
esac
[[ -z "$IAP_OAUTH_CLIENT_JSON" || -f "$IAP_OAUTH_CLIENT_JSON" ]] \
  || die "IAP OAuth client JSON file not found: ${IAP_OAUTH_CLIENT_JSON}"
case "$GUEST_ACCESS" in
  true)
    [[ "$ACCESS_MODE" != "iap" ]] || die "GUEST_ACCESS=true needs ACCESS_MODE google, google_oauth or password"
    if [[ -z "$GUEST_REDACT_TERMS" && -f "$ROOT/.prepublish-terms" ]]; then
      GUEST_REDACT_TERMS="$(python3 - "$ROOT/.prepublish-terms" <<'PY'
import sys
terms = [line.split("#", 1)[0].strip() for line in open(sys.argv[1], encoding="utf-8")]
print(",".join(t for t in terms if t and not t.startswith("!") and "," not in t))
PY
)"
    fi ;;
  false) ;;
  *) die "GUEST_ACCESS must be true or false" ;;
esac
[[ -z "$PRICING_SYNC_TIME" || "$PRICING_SYNC_TIME" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] \
  || die "PRICING_SYNC_TIME must be a time of day such as 00:00"
[[ -z "$PRICING_CURRENCY" || "$PRICING_CURRENCY" =~ ^[A-Z]{3}$ ]] || die "PRICING_CURRENCY must be an ISO 4217 code such as KRW"
[[ -z "$TELEMETRY_DATASET" || "$TELEMETRY_DATASET" =~ ^[A-Za-z0-9_]{1,1024}$ ]] \
  || die "TELEMETRY_DATASET must be a BigQuery dataset id (letters, digits and _)"
if [[ "$MAINTENANCE_SCHEDULE" != "off" ]]; then
  read -r -a _cron_fields <<<"$MAINTENANCE_SCHEDULE"
  [[ "${#_cron_fields[@]}" -eq 5 ]] || die "MAINTENANCE_SCHEDULE must be a 5-field cron expression (for example */15 * * * *) or off"
fi
if [[ -z "$CAPS_API_BASE_URL" ]]; then
  # Not given, not saved and no running dashboard to take it from: a missing setting, not an unhealthy Caps API.
  guide_block caps_api_url_missing "CAPS_API_BASE_URL is required (${LOADED_CFG_LABEL})" "caps_project=${CAPS_API_PROJECT:-<CAPS_PROJECT>}"
  guide_stopped_by_blockers
fi
[[ -n "$CAPS_API_BASE_URL" ]] || die "CAPS_API_BASE_URL is required: install the Caps API first (its deployment prints the URL), then pass --caps-api-url https://... and --caps-api-project <Caps API project> (no saved CAPS_API_BASE_URL on this machine: ${LOADED_CFG_LABEL}). Usage, caps and enforcement run in the Caps API. [한국어] Caps API 주소가 없습니다. Caps API를 먼저 설치한 뒤 --caps-api-url https://... --caps-api-project <Caps API 프로젝트>를 함께 넣어 다시 실행하세요(이 PC에 저장된 CAPS_API_BASE_URL 없음: ${LOADED_CFG_LABEL})."
valid_caps_api_url "$CAPS_API_BASE_URL" \
  || die "CAPS_API_BASE_URL '${CAPS_API_BASE_URL}' must be an https:// URL without credentials, query or fragment (for example https://gcp-ai-usage-caps-api-PROJECT_NUMBER.REGION.run.app)"
[[ -z "$CAPS_API_PROJECT" ]] || validate_project_id "$CAPS_API_PROJECT" "${WHERE_LABEL} (CAPS_API_PROJECT)"
[[ "$CAPS_API_SERVICE" =~ ^[a-z][a-z0-9-]{1,61}[a-z0-9]$ ]] \
  || die "CAPS_API_SERVICE '${CAPS_API_SERVICE}' must be the Cloud Run service name of the Caps API (default gcp-ai-usage-caps-api)"
if [[ ${#IGNORED_FLAGS[@]} -gt 0 ]]; then
  warn "ignored: ${IGNORED_FLAGS[*]} (enforcement runs in the Caps API: manage caps, enforcement mode and schedules there or on this dashboard's caps pages) [한국어] 무시한 옵션: ${IGNORED_FLAGS[*]}. 집행(차단)은 Caps API 가 맡으므로 이 설치에는 필요 없습니다. 조직 역할이 필요하면 Caps API 설치 명령에 --grant-org-roles 를 붙이세요. 조치할 것은 없습니다."
fi
if [[ ${#LEGACY_ENFORCEMENT_KEYS[@]} -gt 0 ]]; then
  warn "ignored settings of the retired local enforcement engine: ${LEGACY_ENFORCEMENT_KEYS[*]} (enforcement runs in the Caps API; remove them from deploy.env or deploy.${PROJECT_ID}.env)"
fi
PREFLIGHT_STRICT="$(trim_ws "${PREFLIGHT_STRICT:-true}" | tr '[:upper:]' '[:lower:]')"
ENABLE_LINKED_TELEMETRY_ROUTING="$(trim_ws "${ENABLE_LINKED_TELEMETRY_ROUTING:-true}" | tr '[:upper:]' '[:lower:]')"
for flag in CREATE_LOG_SINK ENABLE_DATA_ACCESS_LOGS ENABLE_GE_OBSERVABILITY GE_PROMPT_LOGGING ENABLE_GOVERNANCE_ACTIONS PREPARE_LINKED_PROJECTS PREFLIGHT_STRICT ENABLE_LINKED_TELEMETRY_ROUTING AUTO_UPGRADE_CAPS_API; do
  [[ "${!flag}" == "true" || "${!flag}" == "false" ]] || die "$flag must be true or false"
done

if [[ -n "$SCAN_ALL_PROJECTS" ]]; then
  SCAN_ALL_PROJECTS="$(printf '%s' "$SCAN_ALL_PROJECTS" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
  [[ "$SCAN_ALL_PROJECTS" == "true" || "$SCAN_ALL_PROJECTS" == "false" ]] || die "SCAN_ALL_PROJECTS must be true or false"
fi
DISCOVERY_ENGINE_LOCATIONS="$(printf '%s' "$DISCOVERY_ENGINE_LOCATIONS" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
[[ -z "$DISCOVERY_ENGINE_LOCATIONS" || "$DISCOVERY_ENGINE_LOCATIONS" =~ ^[a-z0-9-]+(,[a-z0-9-]+)*$ ]] \
  || die "DISCOVERY_ENGINE_LOCATIONS must be a comma-separated list such as global,us (or empty to detect)"
case "$BUILD_SOURCE" in
  auto|git|upload) ;;
  *) die "BUILD_SOURCE must be auto, git or upload" ;;
esac
# A private pool runs builds in its own region: a bare pool name means a pool of this project in REGION.
POOL_REGION=""
if [[ -n "$CLOUD_BUILD_WORKER_POOL" ]]; then
  [[ "$CLOUD_BUILD_WORKER_POOL" == */* ]] \
    || CLOUD_BUILD_WORKER_POOL="projects/${PROJECT_ID}/locations/${REGION}/workerPools/${CLOUD_BUILD_WORKER_POOL}"
  [[ "$CLOUD_BUILD_WORKER_POOL" =~ ^projects/[a-z0-9.:-]+/locations/([a-z0-9-]+)/workerPools/[a-zA-Z0-9_-]+$ ]] \
    || die "CLOUD_BUILD_WORKER_POOL (--worker-pool) must be a private pool name or projects/PROJECT/locations/REGION/workerPools/POOL"
  POOL_REGION="${BASH_REMATCH[1]}"
fi
# Direct VPC / Shared VPC validation (fails fast before any API call or container build).
VPC_NETWORK="$(trim_ws "${VPC_NETWORK:-}")"
VPC_SUBNET="$(trim_ws "${VPC_SUBNET:-}")"
VPC_EGRESS="$(trim_ws "${VPC_EGRESS:-all-traffic}" | tr '[:upper:]' '[:lower:]')"
[[ -n "$VPC_EGRESS" ]] || VPC_EGRESS="all-traffic"
case "$VPC_EGRESS" in
  all-traffic|private-ranges-only) ;;
  *) die "VPC_EGRESS (--vpc-egress) must be all-traffic or private-ranges-only (got '${VPC_EGRESS}')" ;;
esac
[[ -z "$VPC_NETWORK" || -n "$VPC_SUBNET" ]] || die "--vpc-network needs --vpc-subnet"
[[ -z "$VPC_SUBNET" || -n "$VPC_NETWORK" ]] || die "--vpc-subnet needs --vpc-network"
VPC_HOST_PROJECT=""
if [[ "$VPC_NETWORK" =~ ^projects/([^/]+)/global/networks/([^/]+)$ ]]; then
  VPC_HOST_PROJECT="${BASH_REMATCH[1]}"
fi
if [[ "$VPC_SUBNET" =~ ^projects/([^/]+)/regions/([^/]+)/subnetworks/([^/]+)$ ]]; then
  [[ -n "$VPC_HOST_PROJECT" ]] || VPC_HOST_PROJECT="${BASH_REMATCH[1]}"
  _subnet_region="$(printf '%s' "${BASH_REMATCH[2]}" | tr '[:upper:]' '[:lower:]')"
  if [[ "$_subnet_region" != "$(printf '%s' "$REGION" | tr '[:upper:]' '[:lower:]')" ]]; then
    die "VPC_SUBNET (--vpc-subnet) is in region '${_subnet_region}', which does not match --region '${REGION}' (Cloud Run Direct VPC requires a subnet in the same region '${REGION}'). Pass a subnet in '${REGION}' or set --region '${_subnet_region}'."
  fi
fi

# Keep this list in sync with MODULE_IDS in src/controlplane/config.py (checked by the unit tests).
MODULE_IDS=(overview gemini_enterprise notebooklm model_usage agent_gateway agent_registry agent_deployments
  model_armor users antigravity finops chargeback telemetry analyst forecast)
DISABLED_MODULES="$(printf '%s' "${DISABLED_MODULES:-}" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
IFS=',' read -r -a disabled_list <<<"$DISABLED_MODULES"
for module in ${disabled_list[@]+"${disabled_list[@]}"}; do
  [[ -z "$module" || " ${MODULE_IDS[*]} " == *" $module "* ]] \
    || die "unknown module '$module' in DISABLED_MODULES (modules: ${MODULE_IDS[*]})"
done

PROJECT_NUMBER=""
GCLOUD_ERR="$(mktemp)"
IAM_CACHE="$(mktemp)"
guide_add_cleanup 'rm -f "$GCLOUD_ERR" "$IAM_CACHE"'
guide_ctx project "$PROJECT_ID"
guide_ctx region "$REGION"
guide_ctx dataset_location "$DATASET_LOCATION"
guide_ctx service "$SERVICE_NAME"
guide_ctx caps_url "$CAPS_API_BASE_URL"
guide_ctx caps_project "$CAPS_API_PROJECT"

# Bootstrap foundational control-plane APIs first so brand-new empty projects can answer project/IAM APIs.
bootstrap_foundation_apis "$PROJECT_ID"
export CLOUDSDK_CORE_PROJECT="$PROJECT_ID"

for attempt in 1 2 3; do
  PROJECT_NUMBER="$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)' 2>"$GCLOUD_ERR" || true)"
  PROJECT_NUMBER="$(printf '%s\n' "$PROJECT_NUMBER" | tail -n 1 | tr -d '[:space:]')"
  [[ "$PROJECT_NUMBER" =~ ^[0-9]+$ ]] && break
  [[ $attempt -lt 3 ]] || { guide_block project_inaccessible "$(tail -n 3 "$GCLOUD_ERR")"; guide_stopped_by_blockers; }
  [[ $attempt -lt 3 ]] || die "cannot read project ${PROJECT_ID} with ${ACCOUNT}: $(tail -n 3 "$GCLOUD_ERR")
  [한국어 안내] 현재 로그인된 계정(${ACCOUNT})이 '${PROJECT_ID}' 프로젝트를 조회할 수 없습니다.
   - 프로젝트 ID 오타 여부를 확인하거나, 올바른 계정으로 로그인하세요: gcloud auth login
   - 또는 프로젝트 관리자에게 권한 부여를 요청하세요:
     gcloud projects add-iam-policy-binding ${PROJECT_ID} --member=\"${CALLER_MEMBER}\" --role=\"roles/owner\""
  sleep 4
done

SA_EMAIL="${SERVICE_ACCOUNT_ID}@${PROJECT_ID}.iam.gserviceaccount.com"
BUILD_SA_ID="${SERVICE_NAME:0:21}-build"
BUILD_SA="${BUILD_SA_ID}@${PROJECT_ID}.iam.gserviceaccount.com"
CB_SERVICE_AGENT="service-${PROJECT_NUMBER}@gcp-sa-cloudbuild.iam.gserviceaccount.com"
RUN_SERVICE_AGENT="service-${PROJECT_NUMBER}@serverless-robot-prod.iam.gserviceaccount.com"
BRIDGE_NAME="${SERVICE_NAME}-signin"
RUN_URL="https://${SERVICE_NAME}-${PROJECT_NUMBER}.${REGION}.run.app"
BASE_URL="${PUBLIC_BASE_URL:-$RUN_URL}"
BASE_URL="${BASE_URL%/}"
BRIDGE_URL="https://${BRIDGE_NAME}-${PROJECT_NUMBER}.${REGION}.run.app"
IAP_AGENT="service-${PROJECT_NUMBER}@gcp-sa-iap.iam.gserviceaccount.com"
BRIDGE_SA_ID="${SERVICE_NAME:0:23}-signin"
BRIDGE_SA="${BRIDGE_SA_ID}@${PROJECT_ID}.iam.gserviceaccount.com"
guide_ctx project_number "$PROJECT_NUMBER"

# Validate OAuth client JSON upfront (including in --preflight-only and --dry-run) without ever printing client_secret.
OAUTH_CLIENT_ID=""
if [[ "$ACCESS_MODE" == "google_oauth" && -n "$OAUTH_CLIENT_JSON" && -f "$OAUTH_CLIENT_JSON" ]]; then
  _oauth_val_err="$(mktemp)"
  _oauth_rc=0
  OAUTH_CLIENT_ID="$(validate_oauth_client_json "$OAUTH_CLIENT_JSON" "${BASE_URL}/auth/google/callback" google_oauth 2>"$_oauth_val_err")" || _oauth_rc=$?
  _oauth_err_msg=""
  while IFS= read -r _oline; do
    if [[ "$_oline" == WARN_URI\|* ]]; then
      warn "OAuth client JSON is missing authorized redirect URI ${_oline#WARN_URI|} (add it in https://console.cloud.google.com/auth/clients?project=${PROJECT_ID}). [한국어 안내] OAuth 클라이언트의 승인된 리디렉션 URI에 ${_oline#WARN_URI|} 를 추가하세요."
    elif [[ -n "$_oline" ]]; then
      _oauth_err_msg="$_oline"
    fi
  done <"$_oauth_val_err"
  rm -f "$_oauth_val_err"
  [[ "$_oauth_rc" == "0" && -n "$OAUTH_CLIENT_ID" ]] || die "${_oauth_err_msg:-invalid OAuth client JSON: ${OAUTH_CLIENT_JSON}}"
  info "validated Web OAuth client JSON: ${OAUTH_CLIENT_ID} (redirect URI: ${BASE_URL}/auth/google/callback; secret masked)"
elif [[ "$ACCESS_MODE" == "google_oauth" && -n "$GOOGLE_OAUTH_CLIENT_ID" ]]; then
  [[ "$GOOGLE_OAUTH_CLIENT_ID" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*\.apps\.googleusercontent\.com$ ]] \
    || die "invalid GOOGLE_OAUTH_CLIENT_ID: must end with .apps.googleusercontent.com and contain only [A-Za-z0-9._-]"
  OAUTH_CLIENT_ID="$GOOGLE_OAUTH_CLIENT_ID"
fi
if [[ -n "$GOOGLE_OAUTH_CLIENT_ID" && ! "$GOOGLE_OAUTH_CLIENT_ID" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*\.apps\.googleusercontent\.com$ ]]; then
  die "invalid GOOGLE_OAUTH_CLIENT_ID: must end with .apps.googleusercontent.com and contain only [A-Za-z0-9._-]"
fi
if [[ -n "$IAP_OAUTH_CLIENT_JSON" ]]; then
  _iap_val_err="$(mktemp)"
  _iap_rc=0
  _iap_cid="$(validate_oauth_client_json "$IAP_OAUTH_CLIENT_JSON" "" iap 2>"$_iap_val_err")" || _iap_rc=$?
  _iap_err_msg=""
  while IFS= read -r _iline; do
    if [[ "$_iline" == WARN_URI\|* ]]; then
      warn "IAP OAuth client JSON is missing Cloud Run IAP redirect URI ${_iline#WARN_URI|} (add it in Google Cloud Console > Auth > Clients). [한국어 안내] IAP OAuth 클라이언트의 승인된 리디렉션 URI에 ${_iline#WARN_URI|} 를 추가하세요."
    elif [[ -n "$_iline" ]]; then
      _iap_err_msg="$_iline"
    fi
  done <"$_iap_val_err"
  rm -f "$_iap_val_err"
  [[ "$_iap_rc" == "0" && -n "$_iap_cid" ]] || die "${_iap_err_msg:-invalid IAP OAuth client JSON: ${IAP_OAUTH_CLIENT_JSON}}"
  info "validated custom IAP OAuth client JSON: ${_iap_cid} (secret masked)"
fi

NEED_BUILD=0; [[ -z "$IMAGE" ]] && NEED_BUILD=1
NEED_SINK=0; [[ "$CREATE_LOG_SINK" == "true" ]] && NEED_SINK=1
NEED_IAP=0; [[ "$ACCESS_MODE" == "google" || "$ACCESS_MODE" == "iap" ]] && NEED_IAP=1
# The maintenance tick is the only Cloud Scheduler job (not created in IAP mode, where the scheduler cannot call in).
NEED_SCHED=0
[[ "$MAINTENANCE_SCHEDULE" != "off" && "$ACCESS_MODE" != "iap" ]] && NEED_SCHED=1
NEED_AUDIT=0; [[ "$ENABLE_DATA_ACCESS_LOGS" == "true" ]] && NEED_AUDIT=1

log "Deploying ${SERVICE_NAME} to ${PROJECT_ID} (${REGION}) as ${ACCOUNT}"
info "access mode: ${ACCESS_MODE}    dashboard URL: ${BASE_URL}"
if [[ "$PREFLIGHT_ONLY" == "1" ]]; then
  info "preflight only (사전 점검 전용): every check is read-only; nothing is created or changed"
elif [[ "$DRY_RUN" == "1" ]]; then
  info "dry run: commands that change anything are printed, not executed"
fi
info "Caps API: ${CAPS_API_BASE_URL} (usage, caps and enforcement; key in Secret Manager ${CAPS_KEY_SECRET_NAME})"

# _retry_sleep SECONDS: sleeps SECONDS unless ACP_RETRY_SLEEP overrides the duration (used by unit tests).
_retry_sleep() {
  local secs="$1"
  if [[ -n "${ACP_RETRY_SLEEP-}" ]]; then
    secs="$ACP_RETRY_SLEEP"
  fi
  [[ "$secs" == "0" ]] || sleep "$secs"
}

# _caps_id_token_fetch [force]: acquires a Google OIDC ID token for CAPS_API_BASE_URL (https only) and writes it
# to $CAPS_KEY_DIR/id.tok (mode 0600, never argv/env/output). Tries --audiences=<origin> first (service accounts),
# then falls back to `gcloud auth print-identity-token` without --audiences (user accounts, accepted by Cloud Run IAM).
_caps_id_token_fetch() {
  [[ "$CAPS_API_BASE_URL" == https://* ]] || return 1
  local tok_file="${CAPS_KEY_DIR}/id.tok" force="${1:-0}" aud tok=""
  if [[ "$force" != "1" && -s "$tok_file" ]]; then
    return 0
  fi
  aud="$(printf '%s' "$CAPS_API_BASE_URL" | sed -E 's#^(https://[^/]+).*#\1#')"
  tok="$(gcloud auth print-identity-token --audiences="$aud" 2>/dev/null | tail -n 1 | tr -d '\r\n' || true)"
  if [[ ! "$tok" =~ ^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$ ]]; then
    tok="$(gcloud auth print-identity-token 2>/dev/null | tail -n 1 | tr -d '\r\n' || true)"
  fi
  [[ "$tok" =~ ^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$ ]] || return 1
  (umask 077; printf '%s' "$tok" >"$tok_file")
  return 0
}

# _is_caps_json_error FILE: true when FILE holds a JSON {"error": ...} body from the Caps API itself (as opposed to
# an HTML/text 401/403 rejected by the Cloud Run IAM invoker layer before reaching the container).
_is_caps_json_error() {
  [[ -s "${1:-}" ]] || return 1
  grep -Eq '^[[:space:]]*\{.*"error"[[:space:]]*:' "$1" 2>/dev/null
}

# caps_api_get PATH [auth [PUT JSON]]: GET (or PUT) CAPS_API_BASE_URL/PATH with curl, no redirects, https only (loopback http only in
# offline tests). Retries transient 000/502/503/504 responses (Direct VPC cold starts can take 20-60s). Prints the HTTP
# status (000 when unreachable) and leaves the body in $CAPS_KEY_DIR/body. With auth the key goes in a header file read
# by curl (-H @file): never on a command line, in the environment or in the output. When Cloud Run invoker IAM is
# enforced (ORGPOL_REQUIRE_INVOKER_IAM=1, or detected on a non-JSON 401/403), sends the caller's Google ID token in
# X-Serverless-Authorization so Cloud Run verifies IAM while forwarding the Authorization header to Caps API.
caps_api_get() {
  local hdr="${CAPS_KEY_DIR}/auth.hdr" tok_file="${CAPS_KEY_DIR}/id.tok" flag_file="${CAPS_KEY_DIR}/use_id_token"
  local code attempt wait_s use_id=0 id_tried=0
  local -a base_args=(-sS -o "${CAPS_KEY_DIR}/body" -w '%{http_code}' --max-time 30 --connect-timeout 10 --max-redirs 0
    -H 'Accept: application/json')
  local -a args=() waits=(5 10 15)
  [[ "$CAPS_API_BASE_URL" == https://* ]] && base_args+=(--proto '=https')
  [[ "${3:-}" == "PUT" ]] && base_args+=(-X PUT -H 'Content-Type: application/json' --data "$4")
  if [[ "$CAPS_API_BASE_URL" == https://* ]] && [[ "${ORGPOL_REQUIRE_INVOKER_IAM-0}" == "1" || -f "$flag_file" ]]; then
    if _caps_id_token_fetch; then
      use_id=1
      id_tried=1
    fi
  fi
  for attempt in 1 2 3 4; do
    args=("${base_args[@]}")
    if [[ "${2:-}" == "auth" || "$use_id" == "1" ]]; then
      (umask 077; {
        if [[ "$use_id" == "1" && -s "$tok_file" ]]; then
          printf 'X-Serverless-Authorization: Bearer '; tr -d '\r\n' <"$tok_file"; printf '\n'
        fi
        if [[ "${2:-}" == "auth" ]]; then
          printf 'Authorization: Bearer '; tr -d '\r\n' <"$CAPS_KEY_FILE"; printf '\n'
        fi
      } >"$hdr")
      args+=(-H "@${hdr}")
    fi
    code="$(curl "${args[@]}" "${CAPS_API_BASE_URL}$1" 2>"${CAPS_KEY_DIR}/curl.err" || true)"
    [[ "$code" =~ ^[0-9]{3}$ ]] || code="000"
    if [[ "$code" == "401" || "$code" == "403" ]] && [[ "$id_tried" == "0" && "$CAPS_API_BASE_URL" == https://* ]] \
        && ! _is_caps_json_error "${CAPS_KEY_DIR}/body"; then
      id_tried=1
      if _caps_id_token_fetch 1; then
        use_id=1
        continue
      fi
    fi
    case "$code" in
      000|502|503|504)
        if [[ $attempt -lt 4 ]]; then
          wait_s="${waits[$((attempt - 1))]}"
          warn "Caps API ${3:-GET} $1 returned HTTP ${code} (attempt ${attempt}/4); retrying in ${wait_s}s..."
          _retry_sleep "$wait_s"
          continue
        fi ;;
    esac
    break
  done
  if [[ "$use_id" == "1" && "$code" != "401" && "$code" != "403" && "$code" != "000" ]]; then
    (umask 077; : >"$flag_file") 2>/dev/null || true
  fi
  rm -f "$hdr"
  printf '%s' "$code"
}
# Caps API preflight, before anything is built or deployed: the public health endpoint answers HTTP 200 (and
# status "ok" when it reports one). The key is checked against GET /v1/caps/policy once it is known (step 1).
CAPS_HEALTH_STATUS=""
CAPS_HEALTH_SERVICE=""
CAPS_HEALTH_VERSION=""
CAPS_HEALTH_TIMEZONE=""
CAPS_UPGRADED_THIS_RUN=0
# The read-only checks below (Caps API health, caller roles, billing, organization policies) collect their blockers
# and stop once, in preflight_finish, so one run reports all of them (install report: every owner at once).
PREFLIGHT_COLLECT=1
# The project itself (not being deleted) and the region (one Cloud Run offers; skipped when the dashboard already
# runs there): read-only, before anything else is asked of the project.
preflight_project_state "$PROJECT_ID"
[[ "$EXISTING_IN_REGION" == "1" ]] || preflight_region "$PROJECT_ID" "$REGION"
if [[ "$DRY_RUN" == "1" && "$PREFLIGHT_ONLY" != "1" ]]; then
  info "[dry-run] Caps API preflight skipped (a real run checks GET ${CAPS_API_BASE_URL}/v1/health and GET /v1/caps/policy with the key)"
else
  preflight_environment curl
  CAPS_HEALTH_CODE="$(caps_api_get /v1/health)"
  [[ "$CAPS_HEALTH_CODE" == "200" ]] \
    || guide_block caps_api_unhealthy "GET /v1/health returned HTTP ${CAPS_HEALTH_CODE}" "code=${CAPS_HEALTH_CODE}"
  [[ "$CAPS_HEALTH_CODE" == "200" ]] \
    || preflight_stop "Caps API ${CAPS_API_BASE_URL} is not reachable or not healthy (GET /v1/health returned HTTP ${CAPS_HEALTH_CODE}$( [[ "$CAPS_HEALTH_CODE" == "000" ]] && printf ': %s' "$(tail -n 1 "${CAPS_KEY_DIR}/curl.err" 2>/dev/null)" )$( [[ "$CAPS_HEALTH_CODE" == "401" || "$CAPS_HEALTH_CODE" == "403" ]] && printf ' - if Cloud Run invoker IAM is enforced, ensure the caller has roles/run.invoker on the Caps API service' )). Install the Caps API first or fix CAPS_API_BASE_URL (--caps-api-url), then re-run."
  _CAPS_HEALTH_META="$(python3 - "${CAPS_KEY_DIR}/body" <<'PYHEALTH'
import json, sys
try:
    doc = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:  # pylint: disable=broad-except
    doc = None
if not isinstance(doc, dict):
    print("|||")
else:
    def _clean(key):
        val = doc.get(key)
        return "" if val is None else str(val).replace("|", "").strip()[:64]
    tz = _clean("workspace_timezone") or _clean("timezone")
    print("%s|%s|%s|%s" % (_clean("status")[:40], _clean("service")[:40], _clean("version")[:40], tz))
PYHEALTH
)"
  IFS='|' read -r CAPS_HEALTH_STATUS CAPS_HEALTH_SERVICE CAPS_HEALTH_VERSION CAPS_HEALTH_TIMEZONE <<<"$_CAPS_HEALTH_META"
  [[ -z "$CAPS_HEALTH_STATUS" || "$CAPS_HEALTH_STATUS" == "ok" ]] \
    || guide_block caps_api_unhealthy "GET /v1/health status ${CAPS_HEALTH_STATUS}" "code=200 status ${CAPS_HEALTH_STATUS}"
  [[ -z "$CAPS_HEALTH_STATUS" || "$CAPS_HEALTH_STATUS" == "ok" ]] \
    || preflight_stop "Caps API ${CAPS_API_BASE_URL} reports status '${CAPS_HEALTH_STATUS}' on GET /v1/health (expected ok); fix the Caps API first, then re-run"
  info "Caps API healthy (GET /v1/health: HTTP 200)${CAPS_HEALTH_VERSION:+ [v${CAPS_HEALTH_VERSION}]}"
fi

# Verify caller IAM permissions upfront (and auto-grant missing deployment roles when caller has IAM Admin).
preflight_caller_permissions deploy "$PROJECT_ID" "$ACCOUNT" "$NEED_BUILD" "$NEED_SINK" "$NEED_IAP" "$NEED_SCHED" "$NEED_AUDIT"

# Verify Cloud Billing is linked (auto-links when accessible) and detect account ID. --preflight-only, and a run that
# already has blockers, only read it.
if [[ "$PREFLIGHT_ONLY" == "1" || ${#PREFLIGHT_PENDING[@]} -gt 0 ]]; then
  _billing="$(gcloud billing projects describe "$PROJECT_ID" --format='value(billingEnabled)' 2>/dev/null || true)"
  _billing="$(printf '%s' "$_billing" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
  if [[ "$_billing" == "true" ]]; then
    info "[OK]   결제 계정 연결됨 (${PROJECT_ID})"
  elif [[ "$_billing" != "false" ]]; then
    # Not readable (no billing visibility is common with reseller / central billing): never a pass.
    printf '    [확인 불가] 프로젝트 %s 의 결제 연결 상태를 읽지 못했습니다.\n      확인 방법: gcloud billing projects describe %s\n' "$PROJECT_ID" "$PROJECT_ID" >&2
    guide_unverified "프로젝트 '${PROJECT_ID}' 의 결제 연결 상태를 읽지 못했습니다(결제 조회 권한 없음 또는 Cloud Billing API 꺼짐). 결제가 연결되어 있지 않으면 Cloud Run 등 유료 API 를 켜는 1단계에서 멈춥니다." \
      "gcloud billing projects describe ${PROJECT_ID} --format='value(billingEnabled)'   # 또는 결제 관리자에게 연결 여부 확인"
  fi
  if [[ "$_billing" == "false" ]]; then
    guide_block billing_disabled "billingEnabled=False" "project=${PROJECT_ID}"
    preflight_stop "Cloud Billing is not enabled on project ${PROJECT_ID}: link an active billing account (Billing > Link a billing account) or pass --billing-account ACCOUNT_ID, then re-run. [안내] '${PROJECT_ID}' 프로젝트에 결제 계정이 연결되어 있지 않습니다. 결제 담당자에게 연결을 요청하세요."
  fi
fi
DETECTED_BA=""
[[ ${#PREFLIGHT_PENDING[@]} -gt 0 ]] || DETECTED_BA="$(ensure_project_billing "$PROJECT_ID" "$BILLING_ACCOUNT_ID")"
if [[ -z "$BILLING_ACCOUNT_ID" && -n "$DETECTED_BA" ]]; then
  BILLING_ACCOUNT_ID="$DETECTED_BA"
  info "detected Cloud Billing account: ${BILLING_ACCOUNT_ID}"
fi

# Organization policies, VPC Service Controls and restricted services: adapt automatically or stop before creating
# anything, with remediation (customer projects often enforce these; see README 14).
# Service accounts step 3 creates when they are missing (checked when the organization disables their creation).
PREFLIGHT_NEEDED_SAS="$SA_EMAIL"
[[ "$ACCESS_MODE" == "google" ]] && PREFLIGHT_NEEDED_SAS="${PREFLIGHT_NEEDED_SAS},${BRIDGE_SA}"
[[ -z "$IMAGE" ]] && PREFLIGHT_NEEDED_SAS="${PREFLIGHT_NEEDED_SAS},${BUILD_SA}"
preflight_org_policies "$PROJECT_ID" "$REGION" "$DATASET_LOCATION"
# Cloud Run managed IAP ServiceNotAllowed (application=995920231026) preflight check (read-only; runs in both
# --preflight-only and install so operators see the Redirect URI, Console link, and --oauth-client-json command early).
IAP_ORG_DOMAIN="$(iap_org_domain "$PROJECT_ID")"
preflight_iap_signin_risk "$PROJECT_ID" "$PROJECT_NUMBER" "$REGION" "$SERVICE_NAME" "$ACCESS_MODE" "$BASE_URL" \
  "$ACCOUNT" "$ADMIN_EMAILS" "$ALLOWED_USERS"
# Linked projects (--link-projects): access, organization and perimeter of each one (warnings, never a stop).
preflight_linked_projects "$PROJECT_ID" "$ACCOUNT" "$SA_EMAIL" "${SCAN_PROJECTS:-}"
preflight_finish
if [[ -z "$INGRESS" && -n "${ORGPOL_INGRESS-}" ]]; then
  INGRESS="$ORGPOL_INGRESS"
  info "run.allowedIngress: using --ingress=${INGRESS}"
fi
if [[ "$ORGPOL_VPC_EGRESS" == "1" && -n "$VPC_NETWORK" && "$VPC_EGRESS" != "all-traffic" ]]; then
  warn "run.allowedVPCEgress requires all-traffic; overriding --vpc-egress ${VPC_EGRESS} -> all-traffic"
  VPC_EGRESS="all-traffic"
fi
# A perimeter that restricts Cloud Storage refuses Cloud Build's default pool an uploaded source archive (step 4).
VPCSC_STORAGE=0
[[ ",${VPCSC_RESTRICTED}," == *",storage.googleapis.com,"* ]] && VPCSC_STORAGE=1
BUILD_VPCSC=0; BUILD_USED=""; BUILD_GIT_URL=""; BUILD_GIT_SHA=""; BUILD_GIT_WHY=""
if [[ "$ORGPOL_DRS" == "1" ]]; then
  BRIDGE_MEMBERS="$(printf '%s' "$BRIDGE_MEMBERS" | tr ',' '\n' | grep -viE '^ *(allusers|allauthenticatedusers) *$' | paste -sd, - || true)"
fi
if [[ -n "$ORGPOL_BINAUTHZ" ]]; then
  run gcloud services enable binaryauthorization.googleapis.com --project "$PROJECT_ID" --quiet >/dev/null 2>&1 \
    || warn "could not enable binaryauthorization.googleapis.com (Cloud Run deploys may be rejected)"
fi
if [[ "$PREFLIGHT_ONLY" == "1" ]]; then
  # Read-only check of Caps API key readiness when --caps-api-project is given and no stored key exists yet.
  if [[ -n "$CAPS_API_PROJECT" && "$CAPS_KEY_SOURCE" != "env" ]]; then
    if CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud secrets describe "$CAPS_KEY_SECRET_NAME" --project "$PROJECT_ID" >/dev/null 2>&1 </dev/null; then
      info "Caps API key secret ${CAPS_KEY_SECRET_NAME} already exists in ${PROJECT_ID} (will be reused)"
    elif CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud secrets versions access latest --secret "$CAPS_BOOTSTRAP_SECRET" --project "$CAPS_API_PROJECT" >/dev/null 2>"$GCLOUD_ERR" </dev/null; then
      info "Caps API bootstrap key (${CAPS_BOOTSTRAP_SECRET} in ${CAPS_API_PROJECT}) is readable; ready to issue ai-control-plane@${PROJECT_ID}"
    else
      # The install stops at exactly this read ("cannot read ... as ..."), so the read-only check reports a blocker,
      # not a warning (live finding: the check said "ready" and the install then stopped at the key step).
      guide_block caps_bootstrap_unreadable "cannot read ${CAPS_BOOTSTRAP_SECRET} in ${CAPS_API_PROJECT} as ${ACCOUNT}: $(tail -n 1 "$GCLOUD_ERR" 2>/dev/null | cut -c1-200)" \
        "project=${PROJECT_ID}" "caps_project=${CAPS_API_PROJECT}" "secret=${CAPS_BOOTSTRAP_SECRET}" "member=$(caller_iam_member "$(caller_effective_account "$ACCOUNT")")"
      preflight_stop "cannot read ${CAPS_BOOTSTRAP_SECRET} in ${CAPS_API_PROJECT} as ${ACCOUNT}: the install could not issue the dashboard's Caps API key
   [한국어 안내] Caps API 프로젝트(${CAPS_API_PROJECT})의 부트스트랩 키 시크릿(${CAPS_BOOTSTRAP_SECRET})을 읽을 수 없어 대시보드용 Caps API 키를 발급할 수 없습니다. 그 프로젝트 소유자에게 아래 권한을 요청하거나, 이미 발급받은 키가 있으면 CAPS_API_KEY 환경 변수로 넘기세요.
     gcloud secrets add-iam-policy-binding ${CAPS_BOOTSTRAP_SECRET} --project ${CAPS_API_PROJECT} --member=\"$(caller_iam_member "$(caller_effective_account "$ACCOUNT")")\" --role=\"roles/secretmanager.secretAccessor\"
     확인: gcloud secrets versions access latest --secret ${CAPS_BOOTSTRAP_SECRET} --project ${CAPS_API_PROJECT} >/dev/null && echo OK"
    fi
  elif [[ -z "$CAPS_API_PROJECT" && "$CAPS_KEY_SOURCE" != "env" ]]; then
    # No --caps-api-project and no CAPS_API_KEY: the install can only reuse a key already stored in this project.
    if (umask 077; gcloud secrets versions access latest --secret "$CAPS_KEY_SECRET_NAME" --project "$PROJECT_ID" 2>/dev/null </dev/null | grep -q '^gcpai_'); then
      info "Caps API key secret ${CAPS_KEY_SECRET_NAME} holds a key (will be reused)"
    else
      guide_block caps_api_key_missing "no Caps API key: ${CAPS_KEY_SECRET_NAME} holds none and neither --caps-api-project nor CAPS_API_KEY was given" \
        "project=${PROJECT_ID}" "secret=${CAPS_KEY_SECRET_NAME}"
      preflight_stop "no Caps API key: ${CAPS_KEY_SECRET_NAME} holds none yet and neither --caps-api-project nor CAPS_API_KEY was given, so the install would stop at the key step
   [한국어 안내] 대시보드가 Caps API 를 호출할 키가 없습니다(Secret Manager ${CAPS_KEY_SECRET_NAME} 에 키 없음). 설치 명령에 Caps API 를 설치한 프로젝트를 알려 주면 설치가 키를 발급해 저장합니다.
     - 조치: 같은 명령에 --caps-api-project <Caps API 를 설치한 프로젝트 ID> 를 붙여 다시 실행 (그 프로젝트의 ${CAPS_BOOTSTRAP_SECRET} 시크릿 읽기 권한 roles/secretmanager.secretAccessor 필요)
     - 또는: 이미 발급받은 키가 있으면 export CAPS_API_KEY=<키> 후 다시 실행
     - Caps API 프로젝트 확인: Caps API 설치 결과 리포트의 '프로젝트' 값"
    fi
  fi
  log "Preflight finished for ${PROJECT_ID} (사전 점검 완료: 아무것도 만들거나 바꾸지 않았습니다)"
  guide_preflight_exit
fi

# ------------------------------------------------------------------------------- 1. APIs & Service Agents
log "1/8 Enabling all required AI, governance and platform APIs"
enable_project_apis "$PROJECT_ID" "$NEED_IAP" "$NEED_SCHED" 0
# A region the read-only check could not confirm is checked against the live list now that Cloud Run is enabled.
[[ "$EXISTING_IN_REGION" == "1" ]] || confirm_region_after_enable "$PROJECT_ID" "$REGION"
if [[ -n "$VPC_NETWORK" ]]; then
  if [[ "$DRY_RUN" == "1" ]]; then
    run gcloud services enable compute.googleapis.com --project "$PROJECT_ID" --quiet
  else
    gcloud services enable compute.googleapis.com --project "$PROJECT_ID" --quiet >/dev/null 2>&1 || true
  fi
fi
SID_APIS=(
  cloudbuild.googleapis.com
  artifactregistry.googleapis.com
  run.googleapis.com
  secretmanager.googleapis.com
  iap.googleapis.com
  aiplatform.googleapis.com
  discoveryengine.googleapis.com
  modelarmor.googleapis.com
  cloudscheduler.googleapis.com
  dlp.googleapis.com
  logging.googleapis.com
  bigquery.googleapis.com
)
ensure_service_identities "$PROJECT_ID" "$PROJECT_NUMBER" "${SID_APIS[@]}"
ensure_cmek "$PROJECT_ID" "$REGION" "$DATASET_LOCATION" "${AUDIT_PROJECT:-$PROJECT_ID}" 0

# Caps API key (Secret Manager: SERVICE_NAME-caps-api-key), in this order: CAPS_API_KEY from the environment (stored as a
# new version), the key the secret already holds (re-run; --rotate-caps-api-key skips it), or a new key issued with the
# Caps bootstrap key of CAPS_API_PROJECT. The key is never printed, never on a command line and never in deploy.env.
log "Caps API key (Secret Manager: ${CAPS_KEY_SECRET_NAME})"
caps_store_key() {  # adds the key file as a new version of the secret (the file path, never the key, is an argument)
  local attempt
  ensure_secret_created "$CAPS_KEY_SECRET_NAME" "$PROJECT_ID" "$REGION" \
    || die "could not create secret ${CAPS_KEY_SECRET_NAME} in ${PROJECT_ID}"
  for attempt in 1 2 3 4; do
    if gcloud secrets versions add "$CAPS_KEY_SECRET_NAME" --project "$PROJECT_ID" --data-file="$CAPS_KEY_FILE" \
        >/dev/null 2>"$GCLOUD_ERR"; then
      info "stored the Caps API key as a new version of ${CAPS_KEY_SECRET_NAME}"
      return 0
    fi
    [[ $attempt -lt 4 ]] && sleep 4
  done
  die "could not add a version to ${CAPS_KEY_SECRET_NAME}: $(tail -n 2 "$GCLOUD_ERR")"
}
caps_check_key() {  # caps_check_key [fresh]: GET /v1/caps/policy with the key: 200, or stop with the reason
  local fresh="${1:-}" code attempt wait_s
  local -a waits=(5 10)
  for attempt in 1 2 3; do
    code="$(caps_api_get /v1/caps/policy auth)"
    if [[ "$fresh" == "fresh" && "$code" == "401" && $attempt -lt 3 ]]; then
      wait_s="${waits[$((attempt - 1))]}"
      warn "Caps API returned HTTP 401 for the newly issued key (attempt ${attempt}/3; waiting ${wait_s}s for multi-instance key cache refresh)..."
      _retry_sleep "$wait_s"
      continue
    fi
    break
  done
  case "$code" in
    200)
      info "Caps API key accepted (GET /v1/caps/policy: HTTP 200)"
      if [[ -z "$CAPS_HEALTH_TIMEZONE" ]]; then
        CAPS_HEALTH_TIMEZONE="$(python3 - "${CAPS_KEY_DIR}/body" <<'PYPTZ'
import json, sys
try:
    doc = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:  # pylint: disable=broad-except
    doc = None
if isinstance(doc, dict):
    pol = doc.get("policy") if isinstance(doc.get("policy"), dict) else doc
    for k in ("workspace_timezone", "timezone", "reset_timezone"):
        v = pol.get(k)
        if isinstance(v, str) and v.strip():
            print(v.strip()[:64])
            break
PYPTZ
)"
      fi ;;
    401|403) guide_block caps_api_key_rejected "GET /v1/caps/policy returned HTTP ${code}" "code=${code}"
      guide_stopped_by_blockers
      die "the Caps API refused the key (GET /v1/caps/policy returned HTTP ${code}): it is invalid, revoked or lacks the scope caps:read. Issue a new one with --rotate-caps-api-key --caps-api-project CAPS_PROJECT, or export CAPS_API_KEY with a key that has the scopes usage:read caps:read caps:write users:write models:read models:write, then re-run." ;;
    *) die "Caps API key check failed: GET ${CAPS_API_BASE_URL}/v1/caps/policy returned HTTP ${code}; fix the Caps API, then re-run." ;;
  esac
}
if [[ "$CAPS_KEY_SOURCE" == "env" ]]; then
  [[ "$ROTATE_CAPS_API_KEY" == "1" ]] && warn "--rotate-caps-api-key ignored: the key from CAPS_API_KEY is stored instead"
  grep -q '^gcpai_' "$CAPS_KEY_FILE" || die "CAPS_API_KEY does not look like a Caps API key (keys start with gcpai_)"
elif [[ "$ROTATE_CAPS_API_KEY" != "1" ]] && gcloud secrets describe "$CAPS_KEY_SECRET_NAME" --project "$PROJECT_ID" >/dev/null 2>&1; then
  if [[ "$DRY_RUN" == "1" ]]; then
    CAPS_KEY_SOURCE="secret"
  elif (umask 077; gcloud secrets versions access latest --secret "$CAPS_KEY_SECRET_NAME" --project "$PROJECT_ID" \
      >"$CAPS_KEY_FILE" 2>/dev/null) && grep -q '^gcpai_' "$CAPS_KEY_FILE"; then
    CAPS_KEY_SOURCE="secret"
  else
    : >"$CAPS_KEY_FILE"
    warn "${CAPS_KEY_SECRET_NAME} holds no usable key (no enabled version, or not a gcpai_ key); issuing a new one"
  fi
fi
if [[ -z "$CAPS_KEY_SOURCE" ]]; then
  if [[ -z "$CAPS_API_PROJECT" ]]; then
    [[ "$ROTATE_CAPS_API_KEY" == "1" ]] && die "--rotate-caps-api-key needs --caps-api-project (the project of the Caps API, whose bootstrap key issues the new key)"
    die "no Caps API key: ${CAPS_KEY_SECRET_NAME} holds none yet. Either pass --caps-api-project CAPS_PROJECT (issues a key with ${CAPS_BOOTSTRAP_SECRET}; your account needs roles/secretmanager.secretAccessor on that secret), or export CAPS_API_KEY with a key issued by your Caps API (scopes usage:read caps:read caps:write users:write models:read models:write), then re-run. [한국어] Caps API 키가 아직 Secret Manager(${CAPS_KEY_SECRET_NAME})에 없습니다. --caps-api-project <Caps API 프로젝트>를 함께 지정해 자동 발급하거나, 발급받은 키를 CAPS_API_KEY 환경변수로 export한 뒤 다시 실행하세요."
  fi
  CAPS_KEY_SOURCE="issued"
fi
CAPS_KEY_NAME="ai-control-plane@${PROJECT_ID}"
CAPS_KEY_SCOPES="usage:read caps:read caps:write users:write models:read models:write"
if [[ "$DRY_RUN" == "1" ]]; then
  case "$CAPS_KEY_SOURCE" in
    env) info "[dry-run] store CAPS_API_KEY from the environment as a new version of ${CAPS_KEY_SECRET_NAME}" ;;
    secret) info "[dry-run] reuse the key stored in ${CAPS_KEY_SECRET_NAME}" ;;
    issued) info "[dry-run] issue the API key ${CAPS_KEY_NAME} (scopes ${CAPS_KEY_SCOPES}) at ${CAPS_API_BASE_URL}/v1/admin/api-keys with ${CAPS_BOOTSTRAP_SECRET} of ${CAPS_API_PROJECT}, and store it in ${CAPS_KEY_SECRET_NAME}" ;;
  esac
else
  case "$CAPS_KEY_SOURCE" in
    env)
      caps_check_key
      caps_store_key ;;
    secret)
      info "reusing the Caps API key stored in ${CAPS_KEY_SECRET_NAME} (--rotate-caps-api-key issues a new one)"
      caps_check_key ;;
    issued)
      info "issuing the Caps API key ${CAPS_KEY_NAME} (scopes ${CAPS_KEY_SCOPES}) with ${CAPS_BOOTSTRAP_SECRET} of ${CAPS_API_PROJECT}"
      CAPS_BOOT_FILE="${CAPS_KEY_DIR}/bootstrap"
      if ! (umask 077; gcloud secrets versions access latest --secret "$CAPS_BOOTSTRAP_SECRET" --project "$CAPS_API_PROJECT" \
          >"$CAPS_BOOT_FILE" 2>"$GCLOUD_ERR") || [[ ! -s "$CAPS_BOOT_FILE" ]]; then
        rm -f "$CAPS_BOOT_FILE"
        die "cannot read ${CAPS_BOOTSTRAP_SECRET} in ${CAPS_API_PROJECT} as ${ACCOUNT}: $(tail -n 1 "$GCLOUD_ERR")
  Grant the deploying account access to that secret once (or export CAPS_API_KEY with a key you already have):
    gcloud secrets add-iam-policy-binding ${CAPS_BOOTSTRAP_SECRET} --project ${CAPS_API_PROJECT} --member=\"${CALLER_MEMBER}\" --role=\"roles/secretmanager.secretAccessor\""
      fi
      # The bootstrap key (and optional Cloud Run IAM ID token for X-Serverless-Authorization) are read from
      # private 0600 files inside Python and sent in request headers; the new key is written to the private key file
      # (mode 0600). None of them is printed or passed as an argument.
      CAPS_ID_TOK_FILE="${CAPS_KEY_DIR}/id.tok"
      if [[ "$CAPS_API_BASE_URL" == https://* ]] && [[ "${ORGPOL_REQUIRE_INVOKER_IAM-0}" == "1" || -f "${CAPS_KEY_DIR}/use_id_token" ]]; then
        _caps_id_token_fetch || true
      fi
      _caps_issue_key() {
        local id_path="${1:-}"
        python3 - "$CAPS_BOOT_FILE" "$CAPS_KEY_FILE" "$CAPS_API_BASE_URL" "$CAPS_KEY_NAME" "$id_path" $CAPS_KEY_SCOPES <<'PYISSUE'
import json, os, re, sys, time, urllib.error, urllib.request
boot_path, out_path, base, name, id_path = sys.argv[1:6]
scopes = sys.argv[6:]
with open(boot_path, encoding="utf-8") as fh:
    boot = fh.read().strip()
id_tok = ""
if id_path and os.path.isfile(id_path):
    with open(id_path, encoding="utf-8") as fh:
        id_tok = fh.read().strip()

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def sanitize_body(raw):
    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        return ""
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            err_obj = parsed.get("error")
            if isinstance(err_obj, dict) and err_obj.get("message"):
                text = str(err_obj.get("message"))
            elif parsed.get("detail"):
                text = str(parsed.get("detail"))
            elif parsed.get("message"):
                text = str(parsed.get("message"))
    except Exception:  # pylint: disable=broad-except
        pass
    text = re.sub(r"gcpai_[A-Za-z0-9_-]+", "[redacted]", text)
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", text)
    text = " ".join(text.split())
    return text[:200]

def is_caps_json_error(raw):
    try:
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
        return isinstance(parsed, dict) and "error" in parsed
    except Exception:  # pylint: disable=broad-except
        return False

def sleep_wait(secs):
    override = os.environ.get("ACP_RETRY_SLEEP")
    delay = float(override) if override is not None and override != "" else float(secs)
    if delay > 0:
        time.sleep(delay)

hdrs = {"Authorization": "Bearer " + boot, "Content-Type": "application/json", "Accept": "application/json"}
if id_tok:
    hdrs["X-Serverless-Authorization"] = "Bearer " + id_tok
req = urllib.request.Request(base + "/v1/admin/api-keys", method="POST",
                             data=json.dumps({"name": name[:120], "scopes": scopes}).encode("utf-8"),
                             headers=hdrs)
waits = (5, 10, 15)
doc = None
for attempt in range(4):
    try:
        with urllib.request.build_opener(NoRedirect).open(req, timeout=30) as resp:
            doc = json.load(resp)
        break
    except urllib.error.HTTPError as err:
        raw_err = b""
        try:
            raw_err = err.read(512)
        except Exception:  # pylint: disable=broad-except
            pass
        detail = sanitize_body(raw_err)
        if err.code in (401, 403) and not id_tok and base.startswith("https://") and not is_caps_json_error(raw_err):
            sys.exit(42)
        if err.code in (502, 503, 504) and attempt < 3:
            print("    warning: POST /v1/admin/api-keys returned HTTP %d (attempt %d/4); retrying in %ds..."
                  % (err.code, attempt + 1, waits[attempt]), file=sys.stderr)
            sleep_wait(waits[attempt])
            continue
        if err.code in (401, 403):
            extra = (": " + detail) if detail else ""
            sys.exit("POST /v1/admin/api-keys returned HTTP %d (the bootstrap key needs the admin scope%s)%s"
                     % (err.code, ", and the caller needs roles/run.invoker if Cloud Run invoker IAM is enforced"
                        if id_tok else "", extra))
        extra = (": " + detail) if detail else ""
        sys.exit("POST /v1/admin/api-keys returned HTTP %d%s" % (err.code, extra))
    except Exception as err:  # pylint: disable=broad-except
        if attempt < 3:
            print("    warning: POST /v1/admin/api-keys failed (%s, attempt %d/4); retrying in %ds..."
                  % (type(err).__name__, attempt + 1, waits[attempt]), file=sys.stderr)
            sleep_wait(waits[attempt])
            continue
        sys.exit("POST /v1/admin/api-keys failed (%s)" % type(err).__name__)
key = doc.get("key") if isinstance(doc, dict) else None
if not isinstance(key, str) or not key.startswith("gcpai_"):
    sys.exit("POST /v1/admin/api-keys returned no gcpai_ key")
fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write(key)
PYISSUE
      }
      _issue_id_arg=""
      if [[ "$CAPS_API_BASE_URL" == https://* && -s "$CAPS_ID_TOK_FILE" ]] \
          && [[ "${ORGPOL_REQUIRE_INVOKER_IAM-0}" == "1" || -f "${CAPS_KEY_DIR}/use_id_token" ]]; then
        _issue_id_arg="$CAPS_ID_TOK_FILE"
      fi
      _issue_rc=0
      _caps_issue_key "$_issue_id_arg" || _issue_rc=$?
      if [[ "$_issue_rc" == "42" ]]; then
        if _caps_id_token_fetch 1; then
          _issue_rc=0
          _caps_issue_key "$CAPS_ID_TOK_FILE" || _issue_rc=$?
          if [[ "$_issue_rc" == "0" ]]; then
            (umask 077; : >"${CAPS_KEY_DIR}/use_id_token") 2>/dev/null || true
          fi
        fi
      fi
      if [[ "$_issue_rc" != "0" ]]; then
        rm -f "$CAPS_BOOT_FILE"
        die "could not issue a Caps API key at ${CAPS_API_BASE_URL} (see the reason above)"
      fi
      rm -f "$CAPS_BOOT_FILE"
      # Stored first, so a later failure never leaves an issued key behind that the next run cannot reuse.
      caps_store_key
      caps_check_key fresh ;;
  esac
fi

# Note: caps_protect_runtime runs after maybe_upgrade_hub_caps_api (step 4) so an older same-project Caps API
# is upgraded to v1.9.0+ before registering SA_EMAIL, and the key file is kept until after that call completes.

# ------------------------------------------------------------------------------- 2. settings bucket
log "2/8 Settings bucket gs://${SETTINGS_BUCKET}"
if ! gcloud storage buckets describe "gs://${SETTINGS_BUCKET}" --project "$PROJECT_ID" >/dev/null 2>&1; then
  if [[ "$DRY_RUN" == "1" ]]; then
    run gcloud storage buckets create "gs://${SETTINGS_BUCKET}" --project "$PROJECT_ID" --location "$REGION" \
      --uniform-bucket-level-access --public-access-prevention ${CMEK_BUCKET_FLAGS[@]+"${CMEK_BUCKET_FLAGS[@]}"}
    run gcloud storage buckets update "gs://${SETTINGS_BUCKET}" --versioning
    info "[dry-run] set 50-version noncurrent lifecycle rule on gs://${SETTINGS_BUCKET}"
  else
    _sb_ok=0
    for _sb_try in 1 2 3 4 5; do
      if gcloud storage buckets create "gs://${SETTINGS_BUCKET}" --project "$PROJECT_ID" --location "$REGION" \
          --uniform-bucket-level-access --public-access-prevention ${CMEK_BUCKET_FLAGS[@]+"${CMEK_BUCKET_FLAGS[@]}"} 2>"$GCLOUD_ERR"; then
        _sb_ok=1
        break
      fi
      if grep -Eiq 'not available|already exists|409|CONFLICT' "$GCLOUD_ERR"; then
        die "settings bucket name gs://${SETTINGS_BUCKET} is already taken globally in Cloud Storage: $(tail -n 2 "$GCLOUD_ERR")
  Set a unique SETTINGS_BUCKET (for example SETTINGS_BUCKET=\"${PROJECT_ID}-acp-settings-2\") in deploy.${PROJECT_ID}.env or deploy.env and re-run."
      fi
      if [[ -n "${REGION_KMS_KEY-}" && $_sb_try -lt 5 ]] && is_kms_propagation_error "$GCLOUD_ERR"; then
        warn "Cloud Storage KMS IAM grant still propagating for gs://${SETTINGS_BUCKET} (attempt ${_sb_try}/5); retrying..."
        _retry_sleep "$((_sb_try * 10))"
        continue
      fi
      break
    done
    [[ "$_sb_ok" == "1" ]] || die "could not create settings bucket gs://${SETTINGS_BUCKET}: $(tail -n 3 "$GCLOUD_ERR")"
    run gcloud storage buckets update "gs://${SETTINGS_BUCKET}" --versioning
    _sb_lc="$(mktemp)"
    printf '%s' '{"rule":[{"action":{"type":"Delete"},"condition":{"numNewerVersions":50,"isLive":false}}]}' >"$_sb_lc"
    run gcloud storage buckets update "gs://${SETTINGS_BUCKET}" --lifecycle-file="$_sb_lc" >/dev/null 2>&1 \
      || warn "could not set 50-version noncurrent lifecycle rule on gs://${SETTINGS_BUCKET}"
    rm -f "$_sb_lc"
  fi
fi

# ------------------------------------------------------------------------------- 3. identity & IAM
log "3/8 Service accounts and IAM (${SA_EMAIL})"
ensure_sa() {  # ensure_sa ACCOUNT_ID EMAIL DISPLAY_NAME DESCRIPTION
  if ! gcloud iam service-accounts describe "$2" --project "$PROJECT_ID" >/dev/null 2>&1; then
    run gcloud iam service-accounts create "$1" --project "$PROJECT_ID" \
      --display-name "$3" --description "$4"
  fi
}
ensure_sa "$SERVICE_ACCOUNT_ID" "$SA_EMAIL" "AI Control Plane runtime" \
  "Least-privilege identity of the ${SERVICE_NAME} Cloud Run service"
if [[ "$ACCESS_MODE" == "google" ]]; then
  ensure_sa "$BRIDGE_SA_ID" "$BRIDGE_SA" "AI Control Plane sign-in bridge" \
    "Identity of the ${BRIDGE_NAME} sign-in bridge"
fi
ensure_build_sa() {
  ensure_sa "$BUILD_SA_ID" "$BUILD_SA" "AI Control Plane image builder" \
    "Least-privilege Cloud Build identity for ${SERVICE_NAME}"
}
if [[ -z "$IMAGE" ]]; then
  ensure_build_sa
fi

gcloud projects get-iam-policy "$PROJECT_ID" --format=json >"$IAM_CACHE" 2>/dev/null || echo "{}" >"$IAM_CACHE"
has_project_role() {  # has_project_role MEMBER ROLE
  python3 - "$IAM_CACHE" "$1" "$2" <<'PYIAM'
import json, sys
policy = json.load(open(sys.argv[1]))
want_member, want_role = sys.argv[2].lower(), sys.argv[3]
for b in policy.get("bindings") or []:
    if b.get("role") == want_role and not b.get("condition"):
        if any(m.lower() == want_member for m in (b.get("members") or [])):
            sys.exit(0)
sys.exit(1)
PYIAM
}
grant_member() {  # grant_member PROJECT MEMBER ROLE
  if [[ "$1" == "$PROJECT_ID" ]] && has_project_role "$2" "$3"; then
    info "already granted $3 to $2"
    return 0
  fi
  run retry gcloud projects add-iam-policy-binding "$1" --member "$2" --role "$3" \
    --condition=None --quiet >/dev/null
  [[ "$DRY_RUN" == "1" ]] || info "granted $3 to $2 on $1"
}
grant_optional_role() {  # grant_optional_role PROJECT MEMBER ROLE
  if [[ "$1" == "$PROJECT_ID" ]] && has_project_role "$2" "$3"; then
    return 0
  fi
  if [[ "$DRY_RUN" == "1" ]]; then
    info "[dry-run] optional role $3 -> $2"
    return 0
  fi
  _bind_project_role_retry "$1" "$2" "$3" \
    && info "granted $3 to $2 on $1" || true
}

# Complete runtime permissions for all 13 modules (including privateLogViewer for Data Access logs and
# logging.configWriter + bigquery.user for one-click Telemetry sink creation in the UI).
RUNTIME_ROLES=(
  roles/bigquery.dataViewer
  roles/bigquery.jobUser
  roles/bigquery.user
  roles/aiplatform.user
  roles/discoveryengine.viewer
  roles/monitoring.viewer
  roles/logging.viewer
  roles/logging.privateLogViewer
  roles/logging.logWriter
  roles/logging.configWriter
  roles/iam.securityReviewer
  roles/serviceusage.serviceUsageConsumer
)
OPTIONAL_RUNTIME_ROLES=(
  roles/modelarmor.viewer
  roles/cloudtrace.user
  roles/networkservices.viewer
  roles/networksecurity.viewer
)
# Project IAM Admin (opt-in, GRANT_PROJECT_IAM_ADMIN=true): the dashboard uses it only (1) to release the marker roles
# the retired local enforcement engine left on users (maintenance tick) and for the legacy "restore AI access" action,
# and (2) for "Apply" in Antigravity > Caps API onboarding, which grants the Caps API service accounts their roles;
# without it that page shows the gcloud commands for a project administrator instead. Caps and their enforcement run
# in the Caps API. roles/iam.roleAdmin is no longer granted: marker roles are not created any more.
GOVERNANCE_ROLES=(roles/resourcemanager.projectIamAdmin)
# A custom role that cannot be created or bound is reported with its cause and the feature that stays off; the broader
# predefined editor role is never granted in its place. A binding an earlier install made that way is kept and named.
report_kept_fallback_role() {  # report_kept_fallback_role ROLE
  has_project_role "serviceAccount:${SA_EMAIL}" "$1" \
    && info "NOTE: ${SA_EMAIL} still has $1 from an earlier install's fallback (kept). Once the custom role is bound, remove it with: gcloud projects remove-iam-policy-binding ${PROJECT_ID} --member=serviceAccount:${SA_EMAIL} --role=$1" || true
}
# roles/iap.admin for the dashboard's service account on the IAP resource of ONE Cloud Run service, not on the project:
# the dashboard only reads and updates who may pass IAP on that service (Settings > Access control).
grant_iap_admin_on_service() {  # grant_iap_admin_on_service SERVICE
  local svc="$1" member="serviceAccount:${SA_EMAIL}"
  if [[ "$DRY_RUN" == "1" ]]; then
    info "[dry-run] roles/iap.admin -> ${member} on the IAP resource of Cloud Run service ${svc} only"
  elif gcloud iap web add-iam-policy-binding --resource-type=cloud-run --service="$svc" --region="$REGION" \
      --project="$PROJECT_ID" --member="$member" --role=roles/iap.admin --quiet >/dev/null 2>&1; then
    info "granted roles/iap.admin to ${member} on the IAP resource of ${svc} only"
  else
    warn "could not grant roles/iap.admin on the IAP resource of ${svc}: managing Google sign-in (IAP) access in Settings > Access control stays unavailable (sign-in itself works). Grant it with: gcloud iap web add-iam-policy-binding --resource-type=cloud-run --service=${svc} --region=${REGION} --project=${PROJECT_ID} --member=${member} --role=roles/iap.admin"
  fi
  if has_project_role "$member" roles/iap.admin; then
    info "NOTE: ${SA_EMAIL} still has the project-wide roles/iap.admin from an earlier install (kept; the service-level binding replaces it). Remove it with: gcloud projects remove-iam-policy-binding ${PROJECT_ID} --member=${member} --role=roles/iap.admin"
  fi
}
for role in "${RUNTIME_ROLES[@]}"; do grant_member "$PROJECT_ID" "serviceAccount:${SA_EMAIL}" "$role"; done
for role in "${OPTIONAL_RUNTIME_ROLES[@]}"; do grant_optional_role "$PROJECT_ID" "serviceAccount:${SA_EMAIL}" "$role"; done
# Google Cloud's predefined roles/discoveryengine.viewer omits userStores.listUserLicenses; grant a read-only custom role (or fallback).
LICENSE_READER_ROLE_ID="CustomAiControlPlaneLicenseReader"
LICENSE_READER_ROLE="projects/${PROJECT_ID}/roles/${LICENSE_READER_ROLE_ID}"
LICENSE_READER_PERMS="discoveryengine.licenseConfigs.get,discoveryengine.licenseConfigs.list,discoveryengine.userStores.get,discoveryengine.userStores.listUserLicenses"
if [[ "$DRY_RUN" == "1" ]]; then
  info "[dry-run] custom role ${LICENSE_READER_ROLE} (${LICENSE_READER_PERMS}) -> ${SA_EMAIL}"
else
  gcloud iam roles undelete "$LICENSE_READER_ROLE_ID" --project "$PROJECT_ID" --quiet >/dev/null 2>&1 || true
  _lr_deleted=""
  if _lr_deleted="$(gcloud iam roles describe "$LICENSE_READER_ROLE_ID" --project "$PROJECT_ID" --format='value(deleted)' 2>/dev/null)"; then
    if [[ "$(printf '%s' "$_lr_deleted" | tr '[:upper:]' '[:lower:]')" == "true" ]]; then
      warn "custom role ${LICENSE_READER_ROLE} was deleted and could not be restored (30-day deletion window; needs iam.roles.undelete): Gemini Enterprise license seats stay hidden until it is restored (gcloud iam roles undelete ${LICENSE_READER_ROLE_ID} --project ${PROJECT_ID}) and this installer runs again. roles/discoveryengine.editor is not granted in its place"
      report_kept_fallback_role "roles/discoveryengine.editor"
    else
      gcloud iam roles update "$LICENSE_READER_ROLE_ID" --project "$PROJECT_ID" --permissions "$LICENSE_READER_PERMS" --quiet >/dev/null 2>&1 || true
      _bind_project_role_retry "$PROJECT_ID" "serviceAccount:${SA_EMAIL}" "$LICENSE_READER_ROLE" \
        && info "granted ${LICENSE_READER_ROLE} to serviceAccount:${SA_EMAIL} on ${PROJECT_ID}" \
        || warn "could not grant ${LICENSE_READER_ROLE} to ${SA_EMAIL}; Gemini Enterprise license seats may stay hidden"
    fi
  elif gcloud iam roles create "$LICENSE_READER_ROLE_ID" --project "$PROJECT_ID" \
      --title "AI Control Plane License Reader" \
      --description "Read-only Gemini Enterprise license config and user seat reader" \
      --permissions "$LICENSE_READER_PERMS" --stage GA --quiet >/dev/null 2>&1; then
    _bind_project_role_retry "$PROJECT_ID" "serviceAccount:${SA_EMAIL}" "$LICENSE_READER_ROLE" \
      && info "granted ${LICENSE_READER_ROLE} to serviceAccount:${SA_EMAIL} on ${PROJECT_ID}" \
      || warn "could not grant ${LICENSE_READER_ROLE} to ${SA_EMAIL}; Gemini Enterprise license seats may stay hidden"
  else
    warn "custom role ${LICENSE_READER_ROLE} could not be created (the installing account needs iam.roles.create, e.g. roles/iam.roleAdmin, or an organization policy blocks custom roles): Gemini Enterprise license seats stay hidden until a project administrator creates it (gcloud iam roles create ${LICENSE_READER_ROLE_ID} --project ${PROJECT_ID} --permissions ${LICENSE_READER_PERMS}) and this installer runs again. roles/discoveryengine.editor is not granted in its place"
    report_kept_fallback_role "roles/discoveryengine.editor"
  fi
fi
if [[ "$GRANT_PROJECT_IAM_ADMIN" == "true" && "$ENABLE_GOVERNANCE_ACTIONS" == "true" ]]; then
  for role in "${GOVERNANCE_ROLES[@]}"; do grant_member "$PROJECT_ID" "serviceAccount:${SA_EMAIL}" "$role"; done
elif has_project_role "serviceAccount:${SA_EMAIL}" "${GOVERNANCE_ROLES[0]}"; then
  info "NOTE: ${SA_EMAIL} has ${GOVERNANCE_ROLES[0]} from an earlier install (kept, so nothing that worked stops working). New installs no longer grant it. It is needed only for the legacy marker-role clean-up and for 'Apply' in Caps API onboarding; if you use neither, remove it with: gcloud projects remove-iam-policy-binding ${PROJECT_ID} --member=serviceAccount:${SA_EMAIL} --role=${GOVERNANCE_ROLES[0]}"
else
  info "${GOVERNANCE_ROLES[0]} is not granted to ${SA_EMAIL} (default). 'Apply' in Antigravity > Caps API onboarding shows the gcloud commands instead; to let the dashboard apply them itself, re-run with GRANT_PROJECT_IAM_ADMIN=true"
fi
if [[ "$ENABLE_GOVERNANCE_ACTIONS" == "true" ]]; then
  # Gemini Enterprise > Feature management: change the feature switches of Gemini Enterprise apps (least privilege).
  grant_ge_feature_manager "$PROJECT_ID" "$SA_EMAIL"
  # Least-privilege custom role for managing Agent Gateway resources, IAP authorization extensions and policies.
  GATEWAY_MANAGER_ROLE_ID="CustomAiControlPlaneGatewayManager"
  GATEWAY_MANAGER_ROLE="projects/${PROJECT_ID}/roles/${GATEWAY_MANAGER_ROLE_ID}"
  GATEWAY_MANAGER_PERMS="networkservices.agentGateways.create,networkservices.agentGateways.update,networkservices.agentGateways.delete,networkservices.agentGateways.get,networkservices.agentGateways.list,networkservices.agentGateways.use,networkservices.authzExtensions.create,networkservices.authzExtensions.update,networkservices.authzExtensions.delete,networkservices.authzExtensions.get,networkservices.authzExtensions.list,networkservices.authzExtensions.use,networkservices.operations.get,networksecurity.authzPolicies.create,networksecurity.authzPolicies.delete,networksecurity.authzPolicies.get,networksecurity.authzPolicies.list,networksecurity.operations.get"
  if [[ "$DRY_RUN" == "1" ]]; then
    info "[dry-run] custom role ${GATEWAY_MANAGER_ROLE} -> ${SA_EMAIL}"
  else
    gcloud iam roles undelete "$GATEWAY_MANAGER_ROLE_ID" --project "$PROJECT_ID" --quiet >/dev/null 2>&1 || true
    _gw_deleted=""
    if _gw_deleted="$(gcloud iam roles describe "$GATEWAY_MANAGER_ROLE_ID" --project "$PROJECT_ID" --format='value(deleted)' 2>/dev/null)"; then
      if [[ "$(printf '%s' "$_gw_deleted" | tr '[:upper:]' '[:lower:]')" == "true" ]]; then
        warn "custom role ${GATEWAY_MANAGER_ROLE} was deleted and could not be restored (30-day deletion window; needs iam.roles.undelete): creating, changing and deleting Agent Gateways from the dashboard stays unavailable (read-only) until it is restored (gcloud iam roles undelete ${GATEWAY_MANAGER_ROLE_ID} --project ${PROJECT_ID}) and this installer runs again. roles/networkservices.editor and roles/networksecurity.editor are not granted in its place"
        report_kept_fallback_role "roles/networkservices.editor"
        report_kept_fallback_role "roles/networksecurity.editor"
      else
        gcloud iam roles update "$GATEWAY_MANAGER_ROLE_ID" --project "$PROJECT_ID" --permissions "$GATEWAY_MANAGER_PERMS" --quiet >/dev/null 2>&1 || true
        _bind_project_role_retry "$PROJECT_ID" "serviceAccount:${SA_EMAIL}" "$GATEWAY_MANAGER_ROLE" \
          && info "granted ${GATEWAY_MANAGER_ROLE} to serviceAccount:${SA_EMAIL} on ${PROJECT_ID}" \
          || warn "could not grant ${GATEWAY_MANAGER_ROLE} to ${SA_EMAIL}; Agent Gateway management may be read-only"
      fi
    elif gcloud iam roles create "$GATEWAY_MANAGER_ROLE_ID" --project "$PROJECT_ID" \
        --title "AI Control Plane Agent Gateway Manager" \
        --description "Manage Agent Gateway resources, authorization extensions and policies" \
        --permissions "$GATEWAY_MANAGER_PERMS" --stage GA --quiet >/dev/null 2>&1; then
      _bind_project_role_retry "$PROJECT_ID" "serviceAccount:${SA_EMAIL}" "$GATEWAY_MANAGER_ROLE" \
        && info "granted ${GATEWAY_MANAGER_ROLE} to serviceAccount:${SA_EMAIL} on ${PROJECT_ID}" \
        || warn "could not grant ${GATEWAY_MANAGER_ROLE} to ${SA_EMAIL}; Agent Gateway management may be read-only"
    else
      warn "custom role ${GATEWAY_MANAGER_ROLE} could not be created (the installing account needs iam.roles.create, e.g. roles/iam.roleAdmin, or an organization policy blocks custom roles): creating, changing and deleting Agent Gateways from the dashboard stays unavailable (read-only) until a project administrator creates it (gcloud iam roles create ${GATEWAY_MANAGER_ROLE_ID} --project ${PROJECT_ID} --permissions ${GATEWAY_MANAGER_PERMS}) and this installer runs again. roles/networkservices.editor and roles/networksecurity.editor are not granted in its place"
      report_kept_fallback_role "roles/networkservices.editor"
      report_kept_fallback_role "roles/networksecurity.editor"
    fi
  fi
else
  info "governance write roles skipped (ENABLE_GOVERNANCE_ACTIONS=false): dashboards and simulations only"
fi
# Ensure Cloud Run service agent binding exists on brand-new projects.
grant_optional_role "$PROJECT_ID" "serviceAccount:${RUN_SERVICE_AGENT}" "roles/run.serviceAgent"
run retry gcloud storage buckets add-iam-policy-binding "gs://${SETTINGS_BUCKET}" \
  --member "serviceAccount:${SA_EMAIL}" --role roles/storage.objectAdmin >/dev/null

# Grant roles/run.invoker on the Caps API Cloud Run service to the ACP runtime service account so runtime calls
# succeed under run.managed.requireInvokerIam + Domain Restricted Sharing (via X-Serverless-Authorization).
grant_caps_api_invoker() {
  local caps_region="${CAPS_API_REGION:-}" manual_cmd="" err="" attempt rc=0
  if [[ -z "$caps_region" && "$CAPS_API_BASE_URL" =~ \.([a-z]+-[a-z]+[0-9]+)\.run\.app ]]; then
    caps_region="${BASH_REMATCH[1]}"
  fi
  if [[ -z "$CAPS_API_PROJECT" ]]; then
    [[ -n "$caps_region" ]] || caps_region="$REGION"
    if [[ "$ORGPOL_REQUIRE_INVOKER_IAM" == "1" || -f "${CAPS_KEY_DIR}/use_id_token" ]]; then
      warn "CAPS_API_PROJECT is not set; if the Caps API enforces Cloud Run invoker IAM, grant roles/run.invoker to serviceAccount:${SA_EMAIL} manually:"
      warn "  gcloud run services add-iam-policy-binding ${CAPS_API_SERVICE} --project <CAPS_PROJECT_ID> --region ${caps_region} --member=\"serviceAccount:${SA_EMAIL}\" --role=\"roles/run.invoker\""
    fi
    return 0
  fi
  if [[ -z "$caps_region" ]]; then
    caps_region="$(gcloud run services list --project "$CAPS_API_PROJECT" --filter="metadata.name=${CAPS_API_SERVICE}" \
      --format='value(region)' --limit=1 2>/dev/null | head -n 1 | tr -d '[:space:]' || true)"
  fi
  [[ -n "$caps_region" ]] || caps_region="$REGION"
  manual_cmd="gcloud run services add-iam-policy-binding ${CAPS_API_SERVICE} --project ${CAPS_API_PROJECT} --region ${caps_region} --member=\"serviceAccount:${SA_EMAIL}\" --role=\"roles/run.invoker\""
  if [[ "$DRY_RUN" == "1" ]]; then
    info "[dry-run] grant roles/run.invoker to serviceAccount:${SA_EMAIL} on Caps API ${CAPS_API_SERVICE} (${CAPS_API_PROJECT}/${caps_region})"
    return 0
  fi
  err="$(mktemp)"
  for attempt in 1 2 3; do
    if gcloud run services add-iam-policy-binding "$CAPS_API_SERVICE" --project "$CAPS_API_PROJECT" \
        --region "$caps_region" --member "serviceAccount:${SA_EMAIL}" --role roles/run.invoker \
        --condition=None --quiet >/dev/null 2>"$err"; then
      rm -f "$err"
      info "granted roles/run.invoker to serviceAccount:${SA_EMAIL} on Caps API ${CAPS_API_SERVICE} (${CAPS_API_PROJECT}/${caps_region})"
      return 0
    fi
    rc=$?
    if [[ $attempt -lt 3 ]] && { is_service_disabled_error "$err" \
        || { grep -Eiq 'does not exist|NOT_FOUND|ABORTED|CONFLICT|UNAVAILABLE|409|429' "$err" \
             && ! grep -Eiq 'PERMISSION_DENIED|does not have permission|403|service .* could not be found' "$err"; }; }; then
      _retry_sleep 4
      continue
    fi
    break
  done
  warn "could not grant roles/run.invoker to serviceAccount:${SA_EMAIL} on Caps API ${CAPS_API_SERVICE} (${CAPS_API_PROJECT}/${caps_region}): $(tail -n 2 "$err" 2>/dev/null | tr '\n' ' '). If Cloud Run invoker IAM is enforced, ask a ${CAPS_API_PROJECT} administrator to run:
  ${manual_cmd}"
  rm -f "$err"
  return 0
}
grant_caps_api_invoker

# Auto-discover BigQuery Billing Export table when BILLING_TABLE is not configured.
BILLING_SCAN_PROJECT="${BILLING_PROJECT_ID:-$PROJECT_ID}"
if [[ -z "$BILLING_TABLE" ]]; then
  DETECTED_BILL="$(auto_detect_billing_export "$BILLING_SCAN_PROJECT")"
  if [[ -n "$DETECTED_BILL" ]]; then
    BILLING_DATASET="${DETECTED_BILL%%|*}"
    BILLING_TABLE="${DETECTED_BILL#*|}"
    [[ -n "$BILLING_PROJECT_ID" ]] || BILLING_PROJECT_ID="$BILLING_SCAN_PROJECT"
    info "auto-detected BigQuery billing export: ${BILLING_SCAN_PROJECT}.${BILLING_DATASET}.${BILLING_TABLE}"
  elif [[ ",$DISABLED_MODULES," != *",finops,"* ]]; then
    info "no BigQuery billing export table found yet in ${BILLING_SCAN_PROJECT} (connect later in Settings > Workspace if needed)"
  fi
fi

# Billing export in another project: read access on that dataset only (no project-level role there).
if [[ -n "$BILLING_PROJECT_ID" && "$BILLING_PROJECT_ID" != "$PROJECT_ID" ]]; then
  if [[ -z "$BILLING_DATASET" ]]; then
    warn "BILLING_PROJECT_ID is set without BILLING_DATASET: skipping cross-project billing ACL (deployment continues normally)"
  elif [[ "$DRY_RUN" == "1" ]]; then
    info "[dry-run] grant BigQuery Data Viewer on ${BILLING_PROJECT_ID}:${BILLING_DATASET} (this dataset only)"
  elif grant_dataset_role "$BILLING_PROJECT_ID" "$BILLING_DATASET" READER "$SA_EMAIL"; then
    info "granted BigQuery Data Viewer on ${BILLING_PROJECT_ID}:${BILLING_DATASET} (this dataset only)"
    gcloud projects remove-iam-policy-binding "$BILLING_PROJECT_ID" --member "serviceAccount:${SA_EMAIL}" \
      --role roles/bigquery.dataViewer --condition=None --quiet >/dev/null 2>&1 || true
  else
    warn "no caller access on external billing dataset ${BILLING_PROJECT_ID}:${BILLING_DATASET} (continuing deployment normally; FinOps can be connected later by granting BigQuery Data Viewer on that dataset to ${SA_EMAIL})"
  fi
fi

# Linked secondary projects (--link-projects / SCAN_PROJECTS): grant read-only multi-project scanning IAM.
NORMALIZED_SCAN_PROJECTS=""
CLEAN_LINKED=()
if [[ -n "$SCAN_PROJECTS" ]]; then
  LINKED_READ_ROLES=(
    roles/bigquery.dataViewer
    roles/logging.viewer
    roles/logging.privateLogViewer
    roles/monitoring.viewer
    roles/aiplatform.viewer
    roles/discoveryengine.viewer
    roles/iam.securityReviewer
    roles/modelarmor.viewer
    roles/networkservices.viewer
    roles/networksecurity.viewer
    roles/cloudtrace.user   # agent detail page: traces of Agent Engine deployments in the linked project
  )
  # Telemetry routes of a linked project's logs are Log Router sinks in that project (cost-controlled from the hub).
  [[ "${ENABLE_LINKED_TELEMETRY_ROUTING:-true}" == "true" ]] && LINKED_READ_ROLES+=(roles/logging.configWriter)
  IFS=',' read -r -a raw_linked <<<"$SCAN_PROJECTS"
  for raw_lp in ${raw_linked[@]+"${raw_linked[@]}"}; do
    lp="$(normalize_project_id "$raw_lp")"
    [[ -z "$lp" || "$lp" == "$PROJECT_ID" ]] && continue
    [[ " ${CLEAN_LINKED[*]-} " == *" ${lp} "* ]] && continue
    validate_project_id "$lp" "--link-projects"
    CLEAN_LINKED+=("$lp")
    if [[ "$DRY_RUN" == "1" ]]; then
      info "[dry-run] grant multi-project read roles on ${lp} -> ${SA_EMAIL}"
    else
      lp_ok=0
      for lrole in "${LINKED_READ_ROLES[@]}"; do
        if gcloud projects add-iam-policy-binding "$lp" --member "serviceAccount:${SA_EMAIL}" \
            --role "$lrole" --condition=None --quiet >/dev/null 2>&1; then
          lp_ok=$((lp_ok + 1))
        fi
      done
      if [[ $lp_ok -gt 0 ]]; then
        info "linked project ${lp}: granted ${lp_ok} read-only scanning role(s) to ${SA_EMAIL}"
      else
        warn "could not grant IAM roles on linked project ${lp} with ${ACCOUNT} (grant read roles to ${SA_EMAIL} if needed)"
      fi
    fi
    # Gemini Enterprise seats of the linked project: the same read-only custom role as in the hub, because
    # roles/discoveryengine.viewer cannot list license configs or user licenses (best effort, honors DRY_RUN).
    grant_license_reader "$lp" "$SA_EMAIL" "$LICENSE_READER_ROLE_ID" "$LICENSE_READER_PERMS"
    # Gemini Enterprise > Feature management changes the apps of linked projects too (governance actions only).
    if [[ "$ENABLE_GOVERNANCE_ACTIONS" == "true" ]]; then
      grant_ge_feature_manager "$lp" "$SA_EMAIL"
    fi
  done
  if [[ ${#CLEAN_LINKED[@]} -gt 0 ]]; then
    NORMALIZED_SCAN_PROJECTS="$(IFS=','; echo "${CLEAN_LINKED[*]}")"
  fi
fi

# ------------------------------------------------------------------------------- 4. image
# write_build_config FILE SOURCE: the Cloud Build config of the image. With SOURCE git the build first fetches
# BUILD_GIT_SHA from BUILD_GIT_URL (git_build_source vetted both: an https URL without credentials and a 40-hex commit),
# so nothing is uploaded; with SOURCE upload Cloud Build unpacks the archive staged in the settings bucket.
write_build_config() {
  local dir=""
  {
    echo "steps:"
    if [[ "$2" == "git" ]]; then
      dir="  dir: 'src'"
      echo "- name: 'gcr.io/cloud-builders/git'"
      echo "  args: ['init', '-q', 'src']"
      echo "- name: 'gcr.io/cloud-builders/git'"
      echo "$dir"
      echo "  args: ['remote', 'add', 'origin', '${BUILD_GIT_URL}']"
      echo "- name: 'gcr.io/cloud-builders/git'"
      echo "$dir"
      echo "  args: ['fetch', '-q', '--depth', '1', 'origin', '${BUILD_GIT_SHA}']"
      echo "- name: 'gcr.io/cloud-builders/git'"
      echo "$dir"
      echo "  args: ['checkout', '-q', 'FETCH_HEAD']"
    fi
    echo "- name: 'gcr.io/cloud-builders/docker'"
    if [[ -n "$dir" ]]; then echo "$dir"; fi
    echo "  args: ['build', '-t', '${IMAGE}', '.']"
    echo "images:"
    echo "- '${IMAGE}'"
    echo "serviceAccount: 'projects/${PROJECT_ID}/serviceAccounts/${BUILD_SA}'"
    echo "options:"
    echo "  logging: CLOUD_LOGGING_ONLY"
  } >"$1"
}

BUILD_UPLOADED=0
BUILD_BUCKET_GRANTED=0
CAPS_BUILD_STAGED=0
BUILD_CLEANUP_REGISTERED=0
CB_DIR=""
CAPS_BUILD_TMP=""

cleanup_build_staging() {
  if [[ "${BUILD_UPLOADED-0}" == "1" && -n "${BUILD_BUCKET-}" && -n "${PROJECT_ID-}" ]]; then
    gcloud storage rm --recursive "gs://${BUILD_BUCKET}/_build/**" --project "$PROJECT_ID" >/dev/null 2>&1 || true
    BUILD_UPLOADED=0
  fi
  if [[ "${CAPS_BUILD_STAGED-0}" == "1" && -n "${BUILD_BUCKET-}" && -n "${PROJECT_ID-}" ]]; then
    gcloud storage rm --recursive "gs://${BUILD_BUCKET}/_build/caps-source" --project "$PROJECT_ID" >/dev/null 2>&1 || true
    CAPS_BUILD_STAGED=0
  fi
  if [[ "${BUILD_BUCKET_GRANTED-0}" == "1" && -n "${BUILD_BUCKET-}" && -n "${BUILD_SA-}" ]]; then
    gcloud storage buckets remove-iam-policy-binding "gs://${BUILD_BUCKET}" \
      --member "serviceAccount:${BUILD_SA}" --role roles/storage.objectViewer >/dev/null 2>&1 || true
    BUILD_BUCKET_GRANTED=0
  fi
}

# Ensures a dedicated staging bucket for Cloud Build source uploads, isolated from production SETTINGS_BUCKET.
# Configured with UBLA, PAP, optional CMEK, 7-day delete lifecycle, and roles/storage.objectViewer for BUILD_SA.
ensure_build_bucket() {
  if ! gcloud storage buckets describe "gs://${BUILD_BUCKET}" --project "$PROJECT_ID" >/dev/null 2>&1; then
    if [[ "$DRY_RUN" == "1" ]]; then
      run gcloud storage buckets create "gs://${BUILD_BUCKET}" --project "$PROJECT_ID" --location "$REGION" \
        --uniform-bucket-level-access --public-access-prevention ${CMEK_BUCKET_FLAGS[@]+"${CMEK_BUCKET_FLAGS[@]}"} --quiet
      info "[dry-run] set 7-day delete lifecycle rule on gs://${BUILD_BUCKET}"
    else
      local bb_try bb_ok=0 bb_lc=""
      for bb_try in 1 2 3 4 5; do
        if gcloud storage buckets create "gs://${BUILD_BUCKET}" --project "$PROJECT_ID" --location "$REGION" \
            --uniform-bucket-level-access --public-access-prevention ${CMEK_BUCKET_FLAGS[@]+"${CMEK_BUCKET_FLAGS[@]}"} --quiet 2>"$GCLOUD_ERR"; then
          bb_ok=1
          break
        fi
        if grep -Eiq 'already exists|already own|409|CONFLICT' "$GCLOUD_ERR"; then
          bb_ok=1
          break
        fi
        if [[ -n "${REGION_KMS_KEY-}" && $bb_try -lt 5 ]] && is_kms_propagation_error "$GCLOUD_ERR"; then
          warn "Cloud Storage KMS IAM grant still propagating for gs://${BUILD_BUCKET} (attempt ${bb_try}/5); retrying..."
          _retry_sleep "$((bb_try * 10))"
          continue
        fi
        break
      done
      if [[ "$bb_ok" != "1" ]]; then
        warn "could not create build staging bucket gs://${BUILD_BUCKET}: $(tail -n 2 "$GCLOUD_ERR")"
        return 1
      fi
      bb_lc="$(mktemp)"
      printf '%s' '{"rule":[{"action":{"type":"Delete"},"condition":{"age":7}}]}' >"$bb_lc"
      gcloud storage buckets update "gs://${BUILD_BUCKET}" --lifecycle-file="$bb_lc" >/dev/null 2>&1 \
        || warn "could not set 7-day delete lifecycle rule on gs://${BUILD_BUCKET}"
      rm -f "$bb_lc"
    fi
  fi
  if [[ "$DRY_RUN" != "1" && "$BUILD_BUCKET_GRANTED" != "1" ]]; then
    if retry gcloud storage buckets add-iam-policy-binding "gs://${BUILD_BUCKET}" \
        --member "serviceAccount:${BUILD_SA}" --role roles/storage.objectViewer >/dev/null; then
      BUILD_BUCKET_GRANTED=1
    else
      warn "could not grant roles/storage.objectViewer on gs://${BUILD_BUCKET} to ${BUILD_SA}; Cloud Build upload may fail"
      return 1
    fi
  fi
  return 0
}

cleanup_build_on_exit() {
  cleanup_build_staging
  if [[ -n "${CB_DIR-}" && -d "$CB_DIR" ]]; then rm -rf "$CB_DIR" 2>/dev/null || true; CB_DIR=""; fi
  if [[ -n "${CAPS_BUILD_TMP-}" && -d "$CAPS_BUILD_TMP" ]]; then rm -rf "$CAPS_BUILD_TMP" 2>/dev/null || true; CAPS_BUILD_TMP=""; fi
}

register_build_cleanup() {
  if [[ "$BUILD_CLEANUP_REGISTERED" != "1" ]]; then
    guide_add_cleanup 'cleanup_build_on_exit'
    BUILD_CLEANUP_REGISTERED=1
  fi
}

# cloud_build SOURCE SCOPE: one Cloud Build run of the image (SOURCE git | upload; SCOPE regional | global | pool). Its
# output goes to the terminal and to $BUILD_LOG. IAM/API propagation errors of fresh projects are retried; a VPC Service
# Controls denial is not (the perimeter answers the same way every time) and sets BUILD_VPCSC=1.
cloud_build() {
  local source="$1" scope="$2" cfg="${CB_DIR}/cloudbuild-${1}.yaml" out="${CB_DIR}/attempt.log" attempt id region="" wait_s
  local -a args=() waits=(15 20 30)
  write_build_config "$cfg" "$source"
  if [[ "$source" == "git" ]]; then
    args=(--no-source)
  else
    args=("$ROOT" --gcs-source-staging-dir "gs://${BUILD_BUCKET}/_build/source")
    if [[ "$BUILD_UPLOADED" != "1" ]]; then
      register_build_cleanup
      ensure_build_bucket || true
      BUILD_UPLOADED=1
    fi
  fi
  case "$scope" in
    regional) region="$REGION" ;;
    pool) region="$POOL_REGION"; args+=(--worker-pool "$CLOUD_BUILD_WORKER_POOL") ;;
  esac
  [[ -z "$region" ]] || args+=(--region "$region")
  for attempt in 1 2 3 4; do
    if gcloud builds submit "${args[@]}" --project "$PROJECT_ID" --config "$cfg" 2>&1 | tee "$out"; then
      cat "$out" >>"$BUILD_LOG"
      return 0
    fi
    # The build's own failure reason names a VPC Service Controls denial even when the streamed log does not.
    id="$(grep -Eo 'builds/[0-9a-f-]{36}' "$out" | tail -n 1 | cut -d/ -f2 || true)"
    if [[ -n "$id" ]]; then
      gcloud builds describe "$id" --project "$PROJECT_ID" ${region:+--region "$region"} \
        --format='value(status,failureInfo.type,failureInfo.detail,statusDetail)' >>"$out" 2>&1 || true
    fi
    cat "$out" >>"$BUILD_LOG"
    if is_vpcsc_denial "$out"; then
      BUILD_VPCSC=1
      return 1
    fi
    if [[ $attempt -lt 4 ]] && grep -Eiq 'PERMISSION_DENIED|AccessDenied|denied|unauthorized|403|NOT_FOUND|does not exist|serviceAccount|actAs|propagation|UNAVAILABLE|DEADLINE_EXCEEDED' "$out"; then
      wait_s="${waits[$((attempt - 1))]}"
      warn "Cloud Build attempt ${attempt}/4 hit IAM/API propagation; retrying in ${wait_s}s..."
      guide_auto "Cloud Build IAM/API 전파 지연: 자동 재시도(최대 4회, 15/20/30초 대기)"
      _retry_sleep "$wait_s"
    else
      return 1
    fi
  done
  return 1
}

# vpcsc_build_help: a VPC Service Controls perimeter stopped the image build. Lists the ways out that need no change to
# this script, with the exact ingress rule for the build service account.
vpcsc_build_help() {
  local -a svcs=(storage.googleapis.com)
  [[ ",${VPCSC_RESTRICTED}," != *",artifactregistry.googleapis.com,"* ]] || svcs+=(artifactregistry.googleapis.com)
  warn "VPC Service Controls stopped the image build: Cloud Build's default pool runs outside the service perimeter of ${PROJECT_ID}. Any one of these works; then run the same command again:"
  if [[ -n "$BUILD_GIT_URL" ]]; then
    warn "  (the build already fetched its source from ${BUILD_GIT_URL}, so the perimeter also restricts Cloud Build or Artifact Registry)"
  else
    warn "  - Run the installer from a clean checkout of the public repository, as bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh) does: Cloud Build then fetches the source from Git and needs no Cloud Storage access.${BUILD_GIT_WHY:+ This run could not use Git: ${BUILD_GIT_WHY}.}"
  fi
  warn "  - A perimeter administrator admits the build service account with this ingress rule (console: Security > VPC Service Controls > perimeter > Edit > Ingress policy > Add rule):"
  vpcsc_print_rule "serviceAccount:${BUILD_SA}" "$PROJECT_NUMBER" "${svcs[@]}"
  warn "  - Build in a Cloud Build private pool inside the perimeter: --worker-pool projects/${PROJECT_ID}/locations/${REGION}/workerPools/POOL"
  warn "  - Build and push the image on a machine with Docker and internet access, then deploy it with --image:"
  warn "      docker build --platform linux/amd64 -t ${IMAGE} . && docker push ${IMAGE}"
  warn "      scripts/install.sh --project ${PROJECT_ID} --image ${IMAGE}"
  warn "[한국어 안내] VPC 서비스 제어 경계 때문에 이미지 빌드가 막혔습니다(Cloud Build 기본 풀은 경계 밖에서 실행됩니다). 위 방법 중 하나를 적용한 뒤 같은 명령을 다시 실행하세요: 공개 저장소의 깨끗한 체크아웃에서 실행(설치 명령 bash <(curl ...) 이 그렇게 합니다), 빌드 서비스 계정 인그레스 규칙 추가, --worker-pool 로 경계 안 private pool 사용, Docker 로 직접 빌드·push 후 --image 지정."
}

log "4/8 Container image"
if [[ -z "$IMAGE" ]]; then
  if ! gcloud artifacts repositories describe "$AR_REPOSITORY" --location "$REGION" --project "$PROJECT_ID" >/dev/null 2>&1; then
    run gcloud artifacts repositories create "$AR_REPOSITORY" --repository-format=docker --location "$REGION" \
      --project "$PROJECT_ID" --description "AI Control Plane images" ${CMEK_AR_FLAGS[@]+"${CMEK_AR_FLAGS[@]}"}
  fi
  # Guarantee Cloud Run service agent can pull images immediately on freshly created projects.
  run gcloud artifacts repositories add-iam-policy-binding "$AR_REPOSITORY" \
    --location "$REGION" --project "$PROJECT_ID" \
    --member "serviceAccount:${RUN_SERVICE_AGENT}" --role roles/artifactregistry.reader --quiet >/dev/null 2>&1 || true

  IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}/${AR_REPOSITORY}/${SERVICE_NAME}:$(date -u +%Y%m%d-%H%M%S)"
  info "building ${IMAGE}"

  grant_optional_role "$PROJECT_ID" "serviceAccount:${CB_SERVICE_AGENT}" "roles/cloudbuild.serviceAgent"
  grant_member "$PROJECT_ID" "serviceAccount:${BUILD_SA}" "roles/logging.logWriter"
  run retry gcloud artifacts repositories add-iam-policy-binding "$AR_REPOSITORY" \
    --location "$REGION" --project "$PROJECT_ID" \
    --member "serviceAccount:${BUILD_SA}" --role roles/artifactregistry.writer --quiet >/dev/null 2>&1 \
    || grant_member "$PROJECT_ID" "serviceAccount:${BUILD_SA}" "roles/artifactregistry.writer"
  run retry gcloud iam service-accounts add-iam-policy-binding "$BUILD_SA" --project "$PROJECT_ID" \
    --member "$CALLER_MEMBER" --role roles/iam.serviceAccountUser --condition=None --quiet >/dev/null
  run gcloud iam service-accounts add-iam-policy-binding "$BUILD_SA" --project "$PROJECT_ID" \
    --member "serviceAccount:${CB_SERVICE_AGENT}" --role roles/iam.serviceAccountTokenCreator \
    --condition=None --quiet >/dev/null 2>&1 || true

  # Where Cloud Build reads the source (BUILD_SOURCE). git: the build fetches this checkout's exact commit from its
  # public Git repository, so nothing is uploaded and the build service account needs no bucket access. Cloud Build's
  # default pool runs outside VPC Service Controls perimeters, and a perimeter that restricts storage.googleapis.com
  # refuses it an uploaded archive unless an ingress rule admits the build service account: git is what works there
  # as is. upload: the source is staged in the settings bucket (the way for local changes, and for private pools, which
  # read it inside the perimeter but often have no internet). auto: git for a clean checkout of a public repository
  # (the installer's checkout is one), then upload if the Git build fails for another reason.
  if [[ "$BUILD_SOURCE" == "upload" ]]; then
    BUILD_GIT_WHY="BUILD_SOURCE=upload"
  elif [[ "$BUILD_SOURCE" == "auto" && -n "$CLOUD_BUILD_WORKER_POOL" ]]; then
    BUILD_GIT_WHY="a private pool reads the uploaded source unless BUILD_SOURCE=git"
  else
    _git_src="$(git_build_source "$ROOT" 2>"$GCLOUD_ERR" || true)"
    if [[ "$_git_src" == "https://"*" "* ]]; then
      BUILD_GIT_URL="${_git_src%% *}"
      BUILD_GIT_SHA="${_git_src##* }"
    else
      BUILD_GIT_WHY="$(tail -n 1 "$GCLOUD_ERR" 2>/dev/null || true)"
      [[ -n "$BUILD_GIT_WHY" ]] || BUILD_GIT_WHY="this checkout cannot be fetched from Git"
      [[ "$BUILD_SOURCE" != "git" ]] || die "BUILD_SOURCE=git, but Cloud Build cannot fetch this checkout: ${BUILD_GIT_WHY}"
    fi
  fi
  BUILD_PLAN=()   # SOURCE:SCOPE pairs, tried in order
  if [[ -n "$CLOUD_BUILD_WORKER_POOL" ]]; then
    if [[ -n "$BUILD_GIT_URL" ]]; then BUILD_PLAN+=("git:pool"); else BUILD_PLAN+=("upload:pool"); fi
  elif [[ "$ORGPOL_NO_DEFAULT_POOL" != "1" ]]; then
    if [[ -n "$BUILD_GIT_URL" ]]; then BUILD_PLAN+=("git:regional"); fi
    # Behind a perimeter that restricts Cloud Storage the uploaded archive passes only when an ingress rule admits the
    # build service account; a refusal stops the build with that rule (vpcsc_build_help).
    if [[ "$BUILD_SOURCE" != "git" ]]; then BUILD_PLAN+=("upload:regional"); fi
  fi
  if [[ -n "$BUILD_GIT_URL" ]]; then
    info "build source: ${BUILD_GIT_URL} @ ${BUILD_GIT_SHA:0:12}, fetched by Cloud Build (nothing is uploaded to Cloud Storage)"
  elif [[ ${#BUILD_PLAN[@]} -gt 0 ]]; then
    info "build source: this folder, uploaded to gs://${BUILD_BUCKET}/_build (Git source not used: ${BUILD_GIT_WHY})"
  fi
  if [[ -n "$CLOUD_BUILD_WORKER_POOL" ]]; then info "Cloud Build private pool: ${CLOUD_BUILD_WORKER_POOL}"; fi
  if [[ -z "$BUILD_GIT_URL" && -z "$CLOUD_BUILD_WORKER_POOL" && ${#BUILD_PLAN[@]} -gt 0 && "$VPCSC_STORAGE" == "1" ]]; then
    warn "the VPC Service Controls perimeter restricts Cloud Storage: Cloud Build's default pool reads the uploaded source only when an ingress rule admits ${BUILD_SA}"
  fi

  if [[ "$DRY_RUN" == "1" ]]; then
    for _step in ${BUILD_PLAN[@]+"${BUILD_PLAN[@]}"}; do
      info "[dry-run] gcloud builds submit (${_step%%:*} source, ${_step##*:}) as ${BUILD_SA} -> ${IMAGE}"
    done
    [[ ${#BUILD_PLAN[@]} -gt 0 ]] || info "[dry-run] build ${IMAGE} with local Docker and push it to Artifact Registry"
  else
    CB_DIR="$(mktemp -d)"
    BUILD_LOG="${CB_DIR}/build.log"
    : >"$BUILD_LOG"
    BUILD_OK=0
    BUILD_UPLOADED=0
    for _step in ${BUILD_PLAN[@]+"${BUILD_PLAN[@]}"}; do
      if cloud_build "${_step%%:*}" "${_step##*:}"; then
        BUILD_OK=1
        BUILD_USED="Cloud Build, ${_step%%:*} source"
        break
      fi
      if [[ "$BUILD_VPCSC" == "1" ]]; then
        # Every other run on the default pool meets the same perimeter.
        warn "VPC Service Controls refused this Cloud Build run (${_step%%:*} source)"
        break
      fi
    done

    # Tier 2 fallback: regional Cloud Build can be unavailable (quota 0, region not served); retry once without --region
    # unless VPC Service Controls or resource locations decided the outcome.
    if [[ "$BUILD_OK" != "1" && "$BUILD_VPCSC" != "1" && -z "$CLOUD_BUILD_WORKER_POOL" && ${#BUILD_PLAN[@]} -gt 0 ]] \
        && ! grep -Eiq 'resourceLocations' "$BUILD_LOG"; then
      warn "regional Cloud Build (${REGION}) did not succeed; retrying with global Cloud Build..."
      _first="${BUILD_PLAN[0]}"
      if cloud_build "${_first%%:*}" global; then
        BUILD_OK=1
        BUILD_USED="Cloud Build, ${_first%%:*} source, global"
        guide_auto "리전 Cloud Build(${REGION}) 실패 -> 글로벌 Cloud Build 로 자동 전환해 빌드 성공"
      fi
    fi

    if [[ "$BUILD_UPLOADED" == "1" || "$BUILD_BUCKET_GRANTED" == "1" ]]; then
      cleanup_build_staging
    fi

    # Tier 3 fallback: Cloud Shell and workstations with Docker build & push directly to Artifact Registry.
    if [[ "$BUILD_OK" != "1" ]]; then
      if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
        warn "Cloud Build blocked or unavailable; building locally with Docker and pushing to Artifact Registry..."
        gcloud auth print-access-token 2>/dev/null \
          | docker login -u oauth2accesstoken --password-stdin "https://${REGION}-docker.pkg.dev" >/dev/null 2>&1 \
          || gcloud auth configure-docker "${REGION}-docker.pkg.dev" --quiet
        HOST_ARCH="$(uname -m 2>/dev/null || echo "")"
        DOCKER_BUILT=0
        if docker build --platform linux/amd64 -t "$IMAGE" "$ROOT"; then
          DOCKER_BUILT=1
        elif [[ "$HOST_ARCH" == "x86_64" || "$HOST_ARCH" == "amd64" ]] && docker build -t "$IMAGE" "$ROOT"; then
          DOCKER_BUILT=1
        elif [[ "$HOST_ARCH" != "x86_64" && "$HOST_ARCH" != "amd64" ]]; then
          warn "local Docker could not build linux/amd64 on ${HOST_ARCH} (Cloud Run requires linux/amd64; run from Cloud Shell or enable Docker buildx/Rosetta)"
        fi
        if [[ "$DOCKER_BUILT" == "1" ]] && docker push "$IMAGE"; then
          BUILD_OK=1
          BUILD_USED="local Docker"
          guide_auto "Cloud Build 를 쓸 수 없어 이 환경의 Docker 로 자동 빌드·push"
        fi
      fi
    fi
    if [[ "$BUILD_OK" != "1" ]]; then
      BUILD_TAIL="$(tail -n 20 "$BUILD_LOG" 2>/dev/null || true)"
      rm -rf "$CB_DIR"
      if [[ "$BUILD_VPCSC" == "1" || "$VPCSC_STORAGE" == "1" ]]; then
        vpcsc_build_help
        _vsvcs="storage.googleapis.com"
        [[ ",${VPCSC_RESTRICTED}," != *",artifactregistry.googleapis.com,"* ]] || _vsvcs+=",artifactregistry.googleapis.com"
        guide_block vpcsc_perimeter "VPC Service Controls refused the Cloud Build run" "member=serviceAccount:${BUILD_SA}" \
          "services=${_vsvcs}"
      else
        guide_block cloud_build_failed "$BUILD_TAIL" \
          "log_url=$(printf '%s' "$BUILD_TAIL" | grep -Eo 'https://console\.cloud\.google\.com/cloud-build/builds[^ ]*' | tail -n 1 || true)"
      fi
      guide_stopped_by_blockers
      die "container image build failed for ${PROJECT_ID} (as ${ACCOUNT}):
${BUILD_TAIL}"
    fi
    rm -rf "$CB_DIR"
  fi
else
  info "using prebuilt image ${IMAGE}"
  BUILD_USED="prebuilt"
fi

# Auto-upgrade an older hub Caps API (< 1.9.0) in the same project so large-org scale hardening (DENY_ATTACHMENT=auto,
# bounded IAM Deny & Cloud Logging fan-out, WORKSPACE_TIMEZONE alignment, and /v1/caps/protected-service-accounts)
# takes effect without an extra manual step.
# Best-effort only: failures log a warning and never block the AI Control Plane deployment.
maybe_upgrade_hub_caps_api() {
  [[ "$DRY_RUN" == "1" ]] && return 0
  [[ "$AUTO_UPGRADE_CAPS_API" == "true" ]] || return 0
  [[ -n "$CAPS_API_PROJECT" && "$CAPS_API_PROJECT" == "$PROJECT_ID" ]] || return 0
  [[ "$CAPS_HEALTH_SERVICE" == "gcp-ai-usage-caps-api" ]] || return 0
  [[ -n "$CAPS_HEALTH_VERSION" ]] || return 0
  local min_ver="1.9.0" need_upgrade="0"
  need_upgrade="$(python3 - "$CAPS_HEALTH_VERSION" "$min_ver" <<'PYVER'
import re, sys
def _parse(v):
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)", str(v or "").strip())
    return tuple(int(x) for x in m.groups()) if m else None
cur, tgt = _parse(sys.argv[1]), _parse(sys.argv[2])
print("1" if (cur is not None and tgt is not None and cur < tgt) else "0")
PYVER
)"
  [[ "$need_upgrade" == "1" ]] || return 0

  local caps_region="" caps_img="" caps_tmp="" caps_cfg="" caps_src="" caps_repo="https://github.com/ldu1225/gcp-ai-usage-caps-api"
  local build_ok="0" org_id="" caps_env="" job_env="" new_code="" new_ver=""
  local caps_svc_json="" cur_deny_attach="" job_json="" job_deny_attach="" deny_note=""
  # Supply chain: the upgrade builds ONE verified Caps API release, never a moving branch. The release tag and the
  # commit it must resolve to are pinned here (CAPS_UPGRADE_TAG / CAPS_UPGRADE_COMMIT at the top of this file); a tag
  # that was moved to another commit fails the build instead of deploying unreviewed code.
  local caps_tag="$CAPS_UPGRADE_TAG" caps_commit="$CAPS_UPGRADE_COMMIT" caps_ver="${CAPS_UPGRADE_TAG#v}" got_commit=""
  if [[ ! "$caps_tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ || ! "$caps_commit" =~ ^[0-9a-f]{40}$ ]]; then
    warn "Caps API auto-upgrade skipped: the pinned release (${caps_tag} @ ${caps_commit}) is not a release tag plus a full commit id [한국어] Caps API 자동 업그레이드를 건너뜁니다: 고정된 릴리스 값이 올바르지 않습니다."
    return 1
  fi
  if [[ "$CAPS_API_BASE_URL" =~ \.([a-z]+-[a-z]+[0-9]+)\.run\.app ]]; then
    caps_region="${BASH_REMATCH[1]}"
  fi
  if [[ -z "$caps_region" ]]; then
    caps_region="$(gcloud run services list --project "$PROJECT_ID" --filter="metadata.name=${CAPS_API_SERVICE}" \
      --format='value(region)' --limit=1 2>/dev/null | head -n 1 | tr -d '[:space:]' || true)"
  fi
  [[ -n "$caps_region" ]] || caps_region="$REGION"
  if ! caps_svc_json="$(gcloud run services describe "$CAPS_API_SERVICE" --project "$PROJECT_ID" --region "$caps_region" --format=json 2>/dev/null)"; then
    return 0
  fi
  _read_run_env_key() {
    python3 -c '
import json, sys
target = sys.argv[1]
try:
    doc = json.load(sys.stdin)
except Exception:
    sys.exit(0)
if not isinstance(doc, dict):
    sys.exit(0)
tmpl = (doc.get("spec") or {}).get("template") or {}
inner = (tmpl.get("spec") or {}).get("template")
containers = ((inner if isinstance(inner, dict) else tmpl).get("spec") or {}).get("containers") or []
if containers and isinstance(containers[0], dict):
    for item in containers[0].get("env") or []:
        if isinstance(item, dict) and item.get("name") == target:
            val = str(item.get("value") or "").strip()
            if val:
                print(val)
            break
' "$1" 2>/dev/null || true
  }
  cur_deny_attach="$(_read_run_env_key DENY_ATTACHMENT <<<"$caps_svc_json")"
  if [[ -n "$cur_deny_attach" ]]; then
    deny_note="keeping DENY_ATTACHMENT=${cur_deny_attach}"
  else
    deny_note="DENY_ATTACHMENT=auto"
  fi

  info "Caps API ${CAPS_API_SERVICE} is running v${CAPS_HEALTH_VERSION} (< v${min_ver}); upgrading hub service & enforcer to release ${caps_tag} (org-scale protection + ${deny_note} + ${WORKSPACE_TIMEZONE})..."
  info "[한국어 안내] 허브의 Caps API(${CAPS_API_SERVICE})가 구버전(v${CAPS_HEALTH_VERSION})입니다. 대규모 조직(50~500개 프로젝트) 보호 및 한국시간(${WORKSPACE_TIMEZONE}) 적용을 위해 검증된 릴리스 ${caps_tag} 로 자동 업그레이드합니다."
  info "Caps API source: ${caps_repo} tag ${caps_tag}, commit ${caps_commit} (pinned; verified before the image is built) [한국어] 받는 소스: 릴리스 태그 ${caps_tag} (커밋 ${caps_commit:0:12}). 태그가 이 커밋이 아니면 빌드하지 않습니다. 끄려면 AUTO_UPGRADE_CAPS_API=false"

  # Ensure BUILD_SA, Artifact Registry repository, and build SA permissions exist even when --image skipped steps 3-4.
  if ! ensure_build_sa; then
    warn "could not create build service account ${BUILD_SA} for Caps API auto-upgrade; leaving existing ${CAPS_API_SERVICE} v${CAPS_HEALTH_VERSION} unchanged"
    return 1
  fi
  wait_for_sa "$BUILD_SA" "$PROJECT_ID"
  retry_quiet gcloud iam service-accounts add-iam-policy-binding "$BUILD_SA" --project "$PROJECT_ID" \
    --member "$CALLER_MEMBER" --role roles/iam.serviceAccountUser --condition=None --quiet >/dev/null \
    || warn "could not grant roles/iam.serviceAccountUser on ${BUILD_SA} to ${CALLER_MEMBER} for Caps API auto-upgrade"
  retry_quiet gcloud iam service-accounts add-iam-policy-binding "$BUILD_SA" --project "$PROJECT_ID" \
    --member "serviceAccount:${CB_SERVICE_AGENT}" --role roles/iam.serviceAccountTokenCreator \
    --condition=None --quiet >/dev/null \
    || warn "could not grant roles/iam.serviceAccountTokenCreator on ${BUILD_SA} to ${CB_SERVICE_AGENT} for Caps API auto-upgrade"
  if ! gcloud artifacts repositories describe "$AR_REPOSITORY" --location "$REGION" --project "$PROJECT_ID" >/dev/null 2>&1; then
    run gcloud artifacts repositories create "$AR_REPOSITORY" --repository-format=docker --location "$REGION" \
      --project "$PROJECT_ID" --description "AI Control Plane images" ${CMEK_AR_FLAGS[@]+"${CMEK_AR_FLAGS[@]}"} --quiet >/dev/null \
      || warn "could not create Artifact Registry repository ${AR_REPOSITORY} in ${REGION} for Caps API auto-upgrade"
  fi
  retry_quiet gcloud artifacts repositories add-iam-policy-binding "$AR_REPOSITORY" --location "$REGION" --project "$PROJECT_ID" \
    --member "serviceAccount:${RUN_SERVICE_AGENT}" --role roles/artifactregistry.reader --quiet >/dev/null \
    || warn "could not grant roles/artifactregistry.reader on ${AR_REPOSITORY} to ${RUN_SERVICE_AGENT} for Caps API auto-upgrade"
  retry_quiet gcloud artifacts repositories add-iam-policy-binding "$AR_REPOSITORY" --location "$REGION" --project "$PROJECT_ID" \
    --member "serviceAccount:${BUILD_SA}" --role roles/artifactregistry.writer --quiet >/dev/null \
    || _bind_project_role_retry "$PROJECT_ID" "serviceAccount:${BUILD_SA}" "roles/artifactregistry.writer" \
    || warn "could not grant roles/artifactregistry.writer on ${AR_REPOSITORY} to ${BUILD_SA} for Caps API auto-upgrade"
  _bind_project_role_retry "$PROJECT_ID" "serviceAccount:${BUILD_SA}" "roles/logging.logWriter" \
    || warn "could not grant roles/logging.logWriter on ${PROJECT_ID} to ${BUILD_SA} for Caps API auto-upgrade"

  caps_img="${REGION}-docker.pkg.dev/${PROJECT_ID}/${AR_REPOSITORY}/${CAPS_API_SERVICE}:${caps_tag}-$(date -u +%Y%m%d-%H%M%S)"
  caps_tmp="$(mktemp -d)"
  CAPS_BUILD_TMP="$caps_tmp"
  register_build_cleanup
  caps_cfg="${caps_tmp}/cloudbuild-caps.yaml"

  _caps_builds_submit() {
    local out="${caps_tmp}/attempt.log" attempt wait_s
    local -a waits=(15 20 30)
    for attempt in 1 2 3 4; do
      if gcloud builds submit "$@" 2>&1 | tee "$out"; then
        return 0
      fi
      if is_vpcsc_denial "$out"; then
        return 1
      fi
      if [[ $attempt -lt 4 ]] && grep -Eiq 'PERMISSION_DENIED|AccessDenied|denied|unauthorized|403|NOT_FOUND|does not exist|serviceAccount|actAs|propagation|UNAVAILABLE|DEADLINE_EXCEEDED' "$out"; then
        wait_s="${waits[$((attempt - 1))]}"
        warn "Caps API Cloud Build attempt ${attempt}/4 hit IAM/API propagation; retrying in ${wait_s}s..."
        _retry_sleep "$wait_s"
      else
        return 1
      fi
    done
    return 1
  }

  if [[ -n "$CLOUD_BUILD_WORKER_POOL" ]]; then
    # Private pool inside VPC-SC: download source in Cloud Shell and stage in the hub settings bucket.
    # The archive of the pinned tag; `git get-tar-commit-id` reads the commit id GitHub records in the archive, so a
    # moved tag (or a tampered download) is refused before anything is built.
    if curl -fsSL "${caps_repo}/archive/refs/tags/${caps_tag}.tar.gz" -o "${caps_tmp}/caps.tar.gz"; then
      got_commit="$(gzip -dc "${caps_tmp}/caps.tar.gz" 2>/dev/null | git get-tar-commit-id 2>/dev/null || true)"
      if [[ "$got_commit" != "$caps_commit" ]]; then
        warn "Caps API release archive ${caps_tag} is commit '${got_commit:-unknown}', expected ${caps_commit}; not using it [한국어] 받은 Caps API 소스가 고정된 커밋과 달라 사용하지 않습니다."
      elif tar -xzf "${caps_tmp}/caps.tar.gz" -C "$caps_tmp"; then
        caps_src="$(find "$caps_tmp" -mindepth 1 -maxdepth 1 -type d -name 'gcp-ai-usage-caps-api-*' | head -n 1 || true)"
      fi
    fi
    if [[ -n "$caps_src" && -f "${caps_src}/Dockerfile" ]]; then
      cat >"$caps_cfg" <<YAML
steps:
- name: 'gcr.io/cloud-builders/docker'
  args: ['build', '-t', '${caps_img}', '.']
images:
- '${caps_img}'
serviceAccount: 'projects/${PROJECT_ID}/serviceAccounts/${BUILD_SA}'
options:
  logging: CLOUD_LOGGING_ONLY
YAML
      register_build_cleanup
      if ! ensure_build_bucket; then
        warn "could not prepare build staging bucket gs://${BUILD_BUCKET} for Caps API auto-upgrade; trying Git-source build instead"
        caps_src=""
      fi
      if [[ -n "$caps_src" ]]; then
        CAPS_BUILD_STAGED=1
        if _caps_builds_submit "$caps_src" --project "$PROJECT_ID" --region "$POOL_REGION" \
            --worker-pool "$CLOUD_BUILD_WORKER_POOL" \
            --gcs-source-staging-dir "gs://${BUILD_BUCKET}/_build/caps-source" \
            --config "$caps_cfg" --quiet; then
          build_ok="1"
        fi
      fi
    fi
  fi

  if [[ "$build_ok" != "1" ]]; then
    # Git-source build (--no-source): works without GCS upload (default pool or VPC-SC storage perimeter).
    cat >"$caps_cfg" <<YAML
steps:
- name: 'gcr.io/cloud-builders/git'
  args: ['clone', '--depth', '1', '--branch', '${caps_tag}', '${caps_repo}.git', 'src']
- name: 'gcr.io/cloud-builders/git'
  entrypoint: 'bash'
  args: ['-c', 'got="\$\$(git -C src rev-parse HEAD)"; echo "Caps API source: tag ${caps_tag} commit \$\$got"; [ "\$\$got" = "${caps_commit}" ] || { echo "tag ${caps_tag} is not the pinned commit ${caps_commit}" >&2; exit 1; }']
- name: 'gcr.io/cloud-builders/docker'
  dir: 'src'
  args: ['build', '-t', '${caps_img}', '.']
images:
- '${caps_img}'
serviceAccount: 'projects/${PROJECT_ID}/serviceAccounts/${BUILD_SA}'
options:
  logging: CLOUD_LOGGING_ONLY
YAML
    local -a git_args=(--no-source --project "$PROJECT_ID" --config "$caps_cfg" --quiet)
    if [[ -n "$CLOUD_BUILD_WORKER_POOL" ]]; then
      git_args+=(--region "$POOL_REGION" --worker-pool "$CLOUD_BUILD_WORKER_POOL")
    else
      git_args+=(--region "$REGION")
    fi
    if _caps_builds_submit "${git_args[@]}"; then
      build_ok="1"
    fi
  fi

  cleanup_build_staging
  rm -rf "$caps_tmp"
  CAPS_BUILD_TMP=""

  if [[ "$build_ok" != "1" ]]; then
    warn "could not build the Caps API ${caps_tag} image; leaving existing ${CAPS_API_SERVICE} v${CAPS_HEALTH_VERSION} unchanged [한국어] Caps API ${caps_tag} 이미지를 빌드하지 못해 기존 버전을 그대로 둡니다. 직접 올리려면 Caps API 저장소의 설치 명령을 CAPS_API_REF=${caps_tag} 로 다시 실행하세요."
    return 1
  fi

  org_id="$(gcloud projects get-ancestors "$PROJECT_ID" --format='value(id,type)' 2>/dev/null \
    | awk '$2=="organization"{print $1; exit}' | tr -d '[:space:]' || true)"
  [[ "$WORKSPACE_TIMEZONE" =~ ^[A-Za-z_]+(/[A-Za-z0-9_+-]+)*$ ]] || {
    warn "invalid WORKSPACE_TIMEZONE for Caps API auto-upgrade; leaving existing ${CAPS_API_SERVICE} v${CAPS_HEALTH_VERSION} unchanged"
    return 1
  }
  if [[ -z "$cur_deny_attach" ]]; then
    caps_env="^|^DENY_ATTACHMENT=auto|WORKSPACE_TIMEZONE=${WORKSPACE_TIMEZONE}"
  else
    caps_env="^|^WORKSPACE_TIMEZONE=${WORKSPACE_TIMEZONE}"
  fi
  [[ "$org_id" =~ ^[0-9]+$ ]] && caps_env="${caps_env}|ORG_ID=${org_id}"

  if ! gcloud run services update "$CAPS_API_SERVICE" --project "$PROJECT_ID" --region "$caps_region" \
      --image "$caps_img" --update-env-vars "$caps_env" --quiet; then
    warn "failed to update Cloud Run service ${CAPS_API_SERVICE} to ${caps_img}"
    return 1
  fi
  if job_json="$(gcloud run jobs describe "${CAPS_API_SERVICE}-enforcer" --project "$PROJECT_ID" --region "$caps_region" --format=json 2>/dev/null)"; then
    job_deny_attach="$(_read_run_env_key DENY_ATTACHMENT <<<"$job_json")"
    if [[ -z "$job_deny_attach" ]]; then
      job_env="^|^DENY_ATTACHMENT=auto|WORKSPACE_TIMEZONE=${WORKSPACE_TIMEZONE}"
    else
      job_env="^|^WORKSPACE_TIMEZONE=${WORKSPACE_TIMEZONE}"
    fi
    [[ "$org_id" =~ ^[0-9]+$ ]] && job_env="${job_env}|ORG_ID=${org_id}"
    gcloud run jobs update "${CAPS_API_SERVICE}-enforcer" --project "$PROJECT_ID" --region "$caps_region" \
      --image "$caps_img" --update-env-vars "$job_env" --quiet \
      || warn "failed to update Cloud Run job ${CAPS_API_SERVICE}-enforcer to ${caps_img}"
  fi

  new_code="$(caps_api_get /v1/health)"
  new_ver="$(python3 - "${CAPS_KEY_DIR}/body" <<'PYVER2'
import json, sys
try:
    doc = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:  # pylint: disable=broad-except
    doc = None
print(str(doc.get("version") or "")[:40] if isinstance(doc, dict) else "")
PYVER2
)"
  if [[ "$new_code" == "200" ]]; then
    CAPS_HEALTH_VERSION="${new_ver:-$caps_ver}"
    CAPS_HEALTH_TIMEZONE="$WORKSPACE_TIMEZONE"
    CAPS_UPGRADED_THIS_RUN=1
    info "Caps API upgraded automatically: ${CAPS_API_SERVICE} v${CAPS_HEALTH_VERSION} (${deny_note}, WORKSPACE_TIMEZONE=${WORKSPACE_TIMEZONE}${org_id:+, ORG_ID=${org_id}})"
  else
    warn "Caps API upgrade finished but GET /v1/health returned HTTP ${new_code}; continuing dashboard deployment"
  fi
}

# Lightweight timezone alignment for the connected Caps API:
# - Same-project hub Caps API (CAPS_API_PROJECT == PROJECT_ID): inspects WORKSPACE_TIMEZONE on the running Cloud Run
#   service and aligns both the service and its -enforcer job to WORKSPACE_TIMEZONE when unset or mismatched.
# - Cross-project Caps API (CAPS_API_PROJECT != PROJECT_ID): warns clearly with the exact gcloud command if live
#   Caps API health/policy reports a different timezone.
# Best-effort only: failures log a warning and never block AI Control Plane deployment.
maybe_align_hub_caps_timezone() {
  [[ "$DRY_RUN" == "1" ]] && return 0
  [[ "$CAPS_UPGRADED_THIS_RUN" == "1" ]] && return 0
  [[ -n "$WORKSPACE_TIMEZONE" ]] || return 0
  [[ "$WORKSPACE_TIMEZONE" =~ ^[A-Za-z_]+(/[A-Za-z0-9_+-]+)*$ ]] || return 0

  local caps_region="" cur_tz="" svc_json="" job_json="" job_tz="" job_exists="0" target_proj=""
  _read_run_tz() {
    python3 -c '
import json, sys
try:
    doc = json.load(sys.stdin)
except Exception:
    print("__INVALID__")
    sys.exit(0)
if not isinstance(doc, dict) or not (doc.get("spec") or doc.get("metadata")):
    print("__INVALID__")
    sys.exit(0)
spec_tmpl = (doc.get("spec") or {}).get("template") or {}
inner = (spec_tmpl.get("spec") or {}).get("template")
if isinstance(inner, dict):
    containers = (inner.get("spec") or {}).get("containers") or []
else:
    containers = (spec_tmpl.get("spec") or {}).get("containers") or []
val = ""
if containers and isinstance(containers[0], dict):
    for item in containers[0].get("env") or []:
        if isinstance(item, dict) and item.get("name") == "WORKSPACE_TIMEZONE":
            val = str(item.get("value") or "").strip()
            break
print(val)
' 2>/dev/null || echo "__INVALID__"
  }
  if [[ "$CAPS_API_BASE_URL" =~ \.([a-z]+-[a-z]+[0-9]+)\.run\.app ]]; then
    caps_region="${BASH_REMATCH[1]}"
  fi

  if [[ -n "$CAPS_API_PROJECT" && "$CAPS_API_PROJECT" == "$PROJECT_ID" ]]; then
    if [[ -z "$caps_region" ]]; then
      caps_region="$(gcloud run services list --project "$PROJECT_ID" --filter="metadata.name=${CAPS_API_SERVICE}" \
        --format='value(region)' --limit=1 2>/dev/null | head -n 1 | tr -d '[:space:]' || true)"
    fi
    [[ -n "$caps_region" ]] || caps_region="$REGION"
    svc_json="$(gcloud run services describe "$CAPS_API_SERVICE" --project "$PROJECT_ID" --region "$caps_region" \
      --format=json 2>/dev/null || true)"
    [[ -n "$svc_json" ]] || return 0
    cur_tz="$(_read_run_tz <<<"$svc_json")"
    [[ "$cur_tz" == "__INVALID__" ]] && return 0
    if [[ "$cur_tz" != "$WORKSPACE_TIMEZONE" ]]; then
      info "Aligning Caps API ${CAPS_API_SERVICE} WORKSPACE_TIMEZONE (${cur_tz:-unset} -> ${WORKSPACE_TIMEZONE})..."
      info "[한국어 안내] 같은 프로젝트의 Caps API(${CAPS_API_SERVICE}) 시간대(${cur_tz:-미설정})를 AI Control Plane(${WORKSPACE_TIMEZONE})과 자동으로 맞춥니다."
      if run gcloud run services update "$CAPS_API_SERVICE" --project "$PROJECT_ID" --region "$caps_region" \
          --update-env-vars="WORKSPACE_TIMEZONE=${WORKSPACE_TIMEZONE}" --quiet; then
        CAPS_HEALTH_TIMEZONE="$WORKSPACE_TIMEZONE"
        info "Caps API ${CAPS_API_SERVICE} WORKSPACE_TIMEZONE updated to ${WORKSPACE_TIMEZONE}"
      else
        warn "could not update WORKSPACE_TIMEZONE on Cloud Run service ${CAPS_API_SERVICE} (check roles/run.developer); run manually:
  gcloud run services update ${CAPS_API_SERVICE} --project ${PROJECT_ID} --region ${caps_region} --update-env-vars=WORKSPACE_TIMEZONE=${WORKSPACE_TIMEZONE}"
        return 0
      fi
    fi
    # Also inspect the -enforcer Cloud Run Job so enforcer-only timezone drift is detected and aligned.
    if job_json="$(gcloud run jobs describe "${CAPS_API_SERVICE}-enforcer" --project "$PROJECT_ID" --region "$caps_region" \
        --format=json 2>/dev/null)"; then
      job_exists="1"
    else
      job_json=""
      job_exists="0"
    fi
    if [[ "$job_exists" == "1" ]]; then
      job_tz="__INVALID__"
      [[ -n "$job_json" ]] && job_tz="$(_read_run_tz <<<"$job_json")"
      if [[ "$cur_tz" == "$WORKSPACE_TIMEZONE" ]]; then
        if [[ "$job_tz" == "__INVALID__" || "$job_tz" == "$WORKSPACE_TIMEZONE" ]]; then
          info "Caps API ${CAPS_API_SERVICE} WORKSPACE_TIMEZONE is already aligned (${WORKSPACE_TIMEZONE})"
          return 0
        fi
        info "Aligning Caps API job ${CAPS_API_SERVICE}-enforcer WORKSPACE_TIMEZONE (${job_tz:-unset} -> ${WORKSPACE_TIMEZONE})..."
      elif [[ "$job_tz" == "$WORKSPACE_TIMEZONE" ]]; then
        return 0
      fi
      run gcloud run jobs update "${CAPS_API_SERVICE}-enforcer" --project "$PROJECT_ID" --region "$caps_region" \
        --update-env-vars="WORKSPACE_TIMEZONE=${WORKSPACE_TIMEZONE}" --quiet \
        || warn "could not update WORKSPACE_TIMEZONE on Cloud Run job ${CAPS_API_SERVICE}-enforcer; run manually:
  gcloud run jobs update ${CAPS_API_SERVICE}-enforcer --project ${PROJECT_ID} --region ${caps_region} --update-env-vars=WORKSPACE_TIMEZONE=${WORKSPACE_TIMEZONE}"
    elif [[ "$cur_tz" == "$WORKSPACE_TIMEZONE" ]]; then
      info "Caps API ${CAPS_API_SERVICE} WORKSPACE_TIMEZONE is already aligned (${WORKSPACE_TIMEZONE})"
    fi
    return 0
  fi

  if [[ -n "$CAPS_HEALTH_TIMEZONE" && "$CAPS_HEALTH_TIMEZONE" != "$WORKSPACE_TIMEZONE" ]]; then
    target_proj="${CAPS_API_PROJECT:-<CAPS_PROJECT_ID>}"
    [[ -n "$caps_region" ]] || caps_region="${REGION:-<CAPS_REGION>}"
    warn "[주의] Caps API 시간대(${CAPS_HEALTH_TIMEZONE})가 AI Control Plane 워크스페이스 시간대(${WORKSPACE_TIMEZONE})와 다릅니다. 일별 사용량·비용 집계의 하루 기준 시각이 어긋날 수 있습니다.
  아래 명령으로 Caps API 시간대를 맞추거나, 대시보드 로그인 후 시간대 동기화 창에서 1-클릭으로 맞추세요:
    gcloud run services update ${CAPS_API_SERVICE} --project ${target_proj} --region ${caps_region} --update-env-vars=WORKSPACE_TIMEZONE=${WORKSPACE_TIMEZONE} && gcloud run jobs update ${CAPS_API_SERVICE}-enforcer --project ${target_proj} --region ${caps_region} --update-env-vars=WORKSPACE_TIMEZONE=${WORKSPACE_TIMEZONE}"
  fi
}

maybe_upgrade_hub_caps_api || warn "hub Caps API auto-upgrade skipped; continuing AI Control Plane deployment"

# The identity this dashboard runs as is registered with the Caps API as protected (1.9.0 or newer), so that blocking
# Gemini Platform can never stop the dashboard itself. Runs AFTER maybe_upgrade_hub_caps_api so an upgraded same-project
# hub Caps API already exposes /v1/caps/protected-service-accounts. The dashboard registers it again at startup and
# keeps Gemini Platform blocking off until the Caps API lists it, so a failure here never stops the deployment.
caps_protect_runtime() {
  local code list="/v1/caps/protected-service-accounts"
  code="$(caps_api_get "${list}/${SA_EMAIL/@/%40}" auth PUT '{"note":"AI Control Plane runtime identity"}')"
  if [[ "$code" == "404" || "$code" == "405" ]]; then   # a Caps API before 1.9.0 has no such list
    info "this Caps API has no protected service accounts (added in 1.9.0); Gemini Platform blocking cannot be newly turned on from the dashboard until it is upgraded. [한국어] 이 Caps API에는 보호 계정 기능(1.9.0)이 없습니다. 업그레이드하기 전에는 대시보드에서 Gemini Platform 차단을 새로 켤 수 없습니다."
    return 0
  fi
  if [[ "$code" =~ ^20[01]$ ]] && [[ "$(caps_api_get "$list" auth)" == "200" ]] \
      && grep -qF "\"${SA_EMAIL}\"" "${CAPS_KEY_DIR}/body"; then
    info "${SA_EMAIL} is protected in the Caps API: no cap or block applies to it"
  else
    warn "could not confirm that ${SA_EMAIL} is protected in the Caps API (HTTP ${code:-000}); the deployment continues and the dashboard tries again when it starts. Gemini Platform blocking stays off until then. If it keeps failing, the key needs the scopes caps:write and users:write (--rotate-caps-api-key issues one). [한국어] ${SA_EMAIL}이 Caps API에서 보호되는지 확인하지 못했습니다. 배포는 계속되며 대시보드가 시작할 때 다시 시도합니다. 그때까지 Gemini Platform 차단은 켤 수 없습니다. 계속 실패하면 키에 caps:write와 users:write 권한이 필요합니다."
  fi
}
if [[ "$DRY_RUN" == "1" ]]; then
  info "[dry-run] register ${SA_EMAIL} as a protected service account in the Caps API (1.9.0 or newer) and check that it is listed"
else
  caps_protect_runtime
fi
if [[ -f "$CAPS_KEY_FILE" ]]; then
  : >"$CAPS_KEY_FILE" 2>/dev/null || true
  rm -f "$CAPS_KEY_FILE"
fi

maybe_align_hub_caps_timezone || warn "hub Caps API timezone alignment skipped; continuing AI Control Plane deployment"

# ------------------------------------------------------------------------------- 5. secrets
add_secret_version() {  # add_secret_version SECRET_NAME VALUE
  local secret="$1" value="$2" attempt
  for attempt in 1 2 3 4; do
    if printf '%s' "$value" | gcloud secrets versions add "$secret" --project "$PROJECT_ID" --data-file=- >/dev/null; then
      return 0
    fi
    [[ $attempt -lt 4 ]] && sleep 4
  done
  return 1
}

log "5/8 Session signing key (Secret Manager: ${SESSION_SECRET_NAME})"
ensure_secret_created "$SESSION_SECRET_NAME" "$PROJECT_ID" "$REGION"
if [[ "$DRY_RUN" == "1" ]]; then
  info "[dry-run] ensure ${SESSION_SECRET_NAME} has an active secret version"
else
  if [[ -z "$(gcloud secrets versions list "$SESSION_SECRET_NAME" --project "$PROJECT_ID" --filter='state=ENABLED' --limit 1 --format='value(name)' 2>/dev/null || true)" ]]; then
    _SESSION_VAL="$(python3 -c 'import secrets,sys; sys.stdout.write(secrets.token_urlsafe(48))')"
    add_secret_version "$SESSION_SECRET_NAME" "$_SESSION_VAL"
    unset _SESSION_VAL
    info "created secret version"
  fi
fi
run retry gcloud secrets add-iam-policy-binding "$SESSION_SECRET_NAME" --project "$PROJECT_ID" \
  --member "serviceAccount:${SA_EMAIL}" --role roles/secretmanager.secretAccessor --condition=None >/dev/null
if [[ "$ACCESS_MODE" == "google" ]]; then
  run retry gcloud secrets add-iam-policy-binding "$SESSION_SECRET_NAME" --project "$PROJECT_ID" \
    --member "serviceAccount:${BRIDGE_SA}" --role roles/secretmanager.secretAccessor --condition=None >/dev/null
fi
SECRETS="SESSION_SECRET=${SESSION_SECRET_NAME}:latest"

if [[ "$ACCESS_MODE" == "google_oauth" ]]; then
  if [[ -n "$OAUTH_CLIENT_JSON" && -f "$OAUTH_CLIENT_JSON" ]]; then
    info "OAuth client ${OAUTH_CLIENT_ID} (direct Google OAuth; bypassing Cloud Run managed IAP)"
    ensure_secret_created "$OAUTH_SECRET_NAME" "$PROJECT_ID" "$REGION"
    if [[ "$DRY_RUN" == "1" ]]; then
      info "[dry-run] add the client secret from ${OAUTH_CLIENT_JSON} as a new version of ${OAUTH_SECRET_NAME} (secret masked)"
    else
      _OAUTH_VAL="$(python3 -c 'import json,sys; sys.stdout.write(json.load(open(sys.argv[1], encoding="utf-8"))["web"]["client_secret"])' "$OAUTH_CLIENT_JSON")"
      add_secret_version "$OAUTH_SECRET_NAME" "$_OAUTH_VAL"
      unset _OAUTH_VAL
    fi
    run retry gcloud secrets add-iam-policy-binding "$OAUTH_SECRET_NAME" --project "$PROJECT_ID" \
      --member "serviceAccount:${SA_EMAIL}" --role roles/secretmanager.secretAccessor --condition=None >/dev/null
    SECRETS="${SECRETS},GOOGLE_OAUTH_CLIENT_SECRET=${OAUTH_SECRET_NAME}:latest"
  elif [[ -n "$OAUTH_CLIENT_ID" ]] && { [[ "$DRY_RUN" == "1" ]] || gcloud secrets describe "$OAUTH_SECRET_NAME" --project "$PROJECT_ID" >/dev/null 2>&1; }; then
    info "OAuth client ${OAUTH_CLIENT_ID} (reusing Secret Manager secret ${OAUTH_SECRET_NAME})"
    run retry gcloud secrets add-iam-policy-binding "$OAUTH_SECRET_NAME" --project "$PROJECT_ID" \
      --member "serviceAccount:${SA_EMAIL}" --role roles/secretmanager.secretAccessor --condition=None >/dev/null
    SECRETS="${SECRETS},GOOGLE_OAUTH_CLIENT_SECRET=${OAUTH_SECRET_NAME}:latest"
  else
    die "ACCESS_MODE=google_oauth requires --oauth-client-json FILE or an existing Secret Manager secret ${OAUTH_SECRET_NAME}"
  fi
elif [[ -n "$GOOGLE_OAUTH_CLIENT_ID" ]] && gcloud secrets describe "$OAUTH_SECRET_NAME" --project "$PROJECT_ID" >/dev/null 2>&1; then
  info "OAuth client ${GOOGLE_OAUTH_CLIENT_ID} (using Secret Manager secret ${OAUTH_SECRET_NAME})"
  run retry gcloud secrets add-iam-policy-binding "$OAUTH_SECRET_NAME" --project "$PROJECT_ID" \
    --member "serviceAccount:${SA_EMAIL}" --role roles/secretmanager.secretAccessor --condition=None >/dev/null
  SECRETS="${SECRETS},GOOGLE_OAUTH_CLIENT_SECRET=${OAUTH_SECRET_NAME}:latest"
fi

# Google OAuth client connected later by an administrator (Settings > Access control), with no redeployment: lets
# accounts outside the organization sign in with Google (IAP's Google-managed client admits the organization's own
# accounts only). The dashboard adds the client secret as a version of this secret and reads it by exact version; its
# service account may add, read and retire versions of this one secret and nothing else. Not used when the deployment
# itself sets the OAuth client (ACCESS_MODE google_oauth or GOOGLE_OAUTH_CLIENT_ID).
OAUTH_CONNECT_SECRET=""
if [[ ("$ACCESS_MODE" == "google" || "$ACCESS_MODE" == "password") && "$SECRETS" != *GOOGLE_OAUTH_CLIENT_SECRET=* ]]; then
  if ensure_secret_created "$OAUTH_CONNECT_SECRET_NAME" "$PROJECT_ID" "$REGION"; then
    OAUTH_CONNECT_OK=1
    for role in roles/secretmanager.secretVersionManager roles/secretmanager.secretAccessor; do
      run retry gcloud secrets add-iam-policy-binding "$OAUTH_CONNECT_SECRET_NAME" --project "$PROJECT_ID" \
        --member "serviceAccount:${SA_EMAIL}" --role "$role" --condition=None >/dev/null || OAUTH_CONNECT_OK=0
    done
    if [[ "$OAUTH_CONNECT_OK" == "1" ]]; then
      OAUTH_CONNECT_SECRET="projects/${PROJECT_ID}/secrets/${OAUTH_CONNECT_SECRET_NAME}"
      info "Google OAuth client connection ready (Settings > Access control; secret ${OAUTH_CONNECT_SECRET_NAME})"
    else
      warn "the dashboard's service account could not be granted access to ${OAUTH_CONNECT_SECRET_NAME}: connecting a Google OAuth client in Settings > Access control stays unavailable (Google sign-in through IAP and ID/password sign-in work)"
    fi
  else
    warn "secret ${OAUTH_CONNECT_SECRET_NAME} could not be created: connecting a Google OAuth client in Settings > Access control stays unavailable (Google sign-in through IAP and ID/password sign-in work)"
  fi
fi

# Built-in 'admin' account: a fresh deployment (the secret has no enabled version) gets a random one-time initial
# password, generated here and stored only in Secret Manager; its value is never printed (the summary shows the command
# that reads it). The "acp-init-" prefix tells the application to force a password change at the first sign-in.
# Existing deployments keep their secret untouched. Only the dashboard service reads it (not the sign-in bridge).
ensure_secret_created "$ADMIN_SECRET_NAME" "$PROJECT_ID" "$REGION"
if [[ "$DRY_RUN" == "1" ]]; then
  info "[dry-run] ensure ${ADMIN_SECRET_NAME} holds an initial admin password (fresh installs get a random one-time password, changed on first sign-in)"
else
  if [[ -z "$(gcloud secrets versions list "$ADMIN_SECRET_NAME" --project "$PROJECT_ID" --filter='state=ENABLED' --limit 1 --format='value(name)' 2>/dev/null || true)" ]]; then
    _ADMIN_PW_VAL="acp-init-$(python3 -c 'import secrets,sys; sys.stdout.write(secrets.token_urlsafe(24))')"
    [[ ${#_ADMIN_PW_VAL} -ge 41 ]] || die "could not generate a random initial admin password (python3 secrets)"
    add_secret_version "$ADMIN_SECRET_NAME" "$_ADMIN_PW_VAL" || die "could not store the initial admin password in ${ADMIN_SECRET_NAME}"
    unset _ADMIN_PW_VAL
    info "generated a random one-time password for the built-in 'admin' account in ${ADMIN_SECRET_NAME} (not shown; mandatory password change on first sign-in)"
  elif [[ "$(gcloud secrets versions access latest --secret "$ADMIN_SECRET_NAME" --project "$PROJECT_ID" 2>/dev/null || true)" == "admin" ]]; then
    warn "${ADMIN_SECRET_NAME} still holds the well-known initial password 'admin' (set by an earlier installer) and it was never changed: anyone who can reach the dashboard can take the built-in admin account. Sign in and change it now, or replace it: python3 -c 'import secrets,sys; sys.stdout.write(\"acp-init-\"+secrets.token_urlsafe(24))' | gcloud secrets versions add ${ADMIN_SECRET_NAME} --project ${PROJECT_ID} --data-file=- ; then run this installer again"
  fi
fi
run retry gcloud secrets add-iam-policy-binding "$ADMIN_SECRET_NAME" --project "$PROJECT_ID" \
  --member "serviceAccount:${SA_EMAIL}" --role roles/secretmanager.secretAccessor --condition=None >/dev/null
# Scoped ONLY to the initial admin password secret so the app can retire version 1 once the admin sets a real password.
run retry gcloud secrets add-iam-policy-binding "$ADMIN_SECRET_NAME" --project "$PROJECT_ID" \
  --member "serviceAccount:${SA_EMAIL}" --role roles/secretmanager.secretVersionManager --condition=None >/dev/null
MAIN_SECRETS="${SECRETS},ADMIN_INITIAL_PASSWORD=${ADMIN_SECRET_NAME}:latest"
# Caps API key (stored in step 1): only the dashboard's runtime service account may read it, on this secret only; it
# reaches the service as the CAPS_API_KEY environment variable (Secret Manager mount), never as a plain value.
run retry gcloud secrets add-iam-policy-binding "$CAPS_KEY_SECRET_NAME" --project "$PROJECT_ID" \
  --member "serviceAccount:${SA_EMAIL}" --role roles/secretmanager.secretAccessor --condition=None >/dev/null
MAIN_SECRETS="${MAIN_SECRETS},CAPS_API_KEY=${CAPS_KEY_SECRET_NAME}:latest"
ADMIN_PW_CMD="gcloud secrets versions access latest --secret=${ADMIN_SECRET_NAME} --project=${PROJECT_ID}"

# ------------------------------------------------------------------------------- 6. data sources & auto-detection
log "6/8 Data sources: audit log routing, Data Access logs, Gemini Enterprise & Gemini Platform"
if [[ -z "$ORGANIZATION_NAME" || "$ORGANIZATION_NAME" == "Your Organization" ]]; then
  DETECTED_ORG="$(auto_detect_org_name "$PROJECT_ID")"
  if [[ -n "$DETECTED_ORG" ]]; then
    ORGANIZATION_NAME="$DETECTED_ORG"
    info "auto-detected organization/workspace name: ${ORGANIZATION_NAME}"
  fi
fi

if [[ -z "$AGENT_ENGINE_REGIONS" || -z "$AI_LOCATION" ]]; then
  AI_LOC_PAIR="$(auto_detect_ai_locations "$PROJECT_ID" "$REGION")"
  [[ -n "$AGENT_ENGINE_REGIONS" ]] || AGENT_ENGINE_REGIONS="${AI_LOC_PAIR%%|*}"
  [[ -n "$AI_LOCATION" ]] || AI_LOCATION="${AI_LOC_PAIR#*|}"
  info "Gemini Platform endpoints: Agent Engine=${AGENT_ENGINE_REGIONS}, AI location=${AI_LOCATION}"
fi

# HUB_GE_FOUND: 1 = a Gemini Enterprise app or license configuration exists in the hub, 0 = none found,
# empty = not looked up here (DISCOVERY_ENGINE_LOCATIONS was configured). Read by the final summary.
HUB_GE_FOUND=""
if [[ -z "$DISCOVERY_ENGINE_LOCATIONS" ]]; then
  DISCOVERY_ENGINE_LOCATIONS="$(ge_locations "$PROJECT_ID")"
  if [[ -n "$DISCOVERY_ENGINE_LOCATIONS" ]]; then
    HUB_GE_FOUND=1
    info "Gemini Enterprise locations: ${DISCOVERY_ENGINE_LOCATIONS} (detected)"
  else
    HUB_GE_FOUND=0
    DISCOVERY_ENGINE_LOCATIONS="global"
    info "no Gemini Enterprise app or license found yet: using DISCOVERY_ENGINE_LOCATIONS=global"
  fi
fi

if [[ "$CREATE_LOG_SINK" == "true" ]]; then
  ensure_ai_log_sink "$PROJECT_ID" "$AUDIT_DATASET" "$DATASET_LOCATION" "${SERVICE_NAME}-ai-logs"
  if [[ "$DRY_RUN" != "1" ]]; then
    retry grant_dataset_role "$PROJECT_ID" "$AUDIT_DATASET" WRITER "$SA_EMAIL" >/dev/null 2>&1 || true
  fi
else
  info "sink skipped (CREATE_LOG_SINK=false): the dashboard reads the existing dataset ${AUDIT_DATASET}"
fi
AUDIT_DATASET_DISPLAY_LOC="$DATASET_LOCATION"
LINKED_DATASET_LOCATION="$DATASET_LOCATION"
if [[ "$DRY_RUN" != "1" ]]; then
  ACTUAL_AUDIT_LOC="$(dataset_location_of "$PROJECT_ID" "$AUDIT_DATASET" || true)"
  if [[ -n "$ACTUAL_AUDIT_LOC" ]]; then
    AUDIT_DATASET_DISPLAY_LOC="$ACTUAL_AUDIT_LOC"
    if [[ "$DATASET_LOCATION_EXPLICIT" != "1" && "$(printf '%s' "$ACTUAL_AUDIT_LOC" | tr '[:upper:]' '[:lower:]')" != "$(printf '%s' "$DATASET_LOCATION" | tr '[:upper:]' '[:lower:]')" ]]; then
      LINKED_DATASET_LOCATION="$ACTUAL_AUDIT_LOC"
      info "existing hub audit dataset ${PROJECT_ID}:${AUDIT_DATASET} is in ${ACTUAL_AUDIT_LOC}; new linked-project audit datasets will prefer ${ACTUAL_AUDIT_LOC}"
    fi
  fi
fi
if [[ "$ENABLE_DATA_ACCESS_LOGS" == "true" ]]; then
  enable_data_access_logs "$PROJECT_ID"
else
  info "Data Access audit logs unchanged (ENABLE_DATA_ACCESS_LOGS=false)"
fi
if [[ "$ENABLE_GE_OBSERVABILITY" == "true" ]]; then
  ensure_ge_observability "$PROJECT_ID" "$DISCOVERY_ENGINE_LOCATIONS" "$GE_PROMPT_LOGGING"
else
  info "Gemini Enterprise observability unchanged (ENABLE_GE_OBSERVABILITY=false)"
fi
if [[ ${#CLEAN_LINKED[@]} -gt 0 && "$PREPARE_LINKED_PROJECTS" == "true" ]]; then
  for lp in "${CLEAN_LINKED[@]}"; do
    if [[ -n "${DATASET_KMS_KEY_EFFECTIVE-}" && "$CREATE_LOG_SINK" == "true" ]]; then
      _acp_grant_bq_cmek "$lp" "$DATASET_KMS_KEY_EFFECTIVE" "$PROJECT_ID" 1 || true
    fi
    prepare_linked_project_telemetry "$lp" "$AUDIT_DATASET" "$LINKED_DATASET_LOCATION" "${SERVICE_NAME}-ai-logs" \
      "$CREATE_LOG_SINK" "$ENABLE_DATA_ACCESS_LOGS" "$ENABLE_GE_OBSERVABILITY" "$GE_PROMPT_LOGGING" "$DATASET_LOCATION"
  done
fi

# ------------------------------------------------------------------------------- 7. deploy
log "7/8 Deploying Cloud Run"
DEPLOY_START_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
# validate_env_kv KEY VALUE: rejects the ^##^ --set-env-vars delimiter, CR/LF newlines, and invalid variable names
# (never prints VALUE so secret-bearing fields such as OAUTH_CONNECT_SECRET cannot leak).
validate_env_kv() {
  local key="$1" val="${2-}"
  [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || die "invalid environment variable name: ${key}"
  [[ "$key" != *"##"* && "$val" != *"##"* ]] \
    || die "environment variable ${key} contains '##', which conflicts with the Cloud Run --set-env-vars delimiter (^##^)"
  [[ "$key" != *$'\n'* && "$key" != *$'\r'* && "$val" != *$'\n'* && "$val" != *$'\r'* ]] \
    || die "environment variable ${key} contains a newline, which is not supported in --set-env-vars"
}
ENV_VARS="^##^"
_ENV_FIRST=1
add_env_required() {
  validate_env_kv "$1" "${2-}"
  if [[ "$_ENV_FIRST" == "1" ]]; then ENV_VARS+="$1=${2-}"; _ENV_FIRST=0; else ENV_VARS+="##$1=${2-}"; fi
  return 0
}
add_env() {
  validate_env_kv "$1" "${2-}"
  [[ -n "${2-}" ]] || return 0
  if [[ "$_ENV_FIRST" == "1" ]]; then ENV_VARS+="$1=$2"; _ENV_FIRST=0; else ENV_VARS+="##$1=$2"; fi
  return 0
}
add_env_required PROJECT_ID "$PROJECT_ID"
add_env_required AUDIT_PROJECT "${AUDIT_PROJECT:-$PROJECT_ID}"
add_env_required AUDIT_DATASET_ID "$AUDIT_DATASET"
add_env_required WORKSPACE_TIMEZONE "$WORKSPACE_TIMEZONE"
add_env_required ORGANIZATION_NAME "$ORGANIZATION_NAME"
add_env_required DEFAULT_LOCALE "$DEFAULT_LOCALE"
add_env_required ADMIN_EMAILS "$ADMIN_EMAILS"
add_env_required SETTINGS_BUCKET "$SETTINGS_BUCKET"
add_env_required DISCOVERY_ENGINE_LOCATIONS "$DISCOVERY_ENGINE_LOCATIONS"
add_env_required AGENT_ENGINE_REGIONS "$AGENT_ENGINE_REGIONS"
add_env PRODUCT_NAME "$PRODUCT_NAME"
add_env DISABLED_MODULES "$DISABLED_MODULES"
add_env SCAN_PROJECTS "$NORMALIZED_SCAN_PROJECTS"
add_env SCAN_ALL_PROJECTS "$SCAN_ALL_PROJECTS"
add_env BILLING_PROJECT_ID "$BILLING_PROJECT_ID"
add_env BILLING_DATASET_ID "$BILLING_DATASET"
add_env BILLING_TABLE_ID "$BILLING_TABLE"
add_env BILLING_ACCOUNT_ID "$BILLING_ACCOUNT_ID"
add_env AI_DEFAULT_MODEL "$AI_DEFAULT_MODEL"
add_env AI_LOCATION "$AI_LOCATION"
add_env ALLOWED_USERS "$ALLOWED_USERS"
[[ "$ACCESS_MODE" == "google_oauth" ]] || add_env GOOGLE_OAUTH_CLIENT_ID "$GOOGLE_OAUTH_CLIENT_ID"
add_env GOOGLE_OAUTH_REDIRECT_URI "$GOOGLE_OAUTH_REDIRECT_URI"
add_env GOOGLE_OAUTH_START_URL "$GOOGLE_OAUTH_START_URL"
add_env OAUTH_CONNECT_SECRET "$OAUTH_CONNECT_SECRET"   # secret for an OAuth client connected in Settings > Access control
if [[ "$GUEST_ACCESS" == "true" ]]; then
  add_env GUEST_ACCESS true
  add_env GUEST_REDACT_TERMS "$GUEST_REDACT_TERMS"
  warn "guest access is on: anyone with the link can browse read-only, identifiers hidden (demo use only)"
fi
# Caps API base URL (its key is the CAPS_API_KEY secret mount). ENFORCEMENT_BACKEND, DENY_ATTACHMENT, ENFORCEMENT_JOB,
# USAGE_EVENTS_SUBSCRIPTION and SCHEDULER_INVOKERS of earlier releases are not set any more; --set-env-vars replaces
# every variable of the service, so an update also takes them off an existing service.
add_env CAPS_API_BASE_URL "$CAPS_API_BASE_URL"
add_env CAPS_API_PROJECT "$CAPS_API_PROJECT"
# Attach Google OIDC ID tokens in X-Serverless-Authorization when calling Caps API under Cloud Run Invoker IAM.
_caps_invoker_mode="$(trim_ws "${CAPS_API_INVOKER_IAM:-}" | tr '[:upper:]' '[:lower:]')"
if [[ -z "$_caps_invoker_mode" ]]; then
  if [[ "$ORGPOL_REQUIRE_INVOKER_IAM" == "1" ]]; then
    _caps_invoker_mode="true"
  else
    _caps_invoker_mode="auto"
  fi
fi
case "$_caps_invoker_mode" in
  auto|true|false) ;;
  *) die "CAPS_API_INVOKER_IAM must be auto, true or false (got '${_caps_invoker_mode}')" ;;
esac
add_env CAPS_API_INVOKER_IAM "$_caps_invoker_mode"
# The maintenance tick authenticates as this deployment's own service account.
add_env RUNTIME_SERVICE_ACCOUNT "$SA_EMAIL"
add_env PRICING_SYNC_TIME "$PRICING_SYNC_TIME"
add_env PRICING_CURRENCY "$PRICING_CURRENCY"
add_env TELEMETRY_AI_MODEL "$TELEMETRY_AI_MODEL"
add_env TELEMETRY_DATASET "$TELEMETRY_DATASET"
add_env TELEMETRY_DATASET_LOCATION "$DATASET_LOCATION"   # routed telemetry stays in the allowed region
# Primary domain of the project's organization: IAP's Google-managed OAuth client admits only its accounts, so the
# sign-in bridge allows it and the sign-in page names it. Empty when the organization cannot be read.
[[ -n "$IAP_ORG_DOMAIN" ]] || IAP_ORG_DOMAIN="$(iap_org_domain "$PROJECT_ID")"
[[ -n "$IAP_ORG_DOMAIN" ]] && info "organization domain: ${IAP_ORG_DOMAIN}"
add_env IAP_ORG_DOMAIN "$IAP_ORG_DOMAIN"
# --set-env-vars / --set-secrets replace every variable of the service (that is how settings of earlier releases go
# away). Variables someone set on the running dashboard by hand are not the installer's to drop: they are carried over
# (and listed), retired ones of earlier releases are removed on purpose, and one that cannot be carried over is named.
EXTRA_SECRETS=""
if [[ "$EXISTING_IN_REGION" == "1" ]]; then
  _kept=()
  _dropped=()
  for _pair in ${EXISTING_EXTRA_ENV[@]+"${EXISTING_EXTRA_ENV[@]}"}; do
    if [[ "$_pair" == *"##"* || "$_pair" == *$'\n'* || "$_pair" == *$'\r'* ]]; then
      _dropped+=("${_pair%%=*}")
    else
      ENV_VARS+="##${_pair}"
      _kept+=("${_pair%%=*}")
    fi
  done
  for _pair in ${EXISTING_EXTRA_SECRETS[@]+"${EXISTING_EXTRA_SECRETS[@]}"}; do
    if [[ "$_pair" == *,* ]]; then
      _dropped+=("${_pair%%=*}")
    else
      EXTRA_SECRETS+=",${_pair}"
      _kept+=("${_pair%%=*}")
    fi
  done
  if [[ ${#_kept[@]} -gt 0 ]]; then
    info "kept variables set on ${SERVICE_NAME} outside the installer: ${_kept[*]}"
    guide_auto "설치 스크립트 밖에서 추가된 Cloud Run 환경 변수 유지: ${_kept[*]}"
  fi
  if [[ ${#_dropped[@]} -gt 0 ]]; then
    warn "these variables set on ${SERVICE_NAME} by hand cannot be carried over and are removed by this update: ${_dropped[*]} (set them again after the update with gcloud run services update ${SERVICE_NAME} --region ${REGION} --update-env-vars ...) [한국어] 수동 추가 환경 변수가 이번 업데이트로 제거됩니다: ${_dropped[*]}"
  fi
  if [[ ${#EXISTING_RETIRED[@]} -gt 0 ]]; then
    info "removed variables of earlier releases: ${EXISTING_RETIRED[*]}"
    guide_auto "이전 버전의 폐기된 환경 변수 정리: ${EXISTING_RETIRED[*]}"
  fi
fi
MAIN_SECRETS+="${EXTRA_SECRETS}"
COMMON=(--image "$IMAGE" --project "$PROJECT_ID" --region "$REGION" --cpu-boost --quiet)
[[ -n "${INGRESS:-}" ]] && COMMON+=(--ingress "$INGRESS")
[[ -n "${REGION_KMS_KEY-}" ]] && COMMON+=(--key "$REGION_KMS_KEY")
[[ -n "$ORGPOL_BINAUTHZ" ]] && COMMON+=(--binary-authorization "$ORGPOL_BINAUTHZ")
[[ -n "$VPC_NETWORK" ]] && COMMON+=(--network "$VPC_NETWORK" --subnet "$VPC_SUBNET" --vpc-egress "$VPC_EGRESS")
MAIN=("${COMMON[@]}" --service-account "$SA_EMAIL" --session-affinity)  # sticky sessions keep the per-instance Caps cache warm for one admin
BRIDGE_NET_ARGS=()
if [[ "$CLEAR_VPC_NETWORK" == "1" && -z "$VPC_NETWORK" ]]; then
  if gcloud run services describe "$SERVICE_NAME" --project "$PROJECT_ID" --region "$REGION" >/dev/null 2>&1; then
    MAIN+=(--clear-network)
    info "clearing Direct VPC egress on existing Cloud Run service ${SERVICE_NAME} (--clear-network)"
  fi
  if [[ "$ACCESS_MODE" == "google" ]] && gcloud run services describe "$BRIDGE_NAME" --project "$PROJECT_ID" --region "$REGION" >/dev/null 2>&1; then
    BRIDGE_NET_ARGS=(--clear-network)
    info "clearing Direct VPC egress on existing sign-in bridge ${BRIDGE_NAME} (--clear-network)"
  fi
fi

RUN_DEPLOY_HELP="$(gcloud run deploy --help 2>&1 || true)"
NO_IAP_ARGS=()
[[ "$RUN_DEPLOY_HELP" == *"--no-iap"* || "$RUN_DEPLOY_HELP" == *"--iap"* || "$RUN_DEPLOY_HELP" == *"--[no-]iap"* ]] && NO_IAP_ARGS=(--no-iap)
INVOKER_CHECK_ARGS=()
[[ "$RUN_DEPLOY_HELP" == *"--invoker-iam-check"* || "$RUN_DEPLOY_HELP" == *"--no-invoker-iam-check"* || "$RUN_DEPLOY_HELP" == *"--[no-]invoker-iam-check"* ]] && INVOKER_CHECK_ARGS=(--invoker-iam-check)

EFFECTIVE_ACCESS_MODE="$ACCESS_MODE"
IAP_FALLBACK=0

# Detects Direct VPC / Shared VPC / subnet / compute.networkUser failures so we fail fast with exact remediation
# instead of misleadingly falling back to ID/password or burning 60s in IAP retries.
is_vpc_deploy_error() {
  [[ -n "$VPC_NETWORK" ]] || return 1
  grep -Eiq 'compute\.networkUser|compute\.subnetworks\.|compute\.networks\.|serverless-robot-prod|subnetwork|subnet|Shared VPC|Direct VPC|network_interfaces|vpc_access|vpc-egress|not enough IP|smaller than /26|IP range.*exhaust|compute\.googleapis\.com|host project|network .* does not exist|network .* was not found' "$1" 2>/dev/null
}

die_vpc_deploy_error() {
  local err_tail host_proj="${VPC_HOST_PROJECT-}"
  [[ -n "$host_proj" ]] || host_proj="HOST_PROJECT_ID"
  err_tail="$(tail -n 10 "$1" 2>/dev/null || true)"
  rm -f "$1"
  die "Cloud Run Direct VPC / Shared VPC deployment failed for ${PROJECT_ID} (network=${VPC_NETWORK}, subnet=${VPC_SUBNET}, region=${REGION}):
${err_tail}

  Check these VPC prerequisites and re-run:
    1) Grant roles/compute.networkUser on the Host Project (or subnet) to the Cloud Run Service Agent:
         gcloud projects add-iam-policy-binding ${host_proj} --member=\"serviceAccount:${RUN_SERVICE_AGENT}\" --role=\"roles/compute.networkUser\"
    2) Verify the subnet is in region ${REGION}, has size >= /26, and has Private Google Access enabled.
    3) Ensure compute.googleapis.com is enabled on ${PROJECT_ID}.
    4) To deploy without Direct VPC egress instead (for example VPC-SC ingress exception), clear saved VPC settings:
         --vpc-network none

  [한국어 안내] Direct VPC / Shared VPC 설정 또는 권한 오류로 Cloud Run 배포를 즉시 중단했습니다.
    - Host Project(${host_proj})에 Cloud Run 서비스 에이전트(${RUN_SERVICE_AGENT})의 roles/compute.networkUser 권한을 부여하세요.
    - 서브넷이 ${REGION} 리전의 /26 이상이며 Private Google Access가 켜져 있는지 확인하세요.
    - Direct VPC 없이 배포하려면 --vpc-network none 을 넣어 다시 실행하세요."
}

# Detects transient Cloud Run network interface provisioning failures ('Failed to prepare network interface').
is_transient_network_interface_error() {
  grep -Eiq 'Failed to prepare network interface|preparing network interface' "$1" 2>/dev/null
}

die_nic_deploy_error() {
  local err_tail
  err_tail="$(tail -n 10 "$1" 2>/dev/null || true)"
  rm -f "$1"
  die "Cloud Run deployment failed after retrying transient 'Failed to prepare network interface' for ${PROJECT_ID} (region=${REGION}${VPC_NETWORK:+, network=${VPC_NETWORK}, subnet=${VPC_SUBNET}}):
${err_tail}

  If your project uses VPC-SC Ingress exceptions instead of Direct VPC egress, re-run with:
    --vpc-network none

  [한국어 안내] Cloud Run 'Failed to prepare network interface' 오류가 15초 후 재시도에서도 지속되어 배포를 중단했습니다.
    - VPC-SC Ingress 예외 방식을 사용하는 환경이라면 --vpc-network none 옵션을 추가해 다시 실행하세요.
    - Direct VPC / Shared VPC를 계속 사용한다면 서브넷 IP 여유(/26 이상) 및 Cloud Run 서비스 에이전트(${RUN_SERVICE_AGENT})의 roles/compute.networkUser 권한을 확인하세요."
}

# Runs `gcloud run deploy` capturing output to LOG_FILE.
# 1) Retries transient SERVICE_DISABLED API activation propagation errors (10s -> 20s -> 30s) on brand-new projects.
# 2) If Cloud Run fails with a transient 'Failed to prepare network interface' error, prints a clear English+Korean
#    hint, waits 15s, and retries once (stopping immediately if the retry still fails with the same error).
run_gcloud_deploy_with_nic_retry() {
  local log_file="$1" sd_retries=0 kms_retries=0 wait_s
  local -a sd_waits=(10 20 30)
  local -a kms_waits=(10 15 20 30)
  shift
  while :; do
    if gcloud run deploy "$@" 2>&1 | tee "$log_file"; then
      [[ $sd_retries -eq 0 ]] || guide_auto "Cloud Run API 활성화 전파 지연(SERVICE_DISABLED): ${sd_retries}회 자동 재시도 후 배포 성공"
      [[ $kms_retries -eq 0 ]] || guide_auto "Cloud Run KMS IAM 전파 지연(CMEK): ${kms_retries}회 자동 재시도 후 배포 성공"
      return 0
    fi
    if [[ $sd_retries -lt 3 ]] && is_service_disabled_error "$log_file"; then
      wait_s="${sd_waits[$sd_retries]}"
      sd_retries=$((sd_retries + 1))
      warn "Cloud Run API activation still propagating (SERVICE_DISABLED, attempt $((sd_retries + 1))/4); retrying in ${wait_s}s..."
      _retry_sleep "$wait_s"
      continue
    fi
    if [[ -n "${REGION_KMS_KEY-}" && $kms_retries -lt 4 ]] && is_kms_propagation_error "$log_file"; then
      wait_s="${kms_waits[$kms_retries]}"
      kms_retries=$((kms_retries + 1))
      warn "Cloud Run KMS IAM grant still propagating (retry ${kms_retries}/4); retrying in ${wait_s}s..."
      _retry_sleep "$wait_s"
      continue
    fi
    break
  done
  if is_transient_network_interface_error "$log_file"; then
    warn "Cloud Run hit a transient 'Failed to prepare network interface' error; retrying once in 15s..."
    warn "  Hint: If your project uses VPC-SC Ingress exceptions instead of Direct VPC, re-run with --vpc-network none."
    warn "  [한국어 안내] Cloud Run 네트워크 인터페이스 준비 중 일시적 오류('Failed to prepare network interface')가 발생해 15초 후 1회 재시도합니다. VPC-SC Ingress 예외 방식을 사용 중이라면 --vpc-network none 옵션을 추가해 다시 실행하세요."
    _retry_sleep 15
    if gcloud run deploy "$@" 2>&1 | tee "$log_file"; then
      guide_auto "Cloud Run 네트워크 인터페이스 일시 오류: 15초 후 자동 재시도로 배포 성공"
      return 0
    fi
    if is_transient_network_interface_error "$log_file"; then
      die_nic_deploy_error "$log_file"
    fi
  fi
  return 1
}

# Verifies that allUsers actually received roles/run.invoker after `gcloud run deploy --allow-unauthenticated`
# (gcloud can exit 0 even when Domain Restricted Sharing silently rejects the IAM policy update).
# Returns 0 when confirmed bound (or unreadable without DRS evidence), 1 when confirmed absent.
verify_run_allusers_bound() {
  local svc="$1" deploy_log="${2:-}" pol_json="" rc=0
  pol_json="$(gcloud run services get-iam-policy "$svc" --project "$PROJECT_ID" --region "$REGION" \
    --format=json 2>/dev/null)" || rc=$?
  if [[ "$rc" != "0" ]]; then
    if [[ -n "$deploy_log" ]] && grep -Eiq 'Setting IAM policy failed|allowedPolicyMemberDomains|allowedPolicyMembers|Domain restricted' "$deploy_log" 2>/dev/null; then
      return 1
    fi
    warn "could not read IAM policy of ${svc} to confirm allUsers invoker binding (continuing)"
    return 0
  fi
  if [[ "$pol_json" != *"{"* ]]; then
    if [[ -n "$deploy_log" ]] && grep -Eiq 'Setting IAM policy failed|allowedPolicyMemberDomains|allowedPolicyMembers|Domain restricted' "$deploy_log" 2>/dev/null; then
      return 1
    fi
    return 0
  fi
  python3 - "$pol_json" <<'PYAU'
import json, sys
raw = sys.argv[1]
try:
    doc = json.loads(raw[raw.index("{"):])
except ValueError:
    sys.exit(0)
for b in doc.get("bindings") or []:
    if isinstance(b, dict) and b.get("role") == "roles/run.invoker" and not b.get("condition"):
        if "allUsers" in (b.get("members") or []):
            sys.exit(0)
sys.exit(1)
PYAU
}

# Deploys the public-entry dashboard service (which enforces signed session cookies on every route).
# 1) Tries --no-invoker-iam-check (succeeds under Domain Restricted Sharing without allUsers).
# 2) Falls back to --allow-unauthenticated and verifies allUsers was actually bound (not dropped by DRS).
# 3) If enterprise org policies block BOTH (--no-invoker-iam-check AND allUsers), switches the dashboard itself to
#    Direct Cloud Run IAP (setting CLOUD_RUN_INVOKER_IAM=true because invoker IAM is enforced with no allUsers).
deploy_main_resilient() {
  local public_env="$1" deploy_log=""
  local unauth_env="${public_env}##CLOUD_RUN_INVOKER_IAM=false"
  if [[ "$DRY_RUN" == "1" ]]; then
    run gcloud run deploy "$SERVICE_NAME" "${MAIN[@]}" ${NO_IAP_ARGS[@]+"${NO_IAP_ARGS[@]}"} --no-invoker-iam-check \
      --memory "$MEMORY" --cpu "$CPU" --min-instances "$MIN_INSTANCES" --max-instances "$MAX_INSTANCES" --timeout 300 \
      --set-env-vars "$unauth_env" --set-secrets "$MAIN_SECRETS"
    return 0
  fi
  deploy_log="$(mktemp)"
  if [[ "$RUN_DEPLOY_HELP" == *"--no-invoker-iam-check"* && "$ORGPOL_REQUIRE_INVOKER_IAM" != "1" ]]; then
    if run_gcloud_deploy_with_nic_retry "$deploy_log" "$SERVICE_NAME" "${MAIN[@]}" ${NO_IAP_ARGS[@]+"${NO_IAP_ARGS[@]}"} --no-invoker-iam-check \
        --memory "$MEMORY" --cpu "$CPU" --min-instances "$MIN_INSTANCES" --max-instances "$MAX_INSTANCES" --timeout 300 \
        --set-env-vars "$unauth_env" --set-secrets "$MAIN_SECRETS"; then
      rm -f "$deploy_log"
      return 0
    fi
    is_vpc_deploy_error "$deploy_log" && die_vpc_deploy_error "$deploy_log"
    warn "--no-invoker-iam-check was rejected; retrying with --allow-unauthenticated..."
    guide_auto "Cloud Run --no-invoker-iam-check 거부 -> --allow-unauthenticated 로 자동 재시도"
  fi
  if [[ "$ORGPOL_DRS" == "1" && "$ORGPOL_REQUIRE_INVOKER_IAM" == "1" ]]; then
    info "organization policies allow neither --no-invoker-iam-check nor allUsers; deploying with Cloud Run IAP"
  elif run_gcloud_deploy_with_nic_retry "$deploy_log" "$SERVICE_NAME" "${MAIN[@]}" ${NO_IAP_ARGS[@]+"${NO_IAP_ARGS[@]}"} ${INVOKER_CHECK_ARGS[@]+"${INVOKER_CHECK_ARGS[@]}"} --allow-unauthenticated \
      --memory "$MEMORY" --cpu "$CPU" --min-instances "$MIN_INSTANCES" --max-instances "$MAX_INSTANCES" --timeout 300 \
      --set-env-vars "$unauth_env" --set-secrets "$MAIN_SECRETS"; then
    if verify_run_allusers_bound "$SERVICE_NAME" "$deploy_log"; then
      rm -f "$deploy_log"
      return 0
    fi
    warn "allUsers was NOT bound on ${SERVICE_NAME} after --allow-unauthenticated (likely blocked by Domain Restricted Sharing); switching to Direct Cloud Run IAP..."
    guide_auto "Cloud Run --allow-unauthenticated 후 allUsers 미바인딩(DRS 차단) 감지 -> Direct Cloud Run IAP 로 자동 전환"
  else
    is_vpc_deploy_error "$deploy_log" && die_vpc_deploy_error "$deploy_log"
  fi
  rm -f "$deploy_log"
  warn "organization policy blocks unauthenticated Cloud Run entry; automatically switching ${SERVICE_NAME} to Direct Cloud Run IAP..."
  local iap_env="${ENV_VARS}##AUTH_MODE=iap##IAP_AUDIENCE=/projects/${PROJECT_NUMBER}/locations/${REGION}/services/${SERVICE_NAME}##CLOUD_RUN_INVOKER_IAM=true"
  local iap_attempt iap_ok=0
  deploy_log="$(mktemp)"
  for iap_attempt in 1 2 3 4 5 6; do
    if run_gcloud_deploy_with_nic_retry "$deploy_log" "$SERVICE_NAME" "${MAIN[@]}" --iap ${INVOKER_CHECK_ARGS[@]+"${INVOKER_CHECK_ARGS[@]}"} --no-allow-unauthenticated \
        --memory "$MEMORY" --cpu "$CPU" --min-instances "$MIN_INSTANCES" --max-instances "$MAX_INSTANCES" --timeout 300 \
        --set-env-vars "$iap_env" --set-secrets "$MAIN_SECRETS"; then
      iap_ok=1
      break
    fi
    is_vpc_deploy_error "$deploy_log" && die_vpc_deploy_error "$deploy_log"
    [[ $iap_attempt -lt 6 ]] && _retry_sleep 10
  done
  rm -f "$deploy_log"
  [[ "$iap_ok" == "1" ]] || die "Cloud Run deployment failed under all access modes for ${PROJECT_ID}"
  retry gcloud run services add-iam-policy-binding "$SERVICE_NAME" --project "$PROJECT_ID" --region "$REGION" \
    --member "serviceAccount:${IAP_AGENT}" --role roles/run.invoker --condition=None >/dev/null
  local _fb_custom_ok=0
  if [[ -n "$IAP_OAUTH_CLIENT_JSON" ]]; then
    if configure_iap_custom_oauth "$PROJECT_ID" "$REGION" "$SERVICE_NAME" "$IAP_OAUTH_CLIENT_JSON"; then
      _fb_custom_ok=1
    fi
  fi
  configure_iap_access "$PROJECT_ID" "$PROJECT_NUMBER" "$REGION" "$SERVICE_NAME" gate "$IAP_MEMBERS"
  if [[ "$_fb_custom_ok" == "1" ]]; then
    IAP_OAUTH_CLIENT="custom"
    run gcloud run services update "$SERVICE_NAME" --project "$PROJECT_ID" --region "$REGION" \
      --update-env-vars "IAP_OAUTH_CLIENT=custom" --quiet \
      || warn "could not set IAP_OAUTH_CLIENT=custom on ${SERVICE_NAME}; run: gcloud run services update ${SERVICE_NAME} --project ${PROJECT_ID} --region ${REGION} --update-env-vars IAP_OAUTH_CLIENT=custom"
  fi
  grant_iap_admin_on_service "$SERVICE_NAME"
  if [[ "${BRIDGE_READY-0}" == "1" ]] \
      || { [[ "$ACCESS_MODE" == "google" ]] && gcloud run services describe "$BRIDGE_NAME" --project "$PROJECT_ID" --region "$REGION" >/dev/null 2>&1; }; then
    if gcloud run services delete "$BRIDGE_NAME" --project "$PROJECT_ID" --region "$REGION" --quiet >/dev/null 2>&1; then
      info "removed orphaned sign-in bridge ${BRIDGE_NAME} (dashboard now runs directly behind IAP)"
    else
      warn "could not remove unused sign-in bridge ${BRIDGE_NAME}; delete it manually: gcloud run services delete ${BRIDGE_NAME} --project ${PROJECT_ID} --region ${REGION} --quiet"
    fi
    BRIDGE_READY=0
  fi
  EFFECTIVE_ACCESS_MODE="iap"
  IAP_FALLBACK=1
}

BRIDGE_READY=0
case "$ACCESS_MODE" in
  google)
    info "sign-in bridge ${BRIDGE_NAME} (IAP signs users in with Google; the dashboard approves accounts)"
    validate_env_kv IAP_AUDIENCE "/projects/${PROJECT_NUMBER}/locations/${REGION}/services/${BRIDGE_NAME}"
    validate_env_kv BRIDGE_RETURN_URL "$BASE_URL"
    validate_env_kv ORGANIZATION_NAME "$ORGANIZATION_NAME"
    BRIDGE_ENV="^##^AUTH_MODE=iap##IAP_AUDIENCE=/projects/${PROJECT_NUMBER}/locations/${REGION}/services/${BRIDGE_NAME}##BRIDGE_RETURN_URL=${BASE_URL}##ORGANIZATION_NAME=${ORGANIZATION_NAME}"
    if [[ "$DRY_RUN" == "1" ]]; then
      run gcloud run deploy "$BRIDGE_NAME" "${COMMON[@]}" ${BRIDGE_NET_ARGS[@]+"${BRIDGE_NET_ARGS[@]}"} --service-account "$BRIDGE_SA" --no-allow-unauthenticated --iap \
        --memory 512Mi --cpu 1 --max-instances 3 --timeout 60 \
        --set-env-vars "$BRIDGE_ENV" \
        --set-secrets "$SECRETS"
      BRIDGE_READY=1
    else
      BRIDGE_LOG="$(mktemp)"
      for bridge_attempt in 1 2 3; do
        if run_gcloud_deploy_with_nic_retry "$BRIDGE_LOG" "$BRIDGE_NAME" "${COMMON[@]}" ${BRIDGE_NET_ARGS[@]+"${BRIDGE_NET_ARGS[@]}"} --service-account "$BRIDGE_SA" --no-allow-unauthenticated --iap \
            --memory 512Mi --cpu 1 --max-instances 3 --timeout 60 \
            --set-env-vars "$BRIDGE_ENV" \
            --set-secrets "$SECRETS"; then
          BRIDGE_READY=1
          break
        fi
        is_vpc_deploy_error "$BRIDGE_LOG" && die_vpc_deploy_error "$BRIDGE_LOG"
        if [[ $bridge_attempt -lt 3 ]] && grep -Eiq 'does not exist|serviceAccount|propagation|not ready|DEADLINE_EXCEEDED|UNAVAILABLE' "$BRIDGE_LOG" \
            && ! grep -Eiq 'organization|FAILED_PRECONDITION|not supported' "$BRIDGE_LOG"; then
          warn "sign-in bridge attempt ${bridge_attempt}/3 waiting on IAM/agent propagation; retrying in 8s..."
          _retry_sleep 8
        else
          break
        fi
      done
      rm -f "$BRIDGE_LOG"
      if [[ "$BRIDGE_READY" == "1" ]]; then
        if ! probe_iap_bridge_ready "$BRIDGE_URL"; then
          BRIDGE_READY=0
          gcloud run services delete "$BRIDGE_NAME" --project "$PROJECT_ID" --region "$REGION" --quiet >/dev/null 2>&1 || true
          warn "sign-in bridge (${BRIDGE_NAME}) returned HTTP 502 (project outside a GCP Organization has no Google-managed IAP OAuth client yet); switching to built-in ID/Password sign-in. Sign in as 'admin' and connect a Google OAuth client in Settings > Access control (no redeployment), or enable IAP once in Cloud Console and re-run deploy."
          warn "[한국어 안내] 이 프로젝트는 GCP 조직(Organization)에 속하지 않은 단독 프로젝트로 Google 관리형 IAP OAuth 클라이언트가 자동 생성되지 않습니다(HTTP 502). 우선 기본 'admin' ID/비밀번호 로그인으로 자동 전환했습니다. 로그인 후 설정 > 접근 제어 > 'Google OAuth 클라이언트'를 연결하면 재배포 없이 모든 Google 계정(Gmail 포함) 로그인이 가능합니다."
        fi
      else
        warn "sign-in bridge (${BRIDGE_NAME}) with Cloud Run IAP could not be deployed; deploying the dashboard with built-in ID/Password sign-in enabled"
      fi
    fi
    if [[ "$BRIDGE_READY" == "1" ]]; then
      run retry gcloud run services add-iam-policy-binding "$BRIDGE_NAME" --project "$PROJECT_ID" --region "$REGION" \
        --member "serviceAccount:${IAP_AGENT}" --role roles/run.invoker --condition=None >/dev/null
      if [[ -n "$IAP_OAUTH_CLIENT_JSON" ]]; then
        configure_iap_custom_oauth "$PROJECT_ID" "$REGION" "$BRIDGE_NAME" "$IAP_OAUTH_CLIENT_JSON" || true
      fi
      # Who may pass IAP to sign in (organization-wide; the dashboard approves people). Refusals are reported, and the
      # dashboard's service account may update the policy when administrators approve accounts later. Accounts outside
      # the organization need an OAuth client made in the console and connected in Settings > Access control (no
      # redeployment; OAUTH_CONNECT_SECRET above), or an ID/password account (README 5.4). Google offers no API that
      # creates such clients (IAP's OAuth Admin API is shut down).
      configure_iap_access "$PROJECT_ID" "$PROJECT_NUMBER" "$REGION" "$BRIDGE_NAME" bridge "$BRIDGE_MEMBERS"
      grant_iap_admin_on_service "$BRIDGE_NAME"
      MAIN_ENV="${ENV_VARS}##AUTH_MODE=google##SIGN_IN_BRIDGE_URL=${BRIDGE_URL}##PUBLIC_BASE_URL=${BASE_URL}"
      MAIN_ENV+="##IAP_ACCESS_RESOURCE=projects/${PROJECT_NUMBER}/iap_web/cloud_run-${REGION}/services/${BRIDGE_NAME}"
      [[ -n "${IAP_OAUTH_CLIENT:-}" ]] && MAIN_ENV+="##IAP_OAUTH_CLIENT=${IAP_OAUTH_CLIENT}"
    else
      MAIN_ENV="${ENV_VARS}##AUTH_MODE=google##PUBLIC_BASE_URL=${BASE_URL}"
    fi
    deploy_main_resilient "$MAIN_ENV"
    ;;
  password)
    deploy_main_resilient "${ENV_VARS}##AUTH_MODE=google##PUBLIC_BASE_URL=${BASE_URL}"
    ;;
  google_oauth)
    deploy_main_resilient "${ENV_VARS}##AUTH_MODE=google##GOOGLE_OAUTH_CLIENT_ID=${OAUTH_CLIENT_ID}##PUBLIC_BASE_URL=${BASE_URL}"
    ;;
  iap)
    IAP_ENV="${ENV_VARS}##AUTH_MODE=iap##IAP_AUDIENCE=/projects/${PROJECT_NUMBER}/locations/${REGION}/services/${SERVICE_NAME}##CLOUD_RUN_INVOKER_IAM=true"
    if [[ "$DRY_RUN" == "1" ]]; then
      run retry gcloud run deploy "$SERVICE_NAME" "${MAIN[@]}" --iap ${INVOKER_CHECK_ARGS[@]+"${INVOKER_CHECK_ARGS[@]}"} --no-allow-unauthenticated \
        --memory "$MEMORY" --cpu "$CPU" --min-instances "$MIN_INSTANCES" --max-instances "$MAX_INSTANCES" --timeout 300 \
        --set-env-vars "$IAP_ENV" --set-secrets "$MAIN_SECRETS"
    else
      IAP_DEPLOY_LOG="$(mktemp)"
      IAP_DEPLOY_OK=0
      for iap_attempt in 1 2 3 4 5 6; do
        if run_gcloud_deploy_with_nic_retry "$IAP_DEPLOY_LOG" "$SERVICE_NAME" "${MAIN[@]}" --iap ${INVOKER_CHECK_ARGS[@]+"${INVOKER_CHECK_ARGS[@]}"} --no-allow-unauthenticated \
            --memory "$MEMORY" --cpu "$CPU" --min-instances "$MIN_INSTANCES" --max-instances "$MAX_INSTANCES" --timeout 300 \
            --set-env-vars "$IAP_ENV" --set-secrets "$MAIN_SECRETS"; then
          IAP_DEPLOY_OK=1
          break
        fi
        is_vpc_deploy_error "$IAP_DEPLOY_LOG" && die_vpc_deploy_error "$IAP_DEPLOY_LOG"
        [[ $iap_attempt -lt 6 ]] && _retry_sleep 10
      done
      rm -f "$IAP_DEPLOY_LOG"
      [[ "$IAP_DEPLOY_OK" == "1" ]] || die "Cloud Run IAP deployment failed for ${PROJECT_ID}"
    fi
    run retry gcloud run services add-iam-policy-binding "$SERVICE_NAME" --project "$PROJECT_ID" --region "$REGION" \
      --member "serviceAccount:${IAP_AGENT}" --role roles/run.invoker --condition=None >/dev/null
    _iap_custom_ok=0
    if [[ -n "$IAP_OAUTH_CLIENT_JSON" ]]; then
      if configure_iap_custom_oauth "$PROJECT_ID" "$REGION" "$SERVICE_NAME" "$IAP_OAUTH_CLIENT_JSON"; then
        _iap_custom_ok=1
      fi
    fi
    configure_iap_access "$PROJECT_ID" "$PROJECT_NUMBER" "$REGION" "$SERVICE_NAME" gate "$IAP_MEMBERS"
    [[ "$_iap_custom_ok" == "1" ]] && IAP_OAUTH_CLIENT="custom"
    if [[ "${IAP_OAUTH_CLIENT-}" == "custom" || "${IAP_OAUTH_CLIENT-}" == "managed" ]]; then
      run gcloud run services update "$SERVICE_NAME" --project "$PROJECT_ID" --region "$REGION" \
        --update-env-vars "IAP_OAUTH_CLIENT=${IAP_OAUTH_CLIENT}" --quiet \
        || warn "could not set IAP_OAUTH_CLIENT=${IAP_OAUTH_CLIENT} on ${SERVICE_NAME}; run: gcloud run services update ${SERVICE_NAME} --project ${PROJECT_ID} --region ${REGION} --update-env-vars IAP_OAUTH_CLIENT=${IAP_OAUTH_CLIENT}"
    fi
    grant_iap_admin_on_service "$SERVICE_NAME"
    if [[ "$DRY_RUN" != "1" ]] && ! probe_iap_bridge_ready "$BASE_URL"; then
      warn "Cloud Run IAP on ${SERVICE_NAME} returned HTTP 502 (project outside a GCP Organization has no IAP OAuth client yet). Open Cloud Console > Cloud Run > ${SERVICE_NAME} > Security to initialize IAP once, or re-deploy with --access-mode google / password."
      warn "[한국어 안내] 이 프로젝트는 GCP 조직(Organization) 밖의 단독 프로젝트여서 Cloud Run IAP OAuth 클라이언트가 아직 초기화되지 않았습니다(HTTP 502). Cloud Console > Cloud Run > ${SERVICE_NAME} > 보안에서 IAP를 1회 초기화하거나, --access-mode google 또는 password로 배포하세요."
    fi
    ;;
esac

# ------------------------------------------------------------------------------- 8. scheduler & live readiness probe
log "8/8 Schedule & readiness check"
remove_scheduler_job() {  # remove_scheduler_job NAME LOCATION WHY: deletes a scheduler job of an earlier deployment
  gcloud scheduler jobs describe "$1" --project "$PROJECT_ID" --location "$2" >/dev/null 2>&1 || return 0
  if [[ "$DRY_RUN" == "1" ]]; then
    info "[dry-run] remove scheduler job $1 ($3)"
  elif gcloud scheduler jobs delete "$1" --project "$PROJECT_ID" --location "$2" --quiet >/dev/null 2>&1; then
    info "removed scheduler job $1 ($3)"
  else
    warn "could not remove scheduler job $1 ($3); delete it in Cloud Scheduler"
  fi
  return 0
}
# The retired local enforcement engine (enforcer Cloud Run job and its schedule, the -enforce scheduler, real-time
# Pub/Sub push and its log sinks, organization deny roles, marker roles) is not set up any more: the Caps API enforces
# caps. Resources an earlier release created are never deleted here; the end of this step lists the ones it finds.

# Maintenance tick: daily official price/FX check at pricing.sync_time (Settings > Data collection and cost), the
# telemetry route budget guard, Caps credit runs and (one more release) the release of leftover marker roles. It
# replaces the earlier fixed-time pricing job, which is removed when found.
MAINT_JOB="${SERVICE_NAME}-maintenance"
MAINT_URL="${BASE_URL}/api/v1/system/maintenance"
LEGACY_PRICING_JOB="${SERVICE_NAME}-pricing-sync"
if [[ "$MAINTENANCE_SCHEDULE" != "off" && "$EFFECTIVE_ACCESS_MODE" != "iap" ]]; then
  if [[ "$DRY_RUN" == "1" ]]; then
    info "[dry-run] scheduler job ${MAINT_JOB}: ${MAINTENANCE_SCHEDULE} -> ${MAINT_URL} (OIDC ${SA_EMAIL})"
  else
    MAINT_ARGS=(--project "$PROJECT_ID" --location "$REGION" --schedule "$MAINTENANCE_SCHEDULE"
      --time-zone "Etc/UTC" --uri "$MAINT_URL" --http-method POST --message-body '{}'
      --oidc-service-account-email "$SA_EMAIL" --oidc-token-audience="${BASE_URL}"
      --attempt-deadline 300s --max-retry-attempts 1 --quiet)
    gcloud run services add-iam-policy-binding "$SERVICE_NAME" --project "$PROJECT_ID" --region "$REGION" \
      --member "serviceAccount:${SA_EMAIL}" --role roles/run.invoker --condition=None --quiet >/dev/null 2>&1 || true
    if gcloud scheduler jobs describe "$MAINT_JOB" --project "$PROJECT_ID" --location "$REGION" >/dev/null 2>&1; then
      run retry_quiet gcloud scheduler jobs update http "$MAINT_JOB" "${MAINT_ARGS[@]}" --update-headers Content-Type=application/json >/dev/null \
        && info "job ${MAINT_JOB}: ${MAINTENANCE_SCHEDULE} -> ${MAINT_URL}" \
        || warn "could not update ${MAINT_JOB}; the in-process monitor still runs scheduled work while an instance is up"
    else
      run retry_quiet gcloud scheduler jobs create http "$MAINT_JOB" "${MAINT_ARGS[@]}" --headers Content-Type=application/json >/dev/null \
        && info "job ${MAINT_JOB}: ${MAINTENANCE_SCHEDULE} -> ${MAINT_URL}" \
        || warn "could not create ${MAINT_JOB}; the in-process monitor still runs scheduled work while an instance is up"
    fi
  fi
elif [[ "$EFFECTIVE_ACCESS_MODE" == "iap" ]]; then
  remove_scheduler_job "$MAINT_JOB" "$REGION" "IAP blocks Cloud Scheduler calls"
  info "maintenance schedule: IAP blocks Cloud Scheduler calls; scheduled work runs in-process while an instance is up (use ACCESS_MODE google, google_oauth or password for a reliable schedule)"
else
  remove_scheduler_job "$MAINT_JOB" "$REGION" "MAINTENANCE_SCHEDULE=off"
  info "maintenance schedule: off (MAINTENANCE_SCHEDULE=off); run the price check from the FinOps page"
fi
if [[ "$DRY_RUN" != "1" ]] && gcloud scheduler jobs describe "$LEGACY_PRICING_JOB" --project "$PROJECT_ID" --location "$REGION" >/dev/null 2>&1; then
  gcloud scheduler jobs delete "$LEGACY_PRICING_JOB" --project "$PROJECT_ID" --location "$REGION" --quiet >/dev/null 2>&1 \
    && info "removed ${LEGACY_PRICING_JOB} (replaced by ${MAINT_JOB})" || true
fi

if [[ "$DRY_RUN" != "1" ]]; then
  HTTP_CODE="000"
  for _probe_attempt in 1 2 3; do
    HTTP_CODE="$(python3 - "${BASE_URL}/api/v1/auth/state" <<'PYPROBE' || echo "000"
import sys, urllib.error, urllib.request
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None
opener = urllib.request.build_opener(NoRedirect)
try:
    with opener.open(urllib.request.Request(sys.argv[1]), timeout=15) as r:
        print(r.status)
except urllib.error.HTTPError as e:
    print(e.code)
except Exception:
    print("000")
PYPROBE
)"
    if [[ "$HTTP_CODE" == "200" || "$HTTP_CODE" == "302" || "$HTTP_CODE" == "401" ]]; then
      break
    fi
    [[ $_probe_attempt -lt 3 ]] && _retry_sleep 5
  done
  if [[ "$HTTP_CODE" == "200" || "$HTTP_CODE" == "302" || "$HTTP_CODE" == "401" ]]; then
    info "live readiness verified (${BASE_URL} responded HTTP ${HTTP_CODE})"
  elif [[ "$HTTP_CODE" == "404" && -n "${INGRESS:-}" && "$INGRESS" != "all" ]]; then
    info "readiness probe from this environment returned HTTP 404 (expected with --ingress=${INGRESS}; reach ${BASE_URL} via your HTTPS Load Balancer or internal VPC)"
  else
    warn "readiness probe ${BASE_URL}/api/v1/auth/state returned HTTP ${HTTP_CODE}; if the dashboard does not open, inspect Cloud Run logs: gcloud run services logs read ${SERVICE_NAME} --project ${PROJECT_ID} --region ${REGION} --limit 50"
  fi
  if [[ "$MAINTENANCE_SCHEDULE" != "off" && "$EFFECTIVE_ACCESS_MODE" != "iap" ]]; then
    if gcloud scheduler jobs run "$MAINT_JOB" --project "$PROJECT_ID" --location "$REGION" --quiet >/dev/null 2>&1; then
      info "triggered initial maintenance (${MAINT_JOB}: official pricing sync + telemetry discovery)"
    fi
  fi
  # VPC Service Controls can refuse the dashboard's own calls too (settings in Cloud Storage, BigQuery, Gemini
  # Enterprise, Gemini Platform). Skip the long wait when Cloud Run egresses through a VPC (Case 1/2); without a VPC
  # (Case 3), wait for audit logs inside a known perimeter (120s) or when a Cloud Build private worker pool signals a
  # likely perimeter without ACM Policy Reader access (60s).
  VPCSC_WAIT=0
  VPCSC_LIKELY=0
  if [[ -z "$VPC_NETWORK" ]]; then
    if [[ -n "$VPCSC_RESTRICTED" || "$BUILD_VPCSC" == "1" ]]; then
      VPCSC_WAIT=120
      VPCSC_LIKELY=1
    elif [[ -n "$CLOUD_BUILD_WORKER_POOL" ]]; then
      VPCSC_WAIT=60
      VPCSC_LIKELY=1
    fi
  fi
  VPCSC_BRIDGE_SA=""
  [[ "$BRIDGE_READY" == "1" ]] && VPCSC_BRIDGE_SA="$BRIDGE_SA"
  vpcsc_runtime_check "$PROJECT_ID" "$PROJECT_NUMBER" "$SA_EMAIL" "$VPCSC_WAIT" "$DEPLOY_START_UTC" "$VPCSC_BRIDGE_SA" "$VPCSC_LIKELY"
fi

log "Deployment complete: ${PROJECT_ID}"
case "$EFFECTIVE_ACCESS_MODE" in
  iap) info "Dashboard URL : ${BASE_URL} (Google IAP sign-in)" ;;
  password) info "Dashboard URL : ${BASE_URL}/login (ID/Password sign-in: account 'admin')" ;;
  google)
    if [[ "$BRIDGE_READY" == "1" ]]; then
      info "Dashboard URL : ${BASE_URL}/login (Google sign-in: ${ADMIN_EMAILS:-built-in 'admin' password login; pass --admins <email>}${ALLOWED_USERS:+, viewers: $ALLOWED_USERS})"
    else
      EFFECTIVE_ACCESS_MODE="password"
      info "Dashboard URL : ${BASE_URL}/login (ID/Password sign-in: account 'admin'; Google sign-in bridge unavailable)"
    fi ;;
  google_oauth) info "Dashboard URL : ${BASE_URL}/login (Direct Google OAuth: ${OAUTH_CLIENT_ID}; admins: ${ADMIN_EMAILS:-built-in 'admin'}${ALLOWED_USERS:+, viewers: $ALLOWED_USERS})" ;;
  *) info "Dashboard URL : ${BASE_URL}/login (${ADMIN_EMAILS})" ;;
esac
if [[ "$EFFECTIVE_ACCESS_MODE" != "iap" ]]; then
  if [[ "$EXISTING_STATUS" == "found" ]]; then
    info "Admin login   : existing dashboard accounts and passwords were preserved (unchanged on upgrade; manage accounts in Settings > Access control)"
  else
    info "Initial login : ID 'admin' / one-time password stored in Secret Manager, read it with: ${ADMIN_PW_CMD} (mandatory password change on first sign-in; the value is not printed here)"
  fi
fi
if [[ -n "$OAUTH_CONNECT_SECRET" && "$EFFECTIVE_ACCESS_MODE" != "iap" ]]; then
  info "Google OAuth  : any approved Google account (other organizations, partners, Gmail) can sign in once an administrator connects an OAuth client in Settings > Access control (no redeployment). Redirect URI: ${BASE_URL}/auth/google/callback"
fi
iap_access_report
if [[ "$IAP_FALLBACK" == "1" ]]; then
  warn "Organization policies block a public entry, so the dashboard itself runs behind IAP: only accounts IAP admits can open it, and ID/password sign-in is not available. Add people under Settings > Access control or with the gcloud command above."
  warn "[한국어 안내] 조직 정책(도메인 제한 공유 + run.managed.requireInvokerIam) 때문에 대시보드 자체를 IAP 뒤에 배포했습니다. IAP가 허용한 Google 계정만 대시보드를 열 수 있고 ID/비밀번호 로그인은 쓸 수 없습니다. 사람 추가: 설정 > 접근 제어, 또는 위 gcloud 명령."
fi
info "Audit dataset : ${PROJECT_ID}:${AUDIT_DATASET} (${AUDIT_DATASET_DISPLAY_LOC}, Data Access=${ENABLE_DATA_ACCESS_LOGS}, GE Prompt Logging=${GE_PROMPT_LOGGING})"
[[ -n "$NORMALIZED_SCAN_PROJECTS" ]] && info "Linked scan   : ${NORMALIZED_SCAN_PROJECTS}"
info "Settings store: gs://${SETTINGS_BUCKET}"
[[ -n "${INGRESS:-}" && "$INGRESS" != "all" ]] && info "Ingress       : ${INGRESS} (reach via external HTTPS Load Balancer or internal VPC)"
[[ -n "${REGION_KMS_KEY-}" ]] && info "CMEK key      : ${REGION_KMS_KEY}${DATASET_KMS_KEY_EFFECTIVE:+ (BigQuery: ${DATASET_KMS_KEY_EFFECTIVE})}"
info "Container     : ${IMAGE}${BUILD_USED:+ (${BUILD_USED})}"
# A hub without Gemini Enterprise and no linked project usually means Gemini Enterprise runs in another project the
# runtime service account cannot read (its pages stay empty). Advice only: never fails the deployment, and a dry run
# only reuses the detection above (no extra lookup).
if [[ ${#CLEAN_LINKED[@]} -eq 0 && ",$DISABLED_MODULES," != *",gemini_enterprise,"* ]]; then
  if [[ -z "$HUB_GE_FOUND" && "$DRY_RUN" != "1" ]]; then
    if [[ -n "$(ge_locations "$PROJECT_ID" || true)" ]]; then HUB_GE_FOUND=1; else HUB_GE_FOUND=0; fi
  fi
  if [[ "$HUB_GE_FOUND" == "0" ]]; then
    warn "No Gemini Enterprise app or seats found in ${PROJECT_ID}. If Gemini Enterprise runs in another project, install into that project (recommended: governance acts on the primary project) or re-run with --link-projects <GE project>. [한국어 안내] ${PROJECT_ID}에서 Gemini Enterprise 앱이나 라이선스 좌석을 찾지 못했습니다. Gemini Enterprise가 다른 프로젝트에서 운영 중이면 그 프로젝트에 설치하거나(권장: 거버넌스는 대표 프로젝트를 기준으로 적용됩니다) --link-projects <GE 프로젝트>로 다시 실행하세요."
  fi
fi
info "Caps API      : ${CAPS_API_BASE_URL} (usage, caps and enforcement; API key in Secret Manager ${CAPS_KEY_SECRET_NAME})"

# Leftovers of the retired local enforcement engine (earlier releases). Read-only lookups after a real deployment;
# nothing is deleted. The notice names the cleanup script and the IAM bindings an administrator removes by hand.
LEGACY_ENFORCER_SA="${SERVICE_NAME:0:21}-enforcer@${PROJECT_ID}.iam.gserviceaccount.com"
LEGACY_SCHEDULER_SA="${SERVICE_NAME:0:20}-scheduler@${PROJECT_ID}.iam.gserviceaccount.com"
LEGACY_FOUND=()
if [[ "$DRY_RUN" == "1" ]]; then
  info "[dry-run] a real deployment lists leftovers of the retired local enforcement engine (read-only; nothing is deleted)"
else
  gcloud scheduler jobs describe "${SERVICE_NAME}-enforcer" --project "$PROJECT_ID" --location "$LEGACY_JOB_REGION" \
    >/dev/null 2>&1 && LEGACY_FOUND+=("Cloud Scheduler job ${SERVICE_NAME}-enforcer (${LEGACY_JOB_REGION})")
  gcloud scheduler jobs describe "${SERVICE_NAME}-enforce" --project "$PROJECT_ID" --location "$REGION" \
    >/dev/null 2>&1 && LEGACY_FOUND+=("Cloud Scheduler job ${SERVICE_NAME}-enforce (${REGION})")
  gcloud run jobs describe "${SERVICE_NAME}-enforcer" --project "$PROJECT_ID" --region "$LEGACY_JOB_REGION" \
    >/dev/null 2>&1 && LEGACY_FOUND+=("Cloud Run job ${SERVICE_NAME}-enforcer (${LEGACY_JOB_REGION})")
  gcloud pubsub subscriptions describe "${SERVICE_NAME}-agy-usage-push" --project "$PROJECT_ID" \
    >/dev/null 2>&1 && LEGACY_FOUND+=("Pub/Sub push subscription ${SERVICE_NAME}-agy-usage-push")
  gcloud pubsub topics describe "${SERVICE_NAME}-agy-usage" --project "$PROJECT_ID" \
    >/dev/null 2>&1 && LEGACY_FOUND+=("Pub/Sub topic ${SERVICE_NAME}-agy-usage")
  for _lp in "$PROJECT_ID" ${CLEAN_LINKED[@]+"${CLEAN_LINKED[@]}"}; do
    gcloud logging sinks describe "${SERVICE_NAME}-agy-usage" --project "$_lp" \
      >/dev/null 2>&1 && LEGACY_FOUND+=("log sink ${SERVICE_NAME}-agy-usage (${_lp})")
  done
  gcloud iam service-accounts describe "$LEGACY_ENFORCER_SA" --project "$PROJECT_ID" \
    >/dev/null 2>&1 && LEGACY_FOUND+=("service account ${LEGACY_ENFORCER_SA}")
  gcloud iam service-accounts describe "$LEGACY_SCHEDULER_SA" --project "$PROJECT_ID" \
    >/dev/null 2>&1 && LEGACY_FOUND+=("service account ${LEGACY_SCHEDULER_SA}")
  has_project_role "serviceAccount:${SA_EMAIL}" roles/iam.roleAdmin \
    && LEGACY_FOUND+=("roles/iam.roleAdmin of ${SA_EMAIL} on ${PROJECT_ID}")
fi
if [[ ${#LEGACY_FOUND[@]} -gt 0 ]]; then
  LEGACY_SINK_ARG=""
  [[ -n "$NORMALIZED_SCAN_PROJECTS" ]] && LEGACY_SINK_ARG=" --sink-projects ${NORMALIZED_SCAN_PROJECTS}"
  warn "Leftovers of the retired local enforcement engine (the Caps API enforces caps now; this deployment creates none of them and deletes nothing):"
  for _item in "${LEGACY_FOUND[@]}"; do warn "  - ${_item}"; done
  warn "Once the Caps API has taken over, delete them (dry run first; add --apply to execute):"
  warn "  scripts/acp_freeze_enforcement.sh --project ${PROJECT_ID} --region ${REGION} --job-region ${LEGACY_JOB_REGION} --service ${SERVICE_NAME} --settings gs://${SETTINGS_BUCKET}/control-plane/settings.json${LEGACY_SINK_ARG} --delete"
  warn "Then remove the IAM bindings and identities of that engine (organization administrator for the first two):"
  warn "  gcloud organizations remove-iam-policy-binding ORGANIZATION_ID --member=serviceAccount:${LEGACY_ENFORCER_SA} --role=roles/iam.denyAdmin --condition=None"
  warn "  gcloud organizations remove-iam-policy-binding ORGANIZATION_ID --member=serviceAccount:${SA_EMAIL} --role=roles/iam.denyReviewer --condition=None"
  warn "  gcloud projects remove-iam-policy-binding ${PROJECT_ID} --member=serviceAccount:${SA_EMAIL} --role=roles/iam.roleAdmin --condition=None"
  warn "  gcloud iam service-accounts delete ${LEGACY_ENFORCER_SA} --project ${PROJECT_ID}"
  warn "  gcloud iam service-accounts delete ${LEGACY_SCHEDULER_SA} --project ${PROJECT_ID}"
fi
