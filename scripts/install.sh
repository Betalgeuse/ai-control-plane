#!/usr/bin/env bash
# AI Control Plane: One-Click / One-Command Installer.
#
# Run directly in Google Cloud Shell (or macOS/Linux) — no manual git clone or config editing needed:
#
#   1) Interactive 1-click wizard (press Enter to accept smart defaults):
#      bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh)
#
#   2) Single-project automated deployment (zero prompts):
#      bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh) \
#        --project PROJECT_ID
#
#   3) Unified Multi-Project Hub (1 dashboard monitoring multiple projects together):
#      bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh) \
#        --project HUB_PROJECT_ID --link-projects PROJECT_B,PROJECT_C
#
#   4) Separate per-project deployments (independent Cloud Run instance in each project):
#      bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh) \
#        --projects PROJECT_A,PROJECT_B --admins admin@example.org --viewers viewer@example.org
#
#   5) Pre-deployment log collection only:
#      bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh) \
#        --prepare-only --project PROJECT_ID
#
#   The Caps API is installed first (it runs per-user usage, caps and their enforcement); pass its URL and project:
#      bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh) \
#        --project PROJECT_ID --caps-api-url https://CAPS_API_URL --caps-api-project CAPS_PROJECT_ID
#
# Running the command again updates the deployment. The settings of every run are saved in
# deploy.PROJECT_ID.env next to the scripts; a later run (or scripts/deploy.sh --project PROJECT_ID) keeps them
# unless a flag gives a new value. Run with --help for every option.
set -euo pipefail
export CLOUDSDK_CORE_DISABLE_PROMPTS=1
# The install report (install-report-YYYYMMDD-HHMM.md) goes to the directory this command was started from.
export INSTALL_GUIDE_REPORT_DIR="${INSTALL_GUIDE_REPORT_DIR:-$PWD}"

REPO_URL="${ACP_REPO_URL:-https://github.com/ldu1225/ai-control-plane.git}"
INSTALL_DIR="${ACP_INSTALL_DIR:-$HOME/ai-control-plane}"
# Branch or release tag to install. Production installs pin a release, for example ACP_REF=v2.11.2 (the install report
# prints its follow-up commands with the release of the checkout it ran from). Default: main.
REPO_REF="${ACP_REF:-main}"
[[ "$REPO_REF" =~ ^[A-Za-z0-9._/-]{1,80}$ && "$REPO_REF" != -* ]] || {
  echo "error: ACP_REF must be a branch or tag name such as v2.11.2 (got '${REPO_REF}') [한국어] ACP_REF 는 브랜치나 릴리스 태그 이름이어야 합니다(예: v2.11.2)." >&2
  exit 1
}
export ACP_REF="$REPO_REF"

show_install_help() {
  cat <<'HELP'
AI Control Plane: One-Click / One-Command Installer.

Run directly in Google Cloud Shell (or macOS/Linux) — no manual git clone or config editing needed:

  1) Interactive 1-click wizard (press Enter to accept smart defaults):
     bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh)

  2) Single-project automated deployment (zero prompts):
     bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh) \
       --project PROJECT_ID

  3) Unified Multi-Project Hub (1 dashboard monitoring multiple projects together):
     bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh) \
       --project HUB_PROJECT_ID --link-projects PROJECT_B,PROJECT_C

  4) Separate per-project deployments (independent Cloud Run instance in each project):
     bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh) \
       --projects PROJECT_A,PROJECT_B --admins admin@example.org --viewers viewer@example.org

  5) Pre-deployment log collection only:
     bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh) \
       --prepare-only --project PROJECT_ID

  Install the Caps API first (per-user usage, caps and their enforcement run there), then pass its URL and project:
     bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh) \
       --project PROJECT_ID --caps-api-url https://CAPS_API_URL --caps-api-project CAPS_PROJECT_ID

Options
  --project ID / --projects ID1,ID2   Project to deploy into, or one separate deployment per project
  --link-projects ID1,ID2             Projects monitored together in this dashboard (alias --scan-projects);
                                      none clears the saved list
  --region REGION                     Region (default asia-northeast3); the BigQuery dataset follows it unless
                                      --dataset-location is given
  --admins EMAILS / --viewers EMAILS  Administrators (default: the active gcloud account) and viewers
                                      (--viewers none clears them; aliases --admin, --viewer, --allowed-users)
  --prepare-only                      Only turn on log collection (scripts/prepare.sh); it takes --dataset,
                                      --dataset-location, --ge-locations, --service-name, --[no-]data-access-logs
                                      and --[no-]log-prompts
  -y, --yes                           Never start the interactive wizard
  --dry-run                           Print what would change and change nothing
  --preflight-only                    Run every pre-install check read-only and write the install report (exit 0 ready,
                                      1 warnings, 2 blocked); nothing is created, so approvals can be requested early
  --report-format md|json             Install report format (default md). Every run ends with
                                      install-report-YYYYMMDD-HHMM.md in the current directory: status, what was handled
                                      automatically, blockers with owner and exact fix, mail drafts per owner, re-run command
  --lang ko|en                        Language of the install report (default ko)
  -h, --help                          Show this help

  Passed to scripts/deploy.sh (see scripts/deploy.sh --help) and saved for later runs:
  --access-mode MODE  --org-name NAME  --service-name NAME  --billing-account ID
  --oauth-client-json FILE            Web application OAuth client JSON downloaded from Google Cloud Console.
                                      Automatically sets --access-mode google_oauth (bypassing Cloud Run managed IAP
                                      ServiceNotAllowed) unless another --access-mode (e.g. google, password, iap) is
                                      explicitly passed (secret goes to Secret Manager only, never into deploy.*.env or
                                      logs)
  --iap-oauth-client-json FILE        Web application OAuth client JSON wired into Cloud Run IAP (gcloud iap settings set)
  --dataset NAME  --dataset-location LOC  --ge-locations LIST
  --vpc-network NAME  --vpc-subnet NAME  --vpc-egress MODE  ("none" clears --vpc-network/--vpc-subnet)
  --ingress MODE                      Cloud Run ingress (all | internal-and-cloud-load-balancing | internal; auto-adapted under run.allowedIngress)
  --kms-key auto|KEY  --dataset-kms-key KEY   CMEK Cloud KMS key for buckets, secrets, AR, BigQuery, Cloud Run & Scheduler
  --read-only | --no-read-only  --[no-]data-access-logs  --[no-]log-prompts
  --[no-]prepare-linked-projects  --[no-]auto-discover-projects
  --maintenance-schedule CRON | --no-maintenance-schedule
  --caps-api-url URL                  Caps API base URL (required, https; install the Caps API first)
  --caps-api-project ID               Project of the Caps API: issues this dashboard's API key with its bootstrap
                                      key once (the key itself is stored in Secret Manager, never in a file)
  --worker-pool POOL                  Build the image in this Cloud Build private pool
                                      (projects/P/locations/R/workerPools/NAME, or NAME in --region; none clears)
  --settings-bucket NAME  --session-secret NAME  --billing-export PROJECT.DATASET.TABLE (alias --billing-table)
                                      Resources of the deployment; a re-run inherits them from the running dashboard
  Passed to scripts/deploy.sh for this run only: --config FILE  --skip-preflight-blockers
  --allow-config-change               Go ahead although this run changes the region, settings bucket or session secret
                                      of the running dashboard (without it the run stops with a guide)
  --new-deployment                    A new, separate dashboard: nothing is inherited from a running one
  --sync-iap-access                   On an update, also add the IAP sign-in allowlist entries of a first install
                                      (by default an update keeps the existing allowlist exactly)
  --image IMAGE                       Deploy this prebuilt image (REGION-docker.pkg.dev/...) instead of building one
  --rotate-caps-api-key               Issue a new Caps API key (needs --caps-api-project) instead of reusing it
  Accepted and ignored with a warning (enforcement runs in the Caps API):
  --enforcement-schedule CRON | --no-enforcement-schedule  --[no-]realtime-enforcement
  --enforcement-backend MODE  --deny-attachment MODE  --enforcement-job-region REGION  --[no-]grant-org-roles

Running the command again updates the deployment in place. Settings are saved per project in
deploy.PROJECT_ID.env next to the scripts (git-ignored); later runs keep them unless a flag gives a new value.
Without that file (another machine, a fresh clone) the settings of the running dashboard are inherited: flags >
saved file > running dashboard > defaults. A run that would move it to another region, settings bucket or session
secret stops with a guide unless --allow-config-change is given.
Remove everything with scripts/teardown.sh --project PROJECT_ID.
HELP
  exit "${1:-0}"
}
for _arg in "$@"; do
  [[ "$_arg" == "-h" || "$_arg" == "--help" ]] && show_install_help 0
done

# Detect whether we are already running from a local checkout or streamed via curl/process substitution.
SCRIPT_PATH="${BASH_SOURCE[0]:-}"
LOCAL_ROOT=""
if [[ -n "$SCRIPT_PATH" && -f "$SCRIPT_PATH" ]]; then
  CANDIDATE_ROOT="$(cd "$(dirname "$SCRIPT_PATH")/.." 2>/dev/null && pwd || true)"
  if [[ -n "$CANDIDATE_ROOT" && -f "$CANDIDATE_ROOT/scripts/deploy.sh" && -f "$CANDIDATE_ROOT/scripts/lib/common.sh" ]]; then
    LOCAL_ROOT="$CANDIDATE_ROOT"
  fi
fi

if [[ -z "$LOCAL_ROOT" ]]; then
  # Move out of any deleted or target directory first so git/python/gcloud never fail on an orphaned $PWD.
  cd "$HOME" 2>/dev/null || cd /tmp
  command -v git >/dev/null || {
    echo "error: git is required to download the installer (or unpack a release archive and run scripts/install.sh from it; see docs/install-requirements.md)" >&2
    echo "  [한국어 안내] 설치 파일을 내려받으려면 git 이 필요합니다. git 을 쓸 수 없는 환경(사내망 등)에서는 릴리스 압축 파일을 풀고 그 안의 scripts/install.sh 를 실행하세요(docs/install-requirements.md '오프라인/사내망 설치')." >&2
    exit 1
  }
  if [[ -f "$INSTALL_DIR/deploy.env" ]]; then
    cp -f "$INSTALL_DIR/deploy.env" "$INSTALL_DIR/deploy.env.bak" 2>/dev/null || true
    rm -f "$INSTALL_DIR/deploy.env" 2>/dev/null || true
  fi
  UPDATED=0
  if [[ -d "$INSTALL_DIR/.git" ]]; then
    printf '\n==> Updating AI Control Plane in %s (%s)\n' "$INSTALL_DIR" "$REPO_REF"
    rm -f "$INSTALL_DIR/.git/index.lock" 2>/dev/null || true
    # A pinned release (ACP_REF other than main) is fetched as exactly that ref and never falls back to HEAD.
    if git -C "$INSTALL_DIR" remote set-url origin "$REPO_URL" >/dev/null 2>&1 \
        && (git -C "$INSTALL_DIR" fetch --depth 1 --quiet origin "$REPO_REF" >/dev/null 2>&1 \
            || { [[ "$REPO_REF" == "main" ]] && git -C "$INSTALL_DIR" fetch --depth 1 --quiet origin HEAD >/dev/null 2>&1; }) \
        && git -C "$INSTALL_DIR" checkout -f -B main FETCH_HEAD >/dev/null 2>&1 \
        && git -C "$INSTALL_DIR" reset --hard --quiet FETCH_HEAD >/dev/null 2>&1; then
      UPDATED=1
    else
      printf '    existing checkout could not be fast-updated; performing clean re-clone...\n'
    fi
  fi
  if [[ "$UPDATED" != "1" ]]; then
    # Clone into a staging directory first so a network error never deletes an existing checkout or its
    # deploy.PROJECT_ID.env snapshots; copy snapshots into the new checkout before swapping it into place.
    CLONE_PARENT="$(dirname "$INSTALL_DIR")"
    mkdir -p "$CLONE_PARENT" 2>/dev/null || true
    CLONE_TMP="$(mktemp -d "${CLONE_PARENT}/.acp-clone.XXXXXX" 2>/dev/null || mktemp -d)"
    printf '\n==> Downloading AI Control Plane (%s) into %s\n' "$REPO_REF" "$INSTALL_DIR"
    CLONE_REF_ARGS=()
    [[ "$REPO_REF" == "main" ]] || CLONE_REF_ARGS=(--branch "$REPO_REF")
    if ! git -c advice.detachedHead=false clone --depth 1 ${CLONE_REF_ARGS[@]+"${CLONE_REF_ARGS[@]}"} "$REPO_URL" "$CLONE_TMP"; then
      rm -rf "$CLONE_TMP"
      echo "error: failed to clone ${REPO_URL} (${REPO_REF}); existing files in ${INSTALL_DIR} were kept untouched" >&2
      echo "  [한국어 안내] ${REPO_URL} (${REPO_REF}) 를 내려받지 못했습니다. ${INSTALL_DIR} 의 기존 파일은 그대로 두었습니다." >&2
      echo "   - ACP_REF 값(브랜치/태그 이름)이 맞는지 확인하세요: git ls-remote --tags ${REPO_URL}" >&2
      echo "   - 사내망/프록시에서 github.com 이 막혀 있다면: 네트워크 담당에게 github.com(HTTPS 443) 허용을 요청하거나," >&2
      echo "     릴리스 압축 파일을 반입해 풀고 그 안의 scripts/install.sh 를 실행하세요 (docs/install-requirements.md '오프라인/사내망 설치')." >&2
      exit 1
    fi
    if [[ -d "$INSTALL_DIR" ]]; then
      for _kept in "$INSTALL_DIR"/deploy.*.env "$INSTALL_DIR/deploy.env.bak"; do
        [[ -f "$_kept" ]] && cp -p "$_kept" "$CLONE_TMP/" 2>/dev/null || true
      done
      rm -rf "$INSTALL_DIR"
    fi
    mv "$CLONE_TMP" "$INSTALL_DIR"
  fi
  chmod +x "$INSTALL_DIR/scripts/"*.sh 2>/dev/null || true
  cd "$INSTALL_DIR"
  exec "$INSTALL_DIR/scripts/install.sh" "$@"
fi

ROOT="$LOCAL_ROOT"
cd "$ROOT" 2>/dev/null || cd /tmp
# shellcheck source=lib/common.sh
source "$ROOT/scripts/lib/common.sh"

normalize_cli_args "$@"
set -- ${NORMALIZED_ARGS[@]+"${NORMALIZED_ARGS[@]}"}
# Install result report + administrator hand-off guide: written when the install ends, whatever the outcome
# (scripts/deploy.sh, which this script execs, keeps the same report).
guide_init acp install "$@"

PREPARE_ONLY=0
PREFLIGHT_ONLY=0
AUTO_YES=0
DRY_RUN=0
CLI_PROJECT=""
CLI_PROJECTS=""
CLI_LINK_PROJECTS=""
CLI_REGION=""
CLI_ADMINS=""
CLI_VIEWERS=""
CLI_ACCESS_MODE=""
CLI_OAUTH_CLIENT_JSON=""
CLI_IAP_OAUTH_CLIENT_JSON=""
CLI_VPC_NETWORK_NONE=0
CLI_VPC_SUBNET_EXPLICIT=0
ALLOW_CONFIG_CHANGE=0
NEW_DEPLOYMENT=0
EXTRA_ARGS=()      # passed to scripts/deploy.sh
PREPARE_ARGS=()    # passed to scripts/prepare.sh (--prepare-only); it takes fewer flags than deploy.sh
# Settings given on this run (KEY and value), written to deploy.<project>.env so that later runs keep them.
SAVE_KEYS=()
SAVE_VALS=()

need_val() { [[ $# -ge 2 && -n "$2" && "$2" != --* ]] || die "$1 needs a value"; }
lower_trim() { trim_ws "${1:-}" | tr '[:upper:]' '[:lower:]'; }
resolve_cli_file() {
  local p="$1" base="${INSTALL_GUIDE_REPORT_DIR:-$PWD}"
  [[ "$p" == ~/* ]] && p="${HOME}/${p#~/}"
  if [[ "$p" != /* && -f "${base}/${p}" ]]; then
    printf '%s' "${base}/${p}"
  else
    printf '%s' "$p"
  fi
}
# one_of FLAG VALUE CHOICE...: values of these flags are saved to deploy.<project>.env, which deploy.sh sources.
one_of() {
  local flag="$1" value="$2" choice
  shift 2
  for choice in "$@"; do
    [[ "$value" == "$choice" ]] && return 0
  done
  die "$flag must be one of: $*"
}
# save_setting KEY VALUE: remembers a setting given on this run (the last one given wins).
save_setting() {
  local i
  for i in ${SAVE_KEYS[@]+"${!SAVE_KEYS[@]}"}; do
    if [[ "${SAVE_KEYS[$i]}" == "$1" ]]; then
      SAVE_VALS[$i]="$2"
      return 0
    fi
  done
  SAVE_KEYS+=("$1")
  SAVE_VALS+=("$2")
}
while [[ $# -gt 0 ]]; do
  case "$1" in
    --prepare-only) PREPARE_ONLY=1; shift ;;
    -y|--yes) AUTO_YES=1; shift ;;
    --dry-run) DRY_RUN=1; EXTRA_ARGS+=(--dry-run); PREPARE_ARGS+=(--dry-run); shift ;;
    # Read-only checks only: nothing is saved (deploy.PROJECT_ID.env) or created.
    --preflight-only) PREFLIGHT_ONLY=1; DRY_RUN=1; EXTRA_ARGS+=(--preflight-only); shift ;;
    --report-format|--lang) need_val "$@"; EXTRA_ARGS+=("$1" "$2"); shift 2 ;;
    --project) need_val "$@"; CLI_PROJECT="$2"; shift 2 ;;
    --projects) need_val "$@"; CLI_PROJECTS="$2"; shift 2 ;;
    --link-projects|--scan-projects) need_val "$@"; CLI_LINK_PROJECTS="$2"; shift 2 ;;
    --region) need_val "$@"; CLI_REGION="$2"; shift 2 ;;
    --admins|--admin) need_val "$@"; CLI_ADMINS="$2"; shift 2 ;;
    --viewers|--viewer|--allowed-users) need_val "$@"; CLI_VIEWERS="$2"; shift 2 ;;
    # Settings that scripts/prepare.sh takes as well.
    --dataset|--dataset-location|--ge-locations|--service-name)
      need_val "$@"
      case "$1" in
        --dataset) save_setting AUDIT_DATASET "$2" ;;
        --dataset-location) save_setting DATASET_LOCATION "$2" ;;
        --ge-locations) save_setting DISCOVERY_ENGINE_LOCATIONS "$2" ;;
        --service-name) save_setting SERVICE_NAME "$2" ;;
      esac
      EXTRA_ARGS+=("$1" "$2"); PREPARE_ARGS+=("$1" "$2"); shift 2 ;;
    --data-access-logs|--no-data-access-logs|--log-prompts|--no-log-prompts)
      case "$1" in
        --data-access-logs) save_setting ENABLE_DATA_ACCESS_LOGS true ;;
        --no-data-access-logs) save_setting ENABLE_DATA_ACCESS_LOGS false ;;
        --log-prompts) save_setting GE_PROMPT_LOGGING true ;;
        --no-log-prompts) save_setting GE_PROMPT_LOGGING false ;;
      esac
      EXTRA_ARGS+=("$1"); PREPARE_ARGS+=("$1"); shift ;;
    # Deploy settings with a value.
    --access-mode)
      need_val "$@"; one_of "$1" "$2" google google_oauth iap password
      CLI_ACCESS_MODE="$2"
      save_setting ACCESS_MODE "$2"; EXTRA_ARGS+=("$1" "$2"); shift 2 ;;
    --oauth-client-json)
      need_val "$@"
      CLI_OAUTH_CLIENT_JSON="$(resolve_cli_file "$2")"
      EXTRA_ARGS+=("--oauth-client-json" "$CLI_OAUTH_CLIENT_JSON"); shift 2 ;;
    --iap-oauth-client-json)
      need_val "$@"
      CLI_IAP_OAUTH_CLIENT_JSON="$(resolve_cli_file "$2")"
      EXTRA_ARGS+=("--iap-oauth-client-json" "$CLI_IAP_OAUTH_CLIENT_JSON"); shift 2 ;;
    --org-name) need_val "$@"; save_setting ORGANIZATION_NAME "$2"; EXTRA_ARGS+=("$1" "$2"); shift 2 ;;
    --billing-account) need_val "$@"; save_setting BILLING_ACCOUNT_ID "$2"; EXTRA_ARGS+=("$1" "$2"); shift 2 ;;
    --vpc-network)
      need_val "$@"
      if [[ "$(lower_trim "$2")" == "none" ]]; then
        CLI_VPC_NETWORK_NONE=1
        save_setting VPC_NETWORK ""
        EXTRA_ARGS+=(--vpc-network none)
      else
        CLI_VPC_NETWORK_NONE=0
        save_setting VPC_NETWORK "$2"
        EXTRA_ARGS+=("$1" "$2")
      fi
      shift 2 ;;
    --vpc-subnet)
      need_val "$@"
      if [[ "$(lower_trim "$2")" == "none" ]]; then
        CLI_VPC_SUBNET_EXPLICIT=0
        save_setting VPC_SUBNET ""
        EXTRA_ARGS+=(--vpc-subnet none)
      else
        CLI_VPC_SUBNET_EXPLICIT=1
        save_setting VPC_SUBNET "$2"
        EXTRA_ARGS+=("$1" "$2")
      fi
      shift 2 ;;
    --vpc-egress)
      need_val "$@"; one_of "$1" "$(lower_trim "$2")" all-traffic private-ranges-only
      save_setting VPC_EGRESS "$(lower_trim "$2")"; EXTRA_ARGS+=("$1" "$(lower_trim "$2")"); shift 2 ;;
    --ingress)
      need_val "$@"; one_of "$1" "$(lower_trim "$2")" all internal internal-and-cloud-load-balancing
      save_setting INGRESS "$(lower_trim "$2")"; EXTRA_ARGS+=("$1" "$(lower_trim "$2")"); shift 2 ;;
    --kms-key)
      need_val "$@"
      save_setting KMS_KEY "$2"; EXTRA_ARGS+=("$1" "$2"); PREPARE_ARGS+=("$1" "$2"); shift 2 ;;
    --dataset-kms-key)
      need_val "$@"
      save_setting DATASET_KMS_KEY "$2"; EXTRA_ARGS+=("$1" "$2"); PREPARE_ARGS+=("$1" "$2"); shift 2 ;;
    --maintenance-schedule) need_val "$@"; save_setting MAINTENANCE_SCHEDULE "$2"; EXTRA_ARGS+=("$1" "$2"); shift 2 ;;
    --caps-api-url)
      need_val "$@"
      _caps_url="$(trim_ws "$2")"
      _caps_url="${_caps_url%/}"
      valid_caps_api_url "$_caps_url" || die "$1 must be an https:// URL without credentials, query or fragment"
      save_setting CAPS_API_BASE_URL "$_caps_url"; EXTRA_ARGS+=("$1" "$_caps_url"); shift 2 ;;
    --caps-api-project) need_val "$@"; save_setting CAPS_API_PROJECT "$2"; EXTRA_ARGS+=("$1" "$2"); shift 2 ;;
    # Retired local enforcement engine: passed on (deploy.sh warns that they are ignored), never saved.
    --enforcement-schedule|--enforcement-backend|--deny-attachment|--enforcement-job-region)
      need_val "$@"; EXTRA_ARGS+=("$1" "$2"); shift 2 ;;
    --worker-pool)
      need_val "$@"
      _wp="$(trim_ws "$2")"
      if [[ "$(lower_trim "$_wp")" == "none" ]]; then
        save_setting CLOUD_BUILD_WORKER_POOL ""
        EXTRA_ARGS+=(--worker-pool none)
      else
        save_setting CLOUD_BUILD_WORKER_POOL "$_wp"
        EXTRA_ARGS+=("$1" "$_wp")
      fi
      shift 2 ;;
    # Deploy switches.
    --read-only) save_setting ENABLE_GOVERNANCE_ACTIONS false; EXTRA_ARGS+=("$1"); shift ;;
    --no-read-only) save_setting ENABLE_GOVERNANCE_ACTIONS true; EXTRA_ARGS+=("$1"); shift ;;
    --prepare-linked-projects) save_setting PREPARE_LINKED_PROJECTS true; EXTRA_ARGS+=("$1"); shift ;;
    --no-prepare-linked-projects) save_setting PREPARE_LINKED_PROJECTS false; EXTRA_ARGS+=("$1"); shift ;;
    --auto-discover-projects) save_setting SCAN_ALL_PROJECTS true; EXTRA_ARGS+=("$1"); shift ;;
    --no-auto-discover-projects) save_setting SCAN_ALL_PROJECTS false; EXTRA_ARGS+=("$1"); shift ;;
    --no-maintenance-schedule) save_setting MAINTENANCE_SCHEDULE off; EXTRA_ARGS+=("$1"); shift ;;
    --no-enforcement-schedule|--realtime-enforcement|--no-realtime-enforcement|--grant-org-roles|--no-grant-org-roles)
      EXTRA_ARGS+=("$1"); shift ;;
    # Passed to deploy.sh for this run only (never saved; a saved rotation would issue a new key on every run).
    --config|--image) need_val "$@"; EXTRA_ARGS+=("$1" "$2"); shift 2 ;;
    --skip-preflight-blockers|--rotate-caps-api-key) EXTRA_ARGS+=("$1"); shift ;;
    # This run only as well: change an existing deployment's region / settings bucket / session secret on purpose, deploy
    # a separate new dashboard, or add the first-install IAP allowlist entries on an update.
    --allow-config-change) ALLOW_CONFIG_CHANGE=1; EXTRA_ARGS+=("$1"); shift ;;
    --sync-iap-access) EXTRA_ARGS+=("$1"); shift ;;
    --new-deployment) NEW_DEPLOYMENT=1; EXTRA_ARGS+=("$1"); shift ;;
    # Resources of an existing deployment (saved): normally inherited from the running dashboard.
    --settings-bucket) need_val "$@"; save_setting SETTINGS_BUCKET "$2"; EXTRA_ARGS+=("$1" "$2"); shift 2 ;;
    --session-secret) need_val "$@"; save_setting SESSION_SECRET_NAME "$2"; EXTRA_ARGS+=("$1" "$2"); shift 2 ;;
    --billing-export|--billing-table)
      need_val "$@"
      [[ "$2" =~ ^([a-z][a-z0-9-]{4,28}[a-z0-9])[.:]([A-Za-z0-9_]+)\.([A-Za-z0-9_-]+)$ ]] \
        || die "$1 must be PROJECT.DATASET.TABLE"
      save_setting BILLING_PROJECT_ID "${BASH_REMATCH[1]}"
      save_setting BILLING_DATASET "${BASH_REMATCH[2]}"
      save_setting BILLING_TABLE "${BASH_REMATCH[3]}"
      EXTRA_ARGS+=("$1" "$2"); shift 2 ;;
    -h|--help) show_install_help 0 ;;
    *) echo "unknown argument: $1" >&2; show_install_help 2 ;;
  esac
done

# When --oauth-client-json is passed without another explicit --access-mode (such as google, password, or iap),
# automatically use direct Google OAuth (google_oauth) and save only the file path / mode in deploy.<project>.env
# (never raw client_secret contents).
if [[ -n "$CLI_OAUTH_CLIENT_JSON" && ( -z "$CLI_ACCESS_MODE" || "$CLI_ACCESS_MODE" == "google_oauth" ) ]]; then
  save_setting ACCESS_MODE google_oauth
  save_setting OAUTH_CLIENT_JSON "$CLI_OAUTH_CLIENT_JSON"
fi

if [[ "$PREFLIGHT_ONLY" == "1" ]]; then
  guide_mode preflight
  PREPARE_ONLY=0
elif [[ "$DRY_RUN" == "1" ]]; then
  guide_mode dry-run
fi
preflight_environment gcloud bq python3
ACCOUNT="$(ensure_gcloud_auth)"
guide_ctx account "$ACCOUNT"

# A project NUMBER given for --project / --projects / --link-projects is looked up and replaced by its ID.
resolve_project_refs() {  # resolve_project_refs CSV -> CSV
  local raw tok out=()
  IFS=',' read -r -a _ref_toks <<<"$1"
  for raw in ${_ref_toks[@]+"${_ref_toks[@]}"}; do
    tok="$(trim_ws "$raw")"
    [[ -n "$tok" ]] || continue
    out+=("$(resolve_project_ref "$tok")")
  done
  if [[ ${#out[@]} -gt 0 ]]; then
    (IFS=','; printf '%s' "${out[*]}")
  fi
}
[[ "$CLI_PROJECT" =~ ^[[:space:]]*[0-9]{6,}[[:space:]]*$ ]] && CLI_PROJECT="$(resolve_project_ref "$(trim_ws "$CLI_PROJECT")")"
[[ "$CLI_PROJECTS" =~ (^|,)[[:space:]]*[0-9]{6,}[[:space:]]*(,|$) ]] && CLI_PROJECTS="$(resolve_project_refs "$CLI_PROJECTS")"
[[ "$CLI_LINK_PROJECTS" =~ (^|,)[[:space:]]*[0-9]{6,}[[:space:]]*(,|$) ]] && CLI_LINK_PROJECTS="$(resolve_project_refs "$CLI_LINK_PROJECTS")"

TARGET_PROJECTS="${CLI_PROJECTS:-$CLI_PROJECT}"
ACTIVE_PROJECT="$(normalize_project_id "$(gcloud config get-value project 2>/dev/null || true)")"
[[ "$ACTIVE_PROJECT" == "(unset)" ]] && ACTIVE_PROJECT=""

# saved_setting PROJECT KEY: the value an earlier run saved for KEY in deploy.<PROJECT>.env (empty when absent).
saved_setting() {
  local file="$ROOT/deploy.${1}.env"
  [[ -f "$file" ]] || return 0
  bash -c 'set +u; source "$1" >/dev/null 2>&1 || true; key="$2"; printf "%s" "${!key:-}"' _ "$file" "$2" 2>/dev/null || true
}

# saved_caps_url: the Caps API URL this run already has (flag, saved setting of the chosen project, or environment).
saved_caps_url() {
  local i value=""
  for i in ${SAVE_KEYS[@]+"${!SAVE_KEYS[@]}"}; do
    [[ "${SAVE_KEYS[$i]}" == "CAPS_API_BASE_URL" ]] && value="${SAVE_VALS[$i]}"
  done
  [[ -z "$value" && -n "${PREV_PROJECT:-}" ]] && value="$(saved_setting "$PREV_PROJECT" CAPS_API_BASE_URL)"
  printf '%s' "${value:-${CAPS_API_BASE_URL:-}}"
}

PROJ_LINES=()
resolve_project_csv() {  # resolve_project_csv RAW_CSV -> comma-separated project IDs
  local raw="$1" tok entry out=()
  IFS=',' read -r -a _toks <<<"$raw"
  for tok in ${_toks[@]+"${_toks[@]}"}; do
    tok="$(trim_ws "$tok")"
    [[ -n "$tok" ]] || continue
    if [[ "$tok" =~ ^[0-9]+$ ]] && [[ ${#PROJ_LINES[@]} -gt 0 && "$tok" -ge 1 && "$tok" -le ${#PROJ_LINES[@]} ]]; then
      entry="${PROJ_LINES[$((tok - 1))]}"
      out+=("${entry%%$'\t'*}")
    else
      out+=("$(normalize_project_id "$tok")")
    fi
  done
  if [[ ${#out[@]} -gt 0 ]]; then
    (IFS=','; echo "${out[*]}")
  fi
}

# Interactive wizard when no --project / --projects flag was supplied and stdin is a terminal.
if [[ -z "$TARGET_PROJECTS" && "$AUTO_YES" == "0" && ( -t 0 || "${ACP_FORCE_WIZARD:-0}" == "1" ) ]]; then
  log "AI Control Plane — One-Click Setup (${ACCOUNT})"
  PROJ_RAW="$(gcloud projects list --format='value(projectId,name)' --limit=30 2>/dev/null || true)"
  while IFS= read -r line; do
    [[ -n "$line" ]] && PROJ_LINES+=("$line")
  done <<<"$PROJ_RAW"

  if [[ ${#PROJ_LINES[@]} -gt 0 ]]; then
    printf '\n  Accessible Google Cloud projects:\n'
    idx=1
    for entry in "${PROJ_LINES[@]}"; do
      pid="${entry%%$'\t'*}"
      pname="${entry#*$'\t'}"
      marker=""
      [[ "$pid" == "$ACTIVE_PROJECT" ]] && marker="  <-- current"
      printf '    [%2d] %-36s (%s)%s\n' "$idx" "$pid" "$pname" "$marker"
      idx=$((idx + 1))
    done
    printf '\n'
  fi

  PROMPT_DEFAULT="${ACTIVE_PROJECT}"
  if [[ -n "$PROMPT_DEFAULT" ]]; then
    read -r -p "  1. Host project ID or number(s) [${PROMPT_DEFAULT}]: " INPUT_PROJ
    INPUT_PROJ="$(trim_ws "${INPUT_PROJ:-$PROMPT_DEFAULT}")"
  else
    read -r -p "  1. Host project ID or number(s): " INPUT_PROJ
    INPUT_PROJ="$(trim_ws "$INPUT_PROJ")"
  fi
  [[ -n "$INPUT_PROJ" ]] || die "no project selected"
  TARGET_PROJECTS="$(resolve_project_csv "$INPUT_PROJ")"
  [[ -n "$TARGET_PROJECTS" ]] || die "no project selected"

  if [[ "$PREPARE_ONLY" == "0" ]]; then
    # A project deployed before offers its saved settings as the defaults (Enter keeps them).
    PREV_PROJECT=""
    [[ "$TARGET_PROJECTS" != *,* ]] && PREV_PROJECT="$TARGET_PROJECTS"
    if [[ "$TARGET_PROJECTS" != *,* && -z "$CLI_LINK_PROJECTS" ]]; then
      PREV_LINKS="$(saved_setting "$PREV_PROJECT" SCAN_PROJECTS)"
      read -r -p "  2. Additional projects to monitor together in this dashboard (optional, comma-separated IDs/numbers) [${PREV_LINKS}${PREV_LINKS:+; none clears}]: " INPUT_LINK
      INPUT_LINK="$(trim_ws "${INPUT_LINK:-}")"
      if [[ "$(lower_trim "$INPUT_LINK")" == "none" ]]; then
        CLI_LINK_PROJECTS="none"
      elif [[ -n "$INPUT_LINK" ]]; then
        CLI_LINK_PROJECTS="$(resolve_project_csv "$INPUT_LINK")"
      fi
      STEP_OFFSET=1
    else
      STEP_OFFSET=0
    fi

    DEF_REGION="${CLI_REGION:-}"
    [[ -n "$DEF_REGION" || -z "$PREV_PROJECT" ]] || DEF_REGION="$(saved_setting "$PREV_PROJECT" REGION)"
    DEF_REGION="${DEF_REGION:-asia-northeast3}"
    read -r -p "  $((2 + STEP_OFFSET)). Region [${DEF_REGION}]: " INPUT_REGION
    CLI_REGION="$(trim_ws "${INPUT_REGION:-$DEF_REGION}")"

    DEF_ADMINS="${CLI_ADMINS:-}"
    [[ -n "$DEF_ADMINS" || -z "$PREV_PROJECT" ]] || DEF_ADMINS="$(saved_setting "$PREV_PROJECT" ADMIN_EMAILS)"
    DEF_ADMINS="$(strip_service_account_emails "$DEF_ADMINS")"
    if [[ -z "$DEF_ADMINS" ]] && ! is_service_account_email "$ACCOUNT"; then
      DEF_ADMINS="$ACCOUNT"
    fi
    read -r -p "  $((3 + STEP_OFFSET)). Administrator email(s) (comma-separated) [${DEF_ADMINS}]: " INPUT_ADMINS
    CLI_ADMINS="$(trim_ws "${INPUT_ADMINS:-$DEF_ADMINS}")"

    DEF_VIEWERS="${CLI_VIEWERS:-}"
    [[ -n "$DEF_VIEWERS" || -z "$PREV_PROJECT" ]] || DEF_VIEWERS="$(saved_setting "$PREV_PROJECT" ALLOWED_USERS)"
    read -r -p "  $((4 + STEP_OFFSET)). Viewer email(s) (optional, comma-separated) [${DEF_VIEWERS}${DEF_VIEWERS:+; none clears}]: " INPUT_VIEWERS
    CLI_VIEWERS="$(trim_ws "${INPUT_VIEWERS:-$DEF_VIEWERS}")"

    # The Caps API URL is asked only when neither a flag, the saved settings nor the environment give it.
    if [[ -z "$(saved_caps_url)" ]]; then
      INPUT_CAPS_URL=""
      read -r -p "  $((5 + STEP_OFFSET)). Caps API URL (install the Caps API first; https://...): " INPUT_CAPS_URL || true
      INPUT_CAPS_URL="$(trim_ws "${INPUT_CAPS_URL:-}")"
      if [[ -n "$INPUT_CAPS_URL" ]]; then
        valid_caps_api_url "${INPUT_CAPS_URL%/}" || die "the Caps API URL must be an https:// URL"
        INPUT_CAPS_URL="${INPUT_CAPS_URL%/}"
        save_setting CAPS_API_BASE_URL "$INPUT_CAPS_URL"
        EXTRA_ARGS+=(--caps-api-url "$INPUT_CAPS_URL")
      fi
    fi
  fi
elif [[ -z "$TARGET_PROJECTS" ]]; then
  [[ -n "$ACTIVE_PROJECT" ]] || die "pass --project PROJECT_ID (no active gcloud project)"
  TARGET_PROJECTS="$ACTIVE_PROJECT"
fi

# "none" clears a saved list of linked projects or viewers (it saves an empty value). An empty flag value is still
# refused: it is more often a mistake than a wish.
[[ "$(lower_trim "$CLI_LINK_PROJECTS")" == "none" ]] && CLI_LINK_PROJECTS="none"
[[ "$(lower_trim "$CLI_VIEWERS")" == "none" ]] && CLI_VIEWERS="none"
if [[ "$CLI_VPC_NETWORK_NONE" == "1" && "$CLI_VPC_SUBNET_EXPLICIT" != "1" ]]; then
  save_setting VPC_SUBNET ""
fi

NORMALIZED_LINK_PROJECTS=""
if [[ -n "$CLI_LINK_PROJECTS" && "$CLI_LINK_PROJECTS" != "none" ]]; then
  LINK_OUT=()
  IFS=',' read -r -a RAW_LINK_ARR <<<"$CLI_LINK_PROJECTS"
  for rlp in ${RAW_LINK_ARR[@]+"${RAW_LINK_ARR[@]}"}; do
    nlp="$(normalize_project_id "$rlp")"
    [[ -n "$nlp" ]] || continue
    [[ " ${LINK_OUT[*]-} " == *" ${nlp} "* ]] || LINK_OUT+=("$nlp")
  done
  [[ ${#LINK_OUT[@]} -gt 0 ]] && NORMALIZED_LINK_PROJECTS="$(IFS=','; echo "${LINK_OUT[*]}")"
fi

if [[ "$PREPARE_ONLY" == "1" ]]; then
  PREP_LIST=()
  IFS=',' read -r -a _raw_prep <<<"${TARGET_PROJECTS}${NORMALIZED_LINK_PROJECTS:+,${NORMALIZED_LINK_PROJECTS}}"
  for _pp in ${_raw_prep[@]+"${_raw_prep[@]}"}; do
    _npp="$(normalize_project_id "$_pp")"
    [[ -n "$_npp" ]] || continue
    [[ " ${PREP_LIST[*]-} " == *" ${_npp} "* ]] || PREP_LIST+=("$_npp")
  done
  PREP_ALL="$(IFS=','; echo "${PREP_LIST[*]-}")"
  [[ -n "$PREP_ALL" ]] || die "no project selected"
  # prepare.sh takes only the log collection flags (PREPARE_ARGS); a later --dataset-location there wins.
  if [[ "$PREP_ALL" == *,* ]]; then
    exec "$ROOT/scripts/prepare.sh" --projects "$PREP_ALL" --dataset-location "${CLI_REGION:-asia-northeast3}" ${PREPARE_ARGS[@]+"${PREPARE_ARGS[@]}"}
  else
    exec "$ROOT/scripts/prepare.sh" --project "$PREP_ALL" --dataset-location "${CLI_REGION:-asia-northeast3}" ${PREPARE_ARGS[@]+"${PREPARE_ARGS[@]}"}
  fi
fi

# Per-project settings snapshots (git-ignored via /*.env): scripts/deploy.sh --project PROJECT_ID reads
# deploy.PROJECT_ID.env, so a later run (of this installer or of deploy.sh) keeps what was chosen here.
# A new snapshot starts from the defaults; an existing one keeps every line (including lines added by hand) and only
# the settings given on this run are replaced or added.
[[ -n "$CLI_REGION" ]] && save_setting REGION "$CLI_REGION"
[[ -n "$CLI_ADMINS" ]] && save_setting ADMIN_EMAILS "$CLI_ADMINS"
if [[ "$CLI_VIEWERS" == "none" ]]; then
  save_setting ALLOWED_USERS ""
elif [[ -n "$CLI_VIEWERS" ]]; then
  save_setting ALLOWED_USERS "$CLI_VIEWERS"
fi
saved_in_run() {
  local i val=""
  for i in ${SAVE_KEYS[@]+"${!SAVE_KEYS[@]}"}; do
    [[ "${SAVE_KEYS[$i]}" == "$1" ]] && val="${SAVE_VALS[$i]}"
  done
  printf '%s' "$val"
}
# running_dashboard PROJECT: true when the dashboard (SERVICE_NAME of this run, default ai-control-plane) already runs
# in PROJECT in any region (read-only lookup).
running_dashboard() {
  local svc
  svc="$(saved_in_run SERVICE_NAME)"
  [[ -n "$svc" ]] || svc="$(saved_setting "$1" SERVICE_NAME)"
  [[ -n "$svc" ]] || svc="${SERVICE_NAME:-ai-control-plane}"
  acp_discover_existing "$1" "$svc" "" | grep -q $'^STATUS\tfound'
}
update_snapshot() {  # update_snapshot FILE KEY=VALUE...: replaces each KEY's line in FILE, or appends it
  python3 - "$@" <<'PY'
import os, re, shlex, sys
path, pairs = sys.argv[1], sys.argv[2:]
lines = []
if os.path.exists(path):
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
# Plain values keep the familiar KEY="value" form; anything bash would expand inside double quotes is single-quoted.
SAFE = re.compile(r"^[A-Za-z0-9 @._,:/*+=~%-]*$")
for pair in pairs:
    key, _, value = pair.partition("=")
    text = '%s="%s"' % (key, value) if SAFE.match(value) else "%s=%s" % (key, shlex.quote(value))
    pattern = re.compile(r"^\s*(?:export\s+)?%s=" % re.escape(key))
    hits = [i for i, line in enumerate(lines) if pattern.match(line)]
    if hits:
        lines[hits[0]] = text
        for i in reversed(hits[1:]):
            del lines[i]
    else:
        lines.append(text)
tmp = path + ".tmp"
with open(tmp, "w", encoding="utf-8") as fh:
    fh.write("\n".join(lines) + "\n")
os.replace(tmp, path)
PY
}
if [[ "$DRY_RUN" != "1" || "${ACP_SAVE_ENV_ON_DRY_RUN:-0}" == "1" ]]; then
  IFS=',' read -r -a SAVE_PROJECTS <<<"$TARGET_PROJECTS"
  for raw_pid in ${SAVE_PROJECTS[@]+"${SAVE_PROJECTS[@]}"}; do
    pid="$(normalize_project_id "$raw_pid")"
    [[ -n "$pid" ]] || continue
    validate_project_id "$pid" "--project"
    ENV_OUT="$ROOT/deploy.${pid}.env"
    _disc_status="none"
    _disc_chosen=""
    _disc_regions=""
    _disc_region=""
    _disc_bucket=""
    _disc_secret=""
    if [[ "$NEW_DEPLOYMENT" != "1" ]]; then
      _disc_svc="$(saved_in_run SERVICE_NAME)"
      [[ -n "$_disc_svc" ]] || _disc_svc="$(saved_setting "$pid" SERVICE_NAME)"
      [[ -n "$_disc_svc" ]] || _disc_svc="${SERVICE_NAME:-ai-control-plane}"
      _eff_region="$CLI_REGION"
      [[ -n "$_eff_region" || ! -f "$ENV_OUT" ]] || _eff_region="$(saved_setting "$pid" REGION)"
      while IFS=$'\t' read -r _dk _dk2 _dv; do
        case "$_dk" in
          STATUS) _disc_status="$_dk2" ;;
          REGIONS) _disc_regions="$_dk2" ;;
          CHOSEN) _disc_chosen="$_dk2" ;;
          MAP)
            case "$_dk2" in
              REGION) _disc_region="$_dv" ;;
              SETTINGS_BUCKET) _disc_bucket="$_dv" ;;
              SESSION_SECRET_NAME) _disc_secret="$_dv" ;;
            esac ;;
        esac
      done < <(acp_discover_existing "$pid" "$_disc_svc" "$(trim_ws "$_eff_region")")
      if [[ "$_disc_status" == "found" && "$ALLOW_CONFIG_CHANGE" != "1" ]]; then
        _eff_bucket="$(saved_in_run SETTINGS_BUCKET)"
        [[ -n "$_eff_bucket" || ! -f "$ENV_OUT" ]] || _eff_bucket="$(saved_setting "$pid" SETTINGS_BUCKET)"
        _eff_secret="$(saved_in_run SESSION_SECRET_NAME)"
        [[ -n "$_eff_secret" || ! -f "$ENV_OUT" ]] || _eff_secret="$(saved_setting "$pid" SESSION_SECRET_NAME)"
        _disc_conflicts=()
        if [[ -z "$_disc_chosen" ]]; then
          _disc_conflicts+=("REGION: multiple (${_disc_regions})")
        else
          [[ -n "$_disc_region" && -n "$_eff_region" && "$(lower_trim "$_eff_region")" != "$_disc_region" ]] \
            && _disc_conflicts+=("REGION: ${_disc_region} -> $(lower_trim "$_eff_region")")
          [[ -n "$_disc_bucket" && -n "$_eff_bucket" && "$_eff_bucket" != "$_disc_bucket" ]] \
            && _disc_conflicts+=("SETTINGS_BUCKET: ${_disc_bucket} -> ${_eff_bucket}")
          [[ -n "$_disc_secret" && -n "$_eff_secret" && "$_eff_secret" != "$_disc_secret" ]] \
            && _disc_conflicts+=("SESSION_SECRET_NAME: ${_disc_secret} -> ${_eff_secret}")
        fi
        if [[ ${#_disc_conflicts[@]} -gt 0 ]]; then
          warn "${pid}: skipping $(basename "$ENV_OUT") write because this run conflicts with the running dashboard (${_disc_conflicts[*]-}); deploy.sh will stop with the conflict guide"
          continue
        fi
      fi
    fi
    PAIRS=("PROJECT_ID=${pid}")
    if [[ ! -f "$ENV_OUT" && "$NEW_DEPLOYMENT" != "1" && "$_disc_status" == "found" ]]; then
      # No snapshot on this machine, but the dashboard already runs: deploy.sh inherits its settings (region, settings
      # bucket, session secret, administrators, ...) and saves them here; only this run's flags are written now.
      printf '# AI Control Plane settings for %s, saved by scripts/install.sh (git-ignored).\n' "$pid" >"$ENV_OUT"
      printf '# Settings not written here are inherited from the running dashboard by scripts/deploy.sh.\n' >>"$ENV_OUT"
      info "${pid}: a dashboard already runs there; its settings are inherited (deploy.sh), not reset to the defaults"
    elif [[ ! -f "$ENV_OUT" ]]; then
      printf '# AI Control Plane settings for %s, saved by scripts/install.sh (git-ignored).\n' "$pid" >"$ENV_OUT"
      printf '# scripts/install.sh and scripts/deploy.sh --project %s read them; flags on the command line win.\n' "$pid" >>"$ENV_OUT"
      NEW_REGION="${CLI_REGION:-asia-northeast3}"
      INIT_ADMINS="$(strip_service_account_emails "${CLI_ADMINS:-}")"
      if [[ -z "$INIT_ADMINS" ]]; then
        if is_service_account_email "$ACCOUNT"; then
          warn "active gcloud account (${ACCOUNT}) is a service account; leaving ADMIN_EMAILS empty in $(basename "$ENV_OUT"). Pass --admins <email> or sign in with the built-in 'admin' Secret Manager password."
          warn "[한국어 안내] 현재 활성 gcloud 계정(${ACCOUNT})이 서비스 계정이므로 $(basename "$ENV_OUT")의 ADMIN_EMAILS를 비워 두었습니다. --admins <이메일>을 전달하거나 내장 'admin' 계정(Secret Manager 비밀번호)으로 로그인하세요."
        else
          INIT_ADMINS="$ACCOUNT"
        fi
      fi
      # No DATASET_LOCATION unless --dataset-location is given (saved below): deploy.sh puts the dataset in REGION, so
      # when an organization policy refuses the first region, a re-run with --region moves the dataset location too.
      PAIRS+=("SCAN_PROJECTS=" "REGION=${NEW_REGION}" "DEFAULT_LOCALE=ko"
        "WORKSPACE_TIMEZONE=Asia/Seoul" "ACCESS_MODE=google" "ADMIN_EMAILS=${INIT_ADMINS}"
        "ALLOWED_USERS=" "ENABLE_DATA_ACCESS_LOGS=true" "ENABLE_GE_OBSERVABILITY=true" "GE_PROMPT_LOGGING=true"
        "ENABLE_GOVERNANCE_ACTIONS=true")
    else
      if [[ -z "$CLI_ADMINS" ]]; then
        OLD_ADMINS="$(saved_setting "$pid" ADMIN_EMAILS)"
        CLEAN_OLD_ADMINS="$(strip_service_account_emails "$OLD_ADMINS")"
        if [[ -n "$(trim_ws "$OLD_ADMINS")" && "$CLEAN_OLD_ADMINS" != "$(trim_ws "$OLD_ADMINS")" ]]; then
          warn "removing stale service account ADMIN_EMAILS (${OLD_ADMINS}) from $(basename "$ENV_OUT"). Pass --admins <email> or sign in with the built-in 'admin' Secret Manager password."
          warn "[한국어 안내] $(basename "$ENV_OUT")에 저장된 서비스 계정 ADMIN_EMAILS(${OLD_ADMINS})를 제거했습니다. --admins <이메일>을 전달하거나 내장 'admin' 계정(Secret Manager 비밀번호)으로 로그인하세요."
          PAIRS+=("ADMIN_EMAILS=${CLEAN_OLD_ADMINS}")
        fi
      fi
      if [[ -n "$CLI_REGION" ]]; then
        # Earlier installers saved DATASET_LOCATION equal to the region of that run. Such a value follows a new --region
        # (it is emptied, so deploy.sh uses REGION); a different saved location or --dataset-location is kept. An
        # existing dataset never moves: deploy.sh only creates a missing one.
        OLD_REGION="$(saved_setting "$pid" REGION)"
        OLD_DSLOC="$(saved_setting "$pid" DATASET_LOCATION)"
        if [[ -n "$OLD_DSLOC" && "$(lower_trim "$OLD_DSLOC")" == "$(lower_trim "$OLD_REGION")" ]]; then
          PAIRS+=("DATASET_LOCATION=")
        fi
      fi
    fi
    if [[ "$CLI_LINK_PROJECTS" == "none" ]]; then
      PAIRS+=("SCAN_PROJECTS=")
    elif [[ -n "$NORMALIZED_LINK_PROJECTS" ]]; then
      FILT_LINKS=()
      IFS=',' read -r -a _larr <<<"$NORMALIZED_LINK_PROJECTS"
      for _lp in ${_larr[@]+"${_larr[@]}"}; do
        [[ -n "$_lp" && "$_lp" != "$pid" ]] && FILT_LINKS+=("$_lp")
      done
      PER_PID_LINKS=""
      [[ ${#FILT_LINKS[@]} -gt 0 ]] && PER_PID_LINKS="$(IFS=','; echo "${FILT_LINKS[*]}")"
      PAIRS+=("SCAN_PROJECTS=${PER_PID_LINKS}")
    fi
    for i in ${SAVE_KEYS[@]+"${!SAVE_KEYS[@]}"}; do
      PAIRS+=("${SAVE_KEYS[$i]}=${SAVE_VALS[$i]}")
    done
    update_snapshot "$ENV_OUT" "${PAIRS[@]}"
  done
fi

# Only the settings given on this run are passed on: deploy.sh reads the rest from deploy.<project>.env, so a re-run
# without --region or --admins keeps the region and administrators chosen before.
DEPLOY_CMD=("$ROOT/scripts/deploy.sh")
if [[ "$TARGET_PROJECTS" == *,* ]]; then
  DEPLOY_CMD+=(--projects "$TARGET_PROJECTS")
else
  DEPLOY_CMD+=(--project "$TARGET_PROJECTS")
fi
[[ -n "$CLI_REGION" ]] && DEPLOY_CMD+=(--region "$CLI_REGION")
[[ -n "$CLI_ADMINS" ]] && DEPLOY_CMD+=(--admins "$CLI_ADMINS")
[[ -n "$CLI_VIEWERS" ]] && DEPLOY_CMD+=(--viewers "$CLI_VIEWERS")   # "none" clears them in deploy.sh as well
if [[ "$CLI_LINK_PROJECTS" == "none" ]]; then
  DEPLOY_CMD+=(--link-projects none)
elif [[ -n "$NORMALIZED_LINK_PROJECTS" ]]; then
  DEPLOY_CMD+=(--link-projects "$NORMALIZED_LINK_PROJECTS")
fi
[[ ${#EXTRA_ARGS[@]} -gt 0 ]] && DEPLOY_CMD+=("${EXTRA_ARGS[@]}")

exec "${DEPLOY_CMD[@]}"
