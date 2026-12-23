# shellcheck shell=bash
# Shared helpers for scripts/install.sh, scripts/deploy.sh and scripts/prepare.sh.
# Source this file; do not execute it directly.
#
# Callers set DRY_RUN (0 or 1) before calling run() or any ensure_* function. With DRY_RUN=1 commands
# that change anything are printed instead of executed.

# Install result report + administrator hand-off guide (guide_* functions; no-ops until guide_init runs).
if [[ -f "$(dirname "${BASH_SOURCE[0]}")/guide.sh" ]]; then
  # shellcheck source=guide.sh
  source "$(dirname "${BASH_SOURCE[0]}")/guide.sh"
else
  # A partial copy of the scripts without the guide: every guide_* call is a no-op (no report).
  for _guide_fn in guide_init guide_ctx guide_mode guide_auto guide_warn guide_error guide_step guide_mark_changes \
      guide_unverified \
      guide_stopped_by_blockers guide_block guide_block_json guide_add_cleanup guide_report guide_warn_hook guide_exit_intended; do
    eval "${_guide_fn}() { :; }"
  done
  guide_count() { printf '0'; }
  guide_preflight_exit() { exit 0; }
  unset _guide_fn
fi

log()  { printf '\n==> %s\n' "$*"; guide_step "$*"; }
info() { printf '    %s\n' "$*"; }
warn() { printf '    warning: %s\n' "$*" >&2; guide_warn_hook "$*"; }
die()  { printf 'error: %s\n' "$*" >&2; guide_error "$*"; exit 1; }

# Sleeps SECONDS unless ACP_RETRY_SLEEP overrides it (used by offline unit tests).
_retry_sleep_common() {
  local secs="$1"
  if [[ -n "${ACP_RETRY_SLEEP-}" ]]; then
    secs="$ACP_RETRY_SLEEP"
  fi
  [[ "$secs" == "0" ]] || sleep "$secs"
}

# True when FILE contains a transient GCP API activation propagation error (SERVICE_DISABLED shortly after Step 1).
is_service_disabled_error() {
  [[ -s "${1:-}" ]] || return 1
  grep -Eiq 'SERVICE_DISABLED|enabled this API recently|has not been used in project .* before or it is disabled' "$1" 2>/dev/null
}

# True when FILE contains a transient Cloud KMS IAM propagation error after granting
# roles/cloudkms.cryptoKeyEncrypterDecrypter to a Google-managed service agent (15-60s on a new project).
is_kms_propagation_error() {
  [[ -s "${1:-}" ]] || return 1
  grep -Eiq 'PERMISSION_DENIED|FAILED_PRECONDITION|AccessDenied|does not have permission|permission denied|403' "$1" 2>/dev/null \
    && grep -Eiq 'kms|cryptoKey|crypto key|cloudkms|encrypter|decrypter|cmek|encryption key|gs-project-accounts|gcp-sa-|serverless-robot-prod|bigquery-encryption' "$1" 2>/dev/null
}

# Runs a command, or prints it with DRY_RUN=1.
# For direct gcloud/bq calls, retries transient SERVICE_DISABLED propagation errors (10s -> 20s -> 30s) and,
# when CMEK is enabled, transient KMS IAM propagation errors (10s -> 15s -> 20s -> 30s).
run() {
  if [[ "${DRY_RUN:-0}" == "1" ]]; then printf '    [dry-run] %s\n' "$*" >&2; return 0; fi
  if [[ "${1:-}" != "gcloud" && "${1:-}" != "bq" ]]; then
    "$@"
    return $?
  fi
  local err rc=0 attempt=1 wait_s sd_retries=0 kms_retries=0
  local -a waits=(10 20 30)
  local -a kms_waits=(10 15 20 30)
  err="$(mktemp 2>/dev/null || true)"
  if [[ -z "$err" ]]; then
    "$@"
    return $?
  fi
  while :; do
    if "$@" 2>"$err"; then
      [[ -s "$err" ]] && cat "$err" >&2
      rm -f "$err"
      [[ $sd_retries -eq 0 ]] || guide_auto "API 활성화 전파 지연(SERVICE_DISABLED): ${sd_retries}회 자동 재시도 후 성공 (${1-} ${2-} ${3-})"
      [[ $kms_retries -eq 0 ]] || guide_auto "KMS IAM 전파 지연(CMEK): ${kms_retries}회 자동 재시도 후 성공 (${1-} ${2-} ${3-})"
      return 0
    else
      rc=$?
    fi
    if [[ $sd_retries -lt 3 ]] && is_service_disabled_error "$err"; then
      wait_s="${waits[$sd_retries]}"
      sd_retries=$((sd_retries + 1))
      attempt=$((attempt + 1))
      warn "API activation still propagating (SERVICE_DISABLED, attempt ${attempt}/4); retrying in ${wait_s}s..."
      _retry_sleep_common "$wait_s"
      continue
    fi
    if [[ -n "${REGION_KMS_KEY:-}${DATASET_KMS_KEY_EFFECTIVE:-}" && $kms_retries -lt 4 ]] \
        && is_kms_propagation_error "$err"; then
      wait_s="${kms_waits[$kms_retries]}"
      kms_retries=$((kms_retries + 1))
      warn "Cloud KMS IAM grant still propagating (retry ${kms_retries}/4); retrying in ${wait_s}s..."
      _retry_sleep_common "$wait_s"
      continue
    fi
    [[ -s "$err" ]] && cat "$err" >&2
    rm -f "$err"
    return "$rc"
  done
}

# IAM bindings for a just-created service account (and recently enabled APIs returning SERVICE_DISABLED) can fail
# transiently until propagation finishes.
retry() {
  local n=0 err rc=0 saw_sd=0 wait_s
  local -a sd_waits=(10 20 30 30 30)
  err="$(mktemp 2>/dev/null || true)"
  while :; do
    if [[ -n "$err" ]]; then
      if "$@" 2>"$err"; then
        [[ -s "$err" ]] && cat "$err" >&2
        rm -f "$err"
        if [[ $n -gt 0 ]]; then
          if [[ "$saw_sd" == "1" ]]; then
            guide_auto "API 활성화 전파 지연(SERVICE_DISABLED): ${n}회 자동 재시도 후 성공 (${1-} ${2-} ${3-})"
          else
            guide_auto "IAM 전파 지연: ${n}회 자동 재시도 후 성공 (${1-} ${2-} ${3-})"
          fi
        fi
        return 0
      else
        rc=$?
      fi
    elif "$@"; then
      [[ $n -eq 0 ]] || guide_auto "IAM 전파 지연: ${n}회 자동 재시도 후 성공 (${1-} ${2-} ${3-})"
      return 0
    else
      rc=$?
    fi
    if [[ -n "$err" ]] && is_service_disabled_error "$err"; then
      saw_sd=1
    fi
    n=$((n + 1))
    if [[ $n -ge 6 ]]; then
      [[ -n "$err" && -s "$err" ]] && cat "$err" >&2
      rm -f "$err"
      return "$rc"
    fi
    if [[ "$saw_sd" == "1" ]]; then
      wait_s="${sd_waits[$((n - 1))]}"
      _retry_sleep_common "$wait_s"
    else
      _retry_sleep_common 10
    fi
  done
}

# Like retry(), but buffers stderr so transient propagation errors (such as a just-created scheduler service account
# returning NOT_FOUND or recently enabled API returning SERVICE_DISABLED on attempt 1) are printed only if all attempts fail.
retry_quiet() {
  local n=0 err rc=0 saw_sd=0 wait_s
  local -a sd_waits=(10 20 30 30 30)
  err="$(mktemp 2>/dev/null || true)"
  while :; do
    if [[ -n "$err" ]]; then
      if "$@" 2>"$err"; then
        rm -f "$err"
        if [[ $n -gt 0 ]]; then
          if [[ "$saw_sd" == "1" ]]; then
            guide_auto "API 활성화 전파 지연(SERVICE_DISABLED): ${n}회 자동 재시도 후 성공 (${1-} ${2-} ${3-})"
          else
            guide_auto "일시 오류(전파 지연): ${n}회 자동 재시도 후 성공 (${1-} ${2-} ${3-})"
          fi
        fi
        return 0
      else
        rc=$?
      fi
    elif "$@"; then
      return 0
    else
      rc=$?
    fi
    if [[ -n "$err" ]] && is_service_disabled_error "$err"; then
      saw_sd=1
    fi
    n=$((n + 1))
    if [[ $n -ge 6 ]]; then
      [[ -n "$err" && -s "$err" ]] && cat "$err" >&2
      rm -f "$err"
      return "$rc"
    fi
    if [[ "$saw_sd" == "1" ]]; then
      wait_s="${sd_waits[$((n - 1))]}"
      _retry_sleep_common "$wait_s"
    else
      _retry_sleep_common 10
    fi
  done
}

# wait_for_sa EMAIL PROJECT: a just-created service account can take up to ~60s to become visible to IAM.
wait_for_sa() {
  [[ "${DRY_RUN:-0}" == "1" ]] && return 0
  local email="$1" project="$2" i
  for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
    gcloud iam service-accounts describe "$email" --project="$project" >/dev/null 2>&1 && return 0
    _retry_sleep_common 5
  done
  warn "service account ${email} is not visible after 60s; continuing with retries"
  return 0
}

# Probes a deployed Cloud Run IAP endpoint without following redirects.
# On a standalone project (outside any GCP Organization) where IAP has not been initialized in Cloud Console,
# `gcloud run deploy --iap` succeeds with only a warning while the live IAP frontend returns HTTP 502 with
# "Empty Google Account OAuth client ID(s)/secret(s)." — which would break Google sign-in on /login.
# Returns 1 only when that broken IAP 502 state is confirmed after a short recheck; returns 0 otherwise.
probe_iap_bridge_ready() {  # probe_iap_bridge_ready URL
  local url="$1" attempt res code rest
  for attempt in 1 2; do
    res="$(python3 - "$url" <<'PY' 2>/dev/null || echo "000|"
import sys, urllib.error, urllib.request
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None
opener = urllib.request.build_opener(NoRedirect)
try:
    with opener.open(urllib.request.Request(sys.argv[1]), timeout=6) as r:
        body = r.read(256).decode("utf-8", errors="ignore").replace("\n", " ")
        print(f"{r.status}||{body}")
except urllib.error.HTTPError as e:
    body = ""
    try:
        body = e.read(256).decode("utf-8", errors="ignore").replace("\n", " ")
    except Exception:
        pass
    hdr = (e.headers.get("x-goog-iap-generated-response") or "").lower()
    print(f"{e.code}|{hdr}|{body}")
except Exception:
    print("000||")
PY
)"
    code="${res%%|*}"
    rest="${res#*|}"
    if [[ "$code" == "502" ]] && printf '%s' "$rest" | grep -Eiq 'Empty Google Account OAuth client|true\|.*OAuth client'; then
      [[ $attempt -lt 2 ]] && sleep 2 && continue
      return 1
    fi
    return 0
  done
  return 0
}

# Trims leading and trailing whitespace (including UTF-8 non-breaking spaces) from $1.
trim_ws() {
  local s="${1:-}" nbsp=$'\xc2\xa0'
  s="${s//"$nbsp"/ }"
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "$s"
}

# Normalizes CLI tokens pasted from email/messenger clients:
# - Converts leading Unicode em-dash (—), en-dash (–), horizontal bar (―), or minus (−) into --
# - Replaces non-breaking spaces with regular spaces and strips surrounding smart quotes (“ ” ‘ ’)
# - Splits --flag=value into (--flag value) so both "--project foo" and "--project=foo" work
NORMALIZED_ARGS=()
normalize_cli_args() {
  NORMALIZED_ARGS=()
  local tok k v d
  local em=$'\xe2\x80\x94' en=$'\xe2\x80\x93' hbar=$'\xe2\x80\x95' uminus=$'\xe2\x88\x92'
  local nbsp=$'\xc2\xa0' ldq=$'\xe2\x80\x9c' rdq=$'\xe2\x80\x9d' lsq=$'\xe2\x80\x98' rsq=$'\xe2\x80\x99'
  for tok in "$@"; do
    tok="${tok//"$nbsp"/ }"
    tok="${tok#"$ldq"}"; tok="${tok%"$rdq"}"
    tok="${tok#"$lsq"}"; tok="${tok%"$rsq"}"
    for d in "$em" "$en" "$hbar" "$uminus"; do
      if [[ "$tok" == "${d}${d}"* ]]; then
        tok="--${tok#"${d}${d}"}"
      elif [[ "$tok" == "${d}"* ]]; then
        tok="--${tok#"$d"}"
      fi
    done
    if [[ "$tok" == --*=* ]]; then
      k="${tok%%=*}"
      v="${tok#*=}"
      v="${v#"$ldq"}"; v="${v%"$rdq"}"
      v="${v#"$lsq"}"; v="${v%"$rsq"}"
      v="${v#\"}"; v="${v%\"}"
      v="${v#\'}"; v="${v%\'}"
      NORMALIZED_ARGS+=("$k" "$v")
    else
      NORMALIZED_ARGS+=("$tok")
    fi
  done
}

# Strips common copy-paste prefixes (such as "gcloud config set project ", "--project ", "project ",
# "projects/") and surrounding quotes/whitespace from a project ID, warning when a prefix was removed.
normalize_project_id() {
  local raw="${1:-}" cleaned prev
  local ldq=$'\xe2\x80\x9c' rdq=$'\xe2\x80\x9d' lsq=$'\xe2\x80\x98' rsq=$'\xe2\x80\x99'
  cleaned="$(trim_ws "$raw")"
  while :; do
    prev="$cleaned"
    cleaned="${cleaned#"$ldq"}"; cleaned="${cleaned%"$rdq"}"
    cleaned="${cleaned#"$lsq"}"; cleaned="${cleaned%"$rsq"}"
    cleaned="${cleaned#\"}"; cleaned="${cleaned%\"}"
    cleaned="${cleaned#\'}"; cleaned="${cleaned%\'}"
    cleaned="$(trim_ws "$cleaned")"
    if [[ "$cleaned" =~ ^[Gg][Cc][Ll][Oo][Uu][Dd][[:space:]]+[Cc][Oo][Nn][Ff][Ii][Gg][[:space:]]+[Ss][Ee][Tt][[:space:]]+[Pp][Rr][Oo][Jj][Ee][Cc][Tt][[:space:]]+(.+)$ ]]; then
      cleaned="${BASH_REMATCH[1]}"
    elif [[ "$cleaned" =~ ^--[Pp][Rr][Oo][Jj][Ee][Cc][Tt]([[:space:]]+|=)(.+)$ ]]; then
      cleaned="${BASH_REMATCH[2]}"
    elif [[ "$cleaned" =~ ^[Pp][Rr][Oo][Jj][Ee][Cc][Tt](_[Ii][Dd])?([[:space:]]+|=)(.+)$ ]]; then
      cleaned="${BASH_REMATCH[3]}"
    elif [[ "$cleaned" =~ ^[Pp][Rr][Oo][Jj][Ee][Cc][Tt][Ss]/(.+)$ ]]; then
      cleaned="${BASH_REMATCH[1]}"
    fi
    cleaned="$(trim_ws "$cleaned")"
    [[ "$cleaned" == "$prev" ]] && break
  done
  if [[ -n "$raw" && "$cleaned" != "$(trim_ws "$raw")" ]]; then
    warn "normalized PROJECT_ID '${raw}' -> '${cleaned}'"
  fi
  printf '%s' "$cleaned"
}

# Validates a Google Cloud project ID (6-30 lowercase letters, digits or hyphens, starting with a letter).
validate_project_id() {
  local pid="${1:-}" where="${2:-configuration}" lower
  [[ -n "$pid" && "$pid" != your-* && "$pid" != "PROJECT_ID" ]] || die "set PROJECT_ID in ${where}"
  if [[ "$pid" =~ ^[0-9]{6,}$ ]]; then
    die "invalid PROJECT_ID '${pid}' in ${where}: this looks like a project NUMBER; the installer needs the project ID. Look it up and re-run with it: gcloud projects describe ${pid} --format='value(projectId)'
  [한국어 안내] '${pid}' 는 프로젝트 번호로 보입니다. 설치에는 프로젝트 ID(영문 소문자로 시작)가 필요합니다. 아래 명령으로 ID 를 확인한 뒤 --project <프로젝트 ID> 로 다시 실행하세요:
    gcloud projects describe ${pid} --format='value(projectId)'"
  fi
  if [[ "$pid" =~ [A-Z] ]]; then
    lower="$(printf '%s' "$pid" | tr '[:upper:]' '[:lower:]')"
    die "PROJECT_ID '${pid}' contains uppercase letters (looks like a project Name). Set the lowercase project ID instead (for example '${lower}')"
  fi
  [[ "$pid" =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ ]] \
    || die "invalid PROJECT_ID '${pid}' in ${where}: enter only the lowercase Google Cloud project ID (for example 'my-project-123'), without 'project ' or spaces"
}

# valid_caps_api_url URL
# True for an https:// base URL of the Caps API with a host, an optional port and path, and nothing else (no
# credentials, query or fragment). Plain http is accepted only for a loopback host when CAPS_ALLOW_LOOPBACK_HTTP=1
# (offline tests against a local fake; never on Cloud Run).
valid_caps_api_url() {
  local url="$1"
  [[ "$url" =~ ^https://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$ ]] && return 0
  [[ "${CAPS_ALLOW_LOOPBACK_HTTP-}" == "1" \
      && "$url" =~ ^http://(127\.0\.0\.1|localhost)(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$ ]]
}

# Builds a <=63-character default Cloud Storage bucket name from PROJECT_ID and SERVICE_NAME.
default_settings_bucket() {
  local pid="$1" svc="$2" candidate max_svc short_svc
  candidate="${pid}-${svc}-settings"
  if [[ ${#candidate} -le 63 ]]; then
    printf '%s' "$candidate"
    return 0
  fi
  max_svc=$((63 - ${#pid} - 10))
  short_svc="${svc:0:$max_svc}"
  short_svc="${short_svc%-}"
  printf '%s' "${pid}-${short_svc}-settings"
}

# Builds a <=63-character default Cloud Storage bucket name for Cloud Build source staging
# (isolated from SETTINGS_BUCKET so BUILD_SA never gets permissions on production settings).
default_build_bucket() {
  local pid="$1" svc="$2" candidate max_svc short_svc
  candidate="${pid}-${svc}-build"
  if [[ ${#candidate} -le 63 ]]; then
    printf '%s' "$candidate"
    return 0
  fi
  max_svc=$((63 - ${#pid} - 7))
  short_svc="${svc:0:$max_svc}"
  short_svc="${short_svc%-}"
  printf '%s' "${pid}-${short_svc}-build"
}

# acp_discover_existing PROJECT SERVICE [PREFERRED_REGION]
# Finds the running dashboard (Cloud Run service SERVICE, any region) of an earlier deployment and prints what a re-run
# must keep, as tab-separated lines (read-only; nothing is changed):
#   STATUS  found|none|error  [message]        whether such a service exists (error: the list could not be read)
#   REGIONS r1,r2                              every region with a service of that name
#   CHOSEN  region                             the one this run updates (PREFERRED_REGION when it has one, else the
#                                              only one; empty when several exist and none is preferred)
#   MAP     KEY VALUE                          a deploy setting (deploy.env name) as the running service has it
#   EXTRA_ENV KEY VALUE / EXTRA_SECRET KEY NAME:VERSION   variables the installer does not manage (set by hand)
#   RETIRED KEY                                variables of earlier releases that an update takes off on purpose
# Settings come from the service's environment, its Secret Manager references, resources, scaling and network.
acp_discover_existing() {
  local project="$1" service="$2" preferred="${3:-}"
  python3 - "$project" "$service" "$preferred" <<'PYDISC' 2>/dev/null || printf 'STATUS\terror\tdiscovery failed\n'
import json, re, subprocess, sys

project, service, preferred = sys.argv[1], sys.argv[2], (sys.argv[3] or "").strip().lower()


def out(*fields):
    clean = [str(f).replace("\t", " ").replace("\r", " ").replace("\n", " ") for f in fields]
    print("\t".join(clean))


def gcloud(*args):
    try:
        r = subprocess.run(["gcloud", *args], capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout, r.stderr
    except Exception as err:  # pylint: disable=broad-except
        return 1, "", str(err)


def parse(text, default):
    text = (text or "").strip()
    if not text:
        return default
    for opener in ("[", "{"):
        if opener in text:
            try:
                return json.loads(text[text.index(opener):])
            except ValueError:
                pass
    return default


rc, so, se = gcloud("run", "services", "list", "--project", project, "--format=json")
if rc != 0:
    full = "\n".join(part for part in (se, so) if part)
    msg_lines = [ln for ln in full.strip().splitlines() if ln.strip()]
    msg = msg_lines[-1] if msg_lines else "gcloud run services list failed"
    # A project where Cloud Run was never turned on has no earlier deployment.
    if re.search(r"SERVICE_DISABLED|has not been used|is disabled|not enabled", full, re.I):
        out("STATUS", "none")
    else:
        out("STATUS", "error", msg[:240])
    sys.exit(0)
items = [s for s in parse(so, []) if isinstance(s, dict) and (s.get("metadata") or {}).get("name") == service]


def region_of(svc):
    meta = svc.get("metadata") or {}
    return ((meta.get("labels") or {}).get("cloud.googleapis.com/location") or svc.get("region") or "").strip().lower()


regions = sorted({region_of(s) for s in items if region_of(s)})
if not items:
    out("STATUS", "none")
    sys.exit(0)
out("STATUS", "found")
out("REGIONS", ",".join(regions))
chosen = preferred if preferred in regions else (regions[0] if len(regions) == 1 else "")
out("CHOSEN", chosen)
if not chosen:
    sys.exit(0)
svc = next(s for s in items if region_of(s) == chosen)
template = (svc.get("spec") or {}).get("template") or {}
if not ((template.get("spec") or {}).get("containers")):
    rc, so, _ = gcloud("run", "services", "describe", service, "--project", project, "--region", chosen,
                       "--format=json")
    svc = parse(so, {}) if rc == 0 else svc
    template = (svc.get("spec") or {}).get("template") or {}
tspec = template.get("spec") or {}
container = (tspec.get("containers") or [{}])[0]
env, secrets = {}, {}
for item in container.get("env") or []:
    name = item.get("name")
    if not name:
        continue
    if "value" in item:
        env[name] = str(item.get("value") or "")
    else:
        ref = ((item.get("valueFrom") or {}).get("secretKeyRef") or {})
        if ref.get("name"):
            secrets[name] = "%s:%s" % (ref["name"], ref.get("key") or "latest")

PLAIN = {  # environment variable of the service -> deploy setting
    "SETTINGS_BUCKET": "SETTINGS_BUCKET", "AUDIT_PROJECT": "AUDIT_PROJECT", "AUDIT_DATASET_ID": "AUDIT_DATASET",
    "WORKSPACE_TIMEZONE": "WORKSPACE_TIMEZONE", "ORGANIZATION_NAME": "ORGANIZATION_NAME",
    "DEFAULT_LOCALE": "DEFAULT_LOCALE", "ADMIN_EMAILS": "ADMIN_EMAILS", "ALLOWED_USERS": "ALLOWED_USERS",
    "DISCOVERY_ENGINE_LOCATIONS": "DISCOVERY_ENGINE_LOCATIONS", "AGENT_ENGINE_REGIONS": "AGENT_ENGINE_REGIONS",
    "SCAN_PROJECTS": "SCAN_PROJECTS", "SCAN_ALL_PROJECTS": "SCAN_ALL_PROJECTS",
    "BILLING_PROJECT_ID": "BILLING_PROJECT_ID", "BILLING_DATASET_ID": "BILLING_DATASET",
    "BILLING_TABLE_ID": "BILLING_TABLE", "BILLING_ACCOUNT_ID": "BILLING_ACCOUNT_ID", "AI_LOCATION": "AI_LOCATION",
    "AI_DEFAULT_MODEL": "AI_DEFAULT_MODEL", "PRODUCT_NAME": "PRODUCT_NAME", "DISABLED_MODULES": "DISABLED_MODULES",
    "CAPS_API_BASE_URL": "CAPS_API_BASE_URL", "CAPS_API_PROJECT": "CAPS_API_PROJECT", "PRICING_SYNC_TIME": "PRICING_SYNC_TIME",
    "PRICING_CURRENCY": "PRICING_CURRENCY", "TELEMETRY_AI_MODEL": "TELEMETRY_AI_MODEL",
    "TELEMETRY_DATASET": "TELEMETRY_DATASET", "TELEMETRY_DATASET_LOCATION": "DATASET_LOCATION",
    "GOOGLE_OAUTH_CLIENT_ID": "GOOGLE_OAUTH_CLIENT_ID", "GOOGLE_OAUTH_REDIRECT_URI": "GOOGLE_OAUTH_REDIRECT_URI",
    "GOOGLE_OAUTH_START_URL": "GOOGLE_OAUTH_START_URL", "GUEST_ACCESS": "GUEST_ACCESS",
    "GUEST_REDACT_TERMS": "GUEST_REDACT_TERMS",
}
SECRET_KEYS = {"SESSION_SECRET": "SESSION_SECRET_NAME", "ADMIN_INITIAL_PASSWORD": "ADMIN_SECRET_NAME",
               "CAPS_API_KEY": "CAPS_KEY_SECRET_NAME", "GOOGLE_OAUTH_CLIENT_SECRET": "OAUTH_SECRET_NAME"}
# Set by the installer on every deploy (derived values included): never "extra".
MANAGED = set(PLAIN) | set(SECRET_KEYS) | {
    "PROJECT_ID", "OAUTH_CONNECT_SECRET", "RUNTIME_SERVICE_ACCOUNT", "IAP_ORG_DOMAIN", "AUTH_MODE",
    "SIGN_IN_BRIDGE_URL", "PUBLIC_BASE_URL", "IAP_ACCESS_RESOURCE", "IAP_OAUTH_CLIENT", "IAP_AUDIENCE",
    "BRIDGE_RETURN_URL", "CAPS_API_INVOKER_IAM", "CLOUD_RUN_INVOKER_IAM"}
RETIRED = {"ENFORCEMENT_BACKEND", "DENY_ATTACHMENT", "ENFORCEMENT_JOB", "ENFORCEMENT_JOB_REGION",
           "USAGE_EVENTS_SUBSCRIPTION", "SCHEDULER_INVOKERS", "PYTHONPATH", "REALTIME_ENFORCEMENT",
           "ENFORCEMENT_SCHEDULE", "GRANT_ORG_ROLES"}

out("MAP", "REGION", chosen)
for key, setting in PLAIN.items():
    if env.get(key, "").strip():
        out("MAP", setting, env[key].strip())
for key, setting in SECRET_KEYS.items():
    if key in secrets:
        out("MAP", setting, secrets[key].split(":", 1)[0])
connect = env.get("OAUTH_CONNECT_SECRET", "")
if "/secrets/" in connect:
    out("MAP", "OAUTH_CONNECT_SECRET_NAME", connect.rsplit("/secrets/", 1)[1])
public = env.get("PUBLIC_BASE_URL", "").strip()
if public and not re.match(r"^https://[^/]+\.run\.app/?$", public):
    out("MAP", "PUBLIC_BASE_URL", public)   # a custom domain; *.run.app follows the region by itself
auth = env.get("AUTH_MODE", "").strip().lower()
if auth == "iap":
    out("MAP", "ACCESS_MODE", "iap")
elif auth == "google":
    if env.get("GOOGLE_OAUTH_CLIENT_ID") and not env.get("SIGN_IN_BRIDGE_URL"):
        out("MAP", "ACCESS_MODE", "google_oauth")
    else:
        bridge = env.get("SIGN_IN_BRIDGE_URL") or env.get("IAP_ACCESS_RESOURCE")
        out("MAP", "ACCESS_MODE", "google" if bridge else "password")
limits = (container.get("resources") or {}).get("limits") or {}
if limits.get("memory"):
    out("MAP", "MEMORY", limits["memory"])
if limits.get("cpu"):
    out("MAP", "CPU", limits["cpu"])
annotations = (template.get("metadata") or {}).get("annotations") or {}
if annotations.get("autoscaling.knative.dev/maxScale"):
    out("MAP", "MAX_INSTANCES", annotations["autoscaling.knative.dev/maxScale"])
if annotations.get("autoscaling.knative.dev/minScale"):
    out("MAP", "MIN_INSTANCES", annotations["autoscaling.knative.dev/minScale"])
nics = parse(annotations.get("run.googleapis.com/network-interfaces") or "", [])
if isinstance(nics, list) and nics and isinstance(nics[0], dict) and nics[0].get("network"):
    out("MAP", "VPC_NETWORK", nics[0]["network"])
    if nics[0].get("subnetwork"):
        out("MAP", "VPC_SUBNET", nics[0]["subnetwork"])
    if annotations.get("run.googleapis.com/vpc-access-egress"):
        out("MAP", "VPC_EGRESS", annotations["run.googleapis.com/vpc-access-egress"])
sa = (tspec.get("serviceAccountName") or "").strip()
m = re.match(r"^([a-z][a-z0-9-]{4,28}[a-z0-9])@%s\.iam\.gserviceaccount\.com$" % re.escape(project), sa)
if m:
    out("MAP", "SERVICE_ACCOUNT_ID", m.group(1))
for key in sorted(env):
    if key in RETIRED:
        out("RETIRED", key)
    elif key not in MANAGED:
        out("EXTRA_ENV", key, env[key])
for key in sorted(secrets):
    if key in RETIRED:
        out("RETIRED", key)
    elif key not in MANAGED:
        out("EXTRA_SECRET", key, secrets[key])
PYDISC
}

# acp_update_snapshot FILE KEY=VALUE...: replaces each KEY's line in FILE (deploy.PROJECT_ID.env), or appends it; every
# other line (including lines added by hand) is kept. Values bash would expand inside double quotes are single-quoted.
acp_update_snapshot() {
  python3 - "$@" <<'PY'
import os, re, shlex, sys
path, pairs = sys.argv[1], sys.argv[2:]
lines = []
if os.path.exists(path):
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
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

# Normalizes an IAM member entry for BRIDGE_MEMBERS / IAP_MEMBERS so bare emails ("alice@example.com"),
# wildcard domains ("*@example.com") or bare domains ("example.com") work without failing gcloud iap.
normalize_iam_member() {
  local m
  m="$(trim_ws "${1:-}")"
  [[ -n "$m" ]] || return 0
  case "$m" in
    allUsers|allAuthenticatedUsers|user:*|group:*|domain:*|serviceAccount:*|principal:*|principalSet:*)
      printf '%s' "$m" ;;
    \*@*)
      printf 'domain:%s' "${m#\*@}" ;;
    *@*)
      printf 'user:%s' "$m" ;;
    *.*)
      printf 'domain:%s' "$m" ;;
    *)
      printf '%s' "$m" ;;
  esac
}

# Formats an active gcloud account email as a user: or serviceAccount: IAM member.
caller_iam_member() {
  local acct
  acct="$(trim_ws "${1:-}")"
  if [[ "$acct" == *.gserviceaccount.com ]]; then
    printf 'serviceAccount:%s' "$acct"
  else
    printf 'user:%s' "$acct"
  fi
}

# True when $1 is a Google Cloud service account email (*.gserviceaccount.com).
is_service_account_email() {
  local acct
  acct="$(trim_ws "${1:-}" | tr '[:upper:]' '[:lower:]')"
  [[ "$acct" == *.gserviceaccount.com ]]
}

# Drops any *.gserviceaccount.com entries from a comma-separated email list (used to clean stale ADMIN_EMAILS).
strip_service_account_emails() {
  local raw="${1:-}" tok kept=()
  IFS=',' read -r -a _toks <<<"$raw"
  for tok in ${_toks[@]+"${_toks[@]}"}; do
    tok="$(trim_ws "$tok")"
    [[ -n "$tok" ]] || continue
    if is_service_account_email "$tok"; then
      continue
    fi
    kept+=("$tok")
  done
  if [[ ${#kept[@]} -gt 0 ]]; then
    (IFS=','; printf '%s' "${kept[*]}")
  fi
}

# iap_org_domain PROJECT
# Primary domain of the project's organization (the organization resource's display name). Prints nothing when the
# project has no organization or the caller may not read it (roles/resourcemanager.organizationViewer).
iap_org_domain() {
  local project="$1" org_id disp
  [[ "${DRY_RUN:-0}" == "1" && "${PREFLIGHT_ONLY:-0}" != "1" ]] && return 0
  org_id="$(gcloud projects get-ancestors "$project" --format=json 2>/dev/null | python3 -c '
import json, sys
try:
    for item in json.load(sys.stdin):
        if item.get("type") == "organization" and item.get("id"):
            print(item["id"]); break
except Exception:
    pass
' 2>/dev/null || true)"
  [[ -n "$org_id" ]] || return 0
  disp="$(gcloud organizations describe "$org_id" --format='value(displayName)' 2>/dev/null || true)"
  disp="$(trim_ws "$disp" | tr '[:upper:]' '[:lower:]')"
  [[ "$disp" =~ ^[a-z0-9-]+(\.[a-z0-9-]+)+$ ]] && printf '%s' "$disp"
  return 0
}

# validate_oauth_client_json FILE EXPECTED_REDIRECT_URI [MODE]
# Validates a downloaded Google OAuth Web application client JSON without printing its client_secret.
# Prints the client_id on stdout; emits warnings on stderr if the expected redirect URI is missing.
# MODE is "google_oauth" (default; checks BASE_URL/auth/google/callback) or "iap" (checks IAP handleRedirect URI).
validate_oauth_client_json() {
  local json_file="$1" expected_uri="$2" mode="${3:-google_oauth}"
  [[ -f "$json_file" ]] || die "OAuth client JSON file not found: ${json_file} [한국어] OAuth 클라이언트 JSON 파일을 찾을 수 없습니다: ${json_file}"
  python3 - "$json_file" "$expected_uri" "$mode" <<'PYOAUTH'
import json, re, sys

path, expected_uri, mode = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    with open(path, encoding="utf-8") as fh:
        raw = json.load(fh)
except Exception as err:  # pylint: disable=broad-except
    sys.exit("invalid OAuth client JSON (%s): %s" % (path, type(err).__name__))

if not isinstance(raw, dict) or not isinstance(raw.get("web"), dict):
    sys.exit("OAuth client JSON (%s) is not a 'Web application' client (expected top-level 'web' object) "
             "[한국어] 웹 애플리케이션(Web application) 유형의 OAuth 클라이언트 JSON 이 아닙니다." % path)
body = raw["web"]
cid_raw = body.get("client_id")
csec_raw = body.get("client_secret")
if not isinstance(cid_raw, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*\.apps\.googleusercontent\.com", cid_raw.strip()):
    sys.exit("OAuth client JSON (%s) has no valid client_id (...apps.googleusercontent.com; only [A-Za-z0-9._-] allowed) "
             "[한국어] OAuth 클라이언트 JSON 의 client_id 형식이 올바르지 않습니다(...apps.googleusercontent.com)." % path)
cid = cid_raw.strip()
if not isinstance(csec_raw, str) or not csec_raw.strip() or re.search(r"[\x00-\x1f\x7f]", csec_raw):
    sys.exit("OAuth client JSON (%s) has no valid client_secret (download the JSON right after creating the client; control characters are not allowed) "
             "[한국어] OAuth 클라이언트 JSON 에 올바른 client_secret 이 없습니다. 클라이언트 생성 직후 내려받은 JSON 을 사용하세요." % path)

uris = [str(u).strip() for u in (body.get("redirect_uris") or []) if str(u).strip()]
if mode == "iap":
    iap_uri = "https://iap.googleapis.com/v1/oauth/clientIds/%s:handleRedirect" % cid
    if iap_uri not in uris:
        print("WARN_URI|" + iap_uri, file=sys.stderr)
elif expected_uri:
    if expected_uri not in uris:
        print("WARN_URI|" + expected_uri, file=sys.stderr)

print(cid)
PYOAUTH
}

# The two Python programs of configure_iap_custom_oauth. They are functions on purpose: bash 5.2 (Cloud Shell, Debian 13)
# loses a here-document that belongs to an `if` inside "$( ... )" and feeds the following shell lines to Python.
_iap_write_settings() {
  python3 - "$1" "$2" <<'PYIAPSET'
import json, os, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    raw = json.load(fh)
web = raw["web"]
cid = str(web["client_id"]).strip()
csec = str(web["client_secret"]).strip()
fd = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write("accessSettings:\n")
    fh.write("  oauthSettings:\n")
    fh.write("    clientId: %s\n" % json.dumps(cid))
    fh.write("    clientSecret: %s\n" % json.dumps(csec))
PYIAPSET
}

_iap_scrub_error() {
  python3 - "$1" "$2" <<'PYSCRUB'
import json, re, sys
try:
    with open(sys.argv[2], encoding="utf-8", errors="replace") as fh:
        txt = " ".join(fh.read().splitlines()[-3:])
except Exception:
    txt = ""
try:
    with open(sys.argv[1], encoding="utf-8") as fh:
        sec = str((json.load(fh).get("web") or {}).get("client_secret") or "").strip()
    if sec:
        txt = txt.replace(sec, "****")
except Exception:
    pass
txt = re.sub(r"GOCSPX-[^\s\"']+", "GOCSPX-****", txt)
sys.stdout.write(txt[:240])
PYSCRUB
}

# configure_iap_custom_oauth PROJECT REGION SERVICE JSON_FILE
# Wires a downloaded Web OAuth client JSON into Cloud Run IAP via `gcloud iap settings set`.
# Never prints or persists client_secret (writes a 0600 temp YAML inside a 0700 dir with EXIT/INT/TERM trap cleanup).
configure_iap_custom_oauth() {
  local project="$1" region="$2" service="$3" json_file="$4"
  local cid="" err="" val_err="" set_rc=0 detail=""
  val_err="$(mktemp)"
  cid="$(validate_oauth_client_json "$json_file" "" iap 2>"$val_err" || true)"
  if [[ -f "$val_err" ]]; then
    while IFS= read -r _vline; do
      if [[ "$_vline" == WARN_URI\|* ]]; then
        warn "OAuth client JSON is missing the Cloud Run IAP redirect URI: ${_vline#WARN_URI|} (add it in Google Cloud Console > Auth > Clients). [한국어 안내] OAuth 클라이언트의 승인된 리디렉션 URI에 ${_vline#WARN_URI|} 를 추가하세요."
      elif [[ -n "$_vline" ]]; then
        err="$_vline"
      fi
    done <"$val_err"
    rm -f "$val_err"
  fi
  [[ -n "$cid" ]] || die "${err:-invalid OAuth client JSON for IAP}"
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    info "[dry-run] configure custom IAP OAuth client (${cid}) on ${service} via gcloud iap settings set (secret masked)"
    IAP_OAUTH_CLIENT="custom"
    return 0
  fi
  detail="$(
    set -euo pipefail
    tmpdir="$(umask 077; mktemp -d)"
    trap 'rm -rf "$tmpdir"' EXIT
    trap 'rm -rf "$tmpdir"; exit 130' INT
    trap 'rm -rf "$tmpdir"; exit 143' TERM
    cfg="${tmpdir}/iap-settings.yaml"
    if ! _iap_write_settings "$json_file" "$cfg"; then
      printf '__PREP_ERR__'
      exit 1
    fi
    set_err="${tmpdir}/err.log"
    if retry gcloud iap settings set "$cfg" \
        --project="$project" --resource-type=cloud-run --region="$region" --service="$service" --quiet >/dev/null 2>"$set_err"; then
      exit 0
    fi
    _iap_scrub_error "$json_file" "$set_err" || true
    exit 1
  )" || set_rc=$?
  if [[ "$set_rc" == "0" ]]; then
    IAP_OAUTH_CLIENT="custom"
    info "configured custom IAP OAuth client (${cid}) on ${service} (secret masked)"
    guide_auto "맞춤 IAP OAuth 클라이언트(${cid})를 ${service} 에 자동 연결"
    return 0
  fi
  [[ "$detail" == "__PREP_ERR__" ]] && die "failed to prepare IAP OAuth settings file"
  warn "could not apply custom IAP OAuth client (${cid}) on ${service}: ${detail} [한국어 안내] ${service} 의 Cloud Run IAP 맞춤 OAuth 클라이언트 설정에 실패했습니다(${detail}). --oauth-client-json 으로 직접 Google OAuth 모드(google_oauth)를 사용하거나 콘솔에서 IAP OAuth 설정을 확인하세요."
  return 1
}

# preflight_iap_signin_risk PROJECT PROJECT_NUMBER REGION SERVICE ACCESS_MODE BASE_URL ACCOUNT ADMINS VIEWERS
# Read-only check (runs in both --preflight-only and install) that warns early when Google-managed Cloud Run IAP
# (application=995920231026&source=scrip / ServiceNotAllowed) is likely to block Google sign-in:
#   1) deployer/admin email domain differs from project owner domain(s) or detected org domain, OR
#   2) iam.managed.allowedPolicyMembers lists multiple organizations (2+ organizations/ in allowedPrincipalSets), OR
#   3) org domain could not be read (IAP_ORG_DOMAIN empty) while DRS (ORGPOL_DRS=1) is enforced.
# Prints exact Redirect URI, Console OAuth client creation link, and one-click --oauth-client-json command.
preflight_iap_signin_risk() {
  local project="$1" number="$2" region="$3" service="$4" access_mode="$5" base_url="$6"
  local account="$7" admins="${8:-}" viewers="${9:-}"
  [[ "$access_mode" == "google" || "$access_mode" == "iap" ]] || return 0
  [[ "${DRY_RUN:-0}" == "1" && "${PREFLIGHT_ONLY:-0}" != "1" ]] && return 0
  [[ "${IAP_OAUTH_CLIENT:-}" == "custom" ]] && return 0
  [[ -n "${IAP_OAUTH_CLIENT_JSON:-}" ]] && return 0
  [[ "$access_mode" == "google" && -n "${GOOGLE_OAUTH_CLIENT_ID:-}" ]] && return 0

  local bridge_svc="${service}-signin"
  local iap_svc="$bridge_svc"
  [[ "$access_mode" == "iap" ]] && iap_svc="$service"
  local redirect_uri="${base_url%/}/auth/google/callback"
  local redirect_label="리디렉션 URI (배포 전 확정값)"
  local console_url="https://console.cloud.google.com/auth/clients/create?project=${project}"
  local one_click="scripts/install.sh --project ${project} --region ${region}"
  [[ -n "${CAPS_API_BASE_URL:-}" ]] && one_click+=" --caps-api-url ${CAPS_API_BASE_URL}"
  [[ -n "${CAPS_API_PROJECT:-}" ]] && one_click+=" --caps-api-project ${CAPS_API_PROJECT}"
  if [[ "$access_mode" == "iap" ]]; then
    redirect_uri="https://iap.googleapis.com/v1/oauth/clientIds/<CLIENT_ID>:handleRedirect"
    redirect_label="IAP 리디렉션 URI (클라이언트 생성 후 등록)"
    one_click+=" --access-mode iap --oauth-client-json <client_secret.json>"
  else
    one_click+=" --oauth-client-json <client_secret.json>"
  fi

  local res="" status="" reasons=""
  res="$(ACP_IAP_PF_PROJECT="$project" ACP_IAP_PF_REGION="$region" ACP_IAP_PF_SVC="$iap_svc" \
    ACP_IAP_PF_ACCOUNT="$account" ACP_IAP_PF_ADMINS="$admins" ACP_IAP_PF_VIEWERS="$viewers" \
    ACP_IAP_PF_ORG_DOMAIN="${IAP_ORG_DOMAIN:-}" ACP_IAP_PF_DRS="${ORGPOL_DRS:-0}" \
    ACP_IAP_PF_MULTI_ORG="${ORGPOL_MULTI_ORG:-0}" python3 - <<'PYIAPRISK' 2>/dev/null || true
import json, os, re, subprocess

project = os.environ["ACP_IAP_PF_PROJECT"]
region = os.environ["ACP_IAP_PF_REGION"]
svc = os.environ["ACP_IAP_PF_SVC"]
account = os.environ.get("ACP_IAP_PF_ACCOUNT") or ""
admins = os.environ.get("ACP_IAP_PF_ADMINS") or ""
viewers = os.environ.get("ACP_IAP_PF_VIEWERS") or ""
org_domain = (os.environ.get("ACP_IAP_PF_ORG_DOMAIN") or "").strip().lower()
drs = os.environ.get("ACP_IAP_PF_DRS") == "1"
multi_org = os.environ.get("ACP_IAP_PF_MULTI_ORG") == "1"
EMAIL_RE = re.compile(r"^[a-z0-9._%+'\-]+@([a-z0-9-]+(?:\.[a-z0-9-]+)+)$")


def gc(*args):
    try:
        r = subprocess.run(["gcloud", *args, "--quiet"], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout, r.stderr
    except Exception:  # pylint: disable=broad-except
        return 1, "", ""


def domain_of(raw):
    val = (raw or "").strip().lower()
    for pfx in ("user:", "group:", "domain:"):
        if val.startswith(pfx):
            val = val[len(pfx):]
            if pfx == "domain:":
                return val if "." in val and not val.endswith("gserviceaccount.com") else ""
    if val.startswith("*@"):
        val = "x" + val[1:]
    m = EMAIL_RE.match(val)
    if not m:
        return ""
    dom = m.group(1)
    return "" if dom.endswith("gserviceaccount.com") else dom


# Skip warning if a custom IAP OAuth client is already configured on the service or project.
for scope in (["--resource-type=cloud-run", "--service=" + svc, "--region=" + region], []):
    rc, so, _ = gc("iap", "settings", "get", "--project=" + project, *scope, "--format=json")
    if rc == 0 and "{" in so:
        try:
            data = json.loads(so[so.index("{"):])
            if ((data.get("accessSettings") or {}).get("oauthSettings") or {}).get("clientId"):
                print("CUSTOM|")
                raise SystemExit(0)
        except ValueError:
            pass

caller_domains = []
for token in [account] + re.split(r"[,\s]+", admins + "," + viewers):
    dom = domain_of(token)
    if dom and dom not in caller_domains:
        caller_domains.append(dom)

owner_domains = []
rc, so, _ = gc("projects", "get-iam-policy", project, "--format=json")
if rc == 0 and "{" in so:
    try:
        pol = json.loads(so[so.index("{"):])
        for b in pol.get("bindings") or []:
            if b.get("role") == "roles/owner":
                for m in b.get("members") or []:
                    dom = domain_of(m)
                    if dom and dom not in owner_domains:
                        owner_domains.append(dom)
    except ValueError:
        pass

reasons = []
if org_domain:
    diff_org = [d for d in caller_domains if d != org_domain]
    if diff_org:
        reasons.append("설치/관리자 도메인(%s)이 프로젝트 조직 도메인(%s)과 다름" % (", ".join(diff_org), org_domain))
if owner_domains:
    diff_owner = [d for d in caller_domains if d not in owner_domains]
    if diff_owner:
        reasons.append("설치/관리자 도메인(%s)이 프로젝트 소유자 도메인(%s)과 다름" % (", ".join(diff_owner), ", ".join(owner_domains)))
if multi_org:
    reasons.append("iam.managed.allowedPolicyMembers 에 복수 조직(2개 이상 organizations/) 허용")
if drs and not org_domain:
    reasons.append("도메인 제한 공유(DRS) 활성 상태에서 프로젝트 조직 도메인을 읽지 못함")

if reasons:
    print("RISK|" + "; ".join(reasons))
else:
    print("OK|")
PYIAPRISK
)"
  status="${res%%|*}"
  reasons="${res#*|}"
  if [[ "$status" == "CUSTOM" ]]; then
    IAP_OAUTH_CLIENT="custom"
    return 0
  fi
  [[ "$status" == "RISK" ]] || return 0

  warn "[주의] Google 관리형 Cloud Run IAP(application=995920231026&source=scrip / ServiceNotAllowed) 로그인 차단 위험 (${reasons}): 사용자가 프로젝트와 다른 조직 소속이거나 Google Workspace 관리 콘솔 '앱 > 추가 Google 서비스 > 개별 제어가 없는 추가 서비스 액세스(Apps > Additional Google services > Access to additional services without individual control)'가 OFF 이면 로그인이 차단됩니다. 우회 방법: (1) OAuth 클라이언트 생성(${console_url}) 시 리디렉션 URI ${redirect_uri} 등록 후 '${one_click}' 실행, (2) Workspace 추가 Google 서비스(개별 제어 없음) ON, 또는 (3) 배포 후 내장 'admin' 계정(Secret Manager: ${ADMIN_SECRET_NAME:-${service}-admin-password})으로 로그인해 설정 > 접근 제어에서 Google OAuth 클라이언트 연결(재배포 없음)."
  info "  [OAuth 사전 준비] ${redirect_label}: ${redirect_uri}"
  info "  [OAuth 사전 준비] OAuth 클라이언트 생성 링크   : ${console_url}"
  info "  [OAuth 사전 준비] 원클릭 설치/업데이트 명령    : ${one_click}"
}

# configure_iap_access PROJECT PROJECT_NUMBER REGION SERVICE MODE [EXTRA_MEMBERS]
# Lets Google accounts through Identity-Aware Proxy on SERVICE and reports exactly who IAP admits. IAP stops every
# account that roles/iap.httpsResourceAccessor does not cover on Google's own page ("You don't have access"), before
# the dashboard can show or record anything, so a refused binding must never pass silently.
#   MODE bridge (the Google sign-in bridge; the dashboard approves people afterwards):
#     - no domain restricted sharing: allAuthenticatedUsers (with IAP's Google-managed OAuth client this still means
#       accounts of the project's organization only);
#     - domain restricted sharing, or allAuthenticatedUsers refused: domain: bindings for the organization's domain and
#       for the domains of ADMIN_EMAILS / ALLOWED_USERS, of people on the project IAM policy and of Gemini Enterprise
#       license holders (public mail domains and google.com excluded).
#   MODE gate (the dashboard itself behind IAP; everyone IAP admits is a viewer): an allowlist only, no organization-
#     wide bindings.
#   Both: user: bindings for ADMIN_EMAILS / ALLOWED_USERS (domain: for *@domain entries) and EXTRA_MEMBERS
#   (BRIDGE_MEMBERS / IAP_MEMBERS). Sets IAP_OAUTH_CLIENT (managed | custom | unknown) and appends a block to
#   IAP_REPORT (printed by iap_access_report at the end of the deployment).
# Reads ADMIN_EMAILS, ALLOWED_USERS, ORGPOL_DRS, IAP_ORG_DOMAIN, DISCOVERY_ENGINE_LOCATIONS and DRY_RUN.
IAP_REPORT=()
configure_iap_access() {
  local project="$1" number="$2" region="$3" service="$4" mode="$5" extra="${6:-}" out kind a b
  local admitted="" refused="" failed="" readback=0 human missing="" kept="" unread=0
  out="$(ACP_IAP_ADMINS="${ADMIN_EMAILS:-}" ACP_IAP_VIEWERS="${ALLOWED_USERS:-}" ACP_IAP_EXTRA="$extra" \
    ACP_IAP_MODE="$mode" ACP_IAP_DRS="${ORGPOL_DRS:-0}" ACP_IAP_ORG_DOMAIN="${IAP_ORG_DOMAIN:-}" \
    ACP_IAP_GE_LOCATIONS="${DISCOVERY_ENGINE_LOCATIONS:-global}" ACP_IAP_DRY="${DRY_RUN:-0}" \
    ACP_IAP_UPGRADE="${IAP_UPGRADE:-0}" ACP_IAP_SYNC="${IAP_SYNC_ON_UPGRADE:-false}" \
    python3 - "$project" "$number" "$region" "$service" <<'PYIAP'
import json, os, re, subprocess, sys, time, urllib.parse, urllib.request

project, number, region, service = sys.argv[1:5]
mode = os.environ.get("ACP_IAP_MODE") or "bridge"
dry = os.environ.get("ACP_IAP_DRY") == "1"
drs = os.environ.get("ACP_IAP_DRS") == "1"
ROLE = "roles/iap.httpsResourceAccessor"
SKIP = {"gmail.com", "googlemail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com", "icloud.com", "me.com",
        "aol.com", "proton.me", "protonmail.com", "naver.com", "daum.net", "hanmail.net", "kakao.com", "nate.com",
        "google.com"}
EMAIL = re.compile(r"^[a-z0-9._%+'\-]+@([a-z0-9-]+(?:\.[a-z0-9-]+)+)$")
POLICY = re.compile(r"permitted customer|allowedPolicyMemberDomains|allowedPolicyMembers|organization polic", re.I)
TRANSIENT = re.compile(r"NOT_FOUND|not found|UNAVAILABLE|DEADLINE|try again|ABORTED|concurrent|etag", re.I)


def gc(*args, timeout=120):
    try:
        r = subprocess.run(["gcloud", *args, "--quiet"], capture_output=True, text=True, timeout=timeout,
                           stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout, r.stderr
    except Exception as err:  # pylint: disable=broad-except
        return 1, "", str(err)


def emit(*fields):
    print("|".join(str(f).replace("|", "/").replace("\n", " ") for f in fields), flush=True)


def domain_of(value):
    value = (value or "").strip().lower()
    if value.startswith("*@"):
        value = "x" + value[1:]
    m = EMAIL.match(value)
    return m.group(1) if m else ""


def usable(domain):
    return bool(domain) and domain not in SKIP and not domain.endswith("gserviceaccount.com")


entries = [t for t in re.split(r"[,\s]+", (os.environ.get("ACP_IAP_ADMINS") or "") + "," +
                               (os.environ.get("ACP_IAP_VIEWERS") or "")) if t.strip()]
explicit, entry_domains = [], []
for raw in entries:
    token = raw.strip().lower()
    dom = domain_of(token)
    if not dom or dom.endswith("gserviceaccount.com"):
        continue
    principal = "domain:" + dom if token.startswith("*@") else "user:" + token
    if principal not in explicit:
        explicit.append(principal)
    if usable(dom) and dom not in entry_domains:
        entry_domains.append(dom)
for raw in re.split(r"[,\s]+", os.environ.get("ACP_IAP_EXTRA") or ""):
    member = raw.strip()
    if not member:
        continue
    low_m = member.lower()
    if low_m.endswith(".gserviceaccount.com") and not low_m.startswith("serviceaccount:"):
        continue
    if not re.match(r"^(allUsers|allAuthenticatedUsers|user:|group:|domain:|serviceAccount:|principal)", member):
        member = ("domain:" + member[2:]) if member.startswith("*@") else \
                 ("user:" + member) if "@" in member else ("domain:" + member)
    if member == "allUsers" or (member == "allAuthenticatedUsers" and drs):
        continue  # never public; allAuthenticatedUsers is refused under domain restricted sharing
    if member not in explicit:
        explicit.append(member)

done = set()


def bind(principal):
    if principal in done:
        return "dup"
    done.add(principal)
    if dry:
        emit("DRY", principal)
        return "dry"
    text = ""
    for attempt in range(3):
        rc, so, se = gc("iap", "web", "add-iam-policy-binding", "--resource-type=cloud-run", "--service=" + service,
                        "--region=" + region, "--project=" + project, "--member=" + principal, "--role=" + ROLE,
                        "--condition=None")
        if rc == 0:
            emit("OK", principal)
            return "ok"
        text = (se or so or "").strip()
        if POLICY.search(text):
            emit("POLICY", principal)
            return "policy"
        if attempt < 2 and TRANSIENT.search(text):
            time.sleep(6)
            continue
        break
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    emit("FAIL", principal, (lines[-1] if lines else "error")[:240])
    return "fail"


def project_domains():
    rc, so, _ = gc("projects", "get-iam-policy", project, "--format=json")
    found = []
    if rc != 0:
        return found
    try:
        policy = json.loads(so[so.index("{"):]) if "{" in so else {}
    except ValueError:
        return found
    for binding in policy.get("bindings") or []:
        for member in binding.get("members") or []:
            if member.startswith(("user:", "group:")):
                dom = domain_of(member.split(":", 1)[1])
                if usable(dom) and dom not in found:
                    found.append(dom)
    return found


def license_domains():
    if dry:
        return []
    rc, token, _ = gc("auth", "print-access-token", timeout=30)
    token = token.strip()
    if rc != 0 or not token:
        return []
    counts = {}
    for loc in [l.strip() for l in (os.environ.get("ACP_IAP_GE_LOCATIONS") or "global").split(",") if l.strip()]:
        host = ("https://discoveryengine.googleapis.com" if loc == "global"
                else "https://%s-discoveryengine.googleapis.com" % loc)
        url = "%s/v1alpha/projects/%s/locations/%s/userStores/default_user_store/userLicenses?pageSize=500" % (
            host, project, loc)
        page = ""
        for _ in range(4):
            req = urllib.request.Request(url + ("&pageToken=" + urllib.parse.quote(page) if page else ""), headers={
                "Authorization": "Bearer " + token, "X-Goog-User-Project": project})
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    data = json.load(resp)
            except Exception:  # pylint: disable=broad-except
                break
            for item in data.get("userLicenses") or []:
                dom = domain_of(item.get("userPrincipal") or "")
                if usable(dom):
                    counts[dom] = counts.get(dom, 0) + 1
            page = data.get("nextPageToken") or ""
            if not page:
                break
    return sorted(counts, key=lambda d: (-counts[d], d))


def current_members():
    """Members of the IAP accessor role on SERVICE now (a set), or None when the policy cannot be read."""
    rc, so, _ = gc("iap", "web", "get-iam-policy", "--resource-type=cloud-run", "--service=" + service,
                   "--region=" + region, "--project=" + project, "--format=json")
    if rc != 0:
        return None
    try:
        policy = json.loads(so[so.index("{"):]) if "{" in so else {}
    except ValueError:
        return None
    return {m for b in policy.get("bindings") or [] if b.get("role") == ROLE for m in b.get("members") or []}


# An update keeps the allowlist people already pass IAP with exactly as it is (administrators change it in the
# dashboard): nothing is added quietly, so access never widens on a re-run. What a first install would have added is
# reported instead. Only a first install (no allowlist yet), or an update with --sync-iap-access, binds.
upgrade = os.environ.get("ACP_IAP_UPGRADE") == "1" and (os.environ.get("ACP_IAP_SYNC") or "").lower() != "true"
current = current_members() if upgrade else set()
if upgrade and current is None:
    emit("UNREAD", "")
elif upgrade and current:
    wanted = (["allAuthenticatedUsers"] if mode == "bridge" and not drs else []) + explicit
    if mode == "bridge" and drs and "allAuthenticatedUsers" not in current:
        for dom in [(os.environ.get("ACP_IAP_ORG_DOMAIN") or "").strip().lower()] + entry_domains + project_domains():
            if usable(dom) and ("domain:" + dom) not in wanted:
                wanted.append("domain:" + dom)
    for principal in wanted:
        if principal not in current:
            emit("KEEP", principal)
    emit("KEPT", len(current))

opened = False
if upgrade and current != set():
    pass   # kept as is (or unreadable): nothing is bound on this update
else:
    if mode == "bridge" and not drs:
        opened = bind("allAuthenticatedUsers") in ("ok", "dry")
    for principal in explicit:
        bind(principal)
    if mode == "bridge" and not opened:
        candidates = []
        for dom in [(os.environ.get("ACP_IAP_ORG_DOMAIN") or "").strip().lower()] + entry_domains + project_domains() + \
                license_domains():
            if usable(dom) and dom not in candidates:
                candidates.append(dom)
        for dom in candidates[:20]:
            bind("domain:" + dom)

if not dry:
    rc, so, _ = gc("iap", "web", "get-iam-policy", "--resource-type=cloud-run", "--service=" + service,
                   "--region=" + region, "--project=" + project, "--format=json")
    if rc == 0:
        try:
            policy = json.loads(so[so.index("{"):]) if "{" in so else {}
            members = sorted({m for b in policy.get("bindings") or [] if b.get("role") == ROLE
                              for m in b.get("members") or []})
            emit("MEMBERS", ",".join(members))
        except ValueError:
            pass
    custom, unreadable = False, False
    for scope in (["--resource-type=cloud-run", "--service=" + service, "--region=" + region], []):
        rc, so, _ = gc("iap", "settings", "get", "--project=" + project, *scope, "--format=json")
        if rc != 0:
            unreadable = True
            continue
        try:
            data = json.loads(so[so.index("{"):]) if "{" in so else {}
        except ValueError:
            data = {}
        if ((data.get("accessSettings") or {}).get("oauthSettings") or {}).get("clientId"):
            custom = True
            break
    emit("OAUTH", "custom" if custom else ("unknown" if unreadable else "managed"))
PYIAP
)" || true
  while IFS='|' read -r kind a b; do
    case "$kind" in
      OK) info "IAP access (${service}): ${a}" ;;
      DRY) info "[dry-run] IAP access (${service}): ${a}" ;;
      POLICY) refused+="${refused:+, }${a}"
        warn "IAP access (${service}): ${a} refused by an organization policy (domain restricted sharing)" ;;
      FAIL) failed+="${failed:+, }${a}"; warn "IAP access (${service}): ${a} not granted: ${b}" ;;
      MEMBERS) admitted="$a"; readback=1 ;;
      OAUTH) IAP_OAUTH_CLIENT="$a" ;;
      KEEP) missing+="${missing:+, }${a}" ;;
      KEPT) kept="$a" ;;
      UNREAD) unread=1 ;;
    esac
  done <<<"$out"
  if [[ -n "$kept" ]]; then
    info "IAP access (${service}): existing allowlist kept as is (${kept} entries; this is an update)"
    guide_auto "IAP 통과 허용 목록 기존 그대로 유지(업그레이드): ${service}, ${kept}개 주체. 새 주체나 도메인을 자동 추가하지 않음"
  fi
  if [[ -n "$missing" ]]; then
    warn "IAP access (${service}): not added on this update (the existing allowlist is kept exactly): ${missing}. Add them in the dashboard (Settings > Access control > Google sign-in (IAP)), with gcloud iap web add-iam-policy-binding --resource-type=cloud-run --service=${service} --region=${region} --project=${project} --member=<MEMBER> --role=roles/iap.httpsResourceAccessor, or re-run with --sync-iap-access. [한국어] 업그레이드라 IAP 허용 목록을 그대로 두었고 다음 항목은 추가하지 않았습니다: ${missing}"
  fi
  if [[ "$unread" == "1" ]]; then
    warn "IAP access (${service}): the existing allowlist could not be read, so nothing was added on this update (check it in Settings > Access control, or re-run with --sync-iap-access) [한국어] 기존 IAP 허용 목록을 읽지 못해 업그레이드에서 아무것도 추가하지 않았습니다"
  fi
  [[ "${DRY_RUN:-0}" == "1" ]] && return 0
  human="$(printf '%s' "$admitted" | tr ',' '\n' | grep -v '^serviceAccount:' | paste -sd, - | sed 's/,/, /g' || true)"
  IAP_REPORT+=("Google 로그인(IAP) 점검: ${service}")
  if [[ "$readback" != "1" ]]; then
    IAP_REPORT+=("  통과 허용   : 확인 불가 (IAP 정책을 읽지 못함)")
  elif [[ -z "$human" ]]; then
    IAP_REPORT+=("  통과 허용   : 없음. 지금은 아무 Google 계정도 IAP를 통과할 수 없습니다")
  else
    IAP_REPORT+=("  통과 허용   : ${human}")
  fi
  [[ -n "$refused" ]] && IAP_REPORT+=("  조직 정책 거부: ${refused} (도메인 제한 공유)")
  [[ -n "$failed" ]] && IAP_REPORT+=("  실패        : ${failed}")
  case "${IAP_OAUTH_CLIENT:-unknown}" in
    custom) IAP_REPORT+=("  OAuth       : 맞춤 OAuth 클라이언트. IAP가 허용한 조직 밖 계정도 Google 로그인 가능") ;;
    managed) IAP_REPORT+=("  OAuth       : Google 관리형. 이 프로젝트 조직${IAP_ORG_DOMAIN:+(${IAP_ORG_DOMAIN})} 계정만 Google 로그인 가능")
      IAP_REPORT+=("                조직 밖 계정(협력사, 계열사 다른 조직, 개인 Gmail)은 IAP 화면에서 막힙니다")
      IAP_REPORT+=("  ServiceNotAllowed (application=995920231026) 발생 시:")
      IAP_REPORT+=("                (1) Workspace '앱 > 추가 Google 서비스 > 개별 제어가 없는 추가 서비스 액세스' ON, 또는")
      IAP_REPORT+=("                (2) OAuth 클라이언트 생성(https://console.cloud.google.com/auth/clients/create?project=${project}) 후 --oauth-client-json <파일> 로 재실행, 또는")
      IAP_REPORT+=("                (3) 내장 'admin' 계정(Secret Manager) 로그인 후 설정 > 접근 제어에서 OAuth 클라이언트 연결") ;;
    *) IAP_REPORT+=("  OAuth       : 확인 불가. 기본값(Google 관리형)이면 이 프로젝트 조직 계정만 Google 로그인 가능")
      IAP_REPORT+=("  ServiceNotAllowed (application=995920231026) 발생 시: Workspace '추가 Google 서비스(개별 제어 없음)' ON 또는 --oauth-client-json <파일> 사용") ;;
  esac
  if [[ "$mode" == "bridge" && -n "${OAUTH_CONNECT_SECRET:-}" ]]; then
    IAP_REPORT+=("  조직 밖 계정 : 설정 > 접근 제어 > 'Google OAuth 클라이언트' 연결 (재배포 없음, README 5.4)")
    IAP_REPORT+=("                리디렉션 URI ${BASE_URL:-<대시보드 주소>}/auth/google/callback. 또는 ID/비밀번호 계정 발급")
  else
    IAP_REPORT+=("  조직 밖 계정 : 대시보드 설정 > 접근 제어에서 ID/비밀번호 계정 발급 (README 5.4)")
  fi
  IAP_REPORT+=("  허용 추가   : 대시보드 설정 > 접근 제어 > Google 로그인(IAP), 또는")
  IAP_REPORT+=("    gcloud iap web add-iam-policy-binding --resource-type=cloud-run --service=${service} --region=${region} --project=${project} --member=domain:<회사 도메인> --role=roles/iap.httpsResourceAccessor")
  IAP_REPORT+=("  반영까지 몇 분 걸릴 수 있습니다.")
  return 0
}

# iap_access_report: prints the Google sign-in (IAP) blocks collected by configure_iap_access.
iap_access_report() {
  local line
  for line in ${IAP_REPORT[@]+"${IAP_REPORT[@]}"}; do
    info "$line"
  done
}

# Ensures gcloud has an authenticated active account with a valid access token; runs `gcloud auth login`
# interactively when needed. Prints the active account email to stdout.
ensure_gcloud_auth() {
  local acct
  acct="$(trim_ws "$(gcloud config get-value account 2>/dev/null || true)")"
  [[ "$acct" == "(unset)" ]] && acct=""
  if [[ -z "$acct" ]]; then
    if [[ -t 0 && "${DRY_RUN:-0}" != "1" ]]; then
      info "no active gcloud account found; starting interactive sign-in..." >&2
      gcloud auth login --quiet >&2 || die "gcloud authentication failed"
      acct="$(trim_ws "$(gcloud config get-value account 2>/dev/null || true)")"
      [[ "$acct" == "(unset)" ]] && acct=""
    fi
  fi
  [[ -n "$acct" ]] || die "no active gcloud account (run: gcloud auth login)"
  if [[ "${DRY_RUN:-0}" != "1" ]] && ! gcloud auth print-access-token >/dev/null 2>&1; then
    if [[ -t 0 ]]; then
      info "gcloud session for ${acct} has expired; starting interactive re-authentication..." >&2
      gcloud auth login "$acct" --quiet >&2 || die "gcloud authentication failed for ${acct}"
    else
      die "gcloud session for ${acct} has expired (run: gcloud auth login ${acct})"
    fi
  fi
  printf '%s' "$acct"
}

# ---------------------------------------------------------------------------------------------- environment preflight
# Cloud Run regions known when this release was made. Only used when the live list (gcloud run regions list) cannot be
# read: a region in this list is accepted, any other one is reported as "could not be verified" (never blocked from a
# list that may be out of date).
ACP_KNOWN_RUN_REGIONS="africa-south1 asia-east1 asia-east2 asia-northeast1 asia-northeast2 asia-northeast3 asia-south1 asia-south2 asia-southeast1 asia-southeast2 australia-southeast1 australia-southeast2 europe-central2 europe-north1 europe-north2 europe-southwest1 europe-west1 europe-west10 europe-west12 europe-west2 europe-west3 europe-west4 europe-west6 europe-west8 europe-west9 me-central1 me-central2 me-west1 northamerica-northeast1 northamerica-northeast2 northamerica-south1 southamerica-east1 southamerica-west1 us-central1 us-east1 us-east4 us-east5 us-south1 us-west1 us-west2 us-west3 us-west4"

# env_stop MESSAGE_EN MESSAGE_KO: a tool of this computer is missing or too old. Nothing in the cloud was touched.
env_stop() {
  guide_block tool_missing "$1" "message=$2"
  guide_stopped_by_blockers
  die "$1
  [한국어 안내] $2
   - 가장 쉬운 방법: Google Cloud Shell(https://shell.cloud.google.com)에서 같은 명령을 실행하세요 (gcloud·bq·python3·git·curl 포함).
   - 로컬 PC: gcloud components update (bq: gcloud components install bq), python3 3.7 이상 설치 후 다시 실행하세요.
   - 클라우드 리소스는 아무것도 만들거나 바꾸지 않았습니다."
}

# preflight_environment TOOL...: checks this computer before any cloud call: bash 3.2+ (the macOS system bash works),
# the named tools on PATH, python3 3.7+ and a gcloud that has the `gcloud storage` commands the installer uses.
# Stops with a Korean guide (and a tool_missing blocker in the install report when python3 itself works).
preflight_environment() {
  local tool major="${BASH_VERSINFO[0]:-0}" minor="${BASH_VERSINFO[1]:-0}" gver=""
  if [[ "$major" -lt 3 || ( "$major" -eq 3 && "$minor" -lt 2 ) ]]; then
    env_stop "bash ${BASH_VERSION:-?} is too old (bash 3.2 or newer is required)" \
      "bash 버전(${BASH_VERSION:-?})이 너무 낮습니다. bash 3.2 이상이 필요합니다."
  fi
  for tool in "$@"; do
    command -v "$tool" >/dev/null 2>&1 && continue
    case "$tool" in
      gcloud) env_stop "gcloud is required but was not found on PATH (install the Google Cloud CLI: https://cloud.google.com/sdk/docs/install)" \
        "gcloud(Google Cloud CLI)를 찾을 수 없습니다. 설치: https://cloud.google.com/sdk/docs/install" ;;
      bq) env_stop "bq is required but was not found on PATH (it ships with the Google Cloud CLI: gcloud components install bq)" \
        "bq 명령을 찾을 수 없습니다. Google Cloud CLI 구성요소입니다: gcloud components install bq (apt/yum 설치본은 google-cloud-cli-bq 패키지 확인)" ;;
      python3) env_stop "python3 is required but was not found on PATH (python3 3.7 or newer)" \
        "python3 를 찾을 수 없습니다. python3 3.7 이상이 필요합니다." ;;
      curl) env_stop "curl is required but was not found on PATH (the installer checks the Caps API with it)" \
        "curl 을 찾을 수 없습니다. Caps API 상태 확인에 필요합니다." ;;
      git) env_stop "git is required but was not found on PATH" "git 을 찾을 수 없습니다." ;;
      *) env_stop "${tool} is required but was not found on PATH" "${tool} 명령을 찾을 수 없습니다." ;;
    esac
  done
  if command -v python3 >/dev/null 2>&1 && ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 7) else 1)' 2>/dev/null; then
    env_stop "python3 $(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null || echo '?') is too old (python3 3.7 or newer is required)" \
      "python3 버전이 너무 낮습니다(3.7 이상 필요). python3 --version 으로 확인하세요."
  fi
  if command -v gcloud >/dev/null 2>&1; then
    gver="$(gcloud version 2>/dev/null | sed -n 's/^Google Cloud SDK \([0-9][0-9.]*\).*/\1/p' | head -n 1 || true)"
    [[ -n "$gver" ]] && guide_ctx gcloud_version "$gver"
    if ! gcloud storage buckets --help >/dev/null 2>&1; then
      env_stop "this gcloud${gver:+ (${gver})} has no 'gcloud storage' commands; update it: gcloud components update" \
        "설치된 gcloud${gver:+(${gver})}에 'gcloud storage' 명령이 없습니다(구버전). gcloud components update 로 업데이트하세요."
    fi
  fi
  return 0
}

# gcloud_impersonated_account: the service account gcloud impersonates (--impersonate-service-account as a property:
# gcloud config set auth/impersonate_service_account SA, or CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT), or nothing.
# Every gcloud call and access token of the run is then the service account's, not the signed-in user's.
gcloud_impersonated_account() {
  local sa
  sa="$(trim_ws "${CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT:-}")"
  [[ "$sa" == "(unset)" ]] && sa=""
  if [[ -z "$sa" ]]; then
    sa="$(trim_ws "$(gcloud config get-value auth/impersonate_service_account 2>/dev/null || true)")"
    [[ "$sa" == "(unset)" ]] && sa=""
  fi
  # In a delegation chain (sa1,sa2), gcloud impersonates the last service account as the effective target.
  # Strip any trailing commas/whitespace so "sa1,sa2," resolves to "sa2" instead of empty.
  sa="$(trim_ws "$sa")"
  while [[ "$sa" == *, ]]; do
    sa="$(trim_ws "${sa%,}")"
  done
  sa="$(trim_ws "${sa##*,}")"
  [[ "$sa" == *@*.gserviceaccount.com ]] && printf '%s' "$sa"
  return 0
}

# caller_effective_account ACCOUNT: the principal whose permissions decide this run: the impersonated service account
# when gcloud impersonates one, else ACCOUNT (the active gcloud account).
caller_effective_account() {
  local sa
  sa="$(gcloud_impersonated_account)"
  if [[ -n "$sa" ]]; then printf '%s' "$sa"; else printf '%s' "$(trim_ws "${1:-}")"; fi
}

# resolve_project_ref VALUE: a project NUMBER given where a project ID is expected is looked up (read-only) and its ID
# printed; anything else is printed unchanged. An unreadable number stops with how to look it up.
resolve_project_ref() {
  local ref="${1:-}" pid=""
  if [[ ! "$ref" =~ ^[0-9]{6,}$ ]]; then
    printf '%s' "$ref"
    return 0
  fi
  pid="$(gcloud projects describe "$ref" --format='value(projectId)' 2>/dev/null | tail -n 1 | tr -d '[:space:]' || true)"
  if [[ "$pid" =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ ]]; then
    # Handled automatically (not a warning): the report lists it under what the installer did by itself.
    printf "    '%s' is a project number; using its project ID '%s' [한국어] 프로젝트 번호 '%s' 를 프로젝트 ID '%s' 로 바꿔 진행합니다.\n" \
      "$ref" "$pid" "$ref" "$pid" >&2
    guide_auto "프로젝트 번호 ${ref} 를 프로젝트 ID ${pid} 로 자동 변환"
    printf '%s' "$pid"
    return 0
  fi
  guide_block project_inaccessible "project number ${ref} could not be resolved to a project ID" "project=${ref}"
  guide_stopped_by_blockers
  die "'${ref}' looks like a project NUMBER and this account cannot resolve it to a project ID (typo, or no access). Pass the project ID instead: --project PROJECT_ID
  [한국어 안내] '${ref}' 는 프로젝트 번호로 보이는데, 현재 계정으로 프로젝트 ID 를 조회하지 못했습니다(오타이거나 권한 없음).
   - 프로젝트 ID 확인: gcloud projects describe ${ref} --format='value(projectId)'  (또는 콘솔 상단 프로젝트 선택기)
   - 확인한 ID 로 다시 실행: --project <프로젝트 ID>"
}

# preflight_project_state PROJECT: read-only. A project that is being deleted (DELETE_REQUESTED, 30 days) refuses every
# change; stop before anything is tried.
preflight_project_state() {
  local project="$1" state
  state="$(gcloud projects describe "$project" --format='value(lifecycleState)' 2>/dev/null | tail -n 1 | tr -d '[:space:]' || true)"
  case "$state" in
    DELETE_REQUESTED|DELETE_IN_PROGRESS)
      guide_block project_not_active "lifecycleState=${state}" "project=${project}" "state=${state}"
      preflight_stop "project ${project} is not active (lifecycleState=${state}): restore it (gcloud projects undelete ${project}) or use another project.
   [한국어 안내] 프로젝트 '${project}' 가 삭제 요청 상태(${state})입니다. 30일 안이면 프로젝트 소유자가 복구할 수 있습니다: gcloud projects undelete ${project}. 복구하지 않을 프로젝트라면 다른 프로젝트 ID 로 다시 실행하세요." ;;
  esac
  return 0
}

# preflight_region PROJECT REGION: read-only. Checks REGION against the regions Cloud Run offers this project. A region
# that is not offered stops with the closest names; when the list cannot be read, a region this release knows passes
# and any other one is reported as "could not be verified".
preflight_region() {
  local project="$1" region="$2" list="" count nearest=""
  # Prompts off and stdin closed. Live finding: on a project where run.googleapis.com is not enabled this command asks
  # "Would you like to enable and retry? (y/N)" and waits; with stderr discarded the question would be invisible.
  list="$(CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud run regions list --project "$project" --format='value(locationId)' 2>/dev/null </dev/null \
    | tr -d '\r' | grep -E '^[a-z]+-[a-z]+[0-9]+$' || true)"
  count="$(printf '%s\n' "$list" | sed '/^$/d' | wc -l | tr -d '[:space:]')"
  if [[ "$count" -ge 5 ]]; then
    if printf '%s\n' "$list" | grep -qx "$region"; then
      info "[OK]   리전 ${region}: Cloud Run 사용 가능"
      REGION_VERIFIED=1
      return 0
    fi
    nearest="$(python3 -c '
import difflib, sys
print(", ".join(difflib.get_close_matches(sys.argv[1], sys.argv[2].split(), n=3, cutoff=0.6)))' "$region" "$(printf '%s ' $list)" 2>/dev/null || true)"
    guide_block region_unavailable "region ${region} is not offered by Cloud Run in ${project}" "project=${project}" \
      "region=${region}" "nearest=${nearest}" "suggest_region=${nearest%%,*}"
    preflight_stop "region '${region}' is not a Cloud Run region of project ${project}${nearest:+ (closest: ${nearest})}. Re-run with a region of: gcloud run regions list --project ${project}
   [한국어 안내] '${region}' 은(는) 이 프로젝트에서 Cloud Run 을 쓸 수 있는 리전이 아닙니다(오타 또는 미지원 리전)${nearest:+. 비슷한 리전: ${nearest}}. 사용 가능한 리전 확인: gcloud run regions list --project ${project} --format='value(locationId)'. --region 값을 바꿔 다시 실행하세요."
    return 0
  fi
  if [[ " ${ACP_KNOWN_RUN_REGIONS} " == *" ${region} "* ]]; then
    return 0
  fi
  printf '    [확인 불가] 리전 %s 이(가) Cloud Run 리전인지 확인하지 못했습니다(리전 목록을 읽을 수 없고, 이 릴리스가 아는 리전 목록에도 없음).\n      확인 방법: gcloud run regions list --project %s\n' "$region" "$project" >&2
  guide_unverified "리전 '${region}' 이(가) Cloud Run 리전인지 확인하지 못했습니다(리전 목록 조회 실패, 이 릴리스가 아는 목록에도 없음). 오타라면 2단계(버킷 생성)에서 멈춥니다." \
    "gcloud run regions list --project ${project} --format='value(locationId)'"
  return 0
}

# confirm_region_after_enable PROJECT REGION: a real install only, right after the APIs were enabled. A region the
# read-only check could not confirm (new project: Cloud Run API was still off, and the name is not in the list this
# release knows) is checked against the live list before the first regional resource (the settings bucket) is created.
# Live finding: the list keeps answering "API not enabled" for a while after the API is enabled, so it is read for up
# to ~90 seconds. Still unreadable: the install goes on (never blocked from a list that may be out of date).
REGION_VERIFIED=0
confirm_region_after_enable() {
  local project="$1" region="$2" list="" count=0 nearest="" try
  [[ "${DRY_RUN:-0}" == "1" || "$REGION_VERIFIED" == "1" ]] && return 0
  [[ " ${ACP_KNOWN_RUN_REGIONS} " == *" ${region} "* ]] && return 0
  for try in 1 2 3 4 5 6 7 8 9; do
    list="$(CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud run regions list --project "$project" --format='value(locationId)' 2>/dev/null </dev/null \
      | tr -d '\r' | grep -E '^[a-z]+-[a-z]+[0-9]+$' || true)"
    count="$(printf '%s\n' "$list" | sed '/^$/d' | wc -l | tr -d '[:space:]')"
    [[ "$count" -ge 5 ]] && break
    sleep 10
  done
  if [[ "$count" -lt 5 ]]; then
    warn "region '${region}' could not be confirmed (the Cloud Run region list is still unreadable); continuing [한국어] 리전 '${region}' 을(를) 확인하지 못했습니다(Cloud Run 리전 목록을 아직 읽을 수 없음). 오타라면 다음 단계(버킷 생성)에서 멈춥니다."
    return 0
  fi
  if printf '%s\n' "$list" | grep -qx "$region"; then
    REGION_VERIFIED=1
    return 0
  fi
  nearest="$(python3 -c '
import difflib, sys
print(", ".join(difflib.get_close_matches(sys.argv[1], sys.argv[2].split(), n=3, cutoff=0.6)))' "$region" "$(printf '%s ' $list)" 2>/dev/null || true)"
  guide_block region_unavailable "region ${region} is not offered by Cloud Run in ${project}" "project=${project}" \
    "region=${region}" "nearest=${nearest}" "suggest_region=${nearest%%,*}"
  guide_stopped_by_blockers
  die "region '${region}' is not a Cloud Run region of project ${project}${nearest:+ (closest: ${nearest})}. No regional resource was created; re-run with a region of: gcloud run regions list --project ${project}
   [한국어 안내] '${region}' 은(는) 이 프로젝트에서 Cloud Run 을 쓸 수 있는 리전이 아닙니다(오타 또는 미지원 리전)${nearest:+. 비슷한 리전: ${nearest}}. 리전 리소스는 아직 만들지 않았습니다. 같은 명령의 --region 값을 고쳐 다시 실행하세요. 사용 가능한 리전: gcloud run regions list --project ${project}"
}

# preflight_linked_projects HUB_PROJECT ACCOUNT RUNTIME_SA LINKED_CSV
# Read-only checks of the projects monitored together with the hub (--link-projects): can this account read each one
# and set its IAM policy (the install grants the dashboard's service account read roles there), is it in another
# organization than the hub (domain restricted sharing there can refuse the hub's service account), and - when Access
# Context Manager is readable - is it in another VPC Service Controls perimeter than the hub. Findings never stop the
# hub install (linked projects are best effort); they are warnings with the owner and the exact fix, or "could not be
# verified" notes.
preflight_linked_projects() {
  local hub="$1" account="$2" runtime_sa="$3" csv="$4" out line kind body how token member
  [[ -n "$(trim_ws "$csv")" ]] || return 0
  member="$(caller_iam_member "$(caller_effective_account "$account")")"
  token="$(gcloud auth print-access-token 2>/dev/null || true)"
  out="$(ACP_ACCESS_TOKEN="$token" ACP_LP_HUB="$hub" ACP_LP_MEMBER="$member" ACP_LP_SA="$runtime_sa" ACP_LP_LIST="$csv" \
    ACP_LP_HUB_NUMBER="${PROJECT_NUMBER:-}" ACP_CRM_ENDPOINT="${ACP_CRM_ENDPOINT:-}" python3 - <<'PYLINK'
import json
import os
import re
import subprocess
import urllib.error
import urllib.request

hub = os.environ["ACP_LP_HUB"]
member = os.environ["ACP_LP_MEMBER"]
sa = os.environ["ACP_LP_SA"]
token = os.environ.get("ACP_ACCESS_TOKEN") or ""
hub_number = os.environ.get("ACP_LP_HUB_NUMBER") or ""
# ACP_CRM_ENDPOINT: offline tests only, and only a loopback address (the access token never goes anywhere else).
crm = (os.environ.get("ACP_CRM_ENDPOINT") or "").rstrip("/")
if not re.match(r"^http://(127\.0\.0\.1|localhost):[0-9]{1,5}$", crm):
    crm = "https://cloudresourcemanager.googleapis.com"
linked = []
for raw in os.environ["ACP_LP_LIST"].split(","):
    raw = raw.strip()
    if raw and raw != hub and raw not in linked and re.match(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$", raw):
        linked.append(raw)


def gcloud(args):
    try:
        r = subprocess.run(["gcloud"] + args, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    except Exception as err:  # pylint: disable=broad-except
        return 1, "", str(err)
    return r.returncode, r.stdout, r.stderr


def json_list(text):
    try:
        data = json.loads(text[text.index("["):])
    except ValueError:
        return []
    return data if isinstance(data, list) else []


def org_of(project):
    """Organization id, '' for a project outside any organization, None when the ancestry cannot be read."""
    rc, so, _ = gcloud(["projects", "get-ancestors", project, "--format=json"])
    if rc != 0:
        return None
    return next((str(a.get("id")) for a in json_list(so) if isinstance(a, dict) and a.get("type") == "organization"), "")


NEED = ["resourcemanager.projects.setIamPolicy", "serviceusage.services.enable", "logging.sinks.create",
        "bigquery.datasets.create"]


def granted(project):
    """Permissions of NEED this account holds on PROJECT, or None when the test call itself failed."""
    if not token:
        return None
    req = urllib.request.Request(
        "%s/v1/projects/%s:testIamPermissions" % (crm, project),
        data=json.dumps({"permissions": NEED}).encode("utf-8"), method="POST",
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return set(json.load(resp).get("permissions") or [])
    except Exception:  # pylint: disable=broad-except
        return None


def out(kind, *fields):
    print("|".join([kind] + [str(f).replace("|", "/").replace("\n", " ") for f in fields]))


hub_org = org_of(hub)
numbers = {}
for lp in linked:
    rc, so, se = gcloud(["projects", "describe", lp, "--format=value(projectNumber,lifecycleState)"])
    fields = (so or "").strip().split()
    number = fields[0] if fields and fields[0].isdigit() else ""
    if rc != 0 or not number:
        _raw_lines = [ln.strip() for ln in (se or "").splitlines() if ln.strip()]
        reason = re.sub(r"\s+", " ", _raw_lines[-1] if _raw_lines else "조회 실패").strip()
        while reason and reason[-1] in ("'", '"') and reason.count(reason[-1]) % 2 == 1:
            reason = reason[:-1].rstrip()
        reason = reason[:160] or "조회 실패"
        out("WARN", "연결 프로젝트 %s: 설치 계정(%s)이 프로젝트를 조회할 수 없습니다(%s). 허브 설치는 계속되지만 이 프로젝트의 데이터는 "
            "대시보드에 보이지 않습니다. [담당: 연결 프로젝트 소유자] 프로젝트 ID 오타가 아니라면 소유자가 대시보드 서비스 계정에 읽기 역할을 "
            "직접 부여하세요: gcloud projects add-iam-policy-binding %s --member=\"serviceAccount:%s\" --role=\"roles/viewer\" "
            "--condition=None  (확인: gcloud projects describe %s)" % (lp, member, reason, lp, sa, lp))
        continue
    numbers[lp] = number
    if len(fields) > 1 and fields[1] in ("DELETE_REQUESTED", "DELETE_IN_PROGRESS"):
        out("WARN", "연결 프로젝트 %s 가 삭제 요청 상태(%s)입니다. 복구(gcloud projects undelete %s)하거나 --link-projects 에서 빼세요."
            % (lp, fields[1], lp))
        continue
    perms = granted(lp)
    if perms is None:
        out("UNVERIFIED", "연결 프로젝트 %s: 설치 계정의 권한(IAM 설정·로그 싱크·데이터세트 생성)을 확인하지 못했습니다. 권한이 없으면 "
            "허브 설치는 계속되지만 이 프로젝트의 데이터가 비어 보입니다." % lp,
            "gcloud projects get-iam-policy %s --flatten=bindings[].members --filter=\"bindings.members:%s\" "
            "--format='value(bindings.role)'" % (lp, member))
    elif "resourcemanager.projects.setIamPolicy" not in perms:
        out("WARN", "연결 프로젝트 %s: 설치 계정(%s)에 IAM 정책 설정 권한이 없어 대시보드 서비스 계정에 읽기 역할을 부여할 수 없습니다. "
            "허브 설치는 계속되지만 이 프로젝트의 데이터는 보이지 않습니다. [담당: 연결 프로젝트 소유자] 다음 중 하나: (A) 설치 계정에 "
            "설치 기간 동안 권한 부여: gcloud projects add-iam-policy-binding %s --member=\"%s\" "
            "--role=\"roles/resourcemanager.projectIamAdmin\" --condition=None  (B) 소유자가 서비스 계정에 직접 부여: gcloud "
            "projects add-iam-policy-binding %s --member=\"serviceAccount:%s\" --role=\"roles/viewer\" --condition=None  "
            "(확인: gcloud projects get-iam-policy %s --flatten=bindings[].members --filter=\"bindings.members:%s\")"
            % (lp, member, lp, member, lp, sa, lp, sa))
    else:
        missing = [p for p in NEED[1:] if p not in perms]
        if missing:
            out("WARN", "연결 프로젝트 %s: 읽기 역할 부여는 가능하지만 로그 수집 준비 권한이 부족합니다(%s). 이 프로젝트의 감사 로그 "
                "라우팅(싱크·데이터세트)은 건너뜁니다. [담당: 연결 프로젝트 소유자] 필요하면 roles/logging.configWriter, "
                "roles/bigquery.admin, roles/serviceusage.serviceUsageAdmin 을 설치 계정에 부여하거나 --no-prepare-linked-projects "
                "로 실행하세요." % (lp, ", ".join(missing)))
        else:
            out("OK", "연결 프로젝트 %s: 조회·IAM 설정·로그 수집 준비 권한 확인" % lp)
    lp_org = org_of(lp)
    if hub_org is None or lp_org is None:
        out("UNVERIFIED", "연결 프로젝트 %s 가 허브와 같은 조직인지 확인하지 못했습니다(상위 리소스 조회 실패). 다른 조직이면 그 조직의 "
            "도메인 제한 공유(DRS)가 허브 서비스 계정 바인딩을 거부할 수 있습니다." % lp,
            "gcloud projects get-ancestors %s" % lp)
    elif lp_org != hub_org:
        out("WARN", "연결 프로젝트 %s 는 허브(%s)와 다른 조직(%s)입니다. 그 조직에 도메인 제한 공유(iam.allowedPolicyMemberDomains)가 "
            "걸려 있으면 허브 서비스 계정(%s)에 역할을 부여할 수 없습니다. [담당: 연결 프로젝트 쪽 조직 정책 관리자] 허브 조직의 고객 "
            "ID 를 허용 목록에 추가해야 합니다 (허브 조직 고객 ID 확인: gcloud organizations describe %s "
            "--format='value(owner.directoryCustomerId)'; 정책 확인: gcloud org-policies describe "
            "iam.allowedPolicyMemberDomains --project %s --effective)."
            % (lp, hub_org or "조직 없음", lp_org or "조직 없음", sa, hub_org or "<HUB_ORG_ID>", lp))

# VPC Service Controls: hub and linked projects in different perimeters (only when Access Context Manager is readable).
if hub_org and hub_number.isdigit() and numbers:
    def acm(args):
        rc, so, se = gcloud(["access-context-manager"] + args + ["--format=json", "--quiet", "--billing-project", hub])
        if rc != 0:
            rc, so, se = gcloud(["access-context-manager"] + args + ["--format=json", "--quiet"])
        return rc, so, se

    where, readable = {}, True
    rc, so, _ = acm(["policies", "list", "--organization", hub_org])
    if rc != 0:
        readable = False
    else:
        for pol in json_list(so):
            pid = str((pol or {}).get("name", "")).rsplit("/", 1)[-1] if isinstance(pol, dict) else ""
            if not pid:
                continue
            rc, so, _ = acm(["perimeters", "list", "--policy", pid])
            if rc != 0:
                readable = False
                continue
            for per in json_list(so):
                if not isinstance(per, dict) or per.get("perimeterType") == "PERIMETER_TYPE_BRIDGE":
                    continue
                title = per.get("title") or str(per.get("name", "")).rsplit("/", 1)[-1]
                for res in ((per.get("status") or {}).get("resources") or []):
                    where[str(res)] = title
    if readable:
        hub_per = where.get("projects/" + hub_number, "")
        for lp, number in sorted(numbers.items()):
            lp_per = where.get("projects/" + number, "")
            if lp_per != hub_per:
                out("WARN", "VPC 서비스 제어: 허브 %s(%s)와 연결 프로젝트 %s(%s)의 서비스 경계가 다릅니다. 대시보드 서비스 계정(%s)이 "
                    "연결 프로젝트의 API(BigQuery·Logging·Discovery Engine 등)를 호출할 때 경계에 막힙니다. [담당: 보안(VPC-SC) "
                    "담당] %s"
                    % (hub, hub_per or "경계 밖", lp, lp_per or "경계 밖", sa,
                       ("연결 프로젝트 경계 '%s' 에 serviceAccount:%s 의 인그레스 규칙을" % (lp_per, sa) if lp_per else "")
                       + (" 그리고 " if lp_per and hub_per else "")
                       + ("허브 경계 '%s' 에 projects/%s 로 나가는 이그레스 규칙을" % (hub_per, number) if hub_per else "")
                       + " 추가해야 합니다 (확인: Logs Explorer 에서 log_id(\"cloudaudit.googleapis.com/policy\") AND "
                         "protoPayload.authenticationInfo.principalEmail=\"%s\")." % sa))
    else:
        out("UNVERIFIED", "허브와 연결 프로젝트(%s)가 같은 VPC 서비스 제어 경계인지 확인하지 못했습니다(Access Context Manager 조회 "
            "권한 없음). 경계가 다르면 대시보드가 연결 프로젝트 데이터를 읽지 못합니다." % ", ".join(sorted(numbers)),
            "gcloud access-context-manager perimeters list --policy=<ACCESS_POLICY_ID>   # 보안팀에 프로젝트 번호 %s 의 경계 문의"
            % ", ".join([hub_number] + sorted(numbers.values())))
PYLINK
)" || true
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    kind="${line%%|*}"; body="${line#*|}"
    case "$kind" in
      OK) info "[OK]   ${body}" ;;
      WARN) warn "[주의] ${body}" ;;
      UNVERIFIED)
        how="${body#*|}"; body="${body%%|*}"
        printf '    [확인 불가] %s\n      확인 방법: %s\n' "$body" "$how" >&2
        guide_unverified "$body" "$how" ;;
    esac
  done <<<"$out"
  return 0
}

# Enables the foundational control-plane & billing APIs first so projects.testIamPermissions, IAM inspection,
# Cloud Billing checks and batch API enabling never fail on a brand-new empty project.
bootstrap_foundation_apis() {
  local project="$1"
  [[ "${DRY_RUN:-0}" == "1" ]] && return 0
  gcloud services enable \
    serviceusage.googleapis.com \
    cloudresourcemanager.googleapis.com \
    iam.googleapis.com \
    iamcredentials.googleapis.com \
    cloudbilling.googleapis.com \
    --project "$project" --quiet >/dev/null 2>&1 || true
}

# Enables all required and extended AI/governance APIs with per-service fallback so a single unavailable
# preview service or org restriction never aborts the entire batch.
# Usage: enable_project_apis PROJECT NEED_IAP NEED_SCHEDULER [PREPARE_ONLY]
enable_project_apis() {
  local project="$1" need_iap="${2:-1}" need_sched="${3:-0}" prepare_only="${4:-0}"
  local core_apis=() optional_apis=() api
  if [[ "$prepare_only" == "1" ]]; then
    core_apis=(
      serviceusage.googleapis.com
      cloudresourcemanager.googleapis.com
      iam.googleapis.com
      logging.googleapis.com
      bigquery.googleapis.com
      monitoring.googleapis.com
      discoveryengine.googleapis.com
      aiplatform.googleapis.com
    )
    optional_apis=(
      modelarmor.googleapis.com
      networkservices.googleapis.com
      networksecurity.googleapis.com
      agentregistry.googleapis.com
      iap.googleapis.com
      dlp.googleapis.com
      generativelanguage.googleapis.com
      geminidataanalytics.googleapis.com
      cloudtrace.googleapis.com
      cloudasset.googleapis.com
      bigquerydatatransfer.googleapis.com
    )
  else
    core_apis=(
      serviceusage.googleapis.com
      cloudresourcemanager.googleapis.com
      iam.googleapis.com
      iamcredentials.googleapis.com
      sts.googleapis.com
      run.googleapis.com
      artifactregistry.googleapis.com
      bigquery.googleapis.com
      logging.googleapis.com
      monitoring.googleapis.com
      cloudtrace.googleapis.com
      clouderrorreporting.googleapis.com
      discoveryengine.googleapis.com
      aiplatform.googleapis.com
      storage.googleapis.com
      secretmanager.googleapis.com
    )
    # Cloud Build, IAP, Cloud Scheduler and Cloud Billing Catalog have automatic runtime fallbacks
    # (local Docker build, ID/Password login, in-process scheduled work, and BigQuery/manual token pricing),
    # so restricted billing/build/IAP APIs never abort deployment.
    [[ "$need_iap" == "1" ]] && core_apis+=(iap.googleapis.com)
    [[ "$need_sched" == "1" ]] && core_apis+=(cloudscheduler.googleapis.com)
    core_apis+=(cloudbuild.googleapis.com)
    optional_apis=(
      cloudbilling.googleapis.com
      modelarmor.googleapis.com
      networkservices.googleapis.com
      networksecurity.googleapis.com
      agentregistry.googleapis.com
      dlp.googleapis.com
      generativelanguage.googleapis.com
      geminidataanalytics.googleapis.com
      cloudasset.googleapis.com
      bigquerydatatransfer.googleapis.com
      orgpolicy.googleapis.com
      billingbudgets.googleapis.com
    )
    [[ "$need_iap" == "1" ]] || optional_apis+=(iap.googleapis.com)
    [[ "$need_sched" == "1" ]] || optional_apis+=(cloudscheduler.googleapis.com)
  fi

  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    run gcloud services enable "${core_apis[@]}" "${optional_apis[@]}" --project "$project"
    return 0
  fi

  if ! gcloud services enable "${core_apis[@]}" --project "$project" --quiet >/dev/null 2>&1; then
    for api in "${core_apis[@]}"; do
      if ! gcloud services enable "$api" --project "$project" --quiet >/dev/null 2>&1; then
        case "$api" in
          cloudbilling.googleapis.com|cloudbuild.googleapis.com|iap.googleapis.com|cloudscheduler.googleapis.com|cloudtrace.googleapis.com|clouderrorreporting.googleapis.com|sts.googleapis.com)
            warn "could not enable ${api} on ${project} (continuing with built-in fallback)" ;;
          discoveryengine.googleapis.com|aiplatform.googleapis.com|monitoring.googleapis.com)
            warn "could not enable ${api} on ${project} (organization policy or quota); the related dashboard pages show no data until it is enabled" ;;
          *)
            gcloud services enable "$api" --project "$project" \
              || die "could not enable required API ${api} on ${project}" ;;
        esac
      fi
    done
  fi

  if ! gcloud services enable "${optional_apis[@]}" --project "$project" --quiet >/dev/null 2>&1; then
    for api in "${optional_apis[@]}"; do
      gcloud services enable "$api" --project "$project" --quiet >/dev/null 2>&1 || true
    done
  fi
}

# Emits a normalized XXXXXX-XXXXXX-XXXXXX Cloud Billing account ID, or nothing when masked/hidden by an MSP/reseller.
_sanitize_billing_account_id() {
  local raw
  raw="$(trim_ws "${1:-}")"
  raw="${raw#billingAccounts/}"
  raw="$(printf '%s' "$raw" | tr '[:lower:]' '[:upper:]')"
  if [[ "$raw" =~ ^[0-9A-F]{6}-[0-9A-F]{6}-[0-9A-F]{6}$ ]]; then
    printf '%s' "$raw"
  fi
}

# Verifies that Cloud Billing is linked to PROJECT without requiring Billing Account permissions when billing
# is already attached by a central Cloud/MSP team.
# Usage: ensure_project_billing PROJECT [PREFERRED_BILLING_ACCOUNT_ID]
# Prints the linked billing account ID (XXXXXX-XXXXXX-XXXXXX) on stdout only when readable and valid.
ensure_project_billing() {
  local project="$1" preferred_ba="${2:-}" info_json enabled acct_name candidates=() cand parent_info parent_id sib_list sib sib_ba open_accts open_hint="" count link_err probe_err last_err=""
  [[ "${DRY_RUN:-0}" == "1" ]] && return 0
  preferred_ba="$(_sanitize_billing_account_id "$preferred_ba")"
  info_json="$(gcloud billing projects describe "$project" --format=json 2>/dev/null || true)"
  if [[ -z "$info_json" ]]; then
    # Caller has no Cloud Billing read visibility (common in MSP / enterprise orgs) — continue without failing.
    [[ -n "$preferred_ba" ]] && printf '%s' "$preferred_ba"
    return 0
  fi
  enabled="$(python3 -c '
import json, sys
try:
    d = json.loads(sys.argv[1])
    val = d.get("billingEnabled", None) if isinstance(d, dict) else None
    print("true" if val is True else ("false" if val is False else "unknown"))
except Exception:
    print("unknown")
' "$info_json" 2>/dev/null || echo "unknown")"
  acct_name="$(python3 -c '
import json, sys
try:
    d = json.loads(sys.argv[1])
    print((d.get("billingAccountName") or "").rsplit("/", 1)[-1] if isinstance(d, dict) else "")
except Exception:
    print("")
' "$info_json" 2>/dev/null || true)"
  acct_name="$(_sanitize_billing_account_id "$acct_name")"
  [[ -z "$acct_name" && -n "$preferred_ba" ]] && acct_name="$preferred_ba"

  if [[ "$enabled" == "false" ]]; then
    [[ -n "$preferred_ba" ]] && candidates+=("$preferred_ba")
    parent_info="$(gcloud projects describe "$project" --format='value(parent.id,parent.type)' 2>/dev/null || true)"
    parent_id="${parent_info%%$'\t'*}"
    if [[ -n "$parent_id" && "$parent_info" == *$'\t'folder* ]]; then
      sib_list="$(gcloud projects list --filter="parent.id=${parent_id} AND lifecycleState=ACTIVE" --format='value(projectId)' --limit=6 2>/dev/null || true)"
      while IFS= read -r sib; do
        [[ -n "$sib" && "$sib" != "$project" ]] || continue
        sib_ba="$(_sanitize_billing_account_id "$(gcloud billing projects describe "$sib" --format='value(billingAccountName)' 2>/dev/null || true)")"
        if [[ -n "$sib_ba" && " ${candidates[*]-} " != *" ${sib_ba} "* ]]; then
          candidates+=("$sib_ba")
          break
        fi
      done <<<"$sib_list"
    fi
    open_accts="$(gcloud billing accounts list --filter="open=true" --format="value(name)" 2>/dev/null || true)"
    count="$(printf '%s\n' "$open_accts" | sed '/^[[:space:]]*$/d' | wc -l | tr -d '[:space:]')"
    if [[ "$count" == "1" ]]; then
      cand="$(_sanitize_billing_account_id "$(printf '%s\n' "$open_accts" | head -n 1)")"
      [[ -n "$cand" && " ${candidates[*]-} " != *" ${cand} "* ]] && candidates+=("$cand")
    elif [[ "$count" =~ ^[0-9]+$ && "$count" -gt 1 ]]; then
      open_hint="$(gcloud billing accounts list --filter="open=true" --format="value(name.basename(),displayName)" 2>/dev/null \
        | awk -F'\t' 'NF { printf "    %s  %s\n", $1, $2 }' || true)"
    fi

    link_err="$(mktemp)"
    for cand in ${candidates[@]+"${candidates[@]}"}; do
      info "linking billing account ${cand} to ${project}..." >&2
      if gcloud billing projects link "$project" --billing-account="$cand" --quiet >/dev/null 2>"$link_err"; then
        acct_name="$cand"
        enabled="true"
        guide_auto "프로젝트 ${project}에 결제 계정 ${cand} 자동 연결"
        break
      fi
      last_err="$(tr '\n' ' ' <"$link_err" | tr -s '[:space:]' ' ' | cut -c1-240)"
    done
    rm -f "$link_err"

    # Before failing, probe whether a billable service (run.googleapis.com) can actually be enabled:
    # under MSP/reseller billing or restricted quota projects, `billing projects describe` may report false
    # even when the project already has active billing attached.
    if [[ "$enabled" == "false" ]]; then
      probe_err="$(mktemp)"
      if gcloud services enable run.googleapis.com --project "$project" --quiet >/dev/null 2>"$probe_err"; then
        enabled="true"
      else
        [[ -n "$last_err" ]] || last_err="$(tr '\n' ' ' <"$probe_err" | tr -s '[:space:]' ' ' | cut -c1-240)"
      fi
      rm -f "$probe_err"
    fi

    if [[ "$enabled" == "false" ]]; then
      guide_block billing_disabled "${last_err:-billingEnabled=false}" "project=${project}"
      guide_stopped_by_blockers
      die "Cloud Billing is not enabled on project ${project}${last_err:+ (${last_err})}.
  Link an active billing account in Google Cloud Console (Billing > Link a billing account) or pass --billing-account ACCOUNT_ID, then re-run.${open_hint:+
  Open billing accounts visible to your account:
${open_hint}}
  [안내] 배포 실행 계정에 빌링 열람/관리 권한은 없어도 되지만, 프로젝트 자체에는 결제 계정(Billing Account)이 연결되어 있어야 Cloud Run 활성화가 가능합니다. 클라우드/빌링 담당자에게 '${project}' 프로젝트 결제 계정 연결만 요청하신 뒤 동일 명령어를 다시 실행해 주세요."
    fi
  fi
  printf '%s' "$acct_name"
}

# Scans BigQuery datasets in PROJECT for a Cloud Billing export table (detailed resource export preferred,
# standard export fallback). Uses REST first and falls back to `bq ls` on mTLS-protected workstations.
# Prints "DATASET|TABLE" when found, or nothing.
auto_detect_billing_export() {
  local project="$1" token out="" ds_list ds tbl_json found
  [[ "${DRY_RUN:-0}" == "1" ]] && return 0
  token="$(gcloud auth print-access-token 2>/dev/null || true)"
  if [[ -n "$token" ]]; then
    out="$(ACP_ACCESS_TOKEN="$token" python3 - "$project" <<'PYBILL' 2>/dev/null || true
import json, os, sys, urllib.request

project = sys.argv[1]
token = os.environ["ACP_ACCESS_TOKEN"]
base = "https://bigquery.googleapis.com/bigquery/v2/projects/%s/datasets" % project


def get(url):
    req = urllib.request.Request(url, headers={"Authorization": "Bearer " + token, "X-Goog-User-Project": project})
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.load(resp)


try:
    datasets = (get(base + "?maxResults=200").get("datasets") or [])
except Exception:  # pylint: disable=broad-except
    sys.exit(2)

ordered = sorted(
    [d.get("datasetReference", {}).get("datasetId", "") for d in datasets],
    key=lambda name: (0 if "billing" in name.lower() else 1, name),
)
fallback = ""
for ds in ordered:
    if not ds:
        continue
    try:
        tables = (get("%s/%s/tables?maxResults=200" % (base, ds)).get("tables") or [])
    except Exception:  # pylint: disable=broad-except
        continue
    for t in tables:
        tid = t.get("tableReference", {}).get("tableId", "")
        if tid.startswith("gcp_billing_export_resource_v1_"):
            print("%s|%s" % (ds, tid))
            sys.exit(0)
        if tid.startswith("gcp_billing_export_v1_") and not fallback:
            fallback = "%s|%s" % (ds, tid)
if fallback:
    print(fallback)
PYBILL
)"
    if [[ -n "$out" ]]; then
      printf '%s\n' "$out"
      return 0
    fi
  fi
  ds_list="$(bq --project_id="$project" ls --format=json 2>/dev/null || true)"
  [[ -n "$ds_list" && "$ds_list" == *"["* ]] || return 0
  for ds in $(python3 -c '
import json, sys
try:
    raw = sys.argv[1]
    items = json.loads(raw[raw.index("["):]) or []
    names = [d.get("datasetReference", {}).get("datasetId", "") for d in items]
    for n in sorted([x for x in names if x], key=lambda s: (0 if "billing" in s.lower() else 1, s)):
        print(n)
except Exception:
    pass
' "$ds_list"); do
    tbl_json="$(bq --project_id="$project" ls --max_results=200 --format=json "${project}:${ds}" 2>/dev/null || true)"
    [[ -n "$tbl_json" && "$tbl_json" == *"["* ]] || continue
    found="$(python3 -c '
import json, sys
ds, raw = sys.argv[1], sys.argv[2]
fallback = ""
for t in (json.loads(raw[raw.index("["):]) or []):
    tid = t.get("tableReference", {}).get("tableId", "")
    if tid.startswith("gcp_billing_export_resource_v1_"):
        print("%s|%s" % (ds, tid)); sys.exit(0)
    if tid.startswith("gcp_billing_export_v1_") and not fallback:
        fallback = "%s|%s" % (ds, tid)
if fallback:
    print(fallback)
' "$ds" "$tbl_json" 2>/dev/null || true)"
    if [[ -n "$found" ]]; then
      printf '%s\n' "$found"
      return 0
    fi
  done
}

# Detects a human-friendly organization display name from PROJECT's ancestor GCP Organization or Project Name.
auto_detect_org_name() {
  local project="$1" org_id disp proj_name
  [[ "${DRY_RUN:-0}" == "1" ]] && return 0
  org_id="$(gcloud projects get-ancestors "$project" --format=json 2>/dev/null | python3 -c '
import json, sys
try:
    for item in json.load(sys.stdin):
        if item.get("type") == "organization" and item.get("id"):
            print(item["id"]); break
except Exception:
    pass
' 2>/dev/null || true)"
  if [[ -n "$org_id" ]]; then
    disp="$(gcloud organizations describe "$org_id" --format='value(displayName)' 2>/dev/null || true)"
    disp="$(trim_ws "${disp%.*}")"
    if [[ -n "$disp" ]]; then
      printf '%s' "$disp"
      return 0
    fi
  fi
  proj_name="$(gcloud projects describe "$project" --format='value(name)' 2>/dev/null || true)"
  proj_name="$(trim_ws "$proj_name")"
  [[ -n "$proj_name" ]] && printf '%s' "$proj_name"
}

# Probes Gemini Platform endpoints to pick reachable AGENT_ENGINE_REGIONS and AI_LOCATION automatically.
# Prints "AGENT_ENGINE_REGIONS|AI_LOCATION".
auto_detect_ai_locations() {
  local project="$1" region="$2" token
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    printf '%s|global' "$region"
    return 0
  fi
  token="$(gcloud auth print-access-token 2>/dev/null || true)"
  if [[ -z "$token" ]]; then
    printf '%s|global' "$region"
    return 0
  fi
  ACP_ACCESS_TOKEN="$token" python3 - "$project" "$region" <<'PYAI' || printf '%s|global' "$region"
import os, sys, urllib.error, urllib.request

project, region = sys.argv[1], sys.argv[2]
token = os.environ["ACP_ACCESS_TOKEN"]


def ok(url):
    req = urllib.request.Request(url, headers={
        "Authorization": "Bearer " + token,
        "X-Goog-User-Project": project,
    })
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return 200 <= resp.status < 300
    except urllib.error.HTTPError as err:
        # 404 or 400 on reasoningEngines or publishers means endpoint/location constraint; 200 means reachable.
        return err.code in (200,)
    except Exception:  # pylint: disable=broad-except
        return False


ae_candidates = [region] + (["us-central1"] if region != "us-central1" else [])
ae_ok = []
for cand in ae_candidates:
    if ok("https://%s-aiplatform.googleapis.com/v1/projects/%s/locations/%s/reasoningEngines?pageSize=1"
          % (cand, project, cand)):
        ae_ok.append(cand)
ae_regions = ",".join(ae_ok) if ae_ok else region

ai_loc = "global"
if not ok("https://aiplatform.googleapis.com/v1beta1/publishers/google/models?pageSize=1"):
    if ok("https://%s-aiplatform.googleapis.com/v1beta1/publishers/google/models?pageSize=1" % region):
        ai_loc = region

print("%s|%s" % (ae_regions, ai_loc))
PYAI
}

# _check_project_permissions MODE PROJECT NEED_BUILD NEED_SINK NEED_IAP NEED_SCHEDULER NEED_AUDIT_ADMIN
# Calls Cloud Resource Manager projects.testIamPermissions and prints a single-line JSON verdict:
#   status="ok"         every required permission is already present
#   status="bootstrap"  some operational permissions are missing, but caller has setIamPolicy so script can self-grant
#   status="denied"     caller lacks required permissions and lacks setIamPolicy to grant them
#   status="skip"       token unavailable or transient network failure (caller continues normally)
_check_project_permissions() {
  local token
  token="$(gcloud auth print-access-token 2>/dev/null || true)"
  if [[ -z "$token" ]]; then
    printf '{"status":"skip","reason":"no_token"}\n'
    return 0
  fi
  ACP_ACCESS_TOKEN="$token" ACP_CRM_ENDPOINT="${ACP_CRM_ENDPOINT:-}" python3 - "$@" <<'PYPREFLIGHT'
import json, os, re, sys, urllib.error, urllib.request

mode, project = sys.argv[1], sys.argv[2]
need_build = sys.argv[3] == "1"
need_sink = sys.argv[4] == "1"
need_iap = sys.argv[5] == "1"
need_scheduler = sys.argv[6] == "1"
need_audit_admin = sys.argv[7] == "1"
has_local_docker = os.environ.get("ACP_HAS_LOCAL_DOCKER") == "1"
token = os.environ["ACP_ACCESS_TOKEN"]

# Ordered pairs of (permission, minimal predefined role that grants it).
checks = [("serviceusage.services.enable", "roles/serviceusage.serviceUsageAdmin")]
if mode == "prepare":
    if need_sink:
        checks += [
            ("bigquery.datasets.create", "roles/bigquery.admin"),
            ("bigquery.datasets.update", "roles/bigquery.admin"),
            ("logging.sinks.create", "roles/logging.configWriter"),
        ]
    if need_audit_admin:
        checks += [
            ("resourcemanager.projects.getIamPolicy", "roles/resourcemanager.projectIamAdmin"),
            ("resourcemanager.projects.setIamPolicy", "roles/resourcemanager.projectIamAdmin"),
        ]
else:
    checks += [
        ("resourcemanager.projects.getIamPolicy", "roles/resourcemanager.projectIamAdmin"),
        ("resourcemanager.projects.setIamPolicy", "roles/resourcemanager.projectIamAdmin"),
        ("serviceusage.services.use", "roles/serviceusage.serviceUsageConsumer"),
        ("iam.serviceAccounts.create", "roles/iam.serviceAccountAdmin"),
        ("iam.serviceAccounts.setIamPolicy", "roles/iam.serviceAccountAdmin"),
        ("iam.serviceAccounts.actAs", "roles/iam.serviceAccountUser"),
        ("iam.roles.create", "roles/iam.roleAdmin"),
        ("storage.buckets.create", "roles/storage.admin"),
        ("storage.buckets.setIamPolicy", "roles/storage.admin"),
        ("secretmanager.secrets.create", "roles/secretmanager.admin"),
        ("secretmanager.secrets.setIamPolicy", "roles/secretmanager.admin"),
        ("run.services.create", "roles/run.admin"),
        ("run.services.setIamPolicy", "roles/run.admin"),
    ]
    if need_build:
        checks += [
            ("cloudbuild.builds.create", "roles/cloudbuild.builds.editor"),
            ("artifactregistry.repositories.create", "roles/artifactregistry.admin"),
            ("artifactregistry.repositories.uploadArtifacts", "roles/artifactregistry.admin"),
            ("artifactregistry.repositories.setIamPolicy", "roles/artifactregistry.admin"),
        ]
    if need_sink:
        checks += [
            ("bigquery.datasets.create", "roles/bigquery.admin"),
            ("bigquery.datasets.update", "roles/bigquery.admin"),
            ("logging.sinks.create", "roles/logging.configWriter"),
        ]
    if need_iap:
        checks += [("iap.web.setIamPolicy", "roles/iap.admin")]
    if need_scheduler:
        checks += [("cloudscheduler.jobs.create", "roles/cloudscheduler.admin")]

all_perms = []
for perm, _ in checks:
    if perm not in all_perms:
        all_perms.append(perm)
probe_perms = list(all_perms)
for extra_perm in ("resourcemanager.projects.setIamPolicy", "discoveryengine.engines.update"):
    if extra_perm not in probe_perms:
        probe_perms.append(extra_perm)

# ACP_CRM_ENDPOINT: offline tests only, and only a loopback address (the access token never goes anywhere else).
crm = (os.environ.get("ACP_CRM_ENDPOINT") or "").rstrip("/")
if not re.match(r"^http://(127\.0\.0\.1|localhost):[0-9]{1,5}$", crm):
    crm = "https://cloudresourcemanager.googleapis.com"
url = "%s/v1/projects/%s:testIamPermissions" % (crm, project)


def test_batch(perms):
    req = urllib.request.Request(
        url,
        data=json.dumps({"permissions": perms}).encode("utf-8"),
        method="POST",
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return set(json.load(resp).get("permissions") or [])


granted = set()
valid_perms = set(probe_perms)
try:
    granted = test_batch(probe_perms)
except urllib.error.HTTPError as err:
    if err.code == 400:
        # One or more permission strings are not registered on Project in this environment; test individually.
        valid_perms = set()
        for p in probe_perms:
            try:
                got = test_batch([p])
                valid_perms.add(p)
                granted |= got
            except urllib.error.HTTPError as sub:
                if sub.code != 400:
                    print(json.dumps({"status": "skip", "reason": "http_%s" % sub.code}))
                    sys.exit(0)
    else:
        print(json.dumps({"status": "skip", "reason": "http_%s" % err.code}))
        sys.exit(0)
except Exception as exc:  # pylint: disable=broad-except
    print(json.dumps({"status": "skip", "reason": str(exc)[:80]}))
    sys.exit(0)

missing_perms = []
missing_roles = []
for perm, role in checks:
    if perm in valid_perms and perm not in granted:
        # When local Docker is running and Artifact Registry upload is permitted, Cloud Build restriction
        # does not block deployment unless the caller can self-grant Cloud Build Editor.
        if perm == "cloudbuild.builds.create" and has_local_docker \
                and "artifactregistry.repositories.uploadArtifacts" in granted \
                and "resourcemanager.projects.setIamPolicy" not in granted:
            continue
        missing_perms.append(perm)
        if role not in missing_roles:
            missing_roles.append(role)

if not missing_perms:
    print(json.dumps({"status": "ok", "missing_perms": [], "missing_roles": []}))
elif "resourcemanager.projects.setIamPolicy" in granted:
    bootstrap_roles = [r for r in missing_roles if r != "roles/resourcemanager.projectIamAdmin"]
    if "discoveryengine.engines.update" in valid_perms and "discoveryengine.engines.update" not in granted:
        if "roles/discoveryengine.admin" not in bootstrap_roles:
            bootstrap_roles.append("roles/discoveryengine.admin")
    print(json.dumps({"status": "bootstrap", "missing_perms": missing_perms, "missing_roles": bootstrap_roles}))
else:
    print(json.dumps({"status": "denied", "missing_perms": missing_perms, "missing_roles": missing_roles}))
PYPREFLIGHT
}

# preflight_stop MESSAGE: a blocker found before anything is created (already recorded with guide_block). With
# --preflight-only (PREFLIGHT_ONLY=1), or while scripts/deploy.sh collects the blockers of its read-only checks
# (PREFLIGHT_COLLECT=1, ended by preflight_finish), the checks go on so that one run reports every blocker; otherwise
# the run stops here with MESSAGE.
PREFLIGHT_PENDING=()
preflight_stop() {
  if [[ "${PREFLIGHT_ONLY:-0}" == "1" || "${PREFLIGHT_COLLECT:-0}" == "1" ]]; then
    # The first line and the Korean guide of the message (cause, owner, commands); the checks then go on.
    printf '    [중단] %s\n' "$(printf '%s' "$1" | head -n 1)" >&2
    printf '%s\n' "$1" | sed -n '2,$p' | sed -E -n '/한국어|\[안내\]/,$p' | sed 's/^/    /' >&2
    PREFLIGHT_PENDING+=("$1")
    return 0
  fi
  guide_stopped_by_blockers
  die "$1"
}

# preflight_finish: end of the read-only checks of an install: stops with every collected blocker (nothing was created).
preflight_finish() {
  PREFLIGHT_COLLECT=0
  [[ ${#PREFLIGHT_PENDING[@]} -gt 0 && "${PREFLIGHT_ONLY:-0}" != "1" ]] || return 0
  local msg="" item i=1
  if [[ ${#PREFLIGHT_PENDING[@]} -eq 1 ]]; then
    msg="${PREFLIGHT_PENDING[0]}"
  else
    msg="the pre-install checks found ${#PREFLIGHT_PENDING[@]} blockers; nothing was created (사전 점검에서 설치를 막는 항목 ${#PREFLIGHT_PENDING[@]}건을 찾았습니다. 아무 리소스도 만들지 않았습니다):"
    for item in "${PREFLIGHT_PENDING[@]}"; do
      msg+=$'\n'"  ${i}) ${item}"
      i=$((i + 1))
    done
  fi
  guide_stopped_by_blockers
  die "$msg"
}

# preflight_caller_permissions MODE PROJECT ACCOUNT [NEED_BUILD] [NEED_SINK] [NEED_IAP] [NEED_SCHEDULER] [NEED_AUDIT_ADMIN]
# Verifies caller IAM permissions upfront. When the caller has Project IAM Admin (setIamPolicy) but lacks
# operational roles (such as Cloud Build Editor, Cloud Run Admin, Secret Manager Admin or IAP Admin),
# automatically grants the missing roles to the caller and waits for IAM propagation. When the caller lacks
# setIamPolicy as well (for example Editor/Viewer only), fails fast with exact copy-paste remediation commands.
# Secret Manager admin covers the Caps API key secret (SERVICE_NAME-caps-api-key) the deployment stores; reading the
# Caps API bootstrap key (another project, only when a key is issued) is checked by scripts/deploy.sh when it reads it.
# The retired local enforcement engine needed Pub/Sub admin as well; nothing here asks for it any more.
preflight_caller_permissions() {
  local mode="$1" project="$2" account="$3"
  local need_build="${4:-1}" need_sink="${5:-1}" need_iap="${6:-0}" need_sched="${7:-0}" need_audit="${8:-0}"
  local verdict status reason member roles_csv perms_csv role attempt docker_avail=0 iam_probe_err
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    docker_avail=1
  fi
  # With gcloud impersonation every call runs as the service account: its permissions are checked and it is the member
  # that remediation commands name (granting roles to the signed-in user would change nothing).
  local signed_in="$account" verify_cmd
  account="$(caller_effective_account "$account")"
  member="$(caller_iam_member "$account")"
  if [[ "$account" != "$signed_in" ]]; then
    info "gcloud impersonates ${account} (signed in as ${signed_in}): its permissions decide this run [한국어] gcloud 가 서비스 계정 ${account} 를 사칭 중입니다(로그인 계정 ${signed_in}). 권한 점검과 안내는 이 서비스 계정 기준입니다."
    guide_ctx account "$account"
  fi
  verify_cmd="gcloud projects get-iam-policy ${project} --flatten=bindings[].members --filter=\"bindings.members:${member}\" --format='value(bindings.role)'"
  verdict="$(ACP_HAS_LOCAL_DOCKER="$docker_avail" _check_project_permissions "$mode" "$project" "$need_build" "$need_sink" "$need_iap" "$need_sched" "$need_audit")"
  status="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("status","skip"))' "$verdict" 2>/dev/null || echo "skip")"
  reason="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("reason",""))' "$verdict" 2>/dev/null || true)"
  if [[ "$status" == "ok" ]]; then
    info "[OK]   설치 계정 ${account}: 필요한 프로젝트 권한 확인 (${project})"
    return 0
  fi
  # caller_perms_unverified WHY: the permission test itself did not answer. Never a pass: the report says so and how to
  # check by hand (an install still goes on; a missing permission then stops the step that needs it, with its cause).
  caller_perms_unverified() {
    printf '    [확인 불가] 설치 계정 %s 의 프로젝트 %s 권한을 확인하지 못했습니다 (%s).\n      확인 방법: %s\n' \
      "$account" "$project" "$1" "$verify_cmd" >&2
    guide_unverified "설치 계정 ${account} 의 '${project}' 권한을 확인하지 못했습니다 ($1). 권한이 부족하면 설치 중 해당 단계에서 멈춥니다. 필요한 최소 역할은 docs/install-requirements.md 의 '필요한 최소 권한' 표를 보세요." \
      "$verify_cmd"
  }
  if [[ "$status" == "skip" ]]; then
    # On mTLS / Context-Aware Access workstations, raw REST testIamPermissions returns HTTP 401 while gcloud CLI
    # succeeds through the client certificate. Probe getIamPolicy via gcloud so deploy still fails fast for callers
    # without Project IAM read/admin access.
    if [[ "$mode" == "deploy" && "$reason" == "http_401" ]]; then
      iam_probe_err="$(mktemp)"
      if ! gcloud projects get-iam-policy "$project" --format='value(etag)' >/dev/null 2>"$iam_probe_err"; then
        if grep -Eiq 'PERMISSION_DENIED|does not have permission' "$iam_probe_err"; then
          guide_block caller_missing_roles "cannot read the IAM policy of ${project}" "project=${project}" \
            "account=${account}" "roles=roles/owner"
          preflight_stop "account ${account} lacks required IAM permissions on project ${project} (cannot read project IAM policy).

  Fix option 1 — log in as a Project Owner and re-run:
    gcloud auth login

  Fix option 2 — ask a Project Owner to grant Owner (or Editor + Project IAM Admin) to ${account}:
    gcloud projects add-iam-policy-binding ${project} --member=\"${member}\" --role=\"roles/owner\"

  [한국어 안내] 현재 로그인된 계정(${account})에 '${project}' 프로젝트 배포 권한(IAM 정책 조회/설정)이 없습니다.
   1) 다른 Google 계정으로 잘못 로그인된 경우: gcloud auth login 실행 후 소유자 계정으로 다시 로그인하세요.
   2) 프로젝트 관리자에게 '${account}' 계정에 소유자(roles/owner) 또는 편집자+프로젝트 IAM 관리자 권한 부여를 요청하신 뒤 다시 실행해 주세요."
        else
          caller_perms_unverified "권한 테스트 API 응답 HTTP 401, IAM 정책 조회도 실패: $(tail -n 1 "$iam_probe_err" | cut -c1-160)"
        fi
        rm -f "$iam_probe_err"
        return 0
      fi
      rm -f "$iam_probe_err"
      caller_perms_unverified "권한 테스트 API 가 HTTP 401 로 응답(mTLS/컨텍스트 인식 액세스 환경); IAM 정책 조회는 가능하지만 개별 권한은 판정 불가"
      return 0
    fi
    case "$reason" in
      no_token) caller_perms_unverified "gcloud 액세스 토큰을 얻지 못함" ;;
      http_*) caller_perms_unverified "권한 테스트 API 응답 ${reason#http_}" ;;
      *) caller_perms_unverified "권한 테스트 API 호출 실패${reason:+: ${reason}}" ;;
    esac
    return 0
  fi
  perms_csv="$(python3 -c 'import json,sys; print(", ".join(json.loads(sys.argv[1]).get("missing_perms",[])))' "$verdict")"
  roles_csv="$(python3 -c 'import json,sys; print(" ".join(json.loads(sys.argv[1]).get("missing_roles",[])))' "$verdict")"
  if [[ "$status" == "bootstrap" ]]; then
    if [[ "${DRY_RUN:-0}" == "1" ]]; then
      info "[dry-run] account ${account} has IAM admin access; would grant missing deployment roles: ${roles_csv}"
      guide_auto "설치 계정(${account})에 부족한 배포 역할 부여: ${roles_csv} (계정에 IAM 관리 권한이 있어 설치가 직접 부여)"
      return 0
    fi
    info "account ${account} has IAM admin access; granting missing deployment roles: ${roles_csv}"
    guide_auto "설치 계정(${account})에 부족한 배포 역할을 자동 부여: ${roles_csv}"
    for role in $roles_csv; do
      run retry gcloud projects add-iam-policy-binding "$project" --member "$member" --role "$role" \
        --condition=None --quiet >/dev/null 2>&1 \
        || warn "could not grant ${role} to ${member}; continuing"
    done
    for attempt in 1 2 3 4 5 6; do
      sleep 5
      verdict="$(ACP_HAS_LOCAL_DOCKER="$docker_avail" _check_project_permissions "$mode" "$project" "$need_build" "$need_sink" "$need_iap" "$need_sched" "$need_audit")"
      status="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("status","skip"))' "$verdict" 2>/dev/null || echo "skip")"
      [[ "$status" == "ok" ]] && break
    done
    return 0
  fi
  guide_block caller_missing_roles "missing permissions: ${perms_csv}" "project=${project}" "account=${account}" \
    "roles=${roles_csv}"
  preflight_stop "account ${account} lacks required permissions on project ${project}:
    missing permissions: ${perms_csv}

  Fix option 1 — log in as a Project Owner and re-run:
    gcloud auth login

  Fix option 2 — ask a Project Owner to grant Owner (or Editor + Project IAM Admin) to ${account}:
    gcloud projects add-iam-policy-binding ${project} --member=\"${member}\" --role=\"roles/owner\"

  (Least-privilege alternative instead of roles/owner:
    gcloud projects add-iam-policy-binding ${project} --member=\"${member}\" --role=\"roles/editor\"
    gcloud projects add-iam-policy-binding ${project} --member=\"${member}\" --role=\"roles/resourcemanager.projectIamAdmin\"
   or individual roles: ${roles_csv})

  [한국어 안내] 현재 로그인된 계정(${account})에 '${project}' 프로젝트 배포 권한(IAM 정책 설정/API 활성화)이 없습니다.
   1) 다른 Google 계정으로 잘못 로그인된 경우: gcloud auth login 실행 후 소유자 계정으로 다시 로그인하세요.
   2) 프로젝트 관리자에게 위 명령어로 '${account}' 계정에 소유자(roles/owner) 또는 편집자+프로젝트 IAM 관리자(roles/editor + roles/resourcemanager.projectIamAdmin) 권한 부여를 요청하신 뒤 동일 명령어를 다시 실행해 주세요.
   3) 소유자 권한을 줄 수 없는 조직이라면 부족한 역할만 요청하세요(최소 권한): ${roles_csv}
      확인: ${verify_cmd}"
}

# preflight_org_policies PROJECT REGION DATASET_LOCATION
# Reads the effective organization policies that decide whether this deployment can work (resource locations, domain
# restricted sharing, Cloud Run ingress / VPC egress / Binary Authorization / invoker IAM, CMEK, restricted services,
# Cloud Build worker pools) and the VPC Service Controls perimeter around the project, before anything is created.
# Prints one line per finding and sets variables that later steps use to adapt automatically:
#   ORGPOL_DRS=1                  domain restricted sharing: no allUsers / allAuthenticatedUsers bindings
#   ORGPOL_REQUIRE_INVOKER_IAM=1  Cloud Run must keep the invoker IAM check (no --no-invoker-iam-check)
#   ORGPOL_INGRESS=<mode>         Cloud Run ingress adapted under run.allowedIngress (when all is disallowed)
#   ORGPOL_BINAUTHZ=<policy>      Cloud Run revisions must name a Binary Authorization policy
#   ORGPOL_VPC_EGRESS=1           Cloud Run revisions must send all egress through a VPC (needs VPC_NETWORK/VPC_SUBNET)
#   ORGPOL_NO_DEFAULT_POOL=1      Cloud Build default pool not allowed (and no CLOUD_BUILD_WORKER_POOL): build with Docker
#   VPCSC_RESTRICTED=a,b          services restricted by the VPC Service Controls perimeter that holds the project (read
#                                 with Access Context Manager when this account may; empty when unknown or none)
# Real blockers (location not allowed, all ingress denied, CMEK required without --kms-key, required API denied,
# VPC-SC perimeter, VPC egress without a VPC) stop the run with remediation unless PREFLIGHT_STRICT=false.
preflight_org_policies() {
  local project="$1" region="$2" dslocation="${3:-$2}" out rc=0
  ORGPOL_DRS=0; ORGPOL_REQUIRE_INVOKER_IAM=0; ORGPOL_INGRESS=""; ORGPOL_BINAUTHZ=""; ORGPOL_VPC_EGRESS=0; ORGPOL_NO_DEFAULT_POOL=0
  ORGPOL_LOCATIONS_RESTRICTED=0; ORGPOL_MULTI_ORG=0
  VPCSC_RESTRICTED=""
  log "0/8 Organization policy preflight (조직 정책 사전 점검: ${project})"
  [[ "${DRY_RUN:-0}" == "1" ]] || gcloud services enable cloudresourcemanager.googleapis.com orgpolicy.googleapis.com \
    accesscontextmanager.googleapis.com --project "$project" --quiet >/dev/null 2>&1 || true
  out="$(ACP_PF_PROJECT="$project" ACP_PF_REGION="$region" ACP_PF_DSLOC="$dslocation" \
    ACP_PF_VPC_NETWORK="${VPC_NETWORK:-}" ACP_PF_VPC_SUBNET="${VPC_SUBNET:-}" ACP_PF_VPC_EGRESS="${VPC_EGRESS:-}" \
    ACP_PF_INGRESS="${INGRESS:-}" \
    ACP_PF_KMS_KEY="${KMS_KEY:-}" ACP_PF_DATASET_KMS_KEY="${DATASET_KMS_KEY:-}" \
    ACP_PF_IMAGE="${IMAGE:-}" \
    ACP_PF_WORKER_POOL="${CLOUD_BUILD_WORKER_POOL:-}" ACP_PF_PROJECT_NUMBER="${PROJECT_NUMBER:-}" \
    ACP_PF_NEEDED_SAS="${PREFLIGHT_NEEDED_SAS:-}" \
    python3 - <<'PYORG'
import concurrent.futures as cf
import json
import os
import re
import shutil
import subprocess
import time

project = os.environ["ACP_PF_PROJECT"]
region = os.environ["ACP_PF_REGION"].lower()
dsloc = (os.environ.get("ACP_PF_DSLOC") or region).lower()
has_vpc = bool(os.environ.get("ACP_PF_VPC_NETWORK") and os.environ.get("ACP_PF_VPC_SUBNET"))
vpc_egress = (os.environ.get("ACP_PF_VPC_EGRESS") or "").strip().lower()
req_ingress = (os.environ.get("ACP_PF_INGRESS") or "").strip().lower()
kms_key_arg = (os.environ.get("ACP_PF_KMS_KEY") or "").strip()
dataset_kms_key_arg = (os.environ.get("ACP_PF_DATASET_KMS_KEY") or "").strip()
has_kms = bool(kms_key_arg)
prebuilt = bool(os.environ.get("ACP_PF_IMAGE"))
worker_pool = os.environ.get("ACP_PF_WORKER_POOL") or ""
project_number = os.environ.get("ACP_PF_PROJECT_NUMBER") or ""
needed_sas = [a for a in re.split(r"[,\s]+", os.environ.get("ACP_PF_NEEDED_SAS") or "") if a]
LEGACY = ["gcp.resourceLocations", "iam.allowedPolicyMemberDomains", "run.allowedIngress", "run.allowedVPCEgress",
          "run.allowedBinaryAuthorizationPolicies", "gcp.restrictNonCmekServices", "serviceuser.services",
          "cloudbuild.allowedWorkerPools", "storage.publicAccessPrevention", "storage.uniformBucketLevelAccess",
          "iam.disableServiceAccountKeyCreation", "iam.automaticIamGrantsForDefaultServiceAccounts",
          "iam.disableServiceAccountCreation", "gcp.restrictServiceUsage", "gcp.restrictCmekCryptoKeyProjects",
          "cloudbuild.disableCreateDefaultServiceAccount"]
if has_vpc:
    LEGACY.append("compute.restrictSharedVpcSubnetworks")
MANAGED = ["run.managed.requireInvokerIam", "iam.managed.allowedPolicyMembers",
           "iam.managed.disableServiceAccountCreation"]
# What each constraint decides for this install (shown when it cannot be read: never reported as passed).
WHY = {"gcp.resourceLocations": "리전·BigQuery 위치 허용 여부", "iam.allowedPolicyMemberDomains": "도메인 제한 공유(DRS)",
       "run.allowedIngress": "Cloud Run 외부 접속 허용 여부", "run.allowedVPCEgress": "Cloud Run VPC 송신 강제",
       "run.allowedBinaryAuthorizationPolicies": "Binary Authorization 강제",
       "gcp.restrictNonCmekServices": "CMEK 강제", "serviceuser.services": "API 사용 제한",
       "gcp.restrictServiceUsage": "API 사용 제한", "cloudbuild.allowedWorkerPools": "Cloud Build 풀 제한",
       "iam.disableServiceAccountCreation": "서비스 계정 생성 금지",
       "iam.managed.disableServiceAccountCreation": "서비스 계정 생성 금지(관리형)",
       "run.managed.requireInvokerIam": "Cloud Run invoker IAM 강제",
       "iam.managed.allowedPolicyMembers": "도메인 제한 공유(관리형)",
       "compute.restrictSharedVpcSubnetworks": "Shared VPC 서브넷 제한"}
REQUIRED_APIS = {"run.googleapis.com", "artifactregistry.googleapis.com", "storage.googleapis.com",
                 "secretmanager.googleapis.com", "bigquery.googleapis.com", "logging.googleapis.com",
                 "iam.googleapis.com", "iamcredentials.googleapis.com", "cloudresourcemanager.googleapis.com",
                 "serviceusage.googleapis.com"}
OPTIONAL_APIS = {"cloudbuild.googleapis.com": "Cloud Build (로컬 Docker 빌드로 대체)",
                 "iap.googleapis.com": "IAP 로그인 브리지 (ID/비밀번호 로그인으로 대체)",
                 "cloudscheduler.googleapis.com": "정기 작업 스케줄러 (인스턴스 내 실행으로 대체)",
                 "aiplatform.googleapis.com": "AI 애널리스트·Agent Engine 화면",
                 "discoveryengine.googleapis.com": "Gemini Enterprise·Gemini Notebook 화면",
                 "monitoring.googleapis.com": "모델 사용량 지표", "modelarmor.googleapis.com": "Model Armor 화면"}
CMEK_SERVICES = {"storage.googleapis.com", "bigquery.googleapis.com", "secretmanager.googleapis.com",
                 "artifactregistry.googleapis.com", "run.googleapis.com", "logging.googleapis.com",
                 "cloudscheduler.googleapis.com"}
CMEK_SCRIPT_SUPPORTED = CMEK_SERVICES - {"logging.googleapis.com"}
# Services this deployment uses that a VPC Service Controls perimeter can restrict: the build (Cloud Build, Artifact
# Registry, Cloud Storage for an uploaded source) and the runtime calls of the dashboard.
VPCSC_SERVICES = ["storage.googleapis.com", "bigquery.googleapis.com", "discoveryengine.googleapis.com",
                  "aiplatform.googleapis.com", "cloudbuild.googleapis.com", "artifactregistry.googleapis.com",
                  "run.googleapis.com", "secretmanager.googleapis.com", "logging.googleapis.com",
                  "monitoring.googleapis.com", "modelarmor.googleapis.com", "agentregistry.googleapis.com",
                  "businessaicode.googleapis.com", "cloudscheduler.googleapis.com", "pubsub.googleapis.com",
                  "iap.googleapis.com", "iam.googleapis.com", "cloudresourcemanager.googleapis.com"]


TRANSIENT_NET = re.compile(
    r"network connectivity|UNAVAILABLE|DEADLINE_EXCEEDED|Connection reset|timed out|timeout|"
    r"Temporary failure in name resolution|SSL|EOF occurred|502|503|504|try again",
    re.I,
)


def _retry_delay(secs):
    ov = os.environ.get("ACP_RETRY_SLEEP")
    return float(ov) if (ov is not None and ov != "") else float(secs)


def clean_err(text, limit=120):
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    raw = re.sub(r"\s+", " ", lines[-1] if lines else "").strip()
    while raw and raw[0] in ("'", '"') and raw.count(raw[0]) % 2 == 1:
        raw = raw[1:].lstrip()
    while raw and raw[-1] in ("'", '"') and raw.count(raw[-1]) % 2 == 1:
        raw = raw[:-1].rstrip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in ("'", '"'):
        raw = raw[1:-1].strip()
    return raw[:limit]


def gcloud(args):
    try:
        r = subprocess.run(["gcloud"] + args, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    except Exception as err:  # pylint: disable=broad-except
        return 1, "", str(err)
    return r.returncode, r.stdout, r.stderr


def fetch(name):
    """Query ALL constraints via Org Policy API v2 so conditional (CEL) policies do not fail with v1 INVALID_ARGUMENT."""
    cmd = ["org-policies", "describe", "constraints/" + name, "--project", project, "--effective", "--format=json"]
    se = ""
    for attempt, wait_s in enumerate((2, 4, 0)):
        rc, so, se = gcloud(cmd)
        if rc == 0:
            try:
                return name, json.loads(so[so.index("{"):]), ""
            except ValueError:
                return name, None, so
        if attempt < 2 and TRANSIENT_NET.search(se or ""):
            delay = _retry_delay(wait_s)
            if delay > 0:
                time.sleep(delay)
            continue
        return name, None, se
    return name, None, se


def json_list(text):
    try:
        data = json.loads(text[text.index("["):])
    except ValueError:
        return []
    return data if isinstance(data, list) else []


def acm(args):
    """gcloud access-context-manager ARGS. The API needs a quota project that has it enabled: the target project
    first (the preflight enables the API there), then the default project of gcloud."""
    rc, so, se = gcloud(["access-context-manager"] + args + ["--format=json", "--quiet", "--billing-project", project])
    if rc != 0:
        rc, so, se = gcloud(["access-context-manager"] + args + ["--format=json", "--quiet"])
    return rc, so, se


GUIDE_PERIMETER = {}
# How the perimeter lookup ended: "found" / "none" (read, project in no perimeter) / "no_org" (project outside any
# organization: perimeters cannot hold it) / "unreadable" (Access Context Manager or the ancestry could not be read).
PERIMETER_STATE = {"state": "unreadable", "reason": "", "org": "", "dry_run": None}


def guide(gid, detail, **params):
    """One structured blocker for the install report (scripts/lib/install_guide.py catalog id + template values)."""
    guides.append(json.dumps({"id": gid, "detail": detail, "params": {k: str(v) for k, v in params.items()}},
                             ensure_ascii=False))


guides = []


def vpcsc_perimeter():
    """(title, restricted services) of the regular service perimeter that holds this project, or None when there is
    none or Access Context Manager cannot be read (roles/accesscontextmanager.policyReader on the organization)."""
    if not project_number.isdigit():
        PERIMETER_STATE.update(state="unreadable", reason="프로젝트 번호를 알 수 없음")
        return None
    rc, so, se = gcloud(["projects", "get-ancestors", project, "--format=json"])
    if rc != 0:
        PERIMETER_STATE.update(state="unreadable", reason="프로젝트 상위 리소스(조직) 조회 실패: %s"
                               % clean_err(se, 120))
        return None
    org = next((str(a.get("id")) for a in json_list(so) if isinstance(a, dict) and a.get("type") == "organization"), "")
    if not org:
        PERIMETER_STATE.update(state="no_org")
        return None
    PERIMETER_STATE["org"] = org
    rc, so, se = acm(["policies", "list", "--organization", org])
    if rc != 0:
        PERIMETER_STATE.update(state="unreadable", reason="Access Context Manager 액세스 정책 조회 실패: %s"
                               % clean_err(se, 120))
        return None
    member = "projects/" + project_number
    unread_policies = 0
    PERIMETER_STATE.update(state="none")
    for pol in json_list(so):
        pid = str((pol or {}).get("name", "")).rsplit("/", 1)[-1] if isinstance(pol, dict) else ""
        if not pid:
            continue
        rc, so, _ = acm(["perimeters", "list", "--policy", pid])
        if rc != 0:
            unread_policies += 1
            continue
        for per in json_list(so):
            if not isinstance(per, dict) or per.get("perimeterType") == "PERIMETER_TYPE_BRIDGE":
                continue
            status = per.get("status") or {}
            spec = per.get("spec") or {}
            if per.get("useExplicitDryRunSpec") and member in (spec.get("resources") or []) \
                    and member not in (status.get("resources") or []):
                # A dry-run perimeter denies nothing yet: it only logs what it would deny once enforced.
                PERIMETER_STATE["dry_run"] = (per.get("title") or str(per.get("name", "")).rsplit("/", 1)[-1],
                                              [str(x) for x in (spec.get("restrictedServices") or [])], pid)
                continue
            if member in (status.get("resources") or []):
                name = per.get("title") or str(per.get("name", "")).rsplit("/", 1)[-1]
                restricted = [str(s) for s in (status.get("restrictedServices") or [])]
                if "*" in restricted:
                    restricted = sorted(set(restricted + VPCSC_SERVICES) - {"*"})
                GUIDE_PERIMETER.update(perimeter=str(per.get("name", "")).rsplit("/", 1)[-1], policy_id=pid)
                PERIMETER_STATE.update(state="found")
                return name, restricted
    if unread_policies:
        PERIMETER_STATE.update(state="unreadable", reason="액세스 정책 %d개의 경계 목록 조회 실패" % unread_policies)
    return None


with cf.ThreadPoolExecutor(max_workers=8) as pool:
    perimeter_future = pool.submit(vpcsc_perimeter)
    lres = {n: (p, e) for n, p, e in pool.map(fetch, LEGACY)}
    mres = {n: (p, e) for n, p, e in pool.map(fetch, MANAGED)}
    try:
        perimeter = perimeter_future.result()
    except Exception:  # pylint: disable=broad-except
        perimeter = None

lines, blockers, sets, unverified = [], [], {}, []


def unverify(text, how):
    """A check that could not be decided: reported as such (with how to verify it), never as passed."""
    unverified.append(text.replace("|", "/") + "|" + how.replace("|", "/"))


def unreadable_reason(err):
    """(kind, hint) of a failed policy read. kind 'absent' means the constraint does not exist for this project or
    gcloud release (nothing to enforce); every other kind leaves the question open."""
    err = err or ""
    if re.search(r"SERVICE_DISABLED|has not been used|is disabled|API .*not enabled", err, re.I):
        return "disabled", ("조직 정책 조회 API 가 꺼져 있습니다(설치 실행 시에는 자동으로 켭니다). 미리 켜려면: gcloud services enable "
                            "cloudresourcemanager.googleapis.com orgpolicy.googleapis.com --project %s" % project)
    if re.search(r"PERMISSION_DENIED|\b403\b|does not have|not authorized|forbidden", err, re.I):
        return "denied", "정책 조회 권한이 없습니다. 조직 관리자에게 roles/orgpolicy.policyViewer 를 요청하면 정확히 점검할 수 있습니다"
    if re.search(r"NOT_FOUND|not found|does not exist|invalid constraint|not a valid constraint|unknown constraint|unrecognized constraint",
                 err, re.I):
        return "absent", ""
    return "error", clean_err(err, 160) or "gcloud 응답 없음"


UNREAD = {}   # constraint -> hint, for constraints whose effective policy could not be read
for _name, (_pol, _err) in list(lres.items()) + list(mres.items()):
    if _pol is None:
        _kind, _hint = unreadable_reason(_err)
        if _kind != "absent":
            UNREAD[_name] = _hint
ALL_UNREAD = bool(lres) and all(n in UNREAD for n in lres)
if UNREAD:
    names = sorted(UNREAD)
    hint = UNREAD[names[0]]
    scope = "조직 정책 전체" if ALL_UNREAD else "조직 정책 %d개(%s)" % (len(names), ", ".join(
        "%s[%s]" % (n, WHY[n]) if n in WHY else n for n in names))
    unverify("%s 를 읽지 못해 해당 제약의 통과 여부를 판정하지 못했습니다: %s. 제약이 실제로 걸려 있으면 설치 중 해당 단계에서 멈추고, "
             "그때 원인과 조치를 다시 안내합니다." % (scope, hint),
             "gcloud org-policies list --project %s   # 또는 조직 정책 관리자에게 이 프로젝트의 유효 정책 확인 요청" % project)


def readable(*names):
    return not any(n in UNREAD for n in names)


def _norm_policy(raw):
    """Normalizes either an Org Policy v2 spec.rules payload or a legacy v1 listPolicy/booleanPolicy payload.
    Conditional CEL rules are kept separate so they never silently pass or get treated as unconditional."""
    out = {"set": False, "allowed": [], "denied": [], "raw_allowed": [], "raw_denied": [],
           "allv": "", "enforced": False, "conditional": False}
    if not isinstance(raw, dict):
        return out
    spec = raw.get("spec") if isinstance(raw.get("spec"), dict) else None
    if spec and isinstance(spec.get("rules"), list) and "listPolicy" not in raw and "booleanPolicy" not in raw:
        for rule in spec.get("rules") or []:
            if not isinstance(rule, dict):
                continue
            out["set"] = True
            if rule.get("condition"):
                out["conditional"] = True
                continue
            vals = rule.get("values") if isinstance(rule.get("values"), dict) else {}
            for v in vals.get("allowedValues") or []:
                s = str(v)
                out["raw_allowed"].append(s)
                out["allowed"].append(s.lower())
            for v in vals.get("deniedValues") or []:
                s = str(v)
                out["raw_denied"].append(s)
                out["denied"].append(s.lower())
            if rule.get("denyAll"):
                out["allv"] = "DENY"
            elif rule.get("allowAll") and out["allv"] != "DENY":
                out["allv"] = "ALLOW"
            if rule.get("enforce"):
                out["enforced"] = True
        return out
    if isinstance(raw.get("listPolicy"), dict) and raw["listPolicy"]:
        lpol = raw["listPolicy"]
        out["set"] = True
        out["raw_allowed"] = [str(v) for v in (lpol.get("allowedValues") or [])]
        out["raw_denied"] = [str(v) for v in (lpol.get("deniedValues") or [])]
        out["allowed"] = [s.lower() for s in out["raw_allowed"]]
        out["denied"] = [s.lower() for s in out["raw_denied"]]
        out["allv"] = str(lpol.get("allValues") or "").upper()
    if isinstance(raw.get("booleanPolicy"), dict):
        out["set"] = out["set"] or bool(raw["booleanPolicy"])
        out["enforced"] = bool(raw["booleanPolicy"].get("enforced"))
    if spec and any(isinstance(r, dict) and r.get("condition") for r in (spec.get("rules") or [])):
        out["conditional"] = True
        out["set"] = True
    return out


def _get_norm(name):
    raw = (lres.get(name) or mres.get(name) or (None, ""))[0] or {}
    return _norm_policy(raw)


def lp(name):
    n = _get_norm(name)
    if not (n["raw_allowed"] or n["raw_denied"] or n["allv"]):
        return {}
    d = {}
    if n["raw_allowed"]:
        d["allowedValues"] = n["raw_allowed"]
    if n["raw_denied"]:
        d["deniedValues"] = n["raw_denied"]
    if n["allv"]:
        d["allValues"] = n["allv"]
    return d


def enforced_with_cond(name):
    n = _get_norm(name)
    return n["enforced"], n["conditional"]


def enforced(name):
    return enforced_with_cond(name)[0]


def listed(policy):
    return ([str(v).lower() for v in policy.get("allowedValues") or []],
            [str(v).lower() for v in policy.get("deniedValues") or []],
            str(policy.get("allValues") or "").upper())


def listed_with_cond(name):
    """Returns (allowed, denied, allv, conditional) from either v1 listPolicy or v2 spec.rules.
    Conditional CEL rules are skipped so they are never treated as unconditional blockers."""
    n = _get_norm(name)
    return n["allowed"], n["denied"], n["allv"], n["conditional"]


def managed_state(name):
    """Returns (unconditional_enforced, has_conditional) for a managed Org Policy v2 constraint."""
    n = _get_norm(name)
    return n["enforced"], n["conditional"]


def managed_on(name):
    return managed_state(name)[0]


def managed_allowed_orgs(name):
    pol = mres.get(name, (None, ""))[0] or {}
    orgs = set()
    for rule in ((pol.get("spec") or {}).get("rules") or []):
        if not isinstance(rule, dict) or rule.get("condition"):
            continue
        psets = (rule.get("parameters") or {}).get("allowedPrincipalSets") or []
        if isinstance(psets, list):
            for entry in psets:
                for m in re.findall(r"organizations/(\d+)", str(entry)):
                    orgs.add(m)
    return sorted(orgs)


def warn_conditional(name):
    lines.append("WARN|%s: 조건부(CEL) 규칙이 있어 정적으로 확정할 수 없습니다. 배포 시 해당 조건에 걸리면 거부될 수 있으니 유효 정책을 확인하세요." % name)


GROUPS = {"asia": {"asia"}, "europe": {"europe"}, "us": {"us", "northamerica"},
          "northamerica": {"northamerica"}, "southamerica": {"southamerica"}, "australia": {"australia"},
          "me": {"me"}, "africa": {"africa"}}
# Official GCP regions inside the European Union (excludes non-EU europe-west2 UK and europe-west6 Switzerland).
EU_REGIONS = frozenset({
    "europe-central2",
    "europe-north1",
    "europe-north2",
    "europe-southwest1",
    "europe-west1",
    "europe-west3",
    "europe-west4",
    "europe-west8",
    "europe-west9",
    "europe-west10",
    "europe-west12",
})
KNOWN_GROUPS = set().union(*GROUPS.values()) | {"eu"}


def loc_match(loc, value):
    """True / False, or None for a value group this check cannot resolve. Effective policies list expanded members
    (us-west3-locations, us-west3-b, us, nam3, ...), so any concrete location that is not ours is False. A region does
    not match a single-zone value such as in:us-central1-a-locations."""
    loc = (loc or "").strip().lower()
    value = (value or "").strip().lower()
    if not loc or not value:
        return False
    name = value[3:] if value.startswith("in:") else value
    if name.startswith("under:"):
        return None
    if name in (loc, loc + "-locations"):
        return True
    parts = loc.split("-")
    cont = parts[0]
    reg = "-".join(parts[:2]) if len(parts) >= 2 and re.match(r"^[a-z]+-[a-z]+\d+$", "-".join(parts[:2])) else ""
    if name.endswith("-locations"):
        group = name[:-len("-locations")]
        if group == loc:
            return True
        if re.match(r"^[a-z]+-[a-z]+\d+$", group) and loc.startswith(group + "-"):
            return True
        if group == "eu":
            return loc == "eu" or reg in EU_REGIONS
        if group in GROUPS.get(cont, set()):
            return True
        if loc == "eu" and group == "europe":
            return None   # whether the EU multi-region is a member of europe-locations is not decided here
        if group in KNOWN_GROUPS or re.match(r"^[a-z]+-[a-z]+\d+$", group) or re.match(r"^[a-z]+\d*$", group) is None:
            return False
        return None if len(group) == 2 else False
    return False


def loc_verdict(loc, policy):
    allowed, denied, allv = listed(policy)
    if allv == "DENY" or any(loc_match(loc, v) is True for v in denied):
        return False
    if not allowed:
        return True
    hits = [loc_match(loc, v) for v in allowed]
    if any(h is True for h in hits):
        return True
    return None if any(h is None for h in hits) else False


# 1. Resource locations. The BigQuery dataset location follows --region unless --dataset-location (DATASET_LOCATION)
# names another one, so every finding says which flag fixes it.
loc_norm = _get_norm("gcp.resourceLocations")
pol = lp("gcp.resourceLocations")
if pol:
    sets["ORGPOL_LOCATIONS_RESTRICTED"] = "1"   # nothing may be created in a location nobody chose (secrets, datasets)
    raw_allowed = pol.get("allowedValues") or []
    raw_denied = pol.get("deniedValues") or []
    allowed_txt = ", ".join(raw_allowed[:8]) or "-"
    loc_block = False
    if dsloc == region:
        checks = [("리전·BigQuery 위치", region,
                   "--region <허용 리전> (BigQuery 위치를 따로 정해 두었다면 --dataset-location <허용 위치> 도)")]
    else:
        checks = [("리전", region, "--region <허용 리전>"), ("BigQuery 위치", dsloc, "--dataset-location <허용 위치>")]
    for what, loc, fix in checks:
        v = loc_verdict(loc, pol)
        if v is False:
            loc_block = True
            if raw_allowed:
                detail = "(허용: %s)" % allowed_txt
            elif raw_denied:
                suggested = [r for r in ("asia-northeast3", "asia-northeast1", "asia-southeast1", "us-central1",
                                         "us-east1", "europe-west1", "europe-west4") if loc_verdict(r, pol) is True][:4]
                detail = ("(금지 목록 포함; 사용 가능 예: %s)" % ", ".join(suggested)) if suggested else "(조직 정책 금지 목록에 포함됨)"
            else:
                detail = "(모든 위치 차단)"
            blockers.append("gcp.resourceLocations: %s '%s' 가 허용되지 않습니다 %s. 허용된 위치로 다시 실행하세요: %s"
                            % (what, loc, detail, fix))
            ok_regions = [r for r in ("asia-northeast3", "asia-northeast1", "asia-southeast1", "us-central1", "us-east1",
                                      "europe-west1", "europe-west4") if loc_verdict(r, pol) is True]
            guide("resource_location_denied", blockers[-1], region=region, dataset_location=dsloc,
                  allowed=", ".join(raw_allowed[:8]), suggest_region=(ok_regions[0] if ok_regions else ""))
        elif v is None:
            lines.append("WARN|gcp.resourceLocations: %s '%s' 허용 여부를 확정할 수 없습니다 (허용: %s). 실패하면 허용된 위치로 "
                         "다시 실행하세요: %s" % (what, loc, allowed_txt, fix))
    if not loc_block and all(loc_verdict(l, pol) is True for l in (region, dsloc)):
        if dsloc == region:
            lines.append("OK|gcp.resourceLocations: %s 허용 (Secret Manager·버킷·BigQuery·Artifact Registry 를 %s 에 생성)"
                         % (region, region))
        else:
            lines.append("OK|gcp.resourceLocations: %s, %s 허용 (Secret Manager·버킷·Artifact Registry 는 %s, BigQuery 는 %s 에 "
                         "생성)" % (region, dsloc, region, dsloc))
    if loc_norm["conditional"]:
        warn_conditional("gcp.resourceLocations")
elif loc_norm["conditional"]:
    warn_conditional("gcp.resourceLocations")
elif readable("gcp.resourceLocations"):
    lines.append("OK|gcp.resourceLocations: 제한 없음")

# 2. Domain restricted sharing (legacy and managed)
allowed, denied, allv, drs_leg_cond = listed_with_cond("iam.allowedPolicyMemberDomains")
drs_mgmt_on, drs_mgmt_cond = managed_state("iam.managed.allowedPolicyMembers")
if len(managed_allowed_orgs("iam.managed.allowedPolicyMembers")) >= 2:
    sets["ORGPOL_MULTI_ORG"] = "1"
if allowed or allv == "DENY" or drs_mgmt_on:
    sets["ORGPOL_DRS"] = "1"
    lines.append("AUTO|도메인 제한 공유(iam.allowedPolicyMemberDomains) 사용 중: allUsers/allAuthenticatedUsers 바인딩을 건너뛰고 "
                 "대시보드는 자체 로그인(--no-invoker-iam-check)으로 공개합니다. Google 로그인(IAP 브리지)에는 조직 도메인과 "
                 "Gemini Enterprise 사용자·프로젝트 구성원의 도메인을 허용하고, 거부된 항목은 배포 끝 'Google 로그인(IAP) 점검'에 "
                 "표시합니다. 조직 밖 계정(협력사 등)은 설정 > 접근 제어에서 Google OAuth 클라이언트를 연결하거나(재배포 없음) "
                 "ID/비밀번호 계정('admin' + Secret Manager 비밀번호로 로그인 후 발급)을 쓰세요.")
elif drs_leg_cond or drs_mgmt_cond:
    if drs_leg_cond:
        warn_conditional("iam.allowedPolicyMemberDomains")
    if drs_mgmt_cond:
        warn_conditional("iam.managed.allowedPolicyMembers")
elif readable("iam.allowedPolicyMemberDomains", "iam.managed.allowedPolicyMembers"):
    lines.append("OK|도메인 제한 공유: 없음")

# 3. Cloud Run invoker IAM (managed)
inv_on, inv_cond = managed_state("run.managed.requireInvokerIam")
if inv_on:
    sets["ORGPOL_REQUIRE_INVOKER_IAM"] = "1"
    if sets.get("ORGPOL_DRS") == "1":
        lines.append("AUTO|run.managed.requireInvokerIam + 도메인 제한 공유: 공개 진입이 불가하므로 대시보드를 Cloud Run IAP(Google "
                     "로그인)로 바로 배포합니다. 이 경우 Cloud Scheduler 대신 인스턴스 내부에서 정기 작업을 실행합니다.")
    else:
        lines.append("AUTO|run.managed.requireInvokerIam: --no-invoker-iam-check 대신 allUsers invoker 로 공개합니다.")
if inv_cond:
    warn_conditional("run.managed.requireInvokerIam")

# 4. Cloud Run ingress (supports --ingress and auto-adapts to internal-and-cloud-load-balancing / internal)
allowed, denied, allv, ing_cond = listed_with_cond("run.allowedIngress")
if allv == "DENY":
    usable_ing = []
elif allowed and allv != "ALLOW":
    usable_ing = [v for v in ("all", "internal-and-cloud-load-balancing", "internal") if v in allowed and v not in denied]
else:
    usable_ing = [v for v in ("all", "internal-and-cloud-load-balancing", "internal") if v not in denied]
if allv == "DENY" or not usable_ing:
    blockers.append("run.allowedIngress: 사용 가능한 Cloud Run 인그레스 값이 없습니다 (허용: %s). "
                    "조직 관리자에게 이 프로젝트만 예외를 요청하세요." % (", ".join(allowed) or "-"))
    guide("ingress_internal_only", blockers[-1], allowed=", ".join(allowed) or "-")
elif req_ingress:
    if req_ingress in usable_ing:
        sets["ORGPOL_INGRESS"] = req_ingress
        lines.append("OK|run.allowedIngress: --ingress=%s 허용됨" % req_ingress)
    else:
        blockers.append("run.allowedIngress: 지정한 --ingress=%s 가 허용되지 않습니다 (허용: %s). "
                        "--ingress=%s 로 다시 실행하세요." % (req_ingress, ", ".join(usable_ing), usable_ing[0]))
        guide("ingress_internal_only", blockers[-1], allowed=", ".join(usable_ing))
elif "all" not in usable_ing:
    chosen_ing = usable_ing[0]
    sets["ORGPOL_INGRESS"] = chosen_ing
    lines.append("AUTO|run.allowedIngress: 외부 접속(all)이 금지되어 --ingress=%s 로 자동 배포합니다 (허용: %s). "
                 "외부 브라우저/클라이언트는 외부 HTTPS 부하 분산기(serverless NEG) 또는 VPC 내부에서 접속해야 합니다."
                 % (chosen_ing, ", ".join(usable_ing)))
elif ing_cond:
    warn_conditional("run.allowedIngress")
elif readable("run.allowedIngress"):
    lines.append("OK|run.allowedIngress: 외부 접속 허용")
if ing_cond and (req_ingress or (allv != "DENY" and usable_ing and "all" not in usable_ing)):
    warn_conditional("run.allowedIngress")

# 5. Cloud Run VPC egress (handles allow-list, deny-list, allValues=ALLOW/DENY, and conditional rules)
allowed, denied, allv, eg_cond = listed_with_cond("run.allowedVPCEgress")
if allv == "DENY":
    usable_eg = []
elif allowed and allv != "ALLOW":
    usable_eg = [v for v in ("all-traffic", "private-ranges-only") if v in allowed and v not in denied]
else:
    usable_eg = [v for v in ("all-traffic", "private-ranges-only") if v not in denied]
eg_desc = (
    "allValues=DENY" if allv == "DENY"
    else (",".join(allowed) if (allowed and allv != "ALLOW") else ("denied:" + ",".join(denied) if denied else "-"))
)
if allv == "DENY" or not usable_eg:
    blockers.append("run.allowedVPCEgress (%s): 모든 Cloud Run VPC 송신 설정이 금지되어 있습니다. 조직 관리자에게 이 프로젝트만 "
                    "예외를 요청하세요." % eg_desc)
    guide("vpc_egress_subnet", blockers[-1], allowed=eg_desc)
elif "private-ranges-only" not in usable_eg:
    sets["ORGPOL_VPC_EGRESS"] = "1"
    if has_vpc:
        lines.append("AUTO|run.allowedVPCEgress=%s: VPC_NETWORK/VPC_SUBNET 으로 모든 송신을 VPC 경유(all-traffic)로 배포합니다. "
                     "서브넷에 비공개 Google 액세스(Private Google Access)가 켜져 있어야 합니다." % eg_desc)
    else:
        blockers.append("run.allowedVPCEgress=%s: Cloud Run 이 VPC 를 통해서만 송신해야 합니다. 비공개 Google 액세스가 켜진 서브넷을 "
                        "지정해 다시 실행하세요: --vpc-network <네트워크> --vpc-subnet <서브넷>" % eg_desc)
        guide("vpc_egress_subnet", blockers[-1], allowed=eg_desc)
elif "all-traffic" not in usable_eg:
    if has_vpc and vpc_egress == "all-traffic":
        blockers.append("run.allowedVPCEgress (%s): all-traffic 이 금지되어 있어 --vpc-egress=all-traffic 와 충돌합니다. "
                        "--vpc-egress=private-ranges-only 로 지정하거나 조직 정책 예외를 요청하세요." % eg_desc)
        guide("vpc_egress_subnet", blockers[-1], allowed=eg_desc)
    else:
        lines.append("WARN|run.allowedVPCEgress (%s): all-traffic 이 금지되어 있습니다 (private-ranges-only 만 허용)." % eg_desc)
if eg_cond:
    lines.append("WARN|run.allowedVPCEgress: 조건부(CEL) 규칙이 있어 정적으로 확정할 수 없습니다. 배포 시 거부되면 run.allowedVPCEgress 예외를 확인하세요.")

# 6. Binary Authorization
allowed, denied, allv, bin_cond = listed_with_cond("run.allowedBinaryAuthorizationPolicies")
if allowed:
    sets["ORGPOL_BINAUTHZ"] = (lp("run.allowedBinaryAuthorizationPolicies").get("allowedValues") or ["default"])[0]
    lines.append("AUTO|run.allowedBinaryAuthorizationPolicies: Cloud Run 을 --binary-authorization=%s 로 배포합니다 "
                 "(정책이 이 이미지를 허용하지 않으면 보안 담당자에게 예외/증명 요청)." % sets["ORGPOL_BINAUTHZ"])
if bin_cond:
    warn_conditional("run.allowedBinaryAuthorizationPolicies")

# 7. CMEK required
allowed, denied, allv, cmek_cond = listed_with_cond("gcp.restrictNonCmekServices")
denied_svcs = [d[3:] if d.startswith("is:") else d for d in denied]
need = sorted(CMEK_SERVICES if allv == "DENY" else (set(denied_svcs) & CMEK_SERVICES))
if need:
    handled = [s for s in need if s in CMEK_SCRIPT_SUPPORTED]
    unhandled = [s for s in need if s not in CMEK_SCRIPT_SUPPORTED]
    if has_kms:
        if handled:
            lines.append("AUTO|gcp.restrictNonCmekServices: --kms-key 가 지정되어 %s 에 CMEK 를 자동 적용합니다."
                         % ", ".join(handled))
        if unhandled:
            blockers.append("gcp.restrictNonCmekServices: %s 는 프로젝트 설치 옵션(--kms-key)만으로 설정할 수 없고 "
                            "조직/폴더 수준의 Cloud Logging CMEK 설정이 필요합니다 (gcloud logging settings update "
                            "--organization=<ORG_ID> --kms-key-name=<KEY>)." % ", ".join(unhandled))
    else:
        log_hint = ""
        if unhandled:
            log_hint = " (%s 는 조직/폴더 수준에서 gcloud logging settings update 로 별도 설정 필요)" % ", ".join(unhandled)
        blockers.append("gcp.restrictNonCmekServices: %s 리소스를 고객 관리 암호화 키(CMEK) 없이 만들 수 없습니다. "
                        "--kms-key auto 또는 --kms-key projects/P/locations/%s/keyRings/R/cryptoKeys/K 를 붙여 다시 실행하세요%s."
                        % (", ".join(need), region, log_hint))
        guide("cmek_required", blockers[-1], services=", ".join(need))
elif cmek_cond:
    warn_conditional("gcp.restrictNonCmekServices")
if cmek_cond and need:
    warn_conditional("gcp.restrictNonCmekServices")

# 8. Restricted services: the legacy constraint (serviceuser.services) and its successor (gcp.restrictServiceUsage).
for cname in ("serviceuser.services", "gcp.restrictServiceUsage"):
    allowed, denied, allv, svc_cond = listed_with_cond(cname)
    allowed = [a[3:] if a.startswith("is:") else a for a in allowed]
    denied = [d[3:] if d.startswith("is:") else d for d in denied]
    if not (allowed or denied or allv == "DENY"):
        if svc_cond:
            warn_conditional(cname)
        continue
    blocked = set(denied)
    if allowed or allv == "DENY":
        blocked |= {a for a in REQUIRED_APIS | set(OPTIONAL_APIS) if a not in allowed}
    req = sorted(blocked & REQUIRED_APIS)
    if req:
        blockers.append("%s: 필수 API 사용이 금지되어 있습니다: %s. 조직 관리자에게 허용을 요청하세요." % (cname, ", ".join(req)))
        guide("required_api_denied", blockers[-1], apis=" ".join(req), api_constraint=cname)
    for api in sorted(blocked & set(OPTIONAL_APIS)):
        lines.append("WARN|%s: %s 금지 -> %s 기능 제한" % (cname, api, OPTIONAL_APIS[api]))
    if not blocked & (REQUIRED_APIS | set(OPTIONAL_APIS)):
        lines.append("OK|%s 적용됨: 이 설치가 쓰는 API 는 모두 허용되어 있습니다." % cname)
    if svc_cond:
        warn_conditional(cname)

# 9. Cloud Build worker pools
allowed, denied, allv, wp_cond = listed_with_cond("cloudbuild.allowedWorkerPools")
if (allowed or allv == "DENY") and not prebuilt:
    if worker_pool:
        lines.append("AUTO|cloudbuild.allowedWorkerPools: 기본 빌드 풀 금지 -> 지정한 private pool(%s)로 빌드합니다." % worker_pool)
    else:
        sets["ORGPOL_NO_DEFAULT_POOL"] = "1"
        docker = shutil.which("docker") is not None and \
            subprocess.run(["docker", "info"], capture_output=True, check=False).returncode == 0
        if docker:
            lines.append("AUTO|cloudbuild.allowedWorkerPools: 기본 빌드 풀 금지 -> Cloud Build 대신 이 환경의 Docker 로 빌드합니다.")
        else:
            blockers.append("cloudbuild.allowedWorkerPools: 기본 Cloud Build 풀이 금지되어 있고 이 환경에 Docker 가 없습니다. "
                            "허용된 private pool 로 빌드하거나(--worker-pool projects/P/locations/R/workerPools/POOL), "
                            "미리 빌드한 이미지를 지정하거나(--image), Docker 가 있는 환경(Google Cloud Shell 등)에서 다시 실행하세요.")
            guide("build_pool_denied", blockers[-1])
if wp_cond and not prebuilt:
    warn_conditional("cloudbuild.allowedWorkerPools")

# 10. Constraints this deployment already satisfies: buckets are created with uniform access and public access
# prevention, no service account key is created, and the image is built and run by dedicated service accounts (not by
# the default Compute Engine / legacy Cloud Build service accounts), so their missing Editor grant changes nothing.
for name, text in (("storage.publicAccessPrevention", "버킷 공개 차단"), ("storage.uniformBucketLevelAccess", "균일 버킷 접근"),
                   ("iam.disableServiceAccountKeyCreation", "서비스 계정 키 생성 금지"),
                   ("iam.automaticIamGrantsForDefaultServiceAccounts",
                    "기본 서비스 계정 자동 권한 부여 금지: 전용 런타임·빌드 서비스 계정을 쓰므로 영향 없음"),
                   ("cloudbuild.disableCreateDefaultServiceAccount",
                    "Cloud Build 기본 서비스 계정 생성 안 함: 전용 빌드 서비스 계정으로 빌드하므로 영향 없음")):
    if enforced(name):
        lines.append("OK|%s(%s) 적용됨: 이 배포는 그대로 준수합니다." % (name, text))

# 10a. Service account creation disabled: the dedicated accounts must already exist.
sa_leg_on, sa_leg_cond = enforced_with_cond("iam.disableServiceAccountCreation")
sa_mgmt_on, sa_mgmt_cond = managed_state("iam.managed.disableServiceAccountCreation")
sa_policy = "iam.disableServiceAccountCreation" if sa_leg_on else (
    "iam.managed.disableServiceAccountCreation" if sa_mgmt_on else "")
if sa_policy:
    missing_sas = []
    for email in needed_sas:
        rc, _, _ = gcloud(["iam", "service-accounts", "describe", email, "--project", project, "--format=value(email)"])
        if rc != 0:
            missing_sas.append(email)
    if missing_sas:
        blockers.append("%s: 이 프로젝트에서 서비스 계정을 만들 수 없는데 설치에 필요한 전용 서비스 계정이 없습니다: %s. 조직 정책 "
                        "관리자에게 이 프로젝트 예외를 요청하거나, 권한이 있는 관리자가 같은 이름으로 미리 만들어 두면 설치가 재사용합니다."
                        % (sa_policy, ", ".join(missing_sas)))
        guide("sa_creation_denied", blockers[-1], accounts=",".join(missing_sas), constraint="constraints/" + sa_policy)
    elif needed_sas:
        lines.append("OK|%s 적용됨: 필요한 서비스 계정(%s)이 이미 있어 그대로 재사용합니다." % (sa_policy, ", ".join(needed_sas)))
    else:
        lines.append("WARN|%s 적용됨: 설치는 전용 서비스 계정을 새로 만듭니다. 계정이 미리 만들어져 있지 않으면 3단계에서 멈춥니다."
                     % sa_policy)
else:
    if sa_leg_cond:
        warn_conditional("iam.disableServiceAccountCreation")
    if sa_mgmt_cond:
        warn_conditional("iam.managed.disableServiceAccountCreation")

# 10b. CMEK key projects: check configured --kms-key when present; otherwise note CMEK is off.
kp_allowed, kp_denied, kp_allv, kp_cond = listed_with_cond("gcp.restrictCmekCryptoKeyProjects")
if kp_allowed or kp_denied or kp_allv == "DENY":
    if has_kms:
        parts = kms_key_arg.split("/")
        key_proj = project.lower() if kms_key_arg.lower() == "auto" else (parts[1].lower() if len(parts) > 1 else "")
        key_refs = {key_proj, "projects/" + key_proj}
        if kp_allowed and not any(a in key_refs or a.startswith("under:") for a in kp_allowed):
            lines.append("WARN|gcp.restrictCmekCryptoKeyProjects: 지정한 CMEK 키 프로젝트(%s)가 허용 목록(%s)에 없습니다. "
                         "허용된 중앙 KMS 프로젝트의 키를 --kms-key 로 지정하세요." % (key_proj, ", ".join(kp_allowed[:4])))
        else:
            lines.append("OK|gcp.restrictCmekCryptoKeyProjects 적용됨: 지정한 CMEK 키 프로젝트(%s)가 허용 범위와 충돌하지 않습니다." % key_proj)
    elif not need:
        lines.append("OK|gcp.restrictCmekCryptoKeyProjects 적용됨: 이 설치는 CMEK 키를 쓰지 않으므로 영향 없음 (CMEK 강제는 "
                     "gcp.restrictNonCmekServices 로 따로 점검).")
if kp_cond:
    warn_conditional("gcp.restrictCmekCryptoKeyProjects")

# 10c. Shared VPC subnets (only with --vpc-network/--vpc-subnet).
if has_vpc:
    allowed, denied, allv = listed(lp("compute.restrictSharedVpcSubnetworks"))
    subnet = (os.environ.get("ACP_PF_VPC_SUBNET") or "").lower()
    if allowed or denied or allv == "DENY":
        if subnet.startswith("projects/"):
            ok = (not allowed or any(subnet == a or subnet.startswith(a.rstrip("/") + "/") or a.startswith("under:")
                                     for a in allowed)) and subnet not in denied and allv != "DENY"
            if ok:
                lines.append("OK|compute.restrictSharedVpcSubnetworks: 지정한 서브넷이 허용 목록과 충돌하지 않습니다 (under: 범위 값은 "
                             "배포 시 최종 확인).")
            else:
                lines.append("WARN|compute.restrictSharedVpcSubnetworks: 지정한 서브넷(%s)이 허용 목록(%s)에 없습니다. Cloud Run 배포가 "
                             "거부되면 네트워크 담당에게 허용된 서브넷을 받아 --vpc-subnet 으로 다시 실행하세요."
                             % (subnet, ", ".join(allowed[:4]) or "-"))
        else:
            unverify("compute.restrictSharedVpcSubnetworks 가 적용되어 있는데 --vpc-subnet 이 짧은 이름(%s)이라 허용 여부를 판정하지 "
                     "못했습니다." % (subnet or "-"),
                     "gcloud org-policies describe compute.restrictSharedVpcSubnetworks --project %s --effective" % project)

# 11. VPC Service Controls probe: can this environment reach Cloud Storage of the project at all?
rc, so, se = gcloud(["storage", "buckets", "list", "--project", project, "--limit", "1", "--format=value(name)"])
if rc != 0 and re.search(r"VPC Service Controls|vpcServiceControls|SECURITY_POLICY_VIOLATED|SecurityPolicyViolated", se or "", re.I):
    blockers.append("VPC Service Controls: 이 프로젝트가 서비스 경계 안에 있고 현재 실행 환경은 경계 밖입니다. 보안 담당자에게 이 계정의 "
                    "인그레스 규칙(또는 액세스 수준) 추가를 요청하거나 경계 안의 환경에서 실행하세요.")
    sets.setdefault("VPCSC_RESTRICTED", "storage.googleapis.com")
    used_restricted = [s for s in VPCSC_SERVICES if perimeter and s in perimeter[1]] or [
        "storage.googleapis.com", "cloudbuild.googleapis.com", "artifactregistry.googleapis.com", "run.googleapis.com",
        "secretmanager.googleapis.com", "bigquery.googleapis.com", "logging.googleapis.com"]
    guide("vpcsc_perimeter", blockers[-1] + " " + (se or "").strip()[-300:], services=",".join(used_restricted),
          perimeter=GUIDE_PERIMETER.get("perimeter", "") or (perimeter[0] if perimeter else ""),
          policy_id=GUIDE_PERIMETER.get("policy_id", ""), project_number=project_number)

# 12. The VPC Service Controls perimeter that holds the project (Access Context Manager; skipped silently without access).
if perimeter:
    title, restricted = perimeter
    used = [s for s in VPCSC_SERVICES if s in restricted]
    sets["VPCSC_RESTRICTED"] = ",".join(restricted)
    short = ", ".join(s.split(".")[0] for s in used) or "없음"
    plan = []
    if "storage.googleapis.com" in restricted and not prebuilt and not worker_pool:
        plan.append("공개 저장소를 그대로 받은 체크아웃(설치 명령이 만드는 것)이면 Cloud Build 가 Git 에서 소스를 직접 받아 "
                    "빌드하므로 Cloud Storage 업로드가 필요 없습니다")
    plan.append("배포가 끝나면 대시보드 호출이 경계에 막히는지 확인하고, 막히면 추가할 인그레스 규칙을 그대로 출력합니다")
    lines.append("AUTO|VPC 서비스 제어: 이 프로젝트는 서비스 경계 '%s' 안에 있습니다(이 배포가 쓰는 제한 서비스: %s). %s."
                 % (title, short, ", ".join(plan)))

elif PERIMETER_STATE["state"] == "no_org":
    lines.append("OK|VPC 서비스 제어: 조직에 속하지 않은 프로젝트라 서비스 경계에 들어갈 수 없습니다.")
elif PERIMETER_STATE["state"] == "none":
    lines.append("OK|VPC 서비스 제어: 이 프로젝트는 강제(enforced) 서비스 경계에 들어 있지 않습니다.")
elif not any(g for g in guides if '"vpcsc_perimeter"' in g):
    unverify("VPC 서비스 제어 경계 소속 여부를 확인하지 못했습니다 (%s). 이 실행 환경의 Cloud Storage 호출은 경계에 막히지 않았지만, "
             "경계 안이라면 빌드·런타임 서비스 계정의 호출이 막힐 수 있습니다(배포 끝에 다시 점검해 필요한 인그레스 규칙을 출력합니다)."
             % (PERIMETER_STATE["reason"] or "조회 권한 없음"),
             "gcloud access-context-manager perimeters list --policy=<ACCESS_POLICY_ID>   # roles/accesscontextmanager."
             "policyReader 필요. 또는 보안팀에 프로젝트 번호 %s 의 경계 소속 여부 문의" % (project_number or "<PROJECT_NUMBER>"))
if PERIMETER_STATE["dry_run"]:
    d_title, d_restricted, d_policy = PERIMETER_STATE["dry_run"]
    if "*" in d_restricted:
        d_restricted = sorted(set(d_restricted + VPCSC_SERVICES) - {"*"})
    d_used = [x for x in VPCSC_SERVICES if x in d_restricted]
    lines.append("WARN|VPC 서비스 제어(dry-run): 이 프로젝트는 dry-run 경계 '%s' 에 들어 있습니다. 지금은 아무것도 차단하지 않지만, "
                 "경계가 강제(enforce)로 전환되면 이 배포가 쓰는 서비스(%s) 호출이 막힙니다. 전환 전에 보안팀에 대시보드·빌드 서비스 계정의 "
                 "인그레스 규칙을 요청하세요. dry-run 위반 기록 확인: gcloud logging read "
                 "'log_id(\"cloudaudit.googleapis.com/policy\") AND protoPayload.metadata.dryRun=true' --project %s "
                 "--freshness=1d --limit=20"
                 % (d_title, ", ".join(x.split(".")[0] for x in d_used) or "없음", project))

for u in unverified:
    print("UNVERIFIED|" + u)
for line in lines:
    print("LINE|" + line)
for b in blockers:
    print("BLOCK|" + b)
for g in guides:
    print("GUIDE|" + g)
for k, v in sets.items():
    print("SET|%s=%s" % (k, re.sub(r"[^A-Za-z0-9_.:/,-]", "", v)))
PYORG
)" || rc=$?
  local tag kind body var line blockers=()
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    tag="${line%%|*}"; line="${line#*|}"
    case "$tag" in
      LINE)
        kind="${line%%|*}"; body="${line#*|}"
        case "$kind" in
          OK) info "[OK]   ${body}" ;;
          AUTO) info "[자동] ${body}"; guide_auto "조직 정책 자동 대응: ${body}" ;;
          WARN) warn "[주의] ${body}" ;;
          SKIP) warn "[건너뜀] ${body}" ;;
          *) info "${body}" ;;
        esac ;;
      UNVERIFIED)
        # Not a pass and not a warning of the install: a check that could not be decided, with how to verify it.
        printf '    [확인 불가] %s\n      확인 방법: %s\n' "${line%%|*}" "${line#*|}" >&2
        guide_unverified "${line%%|*}" "${line#*|}" ;;
      BLOCK) blockers+=("$line"); printf '    [중단] %s\n' "$line" >&2 ;;
      GUIDE) guide_block_json "$line" ;;
      SET)
        var="${line%%=*}"
        case "$var" in
          ORGPOL_DRS|ORGPOL_REQUIRE_INVOKER_IAM|ORGPOL_INGRESS|ORGPOL_BINAUTHZ|ORGPOL_VPC_EGRESS|ORGPOL_NO_DEFAULT_POOL|VPCSC_RESTRICTED|ORGPOL_LOCATIONS_RESTRICTED|ORGPOL_MULTI_ORG)
            printf -v "$var" '%s' "${line#*=}" ;;
        esac ;;
    esac
  done <<<"$out"
  [[ "$rc" == "0" ]] || warn "organization policy preflight did not finish (exit ${rc}); continuing with runtime fallbacks"
  if [[ ${#blockers[@]} -gt 0 ]]; then
    if [[ "${PREFLIGHT_STRICT:-true}" == "false" ]]; then
      warn "PREFLIGHT_STRICT=false: continuing despite ${#blockers[@]} blocking organization policy finding(s)"
    else
      preflight_stop "조직 정책 때문에 이 프로젝트에는 지금 배포할 수 없습니다 (${#blockers[@]}건). 대시보드 리소스는 아직 하나도 만들지 않았습니다.
   위 [중단] 항목을 조치한 뒤 같은 명령을 다시 실행하세요. 판단이 틀렸다고 확신하면 --skip-preflight-blockers 를 붙여 계속할 수 있습니다.
   (Organization policies block this deployment; no dashboard resources were created. Fix the [중단] items and re-run.)"
    fi
  fi
}

# Files that make up the container image (the Dockerfile copies requirements.txt, config.yaml and src/).
IMAGE_SOURCE_PATHS=(Dockerfile .dockerignore requirements.txt config.yaml src)

# git_build_source ROOT
# Prints "URL SHA" when ROOT is a clean checkout of a Git repository that anyone can read: Cloud Build can then fetch
# that exact commit itself and nothing is uploaded to Cloud Storage. Cloud Build's default pool runs outside VPC Service
# Controls perimeters, so a perimeter that restricts storage.googleapis.com refuses it the uploaded source archive, while
# a public repository stays reachable. The installer's checkout (a clone of the public repository) qualifies. Prints
# nothing otherwise and gives the reason on stderr. Credentials never leave this computer: user:token@ parts of the origin
# URL are dropped, ssh URLs become https, and the repository must answer an anonymous `git ls-remote` (no credential
# helpers, no ~/.gitconfig, no prompts) before its URL is used.
git_build_source() {
  local root="$1"
  if ! command -v git >/dev/null 2>&1; then
    echo "git is not installed" >&2
    return 0
  fi
  python3 - "$root" "${IMAGE_SOURCE_PATHS[@]}" <<'PYGIT' || true
import os
import re
import subprocess
import sys
import tempfile

root, inputs = os.path.realpath(sys.argv[1]), sys.argv[2:]


def skip(reason):
    print(reason, file=sys.stderr)
    sys.exit(0)


def git(*args, env=None):
    try:
        return subprocess.run(["git", *args], capture_output=True, text=True, timeout=25, stdin=subprocess.DEVNULL,
                              env=env)
    except (OSError, subprocess.SubprocessError):
        return None


top = git("-C", root, "rev-parse", "--show-toplevel")
if not top or top.returncode != 0 or os.path.realpath(top.stdout.strip()) != root:
    skip("not a Git checkout")
head = git("-C", root, "rev-parse", "HEAD")
sha = head.stdout.strip() if head and head.returncode == 0 else ""
if not re.fullmatch(r"[0-9a-f]{40}", sha):
    skip("no commit is checked out")
status = git("-C", root, "status", "--porcelain", "--", *inputs)
if not status or status.returncode != 0 or status.stdout.strip():
    skip("local changes in the image sources (Dockerfile, requirements.txt, config.yaml or src/)")
origin = git("-C", root, "remote", "get-url", "origin")
url = origin.stdout.strip() if origin and origin.returncode == 0 else ""
ssh = re.fullmatch(r"(?:ssh://)?[A-Za-z0-9._-]+@([A-Za-z0-9.-]+)[:/]([A-Za-z0-9._/-]+?)/?", url)
if ssh:
    url = "https://%s/%s" % (ssh.group(1), ssh.group(2))
https = re.fullmatch(r"https://(?:[^@/\s]+@)?([A-Za-z0-9.-]+(?::[0-9]+)?)(/[A-Za-z0-9._~/-]+?)/?", url)
if not https:
    skip("its origin remote is not an https or ssh Git URL")
url = "https://%s%s" % (https.group(1), https.group(2))
keep = ("PATH", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "ALL_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR", "GIT_SSL_CAINFO")
with tempfile.TemporaryDirectory() as home:
    env = {k: v for k, v in os.environ.items() if k.upper() in keep}
    env.update(HOME=home, XDG_CONFIG_HOME=home, GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="true",
               SSH_ASKPASS="true", LC_ALL="C")
    probe = git("-c", "credential.helper=", "ls-remote", "--exit-code", url, env=env)
if not probe or probe.returncode != 0:
    skip("its origin repository cannot be read anonymously")
# Cloud Build fetches the commit by its hash: it must be published (a branch or tag of the origin points at it, or a
# remote-tracking branch of origin contains it).
published = sha in probe.stdout.split()
if not published:
    tracked = git("-C", root, "for-each-ref", "--contains", sha, "--format=%(refname)", "refs/remotes/origin")
    published = bool(tracked and tracked.returncode == 0 and tracked.stdout.strip())
if not published:
    skip("the checked-out commit is not pushed to its origin repository")
print(url, sha)
PYGIT
}

# is_vpcsc_denial FILE: true when FILE (gcloud or Cloud Build output) holds a VPC Service Controls denial.
is_vpcsc_denial() {
  grep -Eiq 'vpcServiceControls|VPC Service Controls|SECURITY_POLICY_VIOLATED|SecurityPolicyViolated' "$1" 2>/dev/null
}

# vpcsc_ingress_yaml MEMBER PROJECT_NUMBER SERVICE...
# Prints the ingress rule (an entry of the perimeter's ingressPolicies) that admits MEMBER (serviceAccount:EMAIL) from any
# network origin to SERVICEs on the project's resources only: what a perimeter administrator adds in the console
# (Security > VPC Service Controls > perimeter > Edit > Ingress policy > Add rule) or with gcloud.
vpcsc_ingress_yaml() {
  local member="$1" number="$2" svc
  shift 2
  printf -- '- ingressFrom:\n    identities:\n    - %s\n    sources:\n    - accessLevel: "*"\n  ingressTo:\n    operations:\n' "$member"
  for svc in "$@"; do
    printf -- '    - serviceName: %s\n      methodSelectors:\n      - method: "*"\n' "$svc"
  done
  printf -- '    resources:\n    - projects/%s\n' "$number"
}

# vpcsc_print_rule MEMBER PROJECT_NUMBER SERVICE...: the rule of vpcsc_ingress_yaml, indented, on stderr.
vpcsc_print_rule() {
  local line
  while IFS= read -r line; do
    printf '        %s\n' "$line" >&2
  done < <(vpcsc_ingress_yaml "$@")
}

# Google APIs the dashboard itself calls (as its runtime service account) that a VPC Service Controls perimeter can
# restrict.
VPCSC_RUNTIME_SERVICES=(storage.googleapis.com bigquery.googleapis.com discoveryengine.googleapis.com
  aiplatform.googleapis.com logging.googleapis.com monitoring.googleapis.com cloudresourcemanager.googleapis.com
  iam.googleapis.com run.googleapis.com secretmanager.googleapis.com modelarmor.googleapis.com
  agentregistry.googleapis.com businessaicode.googleapis.com cloudscheduler.googleapis.com pubsub.googleapis.com
  iap.googleapis.com networkservices.googleapis.com networksecurity.googleapis.com cloudtrace.googleapis.com
  serviceusage.googleapis.com billingbudgets.googleapis.com)

# vpcsc_runtime_check PROJECT PROJECT_NUMBER RUNTIME_SA WAIT_SECONDS [SINCE_UTC] [BRIDGE_SA] [LIKELY_VPCSC]
# After a deployment: reads the VPC Service Controls denials (Policy Denied audit logs) that the dashboard's runtime
# service account caused since SINCE_UTC (or in the last 30 minutes). With denials it names the refused services and
# prints the one ingress rule that admits the dashboard; it never changes the perimeter (only its administrators can).
# A perimeter that refuses the dashboard one service refuses it every restricted service, while the first requests after
# a deployment touch only a few (Cloud Storage at start-up, BigQuery from maintenance): the rule lists every restricted
# service the dashboard calls (or the full VPCSC_RUNTIME_SERVICES list when ACM Policy Reader is unavailable so
# VPCSC_RESTRICTED is empty). Waits up to WAIT_SECONDS for audit entries to arrive (they take a minute or two). Never
# fails the caller.
vpcsc_runtime_check() {
  local project="$1" number="$2" sa="$3" wait="${4:-0}" since="${5:-}" bridge_sa="${6:-}" likely="${7:-0}"
  local waited=0 seen="" bridge_seen="" filter bridge_filter svc rc=0 all_runtime_csv=""
  local -a blocked=() bridge_svcs=()
  filter="log_id(\"cloudaudit.googleapis.com/policy\") AND protoPayload.authenticationInfo.principalEmail=\"${sa}\""
  [[ -n "$since" ]] && filter="${filter} AND timestamp>=\"${since}\""
  while :; do
    rc=0
    seen="$(gcloud logging read "$filter" --project "$project" --freshness=30m --limit=200 \
      --format='value(protoPayload.serviceName)' 2>/dev/null)" || rc=$?
    seen="$(printf '%s\n' "$seen" | sed '/^[[:space:]]*$/d' | sort -u | paste -sd' ' - || true)"
    if [[ -n "$seen" || $waited -ge $wait ]]; then
      break
    fi
    # ACP_VPCSC_POLL_SECONDS shortens the pause between polls (tests); the budget still counts 15 s per poll.
    sleep "${ACP_VPCSC_POLL_SECONDS:-15}"
    waited=$((waited + 15))
  done
  if [[ -n "$bridge_sa" ]]; then
    bridge_filter="log_id(\"cloudaudit.googleapis.com/policy\") AND protoPayload.authenticationInfo.principalEmail=\"${bridge_sa}\""
    [[ -n "$since" ]] && bridge_filter="${bridge_filter} AND timestamp>=\"${since}\""
    bridge_seen="$(gcloud logging read "$bridge_filter" --project "$project" --freshness=30m --limit=50 \
      --format='value(protoPayload.serviceName)' 2>/dev/null || true)"
    bridge_seen="$(printf '%s\n' "$bridge_seen" | sed '/^[[:space:]]*$/d' | sort -u | paste -sd' ' - || true)"
  fi
  if [[ -z "$seen" && -z "$bridge_seen" ]]; then
    if [[ "$wait" -gt 0 && "$rc" != "0" ]]; then
      warn "VPC Service Controls: could not read the audit logs of ${project}; if the dashboard shows no settings or data, look for denials of ${sa} in Logs Explorer: log_id(\"cloudaudit.googleapis.com/policy\")"
    elif [[ "$wait" -gt 0 ]]; then
      info "VPC Service Controls: no denial for the dashboard's service account ${sa}"
      if [[ "$likely" == "1" && -z "${VPCSC_RESTRICTED:-}" ]]; then
        all_runtime_csv="$(IFS=','; printf '%s' "${VPCSC_RUNTIME_SERVICES[*]}")"
        info "VPC Service Controls guidance (${project}, ACM perimeter list unreadable): if the dashboard later reports empty settings/data inside a perimeter, add an ingress rule admitting serviceAccount:${sa} for restricted services (${all_runtime_csv})${bridge_sa:+ and serviceAccount:${bridge_sa} for secretmanager.googleapis.com}."
      fi
    fi
    return 0
  fi
  if [[ -n "$seen" ]]; then
    read -r -a blocked <<<"$seen"
    if [[ -n "${VPCSC_RESTRICTED:-}" ]]; then
      for svc in "${VPCSC_RUNTIME_SERVICES[@]}"; do
        if [[ ",${VPCSC_RESTRICTED}," == *",${svc},"* && " ${seen} " != *" ${svc} "* ]]; then
          blocked+=("$svc")
        fi
      done
    else
      for svc in "${VPCSC_RUNTIME_SERVICES[@]}"; do
        if [[ " ${seen} " != *" ${svc} "* ]]; then
          blocked+=("$svc")
        fi
      done
    fi
    warn "VPC Service Controls blocks the dashboard's service account ${sa} (refused so far: ${seen// /, }). The dashboard cannot read its settings or data until the perimeter admits it. A perimeter administrator adds this ingress rule, which covers every restricted service the dashboard calls (console: Security > VPC Service Controls > perimeter > Edit > Ingress policy > Add rule); no redeployment is needed:"
    vpcsc_print_rule "serviceAccount:${sa}" "$number" "${blocked[@]}"
    warn "[한국어 안내] VPC 서비스 제어가 대시보드 런타임 계정(${sa})의 호출을 막고 있습니다(지금까지 막힌 서비스: ${seen// /, }). 경계 관리자가 위 인그레스 규칙 하나를 추가하면 재배포 없이 바로 동작합니다(콘솔: 보안 > VPC Service Controls > 경계 수정 > 인그레스 정책 > 규칙 추가). gcloud --set-ingress-policies 는 규칙 목록 전체를 바꾸므로 기존 규칙을 함께 넣어야 합니다."
  fi
  if [[ -n "$bridge_sa" ]] && { [[ -n "$bridge_seen" ]] || { [[ -n "$seen" ]] && [[ -z "${VPCSC_RESTRICTED:-}" || ",${VPCSC_RESTRICTED}," == *",secretmanager.googleapis.com,"* ]]; }; }; then
    if [[ -n "$bridge_seen" ]]; then
      read -r -a bridge_svcs <<<"$bridge_seen"
    fi
    [[ " ${bridge_svcs[*]-} " == *" secretmanager.googleapis.com "* ]] || bridge_svcs+=(secretmanager.googleapis.com)
    warn "VPC Service Controls sign-in bridge notice: if secretmanager.googleapis.com is restricted by the perimeter, also admit ${bridge_sa}${bridge_seen:+ (refused so far: ${bridge_seen// /, })}:"
    vpcsc_print_rule "serviceAccount:${bridge_sa}" "$number" "${bridge_svcs[@]}"
  fi
  return 0
}

# ensure_service_identities PROJECT PROJECT_NUMBER SERVICE [SERVICE ...]
# Triggers creation of Google-managed service agents (such as gcp-sa-cloudbuild and gcp-sa-iap) via the
# Service Usage REST API so freshly enabled APIs never fail with "Service account service-... does not exist"
# and never prompt interactively to install `gcloud beta`.
ensure_service_identities() {
  local project="$1" project_number="$2" token gcloud_bin sdk_root svc
  shift 2
  [[ "${DRY_RUN:-0}" == "1" || $# -eq 0 ]] && return 0
  token="$(gcloud auth print-access-token 2>/dev/null || true)"
  if [[ -n "$token" ]]; then
    if ACP_ACCESS_TOKEN="$token" python3 - "$project" "$project_number" "$@" <<'PYSID' 2>/dev/null
import os, sys, urllib.error, urllib.request

project, project_number, services = sys.argv[1], sys.argv[2], sys.argv[3:]
token = os.environ["ACP_ACCESS_TOKEN"]
auth_failed = False
for svc in services:
    url = "https://serviceusage.googleapis.com/v1beta1/projects/%s/services/%s:generateServiceIdentity" % (
        project_number, svc
    )
    req = urllib.request.Request(
        url,
        data=b"{}",
        method="POST",
        headers={
            "Authorization": "Bearer " + token,
            "X-Goog-User-Project": project,
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20):
            pass
    except urllib.error.HTTPError as err:
        if err.code == 401:
            auth_failed = True
            break
    except Exception:  # pylint: disable=broad-except
        pass
sys.exit(2 if auth_failed else 0)
PYSID
    then
      return 0
    fi
  fi
  # Fallback for mTLS / Context-Aware workstations when `gcloud beta` is already installed (never prompts).
  gcloud_bin="$(command -v gcloud 2>/dev/null || true)"
  sdk_root="${gcloud_bin%/bin/gcloud}"
  if [[ -n "$sdk_root" && -d "${sdk_root}/lib/surface/beta" ]]; then
    for svc in "$@"; do
      CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud beta services identity create \
        --service="$svc" --project="$project" --quiet >/dev/null 2>&1 || true
    done
  fi
}

# ---------------------------------------------------------------------------
# CMEK (gcp.restrictNonCmekServices): --kms-key auto|KEY [--dataset-kms-key KEY]
# ---------------------------------------------------------------------------
ACP_CMEK_RING="ai-control-plane"
ACP_CMEK_KEY_ID="ai-control-plane-cmek"
ACP_CMEK_ROLE="roles/cloudkms.cryptoKeyEncrypterDecrypter"
ACP_KMS_KEY_RE='^projects/[a-z][a-z0-9.:-]{4,99}/locations/[a-z0-9-]+/keyRings/[A-Za-z0-9_-]+/cryptoKeys/[A-Za-z0-9_-]+$'
REGION_KMS_KEY=""
DATASET_KMS_KEY_EFFECTIVE=""
CMEK_BUCKET_FLAGS=()
CMEK_AR_FLAGS=()
CMEK_RUN_FLAGS=()
CMEK_BQ_FLAGS=()

kms_key_project() { local k="${1#projects/}"; printf '%s' "${k%%/*}"; }
kms_key_location() { local k="${1#*/locations/}"; printf '%s' "${k%%/*}"; }

# validate_cmek_flags [ALLOW_DATASET_ONLY=0]
validate_cmek_flags() {
  local allow_ds_only="${1:-0}" lower_kms=""
  KMS_KEY="$(trim_ws "${KMS_KEY:-}")"
  DATASET_KMS_KEY="$(trim_ws "${DATASET_KMS_KEY:-}")"
  if [[ -n "$KMS_KEY" ]]; then
    lower_kms="$(printf '%s' "$KMS_KEY" | tr '[:upper:]' '[:lower:]')"
    if [[ "$lower_kms" == "auto" ]]; then
      KMS_KEY="auto"
    elif [[ ! "$KMS_KEY" =~ $ACP_KMS_KEY_RE ]]; then
      die "--kms-key must be 'auto' or projects/P/locations/L/keyRings/R/cryptoKeys/K"
    fi
  fi
  if [[ -n "$DATASET_KMS_KEY" && ! "$DATASET_KMS_KEY" =~ $ACP_KMS_KEY_RE ]]; then
    die "--dataset-kms-key must be projects/P/locations/L/keyRings/R/cryptoKeys/K"
  fi
  if [[ "$allow_ds_only" != "1" && -n "$DATASET_KMS_KEY" && -z "$KMS_KEY" ]]; then
    die "--dataset-kms-key needs --kms-key"
  fi
  return 0
}

# kms_key_for PROJECT LOCATION -> key resource name ("" when KMS_KEY is unset).
kms_key_for() {
  local proj="$1" loc
  loc="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"
  [[ -z "${KMS_KEY:-}" ]] && return 0
  if [[ "$KMS_KEY" == "auto" ]]; then
    printf 'projects/%s/locations/%s/keyRings/%s/cryptoKeys/%s' "$proj" "$loc" "$ACP_CMEK_RING" "$ACP_CMEK_KEY_ID"
  else
    printf '%s' "$KMS_KEY"
  fi
}

# cmek_vars PROJECT REGION DATASET_LOCATION
cmek_vars() {
  local proj="$1" reg="$2" dsloc="${3:-$2}"
  REGION_KMS_KEY="$(kms_key_for "$proj" "$reg")"
  DATASET_KMS_KEY_EFFECTIVE="${DATASET_KMS_KEY:-$(kms_key_for "$proj" "$dsloc")}"
  CMEK_BUCKET_FLAGS=()
  CMEK_AR_FLAGS=()
  CMEK_RUN_FLAGS=()
  CMEK_BQ_FLAGS=()
  if [[ -n "$REGION_KMS_KEY" ]]; then
    CMEK_BUCKET_FLAGS=(--default-encryption-key="$REGION_KMS_KEY")
    CMEK_AR_FLAGS=(--kms-key="$REGION_KMS_KEY")
    CMEK_RUN_FLAGS=(--key="$REGION_KMS_KEY")
  fi
  if [[ -n "$DATASET_KMS_KEY_EFFECTIVE" ]]; then
    CMEK_BQ_FLAGS=(--default_kms_key="$DATASET_KMS_KEY_EFFECTIVE")
  fi
  return 0
}

_acp_ensure_kms_key() {
  local key="$1" kproj loc ring kid next_rot
  kproj="$(kms_key_project "$key")"
  loc="$(kms_key_location "$key")"
  ring="${key#*/keyRings/}"; ring="${ring%%/*}"
  kid="${key##*/cryptoKeys/}"
  if ! gcloud kms keyrings describe "$ring" --location="$loc" --project="$kproj" >/dev/null 2>&1 </dev/null; then
    run gcloud kms keyrings create "$ring" --location="$loc" --project="$kproj" --quiet \
      || die "could not create Cloud KMS key ring ${ring} in ${loc} (project ${kproj}; needs roles/cloudkms.admin)"
  fi
  if ! gcloud kms keys describe "$kid" --keyring="$ring" --location="$loc" --project="$kproj" >/dev/null 2>&1 </dev/null; then
    next_rot="$(python3 -c 'import datetime;print((datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ"))')"
    run gcloud kms keys create "$kid" --keyring="$ring" --location="$loc" --project="$kproj" \
      --purpose=encryption --rotation-period=90d --next-rotation-time="$next_rot" --quiet \
      || die "could not create Cloud KMS key ${key}"
  fi
}

_acp_kms_key_has_member() {
  local key="$1" member="$2" kproj loc ring kid pol_json
  kproj="$(kms_key_project "$key")"
  loc="$(kms_key_location "$key")"
  ring="${key#*/keyRings/}"; ring="${ring%%/*}"
  kid="${key##*/cryptoKeys/}"
  pol_json="$(gcloud kms keys get-iam-policy "$kid" --keyring="$ring" --location="$loc" \
    --project="$kproj" --format=json </dev/null 2>/dev/null || true)"
  [[ "$pol_json" == *"{"* ]] || return 1
  python3 - "$pol_json" "$member" "$ACP_CMEK_ROLE" <<'PYKMS'
import json, sys
raw, want_m, want_r = sys.argv[1], sys.argv[2].lower(), sys.argv[3]
try:
    doc = json.loads(raw[raw.index("{"):])
except ValueError:
    sys.exit(1)
for b in doc.get("bindings") or []:
    if isinstance(b, dict) and b.get("role") == want_r and not b.get("condition"):
        if any(str(m).lower() == want_m for m in (b.get("members") or [])):
            sys.exit(0)
sys.exit(1)
PYKMS
}

# _acp_grant_cmek_key KEY MEMBER HUB_PROJECT [OPTIONAL=0]
# Central-KMS pre-grant safe: checks get-iam-policy first and warns (without dying) on PERMISSION_DENIED
# when the key lives in a separate KMS host project where a central KMS admin pre-grants service agents.
_acp_grant_cmek_key() {
  local key="$1" member="$2" hub="$3" optional="${4:-0}" kproj loc ring kid err attempt rc=0
  kproj="$(kms_key_project "$key")"
  loc="$(kms_key_location "$key")"
  ring="${key#*/keyRings/}"; ring="${ring%%/*}"
  kid="${key##*/cryptoKeys/}"
  if _acp_kms_key_has_member "$key" "$member"; then
    info "KMS key ${key} already grants ${ACP_CMEK_ROLE} to ${member}"
    return 0
  fi
  err="$(mktemp)"
  for attempt in 1 2 3 4; do
    if gcloud kms keys add-iam-policy-binding "$kid" --keyring="$ring" --location="$loc" \
        --project="$kproj" --member="$member" --role="$ACP_CMEK_ROLE" --condition=None --quiet >/dev/null 2>"$err" </dev/null; then
      rm -f "$err"
      return 0
    fi
    rc=$?
    if [[ $attempt -lt 4 ]] && { is_service_disabled_error "$err" \
        || { grep -Eiq 'does not exist|NOT_FOUND|ABORTED|CONFLICT|UNAVAILABLE|409|429|concurrent' "$err" \
             && ! grep -Eiq 'PERMISSION_DENIED|does not have permission|403' "$err"; }; }; then
      _retry_sleep_common 8
      continue
    fi
    break
  done
  local manual_cmd="gcloud kms keys add-iam-policy-binding ${kid} --keyring=${ring} --location=${loc} --project=${kproj} --member=\"${member}\" --role=\"${ACP_CMEK_ROLE}\""
  if [[ "$kproj" != "$hub" ]] && grep -Eiq 'PERMISSION_DENIED|does not have permission|403' "$err"; then
    rm -f "$err"
    warn "cannot grant ${ACP_CMEK_ROLE} on central KMS key ${key} to ${member} (no IAM admin permission on ${kproj}; continuing assuming a KMS administrator pre-granted it). If resource creation fails, run: ${manual_cmd}"
    return 0
  fi
  local detail
  detail="$(tail -n 2 "$err" 2>/dev/null | tr '\n' ' ')"
  rm -f "$err"
  if [[ "$optional" == "1" ]]; then
    warn "could not grant ${ACP_CMEK_ROLE} on ${key} to ${member}: ${detail}. Run manually: ${manual_cmd}"
    return 1
  fi
  die "could not grant ${ACP_CMEK_ROLE} on ${key} to ${member} (needs roles/cloudkms.admin on ${kproj}): ${detail}
  Run: ${manual_cmd}"
}

_acp_grant_bq_cmek() {  # _acp_grant_bq_cmek DATASET_PROJECT KEY HUB_PROJECT [OPTIONAL=0]
  local ds_proj="$1" key="$2" hub="$3" optional="${4:-0}" bq_sa="" pnum=""
  [[ -n "$key" ]] || return 0
  [[ "${DRY_RUN:-0}" == "1" ]] && { info "[dry-run] grant ${ACP_CMEK_ROLE} on ${key} to BigQuery encryption service account of ${ds_proj}"; return 0; }
  gcloud services enable bigquery.googleapis.com --project="$ds_proj" --quiet >/dev/null 2>&1 </dev/null || true
  bq_sa="$(bq --headless --project_id="$ds_proj" show --encryption_service_account 2>/dev/null \
    | grep -Eo '[a-z0-9.-]+@bigquery-encryption\.iam\.gserviceaccount\.com' | head -n 1 || true)"
  if [[ -z "$bq_sa" ]]; then
    pnum="$(gcloud projects describe "$ds_proj" --format='value(projectNumber)' 2>/dev/null | tail -n 1 | tr -d '[:space:]' || true)"
    [[ "$pnum" =~ ^[0-9]+$ ]] && bq_sa="bq-${pnum}@bigquery-encryption.iam.gserviceaccount.com"
  fi
  if [[ -z "$bq_sa" ]]; then
    warn "could not determine BigQuery encryption service account for ${ds_proj}; grant ${ACP_CMEK_ROLE} on ${key} manually if dataset creation fails"
    return 0
  fi
  _acp_grant_cmek_key "$key" "serviceAccount:${bq_sa}" "$hub" "$optional"
}

# ensure_cmek PROJECT REGION DATASET_LOCATION [DATASET_PROJECTS_CSV] [DATASET_ONLY=0]
# Idempotent; no-op when neither KMS_KEY nor DATASET_KMS_KEY is set.
# Skips enabling cloudkms.googleapis.com on PROJECT when all keys live in a central KMS host project.
ensure_cmek() {
  local project="$1" region="$2" dsloc="${3:-$2}" ds_csv="${4:-$1}" dataset_only="${5:-0}"
  cmek_vars "$project" "$region" "$dsloc"
  [[ -n "$REGION_KMS_KEY" || -n "$DATASET_KMS_KEY_EFFECTIVE" ]] || return 0
  log "CMEK: Cloud KMS key(s) and service agent grants (${REGION_KMS_KEY:-$DATASET_KMS_KEY_EFFECTIVE})"
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    if [[ "$dataset_only" == "1" ]]; then
      info "[dry-run] ensure Cloud KMS key ${DATASET_KMS_KEY_EFFECTIVE} and grant ${ACP_CMEK_ROLE} to BigQuery encryption service account(s) (${ds_csv})"
    else
      info "[dry-run] ensure Cloud KMS key ${REGION_KMS_KEY} (+ dataset key ${DATASET_KMS_KEY_EFFECTIVE}) and grant ${ACP_CMEK_ROLE} to GCS, Secret Manager, Artifact Registry, Cloud Run, Cloud Scheduler and BigQuery service agents"
      info "[dry-run] gcloud scheduler cmek-config update --location=${region} --kms-key-name=${REGION_KMS_KEY} --project=${project}"
    fi
    return 0
  fi
  local need_local_kms=0
  if [[ "${KMS_KEY:-}" == "auto" ]]; then
    need_local_kms=1
  else
    [[ "$dataset_only" != "1" && -n "$REGION_KMS_KEY" && "$(kms_key_project "$REGION_KMS_KEY")" == "$project" ]] && need_local_kms=1
    [[ -n "$DATASET_KMS_KEY_EFFECTIVE" && "$(kms_key_project "$DATASET_KMS_KEY_EFFECTIVE")" == "$project" ]] && need_local_kms=1
  fi
  if [[ "$need_local_kms" == "1" ]]; then
    run gcloud services enable cloudkms.googleapis.com --project="$project" --quiet >/dev/null 2>&1 || true
  else
    info "CMEK key is in a separate KMS host project; skipping cloudkms.googleapis.com enable on ${project}"
  fi
  if [[ "${KMS_KEY:-}" == "auto" ]]; then
    if [[ "$dataset_only" != "1" && -n "$REGION_KMS_KEY" ]]; then
      _acp_ensure_kms_key "$REGION_KMS_KEY"
    fi
    if [[ -z "${DATASET_KMS_KEY:-}" && -n "$DATASET_KMS_KEY_EFFECTIVE" ]]; then
      if [[ "$dataset_only" == "1" || "$DATASET_KMS_KEY_EFFECTIVE" != "$REGION_KMS_KEY" ]]; then
        _acp_ensure_kms_key "$DATASET_KMS_KEY_EFFECTIVE"
      fi
    fi
  fi
  local rloc dloc lower_reg lower_ds
  lower_reg="$(printf '%s' "$region" | tr '[:upper:]' '[:lower:]')"
  lower_ds="$(printf '%s' "$dsloc" | tr '[:upper:]' '[:lower:]')"
  if [[ "$dataset_only" != "1" && -n "$REGION_KMS_KEY" ]]; then
    rloc="$(kms_key_location "$REGION_KMS_KEY")"
    [[ "$rloc" == "$lower_reg" ]] \
      || warn "--kms-key is in ${rloc}, deployment region is ${region}: Cloud Storage, Artifact Registry, Secret Manager, Cloud Run and Cloud Scheduler need a key in ${region}"
  fi
  if [[ -n "$DATASET_KMS_KEY_EFFECTIVE" ]]; then
    dloc="$(kms_key_location "$DATASET_KMS_KEY_EFFECTIVE")"
    [[ "$dloc" == "$lower_ds" ]] \
      || die "BigQuery dataset KMS key is in ${dloc} but dataset location is ${dsloc}: pass --dataset-kms-key with a key in ${dsloc} (or --kms-key auto)"
  fi
  if [[ "$dataset_only" != "1" && -n "$REGION_KMS_KEY" ]]; then
    local num="${PROJECT_NUMBER:-}" gcs_sa="" member=""
    [[ "$num" =~ ^[0-9]+$ ]] || num="$(gcloud projects describe "$project" --format='value(projectNumber)' 2>/dev/null | tail -n 1 | tr -d '[:space:]' || true)"
    [[ "$num" =~ ^[0-9]+$ ]] || die "cannot read project number of ${project}"
    ensure_service_identities "$project" "$num" secretmanager.googleapis.com artifactregistry.googleapis.com run.googleapis.com
    gcs_sa="$(gcloud storage service-agent --project="$project" 2>/dev/null </dev/null \
      | grep -Eo '[a-z0-9.-]+@gs-project-accounts\.iam\.gserviceaccount\.com' | head -n 1 || true)"
    [[ -n "$gcs_sa" ]] || gcs_sa="service-${num}@gs-project-accounts.iam.gserviceaccount.com"
    for member in "serviceAccount:${gcs_sa}" \
                  "serviceAccount:service-${num}@gcp-sa-secretmanager.iam.gserviceaccount.com" \
                  "serviceAccount:service-${num}@gcp-sa-artifactregistry.iam.gserviceaccount.com" \
                  "serviceAccount:service-${num}@serverless-robot-prod.iam.gserviceaccount.com"; do
      _acp_grant_cmek_key "$REGION_KMS_KEY" "$member" "$project" 0
    done
    # Cloud Scheduler per-location CMEK config (required when gcp.restrictNonCmekServices lists cloudscheduler.googleapis.com).
    if gcloud services enable cloudscheduler.googleapis.com --project="$project" --quiet >/dev/null 2>&1 </dev/null; then
      local existing_sched_kms="" region_kms_by_num="${REGION_KMS_KEY/#projects\/${project}\//projects/${num}/}"
      existing_sched_kms="$(gcloud scheduler cmek-config describe --location="$region" --project="$project" \
        --format='value(kmsKeyName)' </dev/null 2>/dev/null | head -n 1 | tr -d '[:space:]' || true)"
      if [[ -n "$existing_sched_kms" && "$existing_sched_kms" != "$REGION_KMS_KEY" && "$existing_sched_kms" != "$region_kms_by_num" ]]; then
        warn "Cloud Scheduler in ${region} (project ${project}) already uses a different CMEK key (${existing_sched_kms}); skipping overwrite with ${REGION_KMS_KEY}. To replace it manually: gcloud scheduler cmek-config update --location=${region} --kms-key-name=${REGION_KMS_KEY} --project=${project}"
      elif [[ -n "$existing_sched_kms" ]]; then
        info "Cloud Scheduler CMEK config (${region}) already uses ${existing_sched_kms}"
      else
        ensure_service_identities "$project" "$num" cloudscheduler.googleapis.com
        _acp_grant_cmek_key "$REGION_KMS_KEY" "serviceAccount:service-${num}@gcp-sa-cloudscheduler.iam.gserviceaccount.com" "$project" 1 || true
        local sched_try sched_ok=0
        for sched_try in 1 2 3 4 5; do
          if gcloud scheduler cmek-config update --location="$region" --kms-key-name="$REGION_KMS_KEY" \
              --project="$project" --quiet >/dev/null 2>&1 </dev/null; then
            sched_ok=1
            break
          fi
          [[ $sched_try -lt 5 ]] && _retry_sleep_common "$((sched_try * 10))"
        done
        if [[ "$sched_ok" == "1" ]]; then
          info "Cloud Scheduler CMEK config (${region}) -> ${REGION_KMS_KEY}"
        else
          warn "could not set Cloud Scheduler CMEK config in ${region}; if cloudscheduler.googleapis.com requires CMEK run: gcloud scheduler cmek-config update --location=${region} --kms-key-name=${REGION_KMS_KEY} --project=${project}"
        fi
      fi
    else
      warn "cloudscheduler.googleapis.com could not be enabled; Scheduler CMEK config skipped"
    fi
  fi
  if [[ -n "$DATASET_KMS_KEY_EFFECTIVE" && -n "$ds_csv" ]]; then
    local -a ds_list=()
    local dsp="" opt_ds=0
    IFS=',' read -r -a ds_list <<<"$ds_csv"
    for dsp in ${ds_list[@]+"${ds_list[@]}"}; do
      dsp="$(trim_ws "$dsp")"
      [[ -n "$dsp" ]] || continue
      opt_ds=0
      [[ "$dsp" != "$project" ]] && opt_ds=1
      _acp_grant_bq_cmek "$dsp" "$DATASET_KMS_KEY_EFFECTIVE" "$project" "$opt_ds" || true
    done
  fi
  return 0
}

# ensure_secret_created SECRET_NAME PROJECT REGION
# Creates an empty Secret Manager secret if missing. Prefers regional user-managed replication in REGION so
# organizations enforcing constraints/gcp.resourceLocations (for example asia-northeast3 only) succeed. When
# REGION_KMS_KEY is set, uses a user-managed replication policy file with CMEK (never falls back to automatic).
ensure_secret_created() {
  local secret="$1" project="$2" region="$3"
  if gcloud secrets describe "$secret" --project "$project" >/dev/null 2>&1; then
    return 0
  fi
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    info "[dry-run] create secret ${secret} in ${region}${REGION_KMS_KEY:+ (CMEK ${REGION_KMS_KEY})}"
    return 0
  fi
  local sm_err sm_attempt repl_file=""
  local -a repl_args=()
  sm_err="$(mktemp)"
  if [[ -n "${REGION_KMS_KEY:-}" ]]; then
    repl_file="$(mktemp)"
    printf '{"userManaged":{"replicas":[{"location":"%s","customerManagedEncryption":{"kmsKeyName":"%s"}}]}}' \
      "$region" "$REGION_KMS_KEY" >"$repl_file"
    repl_args=(--replication-policy-file="$repl_file")
  else
    repl_args=(--replication-policy=user-managed --locations="$region")
  fi
  for sm_attempt in 1 2 3 4 5; do
    if gcloud secrets create "$secret" --project "$project" \
        "${repl_args[@]}" \
        --labels=app=ai-control-plane >/dev/null 2>"$sm_err"; then
      rm -f "$sm_err" ${repl_file:+"$repl_file"}
      return 0
    fi
    if [[ $sm_attempt -lt 3 ]] && is_service_disabled_error "$sm_err"; then
      _retry_sleep_common "$((sm_attempt * 10))"
      continue
    fi
    if [[ -n "${REGION_KMS_KEY:-}" && $sm_attempt -lt 5 ]] && is_kms_propagation_error "$sm_err"; then
      warn "Secret Manager KMS IAM grant still propagating for ${secret} (attempt ${sm_attempt}/5); retrying..."
      _retry_sleep_common "$((sm_attempt * 10))"
      continue
    fi
    break
  done
  rm -f ${repl_file:+"$repl_file"}
  # Where the organization restricts resource locations or CMEK is configured, never fall back to automatic replication.
  if [[ -n "${REGION_KMS_KEY:-}" || "${ORGPOL_LOCATIONS_RESTRICTED:-0}" == "1" ]] || grep -Eiq 'resourceLocations|violates constraint|restrictNonCmekServices' "$sm_err"; then
    cat "$sm_err" >&2
    rm -f "$sm_err"
    warn "could not create secret ${secret} in ${region}; not falling back to automatic replication because resource locations or CMEK are enforced [한국어] 시크릿 ${secret} 를 ${region} 에 만들지 못했습니다(위 오류). 리소스 위치 제한 또는 CMEK 가 설정되어 자동 복제(Google 이 위치 선택)로 대체하지 않았습니다. 확인: gcloud org-policies describe gcp.resourceLocations --project ${project} --effective"
    return 1
  fi
  if gcloud secrets create "$secret" --project "$project" \
      --replication-policy=automatic \
      --labels=app=ai-control-plane >/dev/null; then
    warn "secret ${secret} could not be created with replication in ${region} ($(tail -n 1 "$sm_err" | cut -c1-160)); created with automatic replication instead [한국어] 시크릿 ${secret} 를 ${region} 단일 리전 복제로 만들지 못해 자동 복제(Google 이 저장 위치 선택)로 만들었습니다. 데이터 위치 요구사항이 있다면 시크릿을 지우고(gcloud secrets delete ${secret} --project ${project}) 원인을 해결한 뒤 다시 실행하세요."
    rm -f "$sm_err"
    return 0
  fi
  rm -f "$sm_err"
  return 1
}

# _bind_project_role_retry PROJECT MEMBER ROLE
# Binds ROLE to MEMBER on PROJECT, retrying briefly only on transient IAM propagation or etag conflict errors
# (for example right after creating a custom role or service account on a brand-new project). Permanent refusals
# such as PERMISSION_DENIED return immediately without sleeping.
_bind_project_role_retry() {
  local project="$1" member="$2" role="$3" err_file attempt
  err_file="$(mktemp)"
  for attempt in 1 2 3 4; do
    if gcloud projects add-iam-policy-binding "$project" --member "$member" --role "$role" \
        --condition=None --quiet >/dev/null 2>"$err_file"; then
      rm -f "$err_file"
      return 0
    fi
    if [[ $attempt -lt 4 ]] && {
        is_service_disabled_error "$err_file" \
        || { grep -Eiq 'does not exist|NOT_FOUND|INVALID_ARGUMENT|ABORTED|UNAVAILABLE|CONFLICT|409|429|concurrent' "$err_file" \
             && ! grep -Eiq 'PERMISSION_DENIED|does not have permission' "$err_file"; }; }; then
      _retry_sleep_common 4
    else
      break
    fi
  done
  rm -f "$err_file"
  return 1
}

# Prints the location (for example US, EU, asia-northeast3) of an existing BigQuery dataset, or returns non-zero.
dataset_location_of() {
  local raw
  raw="$(bq --project_id "$1" show --format=prettyjson "${1}:${2}" 2>/dev/null || true)"
  [[ -n "$raw" ]] || return 1
  python3 - "$raw" <<'PYLOC'
import json, sys
raw = sys.argv[1]
try:
    loc = json.loads(raw[raw.index("{"):]).get("location") or ""
except Exception:
    sys.exit(1)
if not loc:
    sys.exit(1)
print(loc)
PYLOC
}

# Dataset-level BigQuery access (a dataset ACL entry) for one principal; project IAM is not touched.
# grant_dataset_role PROJECT DATASET ROLE PRINCIPAL, where ROLE is READER (Data Viewer) or WRITER (Data Editor),
# and PRINCIPAL is a bare email or an IAM member (serviceAccount:..., user:..., group:...).
# Returns non-zero when the dataset cannot be read or updated.
grant_dataset_role() {
  local file rc=0
  file="$(mktemp)"
  if ! bq --project_id "$1" show --format=prettyjson "${1}:${2}" >"$file" 2>/dev/null; then
    rm -f "$file"
    return 1
  fi
  python3 - "$file" "$3" "$4" <<'PYCODE' || rc=$?
import json, sys
path, role, principal = sys.argv[1], sys.argv[2], sys.argv[3].strip()
low = principal.lower()
if low.startswith("group:"):
    key, email = "groupByEmail", low.split(":", 1)[1]
elif low.startswith(("serviceaccount:", "user:")):
    key, email = "userByEmail", low.split(":", 1)[1]
else:
    key, email = "userByEmail", low
enough = {"READER": ("READER", "WRITER", "OWNER"), "WRITER": ("WRITER", "OWNER")}[role]
raw = open(path, encoding="utf-8", errors="replace").read()
dataset = json.loads(raw[raw.index("{"):])
access = dataset.setdefault("access", [])
if any((a.get(key) or "").lower() == email and a.get("role") in enough for a in access):
    sys.exit(3)  # already granted
access.append({"role": role, key: email})
json.dump(dataset, open(path, "w", encoding="utf-8"))
PYCODE
  if [[ $rc -eq 0 ]]; then
    bq --project_id "$1" update --source "$file" "${1}:${2}" >/dev/null 2>&1 || rc=1
  elif [[ $rc -eq 3 ]]; then
    rc=0
  fi
  rm -f "$file"
  return $rc
}

# grant_license_reader PROJECT SA_EMAIL ROLE_ID PERMISSIONS
# Best effort, for linked projects: creates (or updates) the read-only custom role ROLE_ID with PERMISSIONS in
# PROJECT and binds it to SA_EMAIL. The predefined roles/discoveryengine.viewer has neither
# discoveryengine.licenseConfigs.list nor discoveryengine.userStores.listUserLicenses, so without this role the
# Gemini Enterprise seats of PROJECT stay hidden. Never fails the caller: when the deploying account cannot do
# it, the warning carries the exact commands for an Owner of PROJECT. With DRY_RUN=1 it only prints the plan.
grant_license_reader() {
  local project="$1" sa="$2" role_id="$3" perms="$4" role create_cmd bind_cmd deleted_flag=""
  role="projects/${project}/roles/${role_id}"
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    info "[dry-run] custom role ${role} (${perms}) -> ${sa}"
    return 0
  fi
  create_cmd="gcloud iam roles create ${role_id} --project ${project} --title \"AI Control Plane License Reader\" --permissions ${perms} --stage GA"
  bind_cmd="gcloud projects add-iam-policy-binding ${project} --member serviceAccount:${sa} --role ${role} --condition=None"
  gcloud iam roles undelete "$role_id" --project "$project" --quiet >/dev/null 2>&1 || true
  if deleted_flag="$(gcloud iam roles describe "$role_id" --project "$project" --format='value(deleted)' 2>/dev/null)"; then
    if [[ "$(printf '%s' "$deleted_flag" | tr '[:upper:]' '[:lower:]')" == "true" ]]; then
      warn "custom role ${role} is in its 30-day deletion window in ${project}; Gemini Enterprise seats there stay hidden until Google purges the role ID or roles/discoveryengine.editor is granted"
      return 0
    fi
    gcloud iam roles update "$role_id" --project "$project" --permissions "$perms" --quiet >/dev/null 2>&1 || true
  elif ! gcloud iam roles create "$role_id" --project "$project" \
      --title "AI Control Plane License Reader" \
      --description "Read-only Gemini Enterprise license config and user seat reader" \
      --permissions "$perms" --stage GA --quiet >/dev/null 2>&1; then
    warn "could not create the license reader role ${role}, so Gemini Enterprise seats in ${project} stay hidden. As an Owner of ${project}, run: ${create_cmd} && ${bind_cmd}"
    return 0
  fi
  if _bind_project_role_retry "$project" "serviceAccount:${sa}" "$role"; then
    info "linked project ${project}: granted ${role} (Gemini Enterprise seats) to ${sa}"
  else
    warn "could not grant ${role} to ${sa}, so Gemini Enterprise seats in ${project} stay hidden. As an Owner of ${project}, run: ${bind_cmd}"
  fi
  return 0
}

# grant_ge_feature_manager PROJECT SA
# Creates (or updates) the least-privilege custom role CustomAiControlPlaneGeFeatureManager in PROJECT and binds it to
# SA: Gemini Enterprise > Feature management reads every app (engines.get/list, widgetConfigs.get) and AI developer
# tools settings (devToolsConfigs.get), and changes feature switches and model selection (engines.patch with
# updateMask=features,modelConfigs needs discoveryengine.engines.update). Nothing else in Discovery Engine.
# Best effort: prints the commands an Owner can run when the caller cannot create or bind the role. Honors DRY_RUN.
GE_FEATURE_MANAGER_ROLE_ID="CustomAiControlPlaneGeFeatureManager"
GE_FEATURE_MANAGER_PERMS="discoveryengine.engines.get,discoveryengine.engines.list,discoveryengine.engines.update,discoveryengine.widgetConfigs.get,discoveryengine.devToolsConfigs.get"
grant_ge_feature_manager() {
  local project="$1" sa="$2" role create_cmd bind_cmd deleted_flag=""
  role="projects/${project}/roles/${GE_FEATURE_MANAGER_ROLE_ID}"
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    info "[dry-run] custom role ${role} (${GE_FEATURE_MANAGER_PERMS}) -> ${sa}"
    return 0
  fi
  create_cmd="gcloud iam roles create ${GE_FEATURE_MANAGER_ROLE_ID} --project ${project} --title \"AI Control Plane GE Feature Manager\" --permissions ${GE_FEATURE_MANAGER_PERMS} --stage GA"
  bind_cmd="gcloud projects add-iam-policy-binding ${project} --member serviceAccount:${sa} --role ${role} --condition=None"
  gcloud iam roles undelete "$GE_FEATURE_MANAGER_ROLE_ID" --project "$project" --quiet >/dev/null 2>&1 || true
  if deleted_flag="$(gcloud iam roles describe "$GE_FEATURE_MANAGER_ROLE_ID" --project "$project" --format='value(deleted)' 2>/dev/null)"; then
    if [[ "$(printf '%s' "$deleted_flag" | tr '[:upper:]' '[:lower:]')" == "true" ]]; then
      warn "custom role ${role} is in its 30-day deletion window in ${project}; Gemini Enterprise features there stay read-only until Google purges the role ID"
      return 0
    fi
    gcloud iam roles update "$GE_FEATURE_MANAGER_ROLE_ID" --project "$project" --permissions "$GE_FEATURE_MANAGER_PERMS" \
      --quiet >/dev/null 2>&1 || true
  elif ! gcloud iam roles create "$GE_FEATURE_MANAGER_ROLE_ID" --project "$project" \
      --title "AI Control Plane GE Feature Manager" \
      --description "Read Gemini Enterprise apps and AI developer tools settings, and change app feature switches and model selection" \
      --permissions "$GE_FEATURE_MANAGER_PERMS" --stage GA --quiet >/dev/null 2>&1; then
    warn "could not create ${role}, so Gemini Enterprise features in ${project} are read-only in the dashboard. As an Owner of ${project}, run: ${create_cmd} && ${bind_cmd}"
    return 0
  fi
  if _bind_project_role_retry "$project" "serviceAccount:${sa}" "$role"; then
    info "granted ${role} (Gemini Enterprise feature management) to ${sa}"
  else
    warn "could not grant ${role} to ${sa}, so Gemini Enterprise features in ${project} are read-only in the dashboard. As an Owner of ${project}, run: ${bind_cmd}"
  fi
  return 0
}

# project_org_id PROJECT
# Prints the numeric id of PROJECT's organization, or nothing when the project has no organization. Returns 1 when
# the ancestry cannot be read.
project_org_id() {
  local out
  out="$(gcloud projects get-ancestors "$1" --format=json 2>/dev/null)" || return 1
  printf '%s' "$out" | python3 -c '
import json, sys
try:
    items = json.load(sys.stdin)
except ValueError:
    sys.exit(1)
for item in items if isinstance(items, list) else []:
    if isinstance(item, dict) and item.get("type") == "organization" and str(item.get("id") or "").isdigit():
        print(item["id"])
        break
'
}



# Log Router filter for the AI logs the dashboard reads (README 6.1 shows the same text).
# Cloud Logging binds OR more tightly than AND, so the audit-log clause sits in its own parentheses.
# Without them the Gemini Enterprise, Model Armor and Antigravity logs would also have to be audit logs,
# and none of them would be routed.
ai_log_filter() {
  cat <<'FILTER'
(
  (log_id("cloudaudit.googleapis.com/activity") OR log_id("cloudaudit.googleapis.com/data_access"))
  AND protoPayload.serviceName=("aiplatform.googleapis.com" OR "discoveryengine.googleapis.com" OR "modelarmor.googleapis.com" OR "businessaicode.googleapis.com" OR "notebooklm.googleapis.com" OR "geminidataanalytics.googleapis.com" OR "generativelanguage.googleapis.com")
)
OR log_id("discoveryengine.googleapis.com/gemini_enterprise_user_activity")
OR log_id("discoveryengine.googleapis.com/gen_ai_user_message")
OR log_id("modelarmor.googleapis.com/sanitize_operations")
OR log_id("businessaicode.googleapis.com/inference_response")
FILTER
}

# ai_log_filter_deduped PROJECT DATASET SINK
# Inspects enabled Cloud Logging sinks in PROJECT targeting the exact BigQuery destination
# bigquery.googleapis.com/projects/PROJECT/datasets/DATASET (excluding SINK itself).
# Prints two header lines followed by the effective filter:
#   Line 1: FULL | DEDUPED | SKIP
#   Line 2: comma-separated names of overlapping existing sinks (empty for FULL)
#   Line 3+: Log Router filter to apply (empty for SKIP)
ai_log_filter_deduped() {
  local project="$1" dataset="$2" sink="$3" dest sinks_json
  dest="bigquery.googleapis.com/projects/${project}/datasets/${dataset}"
  sinks_json="$(gcloud logging sinks list --project "$project" --format=json 2>/dev/null || true)"
  if [[ -z "$sinks_json" ]]; then
    printf 'FULL\n\n%s\n' "$(ai_log_filter)"
    return 0
  fi
  ACP_SINKS_JSON="$sinks_json" python3 - "$dest" "$sink" "$(ai_log_filter)" <<'PYSINK'
import json, os, re, sys, urllib.parse

dest_target = sys.argv[1].rstrip("/")
own_sink = sys.argv[2].rsplit("/", 1)[-1]
full_filter = sys.argv[3]

AUDIT_LOGS = (
    "cloudaudit.googleapis.com/activity",
    "cloudaudit.googleapis.com/data_access",
)
AUDIT_SERVICES = (
    "aiplatform.googleapis.com",
    "discoveryengine.googleapis.com",
    "modelarmor.googleapis.com",
    "businessaicode.googleapis.com",
    "notebooklm.googleapis.com",
    "geminidataanalytics.googleapis.com",
    "generativelanguage.googleapis.com",
)
NON_AUDIT_LOGS = (
    "discoveryengine.googleapis.com/gemini_enterprise_user_activity",
    "discoveryengine.googleapis.com/gen_ai_user_message",
    "modelarmor.googleapis.com/sanitize_operations",
    "businessaicode.googleapis.com/inference_response",
)

try:
    sinks = json.loads(os.environ.get("ACP_SINKS_JSON") or "[]")
except Exception:
    sinks = []

if not isinstance(sinks, list):
    sinks = []


def unwrap_parens(expr):
    expr = expr.strip()
    while expr.startswith("(") and expr.endswith(")"):
        depth, quote, wraps_all, i = 0, None, True, 0
        while i < len(expr):
            ch = expr[i]
            if quote:
                if ch == "\\":
                    i += 2
                    continue
                if ch == quote:
                    quote = None
            else:
                if ch in ('"', "'"):
                    quote = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0 and i < len(expr) - 1:
                        wraps_all = False
                        break
            i += 1
        if wraps_all and depth == 0:
            expr = expr[1:-1].strip()
        else:
            break
    return expr


def split_top_level(expr, op_name):
    expr = unwrap_parens(expr)
    parts, depth, quote, start, i, n = [], 0, None, 0, 0, len(expr)
    op_len = len(op_name)
    while i < n:
        ch = expr[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        else:
            if ch in ('"', "'"):
                quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            elif depth == 0 and (i == 0 or expr[i - 1].isspace() or expr[i - 1] in "()"):
                if expr[i:i + op_len] == op_name and (
                    i + op_len == n or expr[i + op_len].isspace() or expr[i + op_len] in "()"
                ):
                    parts.append(expr[start:i].strip())
                    i += op_len
                    start = i
                    continue
        i += 1
    parts.append(expr[start:].strip())
    return [p for p in parts if p]


def is_negated(text):
    t = unwrap_parens(text)
    return bool(re.match(r"^(?:NOT\b|-)", t, re.I))


def match_log_ids(factor, candidates):
    """Returns set of candidate log_ids positively matched by a pure log_id/logName disjunction factor, or None."""
    clauses = split_top_level(factor, "OR")
    found = set()
    for part in clauses:
        part = unwrap_parens(part)
        if is_negated(part):
            return None
        # Must be a simple log_id(...) or logName... match with no AND restriction
        if len(split_top_level(part, "AND")) > 1:
            return None
        if not re.match(r"^(?:log_id\s*\(|logName\s*[:=])", part):
            return None
        low = part.lower()
        for cid in candidates:
            enc = urllib.parse.quote(cid, safe="").lower()
            if cid.lower() in low or enc in low:
                found.add(cid)
    return found


def match_services(factor):
    """Returns set of AUDIT_SERVICES matched by a protoPayload.serviceName factor, or None if not a serviceName factor."""
    f = unwrap_parens(factor)
    if is_negated(f):
        return None
    if not re.match(r"^protoPayload\.serviceName\s*[:=]", f):
        return None
    low = f.lower()
    return {svc for svc in AUDIT_SERVICES if svc in low}


def is_excluded(excl_filters, log_id, service=None):
    enc = urllib.parse.quote(log_id, safe="").lower()
    lid_low = log_id.lower()
    for ef in excl_filters:
        t = ef.strip().lower()
        if not t:
            return True
        if lid_low in t or enc in t:
            return True
        if service and service.lower() in t:
            return True
    return False


covered_non_audit = set()
covered_audit = set()  # (audit_log_id, service)
covering_sinks = []

for s in sinks:
    if not isinstance(s, dict):
        continue
    if s.get("disabled") is True:
        continue
    name = str(s.get("name") or "").rsplit("/", 1)[-1]
    if not name or name == own_sink:
        continue
    dest = str(s.get("destination") or "").rstrip("/")
    if dest != dest_target:
        continue
    excl_filters = [
        str(e.get("filter") or "")
        for e in (s.get("exclusions") or [])
        if isinstance(e, dict) and not e.get("disabled")
    ]
    flt = str(s.get("filter") or "").strip()
    sink_cov_non_audit = set()
    sink_cov_audit = set()
    if not flt:
        for lid in NON_AUDIT_LOGS:
            if not is_excluded(excl_filters, lid):
                sink_cov_non_audit.add(lid)
        for aid in AUDIT_LOGS:
            for svc in AUDIT_SERVICES:
                if not is_excluded(excl_filters, aid, svc):
                    sink_cov_audit.add((aid, svc))
    else:
        for or_clause in split_top_level(flt, "OR"):
            and_factors = split_top_level(or_clause, "AND")
            if not and_factors:
                continue
            if len(and_factors) == 1:
                f0 = and_factors[0]
                matched_na = match_log_ids(f0, NON_AUDIT_LOGS)
                if matched_na:
                    for lid in matched_na:
                        if not is_excluded(excl_filters, lid):
                            sink_cov_non_audit.add(lid)
                matched_au = match_log_ids(f0, AUDIT_LOGS)
                if matched_au:
                    for aid in matched_au:
                        for svc in AUDIT_SERVICES:
                            if not is_excluded(excl_filters, aid, svc):
                                sink_cov_audit.add((aid, svc))
            elif len(and_factors) == 2:
                # Handle (audit log_ids) AND (protoPayload.serviceName=...)
                au0 = match_log_ids(and_factors[0], AUDIT_LOGS)
                sv1 = match_services(and_factors[1])
                au1 = match_log_ids(and_factors[1], AUDIT_LOGS)
                sv0 = match_services(and_factors[0])
                aids, svcs = (au0, sv1) if (au0 and sv1 is not None) else ((au1, sv0) if (au1 and sv0 is not None) else (None, None))
                if aids and svcs:
                    for aid in aids:
                        for svc in svcs:
                            if not is_excluded(excl_filters, aid, svc):
                                sink_cov_audit.add((aid, svc))
    if sink_cov_non_audit or sink_cov_audit:
        covered_non_audit |= sink_cov_non_audit
        covered_audit |= sink_cov_audit
        covering_sinks.append(name)

if not covered_non_audit and not covered_audit:
    print("FULL")
    print("")
    print(full_filter)
    sys.exit(0)

rem_non_audit = [lid for lid in NON_AUDIT_LOGS if lid not in covered_non_audit]
rem_act = [svc for svc in AUDIT_SERVICES if ("cloudaudit.googleapis.com/activity", svc) not in covered_audit]
rem_da = [svc for svc in AUDIT_SERVICES if ("cloudaudit.googleapis.com/data_access", svc) not in covered_audit]

clauses = []


def svc_expr(svcs):
    if len(svcs) == 1:
        return 'protoPayload.serviceName="%s"' % svcs[0]
    return "protoPayload.serviceName=(%s)" % " OR ".join('"%s"' % s for s in svcs)


if rem_act and rem_da and rem_act == rem_da:
    clauses.append(
        '(\n'
        '  (log_id("cloudaudit.googleapis.com/activity") OR log_id("cloudaudit.googleapis.com/data_access"))\n'
        '  AND %s\n'
        ')' % svc_expr(rem_act)
    )
else:
    if rem_act:
        clauses.append('(log_id("cloudaudit.googleapis.com/activity") AND %s)' % svc_expr(rem_act))
    if rem_da:
        clauses.append('(log_id("cloudaudit.googleapis.com/data_access") AND %s)' % svc_expr(rem_da))

for lid in rem_non_audit:
    clauses.append('log_id("%s")' % lid)

names_csv = ",".join(dict.fromkeys(covering_sinks))
if not clauses:
    print("SKIP")
    print(names_csv)
else:
    print("DEDUPED")
    print(names_csv)
    print("\nOR ".join(clauses))
PYSINK
}

# ensure_ai_log_sink PROJECT DATASET LOCATION SINK
# Creates the dataset (in LOCATION, only when missing) and the Log Router sink with partitioned tables, or
# updates an existing sink to the current filter and destination. Before creating or updating SINK, inspects
# existing enabled sinks in PROJECT targeting the same BigQuery dataset and excludes already-covered log IDs
# (or skips SINK entirely if all required logs are already covered) to prevent duplicate ingestion.
# The sink's writer identity gets BigQuery Data Editor on this dataset only; the writer is often the project's
# shared Logging service agent, so nothing is granted at project level.
ensure_ai_log_sink() {
  local project="$1" dataset="$2" location="$3" sink="$4" dest filter writer
  local resolved status covering
  if bq --project_id "$project" show --dataset "${project}:${dataset}" >/dev/null 2>&1; then
    info "dataset ${project}:${dataset} exists"
  else
    # The dataset is created in LOCATION only. It is never moved to another location behind the administrator's back
    # (an earlier fallback to the US multi-region could put audit logs outside the chosen region): a failure stops
    # with its cause and the flag that picks another location.
    local mk_err mk_try mk_ok=0
    local -a bq_kms_args=()
    [[ -n "${DATASET_KMS_KEY_EFFECTIVE:-}" ]] && bq_kms_args=(--default_kms_key="$DATASET_KMS_KEY_EFFECTIVE")
    mk_err="$(mktemp)"
    if [[ "${DRY_RUN:-0}" == "1" ]]; then
      run bq --project_id "$project" --location "$location" mk --dataset ${bq_kms_args[@]+"${bq_kms_args[@]}"} \
        --description "AI audit logs routed for AI Control Plane" "${project}:${dataset}"
      mk_ok=1
    else
      for mk_try in 1 2 3 4 5; do
        if bq --project_id "$project" --location "$location" mk --dataset ${bq_kms_args[@]+"${bq_kms_args[@]}"} \
            --description "AI audit logs routed for AI Control Plane" "${project}:${dataset}" 2>"$mk_err"; then
          mk_ok=1
          break
        fi
        if [[ -n "${DATASET_KMS_KEY_EFFECTIVE:-}" && $mk_try -lt 5 ]] && is_kms_propagation_error "$mk_err"; then
          warn "BigQuery KMS IAM grant still propagating for ${project}:${dataset} (attempt ${mk_try}/5); retrying..."
          _retry_sleep_common "$((mk_try * 10))"
          continue
        fi
        if grep -qi "already exists" "$mk_err"; then
          info "dataset ${project}:${dataset} already exists (reusing)"
          mk_ok=1
        fi
        break
      done
    fi
    if [[ "$mk_ok" != "1" ]]; then
      cat "$mk_err" >&2
      rm -f "$mk_err"
      die "could not create the BigQuery dataset ${project}:${dataset} in ${location} (see the error above). Nothing was created in another location. If ${location} is not a BigQuery location or an organization policy refuses it, re-run with --dataset-location <allowed BigQuery location>.
  [한국어 안내] BigQuery 데이터세트 ${project}:${dataset} 를 ${location} 에 만들지 못했습니다(위 오류 참고). 다른 위치(US 등)에 대신 만들지 않았습니다. ${location} 이(가) BigQuery 위치가 아니거나 조직 정책(gcp.resourceLocations)이 막는다면 --dataset-location <허용된 BigQuery 위치> 를 붙여 다시 실행하세요.
   확인: bq --project_id ${project} --location ${location} mk --dataset ${project}:${dataset}_probe (만든 뒤 bq rm -d 로 삭제) / gcloud org-policies describe gcp.resourceLocations --project ${project} --effective"
    fi
    rm -f "$mk_err"
  fi
  dest="bigquery.googleapis.com/projects/${project}/datasets/${dataset}"
  resolved="$(ai_log_filter_deduped "$project" "$dataset" "$sink")"
  status="$(printf '%s\n' "$resolved" | sed -n '1p')"
  covering="$(printf '%s\n' "$resolved" | sed -n '2p')"
  filter="$(printf '%s\n' "$resolved" | tail -n +3)"
  if [[ "$status" == "SKIP" || -z "$filter" ]]; then
    info "sink ${sink} skipped: existing sink(s) (${covering}) already route all required AI logs to ${project}:${dataset}"
    if gcloud logging sinks describe "$sink" --project "$project" >/dev/null 2>&1; then
      run gcloud logging sinks delete "$sink" --project "$project" --quiet
      info "removed duplicate sink ${sink} (already covered by ${covering})"
    fi
    return 0
  fi
  if [[ "$status" == "DEDUPED" ]]; then
    info "sink ${sink}: existing sink(s) (${covering}) already route overlapping logs to ${project}:${dataset}; routing only uncovered logs"
  fi
  if gcloud logging sinks describe "$sink" --project "$project" >/dev/null 2>&1; then
    run gcloud logging sinks update "$sink" "$dest" --log-filter "$filter" --project "$project" --quiet
  else
    run gcloud logging sinks create "$sink" "$dest" --use-partitioned-tables --log-filter "$filter" \
      --project "$project" --quiet
  fi
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    info "[dry-run] grant the sink writer BigQuery Data Editor on ${project}:${dataset}"
    return 0
  fi
  writer="$(gcloud logging sinks describe "$sink" --project "$project" --format='value(writerIdentity)')"
  retry grant_dataset_role "$project" "$dataset" WRITER "$writer" \
    || die "could not grant the sink writer BigQuery Data Editor on ${project}:${dataset}"
  info "sink ${sink} -> ${project}:${dataset} (writer ${writer}: BigQuery Data Editor on this dataset only)"
}




# prepare_linked_project_telemetry PROJECT DATASET LOCATION SINK CREATE_SINK ENABLE_AUDIT ENABLE_GE LOG_PROMPTS [FALLBACK_LOCATION]
# Best-effort, non-fatal telemetry setup for secondary projects passed via --link-projects / SCAN_PROJECTS.
# Never aborts the hub deployment when the caller only has read/IAM privileges on the linked project.
prepare_linked_project_telemetry() {
  local project="$1" dataset="$2" location="$3" sink="$4"
  local create_sink="${5:-true}" enable_audit="${6:-true}" enable_ge="${7:-true}" log_prompts="${8:-true}" fallback_loc="${9:-}"
  local dest filter writer ge_locs sink_ok=0 resolved status covering
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    info "[dry-run] linked project ${project}: best-effort APIs, ${project}:${dataset} (${location}) sink, Data Access logs & GE observability"
    return 0
  fi
  gcloud services enable logging.googleapis.com bigquery.googleapis.com monitoring.googleapis.com \
    aiplatform.googleapis.com discoveryengine.googleapis.com modelarmor.googleapis.com \
    --project "$project" --quiet >/dev/null 2>&1 || true
  if [[ "$create_sink" == "true" ]]; then
    if ! bq --project_id "$project" show --dataset "${project}:${dataset}" >/dev/null 2>&1; then
      # Created in the hub's dataset location, or in the configured one: never in a location nobody chose (an earlier
      # fallback to the US multi-region could put a linked project's audit logs outside the chosen region).
      local -a lp_kms_args=() lp_fb_kms_args=()
      if [[ -n "${DATASET_KMS_KEY_EFFECTIVE:-}" ]]; then
        [[ "$(kms_key_location "$DATASET_KMS_KEY_EFFECTIVE")" == "$(printf '%s' "$location" | tr '[:upper:]' '[:lower:]')" ]] \
          && lp_kms_args=(--default_kms_key="$DATASET_KMS_KEY_EFFECTIVE")
        [[ -n "$fallback_loc" && "$(kms_key_location "$DATASET_KMS_KEY_EFFECTIVE")" == "$(printf '%s' "$fallback_loc" | tr '[:upper:]' '[:lower:]')" ]] \
          && lp_fb_kms_args=(--default_kms_key="$DATASET_KMS_KEY_EFFECTIVE")
      fi
      bq --project_id "$project" --location "$location" mk --dataset ${lp_kms_args[@]+"${lp_kms_args[@]}"} \
        --description "AI audit logs routed for AI Control Plane" "${project}:${dataset}" >/dev/null 2>&1 \
        || { [[ -n "$fallback_loc" && "$fallback_loc" != "$location" ]] \
             && bq --project_id "$project" --location "$fallback_loc" mk --dataset ${lp_fb_kms_args[@]+"${lp_fb_kms_args[@]}"} \
               --description "AI audit logs routed for AI Control Plane" "${project}:${dataset}" >/dev/null 2>&1; } \
        || warn "linked project ${project}: could not create the audit dataset ${project}:${dataset} in ${location}${fallback_loc:+ or ${fallback_loc}}; its audit logs are not routed [한국어] 연결 프로젝트 ${project}: 감사 로그 데이터세트 ${project}:${dataset} 를 ${location} 에 만들지 못해 이 프로젝트의 감사 로그 라우팅을 건너뜁니다. [담당: 연결 프로젝트 소유자] 권한(roles/bigquery.admin) 또는 조직 정책(gcp.resourceLocations)을 확인하세요: bq --project_id ${project} --location ${location} mk --dataset ${project}:${dataset}"
    fi
    if bq --project_id "$project" show --dataset "${project}:${dataset}" >/dev/null 2>&1; then
      dest="bigquery.googleapis.com/projects/${project}/datasets/${dataset}"
      resolved="$(ai_log_filter_deduped "$project" "$dataset" "$sink")"
      status="$(printf '%s\n' "$resolved" | sed -n '1p')"
      covering="$(printf '%s\n' "$resolved" | sed -n '2p')"
      filter="$(printf '%s\n' "$resolved" | tail -n +3)"
      if [[ "$status" == "SKIP" || -z "$filter" ]]; then
        info "linked project ${project}: existing sink(s) (${covering}) already route all required AI logs to ${project}:${dataset}; skipping ${sink}"
        if gcloud logging sinks describe "$sink" --project "$project" >/dev/null 2>&1; then
          gcloud logging sinks delete "$sink" --project "$project" --quiet >/dev/null 2>&1 || true
        fi
      else
        if [[ "$status" == "DEDUPED" ]]; then
          info "linked project ${project}: existing sink(s) (${covering}) already cover overlapping logs; routing only uncovered logs via ${sink}"
        fi
        if gcloud logging sinks describe "$sink" --project "$project" >/dev/null 2>&1; then
          gcloud logging sinks update "$sink" "$dest" --log-filter "$filter" --project "$project" --quiet >/dev/null 2>&1 && sink_ok=1 || true
        else
          gcloud logging sinks create "$sink" "$dest" --use-partitioned-tables --log-filter "$filter" \
            --project "$project" --quiet >/dev/null 2>&1 && sink_ok=1 || true
        fi
        if [[ "$sink_ok" == "1" ]]; then
          writer="$(gcloud logging sinks describe "$sink" --project "$project" --format='value(writerIdentity)' 2>/dev/null || true)"
          if [[ -n "$writer" ]] && grant_dataset_role "$project" "$dataset" WRITER "$writer" >/dev/null 2>&1; then
            info "linked project ${project}: log sink ${sink} -> ${project}:${dataset} ready"
          else
            warn "linked project ${project}: the log sink ${sink} exists but its writer (${writer:-unknown}) could not be granted BigQuery Data Editor on ${project}:${dataset}; no log reaches the dataset until it is [한국어] 연결 프로젝트 ${project}: 로그 싱크 ${sink} 는 만들었지만 싱크 작성자(${writer:-알 수 없음})에게 데이터세트 쓰기 권한을 주지 못했습니다. 권한을 줄 때까지 로그가 쌓이지 않습니다. [담당: 연결 프로젝트 소유자] BigQuery 콘솔에서 ${project}:${dataset} 공유 설정에 위 작성자를 'BigQuery 데이터 편집자'로 추가하세요(확인: bq show --format=prettyjson ${project}:${dataset})."
          fi
        else
          warn "linked project ${project}: could not create or update the log sink ${sink}; its audit logs are not routed [한국어] 연결 프로젝트 ${project}: 로그 싱크 ${sink} 를 만들지 못해 감사 로그 라우팅을 건너뜁니다. [담당: 연결 프로젝트 소유자] 설치 계정에 roles/logging.configWriter 를 부여한 뒤 다시 실행하세요(확인: gcloud logging sinks list --project ${project})."
        fi
      fi
    fi
  fi
  if [[ "$enable_audit" == "true" ]]; then
    enable_data_access_logs "$project" || true
  fi
  if [[ "$enable_ge" == "true" ]]; then
    ge_locs="$(ge_locations "$project")"
    if [[ -n "$ge_locs" ]]; then
      ensure_ge_observability "$project" "$ge_locs" "$log_prompts" || true
    fi
  fi
  return 0
}

# enable_data_access_logs PROJECT
# Enables ADMIN_READ, DATA_READ and DATA_WRITE Cloud Audit Logs across all IAM-configurable AI services
# (Gemini Platform, Discovery Engine [Gemini Enterprise & Gemini Notebook], Model Armor, Antigravity, and Gemini
# Data Analytics). Retries on concurrent IAM etag conflicts and automatically skips any service identifier
# rejected with INVALID_ARGUMENT in restricted environments.
enable_data_access_logs() {
  local project="$1" file err_file changed attempt skip_csv="" bad_svc
  for attempt in 1 2 3 5; do
    file="$(mktemp)"
    err_file="$(mktemp)"
    if ! gcloud projects get-iam-policy "$project" --format=json >"$file" 2>/dev/null; then
      rm -f "$file" "$err_file"
      warn "cannot read IAM policy of ${project} to update Data Access audit logs; continuing"
      return 0
    fi
    changed="$(python3 - "$file" "$skip_csv" <<'PYAUDIT'
import json, sys
path = sys.argv[1]
skip = {s.strip() for s in sys.argv[2].split(",") if s.strip()}
policy = json.load(open(path))
configs = policy.setdefault("auditConfigs", [])
changed = False
services = (
    "aiplatform.googleapis.com",
    "discoveryengine.googleapis.com",
    "modelarmor.googleapis.com",
    "businessaicode.googleapis.com",
    "geminidataanalytics.googleapis.com",
)
for service in services:
    if service in skip:
        continue
    entry = next((c for c in configs if c.get("service") == service), None)
    if entry is None:
        entry = {"service": service, "auditLogConfigs": []}
        configs.append(entry)
    present = {c.get("logType") for c in entry.setdefault("auditLogConfigs", [])}
    for log_type in ("ADMIN_READ", "DATA_READ", "DATA_WRITE"):
        if log_type not in present:
            entry["auditLogConfigs"].append({"logType": log_type})
            changed = True
json.dump(policy, open(path, "w"))
print("yes" if changed else "no")
PYAUDIT
)"
    if [[ "$changed" != "yes" ]]; then
      rm -f "$file" "$err_file"
      info "Data Access audit logs already enabled across all AI services"
      return 0
    fi
    if [[ "${DRY_RUN:-0}" == "1" ]]; then
      rm -f "$file" "$err_file"
      info "[dry-run] Data Access audit logs would be enabled across all AI services"
      return 0
    fi
    if gcloud projects set-iam-policy "$project" "$file" --quiet >/dev/null 2>"$err_file"; then
      rm -f "$file" "$err_file"
      info "Data Access audit logs enabled across all AI services (Gemini Platform, Gemini Enterprise, Gemini Notebook, Model Armor, Antigravity, Gemini Data Analytics${skip_csv:+; not supported in this project, skipped: ${skip_csv}})"
      return 0
    fi
    bad_svc="$(python3 - "$err_file" <<'PYERR' || true
import re, sys
txt = open(sys.argv[1], errors="replace").read()
m = re.search(r"Service\s+([a-z0-9.-]+\.googleapis\.com)\s+does not", txt)
if m:
    print(m.group(1))
PYERR
)"
    rm -f "$file" "$err_file"
    if [[ -n "$bad_svc" && ",${skip_csv}," != *",${bad_svc},"* ]]; then
      skip_csv="${skip_csv:+${skip_csv},}${bad_svc}"
      continue
    fi
    sleep 3
  done
  warn "could not update Data Access audit log configuration on ${project} after retries; continuing"
}

# Locations where Gemini Enterprise apps and license configurations can live.
GE_LOCATIONS_ALL="global,us,eu"

# _ge_apps MODE PROJECT LOCATIONS LOG_PROMPTS
# Reads the Gemini Enterprise apps (engines with appType APP_TYPE_INTRANET) in the comma-separated
# LOCATIONS through the Discovery Engine API. Never fails the caller.
#   enable  turns on observability (usage logs) for every app and reports each one
#   detect  prints only the locations that have an app or a license configuration, e.g. "global,us"
_ge_apps() {
  local token
  token="$(gcloud auth print-access-token 2>/dev/null)" || token=""
  if [[ -z "$token" ]]; then
    [[ "$1" == "detect" ]] \
      || warn "no access token: turn on observability in the console (Gemini Enterprise > app > Configurations > Observability)"
    return 0
  fi
  ACP_ACCESS_TOKEN="$token" python3 - "$@" "${DRY_RUN:-0}" <<'PY' || true
import json, os, sys, urllib.error, urllib.request

mode, project, locations = sys.argv[1], sys.argv[2], sys.argv[3]
prompts, dry = sys.argv[4] == "true", sys.argv[5] == "1"
token = os.environ["ACP_ACCESS_TOKEN"]
MANUAL = "Gemini Enterprise > app > Configurations > Observability > 'Enable instrumentation of OpenTelemetry traces and logs'"


def host(location):
    return ("https://discoveryengine.googleapis.com" if location == "global"
            else "https://%s-discoveryengine.googleapis.com" % location)


def call(method, url, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": "Bearer " + token, "X-Goog-User-Project": project, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.load(resp)


def reason(err):
    try:
        detail = json.load(err).get("error", {})
        return "%s %s" % (detail.get("status") or err.code, (detail.get("message") or "")[:160])
    except Exception:  # pylint: disable=broad-except
        return "HTTP %s" % err.code


def warn(text):
    if mode == "enable":
        print("    warning: " + text, file=sys.stderr)


apps, found = 0, []
for location in [l.strip() for l in locations.split(",") if l.strip()]:
    base = "%s/v1alpha/projects/%s/locations/%s" % (host(location), project, location)
    engines, page = [], ""
    try:
        while True:
            data = call("GET", base + "/collections/default_collection/engines?pageSize=100"
                        + ("&pageToken=" + page if page else ""))
            engines += data.get("engines", [])
            page = data.get("nextPageToken") or ""
            if not page:
                break
    except urllib.error.HTTPError as err:
        msg = reason(err)
        if err.code == 401:
            warn("cannot list Gemini Enterprise apps in %s (%s — workstation may require mTLS / Context-Aware Access; run from Cloud Shell or configure in console)" % (location, msg))
        elif dry and err.code == 403 and "has not been used in project" in msg:
            if mode == "enable":
                print("    [dry-run] Discovery Engine API is not enabled yet in %s (apps will be configured after step 1 enables APIs)" % project)
        else:
            warn("cannot list Gemini Enterprise apps in %s (%s)" % (location, msg))
        continue
    except (urllib.error.URLError, TimeoutError, OSError) as err:
        warn("cannot reach Discovery Engine in %s (%s)" % (location, err))
        continue
    engines = [e for e in engines if e.get("appType") == "APP_TYPE_INTRANET"]  # not search or chat apps
    if mode == "detect":
        if engines:
            found.append(location)
            continue
        try:  # seats can be distributed to a location before its first app exists
            if call("GET", base + "/licenseConfigs").get("licenseConfigs"):
                found.append(location)
        except (urllib.error.URLError, TimeoutError, OSError):
            pass
        continue
    for engine in engines:
        apps += 1
        label = "%s (%s)" % (engine.get("displayName") or engine["name"].rsplit("/", 1)[-1], location)
        current = engine.get("observabilityConfig") or {}
        want = {"observabilityEnabled": True,
                "sensitiveLoggingEnabled": bool(current.get("sensitiveLoggingEnabled")) or prompts}
        if current.get("observabilityEnabled") and bool(current.get("sensitiveLoggingEnabled")) == want["sensitiveLoggingEnabled"]:
            print("    Gemini Enterprise app %s: observability already on%s"
                  % (label, ", prompts logged" if want["sensitiveLoggingEnabled"] else ""))
            continue
        if dry:
            print("    [dry-run] Gemini Enterprise app %s: turn on observability%s"
                  % (label, " and prompt logging" if want["sensitiveLoggingEnabled"] else ""), file=sys.stderr)
            continue
        try:
            call("PATCH", "%s/v1alpha/%s?updateMask=observabilityConfig" % (host(location), engine["name"]),
                 {"observabilityConfig": want})
            print("    Gemini Enterprise app %s: observability turned on%s"
                  % (label, ", prompts logged" if want["sensitiveLoggingEnabled"] else ""))
        except urllib.error.HTTPError as err:
            warn("Gemini Enterprise app %s: could not turn on observability (%s). Needs the Gemini Enterprise "
                 "Admin role, or do it in the console: %s" % (label, reason(err), MANUAL))
if mode == "detect":
    print(",".join(found))
elif apps == 0:
    print("    no Gemini Enterprise app found in %s" % locations)
PY
}

# ensure_ge_observability PROJECT LOCATIONS [LOG_PROMPTS]
# Turns on observability (usage logs) and prompt/user logging (sensitiveLoggingEnabled, default true;
# without it Gemini Enterprise elides userIamPrincipal and text as "<elided>") for every Gemini Enterprise
# app in the comma-separated LOCATIONS. Never fails the caller: problems are reported as warnings.
ensure_ge_observability() { _ge_apps enable "$1" "$2" "${3:-true}"; }

# ge_locations PROJECT
# Prints the locations (of GE_LOCATIONS_ALL) that have a Gemini Enterprise app or license configuration,
# comma separated; prints nothing when there are none or they cannot be read.
ge_locations() { _ge_apps detect "$1" "$GE_LOCATIONS_ALL" false 2>/dev/null; }


# antigravity_readiness PROJECT
# Prints whether per-user Antigravity usage can be measured in PROJECT: AI developer tools must be on
# (businessaicode.googleapis.com) and Metadata logging must be on so that every call writes a
# businessaicode.googleapis.com/inference_response entry with the user and token counts. Both are Gemini
# Enterprise console settings (Metadata logging is off by default); this only reports, it changes nothing.
antigravity_readiness() {
  local project="$1"
  [[ "${DRY_RUN:-0}" == "1" ]] && return 0
  if ! gcloud services list --enabled --project "$project" --filter="config.name=businessaicode.googleapis.com" \
      --format="value(config.name)" 2>/dev/null | grep -q .; then
    warn "Antigravity (AI developer tools) is not turned on in ${project}. Per-user Antigravity caps need it: Google Cloud console > Gemini Enterprise > Settings > AI developer tools."
    return 0
  fi
  if gcloud logging read 'log_id("businessaicode.googleapis.com/inference_response")' --project "$project" \
      --freshness=7d --limit=1 --format="value(timestamp)" 2>/dev/null | grep -q .; then
    info "Antigravity usage logs found in ${project}: per-user tokens, cost and caps are measured from them."
  else
    warn "No Antigravity usage log in ${project} for 7 days. Turn on Gemini Enterprise > Settings > AI developer tools > Compliance > Metadata logging (off by default; prompts and responses logging is not needed). Per-user usage is counted from then on."
  fi
}

# restore_capped_users PROJECT [ACCESS_ROLE] [INCLUDE_ADMIN_BLOCKED] [CAP_ROLE_IDS] [ADMIN_ROLE_ID]
# Gives users suspended by Antigravity caps their access role back before the control plane is removed: for every
# direct, unconditional user: binding of the cap marker roles it first adds the access role, then removes the marker
# role, so the user never loses the Gemini Enterprise app. Administrator blocks are kept (and listed) unless
# INCLUDE_ADMIN_BLOCKED is true. CAP_ROLE_IDS (comma separated: the cap marker and legacy marker roles) and
# ADMIN_ROLE_ID default to the product's role ids; teardown passes the ids configured in the dashboard
# (governance.antigravity.cap_marker_role, legacy_marker_roles, admin_marker_role). Never fails the caller.
restore_capped_users() {
  local project="$1" access_role="${2:-roles/discoveryengine.agentspaceUser}" include_admin="${3:-false}"
  local cap_ids="${4:-CustomAntigravityCapBlocked,CustomAntigravityRestrictedUser}"
  local admin_id="${5:-CustomAntigravityAdminBlocked}"
  python3 - "$project" "$access_role" "$include_admin" "${DRY_RUN:-0}" "$cap_ids" "$admin_id" <<'PY' || true
import json, subprocess, sys
project, access, include_admin, dry = sys.argv[1], sys.argv[2], sys.argv[3] == "true", sys.argv[4] == "1"
cap = ["projects/%s/roles/%s" % (project, r.strip()) for r in sys.argv[5].split(",") if r.strip()]
admin = "projects/%s/roles/%s" % (project, sys.argv[6].strip())

def gc(*args):
    return subprocess.run(["gcloud", *args, "--quiet"], capture_output=True, text=True, stdin=subprocess.DEVNULL)

def manual(member, roles):
    return ("gcloud projects add-iam-policy-binding %s --member=%s --role=%s --condition=None, then for each marker "
            "role: gcloud projects remove-iam-policy-binding %s --member=%s --role=ROLE --condition=None (%s)"
            % (project, member, access, project, member, ", ".join(roles)))

got = gc("projects", "get-iam-policy", project, "--format=json")
try:
    policy = json.loads(got.stdout[got.stdout.index("{"):]) if got.returncode == 0 else None
except ValueError:
    policy = None
if not isinstance(policy, dict):
    print("    warning: cannot read the IAM policy of %s, so users suspended by Antigravity caps were not restored. "
          "For each holder of %s run: %s" % (project, ", ".join(cap), manual("user:EMAIL", cap)), file=sys.stderr)
    sys.exit(0)
targets, kept = {}, []
for b in policy.get("bindings") or []:
    if b.get("condition"):
        continue
    role = b.get("role")
    for m in b.get("members") or []:
        if not str(m).startswith("user:"):
            continue
        if role in cap or (include_admin and role == admin):
            targets.setdefault(m, []).append(role)
        elif role == admin:
            kept.append(m)
if not targets:
    print("    no users suspended by Antigravity caps")
for member, roles in sorted(targets.items()):
    if dry:
        print("    [dry-run] restore %s: add %s, remove %s" % (member, access, ", ".join(roles)))
        continue
    add = gc("projects", "add-iam-policy-binding", project, "--member", member, "--role", access, "--condition=None")
    if add.returncode != 0:
        print("    warning: could not give %s back to %s; marker role kept. Run: %s" % (access, member,
              manual(member, roles)), file=sys.stderr)
        continue
    for role in roles:
        gc("projects", "remove-iam-policy-binding", project, "--member", member, "--role", role, "--condition=None")
    print("    restored %s (%s)" % (member, access))
for member in sorted(set(kept)):
    print("    kept administrator block: %s (restore with --restore-blocked-users)" % member)
PY
}
