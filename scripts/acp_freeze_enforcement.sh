#!/usr/bin/env bash
# Freezes the AI Control Plane's own cap enforcement before the Caps API takes over (migration step S3), so caps are
# never enforced twice. Dry run by default: prints every gcloud command; --apply runs them.
#
# Default actions (reversible):
#   1. ACP enforcement mode -> manual (settings document overrides.governance.antigravity.enforcement_mode; written
#      with a generation precondition, so a concurrent save is never overwritten)
#   2. pause the enforcement scheduler jobs   (<service>-enforcer, and <service>-enforce when it exists)
#   3. convert the real-time push subscription <service>-agy-usage-push to pull (--push-endpoint=""), so Pub/Sub stops
#      calling the usage-event endpoint
#   Undo: gcloud scheduler jobs resume ...; gcloud pubsub subscriptions modify-push-config ... --push-endpoint=URL;
#   set enforcement_mode back in Settings.
#
# --delete (S6, after the migration created the Caps blocks for everyone the control plane had suspended):
#   4. delete the scheduler jobs, the push subscription, the <service>-agy-usage log sinks (project and the
#      --sink-projects), the Pub/Sub topic <service>-agy-usage and the Cloud Run job <service>-enforcer,
#   5. delete the control plane's deny policy ai-control-plane-caps at every attachment point recorded in the settings
#      document (governance.deny.attachments). Not reversible: the people it lists regain access unless the Caps API
#      blocks them, and
#   6. once the policy is gone at every recorded point (deleted, or NOT_FOUND), remove that record (governance.deny)
#      from the settings document, again with a generation precondition; any other failure keeps the record.
#   The service accounts <service>-enforcer and <service>-scheduler and the IAM bindings of the retired engine
#   (organization Deny Admin / Deny Reviewer, Role Administrator) are listed by scripts/deploy.sh for manual removal.
#
# Usage:
#   scripts/acp_freeze_enforcement.sh --project PROJECT [--region asia-northeast3] [--job-region REGION]
#       [--service ai-control-plane] [--settings gs://BUCKET/control-plane/settings.json | PATH]
#       [--sink-projects p1,p2] [--apply] [--delete]
# Reads (also in a dry run): the settings document (gcloud storage objects describe + cat of that generation for
# gs://). Writes only with --apply.
set -euo pipefail

GCLOUD="${GCLOUD:-gcloud}"
PROJECT=""
REGION="asia-northeast3"
JOB_REGION=""
SERVICE="ai-control-plane"
SETTINGS=""
SINK_PROJECTS=""
APPLY=0
DELETE=0
DENY_POLICY_ID_DEFAULT="ai-control-plane-caps"

usage() { awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; }
die() { echo "error: $*" >&2; exit 2; }
need_val() { [[ $# -ge 2 && -n "$2" && "$2" != --* ]] || die "$1 needs a value"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --project) need_val "$@"; PROJECT="$2"; shift 2 ;;
    --region) need_val "$@"; REGION="$2"; shift 2 ;;
    --job-region) need_val "$@"; JOB_REGION="$2"; shift 2 ;;
    --service) need_val "$@"; SERVICE="$2"; shift 2 ;;
    --settings) need_val "$@"; SETTINGS="$2"; shift 2 ;;
    --sink-projects) need_val "$@"; SINK_PROJECTS="$2"; shift 2 ;;
    --apply) APPLY=1; shift ;;
    --delete) DELETE=1; shift ;;
    --dry-run) APPLY=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

valid_project_id() {
  local p="${1:-}"
  [[ ${#p} -le 100 ]] || return 1
  [[ "$p" =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ ]] && return 0
  # Legacy domain-scoped project IDs (e.g. example.com:my-project).
  [[ "$p" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+:[a-z][a-z0-9-]{0,28}[a-z0-9]$ ]]
}

[[ -n "$PROJECT" ]] || die "--project is required"
valid_project_id "$PROJECT" || die "invalid project id: $PROJECT"
[[ "$SERVICE" =~ ^[a-z][a-z0-9-]{0,48}$ ]] || die "invalid service name: $SERVICE"
[[ "$REGION" =~ ^[a-z]+-[a-z]+[0-9]+$ ]] || die "invalid region: $REGION"
JOB_REGION="${JOB_REGION:-$REGION}"
[[ "$JOB_REGION" =~ ^[a-z]+-[a-z]+[0-9]+$ ]] || die "invalid job region: $JOB_REGION"

ENFORCER_JOB="${SERVICE}-enforcer"
WEB_JOB="${SERVICE}-enforce"
SUBSCRIPTION="${SERVICE}-agy-usage-push"
SINK="${SERVICE}-agy-usage"
TOPIC="${SERVICE}-agy-usage"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if [[ "$APPLY" == "1" ]]; then MODE="apply"; else MODE="dry run"; fi
echo "# ACP enforcement freeze ($MODE) project=$PROJECT service=$SERVICE region=$REGION job-region=$JOB_REGION"

show() { printf '+'; printf ' %q' "$@"; printf '\n'; }
run() {  # run CMD...: printed; executed with --apply (a failure stops the script)
  show "$@"
  if [[ "$APPLY" == "1" ]]; then "$@"; fi
}
run_soft() {  # run_soft CMD...: like run, but a failure (for example a resource that does not exist) is reported only
  show "$@"
  if [[ "$APPLY" == "1" ]]; then
    if ! "$@"; then echo "  (failed or not found; continuing)"; fi
  fi
}

# --- settings document ----------------------------------------------------------------------------------------------
# read_settings OUT: copies the current settings document to OUT. For gs:// it reads the object's generation first and
# then exactly that generation (gs://B/O#GEN), leaving it in GEN, so a write with --if-generation-match=$GEN can never
# overwrite a save made after the read.
GEN=""
read_settings() {
  if [[ "$SETTINGS" == gs://* ]]; then
    GEN="$("$GCLOUD" storage objects describe "$SETTINGS" --project="$PROJECT" --format='value(generation)')" \
      || die "could not read the generation of $SETTINGS"
    [[ "$GEN" =~ ^[0-9]+$ ]] || die "could not read the generation of $SETTINGS"
    "$GCLOUD" storage cat "${SETTINGS}#${GEN}" --project="$PROJECT" > "$1" || die "could not read $SETTINGS"
  else
    [[ -f "$SETTINGS" ]] || die "settings file not found: $SETTINGS"
    cp "$SETTINGS" "$1"
  fi
}
# write_settings FILE: replaces the settings document with FILE (gs://: only if it is still generation GEN).
write_settings() {
  if [[ "$SETTINGS" == gs://* ]]; then
    show "$GCLOUD" storage cp "$1" "$SETTINGS" --if-generation-match="$GEN" --project="$PROJECT"
    [[ "$APPLY" == "1" ]] || return 0
    "$GCLOUD" storage cp "$1" "$SETTINGS" --if-generation-match="$GEN" --project="$PROJECT" \
      || die "could not write $SETTINGS (generation $GEN): it changed since it was read or the write was refused; run the script again"
  else
    run cp "$1" "$SETTINGS"
  fi
}
SETTINGS_FILE=""
if [[ -n "$SETTINGS" ]]; then
  SETTINGS_FILE="$WORK/settings.json"
  read_settings "$SETTINGS_FILE"
fi

settings_value() {  # settings_value KIND: mode | deny_id | attachments (one per line)
  python3 - "$SETTINGS_FILE" "$1" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
kind = sys.argv[2]
ag = ((doc.get("overrides") or {}).get("governance") or {}).get("antigravity") or {}
deny = (doc.get("governance") or {}).get("deny") or {}
if kind == "mode":
    print(ag.get("enforcement_mode") or "manual")
elif kind == "deny_id":
    print(deny.get("policyId") or "")
else:
    for ap in deny.get("attachments") or []:
        if isinstance(ap, str) and ap:
            print(ap)
PY
}

echo "## 1. Enforcement mode -> manual"
if [[ -z "$SETTINGS_FILE" ]]; then
  echo "  skipped: pass --settings to change the enforcement mode (or set Manual in Settings > Governance policy)"
else
  CURRENT_MODE="$(settings_value mode)"
  if [[ "$CURRENT_MODE" == "manual" ]]; then
    echo "  already manual"
  else
    python3 - "$SETTINGS_FILE" "$WORK/settings.manual.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
doc.setdefault("overrides", {}).setdefault("governance", {}).setdefault("antigravity", {})["enforcement_mode"] = "manual"
json.dump(doc, open(sys.argv[2], "w", encoding="utf-8"), ensure_ascii=False, indent=2, sort_keys=True)
PY
    write_settings "$WORK/settings.manual.json"
  fi
fi

echo "## 2. Pause the enforcement scheduler jobs"
run_soft "$GCLOUD" scheduler jobs pause "$ENFORCER_JOB" --location="$JOB_REGION" --project="$PROJECT"
run_soft "$GCLOUD" scheduler jobs pause "$WEB_JOB" --location="$REGION" --project="$PROJECT"

echo "## 3. Real-time push subscription -> pull"
run_soft "$GCLOUD" pubsub subscriptions modify-push-config "$SUBSCRIPTION" --push-endpoint="" --project="$PROJECT"

DENY_ID="$DENY_POLICY_ID_DEFAULT"
ATTACHMENTS=()
if [[ -n "$SETTINGS_FILE" ]]; then
  RECORDED_ID="$(settings_value deny_id)"
  if [[ -n "$RECORDED_ID" ]]; then DENY_ID="$RECORDED_ID"; fi
  [[ "$DENY_ID" =~ ^ai-control-plane-[a-z0-9-]{1,40}$ ]] || die "unexpected deny policy id: $DENY_ID"
  while IFS= read -r ap; do
    if [[ "$ap" =~ ^cloudresourcemanager\.googleapis\.com/projects/([^/]+)$ ]]; then
      ap_proj="${BASH_REMATCH[1]}"
      [[ "$ap_proj" =~ ^[0-9]{1,30}$ ]] || valid_project_id "$ap_proj" \
        || die "unexpected deny attachment point: $ap"
    elif [[ "$ap" =~ ^cloudresourcemanager\.googleapis\.com/(folders|organizations)/[a-z0-9-]{1,63}$ ]]; then
      :
    else
      die "unexpected deny attachment point: $ap"
    fi
    ATTACHMENTS+=("$ap")
  done < <(settings_value attachments)
fi

if [[ "$DELETE" != "1" ]]; then
  echo "## 4-5. Deletion (S6) not requested"
  echo "  pass --delete to delete $ENFORCER_JOB, $WEB_JOB, $SUBSCRIPTION, the $SINK sinks, the topic $TOPIC, the Cloud Run"
  echo "  job $ENFORCER_JOB and the deny policy"
  echo "  $DENY_ID (recorded at ${#ATTACHMENTS[@]} attachment point(s))"
  exit 0
fi

echo "## 4. Delete the scheduler jobs, the push subscription, the log sinks, the topic and the enforcement job"
run_soft "$GCLOUD" scheduler jobs delete "$ENFORCER_JOB" --location="$JOB_REGION" --project="$PROJECT" --quiet
run_soft "$GCLOUD" scheduler jobs delete "$WEB_JOB" --location="$REGION" --project="$PROJECT" --quiet
run_soft "$GCLOUD" pubsub subscriptions delete "$SUBSCRIPTION" --project="$PROJECT" --quiet
SINK_TARGETS=("$PROJECT")
if [[ -n "$SINK_PROJECTS" ]]; then
  IFS=',' read -r -a EXTRA <<< "$SINK_PROJECTS"
  for p in ${EXTRA[@]+"${EXTRA[@]}"}; do
    valid_project_id "$p" || die "invalid sink project: $p"
    [[ "$p" == "$PROJECT" ]] || SINK_TARGETS+=("$p")
  done
fi
for p in "${SINK_TARGETS[@]}"; do
  run_soft "$GCLOUD" logging sinks delete "$SINK" --project="$p" --quiet
done
run_soft "$GCLOUD" pubsub topics delete "$TOPIC" --project="$PROJECT" --quiet
run_soft "$GCLOUD" run jobs delete "$ENFORCER_JOB" --region="$JOB_REGION" --project="$PROJECT" --quiet

echo "## 5. Delete the deny policy $DENY_ID at the recorded attachment points"
if [[ ${#ATTACHMENTS[@]} -eq 0 ]]; then
  echo "  none recorded"
fi
# Every recorded point must end without the policy (deleted now, or NOT_FOUND) before its record is removed (step 6).
DENY_GONE=1
for ap in ${ATTACHMENTS[@]+"${ATTACHMENTS[@]}"}; do
  enc_ap="${ap//\//%2F}"
  enc_ap="${enc_ap//:/%3A}"
  show "$GCLOUD" iam policies delete "$DENY_ID" --attachment-point="${enc_ap}" --kind=denypolicies --quiet
  [[ "$APPLY" == "1" ]] || continue
  if OUT="$("$GCLOUD" iam policies delete "$DENY_ID" --attachment-point="${enc_ap}" --kind=denypolicies --quiet 2>&1)"; then
    echo "  deleted"
  elif grep -Eiq 'NOT_FOUND|not found|404' <<<"$OUT"; then
    echo "  not found (already gone)"
  else
    echo "  failed: $(tail -n 1 <<<"$OUT")"
    DENY_GONE=0
  fi
done

echo "## 6. Remove the recorded attachment points (governance.deny) from the settings document"
if [[ -z "$SETTINGS_FILE" ]]; then
  echo "  skipped: pass --settings to clear the record"
elif [[ ${#ATTACHMENTS[@]} -eq 0 ]]; then
  echo "  nothing recorded"
elif [[ "$APPLY" != "1" ]]; then
  echo "  with --apply, once the policy is deleted or NOT_FOUND at all ${#ATTACHMENTS[@]} point(s): remove governance.deny"
  echo "  from $SETTINGS (generation precondition; a concurrent save is never overwritten)"
elif [[ "$DENY_GONE" != "1" ]]; then
  echo "  kept: the policy could not be confirmed gone at every recorded point; fix the failure above and run again"
else
  read_settings "$WORK/settings.current.json"
  if python3 - "$WORK/settings.current.json" "$WORK/settings.cleared.json" "${ATTACHMENTS[@]}" <<'PY'
import json, sys
src, out, recorded = sys.argv[1], sys.argv[2], sorted(sys.argv[3:])
doc = json.load(open(src, encoding="utf-8"))
gov = doc.get("governance") if isinstance(doc.get("governance"), dict) else {}
deny = gov.get("deny") if isinstance(gov.get("deny"), dict) else None
if deny is None:
    print("  already cleared")
    sys.exit(1)
if sorted(a for a in deny.get("attachments") or [] if isinstance(a, str)) != recorded:
    print("  kept: the recorded attachment points changed since this script read them; run it again")
    sys.exit(1)
gov.pop("deny", None)
json.dump(doc, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=2, sort_keys=True)
PY
  then
    write_settings "$WORK/settings.cleared.json"
    echo "  removed governance.deny (${#ATTACHMENTS[@]} attachment point(s))"
  fi
fi
echo "# done ($MODE)"
