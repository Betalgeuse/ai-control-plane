# Changelog

All notable changes to AI Control Plane are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## 2.11.2 — 2026-12-23

Enterprise landing-zone CISO/AppSec security, Cloud Run Invoker IAM (`run.managed.requireInvokerIam`), full CMEK (`--kms-key auto`), isolated build bucket, and zero-tombstone teardown hardening. Targets Caps API 1.10.2.

### Fixed & Hardened

- **Cloud Run Invoker IAM (`run.managed.requireInvokerIam`) end-to-end**: `CapsClient` automatically mints and caches Google OIDC ID tokens (`X-Serverless-Authorization`) under `CAPS_API_INVOKER_IAM=auto|true|false` (both proactive on Cloud Run and reactive retry on edge 401/403). `scripts/deploy.sh` and Terraform automatically grant `roles/run.invoker` to `ai-control-plane-sa` on the Caps API service (`grant_caps_api_invoker`), set `CLOUD_RUN_INVOKER_IAM=true|false`, align `ai-control-plane-maintenance` Cloud Scheduler OIDC audience to the root Cloud Run URL, and `security.py` accepts `SIGNATURE_REMOVED_BY_GOOGLE` fail-closed only when both `K_SERVICE` and `CLOUD_RUN_INVOKER_IAM=true` are active.
- **CISO / AppSec / RBAC / Privacy**: Enforced `analyst.allow_viewers=false` strictly even when `mask_pii_for_viewers=false`, unconditionally masked raw content and client IPs for non-admins, replaced static `UID_SALT` with deployment-keyed HMAC-SHA256 (`set_uid_secret`) while ignoring caller `email=` hints for non-admins, hardened AI Analyst for non-admins (billing ID masking, billing table exclusion, stripping forged `role:"model"` turns, blocking `GENERATE_ARRAY`/`CROSS JOIN` DoS), tightened viewer redaction across `overview`, `status`, `usage`, `wtu`, `gateways`, `dev-tools`, `VIEWER_HIDDEN_KEYS`, and `health?refresh=1`, added `TRUST_PROXY_HOPS`/`TRUST_PROXY_HTTPS`, PBKDF2 timing parity for initial `admin` sign-in, CSRF rotation on `change_password()` (synced with `settings.js`), JSON `send_error()`, CSV formula neutralization for leading whitespace/newlines/`|` in `dom.js`, pinned HTTPS in `budget_alerts.py`, and dict-key scrubbing in `mask_for_viewer`.
- **Full CMEK, Isolated Build Bucket & Zero-Tombstone Teardown**: Added `--kms-key auto|KEY` and `--dataset-kms-key` (`ensure_cmek` + Scheduler CMEK + Terraform `manage_kms_iam`) covering all CMEK-enforced services; moved Cloud Build staging to an isolated `${PROJECT_ID}-${SERVICE_NAME}-build` bucket (removing `BUILD_SA` `objectAdmin` from `SETTINGS_BUCKET`); added 50-version GCS lifecycle; upgraded org-policy CEL preflight to v2 `gcloud org-policies` and automatic `--ingress` adaptation; fixed `teardown.sh` to use `gcloud resource-manager folders`, remove conditional bindings (`--all`), and refuse SA deletion on unverified bindings (zero `deleted:serviceAccount:` tombstones).

### Tests

- Added `tests/unit/test_v2112_enterprise_sec.py` and `tests/unit/test_v2112_iac_cmek_teardown.py` (42 new security, Invoker IAM, CMEK, and teardown regression tests); verified live on blank GCP hub/spoke with real Headless Chrome 159 CDP (7/7 routes, 0 console/page/5xx/Cloud Run ERROR logs) and zero-tombstone Gate-6 teardown.

## 2.11.1 — 2026-12-23

Production security, Caps API integration, multi-currency FinOps, real-browser UI, and IaC/ops hardening. Targets Caps API 1.10.1.

### Fixed

- **Policy & group saves without Gemini Enterprise or in logging mode**: `caps_policy` no longer deadlocks with `preview_indeterminate` when `telemetry_missing:gemini_enterprise` occurs under `usage_source=logging` or non-GE deployments, or on fresh `telemetry_empty` project/delete saves once SA confirmation is granted.
- **SQL guard & RBAC security**: Closed bare-`\r` comment-termination bypass in `analyst.guard_sql`, `gcp.py`, and `eval/analyst/run_eval.py`; fixed `IndexError`/placeholder spoofing, domain-scoped `domain:proj`, date-shard dry-run limit, and prompt metadata escaping; added viewer/guest RBAC redaction across `audit-log`, `status`, `iam-groups`, `groups`, `budgets`, `health`, `telemetry/routing`, `telemetry/discover`, and `enforcement` warnings; removed admin revocation gap in `security.admins`; rotated CSRF cookie on login and OAuth callback; gated negative-cache clear and `?refresh=1` abuse.
- **Caps API wire contract & FinOps accuracy**: Passed `confirm_service_account_impact=true` as a query parameter on `DELETE`, added `group_delete` preview, caught `CapsApiError` in group routes (no HTTP 500), routed `caps-timezone` through `caps_policy.authorize`, fixed non-UTC `granularity="day"` spend inflation in project caps and history, fixed `route_snapshots` 24h stale-poisoning race and bounded `AuxDocStore._cache`, added pinned HTTPS + CGNAT/IPv6 SSRF protection in `pricing_sync` and `telemetry_routing`, rejected NaN/Inf FX rates and preserved `syncedAt` on 100% failure, fixed USD-pivoted multi-currency normalization across FinOps/Models/Pricing/Agents, fixed DST `fold=1` and ingestion-time `_PARTITIONTIME IS NULL`, fixed WIF UUIDs without `@` in Users and Overview, fixed `agent_gateway._referenced` fail-closed truncation, fixed single-project/logging `central_audit_project` inheritance, and fixed `normalize_currency_rows` proxy-row preservation.
- **Console UI (real-browser Chrome 159 E2E verified)**: Fixed cross-currency project cap drilldown (`breakdownCurrency` + no USD/KRW `<1%` ring division), `applyBootPatch()` blank-screen wipe, FinOps "Explain with AI" selected project, `data=null` crashes across 6+ pages, `core/api.js` request timeouts (60s read / 210s write), `resultUnknown` amber styling across 22 inline catch blocks, viewer 403 elimination on Operations & Extensions, `fetchRange` refresh forwarding, dynamic project-cap currencies, missing `ko.js` keys, and zero dingbats/emojis.
- **Installer, teardown & Terraform**: Blocked `##`/newline env-var injection in `deploy.sh`, eliminated IAM tombstones and recovered service metadata in `teardown.sh`, preserved `DENY_ATTACHMENT` + `BUILD_SA` propagation wait + `_build/caps-source` cleanup trap in `maybe_upgrade_hub_caps_api`, removed bare `prohibited by organization` from `is_vpcsc_denial`, added `X-Serverless-Authorization` ID-token support, aligned `acp_freeze_enforcement.sh` region and `migrate_acp_to_caps.py` finite/SA-confirm checks, and closed Terraform IAM/bucket/env parity gaps.

### Tests

- Added `tests/unit/test_v2111_caps_sec_hardening.py`, `tests/unit/test_v2111_data_ops_hardening.py`, `tests/unit/test_v2111_frontend_hardening.py` (71+ new tests), verified 1,867 tests on Python 3.12 with real Google libraries and 104/104 real headless Chrome 159 CDP E2E assertions.

## 2.11.0 — 2026-12-23

Cap increase requests, the strictest limit across groups, and the cost Google logged. For Caps API 1.10.0; with older versions the new controls are hidden and everything else works as before.

### Added

- **Cap increase requests** (Review & access): see open requests with a badge, approve with another amount for this cycle or permanently, reject with a note, or cancel. Administrators only.
- **Several groups**: the policy editor chooses between the first matching group and the strictest limit of all groups. A change shows the preview first.
- **Warning levels** for a person's own quota status, in the policy editor.
- **Logged cost and WTU**: usage views show the cost and WTU that Google wrote to the log, and failed calls.
- **Caps API without BigQuery**: pages say which numbers are unavailable instead of showing an error.
- **Another hub removed suspensions**: a notice on the Antigravity page when a second Caps API hub manages the same project and undoes blocks.

### Changed

- The WTU card shows the one reset time that everybody shares, with its time zone, and marks an estimated time.
- The console's own Antigravity estimate skips failed calls and uses the logged cost when there is no contract price.
- `scripts/deploy.sh` installs Caps API v1.10.0 when it upgrades a hub older than 1.9.0. A hub that already runs 1.9.0 is left alone, because the upgrade can change counted amounts: upgrade it yourself after reading its notes.

### Fixed

- The installer step that connects a custom OAuth client to IAP failed on bash 5.2 (for example Debian 13).
- Defects found in a full audit of the backend, the pages, the installer and Terraform, with regression tests (`tests/unit/test_v2101_*.py`).

### Known limits

- There is no page where users file a request themselves. A portal can call `POST /v1/cap-requests` of the Caps API.
- The BigQuery copy of the monthly billing report has no columns for WTU and failed calls.

## 2.10.0 — 2026-12-22

Service accounts, a choice of services, and a preview before every change that can suspend someone. For Caps API 1.9.0; with 1.8.x everything that worked before still works.

### Fixed

- **Project cap details, "Parameter 'uid' is invalid."**: clicking a person or a service account opened no details. The project rows were sent without the ID that the details page needs, and the page sent the email instead (`caps_control.py`, `antigravity.js`). Every row that opens the details now carries it, and the email fallback is gone.
- **Exception list**: a rule on a service account no longer disappears from the list.
- **Budgets with a hard cap**: with Caps API 1.9.0 a budget never creates a hard cap that would stop service accounts without asking, and never one that would stop the project at once. Both are set under Project caps.

### Added

- **Services**: choose Antigravity, Gemini Platform and Gemini Enterprise for the caps, in the policy editor and in Settings.
- **Preview before saving**: lists the people, service accounts and projects a change would stop. The server asks the Caps API again when it saves and refuses a save without a matching confirmation. This covers the policy, caps of a person or service account, group caps, project hard caps, and removed rules and groups.
- **Service accounts**: own filter and badge; a cap with an action (only alert, ask for review, block), services, amounts per service and per project, and an end date. Only alert is preselected. Blocking shows who uses the account and needs a typed confirmation.
- **Protected accounts**: lock badge, reason and no buttons; the server refuses too. The dashboard registers the account it runs as with the Caps API at deployment and at startup. Gemini Platform blocking stays off until that is confirmed.
- **Project hard caps**: choose whether service accounts are stopped too, and see which identities a cap does not stop.
- **Batch prediction** (`governance.antigravity.block_batch_prediction`): also denies batch jobs, which use another permission than online calls.
- **What is not counted is named**: usage without an identity, calls without a token count, and agent identities. An amount that leaves calls out is marked.
- **Unblocking a group** lists the members that something else still blocks. Unblocking never asks for a confirmation.
- `scripts/deploy.sh` registers the runtime service account as protected. A failure is a warning and never stops the deployment.

### Changed

- Service accounts are no longer counted as people in the user metrics, and the dashboard sign-in block does not apply to them.
- Labels say Antigravity only where nothing else is meant.
- Saves wait up to 180 seconds for the Caps API instead of 60 (`caps_api.write_timeout_seconds`), because access policies are read first. When no answer comes, the page says that the result is unknown instead of "not applied".
- In bulk (Caps API 1.9.0), a cap leaves out people who are already over it, and removing rules leaves out people it would suspend.
- `scripts/migrate_acp_to_caps.py --apply-policy` no longer turns on a service that the Caps policy does not already block.

### Upgrade

- Upgrade the Caps API to 1.9.0 and this console right after it. With the older console, a project hard cap cannot be saved while service accounts are in use, because it cannot send the confirmation.
- Read the upgrade notes of the Caps API 1.9.0 first: a person's counted amount can change, so someone can newly exceed a cap.

### Known limits

- Changes to the members and the priority of a group are saved without a preview. The group dialog says so.
- The one-click time zone alignment is saved without a preview.
- A cost cap is not a ceiling for all AI spend. See the table in README 8.8.

### Verification

- See the release notes for the test counts of the released build.

## 2.9.2 — 2026-12-21

Zero-Mercy 7-Gate red-team audit hardening for Caps API 1.8.2 parity, UI/i18n accuracy, and test hygiene.

### Fixed

- **Dynamic `policyId`, `auto`/`scope` hints & byte-budget metadata (`src/controlplane/services/caps_governance.py`, `src/controlplane/config.py`)**: Reads `deny_policy_id` from Caps API `/v1/health` instead of hardcoding `gcp-ai-caps-managed`; preserves `auto`/`scope` attachment hints when `capacity_per_attachment` is empty and accepts `auto` in `config.py`; forwards `per_resource_bytes_limit`, `effective_resource_bytes`, and `reserve` into the enforcement capacity view.
- **UI & Korean i18n parity (`settings.js`, `antigravity.js`, `i18n/ko.js`)**: Replaced stale 2,500-only copy in Settings with Caps API 1.8.x automatic sharding/overflow guidance; fixed contradictory subtitle when `min_capacity === 0`; updated G6 tooltip to reflect downward overflow and the 300 KiB per-resource byte limit; removed orphan `ko.js` key.
- **OpenAPI fixture & Gate-7 hygiene**: Synced `tests/unit/fixtures/caps_api_openapi.yaml` to Caps API v1.8.2 (byte-identical), removed all real GCP project IDs from tracked unit tests, and removed emojis from `README.md`.

### Verification

- Unit tests: **1,480/1,480 PASS**, `bash -n` OK, `prepublish_scan.py` clean (`340 files, 0 issues`), AI Analyst golden eval `698/698 PASS`.

## 2.9.1 — 2026-12-21

Live-verified hardening for Caps API 1.8.1 large-scale IAM Deny (>2,500 principals) status, G6 capacity evaluation, and Korean localization.

### Fixed

- **Dynamic G6 capacity evaluation in `GET /api/v1/governance/antigravity/status` (`src/controlplane/services/caps_governance.py`, `src/controlplane/services/governance.py`)**: Passes Caps API `enforcement_capacity.min_capacity` (preserving explicit `0`), dynamic 80% warning threshold, and tightest-first attachment names into `governance.evaluate()` so G6 no longer triggers false warnings or false holds above 2,500 principals when overflow capacity is active (e.g., 2,503 / 5,000 evaluates `pass`). Falls back cleanly to `2500`/`2000` on older Caps APIs.
- **Explicit `min_capacity == 0` preservation & Caps-derived attachment mode (`caps_governance.py`, `antigravity.js`)**: Preserves `0` instead of coercing to `None`/`—`, derives `attachment` (`organization`/`folder`/`projects`) from Caps API `/v1/health` and `capacity_per_attachment`, and adapts UI copy across project/folder/org modes.
- **Korean i18n parity for Caps API 1.8.x G6 messages (`src/web/assets/js/core/messages.js`, `src/web/assets/js/i18n/ko.js`)**: Added all 3 Caps API 1.8.x G6 detail regexes and Korean translations (retaining legacy regexes for backwards compatibility).

### Verification

- Unit tests: **1,477 tests PASS**, `prepublish_scan.py` clean (`340 files, 0 issues`), AI Analyst eval `698/698 PASS`.
- Live end-to-end verified against live Caps API 1.8.1 server at 2,503 blocked principals (`G6_DENY_CAPACITY: pass`, `min_capacity: 5000`, `projects` and `organization` attachment modes).

## 2.9.0 — 2026-12-21

Large-scale enforcement visibility for Caps API 1.8.0 (more than 2,500 people denied at once).

### Added

- **Deny capacity in the enforcement card (`src/web/assets/js/pages/antigravity.js`, `src/controlplane/services/caps_governance.py`)**: `GET /api/v1/governance/antigravity/enforcement` returns `capacity` from the Caps API `enforcement_capacity` (people deniable at once per project, shard size, overflow readiness, overflow hosts, sharded attachment points). The card shows "N people per project" and whether people beyond 2,500 go to the folder or organization with a rule that applies only to their project.

### Changed

- **G6 gate text**: describes the Caps API 1.8.0 capacity (2,500 per project in Google Cloud, plus tag-scoped overflow on ancestors; warning from 80% of the capacity) instead of a fixed 2,500 limit. Korean translations updated.

### Compatibility

- Requires Caps API 1.8.0 for the capacity row. With an older Caps API the row shows a dash and nothing else changes.

## 2.8.2 — 2026-12-19

Caps API timezone auto-alignment, 1-click admin sync endpoint (`POST /api/v1/system/caps-timezone`), and prominent mismatch auto-popup modal with legacy CLI fallback.

### Added

- **1-click Caps API timezone sync API & admin metadata (`src/controlplane/services/system.py`, `src/controlplane/services/caps_governance.py`, `src/controlplane/app.py`)**:
  - Added admin-only, CSRF-protected `POST /api/v1/system/caps-timezone` calling Caps API `PUT /v1/caps/policy` with `workspace_timezone` and `reset_timezone`, clearing cached health/usage probes, verifying live alignment, recording a `caps_timezone.synced` audit entry on success, and returning a shell-safe fallback `gcloud` command (`synced: false`, `reason: "caps_api_env_required"`) when connected to an older Caps API (`< 1.7.2`).
  - Enriched `capsApi` in `/api/v1/bootstrap` and `/api/v1/health` with `workspaceTimezone`, `hubProject`, `hubRegion`, and `serviceName` for admin callers while preserving the minimal 5-key masked response for viewers (`health_viewer_view`).
- **Auto-popup timezone mismatch modal & persistent entry points (`src/web/assets/js/main.js`, `src/web/assets/css/app.css`, `src/web/assets/js/i18n/ko.js`)**:
  - Automatically opens a native `<dialog>` modal once per browser session per mismatch pair (`sessionStorage` key `acp.tzMismatchDismissed.<capsTz>.<wsTz>`) for admins when `capsApi.timezoneMismatch` is detected, showing a side-by-side comparison (`Caps API` vs `Workspace`), 1-click "Sync Caps API to {tz} now" button (with copyable `gcloud` command + Re-check fallback for legacy Caps APIs), 1-click "Set this workspace to {tz}" button, and "Later" dismiss button.
  - Added a persistent "Fix now" action button under the Caps API warning row in the Data Source Health popover and a clickable top notice bar when the modal is dismissed while mismatch persists.
- **Installer Caps API timezone auto-alignment (`scripts/deploy.sh`)**:
  - Added `maybe_align_hub_caps_timezone` so same-project hub Caps API deployments (`CAPS_API_PROJECT == PROJECT_ID`) automatically align Cloud Run service and `-enforcer` job `WORKSPACE_TIMEZONE` to AI Control Plane's `WORKSPACE_TIMEZONE` even when no image upgrade is needed (`>= 1.5.1`).
  - Emits a clear `[주의]` warning with the exact alignment `gcloud` command when a cross-project Caps API reports a different timezone.

## 2.8.1 — 2026-12-18

Blank-project live deployment hardening: Cloud Run IAP `ServiceNotAllowed` preflight detection and one-click OAuth client wiring, sign-in page troubleshooting UX, org-policy/VPC-SC preflight reliability, and blank-project telemetry & API-propagation fixes.

### Added

- **Cloud Run IAP `ServiceNotAllowed` (`application=995920231026`) preflight detection (`scripts/deploy.sh`, `scripts/lib/common.sh`)**: Detects cross-org deployer/admin domains, multi-organization `iam.managed.allowedPolicyMembers` policies, and unreadable organization domains under DRS during both `--preflight-only` and `install`, emitting a clear warning plus the pre-computed exact Redirect URI (`https://<SERVICE>-<PROJECT_NUMBER>.<REGION>.run.app/auth/google/callback`), direct Google Cloud Console OAuth creation link, and one-click `--oauth-client-json` install command before deployment.
- **One-click OAuth client wiring (`scripts/install.sh`, `scripts/deploy.sh`, `scripts/lib/common.sh`)**: Added `--oauth-client-json FILE` (validates Web application OAuth JSON and Redirect URI, automatically selects `ACCESS_MODE=google_oauth` unless `--access-mode iap` is explicitly passed, stores client secret in Secret Manager, masks `GOCSPX-****` in reports/logs, and never writes raw secrets to `deploy.<project>.env`) and `--iap-oauth-client-json FILE` (wires custom OAuth into Cloud Run IAP via `gcloud iap settings set`). Also exports `CLOUDSDK_CORE_PROJECT="$PROJECT_ID"` for consistent gcloud/REST targeting.
- **Sign-in page UX (`src/web/assets/js/login.js`, `src/web/assets/css/login.css`, `src/web/assets/js/i18n/ko.js`)**: Displays a "Switch Google account" / "다른 Google 계정으로 로그인" (`/_gcp_iap/clear_login_cookie`) link directly beneath the Google Sign-In button in IAP mode, adds a collapsible `ServiceNotAllowed (application=995920231026)` troubleshooting guide for Google-managed IAP, and adds a collapsible Cloud Run initial `admin` password lookup guide (`ai-control-plane-admin-password` in Secret Manager).

### Fixed

- **Org-policy retry, VPC-SC formatting, and runtime unverified notes (`scripts/lib/common.sh`, `scripts/lib/install_guide.py`)**: Retries transient network/connectivity errors (2x with 2s/4s backoff) when reading effective org policies in Step 0/8; strips stray whitespace and trailing quotes from Access Context Manager errors; keeps balanced parentheses when truncating summary box lines; preserves runtime-relevant unverified items (such as VPC-SC perimeter checks) in an informational runtime notes section of successful install reports (`exit_code == 0`).
- **Blank-project `telemetry_routed` 404 WARNING (`src/controlplane/gcp.py`, `src/controlplane/schema.py`, `src/controlplane/services/telemetry.py`)**: Routes `telemetry_routed` `INFORMATION_SCHEMA` queries using `TELEMETRY_DATASET_LOCATION` instead of defaulting to `US`, skips uncreated `telemetry_routed` datasets on live blank projects before querying BigQuery, and suppresses 404 `WARNING` logs for optional routing datasets.
- **Blank-project `SERVICE_DISABLED` propagation retry (`scripts/lib/common.sh`, `scripts/deploy.sh`)**: Retries transient `SERVICE_DISABLED` / "If you enabled this API recently" errors across gcloud/bq calls, IAM bindings, Secret Manager creation, and Cloud Run deployments right after Step 1/8 API enablement.

## 2.8.0 — 2026-12-18

Enterprise customer deployment release: constrained-environment preflight hardening, comprehensive security review fixes, and full-feature functional defect fixes.

### Added

- **Constrained-environment preflight coverage & guides (`docs/install-requirements.md`, `scripts/release_bundle.sh`)**: Undecided org-policy or IAM checks now report `[확인 불가]` with exact verification commands instead of false OKs; removed silent US-multiregion dataset fallback; added detection for SA creation disablement, `gcp.restrictServiceUsage` (with verified `allowAll: true` remediation YAML), CMEK, `run.allowedIngress`, unbilled/deleting projects, invalid regions (with live post-enable confirmation), linked project permission/org/perimeter mismatches, and offline release bundle support; fixed hidden `(y/N)` PTY hangs globally via `CLOUDSDK_CORE_DISABLE_PROMPTS=1`; pinned Caps API auto-upgrade source to verified release tag + commit SHA (`v1.7.0`); pinned `ACP_REF=v<version>` in install report commands.
- **Enterprise security guide (`docs/security.md`)**: Complete security controls reference, verified runtime service account least-privilege matrix, and documented threat model/limitations.

### Fixed

- **Security review hardening**:
  - **(A-01 / D-05)** Rewrote AI Analyst SQL `FROM`-clause guard to block comma-join/field-name/backtick-escape bypasses and added BigQuery `dryRun` double-check enforcing `SELECT`-only, allowed datasets/tables, and max bytes billed.
  - **(D-01)** Fresh installations now generate a cryptographically random 41-character initial admin password (`acp-init-...`) in Secret Manager instead of literal `'admin'`, and Cloud Run disables the `'admin'` fallback when `ADMIN_INITIAL_PASSWORD` is unset.
  - **(D-02)** Removed default `roles/resourcemanager.projectIamAdmin` grant (`GRANT_PROJECT_IAM_ADMIN=true` opt-in), narrowed `roles/iap.admin` from project-level to the single Cloud Run IAP service resource, and eliminated automatic Editor role fallbacks on custom role failures.
  - **(D-03)** Refused IAP login/startup when `AUTH_MODE=iap` is missing `IAP_AUDIENCE`.
  - **(A-02 / A-03 / D-11 / D-13 / D-14)** Added per-account sign-in throttling (10/15m per client, 100/h per account), fixed Cloud Run unauthenticated rate-limit client IP extraction (`X-Forwarded-For`), restricted onboarding/vertex-logging actions to workspace projects, enforced centralized `.googleapis.com` host allowlist on SA-token requests, pinned container base image by SHA-256 digest, masked viewer billing account IDs, and hardened JSON depth/URL scheme/redirect checks.
- **Functional verification defects (`DEF-01`, `DEF-02`, `DEF-03`, `DEF-04`, `DEF-06`)**:
  - **(P1, DEF-01)** Fixed multi-currency (`USD`+`KRW`) project hard-cap summary cards to convert via workspace FX rates or display per-currency totals (`totalsByCurrency`) instead of summing raw mixed currencies.
  - **(P2, DEF-02)** Isolated modal `AbortController` in policy editor tabs so saving a per-user cap no longer leaves the list stuck on a skeleton after background refresh.
  - **(P2, DEF-03 / DEF-04)** Included project-scoped `blocked_projects` in `caps_row_view()` and aligned `enforce` dryRun `plan.review` SA filtering with `status.reviewQueue` / `POST .../review`.
  - **(P3, DEF-06)** Computed historical `#/wtu?as_of=...` "next recovery" countdown relative to `as_of` instead of `Date.now()`.

## 2.7.4 — 2026-12-14

### Fixed

- **Initial admin password secret retirement (WS1-19)**: Unpack `(payload, headers)` 2-tuple returned by `Gcp.request()` in `_retire_initial_admin_secret()` so version 1 is reliably disabled and replaced with the `__RETIRED__` sentinel version on first password change.

## 2.7.3 — 2026-12-14

### Fixed

- **Initial admin password secret retirement (WS1-19)**: Fixed Secret Manager retirement when the built-in `admin` account changes off the initial password — now resolves the numeric version via `GET .../versions/latest`, adds a non-usable `__RETIRED__` sentinel version so Cloud Run `:latest` secret mounts never break on cold start and future upgrades never re-add `admin`, disables the old numeric version (`.../versions/1:disable`), and grants `roles/secretmanager.secretVersionManager` scoped exclusively to `ai-control-plane-admin-password`.

## 2.7.2 — 2026-12-14

Commercial-grade end-to-end QA hardening across installer, upgrade safety, teardown hygiene, UI/BFF governance workflows, and Caps API v1.6.2 integration.

### Fixed

- **Upgrade safety without saved snapshot (P1, WS2-01 / WS2-02 / WS2-05 / WS2-06 / WS2-07)**: `install.sh` / `deploy.sh` now auto-discovers and inherits the running Cloud Run deployment across regions even when `deploy.<project>.env` is absent, blocks silent region/settings-bucket/session-secret forks (`existing_deployment_conflict`), preserves IAP bindings and operator-added env vars on upgrade, adds rollback documentation to `README.md` / `README.en.md`, and distinguishes missing `--caps-api-url` from health check failures.
- **Group cap `services` preservation (P1, WS4-01)**: Editing a group in the policy editor now displays and preserves `cap_rule.services` instead of silently widening scope to all services.
- **Review queue restore & live refresh (P2, WS1-11 / WS1-12 / WS1-13)**: Restoring a user with an individual cost cap warns explicitly if their per-user cap will be replaced by an allow-until-period-end rule, shows accurate blocked service labels (`default_block_services`), immediately invalidates cache & refreshes tables with toast feedback, and backfills suspension start timestamps.
- **Teardown & preflight hygiene (P2, WS1-20 / WS1-09 / WS1-19 / WS1-21)**: `scripts/teardown.sh` deletes `ai-control-plane-caps-api-key`, prints the exact Caps API key revocation command, and documents preserved linked-project datasets/sinks; `--preflight-only` preserves `--caps-api-project`; upgrade output no longer prints fresh-install initial admin password instructions; changing the initial admin password best-effort disables the initial Secret Manager version.
- **Account security & UX polish (P2, WS4-02 / WS4-03 / WS4-04 / WS4-06 / WS4-07..13 / WS1-10 / WS1-14..16)**: Unified minimum 8-character password policy across self-service and admin flows; added self-service password change UI in user menu; surfaced unknown-principal warnings & enforcement failure badges; aligned `wtu_cycle` period preview, WTU `as_of` picker, and governance timestamps to workspace timezone; added per-project user cap scope editor; completed Korean translations and command palette/shortcut entries; adapted to Caps API v1.6.2 (`by_model` multi-surface parity, `current_window.timezone`, `restoring` propagation state, cold-start Caps timezone detection).

## 2.7.1 — 2026-12-14

### Added

- **Install report + administrator hand-off guide**: every `install.sh` / `deploy.sh` run ends with `install-report-YYYYMMDD-HHMM.md` (Korean by default; `--lang en`, `--report-format json`) in the starting directory and a terminal summary: status (완료 / 완료(경고 n) / 중단(조치 필요 n)), what was handled automatically, each blocker classified into one catalog (resource locations, CMEK, internal-only ingress, VPC egress, denied APIs, Cloud Build pool, VPC-SC perimeter with identity/service/method, missing caller roles, Caps API health/key, billing, quota, disabled APIs, permission denied, Cloud Build failure with log URL, unknown with the last 40 log lines) with cause, impact, owner, exact remediation and verification, request mail drafts grouped by owner, the re-run command (secrets masked) and how far the run got (`scripts/teardown.sh`).
- **`--preflight-only`** for `install.sh` and `deploy.sh`: every pre-install check read-only, the same report, exit 0 ready / 1 warnings / 2 blocked.

### Changed

- The pre-install checks of `deploy.sh` (Caps API health, caller roles, billing, organization policies, VPC Service Controls) collect every blocker and stop once, so one run lists all of them. Exit codes, flags (`--skip-preflight-blockers`, `--dry-run`) and environment variables are unchanged.

## 2.7.0 — 2026-12-14

Gemini Enterprise weekly quota (WTU) visibility and full-scope policy editing. Requires Caps API v1.6.0.

### Added

- **GE weekly quota page** (`#/wtu`): per-project Antigravity weekly quota usage, limit, next recovery time and step-by-step recovery schedule, read from the Caps API `/v1/wtu/pools`. All active usage windows are summed, so short helper calls no longer hide real usage or show the wrong reset time.
- **"Align to GE weekly quota" reset period** (`wtu_cycle`) in the cap policy editor, with edition and anchor-project selection and a live preview of the current and next window.
- **Scope tabs inside the policy editor**: Default policy / Per user / Per group / Per project, so every cap level is edited in one place. Existing tabs are unchanged.
- **Per-user quota status** BFF route (`/api/v1/governance/antigravity/quota-status`) backed by Caps API `/v1/users/{email}/quota-status`.

### Changed

- Groups tab also lists groups inherited from IAM bindings.
- Group editor explains that group caps reset with the global policy period.
- Plainer Korean wording for quota terms.

## 2.6.1 — 2026-12-08

Commercial-grade console polish benchmarked against Linear, Vercel, Stripe, Datadog, Grafana, Wiz, Snowsight and Supabase. Frontend only; no installer, IAM or API changes.

### Changed

- **Loading feedback**: a 2 px top progress bar and a spinning refresh icon while a page loads or refreshes (stale responses of a page you left never clear it).
- **Tooltips**: 350 ms hover delay (instant on keyboard focus, Esc closes), no flicker when moving across info icons.
- **Wide tables**: the identifying first column stays pinned with a scroll shadow and column snapping (Users, Model Armor, deployments); header rows follow the page when scrolling long tables.
- **Keyboard**: `/` search, `?` shortcut sheet, `G` + key page navigation, also listed in the account menu.
- **Toasts**: exit motion, pause on hover, at most three, optional action button.
- **Tables**: sort arrows only on the sorted column (others on hover/focus).
- **Modals, drawers and the command palette** close with a short exit motion (instant with reduced motion).
- **Empty charts**: icon, one line and a next step, at the chart's own height (no layout shift).
- **Accessibility**: skip link, brand selection colour, press feedback on icon buttons, reduced-motion honoured by every new animation.

## 2.6.0 — 2026-12-07

Full design, readability and latency pass over every page (Design System v5) and durable cold-start snapshots for every slow first-paint page. No installer, IAM or Terraform changes.

### Changed

- **Design System v5 (all 15 pages + sign-in)**: flat overview "AI budget & cap governance" card (no cards inside cards), progressive overview rendering with shape-matched skeletons (no layout shift), one-line KPI labels with sparklines beside the value, tabular numbers and Korean keep-all, WCAG AA secondary text in both themes, sentence-style card subtitles moved into (i) tooltips, shorter Korean page copy, stat strips instead of nested boxes, tables without inner vertical scroll and with horizontal scroll cues, focus rings and reduced-motion support, 2–3 column layouts kept at 1280 px and no horizontal overflow at 1024 px.
- **Telemetry Extensions** page height 13,424 px → ~5,200 px (three cards per group with "show n more"); **FinOps** pricing monitor collapsed to a one-line summary with a token / media switch (3,880 px → ~2,000 px); **AI Analyst** "how it works" collapsed.

### Added

- **Cold-start snapshots for slow pages**: overview, users, FinOps, model catalog and usage, Gemini Enterprise (summary, licenses, features, file uploads, dev tools), NotebookLM, Model Armor, agent deployments, gateways and traffic, enforcement, agent activity and available months answer a cold Cloud Run instance from the last good result at once (e.g. Users 13 s → ~2 s) and refresh in the background. Snapshots are per route (`aux/rs_<hash>.json`), only answer the first request of a cold process, and are invalidated for every instance by a shared generation bump on every caps write or settings change.

## 2.5.0 — 2026-12-07

Design System v4, a minimal sign-in page, instant AI budget & cap governance on cold instances, and a much simpler Chargeback tab (click-built organization, no credit allocation). No installer, IAM or Terraform changes; recommended with Caps API v1.5.1+.

### Added

- **Design System v4**: self-hosted Pretendard Variable (no external font CDN — works under VPC-SC / egress restrictions), slate neutrals, flat page headers, KPIs and cards, solid fills, Material chart palette, calmer motion and balanced KPI wrapping.
- **Click-based organization editor (Chargeback)**: build department / cost-center units and assign people, groups (Caps groups and IAM-discovered Google / Cloud Identity groups) and projects from lists the control plane already knows (`GET /api/v1/org/editor`, `POST /api/v1/org/save`, admin-only, CSRF-protected, server-side validation, optimistic concurrency). CSV import stays as an optional bulk path.
- **Durable route snapshots**: the last good answer of `/api/v1/governance/antigravity/status` and `/project-caps` is kept next to the settings document, so a cold Cloud Run instance renders the overview "AI budget & cap governance" card at once (measured 8.0 s → 1.1 s) and refreshes in the background. Snapshots are purged on every caps/settings write.

### Changed

- **Chargeback amounts follow the Regular quota billing toggle** (`governance.antigravity.exclude_included_quota`): regular quota included vs billed overage only. The weekly / monthly included-credit allocation was removed (months closed earlier keep their snapshot). The page now leads with the basis label, the organization card, three KPIs (total charged, people, unassigned) and one "charged amount" column.
- **Minimal sign-in page**: single centered card (ID / password, Google sign-in), no marketing panel or helper copy; the first-login password change keeps the same flow.

### Fixed

- **"Only part of the results is shown" on small workspaces**: workspaces with up to 12 projects are always scanned in full; larger organizations keep the bounded REST fan-out.

## 2.4.0 — 2026-12-07

Enterprise org-scale hardening (50–500+ projects), automatic hub Caps API v1.5.1 upgrade, mandatory first-login password change, and Antigravity / executive governance UX overhaul. Recommended with Caps API v1.5.1+.

### Added

- **Enterprise 50–500+ project scale hardening**: Raised `workspace.scope_max_projects` default from 300 to 500, added central `AUDIT_PROJECT` support with BigQuery `insertId` deduplication and `_PARTITIONTIME` upper bounds, bounded per-project REST fan-out across all 14 services (`base.rest_fanout_projects` + spoke negative cache), and added org-scale stress regression tests.
- **Automatic hub Caps API upgrade (`< v1.5.1 → v1.5.1`)**: `deploy.sh` detects older same-project hub Caps API deployments, rebuilds and updates the service & enforcer job with `DENY_ATTACHMENT=auto`, `WORKSPACE_TIMEZONE`, and `ORG_ID` while preserving `--no-invoker-iam-check`, `--clear-network`, and secrets.
- **First-login `admin` / `admin` with mandatory password change**: Fresh installs initialize `SERVICE_NAME-admin-password` to `admin` and enforce immediate password change (`302 /login?change_password=1`, API `403 password_change_required`, `POST /api/v1/auth/change-password`) before unlocking the dashboard; existing custom secrets are preserved on upgrade.
- **Executive Governance & Antigravity Command Center**: Regular-quota vs overage (`quotaBreakdown`/`costBasis`) visibility, GCP IAM / Cloud Identity group auto-discovery & inheritance, billing-free project hard caps tab, 3-step org-wide & spoke BigQuery onboarding wizard, 1-click Vertex logging enablement, custom date range pickers, hierarchical project/group drill-downs, and unified motion design.

### Fixed

- **VPC-SC / Private Worker Pool / DRS installer resilience**: `--vpc-network none` (`--clear-network`), Cloud Run transient NIC retries, non-interactive `gcloud` prompts, and service-account deployer guard.
- **Security & consistency**: Blocked SQL `FROM`-modifier / TVF allowlist bypass in AI Analyst, cross-instance settings/auth generation probe, project-filter token totals consistency (`all = Σ projects`), SWR caching on Caps BFF, and retired post-hoc `/api/v1/governance/antigravity/model-control` routes to `410 Gone`.

## 2.3.1 — 2026-12-02

Fixes from the full end-to-end review after the Caps API migration. Use it with Caps API v1.4.12 or later (v1.4.11 keeps working).

### Fixed

- Chargeback and the Antigravity monthly report no longer show a wrong "set metered_surfaces to antigravity" warning for people whose only other usage is unpriced (for example Gemini Enterprise rows with zero tokens). The advice appears only when the Caps API actually prices other surfaces; the sentences are pluralized and translated.
- A Cloud Scheduler call left by an older deployment to `POST /api/v1/governance/antigravity/enforce` now gets 410 Gone even when the Caps API is not configured (it got 503).
- Cost & FinOps (unit price list) and the model usage SKU breakdown show "Gemini Platform" instead of the former service names that Cloud Billing data still carries.
- The monthly budgets warning no longer says that saving syncs caps that exist only in the Caps API.
- `deploy.sh` explains a missing `CAPS_API_BASE_URL` on a machine without saved settings (pass `--caps-api-url` and `--caps-api-project`), in English and Korean.
- Korean UI: Caps API error messages, health check details, dry-run gate details, audit action names (Overview and Antigravity audit tables now show labels, raw ids in a tooltip), the chart series "Other" and the About tagline are translated. Copy that still described the retired marker roles now describes the Caps API deny policy.

### Changed

- In automatic mode, the exception editor, the per-person budget editors and the rule-removal confirmation say that saving or removing starts an enforcement run right away.
- README 16.2 lists `GET /api/v1/gemini-enterprise/dev-tools`.

## 2.3.0 — 2026-12-01

AI Control Plane now always uses the Caps API ([`gcp-ai-usage-caps-api`](https://github.com/ldu1225/gcp-ai-usage-caps-api)) for per-user usage, caps, blocks and enforcement. Install the Caps API first, then this release. See README section 8 and the upgrade recipe in README section 14.3.

### Changed

- Per-user usage, caps, blocks, review and exception rules, enforcement, model catalog usage and the price list come from the Caps API. AI Control Plane is a backend-for-frontend (BFF) over the public Caps API and calls it with a scoped API key (`usage:read`, `caps:read`, `caps:write`, `users:write`, `models:read`; never `admin`). The browser never talks to the Caps API.
- There is one enforcement engine: the Caps API. Its enforcer job holds IAM Deny Admin, and its scheduler and Pub/Sub usage-event pipeline enforce. **Run enforcement now** sends `POST /v1/caps/enforce` with `dryRun: false`.
- Users pages: the access state of everyone comes from the Caps API rows (`active` or `over_cap` → allowed, `suspended` or a time-limited manual block → capped, `block` → blocked, no row → allowed). When the Caps API cannot be read, the state is `UNKNOWN` with reason `CAPS_API_UNAVAILABLE`. Service accounts capped by the Caps API are shown read-only with a note. **Block all AI access** and **Restore AI access** act through Caps API blocks.
- The period preview and the month of the Antigravity billing report follow the Caps policy period and reset time zone.
- Credit budgets (D1), the review queue (D3) and organization unit budgets (D4) stay as BFF logic in AI Control Plane and act through Caps API block and unblock. Project budgets are synced to Caps project caps.
- Cost basis: per-person cost from the Caps API is a list-price estimate (or a contract price set in the Caps API) and is labeled as such. Invoiced cost with credits and discounts stays on the Cost & FinOps page.
- Local runs: `AUTH_MODE=local` no longer starts the in-process maintenance monitor unless `MAINTENANCE_MONITOR=1`, so a local run does not touch a live settings bucket.
- Unchanged: billing-export FinOps (invoiced cost with credits and discounts, services, SKUs, spikes), Gemini Enterprise, Gemini Notebook, Model Armor, Gemini Platform agents and Agent Gateway, telemetry routing, AI Analyst, IAP, OAuth and password access, and the maintenance scheduler (`SERVICE_NAME-maintenance`).

### Added

- `GET /api/v1/governance/antigravity/usage`: read-only past Antigravity usage from Caps API `GET /v1/usage/users?surface=antigravity` with one of `month=YYYY-MM` (last 24 months), `start`/`end` (at most 366 days) or `days=N` (1-365, default 30). Antigravity Controls has a period selector (current cap period, last 30 days, last 90 days, one of the last 6 months) and, when the current period is empty, **View last 30 days** and **View YYYY-MM** (last month) buttons; the monthly report has **View YYYY-MM report**.
- Antigravity Controls reads the last enforcement run (time, result, dry run) from the Caps API audit log (`GET /v1/audit-logs?action=caps.enforce`) for the enforcement and scheduler cards.
- Organization unit and project budget threshold alerts (D4) run as a maintenance task on the Caps API chargeback figures: once per threshold and month, recorded only after the webhook accepted the message (a failed delivery is retried on the next tick), skipped with a status note without the Caps API.
- `CAPS_API_BASE_URL` (flag `--caps-api-url`), required. Without it and the API key, the caps screens (Antigravity Controls status, rules, review, Run enforcement now, enforcement card and audit log; budgets; project caps; live chargeback months; access actions on the Users pages) answer HTTP 503 `caps_api_not_configured` with a remediation message. Overview, Users and Models keep working and show a `caps_api_not_configured` warning for the Antigravity part.
- `CAPS_API_PROJECT` (flag `--caps-api-project`), optional: the deployment issues the key with the Caps API bootstrap key (`POST /v1/admin/api-keys` with the scopes above) into the Secret Manager secret `SERVICE_NAME-caps-api-key`, which is reused on re-runs; `ROTATE_CAPS_API_KEY=1` issues a new one. The secret is mounted as `CAPS_API_KEY`.
- Deployment preflight: `GET /v1/health` and a key check with `GET /v1/caps/policy`.
- `GET /api/v1/health` has a Caps API check and a `capsApi` object (`configured`, `reachable`, `version`, `timezone`, `timezoneMismatch`); `GET /api/v1/bootstrap` returns the same object from the last check. The Caps API counts days in its own workspace time zone; a mismatch is reported once on the health page instead of on every page.
- Terraform variables `caps_api_base_url` and `caps_api_key_secret`, and `removed {}` blocks for the deleted resources.
- CI runs the unit suite a second time with a fresh monotonic clock (`tests/freshclock`).
- Upgrade tools: `scripts/acp_freeze_enforcement.sh` (freeze, then `--delete`) and `scripts/migrate_acp_to_caps.py` (dry run by default, `--apply`, `--apply-policy`).

### Removed

- The local enforcement engine: the allow-policy marker swap (`iam_allow_swap`), the IAM deny policy writer, the enforcement Cloud Run job, the enforcement scheduler, real-time Pub/Sub usage events, the Cloud Billing spend-cap engine and the caps drill (`scripts/caps_drill.py`). The old entry points answer `410 Gone`.
- Resources the deployment no longer creates: the service account `SERVICE_NAME-enforcer` and its grants; the Cloud Run job `SERVICE_NAME-enforcer` and its job IAM; the Cloud Scheduler job `SERVICE_NAME-enforcer` (and the older `SERVICE_NAME-enforce`); the scheduler service account `SERVICE_NAME-scheduler` when it was used only for enforcement; the Pub/Sub topic `SERVICE_NAME-agy-usage`, the subscription `SERVICE_NAME-agy-usage-push`, the log sinks `SERVICE_NAME-agy-usage` (hub and linked projects) with their `roles/pubsub.publisher` grants and the Pub/Sub agent's token creator grant; the organization roles `roles/iam.denyAdmin` (enforcer) and `roles/iam.denyReviewer` (runtime); the marker custom roles.
- Flags `--enforcement-backend`, `--deny-attachment`, `--enforcement-schedule`, `--no-enforcement-schedule`, `--realtime-enforcement`, `--no-realtime-enforcement`, `--enforcement-job-region` and `--grant-org-roles` are accepted with a warning and ignored.

### Security

- The runtime service account holds no IAM Deny role and no `roles/iam.roleAdmin`. `roles/resourcemanager.projectIamAdmin` stays for one more release only, to release leftover marker roles of the retired allow-policy swap and to give back roles removed by the old "block all AI access"; it will be removed in a later release.
- The Caps API key lives only in Secret Manager (`SERVICE_NAME-caps-api-key`), readable only by the runtime service account, and is read only from the `CAPS_API_KEY` environment variable. It is never printed, logged or stored in settings.

### Upgrade notes

- Existing deployments are not changed automatically. The deployment prints a notice that points to `scripts/acp_freeze_enforcement.sh --delete`.
- Order: install the Caps API; freeze ACP enforcement with `scripts/acp_freeze_enforcement.sh --apply`; migrate with `scripts/migrate_acp_to_caps.py --apply`; deploy this release with `--caps-api-url` (and `--caps-api-project`); run `scripts/acp_freeze_enforcement.sh --apply --delete`; then remove the IAM bindings listed in README section 14.3.

### Fixed

- On the first day of a new settlement period, Antigravity Controls no longer shows a false "no Antigravity token usage logs" banner: log collection is judged over the last 30 days (`telemetryDetected`, `lastActivityAt`, `recentRequests`, `recentUsers`).
- Times on Antigravity Controls (period, reset, last activity, last run) use the Caps policy reset time zone, matching the period boundaries the Caps API enforces.
- The Antigravity monthly report and chargeback list only people with Antigravity usage; people who used only other services, including Gemini Enterprise rows with requests but no tokens, are left out.
- The monthly report billing card no longer duplicates its table when the cost basis toggle is switched.
- Policy & operations tab: the token price reads "Caps API price list · N models" instead of `US$0.00`, the usage source reads "Caps API" instead of `caps_api`, and the Caps policy gate details are translated in Korean.

## 2.2.1 — 2026-11-26

Previous release. See the [GitHub release notes](https://github.com/ldu1225/ai-control-plane/releases/tag/v2.2.1).
