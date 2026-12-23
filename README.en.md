<div align="center">

<img src="docs/assets/logo.svg" alt="" width="56" height="56" />

# AI Control Plane

A governance console for generative AI usage, cost, security and access control across Google Cloud

Gemini Enterprise · Gemini Platform · Gemini Notebook · Antigravity · Model Armor · FinOps

[![CI Tests](https://github.com/ldu1225/ai-control-plane/actions/workflows/tests.yml/badge.svg)](https://github.com/ldu1225/ai-control-plane/actions/workflows/tests.yml)
[![Release](https://img.shields.io/badge/release-v2.11.2-18181B?style=flat-square)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-Apache%202.0-18181B?style=flat-square)](LICENSE)
[![Cloud Run](https://img.shields.io/badge/Google%20Cloud-Cloud%20Run-18181B?style=flat-square&logo=googlecloud&logoColor=white)](#3-quick-start-deploy-with-one-command)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-18181B?style=flat-square&logo=python&logoColor=white)](#2-architecture)

[한국어](README.md) &nbsp;|&nbsp; **English**

[Install](#install) &nbsp;·&nbsp; [Capabilities](#capabilities) &nbsp;·&nbsp; [Screens](#screens) &nbsp;·&nbsp; [Architecture](#2-architecture) &nbsp;·&nbsp; [Table of contents](#table-of-contents)

</div>

<br/>

<p align="center">
  <img src="docs/assets/screens/01-overview.png" alt="AI Control Plane overview" width="100%" />
</p>

## Overview

AI Control Plane runs as a Cloud Run service inside your own Google Cloud project and reads data where it already lives: audit logs, the billing export, Cloud Monitoring and the Discovery Engine API. Nothing is copied outside your project. Several projects can be viewed together or one at a time.

| Area | What it provides |
|---|---|
| Visibility | Gemini Enterprise, Gemini Notebook, Gemini Platform and Antigravity usage, per-model tokens and calls, multi-project status |
| Security | Model Armor prompt-injection and sensitive-data blocks (human input separated from automated runs), Agent Gateway authorization, idle-agent deprecation candidates |
| Governance | Bulk feature and model control for Gemini Enterprise apps, a console for Antigravity per-user cost and token caps and blocks enforced by the Caps API |
| Cost | Invoiced cost from the billing export, token-based estimates from official prices when no export is connected, chargeback by person, project and organization, spike root-cause analysis |
| Analysis | AI Analyst turns natural-language questions into verified read-only BigQuery SQL and answers with tables, charts and summaries |

> [!IMPORTANT]
> There is no sample data and no demo mode. Every value is read from the connected Google Cloud projects. Values that cannot be read are shown as `—` with the cause, never filled in. Without a billing export, costs are estimates (measured tokens × official public prices) and are labeled as such.

> [!NOTE]
> A management solution built to run in Google Cloud customer environments. It is not an officially supported Google product.

---

## Install

AI Control Plane leaves per-user usage, caps, blocks and enforcement to the **Caps API** ([`gcp-ai-usage-caps-api`](https://github.com/ldu1225/gcp-ai-usage-caps-api)). **Install the Caps API first, separately**, then install AI Control Plane and pass it the Caps API URL. Run in Cloud Shell or a macOS/Linux terminal.

> [!TIP]
> New to this? Start with the Caps API [quickstart guide](https://github.com/ldu1225/gcp-ai-usage-caps-api/blob/main/docs/quickstart.md) (Korean, with an English summary): which project to use as the hub, prerequisites (permissions, billing, Antigravity metadata logging), installing the Caps API, connecting this dashboard and the customer console each with its own key, and a 5-minute check.

```bash
# 1. Install the Caps API (primary project). Granting the organization roles for IAM Deny blocks needs an organization administrator.
bash <(curl -fsSL https://github.com/ldu1225/gcp-ai-usage-caps-api/raw/main/scripts/install.sh) \
  --project YOUR_PROJECT_ID --grant-org-roles

# 2. Install AI Control Plane (add --link-projects to combine several projects)
bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh) \
  --project YOUR_PROJECT_ID \
  --caps-api-url https://CAPS_API_URL --caps-api-project YOUR_PROJECT_ID
```

The AI Control Plane installer enables APIs, checks billing, creates a dedicated service account with least-privilege IAM, the settings bucket, the BigQuery audit log sink, Data Access logs and Gemini Enterprise prompt logging, issues the Caps API key into Secret Manager, builds the container, deploys Cloud Run, and sets up the maintenance Cloud Scheduler job. Before it deploys, it checks that the Caps API answers (`GET /v1/health`) and that the key can read the policy (`GET /v1/caps/policy`).

[![Open in Cloud Shell](https://gstatic.com/cloudssh/images/open-btn.svg)](https://ssh.cloud.google.com/cloudshell/editor?cloudshell_git_repo=https://github.com/ldu1225/ai-control-plane.git&cloudshell_tutorial=TUTORIAL.md)

For the multi-project hub, read-only mode (`--read-only`), the Caps API connection (`--caps-api-url`, `--caps-api-project`) and organization-policy handling, see [3. Quick start](#3-quick-start-deploy-with-one-command).

---

## Capabilities

| Page | Description |
|---|---|
| Overview | Active users, prompts, model tokens, net cost, Model Armor blocks, registered agents, Gemini Notebook and Antigravity key metrics and trends |
| Gemini Enterprise | Usage and license seats, a feature-switch and model-selection matrix for every app (bulk changes with review), AI developer tools and Antigravity allowed models |
| Gemini Notebook | Notebook, user and prompt activity from Data Access audit logs |
| Agent Gateway · Registry · Deployments | Gateway inventory and authorization policy, a unified agent catalog, Agent Engine runtimes, revisions, evaluations and traces |
| Model Armor | Verdict trends, blocks by filter, events by application and user |
| Models & Tokens | Models discovered from billing SKUs, Cloud Monitoring and Antigravity logs, with input, output and cached tokens and cost |
| Cost & FinOps · Chargeback | Cost by service and SKU, credits, official price and exchange-rate sync, spike analysis, allocation by person, project and organization with monthly close |
| Users & Access · Antigravity Controls | User 360 view, per-user period caps, blocks and exception rules enforced by the Caps API, review queue, monthly reports |
| Telemetry Extensions · AI Analyst | Automatic profiling of existing logs with cost-controlled routing, natural-language BigQuery analysis |

Shared: project switcher (all or one), light and dark themes, Korean and English, command palette (Ctrl/Cmd+K), date range, table search, sort and CSV export, data source status.

---

## Demo film: Gemini governance in a customer console through the REST API alone

![Gemini governance REST API live demo (8:21)](docs/assets/video/gov-demo-poster.jpg)

Shot on a live environment with full identifier redaction: the [`gcp-ai-usage-caps-console`](https://github.com/ldu1225/gcp-ai-usage-caps-console) customer governance console tracks both **Google Gemini** and **Anthropic Claude Opus 5.5** usage and official-SKU costs across hub and spoke projects using only the Caps REST API (`v1.4.3`, zero proxy, zero Cloud Billing permissions), then blocks real model calls with IAM Deny (HTTP 403) and restores them. It covers the architecture, the six areas of the API spec (75 paths / 100 operations / 27/27 live E2E PASS), a console tour (usage ledger & billing-free policies tab), five live cases (instant block, user budget overrun with G1–G7 gates, real-time Anthropic `claude-opus-5-5` forbidden-model 403 block, Org Policy impact preview on Claude, and the `v1.4.3` billing-free project monthly hard cap `403 → lift → 200`), plus cost and audit logs. Korean narration with subtitles.

The video (MP4, 80 MB) is served from the engagement hub because of repository size limits. The author's demo environment URLs are not published in the repository; ask your contact for the link.

Public showcase (demo environment, ask your contact for the link): (home, AI Control Plane, Caps API and both films only, for sharing outside the team; decks, demo, design and discovery documents stay on the internal hub.)

---

## Screens


<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/assets/screens/02-gemini-enterprise.png" alt="Gemini Enterprise features and model selection" width="100%" />
      <p><b>Gemini Enterprise feature management</b><br/><sub>Compare and bulk-edit model selection across every app</sub></p>
    </td>
    <td width="50%" valign="top">
      <img src="docs/assets/screens/03-agent-gateway.png" alt="Agent Gateway" width="100%" />
      <p><b>Agent Gateway</b><br/><sub>AI API traffic, callers, authorization decisions and IAP access policy</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/assets/screens/04-model-armor.png" alt="Model Armor" width="100%" />
      <p><b>Model Armor</b><br/><sub>Prompt-injection and sensitive-data blocks by filter</sub></p>
    </td>
    <td width="50%" valign="top">
      <img src="docs/assets/screens/05-models-tokens.png" alt="Models and tokens" width="100%" />
      <p><b>Models & Tokens</b><br/><sub>New models discovered automatically, tokens and cost per model</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/assets/screens/06-finops-ai.png" alt="Cost and FinOps" width="100%" />
      <p><b>Cost & FinOps</b><br/><sub>Daily cost, service share, credits and spike detection</sub></p>
    </td>
    <td width="50%" valign="top">
      <img src="docs/assets/screens/07-antigravity-caps.png" alt="Antigravity Controls" width="100%" />
      <p><b>Antigravity Controls</b><br/><sub>Per-user model cost, cap usage, settlement period and enforcement mode</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/assets/screens/08-telemetry-extensions.png" alt="Telemetry Extensions" width="100%" />
      <p><b>Telemetry Extensions</b><br/><sub>Existing logs discovered automatically, BigQuery routing within a volume budget</sub></p>
    </td>
    <td width="50%" valign="top">
      <img src="docs/assets/screens/09-access-control.png" alt="Settings, access control" width="100%" />
      <p><b>Access control</b><br/><sub>Accounts and roles, Google sign-in methods (IAP, OAuth client)</sub></p>
    </td>
  </tr>
</table>

<details>
<summary><b>Feature tour video (2:52, previous UI)</b></summary>

<br/>

<a href="https://github.com/ldu1225/ai-control-plane/releases/download/v2.2.1/AI_Control_Plane_Feature_Tour.mp4">
  <img src="docs/assets/video-poster-en.png" alt="AI Control Plane feature tour" width="720" />
</a>

[Full video (1080p, Korean narration and subtitles)](https://github.com/ldu1225/ai-control-plane/releases/download/v2.2.1/AI_Control_Plane_Feature_Tour.mp4) &nbsp;·&nbsp;
[Subtitles (.srt)](https://github.com/ldu1225/ai-control-plane/releases/download/v2.2.1/AI_Control_Plane_Feature_Tour.srt) &nbsp;·&nbsp;
[Release notes (v2.2.1)](https://github.com/ldu1225/ai-control-plane/releases/tag/v2.2.1)

| Time | Chapter |
|---|---|
| `0:00` | Introduction |
| `0:17` | Sign-in and access control |
| `0:23` | Overview |
| `0:36` | Gemini Enterprise |
| `0:46` | Gemini Notebook |
| `0:51` | Agent Gateway |
| `0:57` | Agent Registry |
| `1:03` | Agent deployments |
| `1:08` | Model Armor |
| `1:19` | Models & Tokens |
| `1:30` | Cost & FinOps |
| `1:39` | Users & Access |
| `1:46` | Antigravity Controls |
| `2:04` | Telemetry Extensions |
| `2:13` | Widgets |
| `2:17` | AI Analyst |
| `2:28` | Settings |
| `2:34` | Deployment |

</details>

---

## Table of contents

1. [What you can do](#1-what-you-can-do)
2. [Architecture](#2-architecture)
3. [Quick start: deploy with one command](#3-quick-start-deploy-with-one-command)
4. [All deploy.env settings](#4-all-deployenv-settings)
5. [Sign-in and permissions](#5-sign-in-and-permissions)
6. [Connecting data sources](#6-connecting-data-sources)
7. [Features and calculation methods by page](#7-features-and-calculation-methods-by-page)
8. [Antigravity per-user caps and suspension](#8-antigravity-per-user-caps-and-suspension)
9. [Configuration structure (config.yaml, environment variables, UI settings)](#9-configuration-structure-configyaml-environment-variables-ui-settings)
10. [Deploying with Terraform (optional)](#10-deploying-with-terraform-optional)
11. [Running locally](#11-running-locally)
12. [Security model](#12-security-model)
13. [Costs](#13-costs)
14. [Operations and troubleshooting](#14-operations-and-troubleshooting)
15. [Removal](#15-removal)
16. [Developer guide](#16-developer-guide)
17. [License](#17-license)

---

## 1. What you can do

### 1.1 Design principles

| Principle | Meaning |
|---|---|
| Measured data only | No sample values or demo data are ever injected. Without a billing export, measured token usage is valued with official Google Cloud public pricing (explicitly badged as estimated cost); unreadable metrics are shown as `—` with the cause. |
| No hardcoding | Model lists and versions are not kept in code. Models are discovered automatically from billing SKUs, Cloud Monitoring and Antigravity logs, so new models such as Gemini 4 Carbon and Gemini 4 Argon are tracked without a new deployment. |
| Schema-adaptive | BigQuery tables and columns are checked with `INFORMATION_SCHEMA`, and only the ones that exist are queried. Both date-sharded tables and partitioned tables are supported. |
| Everything can be turned on or off | Modules, models and connectors are turned on or off individually. Disabled modules do not query their data sources. |
| Safety first for controls | Antigravity cap enforcement happens in one place only, the Caps API (dry runs, safety gates, audit log), and every change the dashboard sends to it is audited with the administrator and the Caps API request id. |
| Least privilege | Read features use only read roles. IAM write roles are granted only when control features are turned on, and no IAM Deny role is granted. Service account keys are not used; the Caps API is called with a scoped API key. |

### 1.2 Modules

| Menu | Module ID | Features | Data sources |
|---|---|---|---|
| Overview | `overview` | Overall KPIs with change vs the previous period, spend trend, tokens by model, security posture, agent lifecycle, recent governance actions | Each module |
| Gemini Enterprise | `gemini_enterprise` | Active users, prompts, calls per agent, license seat assignment and idle seats, uploaded files. **Feature management**: a matrix of every app's feature switches across all projects and locations, app-to-app comparison and bulk changes to many apps (review, then apply; audit logged) | BigQuery (Gemini Enterprise logs), Discovery Engine API (`engines.list`, `engines.patch`) |
| Gemini Notebook | `notebooklm` | Active notebooks, users, prompts | BigQuery `cloudaudit_googleapis_com_data_access` |
| Agent Gateway | `agent_gateway` | Gateway inventory and governance posture, create/update/delete, Identity-Aware Proxy access authorization setup and audit-only ↔ enforced switching, bound workloads (Agent Runtime and Gemini Enterprise), gateway request/authorization/MCP traffic, AI API audit calls | Network Services API, Network Security API, Cloud Logging, Cloud Monitoring, BigQuery audit logs |
| Agent Registry | `agent_registry` | Unified catalog of Agent Engine and Gemini Enterprise agents, idle agents and deprecation candidates, creation history | Gemini Platform API, Discovery Engine API, audit logs |
| Deployments | `agent_deployments` | Agent Engine runtimes, runtime identities (service accounts), invocation volume, model usage by identity, runtime cost. Per-agent details (telemetry, models and tools, traces, topology, revisions, evaluation, playground) | Gemini Platform API, audit logs, billing export, Cloud Monitoring, Cloud Trace |
| Model Armor | `model_armor` | Verdicts over time, matched filters, blocks by application and user, event details | BigQuery `modelarmor_googleapis_com_sanitize_operations` |
| Models & Tokens | `model_usage` | Automatic model discovery, input/output/cached tokens per model, invocations, error rate, cost, catalog management | Cloud Monitoring, billing export, Antigravity logs, public price list |
| Cost & FinOps | `finops` | Gross cost, credits, net cost, cost by service/SKU or per-model token cost estimate, daily `00:00` (configurable) official pricing & multi-currency FX sync with change alerts, spike detection and AI root-cause analysis | Billing export or Token-Based Reverse Cost Estimation (Cloud Billing Catalog API + official pricing docs + live FX) |
| Chargeback | `chargeback` | Antigravity usage cost and seat cost allocated by person, project and organization unit (built by clicking, with group assignment; CSV optional), following the Regular quota billing toggle, unassigned list, month close (immutable snapshot, optional BigQuery copy), monthly unit and project budgets, project hard caps | Caps API billing ledger (`/v1/billing/users`, same ledger as the monthly usage report) and project caps (`/v1/caps/projects`), Discovery Engine license API, Resource Manager project labels |
| Users & Access | `users` | 360-degree user view (usage across all services), Antigravity access state, Antigravity allow and disallow, blocking and restoring all AI access (all through the Caps API) | All sources, Caps API |
| Antigravity Controls | `antigravity` | Caps API console: per-user period caps (cost/token/request) or credit caps, automatic suspension or manual review, exception rules, review queue, settlement periods, Run enforcement now, monthly usage report, audit log. Agent activity in your cloud | Caps API, Cloud Logging or BigQuery (agent activity audit logs) |
| Telemetry Extensions | `telemetry` | Dynamic schema/field-stats + Gemini profiling of logs and tables, multi-log group bundling dashboards, and cost-controlled Log Router -> BigQuery routing (sampling, min severity, exclusions, retention, daily GiB caps with auto-pause/resume) | BigQuery, Cloud Logging, Cloud Monitoring, Gemini on Gemini Platform |
| AI Analyst | `analyst` | Natural language questions, validated read-only SQL, result tables and charts, summaries | BigQuery, Gemini on Gemini Platform |

Common features: light/dark theme, Korean/English switching, unified multi-project selector (`All Projects` or per-project filter), currency switch on the cost pages (USD and the display currency), command palette (Ctrl/Cmd+K), date range selection (presets and custom range), table search/sort/CSV export, data source health panel.

Credits are shown only when the billing export contains actual credit rows. Gemini Code Assist and Duet AI SKUs are excluded from all totals.

---

## 2. Architecture

### 2.1 Components

```mermaid
flowchart LR
  user["Administrator browser"] --> login["/login (Google account sign-in)"]
  login --> run["Cloud Run: AI Control Plane"]
  bridge["Cloud Run: sign-in bridge (IAP)"] -. "Signed confirmation valid for 2 minutes" .-> run
  login -. "Sign in with Google" .-> bridge
  run --> bq["BigQuery: audit log dataset, billing export"]
  run --> logging["Cloud Logging API"]
  run --> monitoring["Cloud Monitoring API"]
  run --> de["Discovery Engine API"]
  run --> agentplatform["Gemini Platform API: Agent Engine, Gemini"]
  run --> rm["Resource Manager / IAM API"]
  run --> catalog["Cloud Billing Catalog API (public price list)"]
  run --> gcs["Cloud Storage: settings store"]
  run --> sm["Secret Manager: session signing key, initial admin password, Caps API key"]
  sink["Log Router sink: AI logs"] --> bq
  sched["Cloud Scheduler: maintenance (every 15 min)"] -- "OIDC token" --> run
  run -- "REST, scoped API key" --> caps["Caps API (gcp-ai-usage-caps-api)"]
  caps --> capsenf["Caps API: enforcer job, scheduler, Pub/Sub usage events"]
  capsenf -- "Deny Admin (Caps API enforcer job only)" --> deny["IAM deny policy"]
```

- **Single container**: A Python standard library HTTP server serves both the static SPA (`src/web`) and the REST API (`/api/v1`). There is no web framework and no frontend build step, so the code is easy to audit and change. There are 6 runtime dependencies (`requirements.txt`).
- **Frontend**: A dependency-free ES module SPA. It does not use `innerHTML` and renders only with text nodes.
- **Data access**: BigQuery is used only with parameterized queries, and every query has a cost cap set with `maximum_bytes_billed`. REST APIs are called with Application Default Credentials (the runtime service account) and a quota project header.
- **Caps API (BFF)**: Per-user usage, caps, blocks, review and exception rules, enforcement, model usage and the price list are always read from and written to the Caps API. AI Control Plane is a backend-for-frontend (BFF) over the public Caps API and calls it with a scoped API key (`usage:read`, `caps:read`, `caps:write`, `users:write`, `models:read`; never `admin`). The browser never talks to the Caps API. There is one enforcement engine, the Caps API: only its enforcer job holds IAM Deny Admin, and its scheduler and Pub/Sub usage-event pipeline enforce ([Section 8](#8-antigravity-per-user-caps-and-suspension)).
- **Settings store**: Settings changed in the UI, budgets and the organization tree are saved to a Cloud Storage bucket. Only the changes are saved. Multiple instances re-read them every 30 seconds to stay consistent. Personal widget layouts are saved in the same bucket under `users/`, one document per person, named by a hash rather than the email address.
- **Cache**: A TTL cache per endpoint and query parameters is used (120 seconds by default). It is invalidated immediately when settings change. Caps API reads are cached for 60 seconds and dropped after every write sent to the Caps API.
- **Scheduled work**: Cloud Scheduler calls maintenance (`SERVICE_NAME-maintenance`, every 15 minutes by default: daily official pricing and FX sync, telemetry routing budget guard) with OIDC tokens. AI Control Plane no longer has a cap enforcement schedule, an enforcement job or a real-time Pub/Sub path.

### 2.2 Repository structure

```text
.
|-- deploy.env.example          # deployment settings template (optional — CLI flags work directly)
|-- TUTORIAL.md                 # Open in Cloud Shell interactive walkthrough
|-- CHANGELOG.md                # changes per release
|-- config.yaml                 # default settings (placeholders only)
|-- config.local.yaml.example   # local development settings template (copy to config.local.yaml, excluded from Git)
|-- requirements.txt            # pinned dependencies
|-- Dockerfile                  # container image that runs as a non-root user
|-- .dockerignore, .gcloudignore
|-- scripts/
|   |-- install.sh              # one-click / one-command bootstrap installer (single or multi-project hub)
|   |-- prepare.sh              # before deployment: start collecting logs (sink, Data Access, Gemini Enterprise logs)
|   |-- deploy.sh               # one-command resilient deployment (from empty project to live readiness probe)
|   |-- teardown.sh             # deletes the deployed resources
|   |-- test.sh                 # all offline checks, optional live checks (16.1)
|   |-- acp_freeze_enforcement.sh # upgrade: freeze and delete the enforcement of earlier releases (14.3)
|   |-- migrate_acp_to_caps.py  # upgrade: move exceptions, suspensions and budgets to the Caps API (14.3)
|   |-- lib/common.sh           # shared automation helpers for install.sh, prepare.sh and deploy.sh
|   |-- prepublish_scan.py      # release gate: secrets and deployment identifiers (also runs in CI)
|   `-- git-hooks/pre-push      # opt-in hook that runs the scan before every push
|-- terraform/                  # Terraform deployment (IAP mode, optional)
|-- src/
|   |-- backend_server.py       # entry point
|   |-- controlplane/           # backend
|   |   |-- app.py              # route registration and server startup
|   |   |-- config.py           # defaults, layered loading, settings validation
|   |   |-- auth.py             # Google sign-in, sign-in bridge, sessions
|   |   |-- security.py         # auth modes, IAP/OIDC verification, permissions, rate limiting, PII masking
|   |   |-- identity.py         # principal identities (Google accounts, workforce identities, service accounts)
|   |   |-- httpkit.py          # response envelope, security headers, CSRF, static files
|   |   |-- schema.py           # schema-adaptive BigQuery access
|   |   |-- settings_store.py   # settings store (gcs, file, memory)
|   |   |-- caps_client.py      # Caps API client (standard library, TLS 1.2+, no redirects, cache)
|   |   |-- gcp.py, ai.py, cache.py, timeutil.py
|   |   `-- services/           # per-module services
|   |       |-- caps_governance.py # Antigravity Controls and every write through the Caps API (D1, D3, D4 included)
|   |       |-- caps_usage.py, caps_chargeback.py, caps_budgets.py   # Caps API usage, billing ledger, project caps
|   |       |-- governance.py   # Antigravity cap policy helpers (settlement periods, rule validation, credit ledger)
|   |       |-- budgets.py      # unit and project budgets
|   |       |-- chargeback.py, org_model.py   # chargeback, organization tree (click editor, optional CSV)
|   |       |-- scope.py        # workspace scope (projects, folders, organization)
|   |       |-- agent_detail.py, agent_gateway.py, users.py, maintenance.py, pricing_sync.py
|   |       `-- ...             # the other modules (gemini_enterprise, telemetry, analyst and more)
|   `-- web/                    # frontend SPA (index.html, login.html, assets/)
|       `-- assets/fonts/       # Google Sans Flex web font and OFL.txt (section 17)
|-- eval/analyst/               # AI Analyst golden dataset and evaluation harness (16.1)
|-- tests/unit/                 # unit tests (1,000+)
|-- tests/freshclock/           # CI helper that reruns the unit tests with a fresh monotonic clock (time.monotonic() near 0)
`-- .github/workflows/tests.yml # unit tests, prepublish scan and dataset validation on every push
```

---

## 3. Quick start: deploy with one command

### 3.1 Prerequisites

| Item | Details |
|---|---|
| Google Cloud project | Any Google Cloud project **ID** (lowercase letters, digits and hyphens — not the display Name), including a brand-new empty project. If billing is not linked yet, the installer automatically links a single open billing account or sibling folder billing account (or pass `--billing-account ID`). |
| Permissions | Project `Owner` on the deploying account (or `Project IAM Admin` — missing operational deployment roles are self-bootstrapped automatically). When linking secondary projects (`--link-projects`), having IAM/admin access on those projects lets the installer grant cross-project read roles and enable log routing automatically. AI Control Plane needs no organization role. |
| Caps API | The URL of the Caps API (`gcp-ai-usage-caps-api`) **installed first** (`--caps-api-url`, `CAPS_API_BASE_URL`, https). With `--caps-api-project` (`CAPS_API_PROJECT`) the deployment issues the API key with the Caps API bootstrap key and stores it in the Secret Manager secret `SERVICE_NAME-caps-api-key`; the deploying account must then be able to read the bootstrap key secret (`gcp-ai-usage-caps-api-bootstrap-key`) in the Caps API project. The organization roles for IAM Deny blocks (an organization is required) belong to the Caps API installation ([Section 8](#8-antigravity-per-user-caps-and-suspension)). |
| Environment | **Google Cloud Shell recommended** (`gcloud`, `bq`, `python3`, `git` and `docker` are pre-installed). Works identically on macOS and Linux. |

### 3.2 Deploy (One-click / One-liner)

**Option A — Interactive wizard in Cloud Shell (zero config editing; picks host project & optional linked projects by menu number)**
```bash
bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh)
```

**Option B — Single-project unattended deployment**
```bash
bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh) \
  --project my-project-1 --admins admin@example.org --viewers viewer@example.org \
  --caps-api-url https://CAPS_API_URL --caps-api-project my-project-1
```
*(When `--admins` is omitted, the active `gcloud` account becomes the initial administrator.)*

**Option C (Recommended for multi-project orgs) — Unified Multi-Project Hub (1 Cloud Run dashboard monitoring multiple projects together)**
```bash
bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh) \
  --project my-hub-project \
  --link-projects my-project-2,my-project-3 \
  --admins admin@example.org --viewers viewer@example.org \
  --caps-api-url https://CAPS_API_URL --caps-api-project my-hub-project
```
- Deploys **one** Cloud Run dashboard in `my-hub-project`, grants its runtime service account least-privilege read roles on `my-project-2` and `my-project-3`, configures same-region BigQuery audit log sinks on the linked projects so `UNION ALL` queries work seamlessly, and aggregates all projects in the header project selector (`All Projects` or individual project filter).
- Even without `--link-projects`, other projects that the runtime service account can read are discovered automatically (at most 25 projects in total; `SCAN_ALL_PROJECTS=true` by default; pass `--no-auto-discover-projects` to restrict strictly to `--link-projects`).
- Need **completely isolated Cloud Run dashboards** per project instead of one shared hub? Use `--projects proj-a,proj-b`.
- If an older `~/ai-control-plane` clone or broken `deploy.env` exists in Cloud Shell, `install.sh` automatically updates or re-clones it cleanly, backs up `deploy.env` to `deploy.env.bak` and keeps the per-project settings snapshots (`deploy.<PROJECT_ID>.env`).

**Option D — Clone and run directly with CLI flags or `deploy.env`**
```bash
git clone https://github.com/ldu1225/ai-control-plane.git
cd ai-control-plane

scripts/deploy.sh --project my-hub-project --link-projects my-project-2,my-project-3 --admins admin@example.org
# or copy deploy.env.example -> deploy.env and run scripts/deploy.sh
```

What the script automates end-to-end on a brand-new project:

| Step | Details |
|---|---|
| 0. Preflight & billing | Bootstraps foundational control-plane APIs, verifies or self-grants missing caller IAM roles, verifies or auto-links Cloud Billing, checks organization policies and VPC Service Controls ([14.4](#144-customer-project-preflight-organization-policies-vpc-service-controls)), and checks the Caps API (`GET /v1/health`, and `GET /v1/caps/policy` with the key). |
| 1. APIs & service agents | Enables Cloud Run, Cloud Build, Artifact Registry, BigQuery, Logging, Monitoring, Cloud Trace, Discovery Engine, Gemini Platform, Model Armor, Storage, Secret Manager, IAP, Cloud Scheduler and more, and provisions the Google-managed service agents (`service-PROJECT_NUMBER@...`) immediately. |
| 2. Settings bucket | Creates a private (public access prevention), versioned Cloud Storage bucket. |
| 3. Dedicated service accounts & IAM | Creates the runtime SA, the sign-in bridge SA, and a **dedicated Cloud Build SA** (never the Compute Engine default SA), each with least-privilege roles including `CustomAiControlPlaneLicenseReader` ([6.6](#66-runtime-service-account-permissions)). With the control features (`ENABLE_GOVERNANCE_ACTIONS=true`, the default) it creates the Gemini Enterprise feature manager role (`CustomAiControlPlaneGeFeatureManager`) and the Agent Gateway manager custom role (`CustomAiControlPlaneGatewayManager`), ; when a custom role cannot be created it reports the cause and the feature that stays off, and never grants a broader editor role in its place. `roles/resourcemanager.projectIamAdmin` is not granted by default (only with `GRANT_PROJECT_IAM_ADMIN=true`; a binding from an earlier install is kept and the command that removes it is shown). It neither creates nor grants IAM Deny roles, `roles/iam.roleAdmin` or marker roles. It grants read roles (and `CustomAiControlPlaneGeFeatureManager` when control features are enabled) on `--link-projects` projects and auto-detects a BigQuery billing export table. |
| 4. Container image | Creates the Artifact Registry repository and builds with Cloud Build as the dedicated builder SA (falls back from regional to global Cloud Build, then to Cloud Shell or local Docker). |
| 5. Secrets | Creates the session signing key, a random initial password for the built-in `admin` account, the slot for an OAuth client secret connected later in the UI (`google` and `password` modes) and the Caps API key (`SERVICE_NAME-caps-api-key`: issued with the bootstrap key when `CAPS_API_PROJECT` is set, reused on re-runs, issued again with `ROTATE_CAPS_API_KEY=1`), in Secret Manager and compliant with `constraints/gcp.resourceLocations`. |
| 6. Data sources | Creates the BigQuery dataset (`ge_analytics`) and the partitioned Log Router sink, **enables Data Access audit logs of the AI services**, turns on **Gemini Enterprise usage + prompt/user logging** for every app, onboards `--link-projects` projects (when permitted), and auto-detects the organization name and Gemini Platform endpoints. |
| 7. Cloud Run & sign-in fallbacks | Deploys the IAP sign-in bridge and the dashboard, and sets the Caps API URL (`CAPS_API_BASE_URL`) and key (`CAPS_API_KEY`, mounted from the secret) on the dashboard. Under domain restricted sharing or policies that block unauthenticated entry it falls back automatically: `--no-invoker-iam-check` -> `--allow-unauthenticated` -> **Direct Cloud Run IAP** or built-in ID/password sign-in. |
| 8. Schedule & readiness | Creates the Cloud Scheduler maintenance job (`SERVICE_NAME-maintenance`, every 15 minutes: daily official pricing and FX sync at `00:00` (configurable), telemetry BigQuery route budget guard with next-day auto-resume), checks the live response (`HTTP 200/302/401`) and prints the sign-in URL, the command that reads the admin password and the Antigravity readiness. In IAP mode the scheduler job that calls the dashboard is not created. Enforcement resources of earlier releases (enforcement scheduler and job, `SERVICE_NAME-agy-usage` topic, subscription and sinks) are not deleted; the deployment prints a notice that points to `scripts/acp_freeze_enforcement.sh --delete` ([14.3](#143-upgrading)). |

- **Safe to re-run (idempotent).** Creates what is missing and updates what exists.
- On each deployment `install.sh` saves the settings in a git-ignored per-project snapshot, `deploy.<PROJECT_ID>.env` (region, administrators and viewers, linked projects in `SCAN_PROJECTS`, and the flags you gave). A later run of `install.sh` or `scripts/deploy.sh --project PROJECT_ID` uses the saved values unless a flag gives a new one. Only `install.sh` saves new values, and lines you added to the file by hand are kept ([14.3](#143-upgrading)).

### 3.3 First sign-in

1. Open `/login` at the printed URL and select **Sign in with Google** (or sign in directly through Google IAP when Direct Cloud Run IAP was selected automatically).
2. Accounts in `--admins` (`ADMIN_EMAILS`) sign in as administrators immediately; accounts in `--viewers` (`ALLOWED_USERS`) sign in as viewers immediately.
3. Additional users or domains can be added anytime in **Settings > Access control**.
4. On a fresh deployment (while the `SERVICE_NAME-admin-password` secret has no enabled version), the installer generates a **random one-time initial password** for the built-in `admin` account (starts with `acp-init-`, 41 characters) and stores it only in Secret Manager. The value is never printed to the terminal or the install report; read it with the command shown in the install summary (`gcloud secrets versions access latest --secret=SERVICE_NAME-admin-password --project=PROJECT_ID`). The first sign-in with it enforces a password change at `/login?change_password=1` before any dashboard or API access (`403 password_change_required`). Once a new password (8+ characters) is set, the initial password is never accepted again and its secret version is retired. There is no well-known default password (`admin`/`admin`). A deployment whose secret already holds a value keeps it untouched on upgrade; if an earlier installer's `admin` is still there and was never changed, the installer warns and shows the command that replaces it. Organizations where Google sign-in is unavailable use this account for the first sign-in.

### 3.4 Post-deployment checks

1. Use the **workspace switcher** at the top left (`All projects · N` under the product name) to narrow the view to the primary project, a linked project or a discovered project, or to view **All projects** together. While one project is selected, a project chip appears next to each page title; select it to show every project again.
2. Select the **Data sources** icon on the right of the top bar (its dot shows the status) to check connection status. Red items show the cause (permission, missing table and so on).
3. Even before a BigQuery Billing Export table is connected, **Overview**, **Models & Tokens** and **Cost & FinOps** show estimated costs from measured token usage, official Google Cloud pricing and synced exchange rates. When you later connect the billing export in **Settings > Workspace and data sources**, they switch automatically to invoiced SKU costs and credits.
4. If you created a new audit log sink, each BigQuery table is created when its first log entry arrives, so some metrics can stay empty for the first minutes to hours.
5. Check that the **Caps API** item of the data sources panel (health page) is connected, and its version and time zone ([8.6](#86-when-the-caps-api-is-not-configured-or-unreachable)).
6. To use Antigravity per-user caps, follow [Section 8](#8-antigravity-per-user-caps-and-suspension).

### 3.5 Start collecting logs before deployment (optional)

Logs are collected from the moment they are turned on. To turn on log routing before deploying the dashboard, run one command in Cloud Shell:

```bash
bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh) \
  --prepare-only --project PROJECT_ID
```

| Step | Details |
|---|---|
| 1. Enable APIs | Logging, BigQuery, Monitoring, Discovery Engine, Gemini Platform, Model Armor and service identities |
| 2. Log routing | Creates the BigQuery dataset (`ge_analytics`) and the Log Router sink (`ai-control-plane-ai-logs`) ([6.1](#61-audit-log-sink-bigquery)). Antigravity logs are included automatically. |
| 3. Gemini Enterprise usage & prompt logs | Turns on observability (usage logs and user/prompt logging) by default for every Gemini Enterprise app in `global`, `us` and `eu` ([6.3](#63-gemini-enterprise-logs)). |
| 4. Data Access audit logs | Enables Data Access audit logs (`ADMIN_READ`, `DATA_READ`, `DATA_WRITE`) of 5 AI services (Gemini Platform, Discovery Engine (Gemini Enterprise and Gemini Notebook), Model Armor, Antigravity, Gemini Data Analytics) by default ([6.2](#62-data-access-audit-logs); pass `--no-data-access-logs` to skip). |
| 5. Check | Shows whether Gemini Enterprise, Model Armor and Antigravity logs arrived in the last 30 days. |

- Safe to re-run, and `--dry-run` previews changes first. Pass `--projects proj-a,proj-b` (or `--project hub --link-projects spoke-a,spoke-b`) to prepare multiple projects at once.
- When you later run `install.sh` or `scripts/deploy.sh`, it reuses the dataset and sink automatically.
- `--prepare-only` uses only the log collection flags (`--dataset`, `--dataset-location`, `--ge-locations`, `--service-name`, `--[no-]data-access-logs`, `--[no-]log-prompts`), ignores the other deployment flags and saves no settings snapshot.

---

### 3.6 Install report and preflight (`--preflight-only`)

Every run of the installer (success, preflight blockers or an error in the middle) leaves **`install-report-YYYYMMDD-HHMM.md`** in the directory it was started from and prints a short summary. What the scripts can fix or work around themselves (granting deployment roles, domain restricted sharing, Binary Authorization, build path fallbacks, IAM propagation retries) is handled automatically; only what is left goes into the report: status, what was handled automatically, every blocker with cause, impact, owner (installer, project owner, organization policy admin, VPC-SC admin, network admin, billing admin), the exact gcloud fix with real values and how to verify it, request mail drafts grouped by owner, the re-run command with the original arguments (secrets masked) and how far the run got (nothing created, or up to which step; `scripts/teardown.sh`).

To get approvals before install day, run the read-only preflight (exit 0 ready, 1 warnings or checks that could not be verified, 2 blocked). A check that cannot be decided (no read access) is never reported as passed; it is listed as "could not be verified" with the command that verifies it. Follow-up commands in the report pin the release that was installed (`ACP_REF=vX.Y.Z ... /raw/vX.Y.Z/scripts/install.sh`), not `main`.

> **Constrained environments** (organization policies, VPC Service Controls, least-privilege installers, restricted networks, offline installs): see the [pre-install requirements and constrained environment guide](docs/install-requirements.md) (Korean) for the support matrix, the minimum roles, the handling per organization policy, the release archive + checksum procedure and what is not supported.

```bash
bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh) \
  --preflight-only --project PROJECT_ID --caps-api-url https://CAPS_API_URL --caps-api-project CAPS_PROJECT_ID
```

`--report-format json` (for support) and `--lang en` are available; `INSTALL_GUIDE_REPORT_DIR` sets the directory and `INSTALL_GUIDE=0` turns the report off. API keys and passwords never appear in the report.

## 4. All deploy.env settings

`deploy.env` uses the `KEY="value"` format that bash reads. Put values that contain spaces in quotes. This file is listed in `.gitignore`, so it is not committed to Git. The template is `deploy.env.example`.

`scripts/deploy.sh` reads one settings file: the file given with `--config FILE`; otherwise, with `--project PROJECT_ID`, `deploy.<PROJECT_ID>.env` (only if it exists); otherwise `deploy.env`. Command-line flags win over file values, and anything not set uses the defaults below. `install.sh` takes the same flags and passes them to `deploy.sh`; except for `--config`, `--skip-preflight-blockers` and `--dry-run`, it also saves them in `deploy.<PROJECT_ID>.env` for later runs ([3.2](#32-deploy-one-click--one-liner)).

### 4.1 Required and multi-project

| Variable | Default / example | Description |
|---|---|---|
| `PROJECT_ID` | Active `gcloud` project (for example `my-project-id`) | Primary Google Cloud project that the dashboard is deployed to (`--project`) |
| `SCAN_PROJECTS` | Empty (for example `project-b,project-c`) | Additional project IDs aggregated into this one dashboard (`--link-projects`). `none` (any case) is an empty list and clears the list in `deploy.env` or the settings snapshot (an empty value is refused) |
| `SCAN_ALL_PROJECTS` | `true` | Discovers other projects the runtime service account can see and lists them in the project selector (at most 25 projects including the primary and linked ones; `--no-auto-discover-projects` sets `false`). Folder and organization scopes: [7.12](#712-chargeback-people-projects-organization) |
| `PREPARE_LINKED_PROJECTS` | `true` | During deployment, also sets up the audit log sink, Data Access logs, Gemini Enterprise logs on `SCAN_PROJECTS` where permitted (`--no-prepare-linked-projects` sets `false`) |
| `REGION` | `asia-northeast3` | Region for Cloud Run, Artifact Registry, the settings bucket, Secret Manager and Cloud Scheduler (`--region`) |
| `ADMIN_EMAILS` | Active `gcloud` account | Administrators (comma separated, `*@domain` supported, `--admins`) |

### 4.2 Service and display

| Variable | Default | Description |
|---|---|---|
| `SERVICE_NAME` | `ai-control-plane` | Cloud Run service name (`--service-name`). Also used in the names of the service accounts, bucket, secrets, sinks and scheduler jobs. |
| `ORGANIZATION_NAME` | `Your Organization` (auto-detected from the Google Cloud organization or project name) | Organization name shown in the header and on the sign-in page (`--org-name`) |
| `DEFAULT_LOCALE` | `ko` | Default language, `ko` or `en`. Users can change it in the UI. |
| `WORKSPACE_TIMEZONE` | `Asia/Seoul` | Time zone for date display and daily totals. During deployment, a same-project Caps API (`CAPS_API_PROJECT == PROJECT_ID`) is automatically aligned to this value; when a remote Caps API differs, administrators get an auto-popup 1-click sync modal and a Data Source Health fix action ([8.6](#86-when-the-caps-api-is-not-configured-or-unreachable)). |
| `PRODUCT_NAME` | Empty | Changes the product name (white label). If empty, `AI Control Plane` |
| `DISABLED_MODULES` | Empty | Modules hidden at deploy time (comma separated). Settings > Modules can switch them back on. Module IDs: `overview`, `gemini_enterprise`, `notebooklm`, `model_usage`, `agent_gateway`, `agent_registry`, `agent_deployments`, `model_armor`, `users`, `antigravity`, `finops`, `chargeback`, `telemetry`, `analyst`, `forecast` |

### 4.3 Sign-in method

| Variable | Default | Description |
|---|---|---|
| `ACCESS_MODE` | `google` | One of `google`, `google_oauth`, `iap` or `password` ([Section 5](#5-sign-in-and-permissions), `--access-mode`) |
| `ALLOWED_USERS` | Empty | Viewers to approve in advance for Google sign-in (`--viewers`; `none` clears the list). Example: `*@example.com,partner@example.org` |
| `IAP_MEMBERS` | Empty (the deploying account in `iap` mode) | Principals allowed to access the dashboard in `iap` mode. Example: `group:ai-governance@example.com,user:a@example.com` |
| `OAUTH_CLIENT_JSON` | Empty | Path to the downloaded Web application OAuth client JSON (`--oauth-client-json FILE`, do not commit it). Unless `--access-mode iap` is passed, automatically switches to `ACCESS_MODE=google_oauth` to bypass Google-managed Cloud Run IAP. |
| `IAP_OAUTH_CLIENT_JSON` | Empty | Optional (`--iap-oauth-client-json FILE` or `--access-mode iap --oauth-client-json FILE`). Wires a custom OAuth client directly into Cloud Run IAP via `gcloud iap settings set`. |
| `BRIDGE_MEMBERS` | `allAuthenticatedUsers` | Principals that can pass the sign-in bridge in `google` mode. Under the domain restricted sharing organization policy the deployment drops `allUsers` and `allAuthenticatedUsers` and allows the organization and administrator domains instead ([5.4](#54-when-google-sign-in-stops-at-the-iap-page)). Example: `domain:example.com` |
| `PUBLIC_BASE_URL` | Empty | Custom domain. Example: `https://ai-governance.example.com`. It is also the audience of the maintenance scheduler token. |
| `GUEST_ACCESS` | `false` | Demo only. `true` lets anyone with the link browse read-only as a guest without signing in ([5.3](#53-guest-access-demo-only)). `google`, `google_oauth` and `password` only |
| `GUEST_REDACT_TERMS` | Terms in `.prepublish-terms` | Demo only. Comma-separated terms hidden from guests (project, organization or customer names) |

### 4.4 Data sources

| Variable | Default | Description |
|---|---|---|
| `AUDIT_DATASET` | `ge_analytics` | BigQuery dataset that receives the audit logs (`--dataset`) |
| `CREATE_LOG_SINK` | `true` | Creates the dataset and the Log Router sink, and updates an existing sink to the current filter. Use `false` if you manage a different sink yourself |
| `DATASET_LOCATION` | Empty (`REGION`) | Location of a newly created dataset (`--dataset-location`). Empty follows `REGION`; an existing dataset never moves. In an older settings snapshot, a value equal to that run's region follows a new `--region`; a different value such as `US`, or `--dataset-location`, is kept. |
| `ENABLE_DATA_ACCESS_LOGS` | `true` | Turns on Data Access audit logs of 5 AI services (Gemini Platform, Discovery Engine, Model Armor, Antigravity, Gemini Data Analytics) ([6.2](#62-data-access-audit-logs); `--no-data-access-logs` sets `false`) |
| `ENABLE_GE_OBSERVABILITY` | `true` | Turns on usage logs (observability) for every Gemini Enterprise app in `DISCOVERY_ENGINE_LOCATIONS`. Needs Owner or Gemini Enterprise Admin; without it, only a warning is printed. |
| `GE_PROMPT_LOGGING` | `true` | Turns on `sensitiveLoggingEnabled` so user identities (`userIamPrincipal`), prompt/response text and uploaded file names are recorded instead of `<elided>` (`--no-log-prompts` sets `false`). |
| `BILLING_PROJECT_ID` | Empty (auto-detected) | Project that holds the billing export. If empty, the billing export table is looked up in `PROJECT_ID`. |
| `BILLING_DATASET` | Empty (auto-detected) | Billing export dataset. Example: `billing_detailed_usage` |
| `BILLING_TABLE` | Empty (auto-detected) | `gcp_billing_export_resource_v1_XXXXXX_XXXXXX_XXXXXX` (without it, token-based cost estimation is used automatically) |
| `BILLING_ACCOUNT_ID` | Empty (auto-detected from the project's billing link) | `XXXXXX-XXXXXX-XXXXXX` (same as `--billing-account`; an unbilled project is linked to this account) |
| `DISCOVERY_ENGINE_LOCATIONS` | Empty (detected) | Gemini Enterprise locations (comma separated, for example `global,us`, `--ge-locations`). When empty, deployment uses the locations among `global`, `us` and `eu` that have a Gemini Enterprise app or license, or `global` when there is none. |
| `AGENT_ENGINE_REGIONS` | Empty (detected) | Agent Engine regions (comma separated). When empty, the regions among `REGION` and `us-central1` that answer are used. |

You can also enter or update the billing values after deployment in **Settings > Workspace and data sources**.

### 4.5 Governance and schedules

| Variable | Default | Description |
|---|---|---|
| `CAPS_API_BASE_URL` | None (required) | URL of the Caps API installed first (`--caps-api-url`, https). Set on Cloud Run as `CAPS_API_BASE_URL`. Without it the caps pages answer `503 caps_api_not_configured` ([8.6](#86-when-the-caps-api-is-not-configured-or-unreachable)). |
| `CAPS_API_PROJECT` | Empty | Project where the Caps API is installed (`--caps-api-project`). When set, the deployment calls `POST /v1/admin/api-keys` with that project's bootstrap key, issues a scoped key (`usage:read`, `caps:read`, `caps:write`, `users:write`, `models:read`) and pipes it straight into the secret `SERVICE_NAME-caps-api-key` without printing it. An existing secret is reused, not issued again. |
| `ROTATE_CAPS_API_KEY` | Empty | `1` issues a new key and stores it as a new version of the secret. Revoke the old key in the Caps API. |
| `ENABLE_GOVERNANCE_ACTIONS` | `true` | Grants the least-privilege custom roles of the control features (`--read-only` sets `false`, `--no-read-only` sets `true`). Required to manage Gemini Enterprise features and Agent Gateways. `roles/resourcemanager.projectIamAdmin` is separate (`GRANT_PROJECT_IAM_ADMIN`). |
| `GRANT_PROJECT_IAM_ADMIN` | `auto` | Only `true` grants `roles/resourcemanager.projectIamAdmin` to the runtime service account. It has two uses: cleaning up the marker roles earlier releases left, and the 'Apply' button of Antigravity > Caps API onboarding (without it that page shows the gcloud commands for an administrator instead). `auto`/`false` never grant it; a binding from an earlier install is not revoked, and the command that removes it is shown. With `--read-only` it is not granted even when `true`. |
| `MAINTENANCE_SCHEDULE` | `*/15 * * * *` | Schedule of the maintenance job `SERVICE_NAME-maintenance` (cron, UTC). Every run checks and resumes the daily GiB caps of telemetry BigQuery routes; once a day, at `PRICING_SYNC_TIME`, it syncs official prices and multi-currency exchange rates; it also cleans up the marker roles of earlier releases. `--maintenance-schedule CRON` changes it; `off` (or `--no-maintenance-schedule`) skips the job and removes the one of an earlier deployment (so does the older `PRICING_SYNC_SCHEDULE="off"`). In IAP mode the job is not created and the work runs inside the instance while one is up. |
| `PRICING_SYNC_TIME` | Empty (`00:00`) | Time of the daily official price and exchange rate sync (`HH:MM`, in `WORKSPACE_TIMEZONE`). Also editable in Settings > Data collection and cost. |
| `PRICING_CURRENCY` | Empty (the Antigravity cost cap currency, else `USD`) | Display currency of token-based cost estimates (ISO 4217 code, for example `KRW`) |

Removed settings: `ENFORCEMENT_BACKEND`, `DENY_ATTACHMENT`, `ENFORCEMENT_JOB_REGION`, `GRANT_ORG_ROLES`, `ENFORCEMENT_SCHEDULE`, `REALTIME_ENFORCEMENT`. Their flags (`--enforcement-backend`, `--deny-attachment`, `--enforcement-schedule`, `--no-enforcement-schedule`, `--realtime-enforcement`, `--no-realtime-enforcement`, `--enforcement-job-region`, `--grant-org-roles`) are accepted with a warning and ignored. The Caps API enforces.

### 4.6 Other

| Variable | Default | Description |
|---|---|---|
| `AI_DEFAULT_MODEL` | Empty | Default model for AI Analyst (if empty, the `config.yaml` value) |
| `AI_LOCATION` | Empty (detected) | Location of the Gemini Platform model endpoint. When empty, `global`, or `REGION` when `global` does not answer |
| `TELEMETRY_AI_MODEL` | Empty (`gemini-4-argon`) | Gemini model that describes and groups telemetry sources |
| `TELEMETRY_DATASET` | Empty (`telemetry_routed`) | BigQuery dataset of telemetry routes (in `DATASET_LOCATION`) |
| `IMAGE` | Empty | Prebuilt image (`--image`, for one run only). If empty, the image is built with Cloud Build (local Docker fallback) |
| `BUILD_SOURCE` | `auto` | Where Cloud Build reads the source: `git` (Cloud Build fetches this checkout's commit from its public Git repository without uploading to Cloud Storage — passes VPC-SC perimeters that restrict Storage), `upload` (stages this folder in the settings bucket), `auto` (`git` for a clean clone of a public repository, `upload` for local changes or private pools) |
| `CLOUD_BUILD_WORKER_POOL` | Empty (default pool) | Cloud Build private pool for the image build (`--worker-pool`, `projects/P/locations/R/workerPools/NAME` or a pool name in `REGION`) |
| `MEMORY`, `CPU` | `1Gi`, `1` | Cloud Run resources |
| `MIN_INSTANCES`, `MAX_INSTANCES` | `0`, `3` | Number of instances. With 0, instances stop when there are no requests and run briefly only for scheduled calls ([Section 13](#13-costs)). |
| `AR_REPOSITORY` | `ai-control-plane` | Artifact Registry repository name |
| `SERVICE_ACCOUNT_ID` | `SERVICE_NAME-sa` (first 27 characters of the service name) | Runtime service account ID |
| `SETTINGS_BUCKET` | `PROJECT_ID-SERVICE_NAME-settings` | Settings bucket name (globally unique, 63 characters or fewer) |
| `SESSION_SECRET_NAME` | `SERVICE_NAME-session-secret` | Name of the secret for the session signing key |
| `ADMIN_SECRET_NAME` | `SERVICE_NAME-admin-password` | Name of the secret for the initial password of the built-in `admin` account |
| `OAUTH_SECRET_NAME` | `SERVICE_NAME-oauth-client-secret` | Name of the secret for the OAuth client secret of `google_oauth` mode |
| `OAUTH_CONNECT_SECRET_NAME` | `SERVICE_NAME-oauth-connected-secret` | Name of the secret for an OAuth client connected in the UI ([5.4](#54-when-google-sign-in-stops-at-the-iap-page)) |
| `GOOGLE_OAUTH_CLIENT_ID`, `GOOGLE_OAUTH_REDIRECT_URI`, `GOOGLE_OAUTH_START_URL` | Empty | Advanced. Client ID of an existing OAuth client (its secret must be in the `OAUTH_SECRET_NAME` secret), and overrides of the redirect URI and the authorization start URL |
| `VPC_NETWORK`, `VPC_SUBNET` | Empty | VPC network and subnet for Cloud Run egress (`--vpc-network`, `--vpc-subnet`, [14.4](#144-customer-project-preflight-organization-policies-vpc-service-controls)) |
| `PREFLIGHT_STRICT` | `true` | `false` continues even when the organization policy preflight finds blockers (`--skip-preflight-blockers`) |
| `ENABLE_LINKED_TELEMETRY_ROUTING` | `true` | Grants `roles/logging.configWriter` on linked projects so their logs can be routed to BigQuery from the UI too |

Aliases are accepted too: `ADMIN_EMAILS` = `INITIAL_ADMINS`, `ADMINS`, `ADMIN_EMAIL` / `ALLOWED_USERS` = `INITIAL_VIEWERS`, `VIEWERS`, `VIEWER_EMAILS` / `SCAN_PROJECTS` = `LINKED_PROJECTS`, `WORKSPACE_PROJECTS` / `SCAN_ALL_PROJECTS` = `AUTO_DISCOVER_PROJECTS`.

---

## 5. Sign-in and permissions

### 5.1 Choosing a sign-in method

| `ACCESS_MODE` | Behavior | When to use it |
|---|---|---|
| `google` (recommended) | Users sign in with a Google account on the dashboard's own sign-in page (`/login`). You do not need to create an OAuth client. A small sign-in bridge service behind IAP verifies the Google account, and the dashboard lets in only approved accounts. To let accounts outside the organization (partners, affiliates in other organizations, Gmail) sign in with Google too, connect an OAuth client later in Settings > Access control (no redeployment, [5.4](#54-when-google-sign-in-stops-at-the-iap-page)). | Most cases |
| `google_oauth` | The same sign-in page runs with an OAuth client that you create. | When you do not want a bridge service, or you want to manage the OAuth consent screen yourself |
| `iap` | Identity-Aware Proxy handles sign-in in front of the dashboard. The app verifies the IAP signed header. IAP blocks the OIDC calls of Cloud Scheduler, so the maintenance scheduler job that calls the dashboard is not created and maintenance runs inside the instance. | Organizations that already use IAP and group-based access management |
| `password` | The dashboard's sign-in page with ID and password only. The built-in `admin` account gets a random initial password in Secret Manager at the first deployment ([3.3](#33-first-sign-in)). Connecting an OAuth client in the UI later turns on Google sign-in too. | Environments where Google sign-in or IAP cannot be used |

Other `security.auth_mode` values (set only in `config.yaml` or the `AUTH_MODE` environment variable, never in the UI):

- `local`: for development on one computer ([11](#11-running-locally)). Only direct requests from this computer (a loopback address) are accepted, as the administrator. Requests from other computers, and requests forwarded by a proxy (`X-Forwarded-For`, `Forwarded`, `X-Real-IP`), are refused. Cloud Run refuses this mode at startup. `auto` becomes `iap` on Cloud Run; elsewhere it falls back to `local` only when the server listens on a loopback address (`127.0.0.1`, `::1`, `localhost`), and a server bound to another address stops at startup and asks you to choose `google` or `iap`.

By default there is no anonymous mode: only approved Google accounts can open the dashboard. Demos can turn on guest access as an exception ([5.3](#53-guest-access-demo-only)).

```mermaid
sequenceDiagram
  participant B as Browser
  participant D as Dashboard
  participant R as Sign-in bridge behind IAP
  B->>D: Select "Sign in with Google" on /login
  D->>B: Redirect to the bridge, including a sign-in state value
  B->>R: Sign in with a Google account through IAP
  R->>B: Return to the dashboard with a signed confirmation value valid for 2 minutes
  B->>D: Pass the confirmation value
  D->>D: Verify the signature, expiry and sign-in state value, then check the approved list
  D-->>B: Approved account: issue a session cookie / not approved: record an access request
```

Preparing `google_oauth` mode (one time only):

1. Google Cloud console > Google Auth Platform > Branding: enter the app name and the support email.
2. Audience: `Internal` if you use only organization accounts, `External` if you also use external Google accounts (publish the app or add test users).
3. Clients > Create client > Web application. Add `https://DASHBOARD_HOST/auth/google/callback` to the authorized redirect URIs.
4. Download the JSON right after creating the client and run `./scripts/install.sh --project PROJECT_ID --caps-api-url ... --oauth-client-json ./client_secret.json` (or put its path in `OAUTH_CLIENT_JSON`; the client secret is shown only at creation time). Unless `--access-mode iap` is explicitly passed, `ACCESS_MODE=google_oauth` is selected automatically; the secret is stored only in Secret Manager and never written to env files, logs, or reports (masked as `****`).

### 5.2 Roles

| Role | What it can do |
|---|---|
| admin | All pages, changing settings, approving users, cap policy, suspend/restore, exception rules, connector management |
| viewer | Views all pages. Emails are masked on the server (`ad***@example.com`), and Model Armor raw text and uploaded file names are not provided. AI Analyst is available only when an administrator allows it (`analyst.allow_viewers`). Settings are read-only, and deployment identifiers (settings bucket, OAuth client ID, IAP audience, billing account ID) are shown as `***`. Per-project hard caps (amounts, plan) and the user action buttons are not shown. |
| guest (demo only) | A visitor without a session when `GUEST_ACCESS=true`. Sees the same pages as a viewer with more hidden, and cannot change anything ([5.3](#53-guest-access-demo-only)). |

- Administrators = `ADMIN_EMAILS` + `security.admins` in `config.yaml` + administrators added in the UI.
- Viewers = `ALLOWED_USERS` + `security.allowed_users` + users approved in the UI.
- Accounts set in a settings file or environment variable cannot be removed in the UI (they are fixed). Accounts added in the UI can be removed in the UI. Removing an account also ends its existing sessions immediately.
- Sessions are valid for 12 hours by default (`SESSION_HOURS`, 1-168).

### 5.3 Guest access (demo only)

Turn it on only when anyone should be able to open a demo from a link. Keep it off for customer deployments (default `false`).

- To turn it on, set `GUEST_ACCESS="true"` in `deploy.env` and deploy again (`security.guest_access`; it cannot be changed in the UI). It works with `google`, `google_oauth` and `password` only (not `iap`).
- Visitors without a session go straight to the dashboard, and the sign-in page offers **Continue as guest**. Administrators still sign in at `/login`.
- Guests are read-only. Every change request (settings, widget layouts, policies) is refused; the only POST routes a guest may call are the cost spike AI analysis and the AI Analyst, and the AI Analyst only when an administrator allows viewers (`analyst.allow_viewers`). AI calls have a per-guest limit and a shared limit for all guests (30 per minute).
- On top of viewer masking, every response to a guest hides whole e-mail domains, billing account IDs, 12-digit project numbers, resident registration, phone and card number formats, and the terms in `GUEST_REDACT_TERMS` (case-insensitive). If the terms are empty, the deploy script uses the terms in `.prepublish-terms`.
- Real project data (metrics, agent names, costs) stays visible, so turn it on only for a demo project that may be shown publicly.

### 5.4 When Google sign-in stops at the IAP page

In `google` mode, Google sign-in first has to pass IAP (Identity-Aware Proxy) in front of the sign-in bridge. When IAP refuses an account, the user sees Google's "You don't have access" page instead of the dashboard, and the dashboard records no access request. IAP admits an account only when both of these hold:

1. **IAP allowlist**: `roles/iap.httpsResourceAccessor` on the bridge service covers the account (`allAuthenticatedUsers`, `domain:company-domain`, `user:email` or a group). With the domain restricted sharing organization policy (`iam.allowedPolicyMemberDomains`), IAM refuses `allAuthenticatedUsers` and accounts of customers (Workspace / Cloud Identity) that the policy does not allow.
2. **OAuth client & Workspace Additional Google services policy**: Cloud Run IAP uses a Google-managed OAuth client (`application=995920231026&source=scrip`) by default. It signs in **only accounts of the organization the project belongs to**, so accounts in other organizations (affiliates, partners, personal Gmail) stop at `ServiceNotAllowed` even when on the IAP allowlist. Even same-organization accounts hit `ServiceNotAllowed` when Google Workspace Admin Console > **Apps > Additional Google services > Access to additional services without individual control** is turned OFF.

What the deploy script does:

- In both `--preflight-only` and `install`, when deployer/admin email domains differ from the organization/owner domain, when `iam.managed.allowedPolicyMembers` spans multiple organizations, or when the organization domain cannot be read under DRS, the script emits a warning with the **pre-computed exact Redirect URI (`https://<SERVICE>-<PROJECT_NUMBER>.<REGION>.run.app/auth/google/callback`), direct Console OAuth client creation link, and one-click `--oauth-client-json` command** before deployment.
- Without domain restricted sharing, it allows `allAuthenticatedUsers` on the bridge (with the managed OAuth client this still admits organization accounts only).
- With domain restricted sharing, it allows `domain:` bindings for the organization's primary domain and for the domains of `ADMIN_EMAILS` / `ALLOWED_USERS`, of people on the project IAM policy and of Gemini Enterprise license holders (public mail domains and google.com excluded).
- `ADMIN_EMAILS` / `ALLOWED_USERS` are also allowed as `user:` bindings.
- Nothing is refused silently. The **Google sign-in (IAP) check** at the end of the deployment lists who can pass, what was refused and why, and which OAuth client IAP uses.
- The dashboard's service account gets `roles/iap.admin` **on the IAP resource of that Cloud Run service only** (not on the project), so accounts approved later in the UI are added to IAP automatically. A project-level binding from an earlier install is not revoked; the command that removes it is shown.

In the UI (Settings > Access control > **Google sign-in (Identity-Aware Proxy)**):

- Shows the domains and accounts IAP admits now and the OAuth client type (**Check again**).
- **Allow Google sign-in** admits a company domain (for example `cymbal.example.com`) or one account at IAP. Accounts of an allowed domain can sign in with Google, and the ones not approved yet show up as access requests.
- Approving an account also admits it at IAP, with a result per account: `Google sign-in ready`, `Not allowed at IAP` or `Blocked by organization policy`. **Sync approved accounts** applies every approved account again.
- Changes can take a few minutes to apply.
- In IAP mode, the sign-in page shows a **Switch Google account** (`/_gcp_iap/clear_login_cookie`) link directly beneath the Google Sign-In button, plus collapsible help for Google-managed IAP `ServiceNotAllowed (application=995920231026)` errors and the Cloud Run initial `admin` password lookup command (`ai-control-plane-admin-password`).

When outside accounts need access or `ServiceNotAllowed` blocks sign-in:

0. **Workspace policy toggle** (same-organization accounts only): in Google Workspace Admin Console, turn ON **Apps > Additional Google services > Access to additional services without individual control**.
1. **One-click `--oauth-client-json` deployment**: download a Web application OAuth client JSON from Google Cloud Console and pass `--oauth-client-json <FILE>` to `install.sh` / `deploy.sh`. The installer validates the Redirect URI and automatically switches to `ACCESS_MODE=google_oauth`, bypassing Google-managed IAP completely (`--access-mode iap --oauth-client-json <FILE>` or `--iap-oauth-client-json <FILE>` wires custom OAuth directly into Cloud Run IAP instead).
2. **Connect a Google OAuth client in the UI** (no redeployment): sign in as `admin` using the one-time password from Secret Manager (`ai-control-plane-admin-password`), create an OAuth client in this project once, and connect it in the dashboard. From then on Google sign-in uses this client instead of IAP, so any Google account on the approved list (an account or a `*@domain` rule) can sign in, whatever its organization (partners, affiliates in other organizations, Gmail, google.com). Google offers no API that creates such clients, so creating it is the only console step.
   1. Google Cloud console > Google Auth Platform > **Branding**: enter an app name (for example the dashboard name) and a support email, then save.
   2. **Audience**: choose `External` and select **Publish app** so the status is `In production`. `Internal` admits your organization only, and `Testing` admits listed test users only. Only the basic sign-in scopes (openid, email, profile) are used, so Google verification is not needed.
   3. **Clients** > Create client > Web application > add `https://DASHBOARD_HOST/auth/google/callback` to the authorized redirect URIs (the UI and the end of the deployment show the exact address) > Create. Copy the client ID and the client secret (the secret is shown only at this point).
   4. In the dashboard, Settings > Access control > **Google OAuth client** > **Connect OAuth client**: enter both values and select **Connect**. Before anything is stored, Google is asked whether the ID and secret are valid and whether the redirect URI is registered; when not, the dashboard says what to fix and nothing changes.
   - Every dashboard instance switches within about 30 seconds. Approve people in the account list as before.
   - The secret is stored only in Secret Manager (`<SERVICE_NAME>-oauth-connected-secret`), never in the UI, the API, the logs or the settings store. The dashboard's service account may add, read and destroy versions of this one secret only. Replacing or disconnecting the client destroys the previous version.
   - **Disconnect** goes back to sign-in through the IAP bridge. When the secret cannot be read (for example a removed permission), sign-in falls back to the IAP bridge automatically and the UI shows a warning.
   - Available on deployments with `ACCESS_MODE` `google` or `password` (on `password`, connecting turns Google sign-in on). The deploy script creates the secret and its permissions; environments deployed with a version without this feature run `scripts/deploy.sh` once more.
3. **ID/password account** (works immediately): Settings > Access control > Add account, create an ID and password and hand them over. Domain restricted sharing and the OAuth client rule do not apply.
4. **OAuth client via `deploy.env`**: deploy with `ACCESS_MODE=google_oauth` and `OAUTH_CLIENT_JSON` (preparation steps in [5.1](#51-choosing-a-sign-in-method)). The Google OAuth client in the UI is then read-only. A custom OAuth client on IAP (`--iap-oauth-client-json`) also exists, but with domain restricted sharing outside accounts cannot be added to the IAP allowlist, so it does not help.

When the dashboard itself runs behind IAP (domain restricted sharing together with `run.managed.requireInvokerIam`; the deployment says so at the end), the IAP allowlist is the access list. ID/password sign-in is not available, so add people in the UI or with `gcloud iap web add-iam-policy-binding`.

---

## 6. Connecting data sources

The more data sources you connect, the more pages you can use. Metrics from sources that are not connected are shown as `—`, with an explanation of the cause.

### 6.1 Audit log sink (BigQuery)

`scripts/prepare.sh` and `scripts/deploy.sh` (`CREATE_LOG_SINK=true`) create it automatically, and update an existing sink to the filter below. To create it yourself, open **Logging > Log Router > Create sink** in the console, choose a BigQuery dataset as the destination, select **Use partitioned tables**, and paste the text below as the inclusion filter.

```text
(
  (log_id("cloudaudit.googleapis.com/activity") OR log_id("cloudaudit.googleapis.com/data_access"))
  AND protoPayload.serviceName=("aiplatform.googleapis.com" OR "discoveryengine.googleapis.com" OR "modelarmor.googleapis.com" OR "businessaicode.googleapis.com" OR "notebooklm.googleapis.com" OR "geminidataanalytics.googleapis.com" OR "generativelanguage.googleapis.com")
)
OR log_id("discoveryengine.googleapis.com/gemini_enterprise_user_activity")
OR log_id("discoveryengine.googleapis.com/gen_ai_user_message")
OR log_id("modelarmor.googleapis.com/sanitize_operations")
OR log_id("businessaicode.googleapis.com/inference_response")
```

Cloud Logging binds `OR` more tightly than `AND`. Without the outer parentheses around the audit-log clause, the Gemini Enterprise, Model Armor and Antigravity logs would also have to be audit logs, and none of them would arrive. Sinks created by `deploy.sh` before v2.1.0 had this problem; running it again with `CREATE_LOG_SINK=true` fixes them.

To create it with commands, save the filter above as `ai-log-filter.txt` and run:

```bash
bq --location=US mk --dataset PROJECT_ID:ge_analytics

gcloud logging sinks create ai-control-plane-ai-logs \
  bigquery.googleapis.com/projects/PROJECT_ID/datasets/ge_analytics \
  --use-partitioned-tables --project=PROJECT_ID --log-filter="$(cat ai-log-filter.txt)"

gcloud logging sinks describe ai-control-plane-ai-logs --project=PROJECT_ID --format='value(writerIdentity)'
```

Grant the printed writer identity (usually the project's shared Logging service agent `service-PROJECT_NUMBER@gcp-sa-logging.iam.gserviceaccount.com`) the BigQuery Data Editor role **on this dataset only**. Grant it in the BigQuery console > dataset > Share > Permissions > Add principal. When an Owner creates the sink in the console, this permission is set automatically. `scripts/prepare.sh` and `scripts/deploy.sh` do this automatically at the dataset level and do not change project-level permissions.

Tables created by the sink and the pages that use them:

| Table | Used by |
|---|---|
| `cloudaudit_googleapis_com_activity` | Agent Registry (creation history), Agent Gateway, Agent activity in your cloud (changes) |
| `cloudaudit_googleapis_com_data_access` | Agent Gateway, Gemini Notebook, Deployments, Users, Agent activity in your cloud (reads) |
| `discoveryengine_googleapis_com_gen_ai_user_message` | Gemini Enterprise (prompts, uploaded file names) |
| `discoveryengine_googleapis_com_gemini_enterprise_user_activity` | Gemini Enterprise (prompts, agent calls, uploads), Model Armor user matching |
| `modelarmor_googleapis_com_sanitize_operations` | Model Armor |
| `businessaicode_googleapis_com_inference_response` | Antigravity (if it is missing, the data is read directly through the Cloud Logging API) |

Each table is created when its log is first written. If a table is missing, only its metrics are empty and a warning is shown.

### 6.2 Data Access audit logs

Agent Gateway, Gemini Notebook, Deployments and model usage by identity use Data Access audit logs. Run `scripts/prepare.sh --data-access-logs`, redeploy with `ENABLE_DATA_ACCESS_LOGS=true`, or turn on `Admin Read`, `Data Read` and `Data Write` for the services below in **IAM & Admin > Audit Logs** in the console. The scripts skip a service name that the project does not accept.

- Gemini Platform API (`aiplatform.googleapis.com`)
- Discovery Engine API (`discoveryengine.googleapis.com`, Gemini Enterprise and Gemini Notebook)
- Model Armor API (`modelarmor.googleapis.com`)
- Antigravity (`businessaicode.googleapis.com`)
- Gemini Data Analytics API (`geminidataanalytics.googleapis.com`)

Data Access logs can be large and add Cloud Logging ingestion costs. The script updates the IAM policy with its etag, so if another change happens at the same time, the update fails instead of overwriting that change.

### 6.3 Gemini Enterprise logs

Usage is recorded only when observability (usage logs) is turned on for each Gemini Enterprise app. `scripts/prepare.sh` and `scripts/deploy.sh` (`ENABLE_GE_OBSERVABILITY=true`, `GE_PROMPT_LOGGING=true`) turn on both settings below for every app. To do it in the console, open **Gemini Enterprise > app > Configurations > Observability** and turn on both options:

- **Enable instrumentation of OpenTelemetry traces and logs**: usage logs (`observabilityEnabled`).
- **Enable logging of prompt inputs and response outputs**: user identity (`userIamPrincipal`), prompt/response text and uploaded file names (`sensitiveLoggingEnabled`). Without this option, Gemini Enterprise masks user identities and replies as `<elided>`.

License seats are distributed per location (`global`, `us`, `eu`), so they are read through the Discovery Engine API for every location in `DISCOVERY_ENGINE_LOCATIONS` and summed. Leave it empty and `scripts/deploy.sh` finds every location that has an app or license.

Counting rules (verified against real logs):

- Duplicate delivered rows with the same `insertId` and timestamp count as one.
- **Prompts**: If the message log exists, the message log is counted. Otherwise, assistant calls in the activity log (`StreamAssist` and others) that contain user input are counted. Session summaries that the product runs automatically (`session_to_summarize`), context injection and scheduled runs are not prompts.
- **Agent calls**: Assistant calls addressed to a specific agent (`agentsSpec`), including scheduled runs. Viewing or editing an agent page is not a call. Agent names are looked up from the name in the log first, then from the Discovery Engine agent list.
- **Uploads**: The activity log records one upload as two lines, a request and a response, so only responses with a file ID are counted.

### 6.4 Billing export

In **Billing > Billing export**, turn on the **Detailed usage cost** export to BigQuery. Put the name of the `gcp_billing_export_resource_v1_...` table it creates and the billing account ID in `deploy.env` (or the UI settings). The export collects data from the time you turn it on, and the first data can take a few hours to arrive.

Features that use the billing export: Cost & FinOps, cost per model, agent runtime cost (requires the resource-level export). Antigravity per-person cost is a list-price estimate from the Caps API (or a contract price set in the Caps API) and does not use the billing export ([8.5](#85-cost-basis)).

When a billing export is configured, Cost & FinOps, cost per model and agent runtime cost reflect actual billed unit prices and negotiated credits. When no billing export is configured, the control plane automatically estimates spend from observed token usage (Cloud Monitoring and inference logs) multiplied by official Google Cloud public token prices (Cloud Billing Catalog API + official pricing pages + model aliases/overrides) and synced multi-currency exchange rates, with a daily midnight (`00:00`, configurable) pricing & FX sync, manual sync, and change alerts.

### 6.5 Antigravity inference logs

Antigravity token usage per user comes from the `businessaicode.googleapis.com/inference_response` log that Antigravity for organizations writes to the project. **The Caps API collects and aggregates this log** (its own log sinks and Pub/Sub usage-event pipeline). AI Control Plane reads usage per person and per model from the Caps API (`/v1/usage/*`) and no longer aggregates the log itself. Collection scope and counting rules are described in the Caps API documentation.

**This log is written only when Metadata logging is on in Gemini Enterprise > Settings > AI developer tools > Compliance, which is off by default** ([official docs](https://cloud.google.com/gemini/enterprise/docs/ai-developer-tools-track-token-usage)). Prompts and responses logging is not needed. The deployment summary checks whether the log exists. Google Cloud API calls that coding agents make with user credentials are shown under **Agent activity in your cloud** on the Antigravity Controls page, based on audit logs (AI Control Plane reads these itself).

**What a developer's sign-in leaves behind depends on the sign-in method** (the ADC row was checked on a test project with Antigravity CLI 1.5.12):

| Developer sign-in | Calls go to | `inference_response` (tokens per person) | Stopped by denying the Antigravity permission |
|---|---|---|---|
| Subscription: **Use a Google Cloud project** (CLI) or **Use Business Account** (app), then a license | `businessaicode.googleapis.com` | Written (with Metadata logging on) | Yes |
| ADC (`AGY_ADC_AUTH=true`) or pay-as-you-go | Gemini Platform directly (`aiplatform.googleapis.com`, `PredictionService.StreamGenerateContent`) | None | No |

- **Metadata logging is configured per location (`global`, `us`, `eu`).** Turning it on in `us` or `eu` alone does not log calls routed to `locations/global` (for example Gemini 4, preview models, and default Antigravity CLI routing). The Antigravity Prerequisites section checks `devToolsConfig` across `global`, `us`, and `eu` for each scanned project and warns when any location with AI developer tools enabled still has Metadata logging turned off.
- ADC and pay-as-you-go calls leave only the person and the model in the Gemini Platform Data Access audit log, without token counts. The user agent (`protoPayload.requestMetadata.callerSuppliedUserAgent`) contains `antigravity/cli/...; auth_method=adc`, so Logs Explorer finds them with `protoPayload.serviceName="aiplatform.googleapis.com" AND protoPayload.requestMetadata.callerSuppliedUserAgent:"antigravity/"`.
- The Gemini Enterprise User role (`roles/discoveryengine.agentspaceUser`) has no `aiplatform.*` permission, so only people who were also granted Gemini Platform calls (for example `roles/aiplatform.user`) can use the ADC path. To stop it, do not grant that permission to developers, or add Gemini Platform to the Caps API's blocked services (see the Caps API documentation).

### 6.6 Runtime service account permissions

`scripts/deploy.sh` grants these roles automatically. Terraform does not grant the secret access, `roles/bigquery.user`, `roles/logging.configWriter`, `roles/iap.admin` or the custom roles (license reader, Gemini Enterprise feature manager, Agent Gateway manager) ([Section 10](#10-deploying-with-terraform-optional)). Follow the same rules when you configure them yourself.

**Read (always required)**

| Role | Purpose |
|---|---|
| `roles/bigquery.jobUser`, `roles/bigquery.user` | Run parameterized queries, create the telemetry routing dataset |
| `roles/bigquery.dataViewer` | Read audit logs and the billing export. If the billing dataset is in a different project, read access is granted on that dataset only. |
| `roles/logging.viewer`, `roles/logging.privateLogViewer` | Data Access audit logs, governance audit log, agent activity audit logs, log source discovery |
| `roles/logging.configWriter` | Create, pause and resume the Log Router → BigQuery routing sinks of Telemetry Extensions |
| `roles/monitoring.viewer` | Token and invocation metrics per model, log activity in Telemetry Extensions |
| `roles/discoveryengine.viewer` + `CustomAiControlPlaneLicenseReader` | Engines, assistants, agents and license assignments (the read-only custom role for `listUserLicenses` is created automatically) |
| `roles/aiplatform.user` | Read Agent Engine, call AI Analyst (Gemini), agent playground |
| `roles/iam.securityReviewer` | Read the project IAM policy (Users & Access page) |
| `roles/serviceusage.serviceUsageConsumer` | Use the quota project header on all calls |
| `roles/logging.logWriter` | Write the governance audit log (administrator and Caps API request id of every change sent to the Caps API, review decisions, exception changes), with or without the control features |
| `roles/storage.objectAdmin` (settings bucket only) | Store UI settings, budgets, the organization tree and personal widget layouts |
| `roles/secretmanager.secretAccessor` (secrets only) | Session signing key, initial admin password, OAuth client secret, Caps API key (`SERVICE_NAME-caps-api-key`, on that secret only). The secret of an OAuth client connected in the UI also gets `roles/secretmanager.secretVersionManager`. |
| `roles/run.invoker` (the dashboard service only) | The maintenance schedule calls the dashboard with OIDC tokens of the runtime service account |
| `roles/iap.admin` (on the IAP resource of the IAP-protected Cloud Run service only) | Adds accounts approved in the UI to the IAP allowlist (`google` and `iap` modes) |
| Optional: `roles/modelarmor.viewer`, `roles/cloudtrace.user`, `roles/networkservices.viewer`, `roles/networksecurity.viewer` | Model Armor, agent traces and topology, Agent Gateway reads. The deployment continues if they cannot be granted. |

**Control features (only when `ENABLE_GOVERNANCE_ACTIONS=true`)**

| Role | Purpose |
|---|---|
| `roles/resourcemanager.projectIamAdmin` | **Not granted by default** (only with `GRANT_PROJECT_IAM_ADMIN=true`). Used for releasing the marker roles left by the retired allow-policy swap (`iam_allow_swap`), giving back roles removed by the old 'block all AI access', and 'Apply' in Caps API onboarding (grants the Caps API service accounts their roles, on workspace projects and the organization only) (etag-based `setIamPolicy`). |
| `CustomAiControlPlaneGatewayManager` | Create, update and delete Agent Gateways and switch access authorization ([7.4](#74-agent-gateway)) |
| `CustomAiControlPlaneGeFeatureManager` | Change Gemini Enterprise app feature switches and model selection and read AI developer tools settings (`discoveryengine.engines.get/list/update`, `widgetConfigs.get`, `devToolsConfigs.get`, [7.2](#72-gemini-enterprise)); also granted in linked projects |

**No IAM Deny rights**: the runtime service account holds no IAM Deny role (neither `roles/iam.denyAdmin` nor `roles/iam.denyReviewer` on the organization) and no `roles/iam.roleAdmin`. Only the Caps API's enforcer job service account writes IAM deny policies. Grants for an enforcement job, scheduler or Pub/Sub (`roles/run.jobsExecutor`, `roles/iam.serviceAccountTokenCreator` for the Pub/Sub service agent, `roles/pubsub.publisher` for sink writers) are no longer made.

**Linked projects (`SCAN_PROJECTS`, `scripts/deploy.sh`)**: `roles/bigquery.dataViewer`, `roles/logging.viewer`, `roles/logging.privateLogViewer`, `roles/monitoring.viewer`, `roles/aiplatform.viewer`, `roles/discoveryengine.viewer` with `CustomAiControlPlaneLicenseReader`, `roles/iam.securityReviewer`, `roles/modelarmor.viewer`, `roles/networkservices.viewer`, `roles/networksecurity.viewer` and `roles/cloudtrace.user`, plus `roles/logging.configWriter` with `ENABLE_LINKED_TELEMETRY_ROUTING=true` (the default) and `CustomAiControlPlaneGeFeatureManager` with `ENABLE_GOVERNANCE_ACTIONS=true` (the default).

**Sign-in bridge (`google` mode)**: The bridge runs as its own service account (`SERVICE_NAME-signin`, at most 23 characters of the service name). It has no project roles and can read only the session signing key.

**Antigravity access state**: the access state on the Users pages comes from the Caps API, not from the project allow policy ([8.6](#86-when-the-caps-api-is-not-configured-or-unreachable)). The Caps API's IAM deny policy also covers group, inherited and workforce access.

---

## 7. Features and calculation methods by page

### 7.1 Overview

Brings the key KPIs of each module together on one page and shows the change compared with the previous period of the same length. KPIs of disabled modules are shown as "Module disabled".

**My widgets**: pin dashboards created in Telemetry Extensions to the Overview and arrange them your way.

- Select **Add widget** and choose the dashboard, what it shows (summary, events per day, breakdown, status breakdown or latest entries) and its size (small, medium, wide). The **Add to Overview** button on a dashboard page pins it too.
- Drag a widget by its handle to change the order. With the keyboard, press the arrow keys on the handle, or use Move earlier / Move later in the widget menu.
- Other pages (Gemini Enterprise, Users & Access and so on) can hold widgets too, with **Add a widget to this page** at the bottom.
- Layouts are saved per person (`GET/POST /api/v1/layouts`) in `users/<user hash>.json` in the settings bucket; file names never contain email addresses. Every signed-in person saves only their own layout.
- Widget data uses the same API as the Telemetry Extensions dashboards, so the selected period, caching and viewer masking apply in the same way.

### 7.2 Gemini Enterprise

Shows active users, prompts, calls per agent, uploaded files and license seats (assigned, used and idle seats). Counting follows the rules in [6.3](#63-gemini-enterprise-logs). License seats are summed over every location in `DISCOVERY_ENGINE_LOCATIONS`; with more than one location the tables show a Location column.

**Feature management & model selection** (`#/gemini-enterprise/features`, `#/gemini-enterprise/features/models`, the **Feature management** tab at the top of the page): compare and bulk-update both **feature switches** (`Engine.features`) and **model selection** (`Engine.modelConfigs`) across every Gemini Enterprise app in one view.

- **Feature switches**: columns are every Gemini Enterprise app (`appType=APP_TYPE_INTRANET`, or an engine with feature or model overrides) of the selected projects in every location of `DISCOVERY_ENGINE_LOCATIONS`; rows cover every Discovery Engine v1 documented feature key (agent gallery, no-code agent builder, agent marketplace, scheduling, preview agents, plugins, skill security scan, model selector, Gemini Notebook, code extraction, Canvas & app sharing, music & speech generation, memory and more), plus any undocumented keys already set on an app under **Other features**.
- **Model selection**: switch to **Model selection** inside the card to manage per-app `Engine.modelConfigs` overrides against the authoritative Gemini Enterprise model catalog synced live from Discovery Engine `WidgetConfig` (`GET .../widgetConfigs/default_search_widget_config?modelInfoView=ADMIN`) — covering every selectable Gemini chat, image generation, and third-party partner model along with live `enabledByDefault`, `adminOverridable`, and supported `regions` metadata. Per-app end-user `WidgetConfig` reads (`resolvedModels`) also highlight models currently active in each web app's model selector with a green dot. Third-party Claude models require Pay-as-you-go usage above quota and one-time Terms of Service acceptance per project in Google Cloud Console.
- **States**: features show **On** (`FEATURE_STATE_ON`), **Off** (`FEATURE_STATE_OFF`) and **Default**; models show **Enabled** (`MODEL_ENABLED`), **Disabled** (`MODEL_DISABLED`) and **Default** (key absent = product default). Feature keys starting with `disable-` are **restrictions** (On blocks the capability; values are never inverted). An app with `*` (master switch) set ignores its other feature switches.
- **Find & bulk apply (administrators)**: search, category chips, **Mixed only**, **Explicit only**, project picker, and **Export CSV**. Stage changes cell by cell, per row across all shown apps, or by copying a baseline app across features and models together, then review the unified before → after diff and apply atomically (up to 100 apps per apply).
- **How it applies**: `POST /api/v1/gemini-enterprise/features/apply` re-reads each app (`GET .../engines/{id}`), merges only the changed feature keys and model IDs into the current maps, and sends one `PATCH https://{location}-discoveryengine.googleapis.com/v1/projects/{project}/locations/{location}/collections/default_collection/engines/{app}?updateMask=features,modelConfigs` (`global` uses `discoveryengine.googleapis.com`), including only maps that changed so concurrent console edits are preserved. Every apply writes one `ge_features_update` entry (including `modelChanges`) to the governance audit log. Viewers can only read.
- **New apps and refresh**: cached for 60 seconds; select **Refresh** to bypass the cache (`?refresh=1`). Applying changes clears the cache automatically.
- **Permissions**: reading needs `roles/discoveryengine.viewer`; changing needs `discoveryengine.engines.update`. Deployments with `ENABLE_GOVERNANCE_ACTIONS=true` (default) grant the least-privilege custom role `CustomAiControlPlaneGeFeatureManager` (`discoveryengine.engines.get`, `.list`, `.update`, `widgetConfigs.get`, `devToolsConfigs.get`) in the primary and linked projects.

**AI developer tools & Antigravity model selection** (`#/gemini-enterprise/dev-tools`, the **AI developer tools** tab at the top of the page, also linked from the **Antigravity Controls** header):

- **Live multi-project & multi-location audit**: reads Discovery Engine `v1alpha` `DevToolsConfig` across every workspace project and location (`global`, `us`, `eu`, plus any configured `DISCOVERY_ENGINE_LOCATIONS`).
- **Antigravity authorized models (`modelConfig`)**: compares Google (Gemini) model policies (**All Gemini (default)** when empty vs **Custom allowlist**) and opted-in third-party models (`Anthropic Claude Opus 5.5`, `Claude Sonnet 5.5`, PAYG) in both a **Policy summary** table and a full **Model matrix**.
- **AI developer tools settings**: compares enablement (`devToolsEnabled`), compliance logging (`metadataLoggingEnabled`, `promptAndResponseLoggingEnabled`), security policies (outside-workspace file access `Deny`/`Always ask`/`Allow`, terminal auto-execution `Require review`/`Proceed in sandbox`/`Always proceed`, sandbox mode), external web access (browser access, JavaScript auto-execution), MCP servers & `mcpAllowlist` JSON inspector modal, plugins/marketplace restrictions, and PAYG overage across locations, with drift filtering and CSV export.
- **Console-managed writes**: Google Cloud currently restricts `DevToolsConfigService.UpdateDevToolsConfig` writes to Google Cloud Console's first-party client (external REST callers receive `404 Method not found`). The dashboard therefore audits all projects and locations live as read-only and provides one-click **Edit in Console** links per project.

- **API summary**:

  | Endpoint | Access | Content |
  |---|---|---|
  | `GET /api/v1/gemini-enterprise/features[?project=ID][&refresh=1]` | Signed in | `apps[]` (metadata, `features{key: on\|off}`, `allFeatures`, `models{modelId: on\|off}`, `resolvedModels[]`, `defaultModelId`), `keys`, `modelKeys`, `resolvedModelMeta`, `otherEngines`, `complete`, `unreadableProjects` |
  | `POST /api/v1/gemini-enterprise/features/apply` | Administrator, CSRF, governance rate limit | Body `{"changes": [{"project", "location", "engineId", "set"?: {...}, "setModels"?: {"gemini-4-argon": "on", "claude-opus-5-5": "default"}}]}` (up to 100 apps, 64 feature keys & 64 models per app). Response `results[]`, `updated`, `unchanged`, `failed`, `auditLogged` |
  | `GET /api/v1/gemini-enterprise/dev-tools[?project=ID][&refresh=1]` | Signed in | `configs[]` (per project/location `devToolsEnabled`, `logging`, `agent`, `browser`, `mcp`, `plugins`, `models`, `overage`, `features`), `observedModels`, `observedThirdPartyModels`, `writeSupported: false`, `complete`, `unreadableProjects` |

### 7.3 Gemini Notebook

Counts active notebooks, users and prompts from Gemini Notebook Data Access audit logs.

### 7.4 Agent Gateway

Governs and monitors the policy enforcement points for agent traffic across three views (`#/gateway`, `#/gateway/traffic`, `#/gateway/api`):

- **Gateways (`#/gateway`)**: Lists Google-managed and self-managed `agentGateways` across the workspace together with their attached `authzPolicies`, `authzExtensions`, `telemetryPolicies`, bound and bypassing workloads (Agent Runtime agents and Gemini Enterprise apps), Log Router audit export sinks, and severity-ranked governance findings (default-deny egress without a policy, audit-only access authorization, fail-open extensions, missing or mismatched Agent Registry, and observability gaps). Administrators can create, update and delete Google-managed gateways, attach Identity-Aware Proxy (Unified Access Policies V2) authorization extensions and policies to `AGENT_TO_ANYWHERE` gateways, and switch enforcement between **audit-only (`DRY_RUN`)** and **enforced (`ENFORCED`)**. Before deleting policies, the service re-checks live workload bindings without caches so an active gateway is never stripped of its policies and turned default-deny.
- **Traffic (`#/gateway/traffic`)**: Combines gateway request logs (`networkservices.googleapis.com/gateway_requests`), Identity-Aware Proxy Data Access audit logs (`egressViaIAP`), Cloud Monitoring metrics (`https/request_count`, `https/total_latencies`, `extension/invocation_count`, `extension/failed_open_count`), and Model Armor / semantic governance verdict logs to show allow and deny trends, agent-identity-to-destination pairs that were denied or would be blocked once enforced, top destination hosts with Agent Registry match status, inspected MCP methods and tools, and recent denied requests with Cloud Trace links.
- **AI API calls (`#/gateway/api`)**: Shows the calling principals, services and methods, outcomes (success, denied, throttled, error), failure history and model invocations for the AI services registered in `gateway.services`, whether or not the call passed through an Agent Gateway.
- **APIs and IAM**: Reading gateways requires `networkservices.googleapis.com`, `networksecurity.googleapis.com`, `roles/networkservices.viewer` and `roles/networksecurity.viewer` (granted as optional roles by `scripts/deploy.sh` on the primary and linked projects). Creating, updating or deleting gateways and managing access authorization use the least-privilege custom role `CustomAiControlPlaneGatewayManager`, granted on the primary project when `ENABLE_GOVERNANCE_ACTIONS=true` (the default; also enable `iap.googleapis.com` and `agentregistry.googleapis.com`). For Terraform deployments or gateways in linked projects, grant those permissions (or `roles/networkservices.editor` and `roles/networksecurity.editor`) to the runtime service account on each target project.

### 7.5 Agent Registry and Deployments

- **Agent Registry**: Combines Agent Engine (Gemini Platform) and Gemini Enterprise agents into one catalog. An agent is classified as idle when `agent_lifecycle.idle_days` (default 14 days) have passed since its last call, and as a deprecation candidate when `deprecation_days` (default 50 days) have passed.
- **Deployments**: Shows, for each Agent Engine runtime, the runtime identities (service accounts), invocation volume, model usage by identity and runtime cost (resource-level billing export).
- **Agent details**: open a row of the Deployments table (or an Agent Engine entry in Agent Registry) and select **Open agent details** to look at one deployment in seven views. The address is `#/deployments/<project>/<region>/<engine ID>/<view>`, and only engines the workspace lists can be opened.

| View | Contents | Data source |
|---|---|---|
| Telemetry | Requests, error rate, latency percentiles (p50/p95/p99), CPU and memory allocation, response codes, stored sessions. Invocations, latency and tokens reported by the agent itself | Cloud Monitoring `aiplatform.googleapis.com/reasoning_engine/*`, `prometheus.googleapis.com/gen_ai.*`, Gemini Platform Sessions |
| Models and tools | Calls, error types, latency and tokens per model. Calls, failures and latency per tool. Model and tool calls per invocation | Cloud Monitoring `prometheus.googleapis.com/gen_ai.*` |
| Traces | The latest 100 traces and the span timeline of each (agent, model, tool) | Cloud Trace API |
| Topology | Call graph (client, agent, sub-agents, tools, models) drawn from the latest 25 traces, with calls per edge | Cloud Trace API |
| Revisions | Runtime revisions, their state and traffic split | Gemini Platform API v1beta1 `runtimeRevisions` (preview) |
| Evaluation | Online monitors, average score and trend per metric, evaluation runs that called this agent | Gemini Platform API `onlineEvaluators`, `evaluationRuns`, Cloud Monitoring `aiplatform.googleapis.com/online_evaluator/*` |
| Playground | Send a message to the deployed agent and see the answer, tool calls and tool results | Gemini Platform API `streamQuery` |

  - **Agent-reported metrics** (invocations, models, tools, tokens) appear only when the agent is built with Agent Development Kit 2.6 or later and deployed with `GOOGLE_CLOUD_AGENT_ENGINE_ENABLE_TELEMETRY=true`. **Traces** are written only by agents deployed with that variable too. Without it, only runtime metrics (requests, latency, CPU and memory) are shown, and the page says why.
  - **Topology** works differently from the Topology tab of the Google Cloud console (App Topology API): it aggregates call relationships from the agent's traces, so it is drawn only when the selected period has traces.
  - **Prompts and responses are never shown.** From traces only timing, structure, agent, model and tool names, token counts and error types pass; message bodies and tool arguments and results never leave the server. User IDs follow the viewer masking setting.
  - **The playground is for administrators only.** A message runs the real deployment (model and tool calls), costs tokens and can change data in systems the agent is connected to. The signed-in administrator's account is passed as the user ID, the AI rate limit (20 per minute) applies, and every call is written to the governance audit log (`agent_playground_query`) without the message body, also when it fails (result `failed`). The dashboard does not screen messages, so prompt and response screening (Model Armor and others) follows the agent's own configuration. Only agents with a streaming query method (Agent Development Kit) can be called.
  - **Permissions**: metrics are read with `roles/monitoring.viewer`, revisions, evaluation and sessions with Gemini Platform read access. Traces and topology need `roles/cloudtrace.user`; `scripts/deploy.sh` grants it on the primary project (as an optional role) and on linked projects, Terraform on the primary project. For agents in any other project, grant it there. The playground needs `aiplatform.reasoningEngines.query` (`roles/aiplatform.user`); linked projects get only the read role (`roles/aiplatform.viewer`), so agents there cannot be called. Views without permission stay empty with a data source notice.

### 7.6 Model Armor

Shows verdicts over time, matched filters (prompt injection, sensitive data and others), blocks by application and user, and event details. Viewers do not get the raw text.

### 7.7 Models & Tokens

- Models are discovered automatically from billing SKUs, Cloud Monitoring `model_user_id` and the `model` label of Antigravity inference logs (`model_id` in older entries). The SKU description is searched for a model family word (Gemini, Claude, Llama and others), and qualifiers such as region, modality, input/output and context tier are removed to group the SKUs under one key (for example, `gemini-3.8-flash`). The Gemini Platform format (`Gemini 3.8 Flash Global Text Input`), the Gemini API format and the Monitoring model ID are merged into the same model.
- Tokens per model are based on Cloud Monitoring `publisher/online_serving/token_count` (Gemini Platform), plus billed Gemini API tokens that Monitoring does not capture. For models without Monitoring metrics, token usage from billing SKUs is used. Invocations and error rate are calculated from `model_invocation_count`.
- When a product re-bills model usage under its own SKUs, that usage is shown separately in the "Usage by product" card. The same tokens are also billed to the underlying model, so they are not added to the model token total.
- When a new model such as Gemini 4 Carbon or Gemini 4 Argon is discovered for the first time, a "new models detected" notice appears. With `auto_enable_new_models: true`, the model is tracked immediately. With `false`, it is left out of totals until an administrator turns it on.
- You can turn off tracking for individual models in Manage catalog (or Settings > Model catalog).

### 7.8 Cost & FinOps

- **When a BigQuery Billing Export table is connected** (`costSource: "billing_export"`): Calculates exact gross cost, credits, net cost, cost by service and SKU, and the AI share of spend directly from invoiced SKUs.
- **When a Billing Export table is not connected yet** (`costSource: "token_estimate"`): Automatically computes **Token-Based Reverse Cost Estimation** from measured input/output token usage across Cloud Monitoring and audit logs × official Google Cloud public pricing (Cloud Billing Catalog SKUs + official pricing docs + model aliases/admin overrides) × synced `USD/<currency>` exchange rate, broken down per model and per day, with a transparent UI status badge indicating estimated cost.
- **Daily `00:00` (configurable) official pricing & multi-currency FX sync**: Cloud Scheduler (`${SERVICE_NAME}-maintenance`) syncs Google Cloud Billing Catalog SKUs, official generative AI pricing docs, BigQuery streaming/storage list prices, and multi-currency FX rates daily at midnight (`00:00` by default in `WORKSPACE_TIMEZONE`, configurable in **Settings > Data collection and cost**; administrators can also trigger an immediate sync). Any model rate change, FX shift, or unpriced model raises a review banner.
- **Spike detection**: A day is marked as a spike when cost rose by at least `finops.spike_threshold_pct` (default 50%) and by at least `spike_min_delta` compared with the previous day. When you select Explain with AI, Gemini summarizes the cause based on the SKU or model changes.

### 7.9 Users & Access

Brings each user's usage of all services, such as Gemini Enterprise, Gemini Notebook, Agent Gateway and Antigravity, into one row (by user, or by user and model). Select a user to open the details view. The action buttons below are shown to administrators only.

- **Usage**: activity over time per service, tokens and cost per model for Antigravity and Gemini Platform, agents and uploaded files. Viewers get no raw text and no file names.
- **Antigravity access**: the Caps API access state (allowed, capped, blocked, unknown, [8.6](#86-when-the-caps-api-is-not-configured-or-unreachable)), exception rule, cap period, cap usage or the credit ledger, when access returns, **Allow Antigravity** and **Disallow Antigravity** (through the Caps API). The period preview follows the Caps policy period and reset time zone. Service accounts capped by the Caps API are shown read-only, with a note to change them in the Caps API.
- **AI service and workspace access**: **Block all AI access** blocks every AI service of the user through the Caps API (an IAM deny policy, so group and inherited access are stopped too; project roles are not removed), ends their dashboard sessions and blocks future dashboard sign-ins. **Restore AI access** lifts the Caps API block and gives back the dashboard sign-in, together with any roles an earlier release removed with this action. Needs the Caps API.

### 7.10 Telemetry Extensions

Without any hardcoded log catalog, Telemetry Extensions inspects live Cloud Logging streams and BigQuery tables using real schemas, field-level statistics and Gemini profiling so administrators can bundle related logs into dashboards and route high-volume streams to BigQuery under strict cost controls.

1. **Dynamic discovery & field statistics**: Automatically discovers Cloud Logging streams and BigQuery tables (`workspace.audit_dataset`, `telemetry.routing.dataset`, `workspace.telemetry_datasets`), measuring 7-day entry counts and ingested bytes (`logging.googleapis.com/log_entry_count` and `byte_count`) plus observed field cardinality and candidate timestamp, actor, model, status, metric and message columns.
2. **Gemini profiling & semantic grouping**: Gemini (`gemini-4-argon` by default, configurable) profiles discovered schemas to generate plain-language titles/descriptions, recommended breakdown fields, sensitive-text warnings, and semantic **functional groups** cached in the settings store. Administrators can override any source's title, group, field mapping or visibility.
3. **Single-source & bundled group dashboards**: Add any source in one click or select **Bundle N logs into dashboard** on a group to aggregate multiple related logs into one unified dashboard (events per day, primary/status breakdowns, top users/models, and latest entries with viewer PII masking).
4. **Cost-controlled Log Router -> BigQuery routing**: Provision partitioned BigQuery sinks (`telemetry_routed` dataset by default) directly from a source or group with live monthly ingestion/storage cost estimates and full spend guardrails: **sampling %** (`sample(insertId, rate)`), **minimum severity**, **exclusion filters**, **partition retention days**, and **per-route + workspace daily GiB caps**. Routes that exceed their daily cap are automatically paused (`disabled=true`) and automatically resumed on the next day when budget resets (when IAM write roles are absent, ready-to-run `gcloud` / `bq` commands with the exact same filters and retention are generated).

### 7.11 AI Analyst

Converts natural language questions into BigQuery SQL, runs it, and shows tables, charts and a summary. The generated SQL is validated before it runs. After comments and strings are removed, the validator checks that it is a single `SELECT`/`WITH` statement, rejects DML/DDL, and checks that the referenced tables belong to allowed datasets (audit logs, billing, registered connectors). Execution is limited by `analyst.max_bytes_billed` and `analyst.max_rows`. The summary is based only on the result rows and does not follow instructions found inside the result data.

Query results can contain raw text columns such as prompts. Therefore, when viewer masking (`security.mask_pii_for_viewers`) is on, only administrators can use AI Analyst by default. To allow viewers, turn on **Allow viewers to use AI Analyst** in **Settings > Governance policy > AI Analyst limits** (`analyst.allow_viewers`). Viewer results mask only email addresses, so first check whether the datasets contain tables with raw text.

### 7.12 Chargeback (people, projects, organization)

Splits Antigravity usage cost by person, project and organization unit, and closes each month. The amounts of an open month come from the Caps API billing ledger (`GET /v1/billing/users`, the same ledger as the monthly usage report) and are **list-price estimates** ([8.5](#85-cost-basis)), not invoice lines; organization units, seat costs and the month close are computed by AI Control Plane, and closed months show their stored snapshot: Google bills per project and the bill has no user dimension. The project label that names a unit, seat prices and the month close dataset are set in **Settings > Chargeback**.

- **Cost basis** (v2.5.0+): no separate credit allocation; amounts follow the **Settings > Governance policy > Regular quota billing** toggle (`governance.antigravity.exclude_included_quota`, synced with the Caps policy). Off: the full amount including regular (included) quota usage. On: only the billed overage amount. The page shows `Basis: regular quota included / overage only`. Months closed before v2.5.0 keep their stored snapshot (including the credit column).
- **Projects**: each person's amount is split over the projects they used (`logName` of the inference log).
- **Organization (click to build)**: in **Chargeback > Edit organization**, build the department / cost-center tree and assign already-known **people** (Caps users), **groups** (Caps groups plus Google / Cloud Identity groups discovered from IAM — the same list as the Antigravity Groups tab) and **projects** (workspace projects) by clicking, then save. No CSV needed.
- **Organization attribution**, in order: ① person assignment → ② group assignment (live group members, falling back to the save-time snapshot) → ③ project assignment → ④ a project label (`chargeback.project_unit_label`) whose value equals a unit's cost center or unit id (spend attributed only this way never triggers a suspension or review, 8.4) → ④ unassigned. A person attributed to several units shows as `mixed`.
- **Organization CSV** (optional, for bulk loads): header `principal,unit_path,cost_center`; principal is an e-mail, `user:EMAIL`, a workforce principal URI, `project:PROJECT_ID`, or empty (defines a unit). Parent units are created automatically. Limits: 5 MB, 200,000 rows, depth 10, 20,000 units. A dry run lists errors with row numbers and the changes before you apply; the file itself is not stored, only its SHA-256.

  ```csv
  principal,unit_path,cost_center
  alice@example.com,Company/DivisionA/Team1,CC-1001
  project:division-b-ge,Company/DivisionB,CC-2000
  ```

- **Seat cost** (optional): with monthly prices per subscription tier in `chargeback.seat_prices` (USD, for example `SUBSCRIPTION_TIER_ENTERPRISE=21`), each person's current license assignments add a seat cost. Take the prices from your contract or billing export. The API has no assignment history, so past months use the current assignments (at close time).
- **Totals agree**: people = units = projects = total, to the cent; all are sums of the same integer-cent rows. A person who used a model without a price shows usage only, with `—` for amounts.
- **Month close**: only past months can be closed. A closed month shows its snapshot; closing again stores a new close id (earlier closes are kept and every close is audited). With `chargeback.close_dataset`, rows are also appended to `<dataset>.chargeback_close` (the runtime service account needs `roles/bigquery.dataEditor` on that dataset).
- **Unit and project budgets**: in **Chargeback > Monthly budgets**, give organization units and projects a monthly paid budget and choose what happens when it is used up (units: suspend, review or notify; projects: notify or hard cap, hard caps for workspace projects only) (8.3, 8.4).
- **API**: `GET /api/v1/chargeback/summary?month=YYYY-MM`, `GET /api/v1/chargeback/report?month=YYYY-MM&level=user|unit|project`, `POST /api/v1/chargeback/close`, `GET /api/v1/org/tree`, `GET /api/v1/org/editor`, `POST /api/v1/org/save`, `POST /api/v1/org/import`, `GET /api/v1/scope/projects`, `GET /api/v1/scope/candidates?kind=project|folder|organization&query=`, `GET` and `POST /api/v1/budgets`.

Foundations for many projects, external identity providers and editions:

- **Scope**: set `workspace.scope_type` to `folder` or `organization` and `workspace.scope_ids` to numeric ids to find every project below (nested folders included), up to `workspace.scope_max_projects` (default 500). `workspace.scope_filter: gemini_enterprise` (default) keeps projects with a Gemini Enterprise license configuration and never drops projects it cannot check. The runtime service account needs `roles/browser` on the folder or organization. Customers choose the scope themselves: in **Settings > Workspace and data sources > Workspace scope**, search the projects, folders and organizations the service account can see by name or ID and add them (up to 500 results at a time; narrow the search when there are more), or enter IDs directly.
- **Central audit dataset**: when an organization or folder aggregated sink writes every project's logs into one dataset, set `workspace.audit_project` (`AUDIT_PROJECT`) to that project. Only that dataset is read, filtered by `logName` when a project is selected. Inside a VPC Service Controls perimeter the sink's writer identity needs an ingress rule.
- **Workforce identity (external IdP) users**: usage and cost are counted. Suspensions and blocks are applied by the Caps API's IAM deny policy; how it handles workforce principals is described in the Caps API documentation.
- **Monthly credit by edition**: with `governance.antigravity.credit_source: license` (default) each person's monthly credit follows the subscription tier of their assigned license (`credit_by_tier`, default Standard 10 / Plus 15 / Standard emerging markets and pay-as-you-go 0). Unknown tiers or unreadable licenses fall back to `credit_per_user_month`; an individual limit rule with a monthly credit wins. Caps and reports use the same value.
- **License read cap**: `workspace.license_max_pages` (default 200 pages × 500 = 100,000 per project and location).

One-time commands for an organization or folder administrator when running on a folder scope (for an organization use `--organization=ORG_ID` and `gcloud organizations add-iam-policy-binding`):

```bash
# Let the runtime service account find the projects below the folder (inherited instead of per project)
gcloud resource-manager folders add-iam-policy-binding FOLDER_ID \
  --member="serviceAccount:RUNTIME_SA_EMAIL" --role="roles/browser"
# Route the AI logs of every project below the folder into one central dataset (same filter text as 6.1)
gcloud logging sinks create ai-control-plane-org-logs \
  bigquery.googleapis.com/projects/AUDIT_PROJECT/datasets/ge_analytics \
  --folder=FOLDER_ID --include-children --use-partitioned-tables --log-filter="$(cat ai-log-filter.txt)"
gcloud logging sinks describe ai-control-plane-org-logs --folder=FOLDER_ID --format='value(writerIdentity)'
```

Grant the printed writer identity BigQuery Data Editor on that dataset and put `AUDIT_PROJECT` in `workspace.audit_project`. To grant the license read custom role (14.5) on a folder, define the role at the organization level.

---

## 8. Antigravity per-user caps and suspension

Antigravity per-user usage, caps, blocks, review and exception rules and enforcement are managed by the **Caps API** ([`gcp-ai-usage-caps-api`](https://github.com/ldu1225/gcp-ai-usage-caps-api)). AI Control Plane is its console: the values on screen are read from the Caps API, and administrator changes are sent to it. Cap models (fixed period caps, credits), settlement period rules, safety gates, the IAM deny policy, quotas and limits are documented in the Caps API documentation (README, `openapi.yaml`).

### 8.1 Components and responsibilities

| Area | Caps API | AI Control Plane |
|---|---|---|
| Usage aggregation | Collects the `inference_response` log and aggregates it per person and model (`/v1/usage/*`) | Reads it from the Caps API and shows it |
| Caps, blocks, exception rules | Stores and evaluates them (`/v1/caps/*`, `/v1/users/{email}/block`) | Edits them on screen and sends them to the Caps API |
| Enforcement | Enforcer job (IAM Deny Admin), scheduler, Pub/Sub usage-event pipeline | Does not enforce. **Run enforcement now** asks the Caps API to enforce |
| Model usage, price list | `/v1/models`, `/v1/pricing` | Shows them |
| Credit budgets (D1), review queue (D3), organization unit budgets (D4) | Applies the block or unblock | Computes and decides (BFF logic, [8.4](#84-logic-that-stays-in-ai-control-plane-d1-d3-d4)) |
| Invoiced cost (credits and discounts applied) | None | Cost & FinOps page (billing export) |

- AI Control Plane is a backend-for-frontend (BFF) over the public Caps API. It calls it with one scoped API key (`usage:read`, `caps:read`, `caps:write`, `users:write`, `models:read`; never `admin`), and the browser never talks to the Caps API. Administrator sign-in, the CSRF check and viewer and guest masking stay in AI Control Plane.
- Reads are cached for 60 seconds. When the Caps API cannot be reached, the last answer is shown with a warning for up to 15 minutes, and writes are refused with `503` (fail closed). Enforcement does not stop when AI Control Plane cannot reach the Caps API, because the Caps API's enforcer job and scheduler run on their own.
- Every change an administrator sends is recorded in the AI Control Plane audit log with the signed-in administrator and the Caps API request id.

### 8.2 Getting started

1. Install the Caps API (installation guide in the Caps API repository, [Install](#install)). The Caps API installation sets up the organization roles for IAM Deny blocks and usage collection (log sinks, Pub/Sub).
2. A Gemini Enterprise administrator turns on **Metadata logging** ([6.5](#65-antigravity-inference-logs)).
3. Deploy AI Control Plane with `--caps-api-url` (and `--caps-api-project` to issue the key) ([4.5](#45-governance-and-schedules)). The deployment first checks `GET /v1/health` and that the key can `GET /v1/caps/policy`.
4. On the health page (data sources in the top bar), check that the Caps API is connected, and its version and time zone ([8.6](#86-when-the-caps-api-is-not-configured-or-unreachable)).
5. Set the caps in **Antigravity Controls > Cap policy > Edit policy**. Saving sends only the changed fields to the Caps API policy (`PUT /v1/caps/policy`), and the page shows the Caps API policy as it is.
6. In the **Enforcement** card at the top, choose **Automatic** or **Manual review**. In automatic mode the Caps API suspends people over their cap; in manual review they go to the review queue.

### 8.3 What each screen does

| Screen, button | What happens (Caps API calls) |
|---|---|
| Antigravity Controls: status, usage and caps per user | Combines the Caps API policy (`GET /v1/caps/policy`), per-person rows (`GET /v1/caps/users`) and usage (`/v1/usage/*`) into the state, cap usage and restore time. Whether usage logs arrive is decided over the last 30 days (`GET /v1/usage/users?surface=antigravity`), so on the first day of a new settlement period, when this period's usage is still 0, the screen does not warn "no logs" and shows the last activity time and the requests and people of the last 30 days |
| Antigravity Controls: period selector (current cap period, last 30 days, last 90 days, one of the last 6 months) | A past period reads Caps API `GET /v1/usage/users?surface=antigravity` for that period and shows tokens, requests and the list-price estimate per person and per model (read-only; the API accepts the last 24 months). When the current period has no usage, **View last 30 days** and **View YYYY-MM** (last month) buttons are shown |
| Antigravity Controls: last enforcement | The newest entry of the Caps API audit log `GET /v1/audit-logs?action=caps.enforce` (time, result, dry run or not). The scheduler card's last run shows the same value |
| Exception rules (always allow, individual limit, always block) | Allow and limit: `PUT /v1/caps/users/{email}` (allow also unblocks). Always block: a block rule and `POST /v1/users/{email}/block`. Delete: `DELETE /v1/caps/users/{email}` or `POST /v1/users/{email}/unblock` |
| Allow and disallow Antigravity on the Users pages | Allow: an allow rule until the period ends, and an unblock. Disallow: a block rule and a block |
| Review queue (D3) | Approve a suspension: `POST /v1/users/{email}/block` (until the next reset). Allow for this period: an allow rule until the period ends |
| Run enforcement now | `POST /v1/caps/enforce`, always with an explicit `dryRun: false` (the Caps API defaults to a dry run) |
| Enforcement card | The Caps API policy (enforcement method, blocked services, surge guard), project caps, and whether anything is left over from the engine of earlier releases (for example the deny policy `ai-control-plane-caps`) |
| Admin audit log | The Caps API audit log (`GET /v1/audit-logs`) |
| Monthly usage report | The Caps API billing ledger (`GET /v1/billing/users`). Month boundaries follow the Caps policy period and reset time zone. Only people with Antigravity usage are listed; people who used only other services (for example Gemini Enterprise rows with requests but no tokens) are left out. When the month is empty, a **View YYYY-MM report** (last month) button is shown |
| Settlement period preview | Computes the values being edited with the Caps policy period rules and reset time zone (no data read) |
| Chargeback > Monthly budgets | Organization unit budgets (D4) are stored in AI Control Plane. Project budgets are synced to Caps project caps (`PUT /v1/caps/projects/{id}`): notify budgets as `notify`, hard caps as `hard_cap` only when **Manage hard caps** (`governance.antigravity.spend_caps`) is on |
| Chargeback > Project hard caps | Read `GET /v1/caps/projects`, apply `PUT /v1/caps/projects/{id}` (`apply: true`), lift `POST /v1/caps/projects/{id}/lift` |
| Chargeback (open month) | Caps API `GET /v1/billing/users`, plus organization units, seat cost and month close. Closed months show the stored snapshot |
| Users & Access: block and restore all AI access | Block: a Caps API block on every AI service and a dashboard sign-in block. Restore: unblock and sign-in allowed again (roles an earlier release removed are given back too) |

A Caps API project hard cap stops every principal in the project (service accounts can be exempted, see [8.8](#88-service-accounts-services-to-deny-and-the-preview-before-saving-v2100-caps-api-190-or-newer)), so saving budgets never creates one unless an administrator turned on hard cap management.

### 8.4 Logic that stays in AI Control Plane (D1, D3, D4)

These three behaviors do not exist in the Caps API. AI Control Plane computes them as BFF logic and acts through Caps API blocks and unblocks.

- **Credit budgets (D1)**: weekly free credit (monthly credit ÷ 4), the personal monthly paid budget and monthly credit by license tier (`credit_by_tier`) are computed from Caps API usage. When a budget is used up, AI Control Plane sends `POST /v1/users/{email}/block` until the next restore time (`until`), and an `unblock` when access must come back.
- **Review queue (D3)**: in manual review mode, people over their cap go to the queue; when an administrator approves a suspension, the Caps API blocks them.
- **Organization unit budgets (D4)**: Caps API billing amounts are rolled up over the organization tree ([7.12](#712-chargeback-people-projects-organization)); when a budget is used up, its suspend, review or notify action runs through the same block and review path. Spend attributed only by a project label never triggers a suspension or review. Threshold alerts (default 50, 80, 100 %) are sent once per month to the governance webhook (Slack or Google Chat only) by the maintenance tick, measured on the same Caps API figures; a threshold is recorded only after the webhook accepted the message, so a failed delivery is retried on the next tick. Without the Caps API the alert task is skipped and the maintenance status says why.

### 8.5 Cost basis

- Per-person cost from the Caps API is a **list-price estimate** (or the contract price, when one is set in the Caps API). The page labels these amounts "list-price estimate".
- **Invoiced cost** with credits and discounts stays on the Cost & FinOps page ([7.8](#78-cost--finops)), which reads the billing export. The two figures can differ.

### 8.6 When the Caps API is not configured or unreachable

- Without `CAPS_API_BASE_URL` and the API key, these screens answer `HTTP 503` with the code `caps_api_not_configured` and a remediation message: Antigravity Controls (status, rules, review, Run enforcement now, enforcement card, audit log), monthly budgets, project hard caps, the open month of Chargeback, and the access actions on the Users pages.
- Pages that combine several sources, such as Overview, Users and Models, keep working and show a `caps_api_not_configured` warning for the Antigravity part only.
- The access state on the Users pages comes from the Caps API rows for everyone: `active` and `over_cap` → allowed, `suspended` or a time-limited manual block → capped, `block` → blocked, no row → allowed. When the Caps API cannot be read, the state is `UNKNOWN` with reason `CAPS_API_UNAVAILABLE`.
- `GET /api/v1/health` has a Caps API check and a `capsApi` object (`configured`, `reachable`, `version`, `timezone`, `timezoneMismatch`; admin callers also receive `workspaceTimezone`, `hubProject`, `hubRegion`, and `serviceName`). `GET /api/v1/bootstrap` returns the same object from the last check.
- The Caps API counts days (dates only) in its own workspace time zone. When it differs from the AI Control Plane `WORKSPACE_TIMEZONE`, administrators see an auto-popup dialog once per browser session with 1-click sync (`POST /api/v1/system/caps-timezone`, Caps API `v1.7.2+`) or a copyable `gcloud` fallback + Re-check for older Caps APIs, plus a workspace-side option, a persistent "Fix now" action in Data Source Health, and a clickable top notice bar when dismissed.
- Antigravity Controls shows the settlement period, the reset time and the last activity and enforcement times in the Caps policy reset time zone (`reset_timezone`). With `Asia/Seoul`, for example, the reset reads `00:00 KST`.
- Token prices come from the Caps API price list (`GET /v1/pricing`); the Policy & operations tab shows "Caps API price list · N models", and the usage source reads "Caps API".

### 8.7 Removed since the previous release

- The AI Control Plane's own enforcement engine: the allow-policy marker swap (`iam_allow_swap`), the IAM deny policy writer, the enforcement Cloud Run job, the Cloud Scheduler job for enforcement, real-time Pub/Sub usage events, the Cloud Billing spend-cap engine and the caps drill (`scripts/caps_drill.py`).
- The old entry points (`POST /api/v1/governance/antigravity/enforce` called with a scheduler OIDC token, `POST /api/v1/governance/antigravity/usage-event`, bulk suspension `/cap`, marker role setup `/setup`) answer `410 Gone`. Delete the scheduler jobs and subscriptions left by an earlier deployment with `scripts/acp_freeze_enforcement.sh --delete` ([14.3](#143-upgrading)).

### 8.8 Service accounts, services to deny, and the preview before saving (v2.10.0, Caps API 1.9.0 or newer)

**Services**: choose which of Antigravity, Gemini Platform and Gemini Enterprise count toward the caps and are denied (policy editor, or **Settings > Governance > Enforcement**). At least one stays on.

**Preview before saving**: a change that can suspend someone is saved only after its impact was confirmed. The server asks the Caps API again when it saves, so a request that does not come from the page is refused in the same way.

| Situation | What happens |
|---|---|
| A change that only loosens (a higher cap, a service off) | Saved at once |
| Someone would be newly suspended | The people and service accounts are listed, and it is saved after you confirm. If the list grew since, you confirm again |
| The impact cannot be determined (for example, logs could not be read) | The policy, a group cap and a project cap are not saved. The cap of one person or one service account can be saved after you confirm that the impact is unknown. When the only reason is that this period has no usage at all, the policy in manual mode, and rules that cannot block a service account, can be saved after you confirm |
| A new group with a cap | The group is saved first, its cap after you confirm the impact |
| One cap for many people at once | People who are already over it are left out |

**Service accounts** have their own filter and badge in the user list. They are not counted as people, licenses or chargeback head count.

- The default is **Only alert**. Default caps and group caps do not block a service account.
- The details of an account set what happens when its cap is reached (only alert, ask for review, block), which services count, an amount per service and per project, and an end date. Choosing Block shows the projects that use the account, its requests in the last 24 hours and its last use, and needs `BLOCK` to be typed.
- **A block covers AI services only.** There is no sign-in block and no license action for a service account.
- For a project hard cap you choose whether it also stops service accounts (block, exempt). With exempt, service accounts of the same organization and the agents of the project keep running. Service accounts from outside the organization and agents of another project were not measured and may stop.

**Protected accounts** show a lock badge and the reason, have no cap or block buttons, and are refused by the server. They are the accounts the Caps API runs as, Google-managed service agents, accounts registered in the Caps API, and the account this dashboard runs as. The dashboard registers its own account with the Caps API when it is deployed and when it starts. Until the Caps API confirms it, Gemini Platform blocking cannot be turned on. An account with the same name in another project is not protected.

**What is counted and what is blocked**: measured on real Google Cloud projects. "Not measured" means exactly that.

| Calls | Counted in the amount | Blocked |
|---|---|---|
| Gemini `generateContent`, streaming | Yes | Yes (about 2 minutes to take effect) |
| OpenAI-compatible chat, `predict` embeddings | No. There is no token log, so they are shown as calls without a token count | Yes |
| Images and video (Imagen, Veo, Gemini image), partner models (Claude), Live API | Not measured | Yes |
| Batch prediction | No. No token log was found | Only when **Also deny batch prediction jobs** is on |
| Creating cached content (`cachedContents.create`) | Not measured | No |
| Tuning | Not measured | Job creation is not stopped (cost not measured) |
| Evaluation (`evaluateInstances`) | Not measured | Not blocked (cost not measured) |
| Model calls of an Agent Engine with default settings | Logged as a Google service agent, not as the caller | No cap of its own, because service agents are protected. Give the engine its own service account to cap it. It keeps running when a project hard cap is reached |
| An engine that runs with an agent identity | Shown as "Agent identity" | No cap of its own. A project hard cap stops it, unless the cap exempts service accounts |
| Calls that log no caller (for example API keys) | Shown as "no identity" | Not by a personal cap. Use a project cap |
| A blocked person who calls through a service account (Token Creator) | Logged as that service account | No. Block the service account or remove the role |

A cost cap is therefore not a ceiling for all AI spend. When calls without a token count exist, the amount is marked **Amount incomplete**.

**With Caps API 1.8.x** everything that worked before still works. The new controls are hidden and an upgrade hint is shown. Gemini Platform blocking cannot be newly turned on; if it is on already, it stays on. Before you go back to a Caps API older than 1.9.0, turn off **Also deny batch prediction jobs** and wait for one enforcement run: the older version cannot read a deny policy that contains that permission. `GET /v1/caps/rollback-check` of the Caps API tells you whether going back is safe.

### 8.9 Cap increase requests, limits across groups, and the cost Google logged (v2.11.0, Caps API 1.10.0 or newer)

**Cap increase requests** (**Review & access**): a badge shows how many are open. An administrator approves with the same or another amount, rejects with a note, or cancels. Approved **for this cycle**, the person returns to the previous cap after the reset. Acting on a request that is already decided reloads the list. Requests are filed through `POST /v1/cap-requests` of the Caps API (for example from your portal). This console has no page where users file one themselves.

**People in several groups** (policy editor): use the cap of the group with the highest priority, or the **lowest cap** of all their groups. A change in either direction is saved only after the preview is confirmed.

**Warning levels** (policy editor): one to five percentages for a person's own quota status. Empty means the default (75% and 90%).

**Usage views** show the cost and WTU that Google wrote to the log, and failed calls. Failed calls count neither as requests nor as cost. Models with a contract price use the contract price.

**WTU pool**: one next reset time that applies to everybody, with its time zone. It is marked as estimated while the new cycle has no usage yet.

**Caps API installed without BigQuery**: the pages say that Gemini Enterprise request counts are unavailable and that history is limited to the log retention.

**Enterprise security & landing-zone hardening (v2.11.2, Caps API 1.10.2 recommended)**: runtime `CapsClient` automatically passes Google OIDC ID tokens (`X-Serverless-Authorization`) under `run.managed.requireInvokerIam`, adds full CMEK (`--kms-key auto`), isolated Cloud Build staging bucket, deployment-keyed HMAC anonymization and strict viewer/Analyst RBAC, zero-tombstone `teardown.sh`, and pins automatic hub upgrades in `scripts/deploy.sh` to `Caps API 1.10.2`. Time zone sync (`POST /api/v1/system/caps-timezone`) uses the policy impact preview flow on Caps API 1.9.0 and newer.

---

## 9. Configuration structure (config.yaml, environment variables, UI settings)

### 9.1 Load order

Later values override earlier values.

1. Built-in defaults
2. `config.yaml` (the path can be set with `CONFIG_PATH`)
3. `config.local.yaml` (same directory, optional, excluded from Git)
4. Environment variables (set by `scripts/deploy.sh` from `deploy.env`)
5. Settings saved in the UI (settings bucket)

Items changed in the UI are marked "Customized", and you can use **Reset to defaults** for each section. Items the deployment decides (`security.auth_mode`, `iap_audience`, `google_client_id`, `public_base_url`, `sign_in_bridge_url`, `bridge_return_url`, `guest_access`, `guest_redact_terms` and `governance.antigravity.scheduler_invokers`, `deny_policy_id`, and `caps_api.*`) cannot be changed in the UI, only in a settings file or environment variable.

### 9.2 Main settings

| Section | Keys | Description |
|---|---|---|
| `product` | `name`, `tagline` | Product name and tagline (white label) |
| `branding` | `organization_name`, `logo_url`, `accent_color`, `default_locale`, `default_theme` | Organization identity. The logo is an HTTPS URL or an `/assets/` path |
| `workspace` | `project_id`, `projects`, `scan_all_projects`, `quota_project_id`, `timezone`, `default_range_days`, `audit_dataset` | Primary and linked projects, auto-discovery and default query settings |
| `workspace` | `scope_type` (`projects` default / `folder` / `organization`), `scope_ids`, `scope_max_projects` (default 500), `scope_filter`, `audit_project`, `license_max_pages` | Folder and organization scopes and the central audit dataset ([7.12](#712-chargeback-people-projects-organization)) |
| `workspace.billing` | `project_id`, `dataset`, `table`, `account_id` | Billing export location |
| `workspace` | `discovery_engine_locations`, `agent_engine_regions`, `telemetry_datasets` | API locations and additional telemetry datasets |
| `security` | `auth_mode`, `admins`, `allowed_users`, `google_client_id`, `public_base_url`, `session_hours`, `sign_in_bridge_url`, `bridge_return_url`, `iap_audience`, `mask_pii_for_viewers`, `guest_access`, `guest_redact_terms` | Authentication and permissions |
| `storage` | `backend`, `gcs_bucket`, `gcs_object`, `file_path` | Settings store |
| `bigquery` | `max_bytes_billed` | Cost cap per query (default 20 GB) |
| `ai_engine` | `default_model`, `models`, `fallback_models`, `discover_models`, `restrict_to_allowed`, `location` | Models for AI Analyst and spike analysis |
| `modules` | `true`/`false` per module ID | Turn modules on or off |
| `model_catalog` | `auto_enable_new_models`, `disabled_models`, `excluded_sku_patterns`, `ai_grouping` | Model tracking policy |
| `gateway` | `services` | Services to monitor in Agent Gateway |
| `agent_lifecycle` | `idle_days`, `deprecation_days` | Thresholds for idle agents and deprecation candidates |
| `finops` | `spike_threshold_pct`, `spike_min_delta` | Cost spike thresholds |
| `pricing` | `currency`, `sync_time` (default `00:00`), `sync_timezone`, `model_aliases`, `model_overrides`, `alert_price_change_pct`, `alert_fx_change_pct`, `public_sources`, `fx_sources` | Official price and exchange rate sync, token-based cost estimates |
| `governance.antigravity` | `cap_model` (`period` default / `credit_budget`). Period caps: `period` (`daily` / `weekly` / `monthly` default / `custom` / `all` = last 90 days), `window` (`calendar` default / `rolling`), `reset_day` (default `1`), `reset_weekday` (default `0` = Monday), `reset_time` (default `00:00`), `reset_timezone` (empty = workspace time zone), `cycle_days`, `cycle_start`, `cost_cap`, `token_cap`, `request_cap` (`0` = off), `currency`. Credit caps: `credit_per_user_month`, `credit_source` (`license` default), `credit_by_tier`, `paid_budget_month` (-1 no limit, 0 credits only), `org_paid_budget_month`, `credit_model_prefixes`. Common: `enforcement_mode` (`manual` default / `auto`), `webhook_url`, the enforcement method `enforcement_backend` (`iam_deny` default / `notify_only`), services to deny `deny_antigravity` (on by default), `deny_ge_app`, `deny_agent_platform`, `block_batch_prediction` (`on` / `off`, empty = as set in the Caps API), `service_account_caps` (`explicit_only` alert only / `inherit` block like people, empty = as set in the Caps API, [8.8](#88-service-accounts-services-to-deny-and-the-preview-before-saving-v2100-caps-api-190-or-newer)), `surge_guard_min`, `surge_guard_ratio`, `spend_caps` (allows project hard caps, [8.3](#83-what-each-screen-does)), deployment setting `scheduler_invokers`. Cap and settlement period values are synced to the Caps API policy on save, and the page shows the Caps API policy ([8.2](#82-getting-started)) | Antigravity cap policy |
| `chargeback` | `allocation_mode` (`credit_share` default / `list`), `project_unit_label`, `seat_prices`, `close_dataset` | Chargeback ([7.12](#712-chargeback-people-projects-organization)) |
| `telemetry` | `discovery.*`, `ai.*` (`model` default `gemini-4-argon`), `inference.*`, `routing.*` (dataset `telemetry_routed`, sampling, minimum severity, retention, daily GiB caps) | Telemetry Extensions |
| `caps_api` | `base_url` (`CAPS_API_BASE_URL`), `read_timeout_seconds` (15), `write_timeout_seconds` (180), `max_retries` (2, idempotent GETs only; timeouts are not retried), `cache_ttl_seconds` (60), `stale_ttl_seconds` (3600), `swr_ttl_seconds` (600) | Caps API connection. The key is never in the settings; it is read only from the `CAPS_API_KEY` environment variable (Secret Manager mount). Not editable in the UI. |
| `analyst` | `max_bytes_billed`, `max_rows`, `allow_viewers` | AI Analyst query limits (default 10 GB, 500 rows), and whether viewers may use it (default `false`) |

### 9.3 Environment variables

Values that `scripts/deploy.sh` sets on Cloud Run, and that you set when you run the server yourself.

| Variable | Maps to |
|---|---|
| `PROJECT_ID`, `QUOTA_PROJECT_ID` | `workspace.project_id`, `workspace.quota_project_id` |
| `SCAN_PROJECTS`, `SCAN_ALL_PROJECTS` | `workspace.projects` (comma separated), `workspace.scan_all_projects` (`true`/`false`) |
| `SCOPE_TYPE`, `SCOPE_IDS`, `AUDIT_PROJECT` | `workspace.scope_type`, `workspace.scope_ids` (comma separated), `workspace.audit_project` |
| `AUDIT_DATASET_ID` | `workspace.audit_dataset` |
| `BILLING_PROJECT_ID`, `BILLING_DATASET_ID`, `BILLING_TABLE_ID`, `BILLING_ACCOUNT_ID` | `workspace.billing.*` |
| `WORKSPACE_TIMEZONE` | `workspace.timezone` |
| `DISCOVERY_ENGINE_LOCATIONS`, `AGENT_ENGINE_REGIONS` | Comma-separated lists |
| `DISABLED_MODULES` | Turns the listed modules off (`modules.<module ID>: false`) |
| `ORGANIZATION_NAME`, `PRODUCT_NAME`, `DEFAULT_LOCALE` | `branding.organization_name`, `product.name`, `branding.default_locale` |
| `AUTH_MODE`, `ADMIN_EMAILS`, `ALLOWED_USERS` | `security.auth_mode`, `security.admins`, `security.allowed_users` |
| `GOOGLE_OAUTH_CLIENT_ID`, `GOOGLE_OAUTH_CLIENT_SECRET` | Google sign-in (OAuth client mode). The client secret is injected from Secret Manager |
| `GOOGLE_OAUTH_REDIRECT_URI`, `GOOGLE_OAUTH_START_URL` | Overrides of the OAuth redirect URI and authorization start URL (advanced) |
| `OAUTH_CONNECT_SECRET` | Secret Manager secret (`projects/PROJECT_ID/secrets/NAME`) that holds the secret of an OAuth client connected in the UI |
| `ADMIN_INITIAL_PASSWORD` | Initial password of the built-in `admin` account (injected from Secret Manager). Without it, the account cannot sign in with a password (there is no default password on Cloud Run). A value that starts with `acp-init-` (generated by the installer) or `admin` forces a password change at the first sign-in. |
| `ALLOW_DEFAULT_ADMIN_PASSWORD` | Local development only. `true` accepts the first sign-in `admin`/`admin` (with a forced change) when `ADMIN_INITIAL_PASSWORD` is unset. Ignored on Cloud Run (`K_SERVICE`). |
| `PUBLIC_BASE_URL`, `SESSION_HOURS`, `SESSION_SECRET` | Public dashboard URL, session length, session signing key (injected from Secret Manager, 32 characters or more) |
| `SIGN_IN_BRIDGE_URL`, `BRIDGE_RETURN_URL` | Sign-in bridge URL (dashboard side), dashboard URL to return to (bridge side) |
| `IAP_AUDIENCE` | Audience of the IAP signed header. Required with `AUTH_MODE=iap`: without it the service does not start on Cloud Run and refuses every IAP sign-in elsewhere. |
| `IAP_ACCESS_RESOURCE`, `IAP_ORG_DOMAIN`, `IAP_OAUTH_CLIENT` | IAP resource managed from the UI (the sign-in bridge), primary domain of the organization, IAP OAuth client type (set by the deployment) |
| `GUEST_ACCESS`, `GUEST_REDACT_TERMS` | `security.guest_access`, `security.guest_redact_terms` |
| `SETTINGS_BUCKET` | `storage.gcs_bucket` |
| `SCHEDULER_INVOKERS` | `governance.antigravity.scheduler_invokers`: service accounts that may call the scheduler routes (maintenance, pricing sync, routing guard) with an OIDC token (comma separated) |
| `RUNTIME_SERVICE_ACCOUNT` | The deployment's runtime service account, also accepted on the maintenance, pricing sync and routing guard routes (if unset, the Cloud Run metadata server value) |
| `CAPS_API_BASE_URL` | `caps_api.base_url`: Caps API URL (https; http only for a loopback host in local tests) |
| `CAPS_API_KEY` | Caps API key. Read only from the environment, never from a settings file (on Cloud Run, mounted from the secret `SERVICE_NAME-caps-api-key`). Never written to logs or shown in the UI. |
| `MAINTENANCE_MONITOR` | `1` starts the in-process maintenance monitor in a local run (`AUTH_MODE=local`) too. By default it does not start there, so a local run does not touch a live settings bucket. |
| `PRICING_CURRENCY`, `PRICING_SYNC_TIME` | `pricing.currency`, `pricing.sync_time` |
| `TELEMETRY_AI_MODEL`, `TELEMETRY_DATASET`, `TELEMETRY_DATASET_LOCATION` | `telemetry.ai.model`, `telemetry.routing.dataset`, `telemetry.routing.dataset_location` |
| `AI_DEFAULT_MODEL`, `AI_LOCATION` | `ai_engine.default_model`, `ai_engine.location` |
| `HOST`, `PORT` | `server.host`, `server.port` |
| `CONFIG_PATH`, `LOG_LEVEL` | Path of `config.yaml`, log level (default `INFO`) |

If `workspace.project_id` is empty or starts with `your-`, the data APIs return `not_configured` and the UI shows setup guidance.

### 9.4 UI settings

| Tab | Contents |
|---|---|
| General | Product name, organization name, logo, accent color, default language and theme |
| Access control | Approved accounts and roles, approving and dismissing access requests, ID/password accounts, Google sign-in (IAP) allowlist, connecting a Google OAuth client |
| Workspace and data sources | Project, workspace scope (searchable picker of projects, folders and organizations), time zone, audit log dataset, billing export, API locations, data source health |
| Modules | Turn modules on or off (applies to every user immediately) |
| Model catalog | Automatic tracking of new models, turning off tracking for individual models |
| AI engine | Default model, fallback model order, allowed models, connection test |
| Data collection and cost | Pricing/FX sync schedule & currency, manual model rates & aliases, telemetry discovery limits, Gemini telemetry analysis settings, field hints & display renames, BigQuery routing cost controls |
| Governance policy | Antigravity cap policy (cap model, settlement period, enforcement mode; synced to the Caps API policy), enforcement method (deny policy, notify only) and project hard caps, webhook, AI Analyst limits, agent lifecycle, cost spike thresholds |
| Chargeback | Allocation, project label that names an organization unit, seat price per edition, BigQuery dataset for month close copies |
| About | Version, workspace project, Cloud Run service and revision, whether the settings store is durable and its last change, data handling |

---

## 10. Deploying with Terraform (optional)

`terraform/` is provided for organizations that manage infrastructure as code. In IAP mode (`auth_mode = "iap"`), it creates the service account, least-privilege IAM, the required APIs, a private settings bucket, Cloud Run and direct IAP on Cloud Run, and sets the Caps API URL (`caps_api_base_url`) and key secret (`caps_api_key_secret`, mounted as `CAPS_API_KEY`) on the dashboard. It creates no enforcement job, enforcement schedule, Pub/Sub usage events or organization Deny roles; `removed {}` blocks drop those resources of earlier module versions from the Terraform state. It requires Google provider 7.x. Terraform does not create the Caps API key secret, so create it first (the secret created by `scripts/deploy.sh` works too). Google sign-in mode and its secrets and the maintenance schedule are created only by `scripts/deploy.sh`; turn on the audit log sink, Data Access logs and Gemini Enterprise logs with `scripts/prepare.sh`. It does not create the custom roles (the license reader; the Agent Gateway manager; the Gemini Enterprise feature manager `CustomAiControlPlaneGeFeatureManager`) or grants on linked projects and workspace scopes either. Without the feature manager role, the feature matrix is read-only. Without the license reader role, Gemini Enterprise seats stay hidden ([14.5](#145-when-gemini-enterprise-lives-in-another-project)).

```bash
# 1. build the image
gcloud artifacts repositories create ai-control-plane --repository-format=docker --location=REGION --project=PROJECT_ID
gcloud builds submit --project=PROJECT_ID --region=REGION \
  --tag REGION-docker.pkg.dev/PROJECT_ID/ai-control-plane/ai-control-plane:2.11.2 .

# 2. write the variables file, then apply (terraform.tfvars is excluded from Git)
cd terraform
cp terraform.tfvars.example terraform.tfvars
terraform init
terraform plan
terraform apply
```

| Main variables | Default | Description |
|---|---|---|
| `project_id`, `region`, `service_name` | -, `us-central1`, `ai-control-plane` | Deployment location and service name |
| `container_image` | - | The built image |
| `audit_dataset_id`, `billing_*`, `quota_project_id` | `ge_analytics` and others | Data sources |
| `organization_name`, `product_name`, `default_locale`, `workspace_timezone` | `Your Organization`, `AI Control Plane`, `en`, `UTC` | Display |
| `discovery_engine_locations`, `agent_engine_regions` | `["global"]`, `["us-central1"]` | API locations |
| `auth_mode`, `enable_iap`, `iap_members`, `iap_audience` | `iap` (only `iap` or `auto` are accepted), `true`, `[]`, computed automatically | Authentication |
| `admin_emails` | `[]` | Administrators |
| `ai_default_model`, `ai_location` | `gemini-3.8-flash`, `global` | AI engine |
| `grant_project_iam_admin` | `false` | Grants `roles/resourcemanager.projectIamAdmin` to the runtime service account (same default as `GRANT_PROJECT_IAM_ADMIN` of the scripts) |
| `enable_governance_actions` | `false` | Earlier name of `grant_project_iam_admin`; `true` still grants the same role |
| `caps_api_base_url` | - | URL of the Caps API installed first (`CAPS_API_BASE_URL`) |
| `caps_api_key_secret` | - | Name of the Secret Manager secret that holds the Caps API key. The runtime service account reads only this secret, mounted as `CAPS_API_KEY`. |
| `public_base_url` | `""` (the run.app URL) | Public URL of the dashboard, for example the load balancer's. When set, it becomes `PUBLIC_BASE_URL`. |
| `enable_optional_apis` | `true` | Also enables the Cloud Trace, Model Armor, Network Services, Network Security and Cloud Billing Budget APIs. `false` when an organization policy blocks one of them |
| `settings_bucket_name`, `settings_bucket_location` | `""` (`PROJECT_ID-control-plane-settings`), `""` (`region`) | Settings bucket. The default name differs from `scripts/deploy.sh` (`PROJECT_ID-SERVICE_NAME-settings`). |
| `cpu`, `memory`, `min_instances`, `max_instances`, `ingress` | `1`, `1Gi`, `0`, `3`, `INGRESS_TRAFFIC_ALL` | Runtime resources |

Outputs: `service_url`, `service_account_email`, `settings_bucket`, `iap_audience`. Remove the deleted variables (`enforcement_backend`, `deny_attachment`, `enforcement_job_region`, `enforcement_schedule`, `grant_org_roles`, `realtime_enforcement`) and outputs (`enforcement_job`, `enforcer_service_account_email`, `usage_events_subscription`, `organization_role_commands`) from `terraform.tfvars` and from anything that references them. A project without an organization cannot create the OAuth client in code. For such a project, turn on IAP once in the Security tab of the Cloud Run console first, then apply.

---

## 11. Running locally

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

cp config.local.yaml.example config.local.yaml   # enter real values such as project_id (excluded from Git)
gcloud auth application-default login            # read real data with your own account

python3 src/backend_server.py
```

Open `http://127.0.0.1:8088`. In local mode (`auth_mode: auto`, outside Cloud Run), only connections from this computer (a loopback address) are accepted, as the administrator. Locally, too, the UI shows only real data from the connected project. Settings are saved in `data/settings.json` (excluded from Git). For the caps pages, set `CAPS_API_BASE_URL` and `CAPS_API_KEY` in the environment. With `AUTH_MODE=local` the in-process maintenance monitor does not start (this protects a live settings bucket); set `MAINTENANCE_MONITOR=1` to start it.

Running as a container (to check that the image starts):

```bash
docker build -t ai-control-plane .
docker run --rm -p 127.0.0.1:8080:8080 -e PROJECT_ID=my-project -e AUTH_MODE=local \
  -e GOOGLE_APPLICATION_CREDENTIALS=/creds/adc.json \
  -v "$HOME/.config/gcloud/application_default_credentials.json:/creds/adc.json:ro" \
  ai-control-plane
```

Check it with `curl http://127.0.0.1:8080/healthz`, which returns `{"status": "ok"}`. For an uptime check on Cloud Run, use `/health`: Cloud Run does not pass paths ending in `z` (such as `/healthz`) to the app. Inside a container, browser requests do not come from a loopback address, so local mode refuses them; use the dashboard through the `python3` run above or a Cloud Run deployment. `-p 127.0.0.1:8080:8080` publishes the port on this computer only.

---

## 12. Security model

- **Authentication**: Uses one of Google sign-in (bridge or OAuth client), IAP signed header (JWT) verification, or a loopback administrator for local development (refused on Cloud Run; there is no anonymous mode). Sessions are tokens signed with HMAC-SHA256 using purpose-derived keys, stored in a `__Host-` cookie (HttpOnly, Secure, SameSite=Lax). Sessions of accounts removed from the approved list become invalid immediately.
- **Authorization**: There are two roles, admin and viewer (guests of demos: [5.3](#53-guest-access-demo-only)). All write APIs are for administrators only; the only exceptions are the scheduler routes, which authenticate with OIDC tokens ([16.2](#162-api-contract)).
- **CSRF**: A double-submit cookie (`__Host-cp_csrf`, HttpOnly, SameSite=Strict) and the `X-CSRF-Token` header are verified with a constant-time comparison. Write requests with `Sec-Fetch-Site: cross-site` are rejected. Only the scheduler routes (maintenance, pricing sync, routing guard) authenticate with a Google OIDC token (issuer, audience URL, verified e-mail, allowed service account) instead of CSRF.
- **Browser protection**: Nonce-based Content-Security-Policy (no inline scripts or styles), `frame-ancestors 'none'`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, and HSTS over HTTPS.
- **Personal data minimization**: For viewers, emails are masked on the server, and Model Armor raw text and uploaded file names are not provided. The last octet of caller IPs is hidden. Tokens, cookies, CSRF values and raw prompt text are not written to logs, and upstream error messages are logged only with quoted literals and email addresses removed. Viewers see settings read-only, without deployment identifiers. In the enforcement status, viewers and guests see only whether project hard caps are on; per-project caps and the plan are for administrators only. Viewers do not get the access actions of user details (`iam.actions`).
- **Query safety**: All BigQuery values are passed as parameters, and table and column identifiers are used only after regex validation. `maximum_bytes_billed` is applied to every query.
- **Rate limits**: 600 general requests per minute per signed-in session (1,800 per minute for all sessions of one account together), 20 AI requests per minute, 10 governance writes per minute and 6 forced data source re-checks per minute; 120 sign-in attempts per minute per client and 30 AI requests per minute for all guests together. ID/password sign-in also limits failed attempts per account (10 in 15 minutes from one client, 100 in one hour in total). The full list of controls and the known limits is in [docs/security.md](docs/security.md) (Korean). Every user shares one Caps API key, so Caps API reads are cached and writes are never retried automatically.
- **Agent details**: the project, region and engine ID are validated and matched against the engines the workspace lists, so the dashboard's service account cannot be used to read projects or engines outside that list. Traces return allow-listed attributes only (no prompts, responses, tool arguments or results), and trace IDs of other workloads are answered with "not found". The playground is for administrators only, and every call is audited.
- **No IAM Deny rights**: the runtime service account has no IAM Deny role and no `roles/iam.roleAdmin`. Blocks (IAM deny policy) and safety gates live in one place, the Caps API, and only the Caps API enforcer job can write deny policies ([Section 8](#8-antigravity-per-user-caps-and-suspension)). `roles/resourcemanager.projectIamAdmin` is not granted by default (only with `GRANT_PROJECT_IAM_ADMIN=true`, [6.6](#66-runtime-service-account-permissions)).
- **Caps API key**: a scoped key (`usage:read`, `caps:read`, `caps:write`, `users:write`, `models:read`; never `admin`) is kept in the Secret Manager secret `SERVICE_NAME-caps-api-key`, readable only by the runtime service account. The key is never in a settings file, the settings bucket or the UI settings; it is read only from the `CAPS_API_KEY` environment variable and is not printed when the deployment issues it. The `Authorization` header is never logged, and the Caps API client uses only https with TLS 1.2 or later and does not follow redirects. The browser never calls the Caps API.
- **Secrets**: No service account keys are used. The session signing key, the initial admin password, the OAuth client secret and the Caps API key are in Secret Manager, and customer values are kept in `deploy.env`, `config.local.yaml` (both excluded from Git) or environment variables. The container runs as a non-root user (UID 10001).

---

## 13. Costs

Most of the costs that this dashboard creates are small. Actual amounts depend on usage.

| Item | Where the cost comes from | How to reduce it |
|---|---|---|
| Cloud Run | While requests are handled. Maintenance (every 15 minutes by default) also runs an instance briefly. | With `MIN_INSTANCES=0` (default), instances stop when there are no requests. A longer `MAINTENANCE_SCHEDULE` interval means fewer calls. |
| BigQuery | Bytes scanned by page queries, ingestion and storage of telemetry routes | Per-query cap `bigquery.max_bytes_billed` (default 20 GB), 120-second result cache, partition expiration on audit log tables, per-route sampling, retention and daily GiB caps |
| Cloud Logging | Data Access audit log ingestion volume | Turn on only the services you need (`ENABLE_DATA_ACCESS_LOGS`) |
| Cloud Build, Artifact Registry | Build time during deployment, image storage | Clean up old images |
| Cloud Scheduler, Secret Manager, Cloud Storage | Maintenance job, secrets, settings files | Very small |
| Caps API | Usage aggregation, enforcer job, scheduler, Pub/Sub usage events (costs of the Caps API deployment) | See the Caps API documentation |
| Gemini on Gemini Platform | AI Analyst questions, spike cause analysis, telemetry source analysis, agent playground (runs the deployed agent) | No cost when not used; the modules or `telemetry.ai.enabled` can be turned off |

Example of limiting the retention period of audit log tables (120 days):

```bash
bq update --time_partitioning_expiration 10368000 PROJECT_ID:ge_analytics.discoveryengine_googleapis_com_gen_ai_user_message
bq update --time_partitioning_expiration 10368000 PROJECT_ID:ge_analytics.discoveryengine_googleapis_com_gemini_enterprise_user_activity
bq update --time_partitioning_expiration 10368000 PROJECT_ID:ge_analytics.modelarmor_googleapis_com_sanitize_operations
```

---

## 14. Operations and troubleshooting

### 14.1 Data source health

The **Data sources** icon in the top bar shows the connection status and latency of the BigQuery audit logs, billing export, Discovery Engine, Agent Engine, Cloud Monitoring, Cloud Logging, IAM policy, AI engine, settings store and Caps API (connected, version, time zone mismatch). The notice at the top of each page tells you which values are empty because of which source.

### 14.2 Common issues

| Symptom | What to check |
|---|---|
| `deploy.sh` is restricted at the Cloud Build step | The script builds as the dedicated builder SA (`SERVICE_NAME-build`) and falls back from regional Cloud Build to global Cloud Build, then to Cloud Shell or local Docker. If all three are blocked, set a prebuilt image in `IMAGE`. |
| Granting IAP access on the sign-in bridge fails | The **Google sign-in (IAP) check** at the end of the deployment lists what was refused and why. When domain restricted sharing blocks `allAuthenticatedUsers`, the organization, administrator, project member and Gemini Enterprise user domains are allowed instead. Add more in Settings > Access control > Google sign-in, or set `BRIDGE_MEMBERS="domain:example.com"` ([5.4](#54-when-google-sign-in-stops-at-the-iap-page)). |
| Google sign-in shows "You don't have access" or `ServiceNotAllowed (application=995920231026)` | Blocked by Google-managed Cloud Run IAP. (1) If the browser defaulted to another Google account, select **Switch Google account** directly beneath the Google button on `/login`. (2) For same-organization accounts, verify Google Workspace Admin Console > **Apps > Additional Google services > Access to additional services without individual control** is ON. (3) For cross-organization accounts or restricted Workspace environments, redeploy with `--oauth-client-json <FILE>` or sign in as `admin` (Secret Manager `ai-control-plane-admin-password`) and connect a Google OAuth client in Settings > Access control ([5.4](#54-when-google-sign-in-stops-at-the-iap-page)). |
| Deployment with `--no-invoker-iam-check` fails | The organization policy `run.managed.requireInvokerIam` is turned on. `deploy.sh` automatically tries `--allow-unauthenticated` and Direct Cloud Run IAP (`ACCESS_MODE=iap`). |
| IAP deployment fails (project without an organization) | Turn on IAP once in the Security tab of the Cloud Run console, then run again, or use `ACCESS_MODE=password`. |
| "Access is not approved yet" after sign-in | An administrator approves the request in Settings > Access control, or adds the account to `ALLOWED_USERS`. |
| Every request returns 401 (`iap` mode) | Check that the user has `roles/iap.httpsResourceAccessor` (`IAP_MEMBERS`). |
| The UI shows only setup guidance | `PROJECT_ID` is empty or still an example value. |
| Only some metrics are empty | Whether the BigQuery table exists (sink filter, whether the log has been written) and whether Data Access audit logs are turned on |
| Only the Gemini Enterprise and Model Armor pages are empty | The filter of a sink created by `deploy.sh` before v2.1.0 ([6.1](#61-audit-log-sink-bigquery)). Run `deploy.sh` again with `CREATE_LOG_SINK=true`, or run `scripts/prepare.sh`; the logs arrive from then on. |
| Warning that Gemini Enterprise usage logs could not be turned on | The running account needs Owner or Gemini Enterprise Admin (`roles/discoveryengine.agentspaceAdmin`). You can also turn them on in the console ([6.3](#63-gemini-enterprise-logs)). |
| Tokens by model are empty | `roles/monitoring.viewer`, and whether token SKUs exist in the billing export |
| Agent Gateways cannot be read or management actions are denied | Whether `networkservices.googleapis.com` and `networksecurity.googleapis.com` are enabled in the project, and whether the runtime service account has `roles/networkservices.viewer`, `roles/networksecurity.viewer`, and (for management) `CustomAiControlPlaneGatewayManager` |
| "Reported by the agent" and Models and tools are empty in agent details | Whether the agent is built with Agent Development Kit 2.6 or later and deployed with `GOOGLE_CLOUD_AGENT_ENGINE_ENABLE_TELEMETRY=true` ([7.5](#75-agent-registry-and-deployments)). The Telemetry column of the Revisions view shows the setting per revision. |
| Access denied notices on Traces and Topology in agent details | Whether the runtime service account has `roles/cloudtrace.user` in the agent's project and the Cloud Trace API is enabled |
| "The agent could not be called" in the playground | Whether the runtime service account has `roles/aiplatform.user` in that project (linked projects get read roles only) |
| A Gemini Enterprise app you just created is missing from Feature management | The list is cached for 60 seconds: select **Refresh** at the top. If it is still missing, check that the app's location is in `DISCOVERY_ENGINE_LOCATIONS`, that its project is in the workspace (primary, linked or discovered), and whether a "linked project(s) could not be read" notice is shown ([7.2](#72-gemini-enterprise)) |
| Apply results show **Failed** (permission) | The runtime service account lacks `discoveryengine.engines.update` in that project. Run `scripts/deploy.sh` again with `ENABLE_GOVERNANCE_ACTIONS=true` to grant `CustomAiControlPlaneGeFeatureManager`, or grant Discovery Engine Editor |
| License seats are empty or too low | `roles/discoveryengine.viewer` and the license reader custom role `CustomAiControlPlaneLicenseReader` (in the primary and every linked project), and whether every location your subscriptions are distributed to is in `DISCOVERY_ENGINE_LOCATIONS` (leave it empty in `deploy.env` and run `scripts/deploy.sh` again to detect them) |
| Access denied on `discoveryengine.*` (licenseConfigs, userLicenses, engines) or on the `user_activity` table | The runtime service account has no access to the project where Gemini Enterprise runs, usually because the dashboard was installed into another project. Install into the Gemini Enterprise project or link it with `--link-projects`; for a dashboard that is already installed, run the grant commands in [14.5](#145-when-gemini-enterprise-lives-in-another-project). |
| 0 Antigravity users | Whether the `inference_response` log exists in the project (Antigravity for organizations), and whether the Caps API collects that project's usage (see the Caps API documentation). Agents in a personal setup do not write this log. |
| Caps pages answer `503 caps_api_not_configured` | `CAPS_API_BASE_URL` and the key secret (`CAPS_API_KEY`) are missing. Install the Caps API and deploy again with `--caps-api-url` (and `--caps-api-project` if needed) ([8.6](#86-when-the-caps-api-is-not-configured-or-unreachable)). |
| Gemini Platform blocking cannot be turned on ("not protected") | The Caps API does not list the account this dashboard runs as as protected. Check that the key has `caps:write` and `users:write`; if not, deploy again with `ROTATE_CAPS_API_KEY=1`. Outside Cloud Run, set `RUNTIME_SERVICE_ACCOUNT`. |
| A save is refused because the enforcer job has not run since the upgrade to 1.9.0 | Run the Caps API enforcer job once, then save again. |
| All Antigravity states are `UNKNOWN` (`CAPS_API_UNAVAILABLE`) | Check the Caps API item on the health page (connected, version). A revoked key or missing scope gives 401 or 403; deploying again with `ROTATE_CAPS_API_KEY=1` issues a new key. |
| Antigravity Controls is empty on the first day of a new month (settlement period) | Expected. Only this period's usage is 0; log collection is judged over the last 30 days. Pick **Last 30 days** or last month in the period selector, or press **View last 30 days** or **View YYYY-MM** (last month) on the empty screen. The monthly report has **View YYYY-MM report** ([8.3](#83-what-each-screen-does)). |
| The health page reports a Caps API time zone mismatch | The Caps API counts days in its own workspace time zone. Align the two time zones, or allow for different day boundaries. |
| Suspensions or restores happen at unexpected times | The Caps API enforces, computes settlement periods and restores. Check the Caps API enforcer job and scheduler and its audit log (see the Caps API documentation). |
| The deployment prints a notice about earlier enforcement resources | The enforcement scheduler and job, or the `SERVICE_NAME-agy-usage` topic, subscription and sinks of an earlier release still exist. Delete them with `scripts/acp_freeze_enforcement.sh --delete`, in the order of [14.3](#143-upgrading). |
| Calls from an old scheduler job or subscription get `410 Gone` | A scheduler job or push subscription left by an earlier deployment. Delete it with `scripts/acp_freeze_enforcement.sh --delete`. |
| A project hard cap cannot be applied | Check that **Manage hard caps** (`governance.antigravity.spend_caps`) is on, and the Caps API project cap error message. The Caps API applies hard caps (see the Caps API documentation). |
| "Settings are not stored durably" warning | There is no `SETTINGS_BUCKET`. Deploying with `deploy.sh` creates it automatically. |

### 14.3 Upgrading

Run the one-liner again (`bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh) --project PROJECT_ID`), or update the repository and run `scripts/deploy.sh --project PROJECT_ID`. Both reuse the saved `deploy.<PROJECT_ID>.env` (linked projects, region, administrators and so on), so add only the flags you want to change. Flags given to `install.sh` are saved in that file for later runs; flags given to `scripts/deploy.sh` apply to that run only. To clear the saved linked projects or viewers, add `--link-projects none` or `--viewers none` (any case); an empty value is refused. UI settings, budgets and widget layouts are in the settings bucket and are kept.

The same command works on a machine without the saved `deploy.<PROJECT_ID>.env` (another administrator's Cloud Shell, a fresh clone, an install made by an older release). The installer finds the dashboard running in the project (Cloud Run `ai-control-plane`, any region) and inherits its region, settings bucket (`SETTINGS_BUCKET`), session secret, administrators and viewers, linked projects, billing export table, Caps API URL, access mode and so on; the install report lists them under "Handled automatically" as `기존 배포 설정 상속` (inherited from the existing deployment) and they are saved in that file. Precedence: flags > saved file > running dashboard > defaults. When a flag or the saved file would move the existing deployment to another region, settings bucket or session secret (a second dashboard, settings that look lost, everybody signed out), the run stops without changing anything and the report says how to fix it; add `--allow-config-change` when the change is intended, or `--new-deployment` for a separate new dashboard. Other differences from the running values are reported as warnings. `--settings-bucket`, `--session-secret` and `--billing-export PROJECT.DATASET.TABLE` set them explicitly.

An upgrade keeps the IAP sign-in allowlist (`roles/iap.httpsResourceAccessor`) exactly as it is. Only a first install registers the organization's domain and the like; an upgrade adds no principal or domain and reports what a first install would have added (add them in Settings > Access control, or re-run with `--sync-iap-access`). Environment variables and secret references added to the Cloud Run service outside the installer are kept on upgrade (listed in the report); only retired variables of earlier releases are removed.

**From 2.2.x or earlier to 2.3.0 (move to the Caps API)**

From 2.3.0 on, only the Caps API enforces. Existing deployments are not changed automatically, so follow this order. In another order, people can be suspended twice, or people who were suspended can get access back. Both scripts default to a dry run (they print the commands) and change things only with `--apply`.

1. **Install the Caps API**, and set its policy to the same scope as the existing AI Control Plane (Antigravity) ([Install](#install)).
2. **Freeze AI Control Plane enforcement.** This sets the enforcement mode to manual, pauses the enforcement scheduler jobs and turns the real-time push subscription into a pull subscription (reversible).

   ```bash
   scripts/acp_freeze_enforcement.sh --project HUB_PROJECT_ID --region REGION \
     --settings gs://SETTINGS_BUCKET/control-plane/settings.json --apply
   ```

3. **Migrate to the Caps API.** Exception rules become Caps user rules, running suspensions (approved and held ones too) become Caps blocks (`until` = the end of the suspension), and project budgets become Caps project caps (`apply: false`). Suspensions must become Caps blocks; otherwise the first Caps API run restores those people. Add `--apply-policy` to move the policy too (without it an existing Caps policy is never overwritten). The key is read only from the `CAPS_API_KEY` environment variable.

   ```bash
   CAPS_API_BASE_URL=https://CAPS_API_URL CAPS_API_KEY=... \
     python3 scripts/migrate_acp_to_caps.py --settings gs://SETTINGS_BUCKET/control-plane/settings.json   # plan only
   CAPS_API_BASE_URL=https://CAPS_API_URL CAPS_API_KEY=... \
     python3 scripts/migrate_acp_to_caps.py --settings gs://SETTINGS_BUCKET/control-plane/settings.json --apply
   ```

4. **Deploy this release**: `scripts/deploy.sh --project HUB_PROJECT_ID --caps-api-url https://CAPS_API_URL --caps-api-project CAPS_PROJECT_ID`. The deployment does not delete the earlier enforcement resources; it prints a notice when it finds them.
5. **Delete the earlier enforcement resources.** This deletes the scheduler jobs, the push subscription, the `SERVICE_NAME-agy-usage` log sinks in the primary and linked projects, and the deny policy `ai-control-plane-caps` at every attachment point recorded in the settings. It cannot be undone (people listed in that policy get access back unless the Caps API blocks them).

   ```bash
   scripts/acp_freeze_enforcement.sh --project HUB_PROJECT_ID --region REGION \
     --settings gs://SETTINGS_BUCKET/control-plane/settings.json --sink-projects LINKED_A,LINKED_B --apply --delete
   ```

6. **Remove the remaining resources and IAM bindings** (the deployment no longer creates or uses them; default service name):
   - the Cloud Run job `ai-control-plane-enforcer` and its job IAM (`roles/run.jobsExecutor` and `roles/run.viewer` for the runtime service account, `roles/run.jobsExecutor` for the scheduler service account), and the Cloud Scheduler job `ai-control-plane-enforcer` and the older `ai-control-plane-enforce`
   - the service account `ai-control-plane-enforcer@` (with its read roles in the primary and linked projects, billing dataset access and settings bucket access) and `ai-control-plane-scheduler@` when it was used only for enforcement
   - the Pub/Sub topic `ai-control-plane-agy-usage`, the subscription `ai-control-plane-agy-usage-push`, `roles/pubsub.publisher` of the sink writers, and `roles/iam.serviceAccountTokenCreator` of the Pub/Sub service agent on the runtime service account
   - organization roles: `roles/iam.denyAdmin` of the enforcer service account and `roles/iam.denyReviewer` of the runtime service account
   - `roles/iam.roleAdmin` of the runtime service account. Remove a `roles/resourcemanager.projectIamAdmin` binding left by an earlier install with the command the install summary shows, once maintenance has cleaned up the remaining marker roles (no marker holders on the status page).
   - the marker roles `CustomAntigravityCapBlocked` and `CustomAntigravityAdminBlocked` (when no binding uses them)

   ```bash
   HUB=HUB_PROJECT_ID; ORG=ORGANIZATION_ID; REGION=REGION
   gcloud run jobs delete ai-control-plane-enforcer --region "$REGION" --project "$HUB" --quiet
   gcloud organizations remove-iam-policy-binding "$ORG" \
     --member "serviceAccount:ai-control-plane-enforcer@${HUB}.iam.gserviceaccount.com" --role roles/iam.denyAdmin
   gcloud organizations remove-iam-policy-binding "$ORG" \
     --member "serviceAccount:ai-control-plane-sa@${HUB}.iam.gserviceaccount.com" --role roles/iam.denyReviewer
   gcloud projects remove-iam-policy-binding "$HUB" \
     --member "serviceAccount:ai-control-plane-sa@${HUB}.iam.gserviceaccount.com" --role roles/iam.roleAdmin --condition=None
   gcloud iam service-accounts delete "ai-control-plane-enforcer@${HUB}.iam.gserviceaccount.com" --project "$HUB" --quiet
   ```

A project you unlink (`none` or a shorter list) keeps the runtime service account's read roles and the log sink `SERVICE_NAME-ai-logs`, which keeps writing to that project's `ge_analytics` dataset. If an `SERVICE_NAME-agy-usage` sink of an earlier release is left, delete it with step 5 above. `teardown.sh` only cleans the projects it is told about and removes the whole deployment, so unless that project has its own dashboard, clean it up by hand (default service name):

```bash
DROPPED=DROPPED_PROJECT_ID; HUB=HUB_PROJECT_ID
SA="serviceAccount:ai-control-plane-sa@${HUB}.iam.gserviceaccount.com"
gcloud logging sinks delete ai-control-plane-ai-logs --project "$DROPPED" --quiet   # the dataset and its logs stay
for role in roles/bigquery.dataViewer roles/logging.viewer roles/logging.privateLogViewer roles/monitoring.viewer \
    roles/aiplatform.viewer roles/discoveryengine.viewer roles/iam.securityReviewer roles/modelarmor.viewer \
    roles/networkservices.viewer roles/networksecurity.viewer roles/cloudtrace.user roles/logging.configWriter \
    "projects/${DROPPED}/roles/CustomAiControlPlaneLicenseReader" \
    "projects/${DROPPED}/roles/CustomAiControlPlaneGeFeatureManager"; do
  gcloud projects remove-iam-policy-binding "$DROPPED" --member "$SA" --role "$role" --condition=None
done
```

If you created telemetry routes for that project in the dashboard, also delete its sinks described as `AI Control Plane telemetry route` in Logging > Log Router.

**Rollback (back to the previous revision)**

If an upgrade misbehaves, send Cloud Run traffic back to the previous revision, for the dashboard (`ai-control-plane`) and the sign-in bridge (`ai-control-plane-signin`) separately. Every revision keeps its image, so nothing is rebuilt; the switch takes seconds and has no downtime. UI settings, budgets and organization data live in the settings bucket (versioned), not in a revision, so a traffic rollback does not change them.

```bash
P=PROJECT_ID; R=REGION   # running region: gcloud run services list --project $P --filter=metadata.name:ai-control-plane
# 1) current traffic and the revisions (newest first)
gcloud run services describe ai-control-plane --project $P --region $R --format="value(status.traffic)"
gcloud run revisions list --service ai-control-plane --project $P --region $R --limit 5
gcloud run revisions list --service ai-control-plane-signin --project $P --region $R --limit 5
# 2) 100% to the previous revision (dashboard, then the sign-in bridge)
gcloud run services update-traffic ai-control-plane --project $P --region $R --to-revisions=PREVIOUS_REVISION=100
gcloud run services update-traffic ai-control-plane-signin --project $P --region $R --to-revisions=PREVIOUS_SIGNIN_REVISION=100
# 3) check: after sign-in, /api/v1/health answers 200
```

- `--to-revisions` pins traffic to that revision. After the fix, go back with `--to-latest` so that later `install.sh` deployments send traffic to their new revision: `gcloud run services update-traffic ai-control-plane --project $P --region $R --to-latest` (and the same for the sign-in bridge).
- To roll back the settings themselves, restore an earlier object version of the settings bucket: list generations with `gcloud storage ls -a gs://SETTINGS_BUCKET/control-plane/settings.json`, then `gcloud storage cp gs://SETTINGS_BUCKET/control-plane/settings.json#GENERATION gs://SETTINGS_BUCKET/control-plane/settings.json`.
- When the new release changed the settings format, the previous revision may not read it; restore the settings version as well.
- To roll back the Caps API (service and Enforcer Job), follow [operations runbook 9.3 Rollback](https://github.com/ldu1225/gcp-ai-usage-caps-api/blob/main/docs/operations-runbook.md#93-롤백) in the Caps API repository.

### 14.4 Customer project preflight (organization policies, VPC Service Controls)

Before creating anything (step 0/8), `deploy.sh` and `install.sh` read the project's effective organization policies. They adapt automatically, or, when the deployment cannot work as is, stop without creating any dashboard resources and print the fix.

- Check only, change nothing: `scripts/deploy.sh --project PROJECT_ID --dry-run`
- If a blank project cannot read its policies, run the printed `gcloud services enable cloudresourcemanager.googleapis.com orgpolicy.googleapis.com --project PROJECT_ID` and check again; without permission to read policies, ask for `roles/orgpolicy.policyViewer`.

| Organization policy | What the script does | Fix |
|---|---|---|
| `gcp.resourceLocations` | Allowed region: Secret Manager, bucket, BigQuery, Artifact Registry and Cloud Run are all created there. Not allowed: **stops** | Re-run with `--region <allowed region>` (and `--dataset-location <allowed location>` if you set the BigQuery location separately; the finding names the flag) |
| `iam.allowedPolicyMemberDomains` (domain restricted sharing) | Automatic: skips `allUsers`/`allAuthenticatedUsers` bindings and publishes the dashboard with its own sign-in (`--no-invoker-iam-check`) | Accounts outside the customer domains may be refused by the IAP sign-in bridge; sign in as `admin` with the Secret Manager password |
| `run.managed.requireInvokerIam` | Automatic: `allUsers` invoker, or Cloud Run IAP directly when combined with domain restricted sharing | With IAP, scheduled work runs inside the instance instead of Cloud Scheduler |
| `run.allowedIngress` (internal only) | **Stops** (no browser access) | Ask for an `all` exception for this project, or put it behind an external HTTPS load balancer + IAP |
| `run.allowedVPCEgress` (all-traffic) | Automatic with `--vpc-network`/`--vpc-subnet`, otherwise **stops** | Pass a subnet with Private Google Access |
| `run.allowedBinaryAuthorizationPolicies` | Automatic: deploys with `--binary-authorization=<policy>` | If the policy rejects the image, ask security for an exception |
| `gcp.restrictNonCmekServices` | **Stops** (CMEK is not supported) | Ask for an exception for this project |
| `serviceuser.services` | Required APIs (Run, Artifact Registry, Storage, Secret Manager, BigQuery, Logging, IAM) denied: **stops**; other APIs: warns and only those pages lose data | Ask for the APIs to be allowed |
| `cloudbuild.allowedWorkerPools` | Uses `--worker-pool` if given, else Docker in Cloud Shell (**stops** if neither is available) | Pass `--worker-pool` or `--image`, or run from a machine with Docker (Cloud Shell) |
| `storage.publicAccessPrevention`, `storage.uniformBucketLevelAccess`, `iam.disableServiceAccountKeyCreation`, `iam.automaticIamGrantsForDefaultServiceAccounts` | Already compliant | None |
| VPC Service Controls perimeter (installer blocked) | **Stops** | Add an ingress rule (or access level) for the deploying account, or run inside the perimeter |
| VPC Service Controls perimeter (installer admitted) | **Automatic**: builds from public Git without uploading to Cloud Storage for a clean checkout, and inspects Policy Denied audit logs after deploy to print any ingress rule the dashboard needs | Add the printed runtime service account ingress rule if denials are reported (see below) |

Use `--skip-preflight-blockers` only when you are sure a finding is wrong.

**Installing into a project inside a VPC Service Controls perimeter**

1. **Container image build**: Cloud Build's default pool runs outside VPC Service Controls perimeters, so when the perimeter restricts Cloud Storage (`storage.googleapis.com`), uploading a source archive to the settings bucket is refused. On a clean checkout of the public repository (as `install.sh` creates), the default `BUILD_SOURCE=auto` has Cloud Build fetch the exact commit directly from Git with no Cloud Storage upload, so no ingress exception for the build service account (`ai-control-plane-build`) is needed. If the perimeter also restricts Cloud Build or Artifact Registry, or you are building local changes, use `--worker-pool` (a private pool inside the perimeter), `--image` (an image built and pushed with Docker), or the build service account ingress rule printed by the script.
2. **Dashboard runtime calls**: Cloud Run without VPC egress can be treated as outside the perimeter when calling restricted APIs (Cloud Storage settings bucket, BigQuery, Discovery Engine, Gemini Platform). At the end of deployment, the script checks `cloudaudit.googleapis.com/policy` audit logs for denials of the runtime service account (`ai-control-plane-sa@PROJECT_ID.iam.gserviceaccount.com`) and, if any occur, prints a single **ingress rule YAML** covering every restricted service the dashboard calls. Once a perimeter administrator adds that rule in the console (**Security > VPC Service Controls > perimeter > Edit > Ingress policy > Add rule**), the dashboard starts working without redeployment (perimeter propagation takes up to 30 minutes). Because `gcloud ... perimeters update --set-ingress-policies` replaces the entire rule list, include existing rules when updating via CLI.

### 14.5 When Gemini Enterprise lives in another project

If the dashboard was installed into a new project while Gemini Enterprise runs in an existing one, the runtime service account has no access to that project: the Gemini Enterprise pages stay empty and show access-denied notices for `discoveryengine.*` and `user_activity`. The final deployment summary then warns `No Gemini Enterprise app or seats found`.

- **Recommended: install into the Gemini Enterprise project itself.** Gemini Enterprise feature management and license seats work on the primary project. Antigravity caps and blocks are applied by the Caps API to the projects it manages (see the Caps API documentation).

  ```bash
  scripts/deploy.sh --project GE_PROJECT_ID
  ```

- **Alternative: link it read-only.** Keep the current project as the primary project and link the Gemini Enterprise project with `--link-projects` to see its usage, license seats and logs. Gemini Enterprise feature management still acts on the primary project only. The deploying account needs Owner on the Gemini Enterprise project.

  ```bash
  scripts/deploy.sh --project HUB_PROJECT_ID --link-projects GE_PROJECT_ID
  ```

> [!IMPORTANT]
> By default the installer turns on observability (usage logs) **and prompt/response logging** (`sensitiveLoggingEnabled`) for every Gemini Enterprise app in the primary and linked projects, and enables Data Access audit logs. For a Gemini Enterprise project in production, get the customer's consent first, or run with `--no-log-prompts` and `--no-data-access-logs`.

To add only the permissions to a dashboard that is already installed, an Owner of the Gemini Enterprise project runs the following (the runtime service account defaults to `ai-control-plane-sa`):

```bash
GE=GE_PROJECT_ID; HUB=HUB_PROJECT_ID
SA="serviceAccount:ai-control-plane-sa@${HUB}.iam.gserviceaccount.com"
# Read-only license seat reader (roles/discoveryengine.viewer has neither licenseConfigs.list nor listUserLicenses).
# If the role already exists, use update instead of create.
gcloud iam roles create CustomAiControlPlaneLicenseReader --project "$GE" \
  --title "AI Control Plane License Reader" --stage GA \
  --permissions discoveryengine.licenseConfigs.get,discoveryengine.licenseConfigs.list,discoveryengine.userStores.get,discoveryengine.userStores.listUserLicenses
gcloud projects add-iam-policy-binding "$GE" --member "$SA" \
  --role "projects/${GE}/roles/CustomAiControlPlaneLicenseReader" --condition=None
# (Optional) Also grant this role if administrators should change Gemini Enterprise feature switches and model selection in this project.
gcloud iam roles create CustomAiControlPlaneGeFeatureManager --project "$GE" \
  --title "AI Control Plane GE Feature Manager" --stage GA \
  --permissions discoveryengine.engines.get,discoveryengine.engines.list,discoveryengine.engines.update,discoveryengine.widgetConfigs.get,discoveryengine.devToolsConfigs.get
gcloud projects add-iam-policy-binding "$GE" --member "$SA" \
  --role "projects/${GE}/roles/CustomAiControlPlaneGeFeatureManager" --condition=None
for role in roles/discoveryengine.viewer roles/bigquery.dataViewer roles/bigquery.jobUser roles/bigquery.user \
    roles/logging.viewer roles/logging.privateLogViewer roles/logging.configWriter roles/monitoring.viewer \
    roles/aiplatform.viewer roles/iam.securityReviewer roles/modelarmor.viewer roles/serviceusage.serviceUsageConsumer \
    roles/cloudtrace.user roles/networkservices.viewer roles/networksecurity.viewer; do
  gcloud projects add-iam-policy-binding "$GE" --member "$SA" --role "$role" --condition=None
done
```

Then add the Gemini Enterprise project under **Settings > Workspace and data sources > Additional projects to scan**. If that project has no audit log sink (`ge_analytics`) yet, create it with `scripts/prepare.sh --project GE_PROJECT_ID` (it takes the same `--no-log-prompts` and `--no-data-access-logs` options).

## 15. Removal

```bash
cd ~/ai-control-plane && scripts/teardown.sh --project PROJECT_ID                 # deletes scheduler jobs, services, telemetry route sinks, IAM bindings, service accounts and secrets (and enforcement resources of earlier releases, if any)
cd ~/ai-control-plane && scripts/teardown.sh --project PROJECT_ID --delete-data   # also deletes the settings bucket (UI settings, budgets, widget layouts), the audit log sink and the telemetry dataset the dashboard created
cd ~/ai-control-plane && scripts/teardown.sh --project PROJECT_ID --delete-roles  # also deletes the custom roles no binding uses any more
cd ~/ai-control-plane && scripts/teardown.sh --project PROJECT_ID --dry-run       # only prints what would be deleted
```

- `teardown.sh` reads `deploy.<PROJECT_ID>.env` (else a `deploy.env` for the same project, or `--config`), the linked projects (`SCAN_PROJECTS` or `--link-projects`; `none` cleans no linked project) and the settings saved in the settings bucket, and removes the resources the dashboard created. It asks for the project ID once more before it starts (`--yes` skips the question). Check the order and targets first with `--dry-run`.
- Enforcement resources left by an earlier release (enforcement scheduler and job, `SERVICE_NAME-agy-usage` Pub/Sub and sinks, the deny policy `ai-control-plane-caps`, the enforcer service account, organization Deny roles, marker roles) are cleaned up too when they exist. During an upgrade, use `scripts/acp_freeze_enforcement.sh --delete` from [14.3](#143-upgrading) first.
- **The Caps API is not removed.** Caps, blocks and exception rules stay in the Caps API, and Caps API enforcement continues. Revoke the Caps API key AI Control Plane used in the Caps API (key management in the Caps API documentation); to remove the Caps API too, follow its removal guide.
- The BigQuery audit log dataset, the Artifact Registry repository, the Data Access audit log settings and Agent Gateway resources created from the dashboard are not deleted; the script prints the delete commands or where to find them. The observability setting of Gemini Enterprise apps is kept too; turn it off in the console under the app > Configurations > Observability if needed. Roles that the preflight (step 0) granted to the deploying account are not revoked either; remove them in IAM if needed. Without `--delete-roles` the custom roles are kept and the delete commands are printed; a deleted role ID cannot be created again for up to 37 days.

---

## 16. Developer guide

### 16.1 Tests

```bash
./scripts/test.sh                                          # all offline suites (unit tests, bash -n, prepublish scan, AI Analyst validate)
./scripts/test.sh --live --project PROJECT_ID --mutate     # live Cloud Run end-to-end verification (including connector & route mutations)
python3 -m unittest discover -s tests/unit -v              # unit tests only
PYTHONPATH=tests/freshclock:src:. python3 -m unittest discover -s tests/unit   # again with a fresh monotonic clock (as in CI)
```

The unit tests verify code behavior and do not connect to Google Cloud. Test inputs use only reserved domains (`example.com` and others), and the tests are not included in the container image. The Caps API is replaced in tests by a fake Caps API server (with fault injection), and response shapes are checked against the Caps API `openapi.yaml` contract. The caps drill (`scripts/caps_drill.py`) was removed together with the AI Control Plane enforcement engine. GitHub Actions (`.github/workflows/tests.yml`) runs the unit tests on every push and pull request, runs them once more with a fresh monotonic clock (`time.monotonic()` near 0, as in a new Cloud Run sandbox; `tests/freshclock`), together with `bash -n` on the scripts, the prepublish scan and the offline validation of the AI Analyst golden dataset.

**Prepublish scan (release gate).** Run it before every push:

```bash
python3 scripts/prepublish_scan.py
```

To run it automatically before each push, enable the bundled hook once per clone: `git config core.hooksPath scripts/git-hooks`.

It scans the files Git would publish and fails on secrets (private keys, API keys, OAuth client secrets, tokens, webhooks), on values from your git-ignored `deploy.env`, `config.local.yaml` and `terraform/terraform.tfvars`, on e-mail addresses outside the example domains, on Cloud Run URLs that contain a project number and on home directory paths. Put other words that must never be published (for example personal account names) in a git-ignored `.prepublish-terms` file, one per line. Public phrases that may contain such a word, such as the repository URL, go on lines that start with `!` (for example `!github.com/OWNER/REPO`).

**AI Analyst evaluation.** `eval/analyst/` holds a 4-tier golden dataset (happy path, traps, hallucination baits, out of scope) and a harness that runs it against any deployment with an administrator session. Ground truth is computed from your own BigQuery data at run time, and the outputs stay in the git-ignored `eval/analyst/out/`. See [eval/analyst/README.md](eval/analyst/README.md).

### 16.2 API contract

- Every response has the format `{"data": ..., "meta": {"generatedAt", "cached", "range", "sources", "warnings"}}`. Errors are `{"error": {"code", "message"}}` and do not contain stack traces or raw SQL error text.
- Fields whose data could not be read are `null`, and the cause goes into `meta.warnings`. 0 and "unknown" are kept distinct.
- Routes that need the Caps API answer `503` with `{"error": {"code": "caps_api_not_configured", "message": remediation}}` when the Caps API is not configured ([8.6](#86-when-the-caps-api-is-not-configured-or-unreachable)). The combined Overview, Users and Models routes answer `200` with `caps_api_not_configured` in `meta.warnings`. Writes that cannot reach the Caps API answer `503`.
- Role column: **Public** without sign-in, **Signed in** any approved account (guests too for GET when guest access is on), **Admin** administrators only, **OIDC** a Google OIDC token of an allowed service account (`SCHEDULER_INVOKERS` and the runtime service account). Routes of a disabled module return `module_disabled`.
- Every route registered in `src/controlplane/app.py`:

| Path | Role | Description |
|---|---|---|
| `GET /api/v1/auth/state`, `POST /api/v1/auth/login` | Public | Sign-in state (also the deployment's readiness check), ID/password sign-in |
| `POST /api/v1/auth/logout` | Signed in | Sign out |
| `GET /api/v1/bootstrap`, `GET /api/v1/session` | Signed in | UI startup data (project list, currencies and the last `capsApi` check included), session and CSRF token |
| `GET /api/v1/health` | Signed in | Data source health, including the Caps API check and the `capsApi` object (`configured`, `reachable`, `version`, `timezone`, `timezoneMismatch`; admins also get `workspaceTimezone` and hub metadata) |
| `POST /api/v1/system/caps-timezone` | Admin | 1-click sync of Caps API workspace/reset time zone (returns a copyable `gcloud` command for older Caps APIs) |
| `GET /api/v1/settings` | Signed in | Read settings (viewers get a read-only view without deployment identifiers) |
| `POST /api/v1/settings`, `POST /api/v1/settings/reset` | Admin | Save settings, reset a section |
| `GET /api/v1/ai/models` | Signed in | Models available to the AI engine |
| `POST /api/v1/ai/test` | Admin | AI engine connection test |
| `GET /api/v1/access` | Admin | Accounts, roles, access requests, Google sign-in settings |
| `POST /api/v1/access/users`, `.../users/delete`, `.../requests/dismiss` | Admin | Account approval and roles, removal, dismissing access requests |
| `POST /api/v1/access/iap`, `.../iap/sync`, `.../oauth`, `.../oauth/delete` | Admin | Allow Google sign-in (IAP), sync approved accounts, connect and disconnect an OAuth client |
| `GET /api/v1/layouts`, `POST /api/v1/layouts` | Signed in | Personal widget layouts (your own layout only) |
| `GET /api/v1/overview/summary` | Signed in | Overview |
| `GET /api/v1/gemini-enterprise/summary`, `/licenses`, `/file-uploads` | Signed in | Gemini Enterprise |
| `GET /api/v1/gemini-enterprise/features` (`?refresh=1` skips the cache) | Signed in | Feature switches of every Gemini Enterprise app |
| `POST /api/v1/gemini-enterprise/features/apply` | Administrator | Bulk feature switch changes (`engines.patch`, `updateMask=features`) |
| `GET /api/v1/gemini-enterprise/dev-tools` (`?refresh=1` skips the cache) | Signed in | AI developer tools (Antigravity) settings and observed models (read-only) |
| `GET /api/v1/notebooklm/summary` | Signed in | Gemini Notebook |
| `GET /api/v1/models/usage`, `/catalog` | Signed in | Models & Tokens |
| `GET /api/v1/agent-platform/gateway`, `/registry`, `/deployments` | Signed in | AI API audit calls, Agent Registry, Deployments |
| `GET /api/v1/agent-platform/gateways`, `/gateways/traffic` | Signed in | Agent Gateway inventory and governance posture, traffic |
| `GET /api/v1/agent-platform/gateways/operation`, `POST /api/v1/agent-platform/gateways`, `/gateways/update`, `/gateways/delete`, `/gateways/access` | Admin | Operation status, creating, updating and deleting gateways, access authorization |
| `GET /api/v1/agent-platform/agent`, `/agent/telemetry`, `/agent/models`, `/agent/revisions`, `/agent/traces`, `/agent/trace`, `/agent/topology`, `/agent/evaluation` | Signed in | Agent details (one deployment selected with `project`, `region` and `engine`) |
| `POST /api/v1/agent-platform/agent/playground` | Admin | Agent playground |
| `GET /api/v1/model-armor/summary`, `/events` | Signed in | Model Armor |
| `GET /api/v1/users`, `/users/detail` | Signed in | User list and details (an address without any activity returns 404, also with `part`; viewers get no access actions) |
| `POST /api/v1/users/access-action` | Admin | Block and restore all AI access (Caps API block and unblock) |
| `GET /api/v1/governance/antigravity/status`, `/billing-report`, `/enforcement`, `/period-preview` | Signed in | Antigravity cap status (review queue, suspensions, exception rules), monthly usage report (Caps API billing ledger), enforcement card (Caps API policy, project caps), settlement period preview |
| `GET /api/v1/governance/antigravity/usage` | Signed in | Past Antigravity usage (read-only, Caps API `GET /v1/usage/users?surface=antigravity`). One of: `month=YYYY-MM` (last 24 months), `start` and `end=YYYY-MM-DD` (at most 366 days), `days=N` (1-365, default 30). Future dates answer `400 bad_request`. Response: `period`, `start`, `end`, `timezone`, `currency`, `usageSource`, `totals`, `users[]` (with `byModel` per person) |
| `GET /api/v1/governance/audit-log` | Admin | Audit log |
| `GET /api/v1/governance/antigravity/agent-activity` | Signed in | Agent activity in your cloud |
| `POST /api/v1/governance/antigravity/user-action`, `/review`, `/exceptions`, `/exceptions/delete` | Admin | Individual allow and disallow, review decisions, exception rules (all through the Caps API) |
| `POST /api/v1/governance/antigravity/enforce` | Admin | Run enforcement now (Caps API `POST /v1/caps/enforce`, `dryRun: false`). Scheduler OIDC calls get `410 Gone` |
| `POST /api/v1/governance/antigravity/cap`, `/setup`, `/usage-event` | - | Removed features (bulk suspension, marker role setup, Pub/Sub usage events): `410 Gone` |
| `GET /api/v1/finops/summary`, `GET /api/v1/finops/pricing` | Signed in | Cost & FinOps, official price and exchange rate status |
| `POST /api/v1/finops/pricing/sync` | Admin or OIDC | Official price and exchange rate sync |
| `POST /api/v1/finops/pricing/ack` | Admin | Acknowledge price and exchange rate alerts |
| `POST /api/v1/finops/spikes/analyze` | Signed in (guests too) | AI analysis of a cost spike |
| `GET /api/v1/chargeback/summary`, `GET /api/v1/chargeback/report`, `GET /api/v1/org/tree`, `GET /api/v1/budgets` | Signed in | Chargeback, organization tree, budget status |
| `POST /api/v1/chargeback/close`, `POST /api/v1/org/import`, `POST /api/v1/budgets` | Admin | Month close, organization CSV import (body up to 8 MB), saving budgets |
| `GET /api/v1/budgets/spend-caps`, `POST /api/v1/budgets/spend-caps/apply`, `POST /api/v1/budgets/spend-caps/lift` | Admin | Project hard caps: read, apply, lift (Caps API `/v1/caps/projects`) |
| `GET /api/v1/scope/projects` | Signed in | Projects of the workspace scope |
| `GET /api/v1/scope/candidates` | Admin | Search of projects, folders and organizations for the scope picker |
| `GET /api/v1/telemetry/discover`, `/routing` | Admin | Telemetry Extensions source discovery, routing status |
| `GET /api/v1/telemetry/connectors`, `/connectors/data` | Signed in | Telemetry Extensions dashboards, data |
| `POST /api/v1/telemetry/connectors`, `/connectors/delete`, `/sources/override`, `/profiles/refresh`, `/groups/dashboard`, `/sinks`, `/routing/estimate`, `/routing/routes`, `/routing/routes/action` | Admin | Managing dashboards and sources, refreshing the Gemini analysis, routing cost estimates and creating or changing routes |
| `POST /api/v1/telemetry/routing/enforce` | Admin or OIDC | Daily budget guard of the routes |
| `POST /api/v1/system/maintenance` | Admin or OIDC | Maintenance run |
| `POST /api/v1/analyst/chat` | Admin (viewers and guests when `analyst.allow_viewers` is on) | AI Analyst |

Page paths (`/login`, `/auth/google/start`, `/auth/google/callback`) and the liveness paths (`/health`, and `/healthz` locally) are outside the API.

### 16.3 Adding pages and localization

- The frontend has no build step. Pages are modules in `src/web/assets/js/pages/` and are registered in `ROUTES` in `main.js`.
- Strings use the English source text as the key, and the Korean text is added to `src/web/assets/js/i18n/ko.js`.
- The API always responds in English to keep logs and support consistent. In the UI, `src/web/assets/js/core/messages.js` translates fixed sentences with the dictionary and sentences that contain numbers or identifiers with patterns. When you add a new message to the backend, also add it to `ko.js` (and to the `messages.js` patterns if needed).
- White label: Change the product name, organization name, logo, colors, default language and theme in Settings > General. To change the favicon, replace `src/web/assets/img/favicon.svg`.

---

## 17. License

[Apache License 2.0](LICENSE)

The web font Google Sans Flex that the dashboard self-hosts (variable weight 400-700, latin and latin-ext WOFF2, `src/web/assets/fonts/`) is licensed under the SIL Open Font License 1.1 ([OFL.txt](src/web/assets/fonts/OFL.txt)); the project's own code stays under the Apache License 2.0 above.
