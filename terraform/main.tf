# AI Control Plane - Cloud Run deployment with a least-privilege service identity.
#
# - Read paths (dashboards) need only viewer-level roles.
# - Per-user Antigravity usage, caps and their enforcement run in the Caps API, installed first. The service calls it
#   at var.caps_api_base_url with an API key read from the existing Secret Manager secret var.caps_api_key_secret
#   (default SERVICE_NAME-caps-api-key, mounted as CAPS_API_KEY; scripts/deploy.sh issues and stores it). Only the
#   runtime service account may read that secret.
# - Project IAM Admin is opt-in and off by default (var.grant_project_iam_admin; var.enable_governance_actions is its
#   earlier name): marker-role clean-up of the retired local enforcement engine and "Apply" in Caps API onboarding.
# - Settings edited in the UI are persisted to a private, versioned GCS bucket (SETTINGS_BUCKET).
# - Identity-Aware Proxy is enabled directly on the Cloud Run service (no load balancer needed).
#   The application verifies the signed IAP header (x-goog-iap-jwt-assertion) itself.
# - The enforcement job, its schedule and service accounts, the real-time Pub/Sub pipeline and the organization deny
#   roles of earlier versions are gone (section 8: removed blocks forget them without destroying anything).
#
# Not created by this module (scripts/deploy.sh does these; do them by hand or keep using the script for them):
# - the container image (build it, then set container_image), the Artifact Registry repository;
# - the BigQuery audit dataset and the Log Router sink of the AI logs (README 6.1), Data Access audit logs and the
#   Gemini Enterprise observability / prompt logging switches;
# - Secret Manager secrets and their values (the Caps API key secret must exist before apply) and the Google sign-in
#   modes: this module deploys IAP mode only;
# - the Cloud Scheduler maintenance tick that calls the dashboard: IAP rejects Cloud Scheduler's OIDC token, so with IAP
#   the maintenance work runs in-process while an instance is up;
# - the custom roles: the Gemini Enterprise license reader (CustomAiControlPlaneLicenseReader) and the Agent Gateway manager
#   (CustomAiControlPlaneGatewayManager) and the Gemini Enterprise feature manager
#   (CustomAiControlPlaneGeFeatureManager); without the license reader, Gemini Enterprise seats stay hidden, and without
#   the feature manager the Gemini Enterprise feature matrix is read-only;
# - grants on linked projects (SCAN_PROJECTS) and on folders or organizations of a workspace scope (roles/browser).
#
# Projects without an organization must enable IAP for Cloud Run once in the Google Cloud
# console (or configure a custom OAuth client) before applying, because OAuth clients cannot be
# created programmatically.
#
# Usage:
#   cp terraform.tfvars.example terraform.tfvars   # then edit
#   terraform init && terraform plan && terraform apply

terraform {
  required_version = ">= 1.7.0" # removed blocks (section 8)
  required_providers {
    google = {
      source = "hashicorp/google"
      # Verified against 7.39.0: google_cloud_run_v2_service.iap_enabled and
      # google_iap_web_cloud_run_service_iam_member are available in the GA provider.
      version = ">= 7.0.0, < 8.0.0"
    }
    google-beta = {
      source  = "hashicorp/google-beta"
      version = ">= 7.0.0, < 8.0.0"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

# Only for google_project_service_identity (the IAP service agent does not exist yet in a brand-new project).
provider "google-beta" {
  project = var.project_id
  region  = var.region
}

data "google_project" "this" {
  project_id = var.project_id
}

locals {
  sa_member            = "serviceAccount:${google_service_account.dashboard_sa.email}"
  billing_project      = var.billing_project_id != "" ? var.billing_project_id : var.project_id
  quota_project        = var.quota_project_id != "" ? var.quota_project_id : var.project_id
  bucket_project_slug  = trim(replace(lower(var.project_id), "/[^a-z0-9-]+/", "-"), "-")
  bucket_service_slug  = trim(replace(lower(var.service_name), "/[^a-z0-9-]+/", "-"), "-")
  bucket_prefix_max    = 63 - length("-settings")
  bucket_raw_prefix    = "${local.bucket_project_slug}-${local.bucket_service_slug}"
  bucket_short_svc_len = max(0, local.bucket_prefix_max - length(local.bucket_project_slug) - 1)
  bucket_default = length(local.bucket_raw_prefix) <= local.bucket_prefix_max ? (
    "${local.bucket_raw_prefix}-settings"
    ) : (
    local.bucket_short_svc_len > 0 && trim(substr(local.bucket_service_slug, 0, local.bucket_short_svc_len), "-") != ""
    ? "${local.bucket_project_slug}-${trim(substr(local.bucket_service_slug, 0, local.bucket_short_svc_len), "-")}-settings"
    : "${trim(substr(local.bucket_project_slug, 0, local.bucket_prefix_max), "-")}-settings"
  )
  settings_bucket = var.settings_bucket_name != "" ? var.settings_bucket_name : local.bucket_default

  # Signed-header audience for IAP on Cloud Run (built from variables to avoid a dependency cycle).
  iap_audience = var.iap_audience != "" ? var.iap_audience : (
    var.enable_iap ? "/projects/${data.google_project.this.number}/locations/${var.region}/services/${var.service_name}" : ""
  )

  # Read-only roles used by the dashboards.
  read_roles = [
    "roles/bigquery.dataViewer",               # audit/telemetry datasets and the billing export
    "roles/bigquery.jobUser",                  # run parameterized queries
    "roles/bigquery.user",                     # create telemetry routing datasets from the UI
    "roles/aiplatform.user",                   # Gemini (AI analyst, spike analysis), Agent Engine listing
    "roles/discoveryengine.viewer",            # licenses, engines, assistants, agents
    "roles/monitoring.viewer",                 # per-model token and invocation metrics, log activity
    "roles/logging.viewer",                    # inference logs, governance audit log, log discovery
    "roles/iam.securityReviewer",              # project IAM policy (Antigravity 6-state classification)
    "roles/serviceusage.serviceUsageConsumer", # required because every call sends x-goog-user-project
    "roles/logging.logWriter",                 # governance audit entries (always, with or without IAM write roles)
    "roles/logging.configWriter",              # one-click telemetry routing Log Router sinks from the UI
    "roles/logging.privateLogViewer",          # Data Access audit logs of the AI services
    "roles/cloudtrace.user",                   # agent detail page: traces of Agent Engine deployments
    "roles/modelarmor.viewer",                 # Model Armor templates and floor settings
    "roles/networkservices.viewer",            # Agent Gateway inventory
    "roles/networksecurity.viewer",            # Agent Gateway authorization policies
  ]

  # APIs some pages need that organizations sometimes restrict (agent detail traces, Model Armor, Agent Gateway and
  # Google spend caps). enable_optional_apis = false leaves them alone; those pages then report what is missing.
  optional_apis = var.enable_optional_apis ? [
    "cloudtrace.googleapis.com",
    "modelarmor.googleapis.com",
    "networkservices.googleapis.com",
    "networksecurity.googleapis.com",
    "billingbudgets.googleapis.com",
  ] : []

  # APIs the dashboards call (BigQuery, Cloud Logging and Monitoring, Gemini Enterprise, Gemini Platform,
  # IAM policy reads, the settings bucket, the public price list and Secret Manager for the Caps API key).
  required_apis = concat([
    "bigquery.googleapis.com",
    "logging.googleapis.com",
    "monitoring.googleapis.com",
    "discoveryengine.googleapis.com",
    "aiplatform.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "iam.googleapis.com",
    "run.googleapis.com",
    "storage.googleapis.com",
    "cloudbilling.googleapis.com",
    "serviceusage.googleapis.com",
    "secretmanager.googleapis.com",
  ], var.enable_iap ? ["iap.googleapis.com"] : [], var.vpc_network != "" ? ["compute.googleapis.com"] : [], (var.kms_key_name != "" && startswith(var.kms_key_name, "projects/${var.project_id}/")) ? ["cloudkms.googleapis.com"] : [], local.optional_apis)

  # Project IAM Admin is opt-in (var.grant_project_iam_admin, default false; the same default as scripts/deploy.sh,
  # GRANT_PROJECT_IAM_ADMIN). The dashboard uses it only to release the marker roles the retired local enforcement
  # engine left on users and for "Apply" in Caps API onboarding (without it that page shows the gcloud commands).
  # var.enable_governance_actions is the earlier name of the same switch and still grants it when true.
  # roles/iam.roleAdmin is no longer granted (marker roles are not created any more).
  governance_roles = [
    "roles/resourcemanager.projectIamAdmin", # etag-guarded setIamPolicy (marker release, Caps onboarding apply)
  ]

  # Caps API key: an existing Secret Manager secret (this module never manages secret values).
  caps_api_key_secret = var.caps_api_key_secret != "" ? var.caps_api_key_secret : "${var.service_name}-caps-api-key"

  caps_api_invoker_project = var.caps_api_project != "" ? var.caps_api_project : (var.caps_api_project_id != "" ? var.caps_api_project_id : var.project_id)
  caps_api_invoker_region  = var.caps_api_region != "" ? var.caps_api_region : var.region
  cmek_manage_iam          = var.kms_key_name != "" && var.manage_kms_iam
  # Deterministic Cloud Run URL (https://SERVICE-PROJECT_NUMBER.REGION.run.app), known before the service exists.
  run_url         = "https://${var.service_name}-${data.google_project.this.number}.${var.region}.run.app"
  public_base_url = var.public_base_url != "" ? trimsuffix(var.public_base_url, "/") : local.run_url

  # Environment overrides read by the application. Empty values are omitted so that
  # config.yaml defaults apply. PORT is reserved and injected by Cloud Run.
  env = {
    HOST                       = "0.0.0.0"
    PROJECT_ID                 = var.project_id
    QUOTA_PROJECT_ID           = var.quota_project_id
    AUDIT_PROJECT              = var.audit_project_id != "" ? var.audit_project_id : var.project_id
    AUDIT_DATASET_ID           = var.audit_dataset_id
    SCAN_PROJECTS              = join(",", var.scan_projects)
    SCAN_ALL_PROJECTS          = var.scan_all_projects == null ? "" : tostring(var.scan_all_projects)
    BILLING_PROJECT_ID         = var.billing_project_id
    BILLING_DATASET_ID         = var.billing_dataset_id
    BILLING_TABLE_ID           = var.billing_table_id
    BILLING_ACCOUNT_ID         = var.billing_account_id
    WORKSPACE_TIMEZONE         = var.workspace_timezone
    ORGANIZATION_NAME          = var.organization_name
    PRODUCT_NAME               = var.product_name
    DISABLED_MODULES           = join(",", var.disabled_modules)
    DEFAULT_LOCALE             = var.default_locale
    DISCOVERY_ENGINE_LOCATIONS = join(",", var.discovery_engine_locations)
    AGENT_ENGINE_REGIONS       = join(",", var.agent_engine_regions)
    AUTH_MODE                  = var.auth_mode
    IAP_AUDIENCE               = local.iap_audience
    IAP_ORG_DOMAIN             = var.iap_org_domain
    ADMIN_EMAILS               = join(",", var.admin_emails)
    ALLOWED_USERS              = join(",", var.allowed_users)
    SETTINGS_BUCKET            = google_storage_bucket.settings.name
    RUNTIME_SERVICE_ACCOUNT    = google_service_account.dashboard_sa.email
    AI_DEFAULT_MODEL           = var.ai_default_model
    AI_LOCATION                = var.ai_location
    CAPS_API_PROJECT           = var.caps_api_project_id
    PRICING_SYNC_TIME          = var.pricing_sync_time
    PRICING_CURRENCY           = var.pricing_currency
    TELEMETRY_AI_MODEL         = var.telemetry_ai_model
    TELEMETRY_DATASET          = var.telemetry_dataset
    TELEMETRY_DATASET_LOCATION = var.telemetry_dataset_location
    GOOGLE_OAUTH_CLIENT_ID     = var.google_oauth_client_id
    GOOGLE_OAUTH_REDIRECT_URI  = var.google_oauth_redirect_uri
    GOOGLE_OAUTH_START_URL     = var.google_oauth_start_url
    GUEST_ACCESS               = var.guest_access ? "true" : ""
    GUEST_REDACT_TERMS         = join(",", var.guest_redact_terms)
    # Caps API (usage, caps and enforcement); its key is the CAPS_API_KEY secret mount below.
    CAPS_API_BASE_URL = trimsuffix(var.caps_api_base_url, "/")

    CAPS_API_INVOKER_IAM  = "auto"
    CLOUD_RUN_INVOKER_IAM = var.no_invoker_iam_check ? "false" : "true"
    # Scheduled calls are accepted only with a token for this URL (security.public_base_url).
    PUBLIC_BASE_URL = var.public_base_url != "" ? local.public_base_url : ""
  }
}

# 1. Dedicated service identity for the Cloud Run service.
resource "google_service_account" "dashboard_sa" {
  account_id   = var.service_account_id
  display_name = "AI Control Plane runtime"
  description  = "Least-privilege identity for the AI Control Plane Cloud Run service"
  project      = var.project_id
  depends_on   = [google_project_service.apis]
}

# 2. Read-path roles on the workspace project.
resource "google_project_iam_member" "read" {
  for_each   = toset(local.read_roles)
  project    = var.project_id
  role       = each.value
  member     = local.sa_member
  depends_on = [google_project_service.apis]
}

# Billing export in a different project: read access on that dataset only.
resource "google_bigquery_dataset_iam_member" "billing_reader" {
  count      = local.billing_project != var.project_id && var.billing_table_id != "" && var.billing_dataset_id != "" ? 1 : 0
  project    = local.billing_project
  dataset_id = var.billing_dataset_id
  role       = "roles/bigquery.dataViewer"
  member     = local.sa_member
  depends_on = [google_project_service.apis]
}

# Separate quota project: allow it to be used as x-goog-user-project.
resource "google_project_iam_member" "quota_consumer" {
  count      = local.quota_project != var.project_id ? 1 : 0
  project    = local.quota_project
  role       = "roles/serviceusage.serviceUsageConsumer"
  member     = local.sa_member
  depends_on = [google_project_service.apis]
}

# Optional: read folder/organization IAM policies so inherited Antigravity grants can be
# detected (otherwise affected users are reported as UNKNOWN / ANCESTOR_UNCHECKED).
resource "google_organization_iam_member" "ancestor_policy_reader" {
  count      = var.organization_id != "" ? 1 : 0
  org_id     = var.organization_id
  role       = "roles/iam.securityReviewer"
  member     = local.sa_member
  depends_on = [google_project_service.apis]
}

# The audit log writer used to be a governance role; keep an existing binding instead of re-creating it.
moved {
  from = google_project_iam_member.governance["roles/logging.logWriter"]
  to   = google_project_iam_member.read["roles/logging.logWriter"]
}

# 3. Optional governance write roles (disabled by default).
resource "google_project_iam_member" "governance" {
  for_each   = (var.grant_project_iam_admin || var.enable_governance_actions) ? toset(local.governance_roles) : toset([])
  project    = var.project_id
  role       = each.value
  member     = local.sa_member
  depends_on = [google_project_service.apis]
}

# 3b. Optional CMEK service identities and KMS encrypter/decrypter bindings (disabled when kms_key_name is empty or
# manage_kms_iam is false for pre-granted central KMS keys).
data "google_storage_project_service_account" "gcs_cmek" {
  count      = local.cmek_manage_iam ? 1 : 0
  project    = var.project_id
  depends_on = [google_project_service.apis]
}

resource "google_project_service_identity" "cmek" {
  for_each   = local.cmek_manage_iam ? toset(["run.googleapis.com", "secretmanager.googleapis.com"]) : toset([])
  provider   = google-beta
  project    = var.project_id
  service    = each.value
  depends_on = [google_project_service.apis]
}

resource "google_kms_crypto_key_iam_member" "cmek_gcs" {
  count         = local.cmek_manage_iam ? 1 : 0
  crypto_key_id = var.kms_key_name
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:${data.google_storage_project_service_account.gcs_cmek[0].email_address}"
}

resource "google_kms_crypto_key_iam_member" "cmek_agents" {
  for_each      = local.cmek_manage_iam ? toset(["run.googleapis.com", "secretmanager.googleapis.com"]) : toset([])
  crypto_key_id = var.kms_key_name
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:${google_project_service_identity.cmek[each.value].email}"
}

# 4. Private, versioned bucket for settings saved from the UI.
resource "google_storage_bucket" "settings" {
  name                        = local.settings_bucket
  project                     = var.project_id
  location                    = var.settings_bucket_location != "" ? var.settings_bucket_location : var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false

  versioning {
    enabled = true
  }

  dynamic "encryption" {
    for_each = var.kms_key_name != "" ? [1] : []
    content {
      default_kms_key_name = var.kms_key_name
    }
  }

  lifecycle_rule {
    condition {
      num_newer_versions = 50
      with_state         = "ARCHIVED"
    }
    action {
      type = "Delete"
    }
  }

  depends_on = [
    google_project_service.apis,
    google_kms_crypto_key_iam_member.cmek_gcs,
  ]
}

resource "google_storage_bucket_iam_member" "settings_object_admin" {
  bucket = google_storage_bucket.settings.name
  role   = "roles/storage.objectAdmin"
  member = local.sa_member
}

# 5. Required APIs (left enabled on destroy: other workloads may use them).
resource "google_project_service" "apis" {
  for_each           = toset(local.required_apis)
  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

# 6. Cloud Run v2 service (not public: there is no allUsers invoker binding).
resource "google_cloud_run_v2_service" "dashboard" {
  name                 = var.service_name
  location             = var.region
  project              = var.project_id
  ingress              = var.ingress
  iap_enabled          = var.enable_iap
  invoker_iam_disabled = var.no_invoker_iam_check
  deletion_protection  = var.deletion_protection

  lifecycle {
    precondition {
      condition     = (var.vpc_network == "") == (var.vpc_subnet == "")
      error_message = "vpc_network and vpc_subnet must either both be set or both be empty."
    }
    precondition {
      condition     = !(var.enable_iap && var.no_invoker_iam_check)
      error_message = "no_invoker_iam_check cannot be true when enable_iap is true."
    }
  }

  dynamic "binary_authorization" {
    for_each = var.binary_authorization_policy != "" ? [1] : []
    content {
      policy = var.binary_authorization_policy
    }
  }

  template {
    service_account = google_service_account.dashboard_sa.email
    encryption_key  = var.kms_key_name != "" ? var.kms_key_name : null

    scaling {
      min_instance_count = var.min_instances
      max_instance_count = var.max_instances
    }

    dynamic "vpc_access" {
      for_each = var.vpc_network != "" ? [1] : []
      content {
        egress = var.vpc_egress == "private-ranges-only" ? "PRIVATE_RANGES_ONLY" : "ALL_TRAFFIC"
        network_interfaces {
          network    = var.vpc_network
          subnetwork = var.vpc_subnet
        }
      }
    }

    containers {
      image = var.container_image

      ports {
        container_port = 8080
      }

      resources {
        limits = {
          cpu    = var.cpu
          memory = var.memory
        }
      }

      dynamic "env" {
        for_each = { for name, value in local.env : name => value if value != "" }
        content {
          name  = env.key
          value = env.value
        }
      }

      # Caps API key from Secret Manager (never a plain environment value).
      env {
        name = "CAPS_API_KEY"
        value_source {
          secret_key_ref {
            secret  = data.google_secret_manager_secret.caps_api_key.secret_id
            version = "latest"
          }
        }
      }
    }
  }

  traffic {
    type    = "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST"
    percent = 100
  }

  depends_on = [
    google_project_service.apis,
    google_project_iam_member.read,
    google_project_iam_member.governance,
    google_storage_bucket_iam_member.settings_object_admin,
    google_secret_manager_secret_iam_member.caps_api_key_accessor,
    google_kms_crypto_key_iam_member.cmek_agents,
  ]
}

# Caps API key secret: must exist before apply (scripts/deploy.sh issues the key with the Caps bootstrap key and stores
# it; or create it and add the key as a version by hand). Only the runtime service account may read it.
data "google_secret_manager_secret" "caps_api_key" {
  project    = var.project_id
  secret_id  = local.caps_api_key_secret
  depends_on = [google_project_service.apis]
}

resource "google_secret_manager_secret_iam_member" "caps_api_key_accessor" {
  project   = var.project_id
  secret_id = data.google_secret_manager_secret.caps_api_key.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = local.sa_member

  depends_on = [google_project_service.apis]
}

# Optional: allow the dashboard runtime service account to invoke the Caps API Cloud Run service when
# run.managed.requireInvokerIam and Domain Restricted Sharing block unauthenticated invocation.
resource "google_cloud_run_v2_service_iam_member" "caps_api_invoker" {
  count    = var.grant_caps_api_invoker ? 1 : 0
  project  = local.caps_api_invoker_project
  location = local.caps_api_invoker_region
  name     = var.caps_api_service_name
  role     = "roles/run.invoker"
  member   = local.sa_member

  lifecycle {
    precondition {
      condition     = var.caps_api_service_name != ""
      error_message = "caps_api_service_name must be set when grant_caps_api_invoker is true."
    }
  }

  depends_on = [google_project_service.apis]
}

# 7. IAP: the IAP service agent is created lazily on new projects; ensure it exists before granting roles/run.invoker.
resource "google_project_service_identity" "iap" {
  count      = var.enable_iap ? 1 : 0
  provider   = google-beta
  project    = var.project_id
  service    = "iap.googleapis.com"
  depends_on = [google_project_service.apis]
}

resource "google_cloud_run_v2_service_iam_member" "iap_invoker" {
  count      = var.enable_iap ? 1 : 0
  project    = var.project_id
  location   = var.region
  name       = google_cloud_run_v2_service.dashboard.name
  role       = "roles/run.invoker"
  member     = "serviceAccount:service-${data.google_project.this.number}@gcp-sa-iap.iam.gserviceaccount.com"
  depends_on = [google_project_service.apis, google_project_service_identity.iap]
}

resource "google_iap_web_cloud_run_service_iam_member" "access" {
  for_each               = var.enable_iap ? toset(var.iap_members) : toset([])
  project                = var.project_id
  location               = var.region
  cloud_run_service_name = google_cloud_run_v2_service.dashboard.name
  role                   = "roles/iap.httpsResourceAccessor"
  member                 = each.value
  depends_on             = [google_project_service.apis, google_project_service_identity.iap]
}

# Service-scoped IAP Admin (not project-wide) so the dashboard manages IAP access for this Cloud Run service only.
resource "google_iap_web_cloud_run_service_iam_member" "iap_admin" {
  count                  = var.enable_iap ? 1 : 0
  project                = var.project_id
  location               = var.region
  cloud_run_service_name = google_cloud_run_v2_service.dashboard.name
  role                   = "roles/iap.admin"
  member                 = local.sa_member
  depends_on             = [google_project_service.apis, google_project_service_identity.iap]
}

# 8. Retired local enforcement engine. The Caps API (installed first) runs per-user usage, caps and their enforcement:
# deny policies, schedules, real-time usage events and the organization Deny Admin / Deny Reviewer roles belong to it.
# Earlier versions of this module created the resources below; these removed blocks (Terraform >= 1.7) only drop them
# from the state and never destroy them, so an upgrade cannot cut off a live deployment. Delete them once the Caps API
# has taken over with scripts/acp_freeze_enforcement.sh --delete (dry run first, then --apply); the service accounts
# and the organization bindings are removed by hand (scripts/deploy.sh prints the commands).
removed {
  from = google_service_account.enforcer_sa

  lifecycle {
    destroy = false
  }
}

removed {
  from = google_project_iam_member.enforcer

  lifecycle {
    destroy = false
  }
}

removed {
  from = google_bigquery_dataset_iam_member.enforcer_billing_reader

  lifecycle {
    destroy = false
  }
}

removed {
  from = google_project_iam_member.enforcer_quota_consumer

  lifecycle {
    destroy = false
  }
}

removed {
  from = google_storage_bucket_iam_member.enforcer_settings_object_admin

  lifecycle {
    destroy = false
  }
}

removed {
  from = google_cloud_run_v2_job.enforcer

  lifecycle {
    destroy = false
  }
}

removed {
  from = google_cloud_run_v2_job_iam_member.dashboard_runner

  lifecycle {
    destroy = false
  }
}

removed {
  from = google_service_account.scheduler_sa

  lifecycle {
    destroy = false
  }
}

removed {
  from = google_cloud_run_v2_job_iam_member.scheduler_runner

  lifecycle {
    destroy = false
  }
}

removed {
  from = google_cloud_scheduler_job.enforcer

  lifecycle {
    destroy = false
  }
}

removed {
  from = google_organization_iam_member.enforcer_deny_admin

  lifecycle {
    destroy = false
  }
}

removed {
  from = google_organization_iam_member.dashboard_deny_reviewer

  lifecycle {
    destroy = false
  }
}

removed {
  from = google_pubsub_topic.usage_events

  lifecycle {
    destroy = false
  }
}

removed {
  from = google_logging_project_sink.usage_events

  lifecycle {
    destroy = false
  }
}

removed {
  from = google_pubsub_topic_iam_member.usage_events_sink_publisher

  lifecycle {
    destroy = false
  }
}

removed {
  from = google_service_account_iam_member.pubsub_token_creator

  lifecycle {
    destroy = false
  }
}

removed {
  from = google_cloud_run_v2_service_iam_member.usage_events_invoker

  lifecycle {
    destroy = false
  }
}

removed {
  from = google_pubsub_subscription.usage_events_push

  lifecycle {
    destroy = false
  }
}


output "service_url" {
  value       = google_cloud_run_v2_service.dashboard.uri
  description = "Service URL. With enable_iap, IAP on Cloud Run authenticates users directly (no load balancer needed); projects without an organization must enable IAP once in the console first."
}

output "service_account_email" {
  value       = google_service_account.dashboard_sa.email
  description = "Runtime service identity of the AI Control Plane."
}

output "settings_bucket" {
  value       = google_storage_bucket.settings.name
  description = "GCS bucket that persists settings saved from the UI."
}

output "iap_audience" {
  value       = local.iap_audience
  description = "Audience the application expects in the signed IAP header (IAP_AUDIENCE)."
}

output "caps_api_key_secret" {
  value       = local.caps_api_key_secret
  description = "Secret Manager secret holding the Caps API key (mounted as CAPS_API_KEY; only the runtime service account may read it)."
}


