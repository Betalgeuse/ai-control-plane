# Input variables for the AI Control Plane deployment.

variable "project_id" {
  type        = string
  description = "Google Cloud project that hosts the service and the audit log dataset."
}

variable "region" {
  type        = string
  default     = "us-central1"
  description = "Cloud Run region."
}

variable "service_name" {
  type        = string
  default     = "ai-control-plane"
  description = "Cloud Run service name."
}

variable "service_account_id" {
  type        = string
  default     = "ai-control-plane-sa"
  description = "Account id (6-30 characters) of the runtime service account."
}

variable "container_image" {
  type        = string
  description = "Container image to deploy, for example REGION-docker.pkg.dev/PROJECT/REPOSITORY/ai-control-plane:2.11.2."
}

variable "audit_dataset_id" {
  type        = string
  default     = "ge_analytics"
  description = "BigQuery dataset that receives the Cloud Audit, Gemini Enterprise and Model Armor log sinks."
}

variable "billing_project_id" {
  type        = string
  default     = ""
  description = "Project that contains the billing export dataset. Empty means project_id."
}

variable "billing_dataset_id" {
  type        = string
  default     = "billing_detailed_usage"
  description = "BigQuery dataset of the Cloud Billing detailed usage export."
}

variable "billing_table_id" {
  type        = string
  default     = ""
  description = "Billing export table, for example gcp_billing_export_resource_v1_XXXXXX_XXXXXX_XXXXXX. Empty disables FinOps data."
}

variable "billing_account_id" {
  type        = string
  default     = ""
  description = "Billing account id (XXXXXX-XXXXXX-XXXXXX), shown in the FinOps view."
}

variable "quota_project_id" {
  type        = string
  default     = ""
  description = "Project used for API quota and billing of API calls (x-goog-user-project). Empty means project_id."
}

variable "workspace_timezone" {
  type        = string
  default     = "UTC"
  description = "IANA time zone used for daily buckets, for example Asia/Seoul."
}

variable "organization_name" {
  type        = string
  default     = "Your Organization"
  description = "Organization name shown in the product header."
}

variable "product_name" {
  type        = string
  default     = "AI Control Plane"
  description = "Product name shown in the UI (white-label)."
}

variable "default_locale" {
  type        = string
  default     = "en"
  description = "Default UI language: en or ko (each user can switch in the UI)."

  validation {
    condition     = contains(["en", "ko"], var.default_locale)
    error_message = "default_locale must be en or ko."
  }
}

variable "discovery_engine_locations" {
  type        = list(string)
  default     = ["global"]
  description = "Gemini Enterprise (Discovery Engine) locations to read licenses, engines and agents from."
}

variable "agent_engine_regions" {
  type        = list(string)
  default     = ["us-central1"]
  description = "Agent Engine (Gemini Platform) regions to list deployed agents from."
}

variable "auth_mode" {
  type        = string
  default     = "iap"
  description = "Application authentication mode. This module deploys IAP mode only (auto also resolves to iap on Cloud Run)."

  validation {
    condition     = contains(["iap", "auto"], var.auth_mode)
    error_message = "auth_mode must be iap (or auto, which resolves to iap on Cloud Run). Use scripts/deploy.sh for Google sign-in."
  }
}

variable "iap_audience" {
  type        = string
  default     = ""
  description = "Expected audience of the signed IAP header. Empty with enable_iap computes /projects/PROJECT_NUMBER/locations/REGION/services/SERVICE_NAME."
}

variable "enable_iap" {
  type        = bool
  default     = true
  description = "Enable Identity-Aware Proxy directly on the Cloud Run service."
}

variable "iap_members" {
  type        = list(string)
  default     = []
  description = "Principals allowed through IAP (roles/iap.httpsResourceAccessor), for example [\"group:ai-governance@example.com\"]."
}

variable "admin_emails" {
  type        = list(string)
  default     = []
  description = "Application administrators (exact emails or *@domain patterns). Other authenticated users are viewers."
}

variable "ai_default_model" {
  type        = string
  default     = "gemini-3.8-flash"
  description = "Default Gemini model for the AI analyst and spike analysis."
}

variable "ai_location" {
  type        = string
  default     = "global"
  description = "Gemini Platform location for Gemini calls."
}

variable "grant_project_iam_admin" {
  type        = bool
  default     = false
  description = "Opt-in: grant Project IAM Admin (roles/resourcemanager.projectIamAdmin) to the runtime service account. Needed only to release marker roles left by the retired local enforcement engine and for 'Apply' in Caps API onboarding; without it that page shows the gcloud commands for a project administrator. Same default as GRANT_PROJECT_IAM_ADMIN of scripts/deploy.sh."
}

variable "enable_governance_actions" {
  type        = bool
  default     = false
  description = "Earlier name of grant_project_iam_admin, kept so existing configurations do not lose the binding: true still grants roles/resourcemanager.projectIamAdmin. Use grant_project_iam_admin in new configurations."
}

variable "organization_id" {
  type        = string
  default     = ""
  description = "Optional numeric organization id. When set, the service account may read folder and organization IAM policies to detect inherited grants."
}

variable "settings_bucket_name" {
  type        = string
  default     = ""
  description = "Name of the settings bucket. Empty means PROJECT_ID-SERVICE_NAME-settings (normalized to lowercase letters, digits and hyphens, truncated to 63 characters). Existing deployments that used the earlier PROJECT_ID-control-plane-settings default should set this explicitly to avoid replacement."
}

variable "settings_bucket_location" {
  type        = string
  default     = ""
  description = "Location of the settings bucket. Empty means region."
}

variable "cpu" {
  type        = string
  default     = "1"
  description = "CPU limit per instance."
}

variable "memory" {
  type        = string
  default     = "1Gi"
  description = "Memory limit per instance."
}

variable "min_instances" {
  type        = number
  default     = 0
  description = "Minimum number of instances."
}

variable "max_instances" {
  type        = number
  default     = 3
  description = "Maximum number of instances."
}

variable "ingress" {
  type        = string
  default     = "INGRESS_TRAFFIC_ALL"
  description = "Cloud Run ingress. IAP on Cloud Run protects every ingress path, including the run.app URL."

  validation {
    condition = contains(["INGRESS_TRAFFIC_ALL", "INGRESS_TRAFFIC_INTERNAL_ONLY",
    "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"], var.ingress)
    error_message = "ingress must be INGRESS_TRAFFIC_ALL, INGRESS_TRAFFIC_INTERNAL_ONLY or INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER."
  }
}

variable "deletion_protection" {
  type        = bool
  default     = false
  description = "Prevent Terraform from destroying the Cloud Run service. Defaults to false so terraform destroy succeeds."
}

# Caps API (install it first): per-user Antigravity usage, caps and their enforcement run there.

variable "caps_api_base_url" {
  type        = string
  description = "Base URL of the Caps API (required), for example https://gcp-ai-usage-caps-api-PROJECT_NUMBER.REGION.run.app. Set as CAPS_API_BASE_URL."

  validation {
    condition     = can(regex("^https://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$", var.caps_api_base_url))
    error_message = "caps_api_base_url must be an https:// URL without credentials, query or fragment."
  }
}

variable "caps_api_key_secret" {
  type        = string
  default     = ""
  description = "Existing Secret Manager secret (in project_id) holding the Caps API key, mounted as CAPS_API_KEY. Empty means SERVICE_NAME-caps-api-key, the secret scripts/deploy.sh fills. This module never manages the secret or its value; only the runtime service account gets Secret Accessor on it."

  validation {
    condition     = var.caps_api_key_secret == "" || can(regex("^[A-Za-z0-9_-]{1,255}$", var.caps_api_key_secret))
    error_message = "caps_api_key_secret must be empty or a Secret Manager secret id."
  }
}

variable "public_base_url" {
  type        = string
  default     = ""
  description = "Public URL of the dashboard (for example https://ai-governance.example.com behind your load balancer). Empty means the run.app URL https://SERVICE_NAME-PROJECT_NUMBER.REGION.run.app. Scheduled calls must carry a Google token for this URL; set as PUBLIC_BASE_URL when given."

  validation {
    condition     = var.public_base_url == "" || can(regex("^https://[^/\\s]+(/.*)?$", var.public_base_url))
    error_message = "public_base_url must be empty or an https:// URL."
  }
}

variable "enable_optional_apis" {
  type        = bool
  default     = true
  description = "Also enable the APIs of the agent detail traces (cloudtrace), Model Armor, Agent Gateway (networkservices, networksecurity) and Google spend caps (billingbudgets). Set false when an organization policy restricts one of them; those pages then report what is missing."
}

variable "audit_project_id" {
  type        = string
  default     = ""
  description = "Project that holds the BigQuery audit dataset (AUDIT_PROJECT). Empty means project_id."
}

variable "scan_projects" {
  type        = list(string)
  default     = []
  description = "Additional linked projects monitored together in this dashboard (SCAN_PROJECTS)."
}

variable "scan_all_projects" {
  type        = bool
  default     = null
  description = "Whether to auto-discover projects across the workspace scope (SCAN_ALL_PROJECTS). Null omits the env var so config.yaml applies."
}

variable "allowed_users" {
  type        = list(string)
  default     = []
  description = "Viewer emails or *@domain patterns admitted to the dashboard (ALLOWED_USERS)."
}

variable "disabled_modules" {
  type        = list(string)
  default     = []
  description = "Module identifiers hidden from the dashboard UI (DISABLED_MODULES)."
}

variable "caps_api_project_id" {
  type        = string
  default     = ""
  description = "Optional Google Cloud project hosting the Caps API (CAPS_API_PROJECT)."
}

variable "caps_api_project" {
  type        = string
  default     = ""
  description = "Optional Google Cloud project hosting the Caps API for roles/run.invoker. Empty falls back to caps_api_project_id, then project_id."
}

variable "caps_api_service_name" {
  type        = string
  default     = ""
  description = "Optional Cloud Run service name of the Caps API (for example gcp-ai-usage-caps-api). Required when grant_caps_api_invoker is true."
}

variable "caps_api_region" {
  type        = string
  default     = ""
  description = "Optional Cloud Run region of the Caps API. Empty means var.region."
}

variable "grant_caps_api_invoker" {
  type        = bool
  default     = false
  description = "Grant roles/run.invoker on the Caps API Cloud Run service to the AI Control Plane runtime service account. Required when run.managed.requireInvokerIam and Domain Restricted Sharing block allUsers on the Caps API."
}

variable "iap_org_domain" {
  type        = string
  default     = ""
  description = "Primary domain of the project's organization shown on the sign-in screen (IAP_ORG_DOMAIN)."
}

variable "pricing_sync_time" {
  type        = string
  default     = ""
  description = "Optional daily pricing sync time in HH:MM (PRICING_SYNC_TIME)."
}

variable "pricing_currency" {
  type        = string
  default     = ""
  description = "Optional display currency code for pricing sync (PRICING_CURRENCY), for example USD or KRW."
}

variable "telemetry_ai_model" {
  type        = string
  default     = ""
  description = "Optional Gemini model for telemetry routing helpers (TELEMETRY_AI_MODEL)."
}

variable "telemetry_dataset" {
  type        = string
  default     = ""
  description = "Optional BigQuery dataset for routed telemetry logs (TELEMETRY_DATASET)."
}

variable "telemetry_dataset_location" {
  type        = string
  default     = ""
  description = "Optional BigQuery location for the routed telemetry dataset (TELEMETRY_DATASET_LOCATION)."
}

variable "google_oauth_client_id" {
  type        = string
  default     = ""
  description = "Optional Google OAuth client id (GOOGLE_OAUTH_CLIENT_ID)."
}

variable "google_oauth_redirect_uri" {
  type        = string
  default     = ""
  description = "Optional Google OAuth redirect URI (GOOGLE_OAUTH_REDIRECT_URI)."
}

variable "google_oauth_start_url" {
  type        = string
  default     = ""
  description = "Optional Google OAuth start URL (GOOGLE_OAUTH_START_URL)."
}

variable "guest_access" {
  type        = bool
  default     = false
  description = "Enable read-only redacted guest access (GUEST_ACCESS, demo use only)."
}

variable "guest_redact_terms" {
  type        = list(string)
  default     = []
  description = "Additional terms redacted in guest access mode (GUEST_REDACT_TERMS)."
}

variable "vpc_network" {
  type        = string
  default     = ""
  description = "Direct VPC egress network for Cloud Run (must be paired with vpc_subnet)."
}

variable "vpc_subnet" {
  type        = string
  default     = ""
  description = "Subnet in region (with Private Google Access) for Direct VPC egress (must be paired with vpc_network)."
}

variable "vpc_egress" {
  type        = string
  default     = "all-traffic"
  description = "Cloud Run Direct VPC egress mode when vpc_network is set: all-traffic or private-ranges-only."

  validation {
    condition     = contains(["all-traffic", "private-ranges-only"], var.vpc_egress)
    error_message = "vpc_egress must be all-traffic or private-ranges-only."
  }
}

variable "binary_authorization_policy" {
  type        = string
  default     = ""
  description = "Optional Binary Authorization policy name required by run.allowedBinaryAuthorizationPolicies (for example default)."
}

variable "no_invoker_iam_check" {
  type        = bool
  default     = false
  description = "Disable the Cloud Run invoker IAM check (invoker_iam_disabled). Cannot be true when enable_iap is true."
}

variable "kms_key_name" {
  type        = string
  default     = ""
  description = "Optional Cloud KMS crypto key resource name for CMEK on the settings bucket and Cloud Run revision (projects/P/locations/L/keyRings/R/cryptoKeys/K)."

  validation {
    condition     = var.kms_key_name == "" || can(regex("^projects/[^/]+/locations/[^/]+/keyRings/[^/]+/cryptoKeys/[^/]+$", var.kms_key_name))
    error_message = "kms_key_name must be empty or a full Cloud KMS crypto key resource name."
  }
}

variable "manage_kms_iam" {
  type        = bool
  default     = true
  description = "When kms_key_name is set, create the Google-managed service identities and grant roles/cloudkms.cryptoKeyEncrypterDecrypter on the key. Set false when a central KMS administrator pre-grants the key."
}

