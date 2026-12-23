# 설치 전 환경 요구사항 및 제약 환경 가이드 (AI Control Plane)

이 문서는 **설치 전에** 고객 환경이 준비되어 있는지 확인하고, 조직 정책·VPC Service Controls·권한·네트워크 제약이 있는
환경에서 무엇이 자동으로 처리되고 무엇을 누구에게 요청해야 하는지를 정리합니다. 여기 적힌 내용은 설치 스크립트
(`scripts/install.sh`, `scripts/deploy.sh`, `scripts/teardown.sh`, `scripts/lib/common.sh`)의 실제 동작만 옮긴 것입니다.
실환경에서 아직 확인하지 못한 동작은 [12. 실환경 검증이 남은 항목](#12-실환경-검증이-남은-항목)에 따로 적었습니다.

- 설치 명령과 리포트 형식: [README 3장](../README.md#3-빠른-시작-명령-한-번으로-배포)
- Caps API(먼저 설치)의 요구사항: Caps API 저장소의 `docs/install-environment-guide.md`

---

## 1. 먼저 할 일: 읽기 전용 사전 점검

아무것도 만들거나 바꾸지 않고 점검만 합니다. 결과는 터미널 요약과 `install-report-YYYYMMDD-HHMM.md` 로 남습니다.

```bash
ACP_REF=<릴리스 태그> bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/<릴리스 태그>/scripts/install.sh) \
  --preflight-only --project PROJECT_ID --caps-api-url https://CAPS_API_URL --caps-api-project CAPS_PROJECT_ID
```

`<릴리스 태그>` 는 설치할 릴리스(예: `v2.11.2`)입니다. `ACP_REF` 를 주면 그 태그의 소스를 내려받아 실행하고, 리포트의
재실행 명령도 같은 릴리스로 적힙니다. 주지 않으면 `main` 을 내려받습니다(리포트의 재실행 명령은 내려받은 소스의 버전
태그로 고정해서 적습니다).

| 종료 코드 | 의미 |
|---|---|
| 0 | 설치 준비 완료 |
| 1 | 설치는 시도할 수 있으나 **경고** 또는 **확인하지 못한 항목**이 있음 |
| 2 | 설치 불가: 조치가 필요한 항목이 있음 (리포트 3장에 원인·담당자·조치 명령·확인 명령, 4장에 담당자별 요청 메일 초안) |

터미널과 리포트의 판정 표시는 다음 다섯 가지입니다.

| 표시 | 뜻 |
|---|---|
| `[OK]` | 조회해서 문제없음을 확인 |
| `[자동]` | 제약이 있지만 설치가 스스로 맞춰서 진행 (리포트 '설치 시 자동으로 처리할 것' / 설치 후에는 '자동으로 처리한 것') |
| `[주의]` | 설치는 진행되지만 일부 기능이 제한되거나 나중에 조치가 필요 |
| `[확인 불가]` | 조회 권한이 없거나 응답이 없어 **판정하지 못함**. 통과로 보지 않으며, 직접 확인할 명령을 함께 출력 |
| `[중단]` | 그대로는 설치할 수 없음. 리소스를 만들기 전에 멈춤 |

`[확인 불가]` 항목이 있어도 설치는 시도할 수 있습니다. 다만 해당 제약이 실제로 걸려 있으면 설치 중 그 단계에서 멈추고,
그때 원인을 분류해 리포트에 다시 안내합니다.

---

## 2. 실행 환경 지원 매트릭스

설치 스크립트는 시작할 때(클라우드 호출 전에) 실행 환경을 점검하고, 부족하면 한국어 안내와 함께 멈춥니다.

| 항목 | 요구사항 | 부족할 때 |
|---|---|---|
| 셸 | bash 3.2 이상 (macOS 기본 bash 포함) | 중단 |
| `gcloud` | `gcloud storage` 명령이 있는 버전 | 중단: `gcloud components update` 안내 |
| `bq` | 필요 (감사 로그 데이터세트 생성·권한) | 중단: `gcloud components install bq` 안내 |
| `python3` | 3.7 이상 (표준 라이브러리만 사용) | 중단 |
| `curl` | 필요 (Caps API 상태 확인) | 중단 |
| `git` | `curl ... install.sh` 로 내려받아 설치할 때만 필요. 압축 파일을 풀어 설치하면 불필요 | 내려받기 단계에서 중단, 오프라인 경로 안내 |
| `docker` | 선택. Cloud Build 를 쓸 수 없을 때 로컬 빌드로 대체 | Cloud Build 기본 풀이 금지인데 Docker·`--worker-pool`·`--image` 가 모두 없으면 중단 |
| `gsutil` | 사용하지 않음 | - |

| 실행 방식 | 지원 | 비고 |
|---|---|---|
| Google Cloud Shell | 지원 (권장) | 설정 스냅샷 `deploy.PROJECT_ID.env` 는 `~/ai-control-plane` 에, 리포트는 명령을 실행한 디렉터리에 저장. 세션이 끊기면 같은 명령을 다시 실행(멱등). 스냅샷이 없는 환경(다른 PC, 임시 모드 Cloud Shell)에서는 실행 중인 대시보드의 설정을 읽어 상속 |
| macOS / Linux 터미널 | 지원 | 위 도구가 있어야 함 |
| 비대화형(CI, 파이프) | 지원 | `--project` 를 주면 질문 없이 진행. 로그인 세션이 만료되어 있으면 재로그인을 띄우지 않고 원인과 함께 중단. `teardown.sh` 는 터미널이 없으면 `--yes` 가 있어야 하며, 없으면 아무것도 지우지 않고 이유를 출력하고 멈춤 |
| 서비스 계정으로 실행 | 지원 | 서비스 계정은 대시보드 관리자(`ADMIN_EMAILS`)로 등록하지 않음. `--admins <이메일>` 로 지정하거나 내장 `admin` 계정으로 로그인 |
| 서비스 계정 사칭 (`gcloud config set auth/impersonate_service_account SA` 또는 `CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT`) | 권한 점검·안내는 사칭한 서비스 계정 기준 | `bq` 호출이 사칭 설정을 따르는지는 실환경 검증이 남아 있음([12장](#12-실환경-검증이-남은-항목)) |
| Windows (PowerShell/cmd) | 미지원 | Cloud Shell 사용 |

---

## 3. 필요한 최소 권한

### 3.1 설치 계정 (허브 프로젝트)

가장 간단한 구성은 프로젝트 `roles/owner` 입니다. 소유자 권한을 줄 수 없으면 아래 역할 집합이 필요합니다. 사전 점검은
아래 권한을 `testIamPermissions` 로 확인하고, 부족한 역할을 **역할별 부여 명령**과 함께 보고합니다.

| 필요한 권한 (점검 대상) | 이를 포함하는 역할 | 필요한 경우 |
|---|---|---|
| `serviceusage.services.enable` | `roles/serviceusage.serviceUsageAdmin` | 항상 |
| `serviceusage.services.use` | `roles/serviceusage.serviceUsageConsumer` | 항상 |
| `resourcemanager.projects.getIamPolicy`, `setIamPolicy` | `roles/resourcemanager.projectIamAdmin` | 항상 |
| `iam.serviceAccounts.create`, `setIamPolicy` | `roles/iam.serviceAccountAdmin` | 항상 |
| `iam.serviceAccounts.actAs` | `roles/iam.serviceAccountUser` | 항상 |
| `iam.roles.create` | `roles/iam.roleAdmin` | 항상 (라이선스 조회용 커스텀 역할) |
| `storage.buckets.create`, `setIamPolicy` | `roles/storage.admin` | 항상 |
| `secretmanager.secrets.create`, `setIamPolicy` | `roles/secretmanager.admin` | 항상 |
| `run.services.create`, `setIamPolicy` | `roles/run.admin` | 항상 |
| `cloudbuild.builds.create` | `roles/cloudbuild.builds.editor` | 이미지를 빌드할 때 (`--image` 미지정) |
| `artifactregistry.repositories.create`, `uploadArtifacts`, `setIamPolicy` | `roles/artifactregistry.admin` | 이미지를 빌드할 때 |
| `bigquery.datasets.create`, `update` | `roles/bigquery.admin` | 감사 로그 싱크를 만들 때 (기본) |
| `logging.sinks.create` | `roles/logging.configWriter` | 감사 로그 싱크를 만들 때 (기본) |
| `iap.web.setIamPolicy` | `roles/iap.admin` | 로그인 방식이 `google`(기본) 또는 `iap` |
| `cloudscheduler.jobs.create` | `roles/cloudscheduler.admin` | 정기 작업 스케줄을 쓸 때 (기본, `iap` 방식 제외) |

- 설치 계정에 `resourcemanager.projects.setIamPolicy` 가 있으면(프로젝트 IAM 관리자), 나머지 부족한 역할은 **설치가 설치
  계정에 직접 부여**합니다(사전 점검만 할 때는 부여하지 않고 '설치 시 자동으로 처리할 것'으로 보고). 이렇게 부여한 역할은
  `teardown.sh` 가 회수하지 않으므로 필요하면 IAM 에서 직접 뺍니다.
- 권한 테스트 API 가 응답하지 않으면(토큰 없음, HTTP 오류, mTLS/컨텍스트 인식 액세스 환경의 401) 통과로 처리하지 않고
  `[확인 불가]` 로 보고합니다.
- **조직 수준 역할은 필요 없습니다.** `--grant-org-roles` / `--no-grant-org-roles` 는 받아들이되 무시하고 경고합니다(집행은
  Caps API 가 맡고, 조직 역할이 필요한 것도 Caps API 설치입니다).
- **결제 계정 권한은 필요 없습니다.** 프로젝트에 결제 계정이 이미 연결되어 있으면 됩니다. 연결되어 있지 않고 설치 계정이
  결제 계정을 볼 수 있으면 자동 연결을 시도하고, 못 하면 결제 관리자에게 요청할 명령과 함께 멈춥니다.
- Caps API 키를 새로 발급하려면 Caps API 프로젝트의 부트스트랩 키 시크릿(`gcp-ai-usage-caps-api-bootstrap-key`)을 읽을 수
  있어야 합니다(`roles/secretmanager.secretAccessor`). 사전 점검이 읽기 가능 여부를 확인해 경고합니다.

### 3.2 연결 프로젝트 (`--link-projects`)

연결 프로젝트 준비는 **최선 노력(best effort)** 입니다. 권한이 없어도 허브 설치는 멈추지 않으며, 그 프로젝트의 데이터만
대시보드에 보이지 않습니다. 사전 점검이 프로젝트마다 다음을 확인해 경고(담당자·명령 포함) 또는 `[확인 불가]` 로 보고합니다.

| 점검 | 결과 |
|---|---|
| 프로젝트 조회 가능 여부, 삭제 요청 상태 | 조회 불가/삭제 요청이면 경고 |
| 설치 계정의 `resourcemanager.projects.setIamPolicy` | 없으면 경고: (A) 설치 계정에 `roles/resourcemanager.projectIamAdmin` 부여 또는 (B) 소유자가 대시보드 서비스 계정에 읽기 역할 직접 부여 |
| `serviceusage.services.enable`, `logging.sinks.create`, `bigquery.datasets.create` | 없으면 경고: 그 프로젝트의 감사 로그 라우팅을 건너뜀 |
| 허브와 같은 조직인지 | 다른 조직이면 경고: 그 조직의 도메인 제한 공유(DRS)가 허브 서비스 계정 바인딩을 거부할 수 있음 |
| 허브와 같은 VPC-SC 경계인지 | 다르면 경고(추가할 인그레스/이그레스 규칙 안내). Access Context Manager 를 읽을 수 없으면 `[확인 불가]` |

### 3.3 대시보드가 실행 중 쓰는 서비스 계정

설치가 만드는 전용 서비스 계정입니다(기본 Compute Engine / Cloud Build 서비스 계정은 쓰지 않습니다).

| 계정 | 용도 | 프로젝트 역할 |
|---|---|---|
| `<서비스명>-sa` | Cloud Run 런타임 | `roles/bigquery.dataViewer`, `roles/bigquery.jobUser`, `roles/bigquery.user`, `roles/aiplatform.user`, `roles/discoveryengine.viewer`, `roles/monitoring.viewer`, `roles/logging.viewer`, `roles/logging.privateLogViewer`, `roles/logging.logWriter`, `roles/logging.configWriter`, `roles/iam.securityReviewer`, `roles/serviceusage.serviceUsageConsumer` + 선택(`roles/modelarmor.viewer`, `roles/cloudtrace.user`, `roles/networkservices.viewer`, `roles/networksecurity.viewer`), 설정 버킷의 `roles/storage.objectAdmin`, 시크릿별 접근 권한. 거버넌스 쓰기 역할은 `--read-only` 로 뺄 수 있음([README 6.6](../README.md#66-런타임-서비스-계정-권한)) |
| `<서비스명>-build` | Cloud Build 이미지 빌드 (`--image` 를 주면 만들지 않음) | Artifact Registry 저장소 쓰기, 로그 쓰기, 빌드 중에만 설정 버킷 객체 접근(끝나면 회수) |
| `<서비스명>-signin` | Google 로그인 브리지 (로그인 방식 `google` 일 때) | 세션/OAuth 시크릿 접근 |

서비스 계정 **키는 만들지 않습니다**.

---

## 4. 조직 정책별 대응

설치는 리소스를 만들기 전에(0/8 단계) 프로젝트의 **유효(effective) 조직 정책**을 읽습니다. 읽기 전용입니다.

| 조직 정책 | 사전 점검 판정 | 설치 동작 / 조치 | 담당 |
|---|---|---|---|
| `gcp.resourceLocations` | 리전·BigQuery 위치가 허용 밖이면 **중단**. 판정할 수 없는 값 그룹이면 `[주의]` | 버킷·Secret Manager(사용자 관리 복제, 해당 리전)·Artifact Registry·Cloud Run·Cloud Scheduler 는 `--region`, BigQuery 데이터세트는 `--dataset-location`(없으면 `--region`)에 만듭니다. 허용된 리전으로 다시 실행하거나 프로젝트 예외 요청 | 설치자 / 조직 정책 관리자 |
| (위치 관련) 멀티 리전·자동 복제 | `--dataset-location US`/`EU` 를 지정했는데 정책이 허용하지 않으면 **중단** | 감사 로그 데이터세트를 지정 위치에 만들지 못하면 다른 위치(US 등)로 **대체하지 않고** 원인과 함께 멈춥니다(연결 프로젝트는 경고 후 건너뜀). 시크릿은 위치 제한 정책이 있는 프로젝트에서는 자동 복제로 대체하지 않습니다. 위치 제한이 없는 프로젝트에서 리전 복제 생성이 실패한 경우에만 자동 복제(Google 이 위치 선택)로 만들고 그 사실을 경고합니다 | 설치자 |
| `iam.allowedPolicyMemberDomains`, `iam.managed.allowedPolicyMembers` (도메인 제한 공유) | `[자동]` (다중 조직·도메인 불일치·조직 도메인 미확인 시 IAP `[주의]` 경고 병기) | `allUsers`/`allAuthenticatedUsers` 바인딩을 건너뛰고 대시보드 자체 로그인으로 공개. 사전 점검에서 Cloud Run 관리형 IAP `ServiceNotAllowed (application=995920231026)` 위험을 감지하면 리디렉션 URI, 콘솔 OAuth 생성 링크, `--oauth-client-json <FILE>` 원클릭 명령을 미리 안내 | 설치자 / Workspace 관리자 |
| `run.managed.requireInvokerIam` | `[자동]` | `allUsers` invoker 로 공개. 도메인 제한 공유와 함께면 Cloud Run IAP 로 바로 배포(정기 작업은 인스턴스 안에서 실행) | - |
| `run.allowedIngress` (internal 전용) | **중단** | 브라우저가 접속할 수 없음. 이 프로젝트만 `all` 예외, 또는 외부 HTTPS 부하 분산기 + IAP 뒤에 배치(직접 구성) | 조직 정책 관리자 / 네트워크 담당 |
| `run.allowedVPCEgress` (all-traffic 강제) | `--vpc-network`/`--vpc-subnet` 이 있으면 `[자동]`, 없으면 **중단** | 비공개 Google 액세스가 켜진 서브넷 지정 | 네트워크 담당 |
| `run.allowedBinaryAuthorizationPolicies` | `[자동]` | `--binary-authorization=<정책>` 으로 배포. 정책이 이미지를 막으면 보안 담당에게 예외/증명 요청 | 보안팀 |
| `gcp.restrictNonCmekServices` | 이 설치가 쓰는 서비스(Storage, BigQuery, Secret Manager, Artifact Registry, Cloud Run, Logging, Cloud Build)가 대상이면 **중단** | **CMEK 미지원.** 이 프로젝트만 예외 요청 | 조직 정책 관리자 |
| `gcp.restrictCmekCryptoKeyProjects` | `[OK]` (영향 없음) | 이 설치는 CMEK 키를 쓰지 않음 | - |
| `serviceuser.services`, `gcp.restrictServiceUsage` | 필수 API 가 금지면 **중단**, 선택 API 가 금지면 `[주의]`(해당 화면만 제한) | 필수: Cloud Run, Artifact Registry, Cloud Storage, Secret Manager, BigQuery, Logging, IAM, IAM Credentials, Resource Manager, Service Usage. 리포트에 허용할 API 목록이 채워진 정책 YAML 포함 | 조직 정책 관리자 |
| `cloudbuild.allowedWorkerPools` | `--worker-pool` 이 있으면 `[자동]`, 로컬 Docker 가 있으면 `[자동]`, 둘 다 없고 `--image` 도 없으면 **중단** | 허용된 private pool 지정, Docker 가 있는 환경에서 실행, 또는 미리 빌드한 이미지 지정 | 설치자 |
| `iam.disableServiceAccountCreation`, `iam.managed.disableServiceAccountCreation` | 필요한 전용 서비스 계정이 아직 없으면 **중단**, 이미 있으면 `[OK]`(재사용) | 프로젝트 예외를 요청하거나, 권한이 있는 관리자가 같은 이름으로 미리 생성(리포트에 생성 명령 포함) | 조직 정책 관리자 |
| `iam.disableServiceAccountKeyCreation` | `[OK]` | 키를 만들지 않음 | - |
| `iam.automaticIamGrantsForDefaultServiceAccounts` | `[OK]` (영향 없음) | 기본 Compute Engine/Cloud Build 서비스 계정을 쓰지 않고 전용 런타임·빌드 서비스 계정에 필요한 역할만 부여 | - |
| `cloudbuild.disableCreateDefaultServiceAccount` (및 2024년 이후 프로젝트의 Cloud Build 기본 계정 변경) | `[OK]` (영향 없음) | 빌드 구성이 전용 빌드 서비스 계정을 명시 | - |
| `storage.uniformBucketLevelAccess`, `storage.publicAccessPrevention` | `[OK]` | 설정 버킷을 균일 버킷 수준 액세스 + 공개 액세스 차단으로 생성 | - |
| `compute.restrictSharedVpcSubnetworks` | `--vpc-subnet` 을 전체 경로로 주면 허용 목록과 비교해 `[OK]`/`[주의]`, 짧은 이름이면 `[확인 불가]` | 네트워크 담당에게 허용된 서브넷 확인 | 네트워크 담당 |
| `compute.restrictVpcPeering`, `compute.vmExternalIpAccess` | 점검하지 않음 | 이 설치는 VM·VPC 피어링을 만들지 않음(Cloud Run Direct VPC 송신만 선택적으로 사용) | - |
| `essentialcontacts.allowedContactDomains` | 점검하지 않음 | 이 설치는 필수 연락처를 만들지 않음 | - |
| 그 밖의 사전 정의 제약 | 점검하지 않음 | 설치 중 거부되면 오류 메시지의 `constraints/...` 이름을 뽑아 '조직 정책 위반' 항목으로 리포트 | 조직 정책 관리자 |
| **커스텀 조직 정책** (`custom.*`) | **사전 점검으로 알 수 없음** | 조건(CEL)이 조직마다 달라 예측할 수 없습니다. 설치 중 거부되면 제약 이름을 뽑아 '커스텀 조직 정책 위반' 항목으로 분류하고 확인·예외 요청 명령을 안내 | 조직 정책 관리자 |

정책을 읽지 못했을 때:

- 조회 권한이 없으면(`roles/orgpolicy.policyViewer` 필요) 또는 조회 API 가 꺼져 있으면 해당 제약은 `[확인 불가]` 로 보고합니다. 일시적 네트워크 오류는 0/8 단계에서 자동 재시도(2회, 2초·4초 대기)합니다.
  사전 점검만 할 때는 API 를 켜지 않으므로, 빈 프로젝트에서는 먼저
  `gcloud services enable cloudresourcemanager.googleapis.com orgpolicy.googleapis.com --project PROJECT_ID` 를 실행하면
  정확히 점검됩니다(실제 설치는 이 API 를 스스로 켭니다).
- VPC Service Controls 등 런타임 동작에 영향을 주는 `[확인 불가]` 항목은 설치가 성공(`exit 0`)한 경우에도 최종 설치 리포트의 **확인하지 못한 항목 (런타임 참고)** 에 그대로 남겨 후속 점검이 누락되지 않도록 합니다.
- 판단이 틀렸다고 확신하면 `--skip-preflight-blockers` 로 조직 정책 차단을 넘어갈 수 있습니다(넘어간 항목은 리포트에 경고로 남음).

### 4.1 Cloud Run IAP `ServiceNotAllowed (application=995920231026)` 사전 감지 및 원클릭 OAuth 연결

기본 로그인 모드(`ACCESS_MODE=google` 또는 `iap`)에서 Cloud Run IAP 는 Google 관리형 OAuth 클라이언트(`application=995920231026&source=scrip`)를 사용합니다. 아래 두 조건 중 하나에 해당하면 로그인 화면이 Google 의 `ServiceNotAllowed` 페이지에서 차단됩니다.

1. **다른 조직 계정 사용**: 프로젝트가 속한 조직과 다른 도메인·조직(협력사, 다중 조직 DRS 허용 외부 계열사, 개인 Gmail 등)의 계정으로 로그인할 때
2. **Workspace 추가 Google 서비스 제한**: 같은 조직 계정이라도 Google Workspace 관리 콘솔의 **앱 > 추가 Google 서비스 > 개별 제어가 없는 추가 서비스 액세스(Access to additional services without individual control)** 가 꺼져 있을 때

대응 방법(3가지 중 선택):

| 방법 | 적용 대상 | 명령 / 절차 |
|---|---|---|
| 1. Workspace 설정 허용 | 같은 조직 계정만 사용 | Workspace 관리 콘솔 > 앱 > 추가 Google 서비스 > 개별 제어가 없는 추가 서비스 액세스 ON |
| 2. `--oauth-client-json` 원클릭 배포 | 외부 조직 계정 포함 / Workspace 설정 변경 불가 | 사전 점검(`--preflight-only`)이 미리 출력한 리디렉션 URI(`https://<SERVICE>-<PROJECT_NUMBER>.<REGION>.run.app/auth/google/callback`)로 콘솔에서 웹 애플리케이션 OAuth 클라이언트를 만들고 JSON 을 내려받아 `--oauth-client-json <FILE>` 로 실행 (`--access-mode iap` 를 지정하지 않으면 자동으로 `ACCESS_MODE=google_oauth` 전환, 보안 비밀은 Secret Manager 에만 저장하고 로그·설정 파일·리포트에는 `****` 마스킹). Cloud Run IAP 자체에 맞춤 OAuth 를 연결하려면 `--iap-oauth-client-json <FILE>` 또는 `--access-mode iap --oauth-client-json <FILE>` 사용 |
| 3. 대시보드 UI 에서 연결 | 배포 후 재배포 없이 전환 | `/login` 에서 `admin` 계정(Secret Manager `ai-control-plane-admin-password` 일회용 비밀번호)으로 로그인 > 설정 > 접근 제어 > **Google OAuth 클라이언트 연결** |

---

## 5. VPC Service Controls

| 상황 | 사전 점검 판정 | 조치 |
|---|---|---|
| 조직에 속하지 않은 프로젝트 | `[OK]` (경계 대상 아님) | - |
| Access Context Manager 를 읽을 수 있고 프로젝트가 강제 경계 밖 | `[OK]` | - |
| 프로젝트가 강제 경계 안, 설치 환경도 허용됨 | `[자동]` 경계 이름과 이 설치가 쓰는 제한 서비스 표시. 배포 끝에 런타임 서비스 계정의 거부 로그를 읽어 필요한 인그레스 규칙을 출력 | 보안(VPC-SC) 담당이 규칙 추가(재배포 불필요) |
| 프로젝트가 경계 안, 설치 환경은 경계 밖 (Cloud Storage 호출 거부) | **중단** | 리포트에 설치 계정용 인그레스 규칙 YAML, 경계/정책 ID, 적용·확인 명령 포함. 또는 경계 안 환경에서 실행 |
| dry-run 경계에만 들어 있음 | `[주의]` 지금은 차단하지 않음. 강제 전환 시 막힐 서비스와 dry-run 위반 로그 조회 명령 표시 | 전환 전에 보안팀에 규칙 요청 |
| Access Context Manager 를 읽을 수 없음 (`roles/accesscontextmanager.policyReader` 없음) | `[확인 불가]` | 보안팀에 프로젝트 번호의 경계 소속 여부 확인 |
| 허브와 연결 프로젝트의 경계가 다름 | `[주의]` | 연결 프로젝트 경계의 인그레스 규칙(대시보드 서비스 계정) + 허브 경계의 이그레스 규칙 |
| Cloud Build (기본 풀)와 경계 | 경계가 Cloud Storage 를 제한하면 업로드한 소스를 읽지 못함. 공개 저장소를 그대로 받은 체크아웃이면 Cloud Build 가 Git 에서 직접 받아 빌드(업로드 없음) | 압축 파일로 설치했다면 `--worker-pool`(경계 안 private pool) 또는 `--image` 사용, 또는 빌드 서비스 계정 인그레스 규칙 |

접근 수준(access level)이 하나도 없는 조직에서 경계 밖 설치 환경을 허용하려면 보안팀이 설치 계정 ID 기반 인그레스 규칙을
추가해야 합니다(리포트의 YAML 은 `accessLevel: "*"` + 설치 계정 ID 로 작성되어 접근 수준 없이도 적용할 수 있습니다).

감사 로그 싱크의 작성자 ID(writer identity)가 경계를 통과하는지는 사전 점검이 확인하지 못합니다. 싱크와 대상 데이터세트가
같은 프로젝트에 있으므로 같은 경계 안이지만, 실환경 확인이 남아 있습니다([12장](#12-실환경-검증이-남은-항목)).

---

## 6. 프로젝트 상태와 입력값

| 상황 | 동작 |
|---|---|
| 결제 미연결/정지 | 설치 계정이 볼 수 있는 열린 결제 계정이 1개(또는 같은 폴더 프로젝트의 결제 계정)면 자동 연결. 아니면 **중단**(결제 관리자용 명령). 사전 점검은 읽기만 하며, 결제 상태를 읽을 수 없으면(결제 조회 권한 없음) `[확인 불가]` 로 보고합니다. 실제 설치는 결제 상태를 읽을 수 없어도 진행하고, 연결되어 있지 않으면 유료 API 를 켜는 단계에서 멈춥니다 |
| API 미활성 | 설치가 직접 켭니다. 켤 권한이 없으면 권한 점검에서 **중단** |
| 삭제 요청된 프로젝트 (`DELETE_REQUESTED`) | **중단**: `gcloud projects undelete` 안내 |
| 프로젝트 **번호**를 입력 | `install.sh` 는 번호를 조회해 ID 로 바꿔 진행(자동). 조회할 수 없으면 번호와 ID 의 차이, 확인 명령을 안내하고 중단. `deploy.sh`/`teardown.sh` 에 직접 주면 확인 명령과 함께 중단 |
| 프로젝트 표시 이름(대문자·공백) 입력 | 중단: 소문자 프로젝트 ID 예시 안내 |
| 리전 문자열 오류 | 대문자는 소문자로 바꿔 진행. 영역(`-a`)·멀티 리전·형식 오류는 중단. 형식은 맞지만 Cloud Run 리전 목록에 없으면 **중단**(가까운 이름 제시). 리전 목록을 읽을 수 없고 이 릴리스가 아는 목록에도 없으면 `[확인 불가]` |
| 할당량 부족 (Cloud Run, Cloud Build, Artifact Registry) | **사전 점검으로 알 수 없음.** 설치 중 거부되면 '할당량 초과' 항목으로 분류(재시도·증가 요청 안내). 리전 Cloud Build 가 실패하면 글로벌 Cloud Build 로 자동 전환 |
| 설정 버킷 이름이 전역에서 이미 사용 중 | 2단계에서 중단: 다른 `SETTINGS_BUCKET` 지정 안내 |
| 최근 삭제한 커스텀 역할 ID (삭제 후 최대 37일 재생성 불가) | 자동: 삭제 대기 중이면 사전 정의 역할로 대체해 진행. `teardown.sh` 는 `--delete-roles` 없이는 커스텀 역할을 지우지 않음 |
| 같은 이름의 서비스 계정·시크릿·저장소가 이미 있음 | 재사용(멱등) |

---

## 7. 데이터 소스

| 상황 | 동작 |
|---|---|
| 결제 내보내기(BigQuery) 없음 | 설치는 진행. 비용 화면은 연결할 때까지 비어 있음(설정 > 워크스페이스에서 나중에 연결) |
| 결제 내보내기가 다른 프로젝트 | `--billing-export PROJECT.DATASET.TABLE`. 그 데이터세트에만 읽기 권한을 부여하며, 설치 계정에 권한이 없으면 경고 후 진행 |
| 표준 vs 상세 내보내기 | 자동 탐지 시 상세(리소스) 내보내기를 우선, 없으면 표준 |
| 같은 데이터세트로 가는 기존 싱크가 이미 있음 | 이미 수집되는 로그는 빼고 필요한 로그만 라우팅(전부 수집 중이면 싱크를 만들지 않음) |
| 조직/폴더 집계 싱크가 다른 프로젝트로 로그를 보내는 구조 | 감지하지 않음. 이 설치는 프로젝트 수준 싱크를 따로 만듭니다(중복 수집·비용 가능). 기존 데이터세트를 쓰려면 `CREATE_LOG_SINK=false` + `AUDIT_PROJECT`/`AUDIT_DATASET` 지정 |
| Data Access 감사 로그 | 프로젝트 IAM 정책의 감사 구성에 AI 서비스 5종을 추가. 조직 수준에서 설정된 **제외 대상(exempted members)** 은 점검하지 않으며, 제외된 사용자의 활동은 로그에 남지 않습니다 |
| 감사 로그 데이터세트 위치 | 새로 만들 때 `--dataset-location`(없으면 `--region`). 이미 있는 데이터세트는 옮기지 않고 그 위치를 그대로 사용 |
| `_Default` 로그 버킷의 리전 제한 | 점검하지 않음. 이 설치는 로그 버킷을 만들거나 바꾸지 않습니다 |
| Gemini Enterprise(Discovery Engine) 미사용 | 설치 진행, 해당 화면만 비어 있음 |
| Antigravity 미사용 | 설치 진행, 해당 화면만 비어 있음 |

---

## 8. 오프라인/사내망 설치

`curl | bash` 가 금지되어 있거나 설치 PC 에서 `github.com` 에 접속할 수 없는 환경은 **릴리스 압축 파일 + 체크섬**으로 설치합니다.

1. 인터넷이 되는 PC 에서 릴리스를 받아 묶음을 만듭니다(추적되는 파일만 담기며 `.git`·`deploy.*.env` 는 들어가지 않음).

   ```bash
   git clone --branch <릴리스 태그> --depth 1 https://github.com/ldu1225/ai-control-plane.git
   cd ai-control-plane && scripts/release_bundle.sh
   # dist/ai-control-plane-<버전>.tar.gz, dist/ai-control-plane-<버전>.tar.gz.sha256
   ```

2. 두 파일을 사내 반입 절차로 옮긴 뒤 설치 PC 에서 검증하고 풉니다.

   ```bash
   sha256sum -c ai-control-plane-<버전>.tar.gz.sha256     # macOS: shasum -a 256 -c ...
   tar -xzf ai-control-plane-<버전>.tar.gz && cd ai-control-plane-<버전>
   ```

3. 압축을 푼 폴더의 스크립트를 직접 실행합니다(이 경로에서는 `git` 도 내려받기도 필요 없음).

   ```bash
   scripts/install.sh --preflight-only --project PROJECT_ID --caps-api-url https://CAPS_API_URL
   scripts/install.sh --project PROJECT_ID --caps-api-url https://CAPS_API_URL --caps-api-project CAPS_PROJECT_ID
   ```

설치 자체가 접속해야 하는 곳은 다음과 같습니다. 프록시가 필요하면 `gcloud config set proxy/...` 와 `HTTPS_PROXY` 를 설정합니다
(스크립트의 권한 테스트 호출은 python3 표준 라이브러리를 쓰며 `HTTPS_PROXY` 환경 변수를 따릅니다).

| 대상 | 누가 | 필요한 경우 |
|---|---|---|
| `*.googleapis.com` (HTTPS 443) | 설치 PC (`gcloud`, `bq`, python3) | 항상 |
| Caps API URL (`https://...run.app`) | 설치 PC (`curl`) | 항상 (상태 확인) |
| `github.com` | 설치 PC | `curl ... install.sh` 로 내려받을 때만. 압축 파일 설치에는 불필요 |
| `github.com` | Cloud Build | 공개 저장소 체크아웃에서 Git 소스로 빌드할 때만. 압축 파일 설치는 소스를 설정 버킷에 올려 빌드 |
| Docker Hub (`python:3.12-slim`), PyPI | Cloud Build 또는 로컬 Docker | 이미지를 빌드할 때. 인터넷 송신이 없는 private pool 에서는 빌드가 실패하므로 `--image` 로 미리 빌드한 이미지를 지정 |
| `github.com` (Caps API 소스) | 설치 PC 또는 Cloud Build | 같은 프로젝트의 Caps API 가 1.5.1 미만일 때만 자동 업그레이드가 시도됩니다. 끄려면 설정 파일에 `AUTO_UPGRADE_CAPS_API=false` |

---

## 9. 업그레이드와 재실행

| 상황 | 동작 |
|---|---|
| 부분 실패 후 재실행 | 같은 명령을 다시 실행. 이미 만든 리소스는 재사용(멱등). 리포트 6장에 어느 단계까지 만들었는지 표시 |
| 다른 리전에 기존 배포가 있음 | **중단**: 다른 리전·설정 버킷·세션 시크릿으로 바뀌는 실행은 `--allow-config-change` 없이는 진행하지 않음. 인자를 빼면 실행 중인 대시보드 값을 상속 |
| 서비스에 직접 추가한 환경 변수·시크릿 | 업데이트 시 유지 |
| 손으로 바꾼 IAM 바인딩 | 설치가 필요로 하는 바인딩이 없으면 다시 추가. 그 밖의 바인딩은 건드리지 않음 |
| 다운그레이드(이전 릴리스 재설치) | **점검하지 않음(미지원).** 스크립트는 설치하려는 릴리스와 실행 중인 대시보드의 버전을 비교하지 않습니다. 이전 릴리스로 되돌리면 새 릴리스가 저장한 설정을 이전 코드가 읽게 됩니다 |
| 두 관리자가 동시에 실행 | **미지원(잠금 없음).** 같은 프로젝트에 동시에 실행하면 IAM 정책 갱신 충돌(etag) 재시도와 Cloud Run 리비전 경합이 생길 수 있습니다. 한 번에 한 명만 실행하세요 |

---

## 10. 삭제 (`scripts/teardown.sh`)

| 지우는 것 | 지우지 않는 것 (안내만 출력) |
|---|---|
| Cloud Scheduler 작업, Cloud Run 서비스(대시보드·로그인 브리지), 텔레메트리 라우팅 싱크, 서비스 계정의 프로젝트 IAM 바인딩(허브·연결 프로젝트), 데이터세트 접근 항목, 전용 서비스 계정, 시크릿, 이전 릴리스의 집행 리소스(있을 때) | BigQuery 감사 로그 데이터세트, Artifact Registry 저장소, Data Access 감사 로그 설정, 화면에서 만든 Agent Gateway 리소스, Caps API 와 그 키(폐기 명령 안내), 설치가 설치 계정에 부여한 역할, 연결 프로젝트의 감사 데이터세트·싱크 |
| `--delete-data`: 설정 버킷, 감사 로그 싱크, 대시보드가 만든 텔레메트리 데이터세트 | `--delete-roles` 없이는 커스텀 역할 |

- **조직 수준 바인딩:** 현재 릴리스는 조직 수준 바인딩을 만들지 않습니다. 이전 릴리스의 IAM Deny 집행을 쓰던 배포에서는
  조직 역할(`roles/iam.denyAdmin`, `roles/iam.denyReviewer`) 제거를 시도하고, 권한이 없으면 조직 관리자가 실행할 명령을 출력합니다.
- **비대화형 플래그:** `-y` / `--yes` 로 확인 입력을 생략합니다(Caps API 의 `teardown.sh` 와 같은 플래그). 터미널이 없는데
  `--yes` 가 없으면 아무것도 지우지 않고 이유를 출력하고 종료 코드 1로 끝납니다. `--dry-run` 은 지울 대상만 출력합니다.

---

## 11. 지원하지 않는 환경 / 사전 점검으로 알 수 없는 것

숨기지 않고 적습니다.

| 항목 | 상태 |
|---|---|
| CMEK 강제(`gcp.restrictNonCmekServices`) | **미지원.** 프로젝트 예외가 필요 |
| Cloud Run 외부 접속 금지(`run.allowedIngress` internal 전용) | **미지원.** 예외 또는 부하 분산기를 직접 구성해야 함(스크립트가 구성하지 않음) |
| 커스텀 조직 정책 | 사전 감지 불가. 설치 중 거부 시 분류·안내만 |
| 할당량 부족 | 사전 감지 불가. 설치 중 거부 시 분류·안내만 |
| 조직/폴더 집계 싱크 중복, Data Access 로그 제외 대상, 로그 버킷 리전 | 점검하지 않음 |
| 다운그레이드, 동시 실행 | 점검·방지하지 않음 |
| Windows 셸 | 미지원 |
| 인터넷 송신이 없는 빌드 환경 | 이미지 빌드 불가. `--image` 로 미리 빌드한 이미지 필요 |
| `teardown.sh` 의 출력 언어 | 진행 로그는 영어입니다(확인·취소·중단 안내만 한국어 병기) |

---

## 12. 실환경 검증

2026-12-18 임시 조직 프로젝트(검증 후 전부 삭제)에서 사전 점검과 실제 설치·재실행·삭제를 대조했습니다.

### 실환경에서 확인한 항목

| 시나리오 | 사전 점검 판정 | 실제 설치 결과 | 비고 |
|---|---|---|---|
| 기본 환경(DRS 활성) | 준비 완료 / DRS 자동 대응 | 성공(재실행 포함) | `allUsers` 바인딩 없음, `--no-invoker-iam-check` 적용 |
| `gcp.resourceLocations` (`in:asia-northeast3-locations`) | 허용 밖 리전(`us-central1`) 및 `US` 데이터세트 중단(exit 2) | `--skip-preflight-blockers` 강행 시 실패, `asia-northeast3` 설치 성공 | 허용 밖 위치로 대체 생성 없음 |
| `iam.disableServiceAccountCreation` | 계정 부재 시 중단(exit 2) | 강행 시 `FAILED_PRECONDITION` 실패; 방법 A 예외 YAML 적용 후 설치 성공 | 강제 중에는 프로젝트 소유자도 SA 생성 불가 확인(안내 문구 반영) |
| `gcp.restrictServiceUsage` (`run.googleapis.com` 금지) | 중단(exit 2) | 강행 시 Cloud Run 배포 실패 | 금지 목록 정책에는 `allowAll: true`(방법 A) 사용 필요 실증·반영 |
| `run.allowedIngress` (`internal` 전용) | 미지원 중단(exit 2) | 강행 시 7단계 Cloud Run 배포 `FAILED_PRECONDITION` 실패; 안내된 예외 YAML 적용 후 부분 실패 재실행 성공 | 멱등 재실행 확인 |
| `gcp.restrictNonCmekServices` (CMEK 강제) | 미지원 중단(exit 2) | 강행 시 2단계 버킷 생성 `HTTPError 412` 실패; 안내된 예외 YAML 적용 후 사전 점검 통과 | 5개 서비스(AR·BQ·Run·Secret·Storage) 정확 감지 |
| 결제 계정 미연결 | 사전 점검 중단(exit 2) | 설치 실행 시 결제 관리 권한이 있으면 활성 결제 계정 자동 연결 | 읽기 전용 사전 점검은 연결하지 않음 |
| 없는 리전(`asia-northeast33`) | Run API 활성 시 즉시 중단(exit 2); 새 프로젝트(API 미활성)는 `[확인 불가]` 후 API 활성화 직후 `confirm_region_after_enable` 가 중단 | 리전 리소스(버킷) 0개 생성 상태에서 중단 | 유사 리전(`asia-northeast3` 등) 제시 |
| 새 프로젝트 가상 터미널(PTY, 무입력) | 프롬프트 대기 0건, 읽기 전용 유지(`run`/`secretmanager` API 미활성 상태 유지) | 전체 설치 성공 | `CLOUDSDK_CORE_DISABLE_PROMPTS=1` 전역 적용으로 `gcloud run regions list`·`gcloud secrets describe` 행 제거 |
| 최소 권한 SA 사칭 + `--grant-org-roles` | `--grant-org-roles` 무시 경고(한국어 병기), 설치 성공 | 성공 | ACP 는 조직 역할 불필요 |
| `teardown.sh` 비대화형 가드 | `--dry-run` 성공, `--yes` 없이 비대화형 중단(exit 1), `--yes` 삭제 성공 | 일치 | |
| Caps API 자동 업그레이드 소스 고정 | 고정 태그·커밋(`CAPS_UPGRADE_TAG`/`CAPS_UPGRADE_COMMIT`) 단위 테스트 고정 | — | `refs/heads/main` 제거 |
| 빈 프로젝트 종단간 실환경 검증(2.8.1) | 다중 조직 DRS·외부 도메인 IAP `ServiceNotAllowed (application=995920231026)` 사전 감지 및 Redirect URI·콘솔 링크·`--oauth-client-json` 명령 사전 출력; ACM 조회 불가 시 런타임 참고 항목 유지 | 전체 설치 성공(`SERVICE_DISABLED` API 전파 자동 재시도, `telemetry_routed` 미생성 404 WARNING 0건, `/login` 계정 전환·초기 비밀번호·IAP 도움말 표시) | 빈 프로젝트 라이브 검증 피드백 반영 |
| Caps API 시간대 자동 정렬 및 1-클릭 동기화(2.8.2) | 다른 프로젝트 Caps API 시간대 불일치 시 `[주의]` 경고 및 정렬 명령 출력 | 같은 프로젝트 Caps API(`CAPS_API_PROJECT == PROJECT_ID`) 배포 시 `WORKSPACE_TIMEZONE` 서비스·enforcer 잡 자동 정렬(`maybe_align_hub_caps_timezone`) | 대시보드 관리자 접속 시 시간대 불일치 자동 모달 및 `POST /api/v1/system/caps-timezone` 1-클릭 동기화 제공 |

### 실환경 검증이 남은 항목

아래는 코드와 가짜 `gcloud` 단위 테스트로만 확인했고, 실제 제약 프로젝트에서의 확인이 남아 있습니다.

- 조직에 속하지 않은 프로젝트에서 유효 조직 정책 조회가 빈 정책으로 응답하는지(오류면 `[확인 불가]` 로 보고됨)
- 커스텀 조직 정책 위반 시 실제 오류 문구가 분류 규칙과 맞는지
- VPC Service Controls 강제·dry-run 경계(`spec`/`useExplicitDryRunSpec`) 및 경계 간 로그 싱크 작성자 통과(조직 수준 경계 생성이 필요해 범위 밖)
- 다른 조직의 연결 프로젝트에 도메인 제한 공유가 걸려 있을 때 바인딩 거부 문구
- EU 멀티 리전 데이터세트가 `in:europe-locations` 에 포함되는지(현재는 `[주의]` 로 보고)
- macOS bash 3.2 실기 검증(정적 테스트로 bash 4 전용 문법 부재만 확인)

---

## 13. 보안팀 사전 승인용 요약

| 질문 | 답 |
|---|---|
| 무엇을 만드나 | 허브 프로젝트에 Cloud Run 서비스 1~2개(대시보드, Google 로그인 브리지), 전용 서비스 계정 최대 3개, Cloud Storage 버킷 1개(설정), Secret Manager 시크릿(세션 키, 관리자 초기 비밀번호, Caps API 키, OAuth 클라이언트 시크릿), Artifact Registry 저장소 1개, BigQuery 데이터세트 1개 + Log Router 싱크 1개(감사 로그), Cloud Scheduler 작업 1개, 커스텀 역할(라이선스 조회 등) |
| 어디에 만드나 | 모두 `--region` 한 곳(BigQuery 는 `--dataset-location`, 기본은 같은 리전). 감사 로그 데이터세트는 지정하지 않은 위치에 만들지 않음. 시크릿은 리전 복제가 기본이며 자동 복제로 대체되는 경우는 [4장](#4-조직-정책별-대응)의 '멀티 리전·자동 복제' 행 참고 |
| 조직 수준 변경 | 없음 (조직 역할·조직 정책을 바꾸지 않음) |
| 프로젝트 IAM 변경 | 전용 서비스 계정에 [3.3](#33-대시보드가-실행-중-쓰는-서비스-계정)의 역할 부여, Data Access 감사 로그 구성 추가(`--no-data-access-logs` 로 끔), 설치 계정에 부족한 배포 역할 부여(계정에 IAM 관리 권한이 있을 때) |
| 서비스 계정 키 | 만들지 않음 |
| 공개 접근 | 버킷은 공개 액세스 차단 + 균일 버킷 수준 액세스. 대시보드는 자체 로그인(기본: Google 로그인 브리지) 뒤에 있음. 도메인 제한 공유가 있으면 `allUsers` 바인딩을 만들지 않음 |
| 비밀값 | Secret Manager 에만 저장. 명령줄·설정 파일·리포트에 남기지 않음(리포트는 `****` 처리) |
| 외부 송신 | 설치 PC → Google API, Caps API. 빌드 → Docker Hub·PyPI(및 Git 소스 빌드 시 GitHub). 런타임 → Google API, Caps API. Direct VPC 송신은 `--vpc-network`/`--vpc-subnet` 으로 지정 |
| 사전 점검이 바꾸는 것 | 없음 (`--preflight-only` 는 읽기 전용: 조직 정책·IAM 권한 테스트·프로젝트/결제 상태·리전 목록·Access Context Manager 조회, Caps API `GET /v1/health`) |
| 되돌리기 | `scripts/teardown.sh --project PROJECT_ID` ([10장](#10-삭제-scriptsteardownsh)) |
