# AI Control Plane — 원클릭 설치 (One-Click Setup)

이 가이드는 **AI Control Plane**을 Google Cloud 프로젝트에 자동으로 배포합니다.
API 활성화, 전용 서비스 계정과 IAM 역할, Cloud Storage 설정 저장소, Secret Manager 키(Caps API 키 포함), BigQuery 감사 로그 데이터셋 및 싱크, Data Access 감사 로그, Gemini Enterprise 사용 로그(프롬프트 로깅 포함), 유지관리 일정(Cloud Scheduler: 일일 공개 단가·환율 확인), Cloud Run 서비스까지 **한 번에 자동 구성**됩니다.
Antigravity 사용자별 사용량, 한도, 차단, 집행은 **Caps API**(`gcp-ai-usage-caps-api`)가 맡습니다. 그래서 Caps API를 먼저 설치하고, 그 주소를 이 설치에 넘깁니다.

---

## Step 1. 프로젝트 선택

<walkthrough-project-setup billing="true"></walkthrough-project-setup>

필요한 것:

- 선택한 프로젝트의 **소유자(roles/owner)** 권한, 또는 편집자 + 프로젝트 IAM 관리자 권한
- 결제 계정이 연결된 프로젝트 (설치 스크립트가 확인하고, 가능하면 자동으로 연결합니다)
- **먼저 설치한 Caps API**와 그 주소(`https://...run.app`). 아직 없다면 Caps API 저장소의 설치 명령으로 먼저 설치합니다(IAM Deny 차단에 필요한 조직 역할은 Caps API 설치가 부여하며, 조직 관리자 권한이 필요합니다):
  ```bash
  bash <(curl -fsSL https://github.com/ldu1225/gcp-ai-usage-caps-api/raw/main/scripts/install.sh) --project {{project-id}} --grant-org-roles
  ```
- API 키를 이 설치가 발급하게 하려면 Caps API가 설치된 프로젝트의 부트스트랩 키 시크릿(`gcp-ai-usage-caps-api-bootstrap-key`)을 읽을 수 있어야 합니다. AI Control Plane 자체는 조직 역할이 필요 없습니다.

---

## Step 2. 원클릭 설치 실행

아래 명령은 Step 1에서 고른 프로젝트에 배포합니다. `CAPS_API_URL`을 Caps API 주소로 바꿉니다. `--caps-api-project`는 Caps API가 설치된 프로젝트로, 설치가 그 프로젝트의 부트스트랩 키로 범위를 제한한 API 키를 발급해 Secret Manager(`ai-control-plane-caps-api-key`)에 저장합니다(화면에 출력하지 않음). 처음 실행할 때는 컨테이너 이미지를 빌드하므로 시간이 조금 걸립니다.

```bash
./scripts/install.sh --project {{project-id}} \
  --caps-api-url https://CAPS_API_URL --caps-api-project {{project-id}}
```

배포는 먼저 Caps API가 응답하는지(`GET /v1/health`)와 키로 정책을 읽을 수 있는지(`GET /v1/caps/policy`) 확인합니다. 같은 프로젝트에 설치된 Caps API라면 `WORKSPACE_TIMEZONE`(기본 `Asia/Seoul`)도 자동으로 맞춥니다. 다른 프로젝트의 Caps API와 시간대가 다르면 대시보드 관리자 로그인 시 열리는 시간대 동기화 창에서 1-클릭으로 맞출 수 있습니다.

> **팁 — 다른 방법으로 실행하기** (어느 방법이든 `--caps-api-url`과, 키를 발급하려면 `--caps-api-project`를 함께 줍니다)
> - **질문에 답하면서 설치** (프로젝트 번호, 함께 볼 프로젝트, 리전, 관리자, 뷰어를 차례로 묻습니다. Enter는 기본값):
>   ```bash
>   ./scripts/install.sh
>   ```
> - **여러 프로젝트를 하나의 대시보드로 통합 관제 (권장)**:
>   ```bash
>   ./scripts/install.sh --project hub-project-id --link-projects spoke-project-1,spoke-project-2
>   ```
> - **프로젝트마다 별도 대시보드 개별 배포**:
>   ```bash
>   ./scripts/install.sh --projects my-project-1,my-project-2
>   ```
> - **외부 조직 계정 또는 Cloud Run 관리형 IAP 차단(`ServiceNotAllowed`) 우회 (원클릭 OAuth 연결)**:
>   ```bash
>   ./scripts/install.sh --project {{project-id}} --caps-api-url https://CAPS_API_URL --caps-api-project {{project-id}} --oauth-client-json ./client_secret.json
>   ```
> - **무엇이 바뀌는지만 미리 보기** (아무것도 만들지 않음): 명령 끝에 `--dry-run`
> - **조회 전용 설치** (IAM 쓰기 권한 없이 대시보드만): `--read-only`
> - 전체 옵션: `./scripts/install.sh --help`, `./scripts/deploy.sh --help`

---

## Step 3. 접속 확인

배포가 끝나면 터미널 하단의 요약을 확인합니다.

- `Dashboard URL :` 줄의 `https://ai-control-plane-...run.app/login` 주소를 열어 Google 계정으로 로그인합니다. 브라우저에 여러 Google 계정이 로그인되어 있으면 Google 버튼 바로 아래의 **다른 Google 계정으로 로그인**을 선택하세요.
- Google 관리형 IAP(`application=995920231026`)에서 `ServiceNotAllowed`가 나오면 (1) 조직 계정 확인/전환, (2) Workspace 관리 콘솔의 **앱 > 추가 Google 서비스 > 개별 제어가 없는 추가 서비스 액세스** 활성화, 또는 (3) `--oauth-client-json <FILE>`로 재실행하거나 아래 `admin` 일회용 비밀번호로 로그인한 뒤 **설정 > 접근 제어**에서 Google OAuth 클라이언트를 연결합니다.
- Cloud Run에서는 기본 초기 비밀번호가 비활성화되어 있습니다. ID/비밀번호로 로그인할 때는 `Initial login :` 줄의 Secret Manager 조회 명령(`ai-control-plane-admin-password`)으로 기본 계정 `admin`의 무작위 일회용 초기 비밀번호를 확인해 로그인하세요. 로그인하면 바로 비밀번호 변경 화면이 나오고, 바꾸기 전에는 대시보드를 쓸 수 없습니다.
- Antigravity 사용량을 사용자별로 집계하려면 Google Cloud 콘솔 > Gemini Enterprise > 설정 > AI developer tools > Compliance > **Metadata logging**을 켜야 합니다 (기본값은 꺼짐). 요약에 경고가 나오면 이 설정을 확인하세요.

---

## 다시 실행하기 (업데이트)

같은 명령을 다시 실행하면 기존 배포를 그대로 업데이트합니다. 이번에 지정한 옵션은 `deploy.{{project-id}}.env` 파일에 저장되므로, 다음 실행에서 옵션을 생략해도 리전, 관리자, 접근 방식 같은 설정이 유지됩니다. 바꾸고 싶은 값만 옵션으로 다시 주면 됩니다.

---

## 삭제하기

대시보드가 만든 리소스를 지웁니다. Caps API와 그 안의 한도·차단은 지우지 않으므로 Caps API 집행은 계속됩니다.

```bash
./scripts/teardown.sh --project {{project-id}}
```

- 감사 로그가 담긴 BigQuery 데이터셋과 Artifact Registry 저장소는 남깁니다 (삭제 명령을 출력합니다).
- 설정 버킷과 로그 싱크까지 지우려면 `--delete-data`, 아무도 쓰지 않는 사용자 정의 역할까지 지우려면 `--delete-roles`를 붙입니다.
- 먼저 `--dry-run`으로 지울 목록을 확인할 수 있습니다.

<walkthrough-conclusion-trophy></walkthrough-conclusion-trophy>
