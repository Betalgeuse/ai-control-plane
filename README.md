<div align="center">

<img src="docs/assets/logo.svg" alt="" width="56" height="56" />

# AI Control Plane

Google Cloud의 생성형 AI 사용 현황, 비용, 보안, 접근 통제를 하나의 콘솔에서 관리하는 거버넌스 대시보드

Gemini Enterprise · Gemini Platform · Gemini Notebook · Antigravity · Model Armor · FinOps

[![CI Tests](https://github.com/ldu1225/ai-control-plane/actions/workflows/tests.yml/badge.svg)](https://github.com/ldu1225/ai-control-plane/actions/workflows/tests.yml)
[![Release](https://img.shields.io/badge/release-v2.11.2-18181B?style=flat-square)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-Apache%202.0-18181B?style=flat-square)](LICENSE)
[![Cloud Run](https://img.shields.io/badge/Google%20Cloud-Cloud%20Run-18181B?style=flat-square&logo=googlecloud&logoColor=white)](#3-빠른-시작-명령-한-번으로-배포)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-18181B?style=flat-square&logo=python&logoColor=white)](#2-아키텍처)

**한국어** &nbsp;|&nbsp; [English](README.en.md)

[설치](#설치) &nbsp;·&nbsp; [주요 기능](#주요-기능) &nbsp;·&nbsp; [화면](#화면) &nbsp;·&nbsp; [아키텍처](#2-아키텍처) &nbsp;·&nbsp; [전체 목차](#목차)

</div>

<br/>

<p align="center">
  <img src="docs/assets/screens/01-overview.png" alt="AI Control Plane 개요 화면" width="100%" />
</p>

## 개요

AI Control Plane은 고객의 Google Cloud 프로젝트 안에 Cloud Run 서비스로 배포되어, 이미 수집되고 있는 감사 로그, 결제 내보내기, Cloud Monitoring, Discovery Engine API 데이터를 그 자리에서 읽습니다. 데이터를 외부로 복사하지 않으며, 여러 프로젝트를 하나의 화면에서 통합하거나 프로젝트별로 나누어 볼 수 있습니다.

| 영역 | 제공 기능 |
|---|---|
| 가시성 | Gemini Enterprise, Gemini Notebook, Gemini Platform, Antigravity 사용량과 모델별 토큰·호출량, 멀티 프로젝트 현황 |
| 보안 | Model Armor 프롬프트 인젝션·민감 정보 차단(사람 입력과 자동 실행 구분), Agent Gateway 인가 정책, 휴면 에이전트 폐기 권고 |
| 거버넌스 | Gemini Enterprise 앱별 기능·모델 일괄 제어, Caps API로 집행하는 Antigravity 사용자별 비용·토큰 한도·차단 관리 |
| 비용 | 결제 내보내기 기반 청구액, 미연결 시 공식 단가 기반 역산 추정, 사람·프로젝트·조직별 비용 정산, 비용 급증 원인 분석 |
| 분석 | 자연어 질문을 검증된 읽기 전용 BigQuery SQL로 변환해 표·차트·요약으로 답하는 AI 애널리스트 |

> [!IMPORTANT]
> 샘플 데이터나 데모 모드가 없습니다. 화면의 모든 값은 연결된 Google Cloud 프로젝트에서 읽은 실측값입니다. 읽을 수 없는 값은 임의로 채우지 않고 `—`와 원인으로 표시하며, 결제 내보내기가 없을 때의 비용은 실측 토큰 × 공식 공개 단가로 계산한 추정치임을 화면에 명시합니다.

> [!NOTE]
> Google Cloud 고객 환경에서 운영하도록 만든 관리 솔루션이며, Google이 공식 지원하는 제품이 아닙니다.

---

## 설치

AI Control Plane은 사용자별 사용량, 한도, 차단, 집행을 **Caps API**([`gcp-ai-usage-caps-api`](https://github.com/ldu1225/gcp-ai-usage-caps-api))에 맡깁니다. 그래서 **Caps API를 먼저 따로 설치**하고, 그 주소를 넘겨 AI Control Plane을 설치합니다. Cloud Shell 또는 macOS/Linux 터미널에서 실행합니다.

> [!TIP]
> 처음이라면 Caps API 저장소의 [빠른 시작 가이드](https://github.com/ldu1225/gcp-ai-usage-caps-api/blob/main/docs/quickstart.md)를 먼저 보세요. 어떤 프로젝트를 허브로 둘지, 사전 준비(권한, 결제, Antigravity 메타데이터 로깅), Caps API 설치, 이 대시보드와 고객용 콘솔에 각각 전용 키로 연결하는 방법, 5분 동작 확인까지 순서대로 안내합니다.

```bash
# 1. Caps API 설치 (대표 프로젝트). IAM Deny 차단에 필요한 조직 역할은 조직 관리자 권한으로 부여합니다.
bash <(curl -fsSL https://github.com/ldu1225/gcp-ai-usage-caps-api/raw/main/scripts/install.sh) \
  --project YOUR_PROJECT_ID --grant-org-roles

# 2. AI Control Plane 설치 (--link-projects로 여러 프로젝트 통합)
bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh) \
  --project YOUR_PROJECT_ID \
  --caps-api-url https://CAPS_API_URL --caps-api-project YOUR_PROJECT_ID
```

AI Control Plane 설치 스크립트는 API 활성화, 결제 연결 확인, 전용 서비스 계정과 최소 권한 IAM, 설정 버킷, BigQuery 감사 로그 싱크, Data Access 로그, Gemini Enterprise 프롬프트 로깅, Caps API 키 발급과 Secret Manager 저장, 컨테이너 빌드, Cloud Run 배포, 유지관리 Cloud Scheduler 구성을 순서대로 처리합니다. 배포 전에 Caps API가 응답하는지(`GET /v1/health`)와 키로 정책을 읽을 수 있는지(`GET /v1/caps/policy`)를 먼저 확인합니다.

[![Open in Cloud Shell](https://gstatic.com/cloudssh/images/open-btn.svg)](https://ssh.cloud.google.com/cloudshell/editor?cloudshell_git_repo=https://github.com/ldu1225/ai-control-plane.git&cloudshell_tutorial=TUTORIAL.md)

멀티 프로젝트 허브, 조회 전용 모드(`--read-only`), Caps API 연결(`--caps-api-url`, `--caps-api-project`), 조직 정책 대응 등 전체 옵션은 [3. 빠른 시작](#3-빠른-시작-명령-한-번으로-배포)을 참고하세요.

---

## 주요 기능

| 화면 | 설명 |
|---|---|
| 개요 | 활성 사용자, 프롬프트, 모델 토큰, 순 비용, Model Armor 차단, 등록 에이전트, Gemini Notebook, Antigravity 핵심 지표와 추이 |
| Gemini Enterprise | 사용량·라이선스 좌석, 모든 앱의 기능 스위치와 모델 선택 매트릭스(일괄 변경, 검토 후 적용), AI 개발자 도구와 Antigravity 허용 모델 |
| Gemini Notebook | Data Access 감사 로그 기반 노트북·사용자·프롬프트 활동 |
| Agent Gateway · Registry · 배포 | 게이트웨이 인벤토리와 인가 정책, 통합 에이전트 카탈로그, Agent Engine 런타임·리비전·평가·트레이스 |
| Model Armor | 판정 추이, 필터별 차단, 애플리케이션·사용자별 이벤트 |
| 모델 및 토큰 | 결제 SKU, Cloud Monitoring, Antigravity 로그에서 모델을 자동 발견하고 입력·출력·캐시 토큰과 비용을 추적 |
| 비용 및 FinOps · 정산 | 서비스·SKU별 비용, 크레딧, 공식 단가·환율 동기화, 급증 원인 분석, 사람·프로젝트·조직별 배부와 월 마감 |
| 사용자 및 액세스 · Antigravity 통제 | 사용자 360 뷰, Caps API로 집행하는 사용자별 기간 한도·차단·예외 규칙, 검토 대기열, 월간 리포트 |
| 텔레메트리 확장 · AI 애널리스트 | 기존 로그 자동 프로파일링과 비용 제어형 라우팅, 자연어 기반 BigQuery 분석 |

공통: 프로젝트 전환(전체·개별), 라이트·다크 테마, 한국어·영어, 명령 팔레트(Ctrl/Cmd+K), 기간 선택, 표 검색·정렬·CSV 내보내기, 데이터 소스 상태 확인.

---

## 데모 영상: 순수 REST API로 고객사 콘솔에 Gemini 거버넌스 붙이기

![Gemini 거버넌스 REST API 실환경 데모 영상 (8분 21초)](docs/assets/video/gov-demo-poster.jpg)

[`gcp-ai-usage-caps-console`](https://github.com/ldu1225/gcp-ai-usage-caps-console)(고객사 거버넌스 콘솔)가 Caps REST API(`v1.4.3`)만으로 허브·스포크 프로젝트의 **Google Gemini**와 **Anthropic Claude Opus 5.5** 사용량·비용을 프록시와 빌링 권한 없이 추적하고, 실제 호출을 IAM Deny로 HTTP 403 차단했다가 복구하는 과정을 실환경 그대로 촬영했습니다. 아키텍처, API 명세서 6개 영역(75경로 · 100오퍼레이션 · 빌링 권한 0 · 27/27 PASS), 콘솔 투어(사용량 원장 · 빌링 권한 불필요 정책 탭), 5개 실환경 케이스(즉시 차단 · 예산 초과 + G1~G7 · Anthropic `claude-opus-5-5` 금지 모델 실시간 403 차단 · Claude 조직 정책 영향도 미리보기 · `v1.4.3` 빌링 권한 0 프로젝트 월간 하드캡 `403 → 당월 해제 200`), 비용과 감사 로그 순서입니다. 모든 조직·프로젝트·계정 식별자는 전면 마스킹되어 있으며 한국어 내레이션과 자막이 들어 있습니다.

영상(MP4, 80 MB)은 저장소 용량 제한 때문에 엔게이지먼트 허브에서 제공합니다. 작성자 데모 환경 주소는 저장소에 싣지 않으니 담당자에게 링크를 요청하세요.

공개 소개 사이트(데모 환경, 링크는 담당자에게 요청): (홈 · AI Control Plane · Caps API · 영상 2편만 담은 외부 공유용 페이지입니다. 덱 · 데모 · 설계 문서 · 디스커버리는 내부 허브에만 있습니다.)

---

## 화면


<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/assets/screens/02-gemini-enterprise.png" alt="Gemini Enterprise 기능 및 모델 선택" width="100%" />
      <p><b>Gemini Enterprise 기능 관리</b><br/><sub>모든 앱의 모델 선택 상태를 한 화면에서 비교하고 일괄 변경</sub></p>
    </td>
    <td width="50%" valign="top">
      <img src="docs/assets/screens/03-agent-gateway.png" alt="Agent Gateway" width="100%" />
      <p><b>Agent Gateway</b><br/><sub>AI API 트래픽, 호출 주체, 인가 판정과 IAP 액세스 정책</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/assets/screens/04-model-armor.png" alt="Model Armor" width="100%" />
      <p><b>Model Armor</b><br/><sub>프롬프트 인젝션·민감 정보 차단 추이와 필터별 집계</sub></p>
    </td>
    <td width="50%" valign="top">
      <img src="docs/assets/screens/05-models-tokens.png" alt="모델 및 토큰" width="100%" />
      <p><b>모델 및 토큰</b><br/><sub>신규 모델 자동 발견, 모델별 토큰과 비용</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/assets/screens/06-finops-ai.png" alt="비용 및 FinOps" width="100%" />
      <p><b>비용 및 FinOps</b><br/><sub>일별 비용, 서비스별 비중, 크레딧과 급증 감지</sub></p>
    </td>
    <td width="50%" valign="top">
      <img src="docs/assets/screens/07-antigravity-caps.png" alt="Antigravity 통제" width="100%" />
      <p><b>Antigravity 통제</b><br/><sub>사용자별 모델 비용, 한도 사용률, 정산 기간과 집행 방식</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/assets/screens/08-telemetry-extensions.png" alt="텔레메트리 확장" width="100%" />
      <p><b>텔레메트리 확장</b><br/><sub>기존 로그 자동 발견과 비용 한도 기반 BigQuery 라우팅</sub></p>
    </td>
    <td width="50%" valign="top">
      <img src="docs/assets/screens/09-access-control.png" alt="설정 액세스 제어" width="100%" />
      <p><b>액세스 제어</b><br/><sub>계정·역할 관리와 Google 로그인 방식(IAP, OAuth 클라이언트)</sub></p>
    </td>
  </tr>
</table>

<details>
<summary><b>기능 소개 영상 (2분 52초, 이전 버전 UI)</b></summary>

<br/>

<a href="https://github.com/ldu1225/ai-control-plane/releases/download/v2.2.1/AI_Control_Plane_Feature_Tour.mp4">
  <img src="docs/assets/video-poster.png" alt="AI Control Plane 기능 소개 영상" width="720" />
</a>

[전체 영상 (1080p, 한국어 나레이션·자막)](https://github.com/ldu1225/ai-control-plane/releases/download/v2.2.1/AI_Control_Plane_Feature_Tour.mp4) &nbsp;·&nbsp;
[자막 파일 (.srt)](https://github.com/ldu1225/ai-control-plane/releases/download/v2.2.1/AI_Control_Plane_Feature_Tour.srt) &nbsp;·&nbsp;
[릴리스 노트 (v2.2.1)](https://github.com/ldu1225/ai-control-plane/releases/tag/v2.2.1)

| 시각 | 챕터 |
|---|---|
| `0:00` | 소개 |
| `0:17` | 로그인과 접근 제어 |
| `0:23` | 개요 |
| `0:36` | Gemini Enterprise |
| `0:46` | Gemini Notebook |
| `0:51` | Agent Gateway |
| `0:57` | Agent Registry |
| `1:03` | 에이전트 배포 |
| `1:08` | Model Armor |
| `1:19` | 모델 및 토큰 |
| `1:30` | 비용 및 FinOps |
| `1:39` | 사용자 및 액세스 |
| `1:46` | Antigravity 통제 |
| `2:04` | 텔레메트리 확장 |
| `2:13` | 위젯 |
| `2:17` | AI 애널리스트 |
| `2:28` | 설정 |
| `2:34` | 배포 |

</details>

---

## 목차

1. [무엇을 할 수 있나요](#1-무엇을-할-수-있나요)
2. [아키텍처](#2-아키텍처)
3. [빠른 시작: 명령 한 번으로 배포](#3-빠른-시작-명령-한-번으로-배포)
4. [deploy.env 설정 항목 전체](#4-deployenv-설정-항목-전체)
5. [로그인과 권한](#5-로그인과-권한)
6. [데이터 소스 연결](#6-데이터-소스-연결)
7. [화면별 기능과 계산 방법](#7-화면별-기능과-계산-방법)
8. [Antigravity 사용자별 한도와 정지](#8-antigravity-사용자별-한도와-정지)
9. [설정 구조 (config.yaml, 환경 변수, 화면 설정)](#9-설정-구조-configyaml-환경-변수-화면-설정)
10. [Terraform으로 배포 (선택)](#10-terraform으로-배포-선택)
11. [로컬에서 실행](#11-로컬에서-실행)
12. [보안 모델](#12-보안-모델)
13. [비용](#13-비용)
14. [운영과 문제 해결](#14-운영과-문제-해결)
15. [삭제](#15-삭제)
16. [개발자 가이드](#16-개발자-가이드)
17. [라이선스](#17-라이선스)

---

## 1. 무엇을 할 수 있나요

### 1.1 설계 원칙

| 원칙 | 의미 |
|---|---|
| 실측 텔레메트리만 표시 | 예시 값이나 데모 데이터를 넣지 않습니다. 읽지 못한 값은 `—`와 원인으로 표시하며, 결제 내보내기가 없는 경우에만 실측 토큰 × 공식 공개 단가로 역산한 비용임을 명시해 보여 줍니다. |
| 하드코딩 없음 | 모델 목록과 버전을 코드에 두지 않습니다. 결제 SKU, Cloud Monitoring, Antigravity 로그에서 자동으로 발견하므로 Gemini 4 Carbon, Gemini 4 Argon 등 새 모델이 나와도 배포 없이 추적됩니다. |
| 스키마 적응형 | BigQuery 테이블과 컬럼은 `INFORMATION_SCHEMA`로 확인한 뒤 존재하는 것만 조회합니다. 날짜 분할(sharded) 테이블과 파티션 테이블을 모두 지원합니다. |
| 모든 기능은 켜고 끔 | 모듈, 모델, 커넥터 단위로 켜고 끕니다. 꺼진 모듈은 데이터 소스를 조회하지 않습니다. |
| 통제 기능은 안전장치 우선 | Antigravity 한도 집행은 Caps API 한 곳에서만 일어나고(시뮬레이션, 안전 게이트, 감사 로그), 대시보드가 Caps API로 보낸 변경은 관리자와 Caps API 요청 ID로 감사 로그에 남습니다. |
| 최소 권한 | 조회 기능은 읽기 역할만 씁니다. IAM 쓰기 역할은 통제 기능을 켤 때만 부여하고, IAM Deny 역할은 받지 않습니다. 서비스 계정 키를 쓰지 않으며, Caps API는 범위를 제한한 API 키로 호출합니다. |

### 1.2 모듈

| 메뉴 | 모듈 ID | 제공 기능 | 데이터 소스 |
|---|---|---|---|
| 개요 | `overview` | 전체 KPI와 이전 기간 대비 증감, 비용 추이, 모델별 토큰, 보안 현황, 에이전트 수명 주기, 최근 거버넌스 조치 | 각 모듈 |
| Gemini Enterprise | `gemini_enterprise` | 활성 사용자, 프롬프트, 에이전트별 호출, 라이선스 좌석 할당과 휴면 좌석, 업로드 파일. **기능 관리**: 모든 프로젝트·위치의 앱별 기능 스위치 매트릭스, 앱 간 비교, 여러 앱 일괄 변경(검토 후 적용, 감사 로그) | BigQuery(Gemini Enterprise 로그), Discovery Engine API(`engines.list`·`engines.patch`) |
| Gemini Notebook | `notebooklm` | 활성 노트북, 사용자, 프롬프트 | BigQuery `cloudaudit_googleapis_com_data_access` |
| Agent Gateway | `agent_gateway` | 게이트웨이 인벤토리와 거버넌스 점검, 생성·수정·삭제, Identity-Aware Proxy 액세스 인가 설정 및 감사 전용↔적용 전환, 연결 워크로드(Agent Runtime·Gemini Enterprise), 게이트웨이 요청·인가 판정·MCP 트래픽, AI API 호출 감사 로그 | Network Services API, Network Security API, Cloud Logging, Cloud Monitoring, BigQuery 감사 로그 |
| Agent Registry | `agent_registry` | Agent Engine과 Gemini Enterprise 에이전트 통합 카탈로그, 휴면과 폐기 권고, 생성 이력 | Gemini Platform API, Discovery Engine API, 감사 로그 |
| 에이전트 배포 | `agent_deployments` | Agent Engine 런타임, 실행 ID(서비스 계정), 호출량, ID별 모델 사용량, 런타임 비용. 에이전트별 상세(텔레메트리, 모델 및 도구, 트레이스, 토폴로지, 리비전, 평가, 플레이그라운드) | Gemini Platform API, 감사 로그, 결제 내보내기, Cloud Monitoring, Cloud Trace |
| Model Armor | `model_armor` | 판정 추이, 필터 일치, 애플리케이션과 사용자별 차단, 이벤트 상세 | BigQuery `modelarmor_googleapis_com_sanitize_operations` |
| 모델 및 토큰 | `model_usage` | 모델 자동 탐지, 모델별 입력/출력/캐시 토큰, 호출 수, 오류율, 비용, 카탈로그 관리 | Cloud Monitoring, 결제 내보내기, Antigravity 로그, 공개 가격표 |
| 비용 및 FinOps | `finops` | 총 비용, 크레딧, 순 비용, 서비스·SKU별 청구액 또는 모델별 토큰 역산 비용, 자정(`00:00`, 설정 가능) 공식 단가·다중 통화 환율 동기화 및 변동 알림, 급증 감지와 AI 원인 분석 | 결제 내보내기 (미연결 시 실측 토큰 × 공식 공개 단가·환율 역산) |
| 비용 정산 | `chargeback` | 사람·프로젝트·조직(클릭으로 구성, 그룹 지정 지원, CSV 선택)별 Antigravity 사용 금액과 좌석 비용 배부(Regular quota billing 토글 기준), 미지정 목록, 월 마감(불변 스냅샷, 선택적 BigQuery 사본), 조직·프로젝트 월 예산, 프로젝트 하드 캡 | Caps API 정산 장부(`/v1/billing/users`, 월간 사용 리포트와 같은 장부)와 프로젝트 한도(`/v1/caps/projects`), Discovery Engine 라이선스 API, Resource Manager 프로젝트 라벨 |
| 사용자 및 액세스 | `users` | 사용자 360 뷰(서비스 전체 사용량), Antigravity 접근 상태, Antigravity 허용과 차단, 전체 AI 접근 차단과 복원(모두 Caps API로 실행) | 전체 소스, Caps API |
| Antigravity 통제 | `antigravity` | Caps API 콘솔: 사용자별 기간 한도(비용/토큰/요청) 또는 크레딧 한도, 자동 정지 또는 수동 검토, 예외 규칙, 검토 대기열, 정산 기간, 지금 집행 실행, 월간 사용 리포트, 감사 로그. 클라우드에서 에이전트가 실행한 작업 | Caps API, Cloud Logging 또는 BigQuery(에이전트 작업 감사 로그) |
| 텔레메트리 확장 | `telemetry` | 스키마·필드 통계 + Gemini 기반 동적 로그·테이블 분석 및 그룹 묶음 대시보드, 비용 제어형(샘플링·심각도·제외 필터·보존 기간·일일 GiB 한도 자동 일시 중지/재개) Log Router → BigQuery 자동 라우팅 | BigQuery, Cloud Logging, Cloud Monitoring, Gemini on Gemini Platform |
| AI 애널리스트 | `analyst` | 자연어 질문, 검증된 읽기 전용 SQL, 결과 표와 차트, 요약 | BigQuery, Gemini on Gemini Platform |

공통 기능: 멀티 프로젝트 통합/개별 전환 선택기, 라이트/다크 테마, 한국어/영어 전환, 비용 화면의 통화 전환(USD와 표시 통화), 명령 팔레트(Ctrl/Cmd+K), 기간 선택(프리셋과 직접 지정), 표 검색/정렬/CSV 내보내기, 데이터 소스 상태 패널.

크레딧은 결제 내보내기에 실제 크레딧 행이 있을 때만 표시합니다. Gemini Code Assist와 Duet AI SKU는 모든 집계에서 제외됩니다.

---

## 2. 아키텍처

### 2.1 구성

```mermaid
flowchart LR
  user["관리자 브라우저"] --> login["/login (Google 계정 로그인)"]
  login --> run["Cloud Run: AI Control Plane"]
  bridge["Cloud Run: 로그인 브리지 (IAP)"] -. "서명된 2분짜리 확인" .-> run
  login -. "Google 계정으로 로그인" .-> bridge
  run --> bq["BigQuery: 감사 로그 데이터셋, 결제 내보내기"]
  run --> logging["Cloud Logging API"]
  run --> monitoring["Cloud Monitoring API"]
  run --> de["Discovery Engine API"]
  run --> agentplatform["Gemini Platform API: Agent Engine, Gemini"]
  run --> rm["Resource Manager / IAM API"]
  run --> catalog["Cloud Billing Catalog API (공개 가격표)"]
  run --> gcs["Cloud Storage: 설정 저장소"]
  run --> sm["Secret Manager: 세션 서명 키, 관리자 초기 비밀번호, Caps API 키"]
  sink["Log Router 싱크: AI 로그"] --> bq
  sched["Cloud Scheduler: 유지관리 (기본 15분)"] -- "OIDC 토큰" --> run
  run -- "REST, 범위 제한 API 키" --> caps["Caps API (gcp-ai-usage-caps-api)"]
  caps --> capsenf["Caps API: 집행 작업, 스케줄러, Pub/Sub 사용 이벤트"]
  capsenf -- "Deny Admin (Caps API 집행 작업만)" --> deny["IAM 거부 정책"]
```

- **단일 컨테이너**: Python 표준 라이브러리 HTTP 서버가 정적 SPA(`src/web`)와 REST API(`/api/v1`)를 함께 제공합니다. 웹 프레임워크와 프런트엔드 빌드 단계가 없어 감사와 수정이 쉽습니다. 런타임 의존성은 6개입니다(`requirements.txt`).
- **프런트엔드**: 의존성 없는 ES Module SPA입니다. `innerHTML`을 쓰지 않고 텍스트 노드로만 렌더링합니다.
- **데이터 접근**: BigQuery는 매개변수화된 쿼리만 사용하고 쿼리마다 `maximum_bytes_billed`로 비용 상한을 둡니다. REST API는 Application Default Credentials(런타임 서비스 계정)와 quota project 헤더로 호출합니다.
- **Caps API (BFF)**: 사용자별 사용량, 한도, 차단, 검토·예외 규칙, 집행, 모델 사용량, 가격표는 항상 Caps API에서 읽고 씁니다. AI Control Plane은 공개 Caps API 위의 백엔드 포 프런트엔드(BFF)이며, 범위를 제한한 API 키(`usage:read`, `caps:read`, `caps:write`, `users:write`, `models:read`, `admin` 없음)로 호출합니다. 브라우저는 Caps API를 직접 호출하지 않습니다. 집행 엔진은 Caps API 하나입니다. IAM Deny Admin은 Caps API의 집행 작업만 갖고, Caps API의 스케줄러와 Pub/Sub 사용 이벤트 파이프라인이 집행합니다([8장](#8-antigravity-사용자별-한도와-정지)).
- **설정 저장소**: 화면에서 바꾼 설정, 예산, 조직 트리는 변경분만 Cloud Storage 버킷에 저장합니다. 여러 인스턴스가 30초 주기로 다시 읽어 일관성을 유지합니다. 사람별 위젯 배치는 같은 버킷의 `users/` 폴더에 사람마다 문서 하나로 저장하며, 파일 이름은 이메일이 아닌 해시입니다.
- **캐시**: 엔드포인트와 조회 조건 단위 TTL 캐시(기본 120초)를 쓰고, 설정이 바뀌면 즉시 무효화합니다. Caps API 읽기는 60초 동안 캐시하고, Caps API로 보낸 쓰기 뒤에는 비웁니다.
- **정기 작업**: Cloud Scheduler가 유지관리(`SERVICE_NAME-maintenance`, 기본 15분: 공식 단가·환율 일일 동기화, 텔레메트리 라우팅 예산 점검)를 OIDC 토큰으로 호출합니다. 한도 집행 스케줄러, 집행 작업, 실시간 Pub/Sub 경로는 AI Control Plane에 더 이상 없습니다.

### 2.2 저장소 구조

```text
.
|-- deploy.env.example          # 배포 설정 템플릿 (선택 — CLI 옵션만으로도 바로 배포 가능)
|-- TUTORIAL.md                 # Open in Cloud Shell 대화형 설치 튜토리얼
|-- CHANGELOG.md                # 릴리스별 변경 내역
|-- config.yaml                 # 기본 설정 (자리표시자만 포함)
|-- config.local.yaml.example   # 로컬 개발용 설정 템플릿 (복사해서 config.local.yaml로 사용, Git 제외)
|-- requirements.txt            # 버전 고정 의존성
|-- Dockerfile                  # 비루트 사용자로 실행되는 컨테이너 이미지
|-- .dockerignore, .gcloudignore
|-- scripts/
|   |-- install.sh              # 원클릭 / 명령 한 줄 자동 부트스트랩 설치기 (단일·멀티 프로젝트 허브·개별 배포)
|   |-- prepare.sh              # 배포 전 준비: 로그 수집 시작 (싱크, Data Access, Gemini Enterprise 로그)
|   |-- deploy.sh               # 명령 한 번 무중단 배포 (빈 프로젝트 기반 구성부터 헬스체크까지)
|   |-- teardown.sh             # 배포한 리소스 삭제
|   |-- test.sh                 # 오프라인 전체 검증, 선택형 라이브 검증 (16.1)
|   |-- acp_freeze_enforcement.sh # 업그레이드: 이전 릴리스의 집행 동결과 삭제 (14.3)
|   |-- migrate_acp_to_caps.py  # 업그레이드: 예외·정지·예산을 Caps API로 이관 (14.3)
|   |-- lib/common.sh           # install / prepare / deploy 공통 자동화 모듈
|   |-- prepublish_scan.py      # 배포 전 검사: 비밀 정보와 배포 식별자 (CI에서도 실행)
|   `-- git-hooks/pre-push      # 푸시마다 검사를 실행하는 선택형 훅
|-- terraform/                  # Terraform 배포 (IAP 방식, 선택)
|-- src/
|   |-- backend_server.py       # 진입점
|   |-- controlplane/           # 백엔드
|   |   |-- app.py              # 라우트 등록과 서버 기동
|   |   |-- config.py           # 기본값, 계층형 로딩, 설정 검증
|   |   |-- auth.py             # Google 로그인, 로그인 브리지, 세션
|   |   |-- security.py         # 인증 모드, IAP/OIDC 검증, 권한, 속도 제한, PII 마스킹
|   |   |-- identity.py         # 주체 식별 (Google 계정, Workforce ID, 서비스 계정)
|   |   |-- httpkit.py          # 응답 봉투, 보안 헤더, CSRF, 정적 파일
|   |   |-- schema.py           # 스키마 적응형 BigQuery 접근
|   |   |-- settings_store.py   # 설정 저장소 (gcs, file, memory)
|   |   |-- caps_client.py      # Caps API 클라이언트 (표준 라이브러리, TLS 1.2 이상, 리디렉션 거부, 캐시)
|   |   |-- gcp.py, ai.py, cache.py, timeutil.py
|   |   `-- services/           # 모듈별 서비스
|   |       |-- caps_governance.py # Antigravity 통제 화면과 모든 쓰기를 Caps API로 (D1·D3·D4 포함)
|   |       |-- caps_usage.py, caps_chargeback.py, caps_budgets.py   # Caps API 사용량, 정산 장부, 프로젝트 한도
|   |       |-- governance.py   # Antigravity 한도 정책 헬퍼 (정산 기간, 규칙 검증, 크레딧 장부)
|   |       |-- budgets.py      # 조직·프로젝트 월 예산
|   |       |-- chargeback.py, org_model.py   # 비용 정산, 조직 CSV 트리
|   |       |-- scope.py        # 워크스페이스 범위 (프로젝트, 폴더, 조직)
|   |       |-- agent_detail.py, agent_gateway.py, users.py, maintenance.py, pricing_sync.py
|   |       `-- ...             # 그 밖의 모듈 (gemini_enterprise, telemetry, analyst 등)
|   `-- web/                    # 프런트엔드 SPA (index.html, login.html, assets/)
|       `-- assets/fonts/       # Google Sans Flex 웹 글꼴과 OFL.txt (17장)
|-- eval/analyst/               # AI 애널리스트 골든 데이터셋과 평가 하네스 (16.1)
|-- tests/unit/                 # 단위 테스트 (1,000개 이상)
|-- tests/freshclock/           # 새 단조 시계(time.monotonic() 0 근처)로 단위 테스트를 다시 돌리는 CI 보조 모듈
`-- .github/workflows/tests.yml # 푸시마다 단위 테스트, 배포 전 검사, 데이터셋 검증 실행
```

---

## 3. 빠른 시작: 명령 한 번으로 배포

### 3.1 준비물

| 항목 | 내용 |
|---|---|
| Google Cloud 프로젝트 | 프로젝트 **ID**(소문자, 숫자, 하이픈. 표시 이름이 아님). 방금 생성한 빈(깡통) 프로젝트도 그대로 사용 가능합니다. 결제가 미연결 상태여도 열려 있는 결제 계정이 1개이거나 같은 폴더 내 다른 프로젝트에 결제가 연결되어 있으면 자동으로 연결합니다(`--billing-account ID` 직접 지정도 가능). |
| 권한 | 배포하는 계정에 프로젝트 `Owner`(또는 IAM 관리자 권한이 있으면 누락된 세부 배포 역할을 스크립트가 스스로 부여). AI Control Plane은 조직 역할이 필요 없습니다. |
| Caps API | **먼저 설치한** Caps API(`gcp-ai-usage-caps-api`)의 주소(`--caps-api-url`, `CAPS_API_BASE_URL`, https). API 키는 `--caps-api-project`(`CAPS_API_PROJECT`)를 주면 배포가 Caps API 부트스트랩 키로 발급해 Secret Manager 시크릿 `SERVICE_NAME-caps-api-key`에 저장합니다. 이때 배포 계정이 Caps API 프로젝트의 부트스트랩 키 시크릿(`gcp-ai-usage-caps-api-bootstrap-key`)을 읽을 수 있어야 합니다. IAM Deny 차단에 필요한 조직 역할(조직이 있어야 함)은 Caps API 설치가 맡습니다([8장](#8-antigravity-사용자별-한도와-정지)). |
| 실행 환경 | **Google Cloud Shell 권장** (`gcloud`, `bq`, `python3`, `git`, `docker` 모두 기본 내장). macOS / Linux 터미널에서도 동일하게 동작합니다. |

### 3.2 배포 (원클릭 / 명령 한 줄)

**방법 A — 설정 파일 없이 Cloud Shell에서 대화형 원클릭 설치 (Enter만 눌러 진행)**
```bash
bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh)
```

**방법 B — 단일 프로젝트 무인(Non-interactive) 명령 한 줄 배포**
```bash
bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh) --project my-project-id \
  --caps-api-url https://CAPS_API_URL --caps-api-project my-project-id
```

**방법 C — 여러 프로젝트를 하나의 대시보드에서 통합 관제 (멀티 프로젝트 허브, 권장)**
```bash
bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh) \
  --project hub-project-id --link-projects project-b,project-c \
  --caps-api-url https://CAPS_API_URL --caps-api-project hub-project-id
```
*(대표 프로젝트 `hub-project-id`에 대시보드 1개를 배포하고, 연동 프로젝트(`project-b,project-c`)에 읽기 전용 IAM 및 감사 로그 싱크를 자동 연결합니다. 화면 상단 프로젝트 선택기에서 **전체 프로젝트 합산** 또는 **개별 프로젝트**를 클릭 한 번으로 전환해 볼 수 있습니다. `--link-projects`가 없어도 런타임 서비스 계정이 읽을 수 있는 다른 프로젝트를 자동으로 찾습니다(모두 합쳐 최대 25개, 끄려면 `--no-auto-discover-projects`). 만약 프로젝트마다 별도의 독립된 Cloud Run 대시보드를 각각 배포하려면 `--projects project-a,project-b` 옵션을 사용하세요.)*

*(공통 참고: `--admins admin@example.org --viewers viewer@example.org`를 추가해 계정을 지정할 수 있으며, 처음 설치할 때 `--admins`를 생략하면 현재 로그인된 `gcloud` 계정이 관리자로 등록됩니다. 기존에 예전 `~/ai-control-plane` 폴더나 잘못된 `deploy.env`가 남아 있어도 위 명령 한 줄이 자동으로 최신 코드로 갱신하고, 기존 `deploy.env`는 `deploy.env.bak`으로 분리하며, 프로젝트별 설정 스냅샷(`deploy.<PROJECT_ID>.env`)은 그대로 둡니다.)*

**방법 D — 저장소 클론 후 직접 실행 (`deploy.env` 또는 CLI 옵션)**
```bash
git clone https://github.com/ldu1225/ai-control-plane.git
cd ai-control-plane

scripts/deploy.sh --project my-project-id --link-projects project-b,project-c \
  --caps-api-url https://CAPS_API_URL --caps-api-project my-project-id
# 또는 cp deploy.env.example deploy.env 편집 후 scripts/deploy.sh 실행
```

스크립트가 빈 프로젝트에서 자동으로 처리하는 8단계:

| 단계 | 내용 |
|---|---|
| 0. 사전 권한·결제 점검 | 기반 제어 API를 먼저 켜고, 호출자 IAM 권한 확인 및 자동 보강(Self-bootstrap), 결제 계정 연결 확인·자동 연결, 조직 정책·VPC Service Controls 사전 점검([14.4](#144-고객-프로젝트-사전-점검-조직-정책vpc-service-controls)), Caps API 점검(`GET /v1/health`, 키로 `GET /v1/caps/policy`)을 수행합니다. |
| 1. 필수 API & 서비스 에이전트 | Cloud Run, Cloud Build, Artifact Registry, BigQuery, Logging, Monitoring, Cloud Trace, Discovery Engine, Gemini Platform, Model Armor, Storage, Secret Manager, IAP, Cloud Scheduler 등 API와 Google 관리형 서비스 에이전트(`service-PROJECT_NUMBER@...`)를 즉시 생성합니다. |
| 2. 설정 버킷 | 공개 접근이 차단되고 버전 관리가 켜진 Cloud Storage 버킷을 생성합니다. |
| 3. 전용 서비스 계정 & IAM | 런타임 SA, 로그인 브리지 SA, **전용 Cloud Build 빌더 SA**(Compute Engine 기본 SA에 의존하지 않음)를 만들고 최소 권한(`CustomAiControlPlaneLicenseReader` 포함)을 부여합니다([6.6](#66-런타임-서비스-계정-권한)). 통제 기능(`ENABLE_GOVERNANCE_ACTIONS=true`, 기본)이면 Gemini Enterprise 기능 관리 커스텀 역할(`CustomAiControlPlaneGeFeatureManager`), Agent Gateway 관리 커스텀 역할(`CustomAiControlPlaneGatewayManager`)을 만듭니다. 커스텀 역할을 만들 수 없으면 원인과 꺼지는 기능을 알리고, 더 넓은 편집자 역할로 대체하지 않습니다. `roles/resourcemanager.projectIamAdmin`은 기본으로 부여하지 않습니다(`GRANT_PROJECT_IAM_ADMIN=true`일 때만 부여. 이전 설치에서 이미 받은 배포는 그대로 두고 제거 명령을 안내합니다). IAM Deny 역할, `roles/iam.roleAdmin`, 마커 역할은 만들거나 부여하지 않습니다. `--link-projects`로 지정한 연동 프로젝트에도 읽기 전용 스캔 권한과 기능 관리 역할(통제 기능 사용 시)을 자동 부여하며, BigQuery 결제 내보내기 테이블이 있으면 자동으로 탐지합니다. |
| 4. 컨테이너 이미지 | Artifact Registry 저장소를 만들고 전용 빌더 SA로 Cloud Build 이미지를 빌드합니다(리전 워커 제한 시 글로벌 Cloud Build -> Cloud Shell/로컬 Docker로 3단계 자동 전환). |
| 5. 시크릿 | 세션 서명 키, 기본 `admin` 계정의 무작위 초기 비밀번호, 화면에서 연결할 OAuth 클라이언트 보안 비밀 자리(`google`, `password` 방식), Caps API 키(`SERVICE_NAME-caps-api-key`: `CAPS_API_PROJECT`가 있으면 부트스트랩 키로 발급, 다시 실행하면 재사용, `ROTATE_CAPS_API_KEY=1`이면 새로 발급)를 리전 제한 조직 정책(`constraints/gcp.resourceLocations`)에 맞춰 Secret Manager에 만듭니다. |
| 6. 데이터 소스 일괄 활성화 | BigQuery 데이터셋(`ge_analytics`)과 파티션 Log Router 싱크 생성, **AI 서비스 Data Access 감사 로그 활성화**, 모든 Gemini Enterprise 앱의 **사용 로그 + 프롬프트·사용자 식별 로깅 활성화**, 연동 프로젝트 로그 싱크 온보딩(권한 보유 시), 조직명 및 Gemini Platform 엔드포인트 자동 탐지를 수행합니다. |
| 7. Cloud Run & 인증 자동 대응 | 로그인 브리지(IAP)와 대시보드를 배포하고, Caps API 주소(`CAPS_API_BASE_URL`)와 키(`CAPS_API_KEY`, 시크릿 마운트)를 대시보드에 설정합니다. 도메인 제한 공유(`iam.allowedPolicyMemberDomains`)나 비인증 호출 차단 조직 정책이 있어도 `--no-invoker-iam-check` -> `--allow-unauthenticated` -> **Direct Cloud Run IAP** 또는 내장 ID/비밀번호 로그인으로 자동 전환하여 실패 없이 배포합니다. |
| 8. 스케줄 & 헬스체크 | Cloud Scheduler에 유지관리 작업(`SERVICE_NAME-maintenance`, 기본 15분마다: 공식 단가·환율 일일 동기화(`00:00`, 설정 가능), 텔레메트리 BigQuery 라우팅 일일 예산 점검·다음 날 자동 재개)을 등록하고, 엔드포인트 응답(`HTTP 200/302/401`)을 확인한 뒤 접속 주소, 관리자 비밀번호 확인 명령, Antigravity 준비 상태를 출력합니다. IAP 방식에서는 대시보드를 호출하는 스케줄러를 만들지 않습니다. 이전 릴리스의 집행 리소스(집행 스케줄러·작업, `SERVICE_NAME-agy-usage` 토픽·구독·싱크)가 남아 있으면 지우지 않고 `scripts/acp_freeze_enforcement.sh --delete` 안내를 출력합니다([14.3](#143-업그레이드)). |

- **다시 실행해도 안전합니다(멱등성 보장).** 없는 것은 만들고 있는 것은 최신 설정으로 갱신합니다.
- `install.sh`는 배포할 때 설정을 프로젝트별 스냅샷 `deploy.<PROJECT_ID>.env`(Git 제외)에 저장합니다(리전, 관리자·뷰어, 연동 프로젝트 `SCAN_PROJECTS`, 지정한 옵션). 이후 `install.sh`를 다시 실행하거나 `scripts/deploy.sh --project PROJECT_ID`를 실행하면 옵션으로 새 값을 주지 않는 한 저장된 값을 씁니다. 새 값은 `install.sh`만 파일에 저장하고, 파일에 직접 추가한 줄은 그대로 둡니다([14.3](#143-업그레이드)).

### 3.3 첫 로그인

1. 출력된 주소의 `/login`으로 접속해 **Google 계정으로 로그인**을 누릅니다(Direct IAP로 자동 전환된 조직 환경에서는 주소 접속 즉시 Google IAP 로그인이 실행됩니다).
2. `--admins`(`ADMIN_EMAILS`)로 지정한 계정은 즉시 관리자로, `--viewers`(`ALLOWED_USERS`)로 지정한 계정은 즉시 뷰어로 접속됩니다.
3. 추가 사용자는 **설정 > 액세스 제어** 화면에서 이메일 또는 도메인을 바로 등록·승인할 수 있습니다.
4. 기본 관리자 계정 `admin`의 초기 비밀번호는 신규 최초 배포 때 설치 스크립트가 **무작위 일회용 값**(`acp-init-`으로 시작, 41자)으로 만들어 Secret Manager(`SERVICE_NAME-admin-password`)에만 저장합니다. 값은 터미널이나 설치 리포트에 출력되지 않으며, 설치 요약에 나오는 명령(`gcloud secrets versions access latest --secret=SERVICE_NAME-admin-password --project=PROJECT_ID`)으로 읽습니다. 이 값으로 처음 로그인하면 **강제 비밀번호 변경 화면**(`/login?change_password=1`)이 표시되고, 새 비밀번호(8자 이상)로 바꾸기 전에는 대시보드와 모든 API가 차단됩니다(`403 password_change_required`). 바꾸는 즉시 초기 비밀번호는 다시 받지 않고 시크릿의 해당 버전도 폐기됩니다. 알려진 기본 비밀번호(`admin`/`admin`)는 없습니다. 이미 시크릿에 값이 있는 배포를 다시 설치하면 그 값을 건드리지 않습니다. 다만 이전 버전 설치기가 넣은 `admin`이 한 번도 바뀌지 않은 채 남아 있으면 설치 중 경고와 교체 명령을 보여 줍니다. Google 로그인을 쓸 수 없는 조직(ID/비밀번호 로그인으로 자동 전환)에서도 이 계정으로 첫 로그인을 합니다.

### 3.4 배포 후 확인

1. 왼쪽 위 **워크스페이스 전환기**(제품 이름 아래 `전체 프로젝트 · N`)를 눌러 대표 프로젝트, 연동 프로젝트, 자동 탐지 프로젝트 중 하나로 좁히거나 **전체 프로젝트**로 통합 조회합니다. 한 프로젝트로 좁히면 각 화면 제목 옆에 프로젝트 칩이 표시되고, 칩을 누르면 전체 보기로 돌아갑니다.
2. 상단 바 오른쪽의 **데이터 소스** 아이콘(점 색상이 상태)을 눌러 연결 상태를 확인합니다. 빨간색 항목에 원인(권한, 테이블 없음 등)이 표시됩니다.
3. 결제 내보내기(Billing Export)가 아직 연결되지 않아도 토큰 기반 역산 비용이 즉시 표시되며, 추후 **설정 > 워크스페이스 및 데이터 소스**에서 결제 내보내기를 연결하면 자동으로 실제 청구액 모드로 전환됩니다.
4. 감사 로그 싱크를 새로 만들었다면 테이블은 해당 로그가 처음 발생할 때 생깁니다. 처음 몇 분에서 몇 시간 동안은 일부 지표가 비어 있을 수 있습니다.
5. 데이터 소스 패널(상태 페이지)의 **Caps API** 항목이 연결되어 있는지, 버전과 시간대를 확인합니다([8.6](#86-caps-api를-설정하지-않았거나-연결할-수-없을-때)).
6. Antigravity 사용자별 한도를 쓰려면 [8장](#8-antigravity-사용자별-한도와-정지)을 따릅니다.

### 3.5 배포 전에 로그부터 쌓기 (선택)

로그는 켠 시점부터 쌓입니다. 대시보드를 아직 배포하지 않고 로그 수집만 먼저 켜 두려면 Cloud Shell에서 아래 명령 한 줄만 실행합니다.

```bash
bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh) \
  --prepare-only --project PROJECT_ID
```

| 단계 | 내용 |
|---|---|
| 1. API 사용 설정 | Logging, BigQuery, Monitoring, Discovery Engine, Gemini Platform, Model Armor 등 필수 API 및 서비스 에이전트 생성 |
| 2. 로그 라우팅 | BigQuery 데이터셋(`ge_analytics`)과 Log Router 싱크(`ai-control-plane-ai-logs`)를 만듭니다([6.1](#61-감사-로그-싱크-bigquery)). Antigravity 로그도 포함되어 있어, Antigravity를 쓰기 시작하면 따로 할 일 없이 쌓입니다. |
| 3. Gemini Enterprise 사용·프롬프트 로그 | `global`, `us`, `eu`의 모든 Gemini Enterprise 앱에서 관측 가능성(사용 로그와 사용자·프롬프트 로깅)을 기본으로 켭니다([6.3](#63-gemini-enterprise-로그)). |
| 4. Data Access 감사 로그 | AI 서비스 5개(Gemini Platform, Discovery Engine(Gemini Enterprise·Gemini Notebook), Model Armor, Antigravity, Gemini Data Analytics)의 Data Access 감사 로그(`ADMIN_READ`, `DATA_READ`, `DATA_WRITE`)를 기본으로 켭니다([6.2](#62-data-access-감사-로그), 제외하려면 `--no-data-access-logs`). |
| 5. 확인 | 최근 30일 동안 Gemini Enterprise, Model Armor, Antigravity 로그가 들어왔는지 보여 줍니다. |

- 다시 실행해도 안전하고, `--dry-run`으로 바뀔 내용만 먼저 볼 수 있습니다. 여러 프로젝트를 한 번에 준비하려면 `--projects proj-a,proj-b`를 지정합니다.
- 이후 대시보드를 배포할 때 `install.sh` 또는 `scripts/deploy.sh`는 같은 이름의 데이터셋과 싱크를 찾아 그대로 재사용합니다.
- `--prepare-only`는 로그 수집 옵션(`--dataset`, `--dataset-location`, `--ge-locations`, `--service-name`, `--[no-]data-access-logs`, `--[no-]log-prompts`)만 쓰고 그 밖의 배포 옵션은 무시하며, 설정 스냅샷도 저장하지 않습니다.

### 3.6 설치 결과 리포트와 사전 점검 (`--preflight-only`)

설치 명령은 끝날 때마다(성공, 사전 점검 차단, 중간 오류 모두) 실행한 디렉터리에 **`install-report-YYYYMMDD-HHMM.md`** 를 남기고 터미널에 요약을 출력합니다. 스크립트가 스스로 처리할 수 있는 것(권한 자동 부여, 도메인 제한 공유·Binary Authorization 대응, 빌드 경로 전환, IAM 전파 재시도 등)은 자동으로 처리하고, 더 이상 할 수 없는 항목만 리포트로 넘깁니다.

| 리포트 항목 | 내용 |
|---|---|
| 상태 | [정상] 완료 / [주의] 완료(경고 n) / [차단] 중단(조치 필요 n) |
| 자동으로 처리한 것 | 스크립트가 직접 처리·우회한 항목 |
| 막힌 항목 | 항목별 원인, 영향, 담당자(설치자·프로젝트 소유자·조직 정책 관리자·보안(VPC-SC)·네트워크·결제 관리자), 실제 값이 채워진 gcloud 조치 명령, 확인 방법 |
| 요청 메일 초안 | 담당자별로 묶은, 복사해서 보낼 수 있는 한국어 문안 |
| 재실행 명령 | 원래 인자를 그대로 둔 명령(비밀값은 `****`) |
| 진행 범위 | 아무것도 만들지 않았는지, 어느 단계까지 만들었는지(이어서 재실행 / `scripts/teardown.sh`) |

설치일 전에 승인부터 받으려면 아무것도 만들지 않는 사전 점검만 실행합니다(종료 코드 0 준비 완료, 1 경고 또는 확인하지 못한 항목 있음, 2 차단). 조회 권한이 없어 판정하지 못한 항목은 통과로 처리하지 않고 **확인하지 못한 항목**으로 확인 명령과 함께 보고합니다.

> **제약 환경(조직 정책, VPC Service Controls, 최소 권한 설치자, 사내망·오프라인)에 설치한다면 먼저 [설치 전 환경 요구사항 및 제약 환경 가이드](docs/install-requirements.md)를 보세요.** 실행 환경 지원 매트릭스, 필요한 최소 권한 표, 조직 정책별 대응, 릴리스 압축 파일 + 체크섬 설치 절차, 보안팀 사전 승인용 요약, 지원하지 않는 환경이 정리되어 있습니다.

```bash
bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh) \
  --preflight-only --project PROJECT_ID --caps-api-url https://CAPS_API_URL --caps-api-project CAPS_PROJECT_ID
```

- 리포트의 재실행 명령은 `main` 이 아니라 설치에 쓴 릴리스로 고정해서 적습니다(`ACP_REF=vX.Y.Z bash <(curl ... /raw/vX.Y.Z/scripts/install.sh) ...`). 직접 실행할 때도 `ACP_REF=<릴리스 태그>` 로 릴리스를 고정할 수 있습니다.
- `--report-format json`(지원팀 전달용), `--lang en`(영어 리포트)을 함께 쓸 수 있습니다. `INSTALL_GUIDE_REPORT_DIR` 로 저장 위치를, `INSTALL_GUIDE=0` 으로 리포트를 끌 수 있습니다.
- 리포트에는 API 키·비밀번호를 남기지 않습니다. 프로젝트 ID와 설치 계정은 조치에 필요하므로 그대로 적힙니다.

---

## 4. deploy.env 설정 항목 전체

`deploy.env`는 bash가 읽는 `KEY="value"` 형식입니다. 공백이 있는 값은 따옴표로 감쌉니다. 이 파일은 `.gitignore`에 포함되어 Git에 올라가지 않습니다. 템플릿은 `deploy.env.example`입니다.

`scripts/deploy.sh`는 설정 파일을 하나만 읽습니다. `--config FILE`이 있으면 그 파일, `--project PROJECT_ID`가 있으면 `deploy.<PROJECT_ID>.env`(있을 때만), 둘 다 없으면 `deploy.env`입니다. CLI 옵션이 파일 값보다 우선하고, 지정하지 않은 항목은 아래 기본값을 씁니다. `install.sh`도 같은 옵션을 받아 `deploy.sh`에 넘기며, `--config`, `--skip-preflight-blockers`, `--dry-run`을 뺀 값은 `deploy.<PROJECT_ID>.env`에 저장해 다음 실행에도 씁니다([3.2](#32-배포-원클릭--명령-한-줄)).

### 4.1 필수 및 멀티 프로젝트

| 변수 | 기본값 / 예시 | 설명 |
|---|---|---|
| `PROJECT_ID` | 활성 `gcloud` 프로젝트 (예: `my-project-id`) | 대시보드를 배포할 대표 Google Cloud 프로젝트 ID(`--project`) |
| `SCAN_PROJECTS` | 비어 있음 (예: `project-b,project-c`) | 하나의 대시보드에 함께 묶어 통합 관제할 추가 프로젝트 ID 목록(`--link-projects`). `none`(대소문자 무관)은 빈 목록이라 `deploy.env`나 설정 스냅샷의 목록을 비웁니다(빈 값은 거절) |
| `SCAN_ALL_PROJECTS` | `true` | 런타임 서비스 계정이 볼 수 있는 다른 프로젝트를 자동 탐지해 프로젝트 선택기에 표시(대표·연동 프로젝트 포함 최대 25개, `--no-auto-discover-projects`면 `false`). 폴더·조직 단위 범위는 [7.12](#712-비용-정산-사람프로젝트조직) |
| `PREPARE_LINKED_PROJECTS` | `true` | 배포 시 `SCAN_PROJECTS` 대상 프로젝트에도 감사 로그 싱크, Data Access 로그, Gemini Enterprise 로그를 가능한 범위에서 자동 구성(`--no-prepare-linked-projects`면 `false`) |
| `REGION` | `asia-northeast3` | Cloud Run, Artifact Registry, 설정 버킷, Secret Manager, Cloud Scheduler 리전(`--region`) |
| `ADMIN_EMAILS` | 활성 `gcloud` 계정 | 관리자 이메일(쉼표 구분, `*@도메인` 형식 허용, `--admins`) |

### 4.2 서비스와 표시

| 변수 | 기본값 | 설명 |
|---|---|---|
| `SERVICE_NAME` | `ai-control-plane` | Cloud Run 서비스 이름(`--service-name`). 서비스 계정, 버킷, 시크릿, 싱크, 스케줄러 작업 이름에도 쓰입니다. |
| `ORGANIZATION_NAME` | `Your Organization`(GCP 조직/프로젝트 이름 자동 탐지) | 헤더와 로그인 화면에 표시할 조직명(`--org-name`) |
| `DEFAULT_LOCALE` | `ko` | 기본 언어 `ko` 또는 `en`. 사용자는 화면에서 바꿀 수 있습니다. |
| `WORKSPACE_TIMEZONE` | `Asia/Seoul` | 날짜 표시와 일별 집계 시간대. 같은 프로젝트의 Caps API(`CAPS_API_PROJECT == PROJECT_ID`)는 배포 시 이 값으로 `WORKSPACE_TIMEZONE`을 자동 정렬하며, 다른 프로젝트의 Caps API와 다르면 관리자 화면에 시간대 불일치 안내 모달(1-클릭 동기화)과 데이터 소스 상태 경고를 표시합니다([8.6](#86-caps-api를-설정하지-않았거나-연결할-수-없을-때)). |
| `PRODUCT_NAME` | 비어 있음 | 제품명 변경(화이트라벨). 비우면 `AI Control Plane` |
| `DISABLED_MODULES` | 비어 있음 | 배포할 때 숨길 모듈(쉼표 구분). 설정 > 모듈에서 다시 켤 수 있습니다. 모듈 ID: `overview`, `gemini_enterprise`, `notebooklm`, `model_usage`, `agent_gateway`, `agent_registry`, `agent_deployments`, `model_armor`, `users`, `antigravity`, `finops`, `chargeback`, `telemetry`, `analyst`, `forecast` |

### 4.3 로그인 방식

| 변수 | 기본값 | 설명 |
|---|---|---|
| `ACCESS_MODE` | `google` | `google`, `google_oauth`, `iap`, `password` 중 하나([5장](#5-로그인과-권한), `--access-mode`) |
| `ALLOWED_USERS` | 비어 있음 | Google 로그인 방식에서 미리 승인할 viewer(`--viewers`, `none`이면 목록을 비움). 예: `*@example.com,partner@example.org` |
| `IAP_MEMBERS` | 비어 있음(`iap` 방식이면 배포 계정) | `iap` 방식에서 접속을 허용할 주체. 예: `group:ai-governance@example.com,user:a@example.com` |
| `OAUTH_CLIENT_JSON` | 비어 있음 | 웹 애플리케이션 OAuth 클라이언트 JSON 경로(`--oauth-client-json FILE`, 커밋 금지). `--access-mode iap`를 명시하지 않으면 `ACCESS_MODE=google_oauth`로 자동 전환해 Cloud Run 관리형 IAP를 우회합니다. |
| `IAP_OAUTH_CLIENT_JSON` | 비어 있음 | 선택(`--iap-oauth-client-json FILE` 또는 `--access-mode iap --oauth-client-json FILE`). Cloud Run IAP에 맞춤 OAuth 클라이언트를 `gcloud iap settings set`으로 자동 연결합니다. |
| `BRIDGE_MEMBERS` | `allAuthenticatedUsers` | `google` 방식에서 로그인 브리지를 통과할 수 있는 주체. 도메인 제한 공유 조직 정책이 있으면 배포가 `allUsers`·`allAuthenticatedUsers`를 빼고 조직·관리자 도메인을 대신 허용합니다([5.4](#54-google-로그인이-iap-화면에서-막힐-때)). 예: `domain:example.com` |
| `PUBLIC_BASE_URL` | 비어 있음 | 사용자 지정 도메인. 예: `https://ai-governance.example.com`. 유지관리 스케줄러 토큰의 대상(audience)도 이 주소로 정해집니다. |
| `GUEST_ACCESS` | `false` | 데모 전용. `true`면 링크만 있으면 로그인 없이 읽기 전용 게스트로 볼 수 있습니다([5.3](#53-게스트-접속-데모-전용)). `google`, `google_oauth`, `password` 방식에서만 |
| `GUEST_REDACT_TERMS` | `.prepublish-terms` 내용 | 데모 전용. 게스트 화면에서 가릴 단어(프로젝트, 조직, 고객 이름 등, 쉼표 구분) |

### 4.4 데이터 소스

| 변수 | 기본값 | 설명 |
|---|---|---|
| `AUDIT_DATASET` | `ge_analytics` | 감사 로그가 들어오는 BigQuery 데이터셋(`--dataset`) |
| `CREATE_LOG_SINK` | `true` | 데이터셋과 Log Router 싱크를 만들고, 이미 있으면 최신 필터로 갱신. 직접 관리하는 다른 싱크를 쓰면 `false` |
| `DATASET_LOCATION` | 비어 있음(`REGION`) | 새로 만드는 데이터셋 위치(`--dataset-location`). 비우면 `REGION`을 따르고, 이미 있는 데이터셋은 옮기지 않습니다. 예전 설정 스냅샷에 그때 리전과 같은 값이 있으면 `--region`으로 다시 실행할 때 새 리전을 따르고, `US`처럼 다른 값이나 `--dataset-location`은 유지합니다. |
| `ENABLE_DATA_ACCESS_LOGS` | `true` | AI 서비스 5개(Gemini Platform, Discovery Engine, Model Armor, Antigravity, Gemini Data Analytics)의 Data Access 감사 로그 켜기([6.2](#62-data-access-감사-로그), `--no-data-access-logs`면 `false`) |
| `ENABLE_GE_OBSERVABILITY` | `true` | `DISCOVERY_ENGINE_LOCATIONS`의 모든 Gemini Enterprise 앱에서 사용 로그(관측 가능성) 켜기. Owner 또는 Gemini Enterprise 관리자 권한이 필요하며, 권한이 없으면 경고만 남깁니다. |
| `GE_PROMPT_LOGGING` | `true` | 사용자 이메일(`userIamPrincipal`), 프롬프트·응답 원문, 업로드 파일 이름이 `<elided>`로 가려지지 않도록 함께 기록합니다. `--no-log-prompts`로 끌 수 있습니다. |
| `BILLING_PROJECT_ID` | 비어 있음(자동 탐지) | 결제 내보내기가 있는 프로젝트. 비우면 `PROJECT_ID`에서 결제 내보내기 테이블을 찾습니다. |
| `BILLING_DATASET` | 비어 있음(자동 탐지) | 결제 내보내기 데이터셋. 예: `billing_detailed_usage` |
| `BILLING_TABLE` | 비어 있음(자동 탐지) | `gcp_billing_export_resource_v1_XXXXXX_XXXXXX_XXXXXX`(없으면 토큰 기반 역산 비용 자동 적용) |
| `BILLING_ACCOUNT_ID` | 비어 있음(프로젝트의 결제 연결에서 자동 탐지) | `XXXXXX-XXXXXX-XXXXXX`(`--billing-account`와 같음. 결제가 연결되지 않은 프로젝트에는 이 계정을 연결) |
| `DISCOVERY_ENGINE_LOCATIONS` | 비어 있음(자동 감지) | Gemini Enterprise 위치(쉼표 구분, 예: `global,us`, `--ge-locations`). 비워 두면 배포할 때 `global`, `us`, `eu` 중 Gemini Enterprise 앱이나 라이선스가 있는 위치를 찾아 쓰고, 하나도 없으면 `global`을 씁니다. |
| `AGENT_ENGINE_REGIONS` | 비어 있음(자동 감지) | Agent Engine 리전(쉼표 구분). 비우면 `REGION`과 `us-central1` 중 응답하는 리전을 씁니다. |

결제 값은 배포 후 **설정 > 워크스페이스 및 데이터 소스**에서 입력해도 됩니다.

### 4.5 거버넌스 및 스케줄

| 변수 | 기본값 | 설명 |
|---|---|---|
| `CAPS_API_BASE_URL` | 없음(필수) | 먼저 설치한 Caps API 주소(`--caps-api-url`, https). Cloud Run의 `CAPS_API_BASE_URL`로 설정됩니다. 없으면 한도 화면이 `503 caps_api_not_configured`로 답합니다([8.6](#86-caps-api를-설정하지-않았거나-연결할-수-없을-때)). |
| `CAPS_API_PROJECT` | 비어 있음 | Caps API가 설치된 프로젝트(`--caps-api-project`). 지정하면 배포가 그 프로젝트의 부트스트랩 키로 `POST /v1/admin/api-keys`를 호출해 범위를 제한한 키(`usage:read`, `caps:read`, `caps:write`, `users:write`, `models:read`)를 발급하고, 화면에 출력하지 않고 시크릿 `SERVICE_NAME-caps-api-key`에 바로 저장합니다. 시크릿이 이미 있으면 다시 발급하지 않고 재사용합니다. |
| `ROTATE_CAPS_API_KEY` | 비어 있음 | `1`이면 새 키를 발급해 시크릿의 새 버전으로 저장합니다. 이전 키는 Caps API에서 폐기합니다. |
| `ENABLE_GOVERNANCE_ACTIONS` | `true` | 통제 기능용 최소 권한 커스텀 역할 부여(`--read-only`면 `false`, `--no-read-only`면 `true`). Gemini Enterprise 기능 관리와 Agent Gateway 관리에 필요합니다. `roles/resourcemanager.projectIamAdmin`은 이 값과 별개입니다(`GRANT_PROJECT_IAM_ADMIN`). |
| `GRANT_PROJECT_IAM_ADMIN` | `auto` | `true`일 때만 런타임 서비스 계정에 `roles/resourcemanager.projectIamAdmin`을 부여합니다. 용도는 두 가지뿐입니다: 이전 릴리스가 남긴 마커 역할 정리, Antigravity > Caps API 온보딩의 '적용' 버튼(없으면 그 화면이 관리자가 실행할 gcloud 명령을 대신 보여 줍니다). `auto`/`false`는 새로 부여하지 않고, 이전 설치에서 받은 바인딩은 회수하지 않은 채 제거 명령을 안내합니다. `--read-only`이면 `true`여도 부여하지 않습니다. |
| `MAINTENANCE_SCHEDULE` | `*/15 * * * *` | 유지관리 작업(`SERVICE_NAME-maintenance`) 주기(cron, UTC). 실행마다 텔레메트리 BigQuery 라우팅의 일일 GiB 한도를 점검·재개하고, 하루 한 번 `PRICING_SYNC_TIME`에 공식 단가·다중 통화 환율을 동기화하며, 이전 릴리스가 남긴 마커 역할을 정리합니다. `--maintenance-schedule CRON`으로 바꾸고, `off`(또는 `--no-maintenance-schedule`)면 만들지 않으며 이전 배포의 작업도 지웁니다(예전 변수 `PRICING_SYNC_SCHEDULE="off"`도 같음). IAP 방식에서는 만들지 않고 인스턴스가 떠 있는 동안 내부에서 실행합니다. |
| `PRICING_SYNC_TIME` | 비어 있음(`00:00`) | 공식 단가·환율 일일 동기화 시각(`HH:MM`, `WORKSPACE_TIMEZONE` 기준). 설정 > 데이터 수집 및 비용에서도 바꿉니다. |
| `PRICING_CURRENCY` | 비어 있음(Antigravity 비용 한도 통화, 없으면 `USD`) | 토큰 기반 추정 비용의 표시 통화(ISO 4217 코드, 예: `KRW`) |

제거된 설정: `ENFORCEMENT_BACKEND`, `DENY_ATTACHMENT`, `ENFORCEMENT_JOB_REGION`, `GRANT_ORG_ROLES`, `ENFORCEMENT_SCHEDULE`, `REALTIME_ENFORCEMENT`. 대응하는 플래그(`--enforcement-backend`, `--deny-attachment`, `--enforcement-schedule`, `--no-enforcement-schedule`, `--realtime-enforcement`, `--no-realtime-enforcement`, `--enforcement-job-region`, `--grant-org-roles`)는 경고를 출력하고 무시합니다. 집행은 Caps API가 합니다.

### 4.6 기타

| 변수 | 기본값 | 설명 |
|---|---|---|
| `AI_DEFAULT_MODEL` | 비어 있음 | AI 애널리스트 기본 모델(비우면 `config.yaml` 값) |
| `AI_LOCATION` | 비어 있음(자동 감지) | Gemini Platform 모델 엔드포인트 위치. 비우면 `global`, 응답이 없으면 `REGION` |
| `TELEMETRY_AI_MODEL` | 비어 있음(`gemini-4-argon`) | 텔레메트리 소스를 설명하고 묶는 Gemini 모델 |
| `TELEMETRY_DATASET` | 비어 있음(`telemetry_routed`) | 텔레메트리 라우팅 BigQuery 데이터셋(위치는 `DATASET_LOCATION`) |
| `IMAGE` | 비어 있음 | 미리 빌드한 이미지(`--image`, 이번 실행에만 적용). 비우면 Cloud Build로 빌드(제한 시 로컬 Docker 자동 전환) |
| `BUILD_SOURCE` | `auto` | Cloud Build 소스 전달 방식: `git`(공개 Git 저장소의 현재 커밋을 Cloud Build가 직접 받음, Cloud Storage 업로드 없음 — VPC-SC가 Storage를 제한해도 통과), `upload`(설정 버킷에 업로드), `auto`(공개 저장소의 깨끗한 체크아웃은 `git`, 로컬 수정본·private pool은 `upload`) |
| `CLOUD_BUILD_WORKER_POOL` | 비어 있음(기본 풀) | 이미지 빌드에 쓸 Cloud Build private pool(`--worker-pool`, `projects/P/locations/R/workerPools/NAME` 또는 현재 리전의 풀 이름) |
| `MEMORY`, `CPU` | `1Gi`, `1` | Cloud Run 리소스 |
| `MIN_INSTANCES`, `MAX_INSTANCES` | `0`, `3` | 인스턴스 수. 0이면 요청이 없을 때 인스턴스가 내려가고, 정기 작업 호출 때만 잠깐 실행됩니다([13장](#13-비용)). |
| `AR_REPOSITORY` | `ai-control-plane` | Artifact Registry 저장소 이름 |
| `SERVICE_ACCOUNT_ID` | `SERVICE_NAME-sa`(서비스 이름 앞 27자) | 런타임 서비스 계정 ID |
| `SETTINGS_BUCKET` | `PROJECT_ID-SERVICE_NAME-settings` | 설정 버킷 이름(전역 고유, 63자 이하) |
| `SESSION_SECRET_NAME` | `SERVICE_NAME-session-secret` | 세션 서명 키 시크릿 이름 |
| `ADMIN_SECRET_NAME` | `SERVICE_NAME-admin-password` | 기본 `admin` 계정 초기 비밀번호 시크릿 이름 |
| `OAUTH_SECRET_NAME` | `SERVICE_NAME-oauth-client-secret` | `google_oauth` 방식 OAuth 클라이언트 보안 비밀 시크릿 이름 |
| `OAUTH_CONNECT_SECRET_NAME` | `SERVICE_NAME-oauth-connected-secret` | 화면에서 연결하는 OAuth 클라이언트 보안 비밀 시크릿 이름([5.4](#54-google-로그인이-iap-화면에서-막힐-때)) |
| `GOOGLE_OAUTH_CLIENT_ID`, `GOOGLE_OAUTH_REDIRECT_URI`, `GOOGLE_OAUTH_START_URL` | 비어 있음 | 고급. 이미 만든 OAuth 클라이언트를 쓸 때의 클라이언트 ID(보안 비밀은 `OAUTH_SECRET_NAME` 시크릿에 있어야 함)와 리디렉션 URI, 인가 시작 주소 재정의 |
| `VPC_NETWORK`, `VPC_SUBNET` | 비어 있음 | Cloud Run 이그레스를 보낼 VPC와 서브넷(`--vpc-network`, `--vpc-subnet`, [14.4](#144-고객-프로젝트-사전-점검-조직-정책vpc-service-controls)) |
| `PREFLIGHT_STRICT` | `true` | `false`면 조직 정책 사전 점검이 차단 항목을 찾아도 계속(`--skip-preflight-blockers`) |
| `ENABLE_LINKED_TELEMETRY_ROUTING` | `true` | 연동 프로젝트에 `roles/logging.configWriter`를 부여해 그 프로젝트의 로그도 화면에서 BigQuery로 라우팅 |

별칭도 받습니다: `ADMIN_EMAILS` = `INITIAL_ADMINS`, `ADMINS`, `ADMIN_EMAIL` / `ALLOWED_USERS` = `INITIAL_VIEWERS`, `VIEWERS`, `VIEWER_EMAILS` / `SCAN_PROJECTS` = `LINKED_PROJECTS`, `WORKSPACE_PROJECTS` / `SCAN_ALL_PROJECTS` = `AUTO_DISCOVER_PROJECTS`.

---

## 5. 로그인과 권한

### 5.1 로그인 방식 선택

| `ACCESS_MODE` | 동작 | 언제 쓰나요 |
|---|---|---|
| `google` (권장) | 대시보드 자체 로그인 화면(`/login`)에서 Google 계정으로 로그인합니다. OAuth 클라이언트를 만들 필요가 없습니다. IAP 뒤에 있는 작은 로그인 브리지 서비스가 Google 계정을 확인하고, 대시보드는 승인된 계정만 들여보냅니다. 조직 밖 계정(협력사, 다른 조직 계열사, Gmail)까지 Google로 받으려면 나중에 설정 > 접근 제어에서 OAuth 클라이언트를 연결합니다(재배포 없음, [5.4](#54-google-로그인이-iap-화면에서-막힐-때)). | 대부분의 경우 |
| `google_oauth` | 같은 로그인 화면을 직접 만든 OAuth 클라이언트로 운영합니다. | 브리지 서비스를 두고 싶지 않거나 OAuth 동의 화면을 직접 관리하려는 경우 |
| `iap` | Identity-Aware Proxy가 대시보드 앞에서 로그인을 처리합니다. 앱은 IAP 서명 헤더를 검증합니다. IAP가 Cloud Scheduler의 OIDC 호출을 막으므로 대시보드를 호출하는 유지관리 스케줄러는 만들지 않고, 유지관리는 인스턴스 안에서 실행합니다. | 이미 IAP와 그룹 기반 접근 관리를 쓰는 조직 |
| `password` | 대시보드 로그인 화면에서 ID/비밀번호로만 로그인합니다. 기본 `admin` 계정의 초기 비밀번호는 처음 배포할 때 무작위로 만들어 Secret Manager에 저장합니다([3.3](#33-첫-로그인)). 나중에 화면에서 OAuth 클라이언트를 연결하면 Google 로그인도 켜집니다. | Google 로그인이나 IAP를 쓸 수 없는 환경 |

그 밖의 `security.auth_mode` 값(`config.yaml` 또는 `AUTH_MODE` 환경 변수로만 설정, 화면에서는 바꿀 수 없음):

- `local`: 컴퓨터 한 대에서 개발할 때 씁니다([11](#11-로컬에서-실행)). 이 컴퓨터(루프백 주소)에서 직접 온 요청만 관리자로 받고, 다른 컴퓨터에서 온 요청과 프록시를 거친 요청(`X-Forwarded-For`, `Forwarded`, `X-Real-IP`)은 거부합니다. Cloud Run에서는 시작 단계에서 이 모드를 거부합니다. `auto`는 Cloud Run에서는 `iap`가 되고, 그 밖에서는 서버가 루프백 주소(`127.0.0.1`, `::1`, `localhost`)에서 대기할 때만 `local`이 되며, 다른 주소에 바인딩하면 시작을 멈추고 `google` 또는 `iap`를 고르라고 안내합니다.

기본 설정에는 익명 접속 모드가 없습니다. 승인된 Google 계정만 대시보드를 열 수 있습니다. 데모에서만 쓰는 예외로 게스트 접속을 켤 수 있습니다([5.3](#53-게스트-접속-데모-전용)).

```mermaid
sequenceDiagram
  participant B as 브라우저
  participant D as 대시보드
  participant R as 로그인 브리지 (IAP)
  B->>D: /login 에서 "Google 계정으로 로그인"
  D->>B: 브리지로 이동 (로그인 상태 값 포함)
  B->>R: Google 계정으로 로그인 (IAP)
  R->>B: 2분짜리 서명된 확인 값과 함께 대시보드로 복귀
  B->>D: 확인 값 전달
  D->>D: 서명, 만료, 로그인 상태 값 검증 후 승인 목록 확인
  D-->>B: 승인된 계정: 세션 쿠키 발급 / 미승인: 접근 요청 기록
```

`google_oauth` 방식 준비(한 번만):

1. Google Cloud 콘솔 > Google Auth Platform > 브랜딩: 앱 이름과 지원 이메일을 입력합니다.
2. 대상: 조직 계정만 쓰면 `내부`, 외부 Google 계정도 쓰면 `외부`(게시하거나 테스트 사용자 추가).
3. 클라이언트 > 클라이언트 만들기 > 웹 애플리케이션. 승인된 리디렉션 URI에 `https://대시보드주소/auth/google/callback`을 넣습니다.
4. 만든 직후 JSON을 내려받아 `./scripts/install.sh --project PROJECT_ID --caps-api-url ... --oauth-client-json ./client_secret.json`으로 실행하거나 `OAUTH_CLIENT_JSON`에 경로를 적습니다(보안 비밀은 이때만 보입니다). `--access-mode iap`를 지정하지 않으면 자동으로 `ACCESS_MODE=google_oauth`가 적용되며, 보안 비밀은 Secret Manager에만 저장되고 설정 파일·로그·리포트에는 남지 않습니다(`****` 마스킹).

### 5.2 역할

| 역할 | 할 수 있는 일 |
|---|---|
| admin | 모든 화면, 설정 변경, 사용자 승인, 한도 정책, 정지/복원, 예외 규칙, 커넥터 관리 |
| viewer | 모든 화면 조회. 이메일은 서버에서 마스킹되고(`ad***@example.com`), Model Armor 원문과 업로드 파일명은 제공되지 않습니다. AI 애널리스트는 관리자가 허용한 경우에만 쓸 수 있습니다(`analyst.allow_viewers`). 설정은 읽기 전용이며, 배포 식별자(설정 버킷, OAuth 클라이언트 ID, IAP audience, 결제 계정 ID)는 `***`로 표시되고, 프로젝트별 하드 캡(한도, 계획)과 사용자 조치 버튼은 보이지 않습니다. |
| guest (데모 전용) | `GUEST_ACCESS=true`일 때 세션 없이 들어온 방문자. viewer와 같은 화면을 보되, 더 많이 가려지고 아무것도 바꿀 수 없습니다([5.3](#53-게스트-접속-데모-전용)). |

- 관리자 = `ADMIN_EMAILS` + `config.yaml`의 `security.admins` + 화면에서 추가한 관리자.
- viewer = `ALLOWED_USERS` + `security.allowed_users` + 화면에서 승인한 사용자.
- 설정 파일이나 환경 변수로 지정한 계정은 화면에서 지울 수 없습니다(고정). 화면에서 추가한 계정은 화면에서 지울 수 있고, 지우면 그 계정의 기존 세션도 즉시 끊깁니다.
- 세션 기본 유효 시간은 12시간입니다(`SESSION_HOURS`, 1~168).

### 5.3 게스트 접속 (데모 전용)

데모처럼 누구나 링크로 바로 봐야 할 때만 켭니다. 고객 배포에서는 끕니다(기본값 `false`).

- 켜는 법: `deploy.env`에 `GUEST_ACCESS="true"`를 넣고 다시 배포합니다(`security.guest_access`, 화면에서는 바꿀 수 없음). `google`, `google_oauth`, `password` 방식에서만 동작합니다(`iap` 제외).
- 세션이 없는 방문자는 로그인 화면 대신 대시보드로 바로 들어오고, 로그인 화면에는 **게스트로 둘러보기**가 표시됩니다. 관리자는 지금처럼 `/login`에서 로그인합니다.
- 게스트는 읽기 전용입니다. 설정, 위젯 배치, 정책 같은 변경 요청은 모두 거부되고, 허용되는 POST는 비용 급증 AI 분석과 AI 애널리스트뿐입니다. AI 애널리스트는 관리자가 viewer에게 허용한 경우에만 쓸 수 있습니다(`analyst.allow_viewers`). AI 호출은 게스트별 한도와 함께 전체 게스트 공용 한도(분당 30회)를 둡니다.
- 게스트가 받는 모든 응답에는 viewer 마스킹에 더해 다음이 적용됩니다: 이메일 도메인 전체, 결제 계정 ID, 12자리 프로젝트 번호, 주민번호·전화번호·카드번호 형식, `GUEST_REDACT_TERMS`의 단어(대소문자 무시). 단어를 비워 두면 배포 스크립트가 `.prepublish-terms`의 단어를 씁니다.
- 실제 프로젝트 데이터(지표, 에이전트 이름, 비용)는 그대로 보이므로, 공개해도 되는 데모 프로젝트에서만 켭니다.

### 5.4 Google 로그인이 IAP 화면에서 막힐 때

`google` 방식의 Google 로그인은 로그인 브리지 앞의 IAP(Identity-Aware Proxy)를 먼저 통과해야 합니다. IAP가 막으면 대시보드가 아니라 Google의 "You don't have access" 화면이 나오고, 대시보드에는 접근 요청도 남지 않습니다. IAP가 계정을 통과시키는 조건은 두 가지입니다.

1. **IAP 허용 목록**: 브리지 서비스의 `roles/iap.httpsResourceAccessor`가 그 계정을 포함해야 합니다(`allAuthenticatedUsers`, `domain:회사도메인`, `user:이메일`, 그룹). 도메인 제한 공유(`iam.allowedPolicyMemberDomains`) 조직 정책이 있으면 IAM이 `allAuthenticatedUsers`와 허용되지 않은 고객(Workspace/Cloud Identity)의 계정을 거부합니다.
2. **OAuth 클라이언트 및 Workspace 추가 서비스 정책**: Cloud Run IAP는 기본으로 Google 관리형 OAuth 클라이언트(`application=995920231026&source=scrip`)를 씁니다. 이 클라이언트는 **이 프로젝트가 속한 조직의 계정만** 로그인시키므로 다른 조직의 계열사·협력사·개인 Gmail 계정은 IAP 허용 목록에 있어도 `ServiceNotAllowed` 화면에서 막힙니다. 같은 조직 계정이라도 Google Workspace 관리 콘솔의 **앱 > 추가 Google 서비스 > 개별 제어가 없는 추가 서비스 액세스(Access to additional services without individual control)** 가 꺼져 있으면 `ServiceNotAllowed` 오류가 발생합니다.

배포 스크립트가 하는 일:

- 사전 점검(`--preflight-only`)과 설치 단계 모두에서 배포자/관리자 도메인 불일치, `iam.managed.allowedPolicyMembers` 다중 조직 허용, 또는 DRS 환경에서 조직 도메인 미확인 상태를 감지하면 `[주의]` 경고와 함께 **정확한 리디렉션 URI(`https://<SERVICE>-<PROJECT_NUMBER>.<REGION>.run.app/auth/google/callback`), 콘솔 OAuth 클라이언트 생성 링크, 원클릭 `--oauth-client-json` 실행 명령**을 미리 출력합니다.
- 도메인 제한 공유가 없으면 브리지에 `allAuthenticatedUsers`를 허용합니다(관리형 OAuth이므로 실제로는 조직 계정만 통과).
- 도메인 제한 공유가 있으면 조직 기본 도메인, `ADMIN_EMAILS`·`ALLOWED_USERS`의 도메인, 프로젝트 IAM 구성원의 도메인, Gemini Enterprise 라이선스 사용자의 도메인을 `domain:`으로 허용합니다(공용 메일 도메인과 google.com 제외).
- `ADMIN_EMAILS`·`ALLOWED_USERS`는 `user:`로도 허용합니다.
- 거부된 항목을 숨기지 않습니다. 배포 마지막의 **Google 로그인(IAP) 점검**에 통과 가능한 도메인·계정, 거부된 항목과 이유, OAuth 클라이언트 종류가 나옵니다.
- 대시보드 서비스 계정에 `roles/iap.admin`을 **그 Cloud Run 서비스의 IAP 리소스에만** 줍니다(프로젝트 수준이 아님). 이후 화면에서 승인한 계정도 IAP에 자동으로 추가됩니다. 이전 설치에서 프로젝트 수준으로 받은 바인딩은 회수하지 않고 제거 명령을 안내합니다.

화면(설정 > 접근 제어 > **Google 로그인 (Identity-Aware Proxy)**):

- IAP가 지금 허용하는 도메인·계정과 OAuth 클라이언트 종류를 보여 줍니다(**다시 확인**).
- **Google 로그인 허용**에 회사 도메인(예: `cymbal.example.com`)이나 계정을 넣으면 IAP에 허용합니다. 도메인을 허용하면 그 도메인 사람은 Google로 로그인할 수 있고, 아직 승인되지 않은 사람은 접근 요청으로 들어옵니다.
- 계정을 승인하면 IAP에도 추가되고, 계정마다 결과가 표시됩니다: `Google 로그인 가능`, `IAP 미허용`, `조직 정책으로 차단`. **승인 계정 동기화**는 승인된 계정 전체를 다시 반영합니다.
- 반영까지 몇 분 걸릴 수 있습니다.
- 로그인 화면은 IAP 방식에서 Google 로그인 버튼 바로 아래에 **다른 Google 계정으로 로그인**(`/_gcp_iap/clear_login_cookie`) 링크를 표시하고, Google 관리형 IAP일 때 `ServiceNotAllowed (application=995920231026)` 해결 안내와 Cloud Run 초기 `admin` 비밀번호 조회 명령(`ai-control-plane-admin-password`)을 접이식 도움말로 제공합니다.

조직 밖 계정이 들어와야 하거나 Workspace 추가 서비스가 제한되어 `ServiceNotAllowed`가 발생할 때:

0. **Workspace 설정 허용** (같은 조직 계정만 쓸 때): Google Workspace 관리 콘솔 > **앱 > 추가 Google 서비스 > 개별 제어가 없는 추가 서비스 액세스**를 사용 설정합니다.
1. **원클릭 `--oauth-client-json` 배포** (설치·업데이트 시 1회): 콘솔에서 웹 애플리케이션 OAuth 클라이언트 JSON을 내려받아 `--oauth-client-json <FILE>`로 실행하면 리디렉션 URI를 검증하고 자동으로 `ACCESS_MODE=google_oauth`로 전환해 Cloud Run 관리형 IAP를 우회합니다(`--access-mode iap --oauth-client-json <FILE>` 또는 `--iap-oauth-client-json <FILE>`은 Cloud Run IAP 자체에 맞춤 OAuth를 연결합니다).
2. **화면에서 Google OAuth 클라이언트 연결** (재배포 없음): `admin` 계정(Secret Manager `ai-control-plane-admin-password` 일회용 비밀번호)으로 로그인한 뒤 이 프로젝트의 OAuth 클라이언트를 대시보드에 연결합니다. 그 뒤로 Google 로그인은 IAP를 거치지 않고 이 클라이언트로 처리되므로, 승인 목록(계정 또는 `*@도메인`)에 있는 Google 계정이면 어느 조직이든(협력사, 다른 조직 계열사, Gmail, google.com) 로그인할 수 있습니다. Google은 이런 클라이언트를 만드는 API를 제공하지 않아 만드는 단계만 콘솔에서 합니다.
   1. Google Cloud 콘솔 > Google 인증 플랫폼 > **브랜딩**: 앱 이름(예: 대시보드 이름)과 지원 이메일을 넣고 저장합니다.
   2. **대상**: `외부`를 고르고 **앱 게시**를 눌러 상태를 `프로덕션 단계`로 만듭니다. `내부`는 조직 계정만, `테스트`는 등록한 테스트 사용자만 받습니다. 기본 로그인 범위(openid, email, profile)만 쓰므로 Google 인증 심사는 필요 없습니다.
   3. **클라이언트** > 클라이언트 만들기 > 웹 애플리케이션 > 승인된 리디렉션 URI에 `https://대시보드주소/auth/google/callback`(화면과 배포 마지막 안내에 정확한 주소가 나옵니다) > 만들기. 클라이언트 ID와 클라이언트 보안 비밀을 복사합니다(보안 비밀은 이때 한 번만 보입니다).
   4. 대시보드 설정 > 접근 제어 > **Google OAuth 클라이언트** > **OAuth 클라이언트 연결**에 두 값을 넣고 **연결**합니다. 저장하기 전에 Google에 ID와 보안 비밀이 맞는지, 리디렉션 URI가 등록됐는지 확인하고, 틀리면 무엇을 고칠지 알려 줍니다(그때는 아무것도 바뀌지 않습니다).
   - 모든 대시보드 인스턴스에 30초 안팎으로 반영됩니다. 사람 승인은 지금처럼 계정 목록에서 합니다.
   - 보안 비밀은 Secret Manager(`<서비스이름>-oauth-connected-secret`)에만 저장되고 화면, API, 로그, 설정 저장소에는 남지 않습니다. 대시보드 서비스 계정은 이 보안 비밀 하나의 버전만 추가, 읽기, 파기할 수 있습니다. 클라이언트를 교체하거나 연결을 해제하면 이전 버전은 파기됩니다.
   - **연결 해제**하면 IAP 브리지 로그인으로 돌아갑니다. 보안 비밀을 읽지 못하면(권한 제거 등) 자동으로 IAP 브리지 로그인으로 돌아가고 화면에 경고가 나옵니다.
   - `ACCESS_MODE`가 `google`, `password`인 배포에서 쓸 수 있습니다(`password`에서는 연결하면 Google 로그인이 켜집니다). 배포 스크립트가 보안 비밀 자리와 권한을 만듭니다. 이 기능이 없던 버전으로 배포한 환경은 `scripts/deploy.sh`를 한 번 다시 실행합니다.
3. **ID/비밀번호 계정** (바로 됨): 설정 > 접근 제어 > 계정 추가에서 ID와 비밀번호를 만들어 전달합니다. 도메인 제한 공유와 OAuth 클라이언트 제약을 받지 않습니다.
4. **배포 환경 변수(`deploy.env`)로 지정**: `ACCESS_MODE=google_oauth`와 `OAUTH_CLIENT_JSON`으로 배포합니다([5.1](#51-로그인-방식-선택)의 준비 단계). 이 경우 화면의 Google OAuth 클라이언트는 읽기 전용입니다. IAP에 맞춤 OAuth 클라이언트를 다는 방법(`--iap-oauth-client-json`)도 있지만, 도메인 제한 공유가 있으면 조직 밖 계정을 IAP 허용 목록에 넣을 수 없어 효과가 없습니다.

대시보드 자체가 IAP 뒤에 배포된 경우(도메인 제한 공유와 `run.managed.requireInvokerIam`이 함께 있을 때, 배포 마지막에 안내): IAP 허용 목록이 곧 접근 목록입니다. ID/비밀번호 로그인은 쓸 수 없으므로 사람을 화면이나 `gcloud iap web add-iam-policy-binding`으로 추가합니다.

---

## 6. 데이터 소스 연결

데이터 소스가 많을수록 볼 수 있는 화면이 늘어납니다. 연결하지 않은 소스의 지표는 `—`로 표시되고 원인이 안내됩니다.

### 6.1 감사 로그 싱크 (BigQuery)

`scripts/prepare.sh`와 `scripts/deploy.sh`(`CREATE_LOG_SINK=true`)가 자동으로 만들고, 이미 있으면 아래 필터로 갱신합니다. 직접 만들 때는 콘솔의 **로깅 > 로그 라우터 > 싱크 만들기**에서 대상으로 BigQuery 데이터셋을 고르고 **파티션을 나눈 테이블 사용**을 체크한 뒤, 포함 필터에 아래 내용을 그대로 넣습니다.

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

Cloud Logging은 `OR`을 `AND`보다 먼저 묶습니다. 감사 로그 조건을 바깥 괄호로 감싸지 않으면 Gemini Enterprise, Model Armor, Antigravity 로그도 감사 로그여야 한다는 조건이 되어 하나도 들어오지 않습니다. v2.1.0 이전의 `deploy.sh`가 만든 싱크에 이 문제가 있었으며, `CREATE_LOG_SINK=true`로 다시 실행하면 고쳐집니다.

명령으로 만들 때는 위 필터를 `ai-log-filter.txt`로 저장한 뒤 실행합니다.

```bash
bq --location=US mk --dataset PROJECT_ID:ge_analytics

gcloud logging sinks create ai-control-plane-ai-logs \
  bigquery.googleapis.com/projects/PROJECT_ID/datasets/ge_analytics \
  --use-partitioned-tables --project=PROJECT_ID --log-filter="$(cat ai-log-filter.txt)"

gcloud logging sinks describe ai-control-plane-ai-logs --project=PROJECT_ID --format='value(writerIdentity)'
```

출력된 writer identity(대개 프로젝트 공용 Logging 서비스 에이전트 `service-PROJECT_NUMBER@gcp-sa-logging.iam.gserviceaccount.com`)에 **이 데이터셋에만** BigQuery 데이터 편집자 권한을 줍니다. BigQuery 콘솔 > 데이터셋 > 공유 > 권한 > 주 구성원 추가에서 부여합니다. 콘솔에서 Owner 계정으로 싱크를 만들면 이 권한은 자동으로 설정됩니다. `scripts/prepare.sh`와 `scripts/deploy.sh`는 이 작업을 데이터셋 수준으로 자동 처리하며, 프로젝트 수준 권한은 바꾸지 않습니다.

싱크가 만드는 테이블과 쓰는 화면:

| 테이블 | 사용하는 화면 |
|---|---|
| `cloudaudit_googleapis_com_activity` | Agent Registry(생성 이력), Agent Gateway, 클라우드에서 에이전트가 실행한 작업(변경) |
| `cloudaudit_googleapis_com_data_access` | Agent Gateway, Gemini Notebook, 에이전트 배포, 사용자, 클라우드에서 에이전트가 실행한 작업(조회) |
| `discoveryengine_googleapis_com_gen_ai_user_message` | Gemini Enterprise(프롬프트, 업로드 파일 이름) |
| `discoveryengine_googleapis_com_gemini_enterprise_user_activity` | Gemini Enterprise(프롬프트, 에이전트 호출, 업로드), Model Armor 사용자 연결 |
| `modelarmor_googleapis_com_sanitize_operations` | Model Armor |
| `businessaicode_googleapis_com_inference_response` | Antigravity(없으면 Cloud Logging API로 직접 조회) |

테이블은 해당 로그가 처음 기록될 때 생깁니다. 없는 테이블은 그 지표만 비고 경고가 표시됩니다.

### 6.2 Data Access 감사 로그

Agent Gateway, Gemini Notebook, 에이전트 배포, ID별 모델 사용량은 Data Access 감사 로그를 씁니다. `scripts/prepare.sh --data-access-logs`를 실행하거나 `ENABLE_DATA_ACCESS_LOGS=true`로 다시 배포하거나, 콘솔의 **IAM 및 관리자 > 감사 로그**에서 아래 서비스의 `Admin Read`, `Data Read`, `Data Write`를 켭니다. 스크립트는 프로젝트가 받지 않는 서비스 이름을 건너뜁니다.

- Gemini Platform API (`aiplatform.googleapis.com`)
- Discovery Engine API (`discoveryengine.googleapis.com`, Gemini Enterprise와 Gemini Notebook)
- Model Armor API (`modelarmor.googleapis.com`)
- Antigravity (`businessaicode.googleapis.com`)
- Gemini Data Analytics API (`geminidataanalytics.googleapis.com`)

Data Access 로그는 양이 많을 수 있고 Cloud Logging 수집 비용이 생깁니다. 스크립트는 IAM 정책의 etag를 그대로 써서 갱신하므로 동시에 다른 변경이 있으면 덮어쓰지 않고 실패합니다.

### 6.3 Gemini Enterprise 로그

사용 현황은 Gemini Enterprise 앱마다 관측 가능성(사용 로그)을 켜야 기록됩니다. `scripts/prepare.sh`와 `scripts/deploy.sh`(`ENABLE_GE_OBSERVABILITY=true`, `GE_PROMPT_LOGGING=true`)가 모든 앱에서 아래 두 설정을 자동으로 켭니다. 콘솔에서 직접 켤 때는 **Gemini Enterprise > 앱 > 구성(Configurations) > 관측 가능성(Observability)**에서 두 항목을 모두 켭니다.

- **Enable instrumentation of OpenTelemetry traces and logs**: 기본 사용 로그(`observabilityEnabled`).
- **Enable logging of prompt inputs and response outputs**: 사용자 이메일(`userIamPrincipal`), 프롬프트·응답 원문, 업로드 파일 이름 기록(`sensitiveLoggingEnabled`). 이 항목을 켜지 않으면 사용자 식별자와 응답이 `<elided>`로 마스킹되어 기록됩니다.

라이선스 좌석은 위치(`global`, `us`, `eu`)별로 배분되므로, `DISCOVERY_ENGINE_LOCATIONS`의 위치마다 Discovery Engine API로 읽어 합산합니다. 비워 두면 `scripts/deploy.sh`가 앱이나 라이선스가 있는 위치를 모두 찾아 넣습니다.

집계 기준(실제 로그로 검증한 규칙):

- 같은 `insertId`와 시각을 가진 중복 전달 행은 한 건으로 셉니다.
- **프롬프트**: 메시지 로그가 있으면 메시지 로그를, 없으면 활동 로그의 어시스턴트 호출(`StreamAssist` 등) 중 사용자 입력이 있는 호출을 셉니다. 제품이 자동으로 하는 세션 요약(`session_to_summarize`), 컨텍스트 주입, 예약 실행은 프롬프트가 아닙니다.
- **에이전트 호출**: 특정 에이전트를 지정한 어시스턴트 호출(`agentsSpec`)이며 예약 실행을 포함합니다. 에이전트 페이지 조회와 수정은 호출이 아닙니다. 에이전트 이름은 로그의 이름, Discovery Engine 에이전트 목록 순서로 찾습니다.
- **업로드**: 활동 로그에는 업로드 한 건이 요청과 응답 두 줄로 남으므로 파일 ID가 있는 응답만 셉니다.

### 6.4 결제 내보내기

**결제 > 결제 내보내기**에서 **상세 사용량 비용(Detailed usage cost)** 내보내기를 BigQuery로 켭니다. 생성되는 `gcp_billing_export_resource_v1_...` 테이블 이름과 결제 계정 ID를 `deploy.env`(또는 화면 설정)에 넣습니다. 내보내기는 켠 시점부터 쌓이며, 데이터가 처음 들어오기까지 몇 시간이 걸릴 수 있습니다.

결제 내보내기를 쓰는 기능: 비용 및 FinOps, 모델별 비용, 에이전트 런타임 비용(resource 수준 내보내기 필요). Antigravity 사람별 비용은 Caps API의 정가 기준 추정(또는 Caps API에 설정한 계약 단가)이며 결제 내보내기를 쓰지 않습니다([8.5](#85-비용-기준)).

결제 내보내기가 구성되어 있으면 비용 및 FinOps, 모델별 비용, 에이전트 런타임 비용에 실제 청구 단가와 할인 내역이 반영됩니다. 결제 내보내기가 구성되지 않은 프로젝트에서는 Cloud Monitoring 및 추론 로그의 토큰 사용량에 Google Cloud 공식 공개 단가(Cloud Billing Catalog API + 공식 가격 문서 + 별칭/수동 단가)와 실시간 다중 통화 환율을 곱해 비용을 자동 역산하며, 매일 자정(`00:00`, 변경 가능) 공식 단가와 환율을 동기화하고 변동 시 알림을 표시합니다(수동 동기화 지원).

### 6.5 Antigravity 추론 로그

Antigravity 사용자별 토큰 사용량은 Antigravity for organizations가 프로젝트에 기록하는 `businessaicode.googleapis.com/inference_response` 로그에서 나옵니다. 이 로그는 **Caps API가 수집하고 집계합니다**(Caps API의 로그 싱크와 Pub/Sub 사용 이벤트 파이프라인). AI Control Plane은 사람별·모델별 사용량을 Caps API(`/v1/usage/*`)에서 읽고, 이 로그를 직접 집계하지 않습니다. 수집 범위와 계산 규칙은 Caps API 문서를 따릅니다.

**이 로그는 Gemini Enterprise > 설정 > AI developer tools > 규정 준수의 메타데이터 로깅(Metadata logging)을 켜야 기록됩니다. 기본값은 꺼짐입니다**([공식 문서](https://cloud.google.com/gemini/enterprise/docs/ai-developer-tools-track-token-usage)). 프롬프트·응답 로깅은 켤 필요가 없습니다. 배포 요약이 로그 유무를 점검해 알려 줍니다. 코딩 에이전트가 사용자 자격 증명으로 호출한 Google Cloud API 작업은 Antigravity 통제 화면의 **클라우드에서 에이전트가 실행한 작업**에 감사 로그 기준으로 표시됩니다(이 화면은 AI Control Plane이 직접 읽습니다).

**로그인 방식에 따라 남는 기록이 다릅니다** (ADC 행은 테스트 프로젝트에서 Antigravity CLI 1.5.12로 확인):

| 개발자 로그인 | 호출 경로 | `inference_response` (사람별 토큰) | Antigravity 권한 거부로 정지 |
|---|---|---|---|
| 구독(Subscriptions): **Use a Google Cloud project**(CLI) 또는 **Use Business Account**(앱) → 라이선스 선택 | `businessaicode.googleapis.com` | 기록됨(메타데이터 로깅 켬) | 됨 |
| ADC(`AGY_ADC_AUTH=true`) 또는 종량제 | Gemini Platform 직접 호출(`aiplatform.googleapis.com`, `PredictionService.StreamGenerateContent`) | 없음 | 안 됨 |

- **메타데이터 로깅은 위치(`global`, `us`, `eu`)마다 별도 설정입니다.** `us`나 `eu`에서 켰더라도 `global`이 꺼져 있으면, `locations/global`로 라우팅되는 호출(예: Gemini 4·프리뷰 모델, 기본 Antigravity CLI 라우팅)은 `inference_response` 로그를 남기지 않습니다. 대시보드의 Antigravity 전제 조건 화면은 스캔 대상 프로젝트의 `devToolsConfig`(`global`, `us`, `eu`)를 자동으로 조회해 AI developer tools가 켜진 위치 중 메타데이터 로깅이 꺼진 곳을 바로 경고합니다.
- ADC·종량제 호출은 Gemini Platform의 Data Access 감사 로그에 사용자와 모델만 남고 토큰 수는 없습니다. 사용자 에이전트(`protoPayload.requestMetadata.callerSuppliedUserAgent`)에 `antigravity/cli/...; auth_method=adc`가 남으므로 Logs Explorer에서 `protoPayload.serviceName="aiplatform.googleapis.com" AND protoPayload.requestMetadata.callerSuppliedUserAgent:"antigravity/"`로 찾을 수 있습니다.
- Gemini Enterprise 사용자 역할(`roles/discoveryengine.agentspaceUser`)에는 `aiplatform.*` 권한이 없습니다. 그래서 ADC 경로는 Gemini Platform 호출 권한(예: `roles/aiplatform.user`)을 따로 받은 사람만 쓸 수 있습니다. 막으려면 개발자에게 그 권한을 주지 않거나, Caps API의 차단 대상 서비스에 Gemini Platform을 넣습니다(Caps API 문서).

### 6.6 런타임 서비스 계정 권한

`scripts/deploy.sh`가 자동으로 부여합니다. Terraform은 이 중 시크릿 권한, `roles/bigquery.user`, `roles/logging.configWriter`, `roles/iap.admin`, 커스텀 역할(라이선스 읽기, Gemini Enterprise 기능 관리, Agent Gateway 관리)을 부여하지 않습니다([10장](#10-terraform으로-배포-선택)). 직접 구성할 때도 같은 기준을 따릅니다.

**조회 (항상 필요)**

| 역할 | 용도 |
|---|---|
| `roles/bigquery.jobUser`, `roles/bigquery.user` | 매개변수화된 쿼리 실행, 텔레메트리 라우팅 데이터셋 생성 |
| `roles/bigquery.dataViewer` | 감사 로그와 결제 내보내기 조회. 결제 데이터셋이 다른 프로젝트에 있으면 그 데이터셋에만 읽기 권한을 줍니다. |
| `roles/logging.viewer`, `roles/logging.privateLogViewer` | Data Access 감사 로그, 거버넌스 감사 로그, 에이전트 작업 감사 로그, 로그 소스 발견 |
| `roles/logging.configWriter` | 텔레메트리 확장의 Log Router → BigQuery 라우팅 싱크 생성, 일시 중지, 재개 |
| `roles/monitoring.viewer` | 모델별 토큰과 호출 지표, 텔레메트리 확장의 로그별 최근 기록 건수 |
| `roles/discoveryengine.viewer` + `CustomAiControlPlaneLicenseReader` | 엔진, 어시스턴트, 에이전트 및 라이선스 배정 현황(`listUserLicenses` 읽기 전용 커스텀 역할 자동 생성) |
| `roles/aiplatform.user` | Agent Engine 조회, AI 애널리스트(Gemini) 호출, 에이전트 플레이그라운드 |
| `roles/iam.securityReviewer` | 프로젝트 IAM 정책 조회(사용자 및 액세스 화면) |
| `roles/serviceusage.serviceUsageConsumer` | 모든 호출에 quota project 헤더 사용 |
| `roles/logging.logWriter` | 거버넌스 감사 로그 기록(Caps API로 보낸 변경의 관리자와 요청 ID, 검토 결정, 예외 변경). 통제 기능 사용 여부와 관계없이 부여 |
| `roles/storage.objectAdmin` (설정 버킷에만) | 화면 설정, 예산, 조직 트리, 사람별 위젯 배치 저장 |
| `roles/secretmanager.secretAccessor` (시크릿에만) | 세션 서명 키, 관리자 초기 비밀번호, OAuth 클라이언트 보안 비밀, Caps API 키(`SERVICE_NAME-caps-api-key`, 그 시크릿에만). 화면에서 연결하는 OAuth 클라이언트의 시크릿에는 `roles/secretmanager.secretVersionManager`도 받습니다. |
| `roles/run.invoker` (대시보드 서비스에만) | 유지관리 스케줄러가 런타임 서비스 계정의 OIDC 토큰으로 대시보드를 호출 |
| `roles/iap.admin` (IAP가 켜진 Cloud Run 서비스의 IAP 리소스에만) | 화면에서 승인한 계정을 IAP 허용 목록에 추가(`google`, `iap` 방식) |
| 선택: `roles/modelarmor.viewer`, `roles/cloudtrace.user`, `roles/networkservices.viewer`, `roles/networksecurity.viewer` | Model Armor, 에이전트 트레이스·토폴로지, Agent Gateway 조회. 부여하지 못해도 배포는 계속됩니다. |

**통제 기능 (`ENABLE_GOVERNANCE_ACTIONS=true`일 때만)**

| 역할 | 용도 |
|---|---|
| `roles/resourcemanager.projectIamAdmin` | **기본으로 부여하지 않음**(`GRANT_PROJECT_IAM_ADMIN=true`일 때만). 이전 허용 정책 교체 방식(`iam_allow_swap`)이 남긴 마커 역할 해제와 예전 '전체 AI 접근 차단'으로 뺀 역할 돌려주기, Caps API 온보딩의 '적용'(Caps API 서비스 계정에 역할 부여, 워크스페이스 프로젝트와 조직에 한함)에 쓰입니다(etag 기반 `setIamPolicy`). |
| `CustomAiControlPlaneGatewayManager` | Agent Gateway 생성·수정·삭제와 액세스 인가 전환([7.4](#74-agent-gateway)) |
| `CustomAiControlPlaneGeFeatureManager` | Gemini Enterprise 앱 기능 스위치·모델 선택 변경 및 AI 개발자 도구 조회(`discoveryengine.engines.get/list/update`, `widgetConfigs.get`, `devToolsConfigs.get`, [7.2](#72-gemini-enterprise)). 연동 프로젝트에도 부여 |

**IAM Deny 권한 없음**: 런타임 서비스 계정은 IAM Deny 역할(조직의 `roles/iam.denyAdmin`, `roles/iam.denyReviewer`)과 `roles/iam.roleAdmin`을 받지 않습니다. IAM 거부 정책은 Caps API의 집행 작업 서비스 계정만 씁니다. 집행 작업·스케줄러·Pub/Sub 관련 권한(`roles/run.jobsExecutor`, Pub/Sub 서비스 에이전트의 `roles/iam.serviceAccountTokenCreator`, 싱크 작성자의 `roles/pubsub.publisher`)도 더 이상 부여하지 않습니다.

**연동 프로젝트 (`SCAN_PROJECTS`, `scripts/deploy.sh`)**: `roles/bigquery.dataViewer`, `roles/logging.viewer`, `roles/logging.privateLogViewer`, `roles/monitoring.viewer`, `roles/aiplatform.viewer`, `roles/discoveryengine.viewer`와 `CustomAiControlPlaneLicenseReader`, `roles/iam.securityReviewer`, `roles/modelarmor.viewer`, `roles/networkservices.viewer`, `roles/networksecurity.viewer`, `roles/cloudtrace.user`를 받고, `ENABLE_LINKED_TELEMETRY_ROUTING=true`(기본)이면 `roles/logging.configWriter`를, `ENABLE_GOVERNANCE_ACTIONS=true`(기본)이면 `CustomAiControlPlaneGeFeatureManager`도 받습니다.

**로그인 브리지 (`google` 방식)**: 브리지는 별도 서비스 계정(`SERVICE_NAME-signin`, 서비스 이름은 앞 23자까지)으로 실행됩니다. 프로젝트 역할이 없고 세션 서명 키만 읽을 수 있습니다.

**Antigravity 접근 상태**: 사용자 화면의 접근 상태는 프로젝트 허용 정책이 아니라 Caps API에서 옵니다([8.6](#86-caps-api를-설정하지-않았거나-연결할-수-없을-때)). Caps API의 IAM 거부 정책은 그룹·상속·Workforce 접근에도 적용됩니다.

---

## 7. 화면별 기능과 계산 방법

### 7.1 개요

각 모듈의 핵심 KPI를 한 화면에 모으고 이전 같은 길이 기간과 비교한 증감을 보여 줍니다. 꺼진 모듈의 KPI는 "모듈 비활성"으로 표시됩니다.

**내 위젯**: 텔레메트리 확장에서 만든 대시보드를 개요에 고정해 사람마다 원하는 대로 배치할 수 있습니다.

- **위젯 추가**를 누르고 대시보드, 보여줄 내용(요약, 일별 건수, 항목별 분포, 상태별 분포, 최근 로그), 크기(작게, 보통, 넓게)를 고릅니다. 대시보드 화면의 **개요에 추가** 버튼으로도 고정할 수 있습니다.
- 위젯 왼쪽 손잡이를 끌어 놓으면 순서가 바뀝니다. 키보드로는 손잡이에서 화살표 키를, 메뉴에서는 앞으로·뒤로 이동을 씁니다.
- 다른 화면(Gemini Enterprise, 사용자 및 액세스 등)도 아래쪽의 **이 화면에 위젯 추가**로 같은 위젯을 둘 수 있습니다.
- 배치는 사람마다 따로 저장됩니다(`GET/POST /api/v1/layouts`). 설정 버킷의 `users/<사용자 해시>.json`에 저장되며 파일 이름에 이메일을 쓰지 않습니다. 로그인한 사람은 자기 배치만 저장합니다.
- 위젯 데이터는 텔레메트리 확장 대시보드와 같은 API를 쓰므로 기간 선택, 캐시, 뷰어 마스킹이 똑같이 적용됩니다.

### 7.2 Gemini Enterprise

활성 사용자, 프롬프트, 에이전트별 호출, 업로드 파일, 라이선스 좌석(할당, 사용, 휴면 좌석)을 보여 줍니다. 집계 기준은 [6.3](#63-gemini-enterprise-로그)을 따릅니다. 라이선스 좌석은 `DISCOVERY_ENGINE_LOCATIONS`의 모든 위치를 합산하고, 위치가 둘 이상이면 표에 위치 열을 표시합니다.

**기능 관리 및 모델 선택** (`#/gemini-enterprise/features`, `#/gemini-enterprise/features/models`, 화면 위쪽 **기능 관리** 탭): 프로젝트마다 Gemini Enterprise 앱이 여러 개여도 모든 앱의 **기능 스위치**(`Engine.features`)와 **모델 선택**(`Engine.modelConfigs`)을 한 화면에서 비교하고 여러 앱에 일괄 적용합니다.

- **기능 스위치**: 열은 선택한 프로젝트와 `DISCOVERY_ENGINE_LOCATIONS`의 모든 Gemini Enterprise 앱(`appType=APP_TYPE_INTRANET`이거나 스위치·모델 설정이 있는 엔진), 행은 Discovery Engine v1 레퍼런스의 모든 기능 키입니다(에이전트 갤러리, 노코드 에이전트 빌더, 에이전트 마켓플레이스·예약 실행·프리뷰 에이전트, 플러그인, 스킬 보안 스캔, 모델 선택기, Gemini Notebook, 코드 추출, Canvas·앱 공유, 음악·음성 생성, 메모리 등). 레퍼런스에 없지만 앱에 설정된 키도 **기타 기능**에 나옵니다.
- **모델 선택**: 상단 세그먼트에서 **모델 선택**을 고르면 Discovery Engine `WidgetConfig` 관리자 뷰(`GET .../widgetConfigs/default_search_widget_config?modelInfoView=ADMIN`)에서 Gemini Enterprise에 실제 존재하는 전체 모델 목록(Gemini 4/3.x/2.5, 이미지 생성, Anthropic Claude 서드파티 모델)과 기본 활성·고정 여부(`enabledByDefault`, `adminOverridable`), 지원 리전(`regions`)을 수동 입력 없이 실시간 동기화해 매트릭스로 관리합니다. 일반 `WidgetConfig` 조회(`resolvedModels`)도 함께 읽어 현재 웹 앱 모델 선택기에 활성 표시되는 모델을 녹색 점으로 나타냅니다. 서드파티 Claude 모델은 Cloud Console에서 종량제(PAYG) 초과 사용 활성화와 프로젝트별 1회 이용약관 동의가 필요합니다.
- **상태**: 기능은 **켜짐**(`FEATURE_STATE_ON`)/`꺼짐`(`FEATURE_STATE_OFF`)/`기본값`, 모델은 **사용**(`MODEL_ENABLED`)/`사용 안 함`(`MODEL_DISABLED`)/`기본값`(키 없음 = 제품 기본 동작). `disable-`로 시작하는 기능 키는 **제한 항목**이라 켜면 그 기능이 차단됩니다(값을 뒤집어 보여 주지 않습니다). `*`(마스터 스위치)가 설정된 앱은 다른 기능 스위치가 무시되므로 열 머리글에 표시하고 셀을 흐리게 보여 줍니다.
- **찾기 및 일괄 변경 (관리자)**: 검색, 분류 칩, **앱별 상이만**, **명시 설정만**, 프로젝트 선택, **CSV 내보내기**. 셀 클릭, 행 메뉴(표시된 모든 앱 일괄 설정), 열 메뉴(기준 앱 복사·기본값 재설정)로 기능과 모델 변경을 함께 대기시킨 뒤 **검토 후 적용**에서 변경 전→후를 확인하고 한 번에 적용합니다(최대 100개 앱).
- **적용 방식**: `POST /api/v1/gemini-enterprise/features/apply`가 앱마다 엔진을 다시 읽고(`GET .../engines/{id}`), 바꾼 기능 키와 모델 ID만 현재 맵에 병합해 `PATCH https://{위치}-discoveryengine.googleapis.com/v1/projects/{프로젝트}/locations/{위치}/collections/default_collection/engines/{앱}?updateMask=features,modelConfigs`로 보냅니다(`global`은 `discoveryengine.googleapis.com`). 변경된 맵만 `updateMask`에 포함하며, 그사이 콘솔에서 바뀐 다른 설정을 덮어쓰지 않습니다. 적용마다 거버넌스 감사 로그에 `ge_features_update` 항목(기능 변경 및 `modelChanges`)을 기록합니다. 뷰어는 읽기만 할 수 있습니다.
- **새로 만든 앱과 새로고침**: 목록은 서버에서 60초 동안 캐시합니다. 상단의 **새로고침**으로 캐시를 건너뛰고 즉시 다시 읽습니다(`?refresh=1`). 변경을 적용하면 캐시는 자동으로 비워집니다.
- **읽지 못한 프로젝트**: 연동 프로젝트를 읽지 못하면 상단에 경고가 표시됩니다(`unreadableProjects`). Discovery Engine API가 꺼진 프로젝트는 경고하지 않습니다.
- **권한**: 조회는 `roles/discoveryengine.viewer`, 변경은 `discoveryengine.engines.update`가 필요합니다. `ENABLE_GOVERNANCE_ACTIONS=true`(기본) 배포 시 최소 권한 커스텀 역할 `CustomAiControlPlaneGeFeatureManager`(`discoveryengine.engines.get`, `.list`, `.update`, `widgetConfigs.get`, `devToolsConfigs.get`)를 대표·연동 프로젝트에 부여합니다.

**AI 개발자 도구 및 Antigravity 모델 선택** (`#/gemini-enterprise/dev-tools`, 화면 위쪽 **AI 개발자 도구** 탭 — **Antigravity 통제** 화면 상단의 **AI 개발자 도구** 버튼에서도 바로 이동):

- **실시간 멀티 프로젝트·위치 감사**: 모든 워크스페이스 프로젝트와 위치(`global`, `us`, `eu` 및 `DISCOVERY_ENGINE_LOCATIONS`)의 Discovery Engine `v1alpha` `DevToolsConfig` 리소스를 실시간으로 조회합니다.
- **Antigravity 허용 모델 (`modelConfig`)**: 위치별 Google(Gemini) 모델 허용 정책(**전체 Gemini 기본값** vs **사용자 지정 허용 목록**)과 서드파티 모델(`Anthropic Claude Opus 5.5`, `Claude Sonnet 5.5`, PAYG) 허용 현황을 **정책 요약** 표와 **모델 매트릭스** 두 가지 보기로 비교합니다.
- **AI 개발자 도구 설정**: 활성화 여부(`devToolsEnabled`), 컴플라이언스 로깅(`metadataLoggingEnabled`, `promptAndResponseLoggingEnabled`), 보안 정책(작업공간 외부 파일 접근 `Deny`/`Always ask`/`Allow`, 터미널 자동 실행 `Require review`/`Proceed in sandbox`/`Always proceed`, 샌드박스 모드), 외부 웹 접근(브라우저 접근, JavaScript 자동 실행), MCP 서버 및 허용 서버 JSON 구성(`mcpAllowlist` 모달 검사), 플러그인/마켓플레이스 제한, PAYG 초과 사용 설정을 매트릭스로 비교하고 CSV로 내보냅니다.
- **쓰기 제약(Google Cloud Console 연동)**: 현재 Google Cloud는 `DevToolsConfigService.UpdateDevToolsConfig` 쓰기 API를 Google Cloud Console 퍼스트파티 클라이언트로만 제한하고 있어 외부 REST 호출 시 `404 Method not found`를 반환합니다. 대시보드는 모든 프로젝트·위치 설정을 실시간 읽기 전용으로 감사하고, 각 프로젝트 행에서 **콘솔에서 편집** 버튼으로 Google Cloud Console로 바로 이동할 수 있습니다.

- **API 요약**:

  | 엔드포인트 | 권한 | 내용 |
  |---|---|---|
  | `GET /api/v1/gemini-enterprise/features[?project=ID][&refresh=1]` | 로그인 | `apps[]`(앱 메타, `features{키: on\|off}`, `allFeatures`, `models{모델ID: on\|off}`, `resolvedModels[]`, `defaultModelId`), `keys`, `modelKeys`, `resolvedModelMeta`, `otherEngines`, `complete`, `unreadableProjects` |
  | `POST /api/v1/gemini-enterprise/features/apply` | 관리자, CSRF, 거버넌스 속도 제한 | 본문 `{"changes": [{"project", "location", "engineId", "set"?: {...}, "setModels"?: {"gemini-4-argon": "on", "claude-opus-5-5": "default"}}]}`(최대 100개 앱, 앱당 기능 64개·모델 64개). 응답 `results[]`, `updated`, `unchanged`, `failed`, `auditLogged` |
  | `GET /api/v1/gemini-enterprise/dev-tools[?project=ID][&refresh=1]` | 로그인 | `configs[]`(프로젝트·위치별 `devToolsEnabled`, `logging`, `agent`, `browser`, `mcp`, `plugins`, `models`, `overage`, `features`), `observedModels`, `observedThirdPartyModels`, `writeSupported: false`, `complete`, `unreadableProjects` |

### 7.3 Gemini Notebook

Gemini Notebook Data Access 감사 로그에서 활성 노트북, 사용자, 프롬프트를 셉니다.

### 7.4 Agent Gateway

세 가지 보기(`#/gateway`, `#/gateway/traffic`, `#/gateway/api`)로 에이전트 트래픽의 정책 집행 지점을 관제하고 제어합니다.

- **게이트웨이(`#/gateway`)**: 워크스페이스의 Google 관리형 및 자체 관리형 `agentGateways` 리소스, 연결된 인가 정책(`authzPolicies`)·인가 확장 프로그램(`authzExtensions`)·텔레메트리 정책(`telemetryPolicies`), 연결된 워크로드(Agent Runtime 에이전트와 Gemini Enterprise 앱, 미연결 우회 워크로드 포함), 감사 로그 내보내기 싱크를 점검하고 심각도별 거버넌스 점검 항목(기본 거부 상태, 감사 전용 모드, Fail-Open, 미등록 Agent Registry 등)을 표시합니다. 관리자는 Google 관리형 게이트웨이를 생성·수정·삭제하고, `AGENT_TO_ANYWHERE` 이그레스 게이트웨이에 Identity-Aware Proxy(통합 액세스 정책 V2) 인가 확장 프로그램과 인가 정책을 구성하거나 **감사 전용(DRY_RUN) ↔ 강제 적용(ENFORCED)** 모드를 전환할 수 있습니다. 삭제 시 워크로드 연결 여부를 캐시 없이 재확인하여 사용 중인 게이트웨이의 정책이 먼저 삭제되어 트래픽이 차단되는 사고를 막습니다.
- **트래픽(`#/gateway/traffic`)**: 게이트웨이 요청 로그(`networkservices.googleapis.com/gateway_requests`), Identity-Aware Proxy 데이터 액세스 감사 로그(`egressViaIAP`), Cloud Monitoring 지표(`https/request_count`, `https/total_latencies`, `extension/invocation_count`, `extension/failed_open_count`), Model Armor 및 시맨틱 거버넌스 판정 로그를 결합해 허용·거부 추이, 감사 전용 모드에서 차단 예정인 에이전트 ID·대상 쌍, 주요 호출 호스트와 Agent Registry 매칭 여부, MCP 메서드·도구 호출, 최근 거부 요청(Cloud Trace 링크 포함)을 보여 줍니다.
- **AI API 호출(`#/gateway/api`)**: 게이트웨이 경유 여부와 관계없이 `gateway.services`에 등록한 AI 서비스 API 호출 주체, 서비스와 메서드, 결과(성공, 거부, 제한, 오류), 실패 이력, 모델 호출을 BigQuery 감사 로그와 Cloud Monitoring으로 보여 줍니다.
- **권한 및 필수 API**: 조회에는 `networkservices.googleapis.com`, `networksecurity.googleapis.com` API와 `roles/networkservices.viewer`, `roles/networksecurity.viewer`가 필요합니다(`scripts/deploy.sh`가 대표·연동 프로젝트에 선택 역할로 부여). 생성·수정·삭제 및 액세스 인가 전환은 `ENABLE_GOVERNANCE_ACTIONS=true`(기본값) 배포 시 최소 권한 커스텀 역할 `CustomAiControlPlaneGatewayManager`가 대표 프로젝트에 부여됩니다(`iap.googleapis.com`, `agentregistry.googleapis.com` 함께 사용 권장). Terraform으로 배포했거나 연동 프로젝트의 게이트웨이를 관리하려면 해당 프로젝트에서 런타임 서비스 계정에 같은 권한(또는 `roles/networkservices.editor`, `roles/networksecurity.editor`)을 직접 부여합니다.

### 7.5 Agent Registry와 에이전트 배포

- **Agent Registry**: Agent Engine(Gemini Platform)과 Gemini Enterprise 에이전트를 하나의 카탈로그로 합칩니다. 마지막 호출 이후 `agent_lifecycle.idle_days`(기본 14일)가 지나면 휴면, `deprecation_days`(기본 50일)가 지나면 폐기 권고로 분류합니다.
- **에이전트 배포**: Agent Engine 런타임별 실행 ID(서비스 계정), 호출량, ID별 모델 사용량, 런타임 비용(resource 수준 결제 내보내기)을 보여 줍니다.
- **에이전트 상세**: 에이전트 배포 표의 행(또는 Agent Registry의 Agent Engine 항목)을 열고 **에이전트 상세 열기**를 누르면 배포 하나를 일곱 가지 보기로 살펴봅니다. 주소는 `#/deployments/<프로젝트>/<리전>/<엔진 ID>/<보기>`이고, 워크스페이스가 목록에 보여 주는 엔진만 열 수 있습니다.

| 보기 | 내용 | 데이터 소스 |
|---|---|---|
| 텔레메트리 | 요청 수, 오류율, 지연 시간 백분위수(p50/p95/p99), CPU·메모리 할당, 응답 코드, 저장된 세션 수. 에이전트가 직접 보고하는 호출 수, 지연 시간, 토큰 | Cloud Monitoring `aiplatform.googleapis.com/reasoning_engine/*`, `prometheus.googleapis.com/gen_ai.*`, Gemini Platform Sessions |
| 모델 및 도구 | 모델별 호출 수, 오류 유형, 지연 시간, 토큰. 도구별 호출 수, 실패, 지연 시간. 호출당 모델·도구 호출 수 | Cloud Monitoring `prometheus.googleapis.com/gen_ai.*` |
| 트레이스 | 최근 트레이스 100개와 트레이스별 스팬 타임라인(에이전트, 모델, 도구) | Cloud Trace API |
| 토폴로지 | 최근 트레이스 25개로 그린 호출 그래프(클라이언트, 에이전트, 하위 에이전트, 도구, 모델)와 연결별 호출 수 | Cloud Trace API |
| 리비전 | 런타임 리비전 목록, 상태, 트래픽 분할 | Gemini Platform API v1beta1 `runtimeRevisions`(프리뷰) |
| 평가 | 온라인 모니터, 지표별 평균 점수와 추이, 이 에이전트를 호출한 평가 실행 | Gemini Platform API `onlineEvaluators`, `evaluationRuns`, Cloud Monitoring `aiplatform.googleapis.com/online_evaluator/*` |
| 플레이그라운드 | 배포된 에이전트에 메시지를 보내고 답변, 도구 호출, 도구 결과를 확인 | Gemini Platform API `streamQuery` |

  - **에이전트가 보고하는 지표**(호출, 모델, 도구, 토큰)는 에이전트를 Agent Development Kit 2.6 이상으로 만들고 `GOOGLE_CLOUD_AGENT_ENGINE_ENABLE_TELEMETRY=true`로 배포해야 생깁니다. **트레이스**도 이 변수를 켜고 배포한 에이전트만 남깁니다. 없으면 런타임 지표(요청, 지연 시간, CPU·메모리)만 표시하고 그 이유를 화면에 알립니다.
  - **토폴로지**는 Google Cloud 콘솔의 Topology 탭(App Topology API)과 다른 방식입니다. 에이전트가 남긴 트레이스에서 호출 관계를 집계하므로, 선택한 기간에 트레이스가 있어야 그려집니다.
  - **프롬프트와 응답은 보여 주지 않습니다.** 트레이스에서는 시간, 구조, 에이전트·모델·도구 이름, 토큰 수, 오류 유형만 통과시키고 메시지 본문과 도구 인자·결과는 서버 밖으로 내보내지 않습니다. 사용자 ID는 viewer 마스킹 설정을 따릅니다.
  - **플레이그라운드는 관리자 전용**입니다. 메시지를 보내면 실제 배포가 실행되어(모델·도구 호출) 토큰 비용이 들고, 에이전트에 연결된 시스템의 데이터가 바뀔 수 있습니다. 로그인한 관리자의 계정이 사용자 ID로 전달되고, AI 요청 속도 제한(분당 20회)을 받으며, 호출마다 메시지 본문 없이 거버넌스 감사 로그(`agent_playground_query`)에 기록됩니다(오류가 나도 기록하고 결과는 `failed`). 대시보드는 메시지를 검사하지 않으므로 프롬프트·응답 검사(Model Armor 등)는 에이전트 쪽 구성을 따릅니다. 스트리밍 쿼리 메서드를 제공하는 에이전트(Agent Development Kit)만 호출할 수 있습니다.
  - **권한**: 지표는 `roles/monitoring.viewer`, 리비전·평가·세션은 Gemini Platform 읽기 권한으로 읽습니다. 트레이스와 토폴로지는 `roles/cloudtrace.user`가 필요합니다. `scripts/deploy.sh`는 대표 프로젝트(선택 역할)와 연동 프로젝트에, Terraform은 대표 프로젝트에 이 역할을 부여합니다. 그 밖의 프로젝트에 있는 에이전트는 그 프로젝트에 직접 부여합니다. 플레이그라운드는 `aiplatform.reasoningEngines.query` 권한(`roles/aiplatform.user`)이 필요하고, 연동 프로젝트에는 읽기 역할(`roles/aiplatform.viewer`)만 부여하므로 그 프로젝트의 에이전트는 호출할 수 없습니다. 권한이 없는 보기는 데이터 소스 알림과 함께 비어 보입니다.

### 7.6 Model Armor

판정 추이, 필터 일치(프롬프트 인젝션, 민감 정보 등), 애플리케이션과 사용자별 차단, 이벤트 상세를 보여 줍니다. viewer에게는 원문을 제공하지 않습니다.

### 7.7 모델 및 토큰

- 모델은 결제 SKU, Cloud Monitoring `model_user_id`, Antigravity 추론 로그의 `model` 라벨(이전 형식 `model_id`)에서 자동으로 발견됩니다. SKU 설명에서 모델 계열 단어(Gemini, Claude, Llama 등)를 찾고 리전, 모달리티, 입출력, 컨텍스트 구간 같은 수식어를 빼서 하나의 키(예: `gemini-3.8-flash`)로 묶습니다. Gemini Platform 형식(`Gemini 3.8 Flash Global Text Input`), Gemini API 형식, Monitoring 모델 ID가 같은 모델로 합쳐집니다.
- 모델별 토큰은 Cloud Monitoring `publisher/online_serving/token_count`(Gemini Platform)를 기준으로 하고, Monitoring에 잡히지 않는 Gemini API 결제 토큰을 더합니다. Monitoring 지표가 없는 모델은 결제 SKU의 토큰 사용량을 씁니다. 호출 수와 오류율은 `model_invocation_count`에서 계산합니다.
- 제품이 모델 사용량을 자체 SKU로 다시 청구하는 경우 "제품별 사용량" 카드에 따로 표시하고, 같은 토큰이 기반 모델에도 청구되므로 모델 토큰 합계에는 더하지 않습니다.
- Gemini 4 Carbon, Gemini 4 Argon처럼 새 모델이 처음 발견되면 "새 모델 감지" 알림이 뜹니다. `auto_enable_new_models: true`이면 바로 추적하고, `false`이면 관리자가 켤 때까지 합계에서 뺍니다.
- 카탈로그 관리(또는 설정 > 모델 카탈로그)에서 모델별 추적을 끌 수 있습니다.

### 7.8 비용 및 FinOps

결제 내보내기(Billing Export)가 연결된 프로젝트에서는 총 비용, 크레딧, 순 비용, 서비스와 SKU별 실제 청구 비용, AI 비중을 계산합니다. 결제 내보내기가 아직 연결되지 않은 프로젝트에서는 관측된 토큰 사용량(Cloud Monitoring 및 추론 로그)에 Google 공식 공개 단가(Cloud Billing Catalog API + 공식 가격 문서 + 모델 별칭/관리자 단가 재정의)와 선택한 표시 통화의 실시간 환율(`USD/<통화>`)을 곱해 모델·서비스별 비용을 자동 역산합니다. 공식 단가와 환율은 워크스페이스 시간대 기준 매일 자정(`00:00`, **설정 > 데이터 수집 및 비용**에서 변경 가능) 자동 동기화되며 가격 변동이나 미등록 모델이 감지되면 배너로 안내합니다. 전일 대비 `finops.spike_threshold_pct`(기본 50%) 이상, `spike_min_delta` 이상 늘어난 날을 급증으로 표시하고, 원인 분석을 누르면 Gemini가 변화를 근거로 원인을 요약합니다.

### 7.9 사용자 및 액세스

사용자별로 Gemini Enterprise, Gemini Notebook, Agent Gateway, Antigravity 등 모든 서비스 사용량을 한 줄로 모읍니다(사용자별 또는 사용자·모델별 보기). 사용자를 누르면 상세 화면이 열립니다. 아래 조치 버튼은 관리자에게만 보입니다.

- **사용량**: 서비스별 활동 추이, Antigravity와 Gemini Platform의 모델별 토큰과 비용, 에이전트와 업로드 파일. viewer에게는 원문과 파일 이름을 주지 않습니다.
- **Antigravity 접근**: Caps API의 접근 상태(허용, 한도 정지, 차단, 알 수 없음, [8.6](#86-caps-api를-설정하지-않았거나-연결할-수-없을-때)), 예외 규칙, 정산 기간, 한도 사용률 또는 크레딧 장부, 접근이 돌아오는 시각, **Antigravity 허용**과 **Antigravity 차단**(Caps API로 실행). 정산 기간 미리 보기는 Caps 정책의 정산 기간과 초기화 시간대를 따릅니다. Caps API가 한도로 정지한 서비스 계정은 읽기 전용으로 보여 주고, 변경은 Caps API에서 하라는 안내를 붙입니다.
- **AI 서비스와 워크스페이스 접근**: **전체 AI 접근 차단**은 Caps API로 그 사용자의 모든 AI 서비스를 차단하고(IAM 거부 정책이라 그룹·상속 접근도 막힘, 프로젝트 역할은 빼지 않음), 대시보드 세션을 끊고 다시 로그인하지 못하게 합니다. **AI 접근 복원**은 Caps API 차단을 풀고 대시보드 로그인을 돌려주며, 이전 릴리스가 이 조치로 뺐던 역할이 있으면 함께 돌려줍니다. Caps API가 필요합니다.

### 7.10 텔레메트리 확장

하드코딩된 로그 카탈로그 없이, 프로젝트에 쌓이는 Cloud Logging 스트림과 BigQuery 테이블을 실시간 스키마·필드 통계와 Gemini 프로파일링으로 분석해 동적으로 대시보드화하고 비용 제어 정책과 함께 BigQuery로 자동 라우팅합니다.

1. **동적 탐지 및 스키마 분석**: 프로젝트의 Cloud Logging 로그와 BigQuery 테이블(`workspace.audit_dataset`, `telemetry.routing.dataset`, `workspace.telemetry_datasets`)을 자동 탐지하고, 최근 기록 건수·수집 바이트(`logging.googleapis.com/log_entry_count`, `byte_count`)와 샘플 필드 통계(카디널리티, 타임스탬프·사용자·모델·상태·수치·메시지 후보 열)를 추출합니다.
2. **Gemini 자동 프로파일링 및 그룹 묶기**: Gemini(기본 `gemini-4-argon`, 변경 가능)가 실제 필드 구조만을 근거로 소스별 설명, 권장 집계 차원, 민감 텍스트 포함 여부, 의미 있는 **기능 그룹**을 생성해 캐시합니다. 관리자는 소스별 이름·그룹·필드 매핑·숨김 여부를 직접 재정의할 수 있습니다.
3. **단일 또는 그룹 통합 대시보드**: 개별 소스를 클릭 한 번으로 추가하거나, 같은 그룹의 여러 로그를 **통합 대시보드로 묶기**로 한 번에 시각화합니다(일별 건수, 주요 차원 분포, 상태 분포, 상위 사용자·모델, 최근 로그).
4. **비용 제어형 Log Router → BigQuery 자동 라우팅**: 대용량 로그나 그룹 전체를 화면에서 바로 파티션된 BigQuery 데이터셋(`telemetry_routed`, 변경 가능)으로 라우팅합니다. 무제한 적재로 인한 비용 급증을 막기 위해 경로마다 **샘플링 비율**(`sample(insertId, rate)`), **최소 심각도**, **제외 필터**, **파티션 보존 일수**, **경로별·전체 일일 GiB 한도**와 생성 전 **월간 예상 적재·보관 비용**을 계산합니다. 일일 한도를 초과한 싱크는 자동으로 일시 중지(`disabled=true`)되고 다음 날 자정 이후 예산 범위 안에서 자동 재개됩니다(권한이 없을 때는 동일한 조건의 `gcloud` / `bq` 명령을 제공).

### 7.11 AI 애널리스트

자연어 질문을 BigQuery SQL로 바꿔 실행하고 표, 차트, 요약을 보여 줍니다. 생성된 SQL은 실행 전에 검증합니다. 주석과 문자열을 제거한 뒤 단일 `SELECT`/`WITH` 문인지 확인하고, DML/DDL을 거부하고, 참조 테이블이 허용된 데이터셋(감사 로그, 결제, 등록된 커넥터)에 속하는지 확인합니다. 실행에는 `analyst.max_bytes_billed`와 `analyst.max_rows` 상한이 적용됩니다. 요약은 결과 행만 근거로 쓰며, 결과 데이터 안의 지시문은 따르지 않습니다.

쿼리 결과에는 프롬프트 같은 원문 열이 포함될 수 있어, 뷰어 마스킹(`security.mask_pii_for_viewers`)이 켜져 있으면 기본적으로 관리자만 AI 애널리스트를 쓸 수 있습니다. 뷰어에게도 허용하려면 **설정 > 거버넌스 정책 > AI 애널리스트 제한**에서 **뷰어도 AI 애널리스트 사용 허용**을 켭니다(`analyst.allow_viewers`). 뷰어의 결과는 이메일만 마스킹되므로, 원문이 담긴 테이블이 데이터셋에 있는지 먼저 확인하세요.

### 7.12 비용 정산 (사람·프로젝트·조직)

Antigravity 사용 금액을 사람, 프로젝트, 조직 계층으로 나누고 월마다 마감합니다. 진행 중인 달의 금액은 Caps API 정산 장부(`GET /v1/billing/users`, 월간 사용 리포트와 같은 장부)의 **정가 기준 추정**이며 청구서 줄이 아닙니다([8.5](#85-비용-기준)). 조직 단위, 좌석 비용, 월 마감은 AI Control Plane이 계산하고, 마감한 달은 저장된 스냅샷을 보여 줍니다. Google 청구서는 프로젝트 단위이고 사용자 정보가 없기 때문입니다. 조직 단위를 나타내는 프로젝트 라벨, 좌석 단가, 마감 사본 데이터셋은 **설정 > 비용 정산**에서 바꿉니다.

- **정산 기준**(v2.5.0~): 별도 크레딧 배분 없이 **설정 > 거버넌스 정책 > Regular quota billing** 토글(`governance.antigravity.exclude_included_quota`, Caps 정책과 동기화)을 그대로 따릅니다. 꺼져 있으면 기본 쿼터 사용분을 포함한 전체 금액, 켜져 있으면 실제 과금된 초과(overage) 금액만 정산합니다. 화면 상단에 `기준: 기본 쿼터 포함 / 초과 과금만`으로 표시됩니다. v2.5.0 이전에 마감한 달은 당시 스냅샷(크레딧 열 포함)을 그대로 보여 줍니다.
- **프로젝트 배분**: 사람의 금액을 그 사람이 사용한 프로젝트(추론 로그의 `logName`)별로 나눕니다.
- **조직 구성(클릭)**: **비용 정산 > 조직 편집**에서 부서/코스트센터 트리를 만들고, 이미 알고 있는 **사람**(Caps 사용자), **그룹**(Caps 그룹과 IAM에서 찾은 Google·Cloud Identity 그룹 — Antigravity 그룹 탭과 같은 목록), **프로젝트**(워크스페이스 프로젝트)를 클릭으로 지정한 뒤 저장합니다. CSV는 필요 없습니다.
- **조직 귀속 우선순위**: ① 사람 지정 → ② 그룹 지정(그룹 구성원은 실시간으로 읽고 실패 시 저장 시점 스냅샷) → ③ 프로젝트 지정 → ④ 프로젝트 라벨(`chargeback.project_unit_label`, 라벨 값이 조직의 cost center 또는 조직 ID와 같을 때. 라벨로만 귀속된 금액은 정지·검토를 일으키지 않음, 8.4) → ④ 미지정. 한 사람이 여러 조직에 걸리면 사람 표에 `혼합`으로 표시합니다.
- **조직 CSV**(선택, 대량 등록용): 헤더 `principal,unit_path,cost_center`. principal은 이메일, `user:EMAIL`, Workforce 주체 URI, `project:PROJECT_ID`, 또는 빈 값(조직만 정의)입니다. 상위 조직은 자동으로 만들어집니다. 상한은 5 MB, 200,000행, 깊이 10, 조직 20,000개입니다. 시험 실행으로 오류(행 번호)와 변경 내용을 확인한 뒤 적용하며, 원본 파일은 저장하지 않고 SHA-256만 기록합니다.

  ```csv
  principal,unit_path,cost_center
  alice@example.com,Company/DivisionA/Team1,CC-1001
  project:division-b-ge,Company/DivisionB,CC-2000
  ```

- **좌석 비용**(선택): `chargeback.seat_prices`에 `SUBSCRIPTION_TIER_ENTERPRISE=21`처럼 구독 등급별 월 단가(USD)를 넣으면 현재 라이선스 배정 기준으로 사람마다 좌석 비용을 더합니다. 단가는 계약서나 결제 내보내기에서 확인해 입력합니다. 과거 달의 배정 이력은 API로 알 수 없어 현재 배정(마감 시점)을 씁니다.
- **합계 일치**: 사람 합계 = 조직 합계 = 프로젝트 합계 = 총액이 센트 단위까지 같습니다. 모두 같은 정수 센트 행의 합입니다. 단가가 없는 모델을 쓴 사람은 사용량만 표시하고 금액은 `—`로 둡니다.
- **월 마감**: 지난달만 마감할 수 있습니다. 마감한 달은 스냅샷을 그대로 보여 주고, 다시 마감하면 새 마감 ID로 저장합니다(이전 마감 보존, 감사 로그 기록). `chargeback.close_dataset`을 지정하면 `<dataset>.chargeback_close` 테이블에도 행을 추가합니다(런타임 서비스 계정에 그 데이터셋의 `roles/bigquery.dataEditor` 필요).
- **조직·프로젝트 월 예산**: **비용 정산 > 월 예산**에서 조직 단위와 프로젝트마다 월 유료 예산을 두고, 소진되면 할 일(조직 단위: 정지·검토·알림, 프로젝트: 알림·하드 캡. 하드 캡은 워크스페이스 프로젝트만)을 고릅니다(8.3, 8.4).
- **API**: `GET /api/v1/chargeback/summary?month=YYYY-MM`, `GET /api/v1/chargeback/report?month=YYYY-MM&level=user|unit|project`, `POST /api/v1/chargeback/close`, `GET /api/v1/org/tree`, `GET /api/v1/org/editor`, `POST /api/v1/org/save`, `POST /api/v1/org/import`, `GET /api/v1/scope/projects`, `GET /api/v1/scope/candidates?kind=project|folder|organization&query=`, `GET`·`POST /api/v1/budgets`.

여러 프로젝트, 외부 IdP, 에디션을 다루는 기반 설정입니다.

- **범위**: `workspace.scope_type`을 `folder` 또는 `organization`으로 바꾸고 `workspace.scope_ids`에 숫자 ID를 넣으면 하위 프로젝트(중첩 폴더 포함)를 `workspace.scope_max_projects`(기본 500)까지 찾습니다. `workspace.scope_filter: gemini_enterprise`(기본)는 Gemini Enterprise 라이선스 구성이 배포된 프로젝트만 남기며, 권한 문제로 확인할 수 없는 프로젝트는 빼지 않습니다. 런타임 서비스 계정에 범위(폴더·조직) 수준 `roles/browser`가 필요합니다. 범위는 고객이 직접 고릅니다: **설정 > 워크스페이스 및 데이터 소스 > 워크스페이스 범위**에서 서비스 계정이 볼 수 있는 프로젝트·폴더·조직을 이름이나 ID로 검색해 추가하거나(한 번에 최대 500건, 더 있으면 검색어로 좁힘), ID를 직접 입력합니다.
- **중앙 감사 데이터셋**: 조직·폴더 집계 싱크로 모든 프로젝트의 로그를 한 데이터셋에 모으면 `workspace.audit_project`(`AUDIT_PROJECT`)에 그 프로젝트를 지정합니다. 그 데이터셋 하나만 읽고, 프로젝트를 선택하면 `logName`으로 거릅니다. VPC Service Controls 경계 안이면 싱크 서비스 계정의 인그레스 규칙이 필요합니다.
- **Workforce ID(외부 IdP) 사용자**: 사용량과 금액은 집계합니다. 정지와 차단은 Caps API의 IAM 거부 정책이 하며, Workforce 주체를 다루는 방식은 Caps API 문서를 따릅니다.
- **에디션별 월 크레딧**: `governance.antigravity.credit_source: license`(기본)이면 라이선스 배정의 구독 등급으로 사람별 월 크레딧을 정합니다(`credit_by_tier`, 기본 Standard 10 / Plus 15 / Standard 신흥 시장·종량제 0). 등급을 모르거나 라이선스를 읽지 못하면 `credit_per_user_month`를 쓰고, 개별 한도 규칙에 월 크레딧이 있으면 규칙이 우선합니다. 한도 판단과 리포트가 같은 값을 씁니다.
- **라이선스 조회 상한**: `workspace.license_max_pages`(기본 200페이지 × 500건 = 프로젝트·위치당 100,000건).

폴더 범위로 운영할 때 조직·폴더 관리자가 한 번 실행하는 명령입니다(조직이면 `--organization=ORG_ID`, `gcloud organizations add-iam-policy-binding`).

```bash
# 런타임 서비스 계정이 폴더 아래 프로젝트를 찾도록 (프로젝트별 부여 대신 상속)
gcloud resource-manager folders add-iam-policy-binding FOLDER_ID \
  --member="serviceAccount:RUNTIME_SA_EMAIL" --role="roles/browser"
# 폴더 아래 모든 프로젝트의 AI 로그를 중앙 데이터셋 하나로 (필터는 6.1과 같은 텍스트)
gcloud logging sinks create ai-control-plane-org-logs \
  bigquery.googleapis.com/projects/AUDIT_PROJECT/datasets/ge_analytics \
  --folder=FOLDER_ID --include-children --use-partitioned-tables --log-filter="$(cat ai-log-filter.txt)"
gcloud logging sinks describe ai-control-plane-org-logs --folder=FOLDER_ID --format='value(writerIdentity)'
```

출력된 싱크 작성자 ID에 그 데이터셋의 BigQuery Data Editor를 주고, `AUDIT_PROJECT`를 `workspace.audit_project`에 넣습니다. 라이선스 읽기 커스텀 역할(14.5)을 폴더에 부여하려면 역할을 조직 수준에 만들어야 합니다.

---

## 8. Antigravity 사용자별 한도와 정지

Antigravity 사용자별 사용량, 한도, 차단, 예외·검토 규칙, 집행은 **Caps API**([`gcp-ai-usage-caps-api`](https://github.com/ldu1225/gcp-ai-usage-caps-api))가 관리합니다. AI Control Plane은 그 콘솔입니다. 화면의 값은 Caps API에서 읽고, 관리자의 변경은 Caps API로 보냅니다. 한도 방식(기간별 고정 한도, 크레딧), 정산 기간 계산, 안전 게이트, IAM 거부 정책, 쿼터와 한도는 Caps API 문서(README, `openapi.yaml`)에 있습니다.

### 8.1 구성과 역할 분담

| 영역 | Caps API | AI Control Plane |
|---|---|---|
| 사용량 집계 | `inference_response` 로그를 수집해 사람·모델별로 집계(`/v1/usage/*`) | Caps API에서 읽어 표시 |
| 한도, 차단, 예외 규칙 | 저장과 판단(`/v1/caps/*`, `/v1/users/{email}/block`) | 화면에서 편집해 Caps API로 보냄 |
| 집행 | 집행 작업(IAM Deny Admin), 스케줄러, Pub/Sub 사용 이벤트 파이프라인 | 집행하지 않음. **지금 집행 실행**은 Caps API에 집행을 요청 |
| 모델 사용량, 가격표 | `/v1/models`, `/v1/pricing` | 표시 |
| 크레딧 예산(D1), 검토 대기열(D3), 조직 단위 예산(D4) | 차단·해제를 실행 | 계산과 결정(BFF 로직, [8.4](#84-ai-control-plane에-남는-로직-d1-d3-d4)) |
| 실청구액(크레딧·할인 반영) | 없음 | 비용 및 FinOps 화면(결제 내보내기) |

- AI Control Plane은 공개 Caps API 위의 백엔드 포 프런트엔드(BFF)입니다. 범위를 제한한 API 키 하나(`usage:read`, `caps:read`, `caps:write`, `users:write`, `models:read`, `admin` 없음)로 호출하고, 브라우저는 Caps API를 직접 호출하지 않습니다. 관리자 로그인, CSRF 검사, 뷰어·게스트 마스킹은 AI Control Plane이 그대로 합니다.
- 읽기는 60초 동안 캐시합니다. Caps API에 연결하지 못하면 마지막 응답을 최대 15분 동안 경고와 함께 보여 주고, 쓰기는 `503`으로 거절합니다(fail closed). AI Control Plane이 Caps API에 닿지 못해도 Caps API의 집행 작업과 스케줄러는 따로 돌므로 집행은 멈추지 않습니다.
- 관리자가 보낸 모든 변경은 AI Control Plane 감사 로그에 로그인한 관리자와 Caps API 요청 ID로 남습니다.

### 8.2 시작하기

1. Caps API를 설치합니다(Caps API 저장소의 설치 안내, [설치](#설치)). IAM Deny 차단에 필요한 조직 역할과 사용량 수집(로그 싱크, Pub/Sub)은 Caps API 설치가 구성합니다.
2. Gemini Enterprise 관리자가 **메타데이터 로깅**을 켭니다([6.5](#65-antigravity-추론-로그)).
3. AI Control Plane을 `--caps-api-url`(키를 발급하려면 `--caps-api-project`도)과 함께 배포합니다([4.5](#45-거버넌스-및-스케줄)). 배포는 `GET /v1/health`와, 키로 `GET /v1/caps/policy`가 되는지 먼저 확인합니다.
4. 상태 페이지(상단 바의 데이터 소스)에서 Caps API가 연결되어 있는지, 버전과 시간대를 확인합니다([8.6](#86-caps-api를-설정하지-않았거나-연결할-수-없을-때)).
5. **Antigravity 통제 > 한도 정책 > 정책 편집**에서 한도를 정합니다. 저장하면 바뀐 항목만 Caps API 정책(`PUT /v1/caps/policy`)으로 보내고, 화면은 Caps API 정책을 그대로 보여 줍니다.
6. 상단 **집행** 카드에서 **자동 정지** 또는 **수동 검토**를 고릅니다. 자동 정지면 Caps API가 한도를 넘은 사람을 정지하고, 수동 검토면 검토 대기열에 올립니다.

### 8.3 화면별 동작

| 화면, 버튼 | 동작 (Caps API 호출) |
|---|---|
| Antigravity 통제: 상태, 사용자별 사용량과 한도 | Caps API 정책(`GET /v1/caps/policy`), 사람별 행(`GET /v1/caps/users`), 사용량(`/v1/usage/*`)을 합쳐 상태, 사용률, 복원 시각을 표시. 사용 로그 수집 여부는 최근 30일(`GET /v1/usage/users?surface=antigravity`)로 판단하므로, 새 정산 기간 첫날처럼 이번 기간 사용량이 0이어도 "로그 없음" 경고를 띄우지 않고 마지막 활동 시각과 최근 30일 요청·사용자 수를 보여 줌 |
| Antigravity 통제: 기간 선택(현재 정산 기간, 최근 30일, 최근 90일, 최근 6개월 중 월 선택) | 과거 기간은 Caps API `GET /v1/usage/users?surface=antigravity`를 그 기간으로 읽어 사람별·모델별 토큰, 요청 수, 정가 기준 추정 비용을 표시(읽기 전용, API는 최근 24개월까지). 이번 기간에 사용량이 없으면 **최근 30일 보기**, **`YYYY-MM` 보기**(지난달) 버튼을 보여 줌 |
| Antigravity 통제: 마지막 집행 | Caps API 감사 로그 `GET /v1/audit-logs?action=caps.enforce`의 최신 항목(시각, 결과, 시험 실행 여부). 스케줄러 카드의 마지막 실행도 같은 값 |
| 예외 규칙(항상 허용, 개별 한도, 항상 차단) | 허용·개별 한도: `PUT /v1/caps/users/{email}`(허용이면 차단 해제도). 항상 차단: 차단 규칙과 `POST /v1/users/{email}/block`. 삭제: `DELETE /v1/caps/users/{email}` 또는 `POST /v1/users/{email}/unblock` |
| 사용자 화면의 Antigravity 허용, 차단 | 허용: 정산 기간 끝까지 허용 규칙과 차단 해제. 차단: 차단 규칙과 차단 |
| 검토 대기열(D3) | 정지 승인: `POST /v1/users/{email}/block`(다음 초기화까지). 이번 기간 허용: 기간 끝까지 허용 규칙 |
| 지금 집행 실행 | `POST /v1/caps/enforce`에 `dryRun: false`를 항상 명시(Caps API 기본값은 시험 실행) |
| 집행 카드 | Caps API 정책(집행 방식, 차단 대상 서비스, 서지 가드), 프로젝트 한도, 이전 릴리스 엔진이 남긴 항목(예: 거부 정책 `ai-control-plane-caps`)이 있는지 |
| 관리 감사 로그 | Caps API 감사 로그(`GET /v1/audit-logs`) |
| 월간 사용 리포트 | Caps API 정산 장부(`GET /v1/billing/users`). 달의 경계는 Caps 정책의 정산 기간과 초기화 시간대를 따름. Antigravity 사용 기록이 있는 사람만 싣고, 다른 서비스만 쓴 사람(예: 토큰 없이 요청 수만 있는 Gemini Enterprise 행)은 뺌. 그 달이 비어 있으면 **`YYYY-MM` 리포트 보기**(지난달) 버튼을 보여 줌 |
| 정산 기간 미리 보기 | 편집 중인 값을 Caps 정책의 정산 기간 규칙과 초기화 시간대로 계산(데이터 조회 없음) |
| 비용 정산 > 월 예산 | 조직 단위 예산(D4)은 AI Control Plane에 저장. 프로젝트 예산은 Caps 프로젝트 한도(`PUT /v1/caps/projects/{id}`)로 동기화: 알림 예산은 `notify`, 하드 캡은 **하드 캡 관리**(`governance.antigravity.spend_caps`)를 켰을 때만 `hard_cap` |
| 비용 정산 > 프로젝트 하드 캡 | 조회 `GET /v1/caps/projects`, 적용 `PUT /v1/caps/projects/{id}`(`apply: true`), 해제 `POST /v1/caps/projects/{id}/lift` |
| 비용 정산(진행 중인 달) | Caps API `GET /v1/billing/users`에 조직 단위, 좌석 비용, 월 마감을 더함. 마감한 달은 저장된 스냅샷 |
| 사용자 및 액세스: 전체 AI 접근 차단, 복원 | 차단: 모든 AI 서비스에 Caps API 차단과 대시보드 로그인 차단. 복원: 차단 해제와 로그인 허용(이전 릴리스가 뺀 역할도 돌려줌) |

Caps API 프로젝트 하드 캡은 그 프로젝트의 모든 주체를 막습니다(서비스 계정은 제외할 수 있음, [8.8](#88-서비스-계정-차단할-서비스-저장-전-미리-보기-v2100-caps-api-190-이상)). 그래서 예산 저장은 관리자가 하드 캡 관리를 켜지 않는 한 하드 캡을 만들지 않습니다.

### 8.4 AI Control Plane에 남는 로직 (D1, D3, D4)

다음 세 가지는 Caps API에 없는 동작이라 AI Control Plane이 BFF 로직으로 계산하고, 실행은 Caps API의 차단·해제로 합니다.

- **크레딧 예산(D1)**: 주간 무료 크레딧(월 크레딧 ÷ 4), 개인 월 추가 결제 한도, 라이선스 등급별 월 크레딧(`credit_by_tier`)을 Caps API 사용량으로 계산합니다. 한도를 다 쓰면 다음 복원 시각까지 `POST /v1/users/{email}/block`(`until`)을 보내고, 풀어야 하면 `unblock`을 보냅니다.
- **검토 대기열(D3)**: 수동 검토 모드에서 한도를 넘은 사람을 대기열에 올리고, 관리자가 정지를 승인하면 Caps API로 차단합니다.
- **조직 단위 예산(D4)**: 조직 CSV 트리([7.12](#712-비용-정산-사람프로젝트조직))로 Caps API 정산 금액을 합산하고, 소진되면 정지·검토·알림 조치를 같은 차단·검토 경로로 실행합니다. 프로젝트 라벨로만 귀속된 금액은 정지나 검토를 일으키지 않습니다. 임계값 알림(기본 50·80·100%)은 유지보수 틱이 같은 Caps API 금액으로 계산해 거버넌스 웹훅(Slack 또는 Google Chat만)에 월 1회 보냅니다. 웹훅이 메시지를 받은 뒤에만 기록하므로 전송에 실패하면 다음 틱에 다시 보냅니다. Caps API가 없으면 알림 작업은 건너뛰고 유지보수 상태에 이유를 남깁니다.

### 8.5 비용 기준

- Caps API가 주는 사람별 비용은 **정가 기준 추정**입니다(Caps API에 계약 단가를 넣었으면 그 단가). 화면은 이 금액 옆에 "정가 기준 추정"을 표시합니다.
- 크레딧·할인이 반영된 **실청구액**은 결제 내보내기를 읽는 비용 및 FinOps 화면([7.8](#78-비용-및-finops))에 그대로 있습니다. 두 숫자는 다를 수 있습니다.

### 8.6 Caps API를 설정하지 않았거나 연결할 수 없을 때

- `CAPS_API_BASE_URL`과 API 키가 없으면 다음 화면은 `HTTP 503`, 코드 `caps_api_not_configured`와 조치 안내로 답합니다: Antigravity 통제(상태, 규칙, 검토, 지금 집행 실행, 집행 카드, 감사 로그), 월 예산, 프로젝트 하드 캡, 비용 정산의 진행 중인 달, 사용자 화면의 접근 조치.
- 개요, 사용자, 모델처럼 여러 소스를 합치는 화면은 계속 동작하고, Antigravity 부분에만 `caps_api_not_configured` 경고를 표시합니다.
- 사용자 화면의 접근 상태는 모두 Caps API 행에서 옵니다: `active`·`over_cap` → 허용, `suspended` 또는 기한이 있는 수동 차단 → 한도 정지, `block` → 차단, 행 없음 → 허용. Caps API를 읽지 못하면 `UNKNOWN`(사유 `CAPS_API_UNAVAILABLE`)입니다.
- `GET /api/v1/health`에는 Caps API 점검과 `capsApi` 객체(`configured`, `reachable`, `version`, `timezone`, `timezoneMismatch`; 관리자 호출 시 `workspaceTimezone`, `hubProject`, `hubRegion`, `serviceName` 추가)가 있습니다. `GET /api/v1/bootstrap`은 마지막 점검 결과로 같은 객체를 줍니다.
- Caps API는 자체 워크스페이스 시간대로 날짜만 셉니다. AI Control Plane의 `WORKSPACE_TIMEZONE`과 다르면 관리자 접속 시 시간대 불일치 모달이 세션당 한 번 자동으로 열려 1-클릭으로 Caps API(`POST /api/v1/system/caps-timezone`, Caps API `v1.7.2+`) 또는 워크스페이스 시간대를 맞출 수 있으며, 구버전 Caps API에서는 복사 가능한 `gcloud` 명령과 다시 확인 버튼을 안내합니다. 모달을 닫아도 불일치가 남아 있으면 상단 알림 바와 데이터 소스 상태 패널의 **지금 맞추기** 버튼으로 언제든 다시 열 수 있습니다.
- Antigravity 통제 화면의 정산 기간, 초기화 시각, 마지막 활동·집행 시각은 Caps 정책의 초기화 시간대(`reset_timezone`)로 표시합니다. 예를 들어 `Asia/Seoul`이면 초기화가 `00:00 KST`로 보입니다.
- 토큰 단가는 Caps API 가격표(`GET /v1/pricing`)를 쓰며 정책 및 운영 탭에 "Caps API 가격표 · 모델 N개"로, 사용량 출처는 "Caps API"로 표시합니다.

### 8.7 이전 릴리스에서 없어진 것

- AI Control Plane 자체 집행 엔진: 허용 정책 마커 교체(`iam_allow_swap`), IAM 거부 정책 작성기, 집행 Cloud Run 작업, 집행용 Cloud Scheduler, 실시간 Pub/Sub 사용 이벤트, Cloud Billing 지출 상한 엔진, 한도 드릴(`scripts/caps_drill.py`).
- 예전 진입점(스케줄러 OIDC 토큰으로 부르는 `POST /api/v1/governance/antigravity/enforce`, `POST /api/v1/governance/antigravity/usage-event`, 일괄 정지 `/cap`, 마커 역할 생성 `/setup`)은 `410 Gone`으로 답합니다. 이전 배포가 남긴 스케줄러와 구독은 [14.3](#143-업그레이드)의 `scripts/acp_freeze_enforcement.sh --delete`로 지웁니다.

### 8.8 서비스 계정, 차단할 서비스, 저장 전 미리 보기 (v2.10.0, Caps API 1.9.0 이상)

**차단할 서비스**: 한도에 포함하고 차단할 서비스를 Antigravity, Gemini Platform, Gemini Enterprise 중에서 고릅니다(정책 편집 또는 **설정 > 거버넌스 > 집행**). 하나 이상은 켜져 있어야 합니다.

**저장 전 미리 보기**: 누군가를 정지시킬 수 있는 변경은 영향을 확인해야 저장됩니다. 서버가 저장할 때 Caps API에 다시 물어 확인하므로 화면을 거치지 않은 요청도 똑같이 거부됩니다.

| 상황 | 동작 |
|---|---|
| 한도를 올리거나 서비스를 끄는 등 완화하는 변경 | 바로 저장 |
| 새로 정지되는 대상이 있음 | 사람과 서비스 계정 목록을 보여 주고 확인 후 저장. 확인한 뒤 대상이 늘면 다시 확인 |
| 영향을 판단할 수 없음(로그를 읽지 못함 등) | 정책, 그룹 한도, 프로젝트 한도는 저장하지 않음. 한 사람이나 한 서비스 계정의 한도는 "영향을 알 수 없음"을 확인하면 저장. 이번 기간 사용 기록이 전혀 없는 경우만은 수동 모드의 정책과 서비스 계정을 막지 않는 규칙에 한해 확인 후 저장 |
| 새 그룹에 한도를 함께 지정 | 그룹을 먼저 저장하고, 한도는 영향을 확인한 뒤 저장 |
| 여러 사람에게 한꺼번에 한도 지정 | 이미 그 한도를 넘은 사람은 건너뜀 |

**서비스 계정**: 사용자 목록에 별도 필터와 배지로 나타나며 사람 수, 라이선스, 정산 인원에는 들어가지 않습니다.

- 기본 동작은 **알림만**입니다. 기본 한도와 그룹 한도는 서비스 계정을 막지 않습니다.
- 상세 화면에서 계정별로 도달 시 동작(알림만, 검토 요청, 차단), 포함할 서비스, 서비스별 금액, 프로젝트별 금액, 종료일을 정합니다. 차단을 고르면 이 계정을 쓰는 프로젝트, 최근 24시간 요청 수, 마지막 사용 시각을 보여 주고 `BLOCK`을 입력해야 저장됩니다.
- **차단은 AI 서비스에만 적용됩니다.** 대시보드 로그인 차단이나 라이선스 작업은 서비스 계정에 없습니다.
- 프로젝트 하드 캡은 서비스 계정을 함께 막을지(차단, 제외) 저장할 때 고릅니다. 제외하면 같은 조직의 서비스 계정과 그 프로젝트의 에이전트가 계속 작동합니다. 조직 외부의 서비스 계정과 다른 프로젝트의 에이전트는 측정하지 않았으며 중단될 수 있습니다.

**보호된 계정**: 잠금 배지와 이유가 보이고 한도·차단 버튼이 없으며 서버도 거부합니다. Caps API의 실행 계정, Google 관리형 서비스 에이전트, Caps API에 등록한 계정, 그리고 이 대시보드의 실행 계정이 해당합니다. 대시보드는 배포할 때와 시작할 때 자기 실행 계정을 Caps API에 등록합니다. 등록이 확인되기 전에는 Gemini Platform 차단을 켤 수 없습니다. 이름이 같아도 다른 프로젝트의 계정은 보호하지 않습니다.

**무엇을 세고 무엇을 막는가**: 아래는 실제 Google Cloud 프로젝트에서 측정한 결과입니다. "미확인"은 측정하지 않았다는 뜻입니다.

| 호출 | 금액 집계 | 차단 |
|---|---|---|
| Gemini `generateContent`, 스트리밍 | 됨 | 됨(적용까지 약 2분) |
| OpenAI 호환 채팅, `predict` 임베딩 | 안 됨. 토큰 로그가 없어 "토큰 수가 없는 호출"로 건수만 표시 | 됨 |
| 이미지·동영상(Imagen, Veo, Gemini 이미지), 파트너 모델(Claude), Live API | 미확인 | 됨 |
| 배치 예측 | 안 됨. 토큰 로그를 찾지 못함 | **배치 예측 작업도 차단**을 켰을 때만 |
| 캐시 콘텐츠 생성(`cachedContents.create`) | 미확인 | 안 됨 |
| 튜닝 | 미확인 | 작업 생성이 막히지 않음(비용은 측정하지 않음) |
| 평가(`evaluateInstances`) | 미확인 | 안 됨(비용은 측정하지 않음) |
| 기본 설정의 Agent Engine이 하는 모델 호출 | 호출한 계정이 아니라 Google 서비스 에이전트로 기록 | 서비스 에이전트는 보호 대상이라 개별 한도 없음. 엔진에 전용 서비스 계정을 지정하면 그 계정에 한도를 걸 수 있음. 프로젝트 하드 캡에 도달해도 계속 작동함 |
| 에이전트 ID로 실행되는 엔진 | "에이전트 ID"로 표시 | 개별 한도 없음. 프로젝트 하드 캡에 도달하면 중단됨(서비스 계정을 제외한 하드 캡이면 계속 작동) |
| 호출자가 기록되지 않는 호출(API 키 등) | "ID 없음"으로 표시 | 개별 한도로 막을 수 없음. 프로젝트 한도 사용 |
| 차단된 사람이 서비스 계정으로 대신 호출(Token Creator 권한) | 그 서비스 계정으로 기록 | 안 됨. 서비스 계정을 막거나 권한을 회수해야 함 |

따라서 비용 한도는 AI 지출 전체의 상한이 아닙니다. 토큰 수가 없는 호출이 있으면 금액 옆에 **금액 일부 누락**이 표시됩니다.

**Caps API 1.8.x와 함께 쓸 때**: 기존 기능은 그대로입니다. 위의 새 항목은 숨기고 업그레이드 안내를 보여 줍니다. Gemini Platform 차단은 새로 켤 수 없고, 이미 켜져 있으면 유지됩니다. Caps API를 1.9.0 미만으로 되돌리기 전에는 **배치 예측 작업도 차단**을 끄고 집행이 한 번 끝날 때까지 기다리세요. 이전 버전은 그 권한이 든 거부 정책을 읽지 못합니다. 되돌려도 안전한지는 Caps API의 `GET /v1/caps/rollback-check`가 알려 줍니다.

### 8.9 한도 증액 요청, 여러 그룹의 한도, Google이 기록한 금액 (v2.11.0, Caps API 1.10.0 이상)

**한도 증액 요청**(**검토 및 접근**): 열린 요청 수가 배지로 보입니다. 관리자는 금액을 바꿔 승인하거나, 메모와 함께 거절하거나, 취소합니다. **이번 주기만**으로 승인하면 초기화 후 이전 한도로 돌아갑니다. 이미 처리된 요청을 다시 누르면 목록을 새로 읽습니다. 신청은 Caps API의 `POST /v1/cap-requests`로 받습니다(사내 포털 연동). 이 콘솔에는 사용자가 직접 신청하는 화면이 없습니다.

**여러 그룹에 속한 사람**(정책 편집): 우선순위가 높은 그룹의 한도를 쓸지, 속한 모든 그룹 중 **가장 낮은 한도**를 쓸지 고릅니다. 어느 쪽으로 바꾸든 영향을 미리 보고 확인해야 저장됩니다.

**경고 단계**(정책 편집): 본인 사용 현황의 경고 비율을 1~5개 정합니다. 비우면 기본값(75%, 90%)입니다.

**사용량 화면**: Google이 로그에 기록한 금액과 WTU, 실패한 호출 수가 함께 보입니다. 실패한 호출은 요청 수와 금액에 넣지 않습니다. 계약 단가를 넣은 모델은 계약 단가로 계산합니다.

**WTU 풀**: 모두에게 적용되는 다음 초기화 시각 하나를 표시 시간대와 함께 보여 줍니다. 새 주기의 사용이 아직 없어 추정한 시각이면 추정이라고 표시합니다.

**BigQuery 없이 설치한 Caps API**: Gemini Enterprise 요청 수를 볼 수 없고 조회 기간이 로그 보존 기간까지라는 안내가 나옵니다.

**안정성·보안 강화 (v2.11.2, Caps API 1.10.2 권장)**: Cloud Run 호출자 IAM(`run.managed.requireInvokerIam`) 환경의 런타임 `CapsClient` ID 토큰(`X-Serverless-Authorization`) 자동 전달, 전체 리소스 CMEK(`--kms-key auto`), 격리된 빌드 버킷, AI Analyst·뷰어 RBAC·키 기반 HMAC 익명화 강화, IAM 묘비 없는 안전 제거(`teardown.sh`)를 반영했으며 `scripts/deploy.sh` 자동 업그레이드 핀을 `Caps API 1.10.2`로 맞췄습니다. 시간대 동기화(`POST /api/v1/system/caps-timezone`) 역시 Caps API 1.9.0 이상에서 영향 미리보기 확인을 거칩니다.

---

## 9. 설정 구조 (config.yaml, 환경 변수, 화면 설정)

### 9.1 로딩 순서

뒤의 값이 앞의 값을 덮어씁니다.

1. 내장 기본값
2. `config.yaml` (`CONFIG_PATH`로 경로 지정 가능)
3. `config.local.yaml` (같은 디렉터리, 선택, Git 제외)
4. 환경 변수 (`scripts/deploy.sh`가 `deploy.env`로 설정)
5. 화면에서 저장한 설정 (설정 버킷)

화면에서 바꾼 항목에는 "변경됨" 표시가 붙고, 섹션별로 **기본값으로 재설정**할 수 있습니다. 배포가 정하는 항목(`security.auth_mode`, `iap_audience`, `google_client_id`, `public_base_url`, `sign_in_bridge_url`, `bridge_return_url`, `guest_access`, `guest_redact_terms`와 `governance.antigravity.scheduler_invokers`, `deny_policy_id`, 그리고 `caps_api.*`)은 화면에서 바꿀 수 없고 설정 파일이나 환경 변수로만 바꿉니다.

### 9.2 주요 설정

| 섹션 | 키 | 설명 |
|---|---|---|
| `product` | `name`, `tagline` | 제품명과 태그라인(화이트라벨) |
| `branding` | `organization_name`, `logo_url`, `accent_color`, `default_locale`, `default_theme` | 조직 아이덴티티. 로고는 HTTPS URL 또는 `/assets/` 경로 |
| `workspace` | `project_id`, `projects`, `scan_all_projects`, `quota_project_id`, `timezone`, `default_range_days`, `audit_dataset` | 대표·연동 관제 프로젝트, 자동 탐지 여부, 기본 조회 조건 |
| `workspace` | `scope_type`(`projects` 기본 / `folder` / `organization`), `scope_ids`, `scope_max_projects`(기본 500), `scope_filter`, `audit_project`, `license_max_pages` | 폴더·조직 범위와 중앙 감사 데이터셋([7.12](#712-비용-정산-사람프로젝트조직)) |
| `workspace.billing` | `project_id`, `dataset`, `table`, `account_id` | 결제 내보내기 위치 |
| `workspace` | `discovery_engine_locations`, `agent_engine_regions`, `telemetry_datasets` | API 조회 위치와 추가 텔레메트리 데이터셋 |
| `security` | `auth_mode`, `admins`, `allowed_users`, `google_client_id`, `public_base_url`, `session_hours`, `sign_in_bridge_url`, `bridge_return_url`, `iap_audience`, `mask_pii_for_viewers`, `guest_access`, `guest_redact_terms` | 인증과 권한 |
| `storage` | `backend`, `gcs_bucket`, `gcs_object`, `file_path` | 설정 저장소 |
| `bigquery` | `max_bytes_billed` | 쿼리당 비용 상한(기본 20 GB) |
| `ai_engine` | `default_model`, `models`, `fallback_models`, `discover_models`, `restrict_to_allowed`, `location` | AI 애널리스트와 급증 분석 모델 |
| `modules` | 모듈 ID별 `true`/`false` | 모듈 켜고 끄기 |
| `model_catalog` | `auto_enable_new_models`, `disabled_models`, `excluded_sku_patterns`, `ai_grouping` | 모델 추적 정책 |
| `gateway` | `services` | Agent Gateway에서 관제할 서비스 |
| `agent_lifecycle` | `idle_days`, `deprecation_days` | 휴면과 폐기 권고 기준 |
| `finops` | `spike_threshold_pct`, `spike_min_delta` | 비용 급증 기준 |
| `pricing` | `currency`, `sync_time`(기본 `00:00`), `sync_timezone`, `model_aliases`, `model_overrides`, `alert_price_change_pct`, `alert_fx_change_pct`, `public_sources`, `fx_sources` | 공식 단가·환율 동기화와 토큰 기반 추정 비용 |
| `governance.antigravity` | `cap_model`(`period` 기본 / `credit_budget`). 기간 방식: `period`(`daily` / `weekly` / `monthly` 기본 / `custom` / `all`=최근 90일), `window`(`calendar` 기본 / `rolling`), `reset_day`(기본 `1`), `reset_weekday`(기본 `0`=월요일), `reset_time`(기본 `00:00`), `reset_timezone`(비우면 작업 공간 시간대), `cycle_days`, `cycle_start`, `cost_cap`·`token_cap`·`request_cap`(`0`=끔), `currency`. 크레딧 방식: `credit_per_user_month`, `credit_source`(`license` 기본)·`credit_by_tier`, `paid_budget_month`(-1 제한 없음, 0 크레딧만), `org_paid_budget_month`, `credit_model_prefixes`. 공통: `enforcement_mode`(`manual` 기본 / `auto`), `webhook_url`, 집행 방식 `enforcement_backend`(`iam_deny` 기본 / `notify_only`)·차단할 서비스 `deny_antigravity`(기본 켜짐)·`deny_ge_app`·`deny_agent_platform`·`block_batch_prediction`(`on` / `off`, 비우면 Caps API 값)·`service_account_caps`(`explicit_only` 알림만 / `inherit` 사람과 같이 차단, 비우면 Caps API 값, [8.8](#88-서비스-계정-차단할-서비스-저장-전-미리-보기-v2100-caps-api-190-이상))·`surge_guard_min`·`surge_guard_ratio`, `spend_caps`(프로젝트 하드 캡 허용, [8.3](#83-화면별-동작)), 배포 설정 `scheduler_invokers`. 한도와 정산 기간 값은 저장할 때 Caps API 정책과 동기화되고, 화면은 Caps API 정책을 보여 줍니다([8.2](#82-시작하기)) | Antigravity 한도 정책 |
| `chargeback` | `allocation_mode`(`credit_share` 기본 / `list`), `project_unit_label`, `seat_prices`, `close_dataset` | 비용 정산([7.12](#712-비용-정산-사람프로젝트조직)) |
| `telemetry` | `discovery.*`, `ai.*`(`model` 기본 `gemini-4-argon`), `inference.*`, `routing.*`(데이터셋 `telemetry_routed`, 샘플링, 최소 심각도, 보존 기간, 일일 GiB 한도) | 텔레메트리 확장 |
| `caps_api` | `base_url`(`CAPS_API_BASE_URL`), `read_timeout_seconds`(15), `write_timeout_seconds`(180), `max_retries`(2, 멱등 GET만·타임아웃은 재시도 안 함), `cache_ttl_seconds`(60), `stale_ttl_seconds`(3600), `swr_ttl_seconds`(600) | Caps API 연결. 키는 설정에 두지 않고 환경 변수 `CAPS_API_KEY`(Secret Manager 마운트)로만 읽습니다. 화면에서 바꿀 수 없습니다. |
| `analyst` | `max_bytes_billed`, `max_rows`, `allow_viewers` | AI 애널리스트 쿼리 상한(기본 10 GB, 500행), 뷰어 사용 허용 여부(기본 `false`) |

### 9.3 환경 변수

`scripts/deploy.sh`가 Cloud Run에 설정하는 값과 직접 실행할 때 쓰는 값입니다.

| 변수 | 대응 설정 |
|---|---|
| `PROJECT_ID`, `QUOTA_PROJECT_ID` | `workspace.project_id`, `workspace.quota_project_id` |
| `SCAN_PROJECTS`, `SCAN_ALL_PROJECTS` | `workspace.projects`(쉼표 구분), `workspace.scan_all_projects`(`true`/`false`) |
| `SCOPE_TYPE`, `SCOPE_IDS`, `AUDIT_PROJECT` | `workspace.scope_type`, `workspace.scope_ids`(쉼표 구분), `workspace.audit_project` |
| `AUDIT_DATASET_ID` | `workspace.audit_dataset` |
| `BILLING_PROJECT_ID`, `BILLING_DATASET_ID`, `BILLING_TABLE_ID`, `BILLING_ACCOUNT_ID` | `workspace.billing.*` |
| `WORKSPACE_TIMEZONE` | `workspace.timezone` |
| `DISCOVERY_ENGINE_LOCATIONS`, `AGENT_ENGINE_REGIONS` | 쉼표 구분 목록 |
| `DISABLED_MODULES` | 쉼표로 구분한 모듈을 끔(`modules.<모듈 ID>: false`) |
| `ORGANIZATION_NAME`, `PRODUCT_NAME`, `DEFAULT_LOCALE` | `branding.organization_name`, `product.name`, `branding.default_locale` |
| `AUTH_MODE`, `ADMIN_EMAILS`, `ALLOWED_USERS` | `security.auth_mode`, `security.admins`, `security.allowed_users` |
| `GOOGLE_OAUTH_CLIENT_ID`, `GOOGLE_OAUTH_CLIENT_SECRET` | Google 로그인(OAuth 클라이언트 방식). 보안 비밀은 Secret Manager로 주입 |
| `GOOGLE_OAUTH_REDIRECT_URI`, `GOOGLE_OAUTH_START_URL` | OAuth 리디렉션 URI와 인가 시작 주소 재정의(고급) |
| `OAUTH_CONNECT_SECRET` | 화면에서 연결하는 OAuth 클라이언트 보안 비밀을 담을 Secret Manager 시크릿(`projects/PROJECT_ID/secrets/NAME`) |
| `ADMIN_INITIAL_PASSWORD` | 기본 `admin` 계정의 초기 비밀번호(Secret Manager로 주입). 없으면 이 계정은 비밀번호로 로그인할 수 없습니다(Cloud Run에는 기본 비밀번호가 없습니다). `acp-init-`으로 시작하는 값(설치기가 만든 값)이나 `admin`은 첫 로그인 때 변경을 강제합니다. |
| `ALLOW_DEFAULT_ADMIN_PASSWORD` | 로컬 개발 전용. `true`이고 `ADMIN_INITIAL_PASSWORD`가 없을 때만 `admin`/`admin` 첫 로그인을 허용합니다(변경 강제). Cloud Run(`K_SERVICE`)에서는 무시됩니다. |
| `PUBLIC_BASE_URL`, `SESSION_HOURS`, `SESSION_SECRET` | 대시보드 공개 주소, 세션 시간, 세션 서명 키(Secret Manager로 주입, 32자 이상) |
| `SIGN_IN_BRIDGE_URL`, `BRIDGE_RETURN_URL` | 로그인 브리지 주소(대시보드 쪽), 돌아갈 대시보드 주소(브리지 쪽) |
| `IAP_AUDIENCE` | IAP 서명 헤더의 audience. `AUTH_MODE=iap`에서 필수입니다: 없으면 Cloud Run에서는 기동하지 않고, 그 밖에서는 모든 IAP 로그인을 거부합니다. |
| `IAP_ACCESS_RESOURCE`, `IAP_ORG_DOMAIN`, `IAP_OAUTH_CLIENT` | 화면에서 관리하는 IAP 리소스(로그인 브리지), 조직 기본 도메인, IAP OAuth 클라이언트 종류(배포가 설정) |
| `GUEST_ACCESS`, `GUEST_REDACT_TERMS` | `security.guest_access`, `security.guest_redact_terms` |
| `SETTINGS_BUCKET` | `storage.gcs_bucket` |
| `SCHEDULER_INVOKERS` | `governance.antigravity.scheduler_invokers`: 스케줄러 경로(유지관리, 단가 동기화, 라우팅 점검)를 OIDC 토큰으로 호출할 수 있는 서비스 계정(쉼표 구분) |
| `RUNTIME_SERVICE_ACCOUNT` | 이 배포의 런타임 서비스 계정. 유지관리, 단가 동기화, 라우팅 점검 경로에서 추가로 허용합니다(없으면 Cloud Run 메타데이터 서버 값). |
| `CAPS_API_BASE_URL` | `caps_api.base_url`: Caps API 주소(https. 루프백 주소의 http는 로컬 테스트에서만) |
| `CAPS_API_KEY` | Caps API 키. 설정 파일이 아니라 환경 변수로만 읽습니다(Cloud Run에서는 시크릿 `SERVICE_NAME-caps-api-key` 마운트). 로그와 화면에 남기지 않습니다. |
| `MAINTENANCE_MONITOR` | `1`이면 로컬 실행(`AUTH_MODE=local`)에서도 인스턴스 안 유지관리 모니터를 시작합니다. 기본은 시작하지 않아, 로컬 실행이 운영 중인 설정 버킷을 건드리지 않습니다. |
| `PRICING_CURRENCY`, `PRICING_SYNC_TIME` | `pricing.currency`, `pricing.sync_time` |
| `TELEMETRY_AI_MODEL`, `TELEMETRY_DATASET`, `TELEMETRY_DATASET_LOCATION` | `telemetry.ai.model`, `telemetry.routing.dataset`, `telemetry.routing.dataset_location` |
| `AI_DEFAULT_MODEL`, `AI_LOCATION` | `ai_engine.default_model`, `ai_engine.location` |
| `HOST`, `PORT` | `server.host`, `server.port` |
| `CONFIG_PATH`, `LOG_LEVEL` | `config.yaml` 경로, 로그 수준(기본 `INFO`) |

`workspace.project_id`가 비어 있거나 `your-`로 시작하면 데이터 API는 `not_configured`를 반환하고 화면에 설정 안내가 나옵니다.

### 9.4 화면 설정

| 탭 | 내용 |
|---|---|
| 일반 | 제품명, 조직명, 로고, 강조 색상, 기본 언어와 테마 |
| 액세스 제어 | 승인된 계정과 역할, 접근 요청 승인과 거절, ID/비밀번호 계정, Google 로그인(IAP) 허용 목록, Google OAuth 클라이언트 연결 |
| 워크스페이스 및 데이터 소스 | 프로젝트, 워크스페이스 범위(프로젝트·폴더·조직 검색 선택), 시간대, 감사 로그 데이터셋, 결제 내보내기, API 위치, 데이터 소스 상태 |
| 모듈 | 모듈 켜고 끄기(즉시 모든 사용자에게 적용) |
| 모델 카탈로그 | 새 모델 자동 추적, 모델별 추적 끄기 |
| AI 엔진 | 기본 모델, 대체 모델 순서, 허용 모델, 연결 테스트 |
| 데이터 수집 및 비용 | 공식 단가·환율 동기화 시각 및 통화, 모델 단가·별칭 재정의, 텔레메트리 탐지 한도, Gemini 텔레메트리 분석 설정, 필드 힌트 및 서비스 표시 이름, BigQuery 라우팅 비용 제어 정책 |
| 거버넌스 정책 | Antigravity 한도 정책(한도 방식, 정산 기간, 집행 모드, Caps API 정책과 동기화), 집행 방식(거부 정책, 알림만)과 프로젝트 하드 캡, 웹훅, AI 애널리스트 제한, 에이전트 수명 주기, 비용 급증 기준 |
| 비용 정산 | 배부 방식, 조직 단위를 나타내는 프로젝트 라벨, 에디션별 좌석 단가, 월 마감 사본 BigQuery 데이터셋 |
| 정보 | 버전, 워크스페이스 프로젝트, Cloud Run 서비스와 리비전, 설정 저장소 영속 여부와 마지막 변경, 데이터 처리 방식 |

---

## 10. Terraform으로 배포 (선택)

인프라를 코드로 관리하는 조직을 위해 `terraform/`을 제공합니다. IAP 방식(`auth_mode = "iap"`)으로 서비스 계정, 최소 권한 IAM, 필요한 API, 비공개 설정 버킷, Cloud Run, Cloud Run 직접 IAP를 만들고, 대시보드에 Caps API 주소(`caps_api_base_url`)와 키 시크릿(`caps_api_key_secret`, `CAPS_API_KEY`로 마운트)을 설정합니다. 집행 작업, 집행 스케줄러, Pub/Sub 사용 이벤트, 조직 Deny 역할은 만들지 않으며, 이전 버전 모듈이 만든 그 리소스는 `removed {}` 블록으로 Terraform 상태에서 정리합니다. Google provider 7.x가 필요합니다. Caps API 키 시크릿은 Terraform이 만들지 않으므로 먼저 만들어 둡니다(`scripts/deploy.sh`가 만든 시크릿을 써도 됩니다). Google 로그인 방식과 그 시크릿, 유지관리 스케줄러는 `scripts/deploy.sh`만 만들고, 감사 로그 싱크, Data Access 로그, Gemini Enterprise 로그는 `scripts/prepare.sh`로 켭니다. 커스텀 역할(라이선스 읽기, Agent Gateway 관리, Gemini Enterprise 기능 관리 `CustomAiControlPlaneGeFeatureManager`)과 연동 프로젝트·워크스페이스 범위의 권한도 만들지 않습니다. 기능 관리 역할이 없으면 기능 매트릭스는 읽기만 됩니다. 라이선스 읽기 역할이 없으면 Gemini Enterprise 좌석이 보이지 않습니다([14.5](#145-gemini-enterprise가-다른-프로젝트에-있을-때)).

```bash
# 1. 이미지 빌드
gcloud artifacts repositories create ai-control-plane --repository-format=docker --location=REGION --project=PROJECT_ID
gcloud builds submit --project=PROJECT_ID --region=REGION \
  --tag REGION-docker.pkg.dev/PROJECT_ID/ai-control-plane/ai-control-plane:2.11.2 .

# 2. 변수 파일 작성 후 적용 (terraform.tfvars는 Git 제외)
cd terraform
cp terraform.tfvars.example terraform.tfvars
terraform init
terraform plan
terraform apply
```

| 주요 변수 | 기본값 | 설명 |
|---|---|---|
| `project_id`, `region`, `service_name` | -, `us-central1`, `ai-control-plane` | 배포 위치와 서비스 이름 |
| `container_image` | - | 빌드한 이미지 |
| `audit_dataset_id`, `billing_*`, `quota_project_id` | `ge_analytics` 등 | 데이터 소스 |
| `organization_name`, `product_name`, `default_locale`, `workspace_timezone` | `Your Organization`, `AI Control Plane`, `en`, `UTC` | 표시 |
| `discovery_engine_locations`, `agent_engine_regions` | `["global"]`, `["us-central1"]` | API 위치 |
| `auth_mode`, `enable_iap`, `iap_members`, `iap_audience` | `iap`(`iap` 또는 `auto`만 허용), `true`, `[]`, 자동 계산 | 인증 |
| `admin_emails` | `[]` | 관리자 |
| `ai_default_model`, `ai_location` | `gemini-3.8-flash`, `global` | AI 엔진 |
| `grant_project_iam_admin` | `false` | 런타임 서비스 계정에 `roles/resourcemanager.projectIamAdmin` 부여(스크립트의 `GRANT_PROJECT_IAM_ADMIN`과 같은 기본값) |
| `enable_governance_actions` | `false` | `grant_project_iam_admin`의 이전 이름. `true`이면 계속 같은 역할을 부여합니다 |
| `caps_api_base_url` | - | 먼저 설치한 Caps API 주소(`CAPS_API_BASE_URL`) |
| `caps_api_key_secret` | - | Caps API 키를 담은 Secret Manager 시크릿 이름. 런타임 서비스 계정이 이 시크릿만 읽고 `CAPS_API_KEY`로 마운트됩니다. |
| `public_base_url` | `""`(run.app 주소) | 부하 분산기 주소 등 대시보드 공개 주소. 지정하면 `PUBLIC_BASE_URL`로 설정됩니다. |
| `enable_optional_apis` | `true` | Cloud Trace, Model Armor, Network Services, Network Security, Cloud Billing Budget API도 켜기. 조직 정책이 막으면 `false` |
| `settings_bucket_name`, `settings_bucket_location` | `""`(`PROJECT_ID-control-plane-settings`), `""`(`region`) | 설정 버킷. 기본 이름이 `scripts/deploy.sh`(`PROJECT_ID-SERVICE_NAME-settings`)와 다릅니다. |
| `cpu`, `memory`, `min_instances`, `max_instances`, `ingress` | `1`, `1Gi`, `0`, `3`, `INGRESS_TRAFFIC_ALL` | 런타임 리소스 |

출력값: `service_url`, `service_account_email`, `settings_bucket`, `iap_audience`. 제거된 변수(`enforcement_backend`, `deny_attachment`, `enforcement_job_region`, `enforcement_schedule`, `grant_org_roles`, `realtime_enforcement`)와 출력(`enforcement_job`, `enforcer_service_account_email`, `usage_events_subscription`, `organization_role_commands`)은 `terraform.tfvars`와 참조에서 지웁니다. 조직이 없는 프로젝트는 OAuth 클라이언트를 코드로 만들 수 없으므로 처음 한 번 Cloud Run 콘솔의 보안 탭에서 IAP를 켠 뒤 적용합니다.

---

## 11. 로컬에서 실행

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

cp config.local.yaml.example config.local.yaml   # project_id 등 실제 값 입력 (Git 제외)
gcloud auth application-default login            # 본인 계정으로 실제 데이터 조회

python3 src/backend_server.py
```

`http://127.0.0.1:8088`에 접속합니다. 로컬 모드(`auth_mode: auto`, Cloud Run 밖)에서는 이 컴퓨터(루프백 주소)에서 접속한 경우만 관리자로 허용합니다. 로컬에서도 화면에는 연결한 프로젝트의 실제 데이터만 표시됩니다. 설정은 `data/settings.json`(Git 제외)에 저장됩니다. 한도 화면을 쓰려면 `CAPS_API_BASE_URL`과 `CAPS_API_KEY`를 환경 변수로 줍니다. `AUTH_MODE=local`에서는 인스턴스 안 유지관리 모니터를 시작하지 않으므로(운영 중인 설정 버킷 보호), 필요하면 `MAINTENANCE_MONITOR=1`을 줍니다.

컨테이너로 실행(이미지가 뜨는지 확인용):

```bash
docker build -t ai-control-plane .
docker run --rm -p 127.0.0.1:8080:8080 -e PROJECT_ID=my-project -e AUTH_MODE=local \
  -e GOOGLE_APPLICATION_CREDENTIALS=/creds/adc.json \
  -v "$HOME/.config/gcloud/application_default_credentials.json:/creds/adc.json:ro" \
  ai-control-plane
```

`curl http://127.0.0.1:8080/healthz`로 확인하면 `{"status": "ok"}`가 나옵니다. Cloud Run에서 가동 시간 확인(uptime check)을 걸 때는 `/health`를 씁니다. Cloud Run은 `z`로 끝나는 경로(`/healthz`)를 앱에 전달하지 않습니다. 컨테이너 안에서는 브라우저 요청이 루프백 주소로 보이지 않으므로 로컬 모드가 거부합니다. 대시보드는 위의 `python3` 실행이나 Cloud Run 배포로 씁니다. `-p 127.0.0.1:8080:8080`은 이 컴퓨터에만 포트를 엽니다.

---

## 12. 보안 모델

- **인증**: Google 로그인(브리지 또는 OAuth 클라이언트), IAP 서명 헤더(JWT) 검증, 로컬 개발용 루프백 관리자 중 하나를 씁니다. 루프백 관리자는 Cloud Run에서 거부되며, 익명 접속 모드는 없습니다. 세션은 목적별로 파생한 키로 HMAC-SHA256 서명한 토큰이며 `__Host-` 쿠키(HttpOnly, Secure, SameSite=Lax)에 담깁니다. 승인 목록에서 지운 계정의 세션은 즉시 무효가 됩니다.
- **권한**: admin과 viewer 두 역할입니다(데모용 guest는 [5.3](#53-게스트-접속-데모-전용)). 모든 쓰기 API는 관리자 전용이며, 예외는 OIDC 토큰으로 인증하는 스케줄러 경로뿐입니다([16.2](#162-api-계약)).
- **CSRF**: 이중 제출 쿠키(`__Host-cp_csrf`, HttpOnly, SameSite=Strict)와 `X-CSRF-Token` 헤더를 상수 시간 비교로 검증합니다. `Sec-Fetch-Site: cross-site` 쓰기 요청은 거부합니다. 스케줄러 경로(유지관리, 단가 동기화, 라우팅 점검)만 CSRF 대신 Google OIDC 토큰(발급자, 대상 주소, 이메일 확인, 허용된 서비스 계정)으로 인증합니다.
- **브라우저 보호**: nonce 기반 Content-Security-Policy(인라인 스크립트와 스타일 금지), `frame-ancestors 'none'`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, HTTPS에서 HSTS.
- **개인정보 최소화**: viewer에게 이메일을 서버에서 마스킹하고, Model Armor 원문과 업로드 파일명을 주지 않습니다. 호출자 IP의 마지막 옥텟을 가립니다. 로그에는 토큰, 쿠키, CSRF 값, 프롬프트 원문을 남기지 않고, 상위 서비스 오류 메시지는 따옴표 안의 값과 이메일 주소를 지운 뒤에만 기록합니다. viewer는 설정을 읽기 전용으로 보며 배포 식별자는 보이지 않습니다. viewer와 게스트는 집행 상태에서 프로젝트 하드 캡의 켜짐 여부만 보고, 프로젝트별 한도와 계획은 관리자만 봅니다. 사용자 상세의 조치 정보(`iam.actions`)도 viewer에게 주지 않습니다.
- **쿼리 안전성**: BigQuery 값은 모두 매개변수로 전달하고, 테이블과 컬럼 식별자는 정규식 검증 후에만 씁니다. 쿼리마다 `maximum_bytes_billed`를 적용합니다.
- **속도 제한**: 일반 요청은 로그인한 세션별 분당 600회(한 계정의 모든 세션 합계 분당 1,800회), AI 요청 분당 20회, 거버넌스 쓰기 분당 10회, 데이터 소스 강제 재점검 분당 6회, 로그인 시도 클라이언트별 분당 120회, 게스트 전체 AI 요청 분당 30회. ID/비밀번호 로그인은 계정별로 실패 횟수도 제한합니다(한 클라이언트에서 15분에 10회, 전체 1시간에 100회). 통제 항목 전체와 알려진 한계는 [docs/security.md](docs/security.md)에 있습니다. 모든 사용자가 Caps API 키 하나를 함께 쓰므로 Caps API 읽기는 캐시하고, 쓰기는 자동으로 재시도하지 않습니다.
- **에이전트 상세**: 프로젝트, 리전, 엔진 ID는 형식을 검증한 뒤 워크스페이스가 나열한 엔진과 대조하므로, 대시보드의 서비스 계정으로 목록에 없는 프로젝트나 엔진을 조회할 수 없습니다. 트레이스는 허용 목록에 있는 속성만 반환하고(프롬프트, 응답, 도구 인자·결과 제외), 다른 워크로드의 트레이스 ID는 "찾을 수 없음"으로 답합니다. 플레이그라운드는 관리자 전용이며 호출마다 감사 로그를 남깁니다.
- **IAM Deny 권한 없음**: 런타임 서비스 계정은 IAM Deny 역할과 `roles/iam.roleAdmin`이 없습니다. 차단(IAM 거부 정책)과 안전 게이트는 Caps API 한 곳에 있고, 거부 정책 쓰기 권한은 Caps API 집행 작업만 갖습니다([8장](#8-antigravity-사용자별-한도와-정지)). `roles/resourcemanager.projectIamAdmin`은 기본으로 부여하지 않습니다(`GRANT_PROJECT_IAM_ADMIN=true`일 때만, [6.6](#66-런타임-서비스-계정-권한)).
- **Caps API 키**: 범위를 제한한 키(`usage:read`, `caps:read`, `caps:write`, `users:write`, `models:read`, `admin` 없음)를 Secret Manager 시크릿 `SERVICE_NAME-caps-api-key`에 두고, 런타임 서비스 계정만 그 시크릿을 읽습니다. 키는 설정 파일, 설정 버킷, 화면 설정에 두지 않고 환경 변수 `CAPS_API_KEY`로만 읽으며, 배포가 발급할 때도 화면에 출력하지 않습니다. `Authorization` 헤더는 로그에 남기지 않고, Caps API 클라이언트는 TLS 1.2 이상과 https만 쓰며 리디렉션을 따르지 않습니다. 브라우저는 Caps API를 호출하지 않습니다.
- **비밀 정보**: 서비스 계정 키를 쓰지 않습니다. 세션 서명 키, 관리자 초기 비밀번호, OAuth 보안 비밀, Caps API 키는 Secret Manager에 있고, 고객 값은 `deploy.env`, `config.local.yaml`(둘 다 Git 제외) 또는 환경 변수에 둡니다. 컨테이너는 비루트 사용자(UID 10001)로 실행됩니다.

---

## 13. 비용

이 대시보드가 만드는 비용은 대부분 작습니다. 실제 금액은 사용량에 따라 다릅니다.

| 항목 | 비용이 생기는 지점 | 줄이는 방법 |
|---|---|---|
| Cloud Run | 요청을 처리하는 동안. 유지관리(기본 15분)도 인스턴스를 짧게 실행합니다. | `MIN_INSTANCES=0`(기본)이면 요청이 없을 때 인스턴스가 내려갑니다. `MAINTENANCE_SCHEDULE` 주기를 늘리면 호출이 줄어듭니다. |
| BigQuery | 화면 조회 쿼리 스캔량, 텔레메트리 라우팅 적재·보관 | 쿼리당 상한 `bigquery.max_bytes_billed`(기본 20 GB), 결과 캐시 120초, 감사 로그 테이블 파티션 만료, 라우팅 경로별 샘플링·보존 기간·일일 GiB 한도 |
| Cloud Logging | Data Access 감사 로그 수집량 | 필요한 서비스만 켜기(`ENABLE_DATA_ACCESS_LOGS`) |
| Cloud Build, Artifact Registry | 배포할 때 빌드 시간, 이미지 저장 | 오래된 이미지 정리 |
| Cloud Scheduler, Secret Manager, Cloud Storage | 유지관리 작업, 시크릿, 설정 파일 | 매우 적음 |
| Caps API | 사용량 집계, 집행 작업, 스케줄러, Pub/Sub 사용 이벤트(Caps API 배포의 비용) | Caps API 문서 참고 |
| Gemini on Gemini Platform | AI 애널리스트 질문, 급증 원인 분석, 텔레메트리 소스 분석, 에이전트 플레이그라운드(배포된 에이전트 실행) | 사용하지 않으면 비용 없음, 모듈이나 `telemetry.ai.enabled` 끄기 가능 |

감사 로그 테이블 보존 기간 제한 예(120일):

```bash
bq update --time_partitioning_expiration 10368000 PROJECT_ID:ge_analytics.discoveryengine_googleapis_com_gen_ai_user_message
bq update --time_partitioning_expiration 10368000 PROJECT_ID:ge_analytics.discoveryengine_googleapis_com_gemini_enterprise_user_activity
bq update --time_partitioning_expiration 10368000 PROJECT_ID:ge_analytics.modelarmor_googleapis_com_sanitize_operations
```

---

## 14. 운영과 문제 해결

### 14.1 데이터 소스 상태

상단 바의 **데이터 소스** 아이콘은 BigQuery 감사 로그, 결제 내보내기, Discovery Engine, Agent Engine, Cloud Monitoring, Cloud Logging, IAM 정책, AI 엔진, 설정 저장소, Caps API(연결, 버전, 시간대 불일치)의 연결 상태와 지연 시간을 보여 줍니다. 각 화면 상단 알림은 어떤 소스 때문에 어떤 값이 비었는지 알려 줍니다.

### 14.2 자주 발생하는 상황

| 증상 | 확인할 점 |
|---|---|
| `deploy.sh`가 Cloud Build 단계에서 제한됨 | 스크립트는 전용 빌더 SA(`SERVICE_NAME-build`)로 리전 Cloud Build -> 글로벌 Cloud Build -> Cloud Shell/로컬 Docker 순서로 자동 전환합니다. 세 경로가 모두 막힌 환경이면 미리 빌드한 이미지를 `IMAGE`에 지정합니다. |
| 로그인 브리지 IAP 권한 부여 실패 | 배포 마지막 **Google 로그인(IAP) 점검**에 거부된 항목과 이유가 나옵니다. 도메인 제한 공유가 `allAuthenticatedUsers`를 막으면 조직·관리자·프로젝트 구성원·Gemini Enterprise 사용자 도메인을 대신 허용합니다. 더 필요하면 설정 > 접근 제어 > Google 로그인에서 도메인을 추가하거나 `BRIDGE_MEMBERS="domain:example.com"`으로 지정합니다([5.4](#54-google-로그인이-iap-화면에서-막힐-때)). |
| Google 로그인하면 Google의 "You don't have access" 또는 `ServiceNotAllowed (application=995920231026)` 화면 | Cloud Run Google 관리형 IAP가 차단한 것입니다. (1) 브라우저에 다른 Google 계정이 기본 선택된 경우 로그인 화면의 **다른 Google 계정으로 로그인**을 누르고, (2) 같은 조직 계정이면 Workspace 관리 콘솔의 **앱 > 추가 Google 서비스 > 개별 제어가 없는 추가 서비스 액세스**가 켜져 있는지 확인합니다. (3) 외부 조직 계정이나 추가 서비스 차단을 우회하려면 `--oauth-client-json <FILE>`로 재배포하거나 `admin`(Secret Manager `ai-control-plane-admin-password`) 로그인 후 설정 > 접근 제어에서 Google OAuth 클라이언트를 연결합니다([5.4](#54-google-로그인이-iap-화면에서-막힐-때)). |
| `--no-invoker-iam-check` 배포 실패 | 조직 정책이 비인증 진입을 막으면 스크립트가 자동으로 Direct Cloud Run IAP 모드로 전환해 배포합니다. |
| IAP 배포 실패(조직 없는 프로젝트) | Cloud Run 콘솔의 보안 탭에서 IAP를 한 번 켠 뒤 다시 실행하거나 `ACCESS_MODE=password`를 씁니다. |
| 로그인 후 "승인되지 않은 계정" | 관리자가 설정 > 액세스 제어에서 요청을 승인하거나 `ALLOWED_USERS`에 추가합니다. |
| 모든 요청이 401 (`iap` 방식) | 사용자에게 `roles/iap.httpsResourceAccessor`가 있는지(`IAP_MEMBERS`) 확인합니다. |
| 화면에 설정 안내만 표시 | `PROJECT_ID`가 비었거나 예시 값입니다. |
| 특정 지표만 비어 있음 | 해당 BigQuery 테이블이 있는지(싱크 필터, 로그 발생 여부), Data Access 감사 로그가 켜져 있는지 |
| Gemini Enterprise·Model Armor 화면만 비어 있음 | v2.1.0 이전 `deploy.sh`가 만든 싱크의 필터 문제입니다([6.1](#61-감사-로그-싱크-bigquery)). `CREATE_LOG_SINK=true`로 `deploy.sh`를 다시 실행하거나 `scripts/prepare.sh`를 실행하면 고쳐지고, 그때부터 들어옵니다. |
| Gemini Enterprise 사용 로그를 켜지 못했다는 경고 | 실행 계정에 Owner 또는 Gemini Enterprise 관리자(`roles/discoveryengine.agentspaceAdmin`)가 필요합니다. 콘솔에서 직접 켜도 됩니다([6.3](#63-gemini-enterprise-로그)). |
| 모델별 토큰이 비어 있음 | `roles/monitoring.viewer`, 결제 내보내기 토큰 SKU 존재 여부 |
| Agent Gateway 목록을 읽지 못함 / 관리 작업이 거부됨 | 프로젝트에 `networkservices.googleapis.com`·`networksecurity.googleapis.com`이 켜져 있는지, 런타임 서비스 계정에 조회 역할(`roles/networkservices.viewer`, `roles/networksecurity.viewer`) 및 관리 커스텀 역할(`CustomAiControlPlaneGatewayManager`)이 있는지 |
| 에이전트 상세의 "에이전트 자체 보고"와 모델 및 도구가 비어 있음 | 에이전트가 Agent Development Kit 2.6 이상인지, `GOOGLE_CLOUD_AGENT_ENGINE_ENABLE_TELEMETRY=true`로 배포했는지([7.5](#75-agent-registry와-에이전트-배포)). 리비전 보기의 텔레메트리 열에 리비전별 설정이 나옵니다. |
| 에이전트 상세의 트레이스·토폴로지에 액세스 거부 알림 | 에이전트가 있는 프로젝트에서 런타임 서비스 계정에 `roles/cloudtrace.user`가 있는지, Cloud Trace API가 켜져 있는지 |
| 플레이그라운드에서 "에이전트를 호출하지 못했습니다" | 런타임 서비스 계정에 그 프로젝트의 `roles/aiplatform.user`가 있는지(연동 프로젝트에는 읽기 역할만 부여됩니다) |
| 기능 관리에 새로 만든 Gemini Enterprise 앱이 안 보임 | 목록은 60초 캐시이므로 상단 **새로고침**을 누릅니다. 그래도 없으면 앱의 위치가 `DISCOVERY_ENGINE_LOCATIONS`에 있는지, 프로젝트가 워크스페이스(대표·연동·자동 발견)에 있는지, 화면 위 "연동 프로젝트를 읽지 못했습니다" 경고가 있는지 확인합니다([7.2](#72-gemini-enterprise)) |
| 기능 적용 결과가 `실패`(권한) | 런타임 서비스 계정에 그 프로젝트의 `discoveryengine.engines.update`가 없습니다. `ENABLE_GOVERNANCE_ACTIONS=true`로 `scripts/deploy.sh`를 다시 실행해 `CustomAiControlPlaneGeFeatureManager`를 부여하거나 Discovery Engine 편집자 역할을 줍니다 |
| 라이선스 좌석이 비어 있거나 적게 나옴 | `roles/discoveryengine.viewer`와 라이선스 읽기 커스텀 역할 `CustomAiControlPlaneLicenseReader`(대표·연동 프로젝트 모두), 구독을 배분한 위치가 모두 `DISCOVERY_ENGINE_LOCATIONS`에 있는지(`deploy.env`에서 비워 두고 `scripts/deploy.sh`를 다시 실행하면 다시 감지합니다) |
| `discoveryengine.*`(licenseConfigs, userLicenses, engines) 또는 `user_activity` 테이블 접근 거부 | 런타임 서비스 계정에 Gemini Enterprise가 있는 프로젝트의 권한이 없습니다. 대개 대시보드를 다른 프로젝트에 설치한 경우입니다. Gemini Enterprise 프로젝트에 설치하거나 `--link-projects`로 연동하고, 이미 설치했다면 [14.5](#145-gemini-enterprise가-다른-프로젝트에-있을-때)의 권한 부여 명령을 실행합니다. |
| Antigravity 사용자가 0명 | `inference_response` 로그가 프로젝트에 있는지(Antigravity for organizations), Caps API가 그 프로젝트의 사용량을 수집하는지(Caps API 문서). 개인 환경의 에이전트는 이 로그를 남기지 않습니다. |
| 한도 화면이 `503 caps_api_not_configured` | `CAPS_API_BASE_URL`과 키 시크릿(`CAPS_API_KEY`)이 없습니다. Caps API를 설치하고 `--caps-api-url`(필요하면 `--caps-api-project`)로 다시 배포합니다([8.6](#86-caps-api를-설정하지-않았거나-연결할-수-없을-때)). |
| Gemini Platform 차단을 켤 수 없음("보호되지 않았습니다") | 대시보드 실행 계정이 Caps API에 보호 계정으로 등록되지 않은 상태입니다. 키에 `caps:write`와 `users:write`가 있는지 확인하고, 없으면 `ROTATE_CAPS_API_KEY=1`로 다시 배포합니다. Cloud Run 밖에서 실행하면 `RUNTIME_SERVICE_ACCOUNT`를 지정합니다. |
| 저장할 때 "1.9.0으로 업그레이드한 뒤 집행 작업이 아직 실행되지 않았습니다" | Caps API 집행 작업을 한 번 실행한 뒤 다시 저장합니다. |
| Antigravity 상태가 모두 `UNKNOWN`(`CAPS_API_UNAVAILABLE`) | 상태 페이지의 Caps API 항목(연결, 버전)을 확인합니다. 키가 폐기되었거나 범위가 부족하면 401·403이 납니다. `ROTATE_CAPS_API_KEY=1`로 다시 배포하면 새 키를 발급합니다. |
| 새 달(정산 기간) 첫날 Antigravity 화면이 비어 있음 | 정상입니다. 이번 정산 기간 사용량만 0이고, 로그 수집은 최근 30일 기준으로 판단합니다. 기간 선택에서 **최근 30일** 또는 지난달을 고르거나, 빈 화면의 **최근 30일 보기**·**`YYYY-MM` 보기**(지난달) 버튼을 누릅니다. 월간 리포트도 **`YYYY-MM` 리포트 보기**로 바로 이동합니다([8.3](#83-화면별-동작)). |
| 상태 페이지에 Caps API 시간대 불일치 | Caps API는 자체 워크스페이스 시간대로 날짜를 셉니다. 두 시간대를 맞추거나, 날짜 경계가 다를 수 있음을 감안합니다. |
| 정지·복원 시점이 예상과 다름 | 집행, 정산 기간, 복원은 Caps API가 합니다. Caps API의 집행 작업·스케줄러 상태와 감사 로그를 확인합니다(Caps API 문서). |
| 배포가 이전 집행 리소스 안내를 출력함 | 이전 릴리스의 집행 스케줄러·작업, `SERVICE_NAME-agy-usage` 토픽·구독·싱크가 남아 있습니다. [14.3](#143-업그레이드)의 순서대로 `scripts/acp_freeze_enforcement.sh --delete`로 지웁니다. |
| 예전 스케줄러·구독의 호출이 `410 Gone` | 이전 배포가 남긴 집행 스케줄러나 푸시 구독입니다. `scripts/acp_freeze_enforcement.sh --delete`로 지웁니다. |
| 프로젝트 하드 캡을 적용할 수 없음 | **하드 캡 관리**(`governance.antigravity.spend_caps`)가 켜져 있는지, Caps API 프로젝트 한도 오류 메시지를 확인합니다. 하드 캡은 Caps API가 적용합니다(Caps API 문서). |
| "설정이 영구 저장되지 않습니다" 경고 | `SETTINGS_BUCKET`이 없습니다. `deploy.sh`로 배포하면 자동으로 만듭니다. |

### 14.3 업그레이드

Cloud Shell에서 설치 명령 한 줄(`bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh) --project PROJECT_ID`)을 다시 실행하거나, 저장소를 최신으로 받은 뒤 `scripts/deploy.sh --project PROJECT_ID`를 실행합니다. 둘 다 저장된 `deploy.<PROJECT_ID>.env`(연동 프로젝트, 리전, 관리자 등)를 그대로 쓰므로 바꿀 옵션만 붙입니다. `install.sh`에 준 옵션은 이 파일에 저장되어 다음 실행에도 쓰이고, `scripts/deploy.sh`에 준 옵션은 그 실행에만 적용됩니다. 저장된 연동 프로젝트나 viewer를 모두 빼려면 `--link-projects none`, `--viewers none`(대소문자 무관)을 붙입니다. 빈 값은 거절합니다. 화면 설정, 예산, 위젯 배치는 설정 버킷에 있어 그대로 유지됩니다.

저장된 `deploy.<PROJECT_ID>.env`가 없는 PC(다른 관리자의 Cloud Shell, 새로 받은 저장소, 예전 버전으로 설치한 경우)에서도 같은 명령을 그대로 쓰면 됩니다. 설치 스크립트가 프로젝트에서 실행 중인 대시보드(Cloud Run `ai-control-plane`, 모든 리전)를 찾아 리전, 설정 버킷(`SETTINGS_BUCKET`), 세션 시크릿, 관리자·뷰어, 연동 프로젝트, 결제 내보내기 테이블, Caps API URL, 접근 방식 등을 읽어 그대로 이어받고, 설치 리포트의 '자동으로 처리한 것'에 `기존 배포 설정 상속` 항목으로 보여 준 뒤 이 파일에 저장합니다. 우선순위는 명령 옵션 > 저장 파일 > 실행 중인 대시보드 > 기본값입니다. 옵션이나 저장 파일 때문에 기존 배포의 리전·설정 버킷·세션 시크릿이 바뀌게 되면(두 번째 대시보드가 생기거나 설정이 비어 보이고 전원 로그아웃) 아무것도 바꾸지 않고 멈추고 리포트에 조치 방법을 적습니다. 의도한 변경이면 `--allow-config-change`, 완전히 별도의 새 대시보드면 `--new-deployment`를 붙입니다. 그 밖의 설정이 실행 중인 값과 달라지면 경고로 알려 줍니다. 필요하면 `--settings-bucket`, `--session-secret`, `--billing-export PROJECT.DATASET.TABLE`로 직접 지정할 수 있습니다.

업그레이드는 IAP 로그인 허용 목록(`roles/iap.httpsResourceAccessor`)을 그대로 둡니다. 처음 설치할 때만 조직 도메인 등을 자동으로 등록하고, 업그레이드에서는 새 주체나 도메인을 추가하지 않으며 처음 설치였다면 추가했을 항목을 경고로 알려 줍니다(필요하면 대시보드 설정 > 접근 제어에서 추가하거나 `--sync-iap-access`). Cloud Run에 설치 스크립트 밖에서 직접 추가한 환경 변수와 시크릿 참조도 업그레이드 후 그대로 유지됩니다(리포트에 목록 표시). 이전 버전에서 쓰던 폐기된 변수만 정리합니다.

**2.2.x 이하에서 2.3.0으로 (Caps API 전환)**

2.3.0부터 집행은 Caps API만 합니다. 기존 배포는 자동으로 바뀌지 않으므로 아래 순서를 지킵니다. 순서를 바꾸면 같은 사람이 두 번 정지되거나, 정지되어 있던 사람이 풀릴 수 있습니다. 두 스크립트 모두 기본값은 시험 실행(명령만 출력)이고 `--apply`를 붙여야 바뀝니다.

1. **Caps API를 설치**하고, Caps API 정책을 기존 AI Control Plane과 같은 대상(Antigravity)으로 맞춥니다([설치](#설치)).
2. **AI Control Plane 집행을 동결**합니다. 집행 모드를 수동으로 바꾸고, 집행 스케줄러를 일시 중지하고, 실시간 푸시 구독을 pull로 바꿉니다(되돌릴 수 있음).

   ```bash
   scripts/acp_freeze_enforcement.sh --project HUB_PROJECT_ID --region REGION \
     --settings gs://SETTINGS_BUCKET/control-plane/settings.json --apply
   ```

3. **Caps API로 이관**합니다. 예외 규칙은 Caps 사용자 규칙으로, 진행 중인 정지(승인·보류 포함)는 Caps 차단(`until` = 정지 종료 시각)으로, 프로젝트 예산은 Caps 프로젝트 한도(`apply: false`)로 옮깁니다. 정지는 반드시 Caps 차단으로 옮겨야 합니다. 그렇지 않으면 Caps API의 첫 실행이 그 사람을 복원합니다. 정책까지 옮기려면 `--apply-policy`를 붙입니다(없으면 기존 Caps 정책을 덮어쓰지 않음). 키는 환경 변수 `CAPS_API_KEY`로만 읽습니다.

   ```bash
   CAPS_API_BASE_URL=https://CAPS_API_URL CAPS_API_KEY=... \
     python3 scripts/migrate_acp_to_caps.py --settings gs://SETTINGS_BUCKET/control-plane/settings.json   # 계획만
   CAPS_API_BASE_URL=https://CAPS_API_URL CAPS_API_KEY=... \
     python3 scripts/migrate_acp_to_caps.py --settings gs://SETTINGS_BUCKET/control-plane/settings.json --apply
   ```

4. **이번 릴리스를 배포**합니다: `scripts/deploy.sh --project HUB_PROJECT_ID --caps-api-url https://CAPS_API_URL --caps-api-project CAPS_PROJECT_ID`. 배포는 이전 집행 리소스를 지우지 않고, 남아 있으면 안내를 출력합니다.
5. **이전 집행 리소스를 삭제**합니다. 스케줄러, 푸시 구독, 대표·연동 프로젝트의 `SERVICE_NAME-agy-usage` 로그 싱크, 그리고 설정에 기록된 부착점의 거부 정책 `ai-control-plane-caps`를 지웁니다. 되돌릴 수 없습니다(그 정책에 있던 사람은 Caps API가 차단하지 않으면 접근이 돌아옵니다).

   ```bash
   scripts/acp_freeze_enforcement.sh --project HUB_PROJECT_ID --region REGION \
     --settings gs://SETTINGS_BUCKET/control-plane/settings.json --sink-projects LINKED_A,LINKED_B --apply --delete
   ```

6. **남은 리소스와 IAM 바인딩을 지웁니다**(배포가 더 이상 만들거나 쓰지 않음, 기본 서비스 이름 기준):
   - Cloud Run 작업 `ai-control-plane-enforcer`와 그 작업 IAM(런타임 서비스 계정의 `roles/run.jobsExecutor`·`roles/run.viewer`, 스케줄러 서비스 계정의 `roles/run.jobsExecutor`), Cloud Scheduler 작업 `ai-control-plane-enforcer`와 예전 `ai-control-plane-enforce`
   - 서비스 계정 `ai-control-plane-enforcer@`(대표·연동 프로젝트의 읽기 역할, 결제 데이터셋 읽기, 설정 버킷 권한 포함)와, 집행에만 쓰던 `ai-control-plane-scheduler@`
   - Pub/Sub 토픽 `ai-control-plane-agy-usage`, 구독 `ai-control-plane-agy-usage-push`, 싱크 작성자의 `roles/pubsub.publisher`, Pub/Sub 서비스 에이전트가 런타임 서비스 계정에 받은 `roles/iam.serviceAccountTokenCreator`
   - 조직 역할: 집행 작업 서비스 계정의 `roles/iam.denyAdmin`, 런타임 서비스 계정의 `roles/iam.denyReviewer`
   - 런타임 서비스 계정의 `roles/iam.roleAdmin`. 이전 설치에서 받은 `roles/resourcemanager.projectIamAdmin`은 유지관리가 남은 마커 역할을 정리한 뒤(상태 화면에 마커 보유자가 없을 때) 설치 요약이 보여 주는 명령으로 제거합니다.
   - 마커 역할 `CustomAntigravityCapBlocked`, `CustomAntigravityAdminBlocked`(아무 바인딩도 없을 때)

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

연동을 끊은 프로젝트(`none` 또는 더 짧은 목록)에는 런타임 서비스 계정의 읽기 역할과 로그 싱크 `SERVICE_NAME-ai-logs`(그 프로젝트의 `ge_analytics` 데이터셋으로 계속 보냄)가 남습니다. 이전 릴리스의 `SERVICE_NAME-agy-usage` 싱크가 남았으면 위 5단계로 지웁니다. `teardown.sh`는 알려 준 프로젝트만 정리하고 배포 전체를 지우므로, 그 프로젝트에 대시보드를 따로 배포하지 않았다면 아래처럼 직접 정리합니다(기본 서비스 이름 기준).

```bash
DROPPED=DROPPED_PROJECT_ID; HUB=HUB_PROJECT_ID
SA="serviceAccount:ai-control-plane-sa@${HUB}.iam.gserviceaccount.com"
gcloud logging sinks delete ai-control-plane-ai-logs --project "$DROPPED" --quiet   # 데이터셋과 쌓인 로그는 남음
for role in roles/bigquery.dataViewer roles/logging.viewer roles/logging.privateLogViewer roles/monitoring.viewer \
    roles/aiplatform.viewer roles/discoveryengine.viewer roles/iam.securityReviewer roles/modelarmor.viewer \
    roles/networkservices.viewer roles/networksecurity.viewer roles/cloudtrace.user roles/logging.configWriter \
    "projects/${DROPPED}/roles/CustomAiControlPlaneLicenseReader" \
    "projects/${DROPPED}/roles/CustomAiControlPlaneGeFeatureManager"; do
  gcloud projects remove-iam-policy-binding "$DROPPED" --member "$SA" --role "$role" --condition=None
done
```

화면에서 그 프로젝트의 텔레메트리 라우팅을 만들었다면 설명이 `AI Control Plane telemetry route`인 싱크도 Logging > 로그 라우터에서 지웁니다.

**롤백 (이전 리비전으로 되돌리기)**

업그레이드 후 문제가 있으면 Cloud Run 트래픽을 이전 리비전으로 돌립니다. 대시보드(`ai-control-plane`)와 로그인 브리지(`ai-control-plane-signin`)는 따로 돌립니다. 이미지는 리비전마다 남아 있어 다시 빌드하지 않고, 전환은 수십 초 안에 끝나며 다운타임이 없습니다. 화면 설정·예산·조직 데이터는 설정 버킷(버전 관리 사용)에 있어 리비전과 무관하므로 트래픽 롤백으로 바뀌지 않습니다.

```bash
P=PROJECT_ID; R=REGION   # 실행 중인 리전: gcloud run services list --project $P --filter=metadata.name:ai-control-plane
# 1) 현재 트래픽과 리비전 목록 (최신이 위)
gcloud run services describe ai-control-plane --project $P --region $R --format="value(status.traffic)"
gcloud run revisions list --service ai-control-plane --project $P --region $R --limit 5
gcloud run revisions list --service ai-control-plane-signin --project $P --region $R --limit 5
# 2) 이전 리비전으로 100% 전환 (대시보드, 그다음 로그인 브리지)
gcloud run services update-traffic ai-control-plane --project $P --region $R --to-revisions=PREVIOUS_REVISION=100
gcloud run services update-traffic ai-control-plane-signin --project $P --region $R --to-revisions=PREVIOUS_SIGNIN_REVISION=100
# 3) 확인: 로그인 후 /api/v1/health 가 200 이면 OK
```

- `--to-revisions`는 트래픽을 그 리비전에 고정합니다. 문제를 고친 뒤에는 반드시 `--to-latest`로 되돌려야 이후 `install.sh` 배포가 새 리비전에 트래픽을 보냅니다: `gcloud run services update-traffic ai-control-plane --project $P --region $R --to-latest` (로그인 브리지도 같게).
- 설정 자체를 되돌려야 하면 설정 버킷의 이전 객체 버전을 복원합니다: `gcloud storage ls -a gs://SETTINGS_BUCKET/control-plane/settings.json`으로 세대를 확인하고 `gcloud storage cp gs://SETTINGS_BUCKET/control-plane/settings.json#GENERATION gs://SETTINGS_BUCKET/control-plane/settings.json`.
- 새 버전이 설정 형식을 바꾼 경우 이전 리비전이 새 형식을 읽지 못할 수 있습니다. 이 경우 위의 설정 버전 복원을 함께 합니다.
- Caps API 롤백(서비스와 Enforcer Job)은 Caps API 저장소의 [운영 런북 9.3 롤백](https://github.com/ldu1225/gcp-ai-usage-caps-api/blob/main/docs/operations-runbook.md#93-롤백)을 따릅니다.

### 14.4 고객 프로젝트 사전 점검 (조직 정책·VPC Service Controls)

`deploy.sh`와 `install.sh`는 리소스를 만들기 전에(0/8 단계) 프로젝트의 유효 조직 정책을 읽어 자동으로 맞추거나, 그대로는 배포할 수 없으면 아무 대시보드 리소스도 만들지 않고 바로 멈춘 뒤 조치를 안내합니다. 아래 표 밖의 제약(서비스 계정 생성 금지, `gcp.restrictServiceUsage`, dry-run 경계, 연결 프로젝트, 실행 환경, 오프라인 설치 등)과 지원하지 않는 환경은 [설치 전 환경 요구사항 및 제약 환경 가이드](docs/install-requirements.md)에 있습니다.

- 변경 없이 점검만 하려면: `scripts/deploy.sh --project PROJECT_ID --dry-run`
- 빈 프로젝트에서 정책을 읽지 못하면 안내대로 `gcloud services enable cloudresourcemanager.googleapis.com orgpolicy.googleapis.com --project PROJECT_ID`를 실행한 뒤 다시 점검합니다. 정책 조회 권한이 없으면 `roles/orgpolicy.policyViewer`를 요청합니다.

| 조직 정책 | 스크립트 동작 | 조치 |
|---|---|---|
| `gcp.resourceLocations` | 허용 리전이면 Secret Manager·버킷·BigQuery·Artifact Registry·Cloud Run을 모두 그 리전에 만듭니다. 허용되지 않으면 **중단** | `--region <허용 리전>`으로 다시 실행(BigQuery 위치를 따로 정했다면 `--dataset-location <허용 위치>`도, 점검 결과에 쓸 옵션이 표시됨) |
| `iam.allowedPolicyMemberDomains` (도메인 제한 공유) | 자동: `allUsers`/`allAuthenticatedUsers` 바인딩을 생략하고 대시보드는 자체 로그인(`--no-invoker-iam-check`)으로 공개 | 고객사 도메인 밖 계정은 IAP 로그인 브리지가 거부할 수 있으니 `admin` 계정 + Secret Manager 비밀번호로 로그인 |
| `run.managed.requireInvokerIam` | 자동: `allUsers` invoker로 공개, 도메인 제한 공유와 함께면 Cloud Run IAP로 바로 배포 | IAP 방식에서는 정기 작업이 Cloud Scheduler 대신 인스턴스 안에서 실행 |
| `run.allowedIngress` (internal만 허용) | **중단** (브라우저로 접속할 수 없음) | 이 프로젝트만 `all` 예외 요청, 또는 외부 HTTPS 부하 분산기 + IAP 뒤에 배치 |
| `run.allowedVPCEgress` (all-traffic 강제) | `--vpc-network`/`--vpc-subnet`을 주면 자동, 없으면 **중단** | 비공개 Google 액세스가 켜진 서브넷 지정 |
| `run.allowedBinaryAuthorizationPolicies` | 자동: `--binary-authorization=<정책>`으로 배포 | 정책이 이미지를 막으면 보안 담당자에게 예외 요청 |
| `gcp.restrictNonCmekServices` | **중단** (CMEK 미지원) | 이 프로젝트만 예외 요청 |
| `serviceuser.services` | 필수 API(Run, Artifact Registry, Storage, Secret Manager, BigQuery, Logging, IAM)가 금지면 **중단**, 그 밖의 API는 경고 후 해당 화면만 제한 | 허용 요청 |
| `cloudbuild.allowedWorkerPools` | `--worker-pool`을 주면 그 private pool로, 아니면 Cloud Shell의 Docker로 빌드 (둘 다 없으면 **중단**) | `--worker-pool`, `--image`, 또는 Docker가 있는 환경(Cloud Shell)에서 실행 |
| `storage.publicAccessPrevention`, `storage.uniformBucketLevelAccess`, `iam.disableServiceAccountKeyCreation`, `iam.automaticIamGrantsForDefaultServiceAccounts` | 그대로 준수 | 없음 |
| VPC Service Controls 경계 (실행 환경이 경계 밖) | **중단** | 실행 계정의 인그레스 규칙(또는 액세스 수준) 추가, 또는 경계 안의 환경에서 실행 |
| VPC Service Controls 경계 (실행 계정은 허용됨) | **자동**: 공개 저장소 체크아웃이면 GCS 업로드 없이 Git에서 직접 빌드하고, 배포 끝에 런타임 서비스 계정 차단 로그를 점검해 필요한 인그레스 규칙 YAML을 출력 | 아래 VPC Service Controls 안내대로 런타임 서비스 계정 인그레스 규칙 추가(필요 시) |

판단이 틀렸다고 확신할 때만 `--skip-preflight-blockers`로 계속합니다.

**VPC Service Controls 경계 안 프로젝트에 설치할 때**

1. **이미지 빌드**: Cloud Build 기본 풀은 VPC-SC 경계 밖에서 실행되므로, 경계가 Cloud Storage(`storage.googleapis.com`)를 제한하면 소스 아카이브를 버킷에 올려 빌드하는 방식이 막힙니다. `install.sh`처럼 공개 저장소를 그대로 받은 깨끗한 체크아웃에서는 기본 설정(`BUILD_SOURCE=auto`)이 소스를 Cloud Storage에 올리지 않고 Cloud Build가 Git에서 직접 받아 빌드하므로, 빌드 서비스 계정(`ai-control-plane-build`) 예외 규칙 없이 통과합니다. 경계가 Cloud Build나 Artifact Registry까지 제한하거나 로컬 수정본을 빌드해야 하면 `--worker-pool`(경계 안 private pool), `--image`(Docker로 직접 빌드·push한 이미지), 또는 스크립트가 출력하는 빌드 서비스 계정 인그레스 규칙 중 하나를 사용합니다.
2. **대시보드 런타임 호출**: Cloud Run이 별도 VPC 이그레스 없이 실행되면, 경계로 보호되는 API(Cloud Storage 설정 버킷, BigQuery, Discovery Engine, Gemini Platform 등)를 호출할 때 VPC-SC가 거부할 수 있습니다. 배포가 끝나면 스크립트가 `cloudaudit.googleapis.com/policy` 감사 로그를 확인해 대시보드 런타임 서비스 계정(`ai-control-plane-sa@PROJECT_ID.iam.gserviceaccount.com`)이 막히는지 점검하고, 막혔으면 대시보드가 호출하는 제한 서비스를 모두 담은 **인그레스 규칙 YAML 하나**를 그대로 출력합니다. 보안 담당자가 콘솔(**보안 > VPC Service Controls > 경계 수정 > 인그레스 정책 > 규칙 추가**)에 그 규칙 하나를 추가하면 재배포 없이 바로 동작합니다(경계 반영 최대 30분). `gcloud ... perimeters update --set-ingress-policies`는 규칙 목록 전체를 덮어쓰므로 기존 규칙을 함께 넣어야 합니다.

### 14.5 Gemini Enterprise가 다른 프로젝트에 있을 때

대시보드를 새 프로젝트에 설치했는데 Gemini Enterprise는 기존 프로젝트에서 운영 중이면, 런타임 서비스 계정에 그 프로젝트 권한이 없어 Gemini Enterprise 화면이 비고 `discoveryengine.*`·`user_activity` 접근 거부 알림이 표시됩니다. 이 경우 배포 마지막 요약에 `No Gemini Enterprise app or seats found` 경고가 나옵니다.

- **권장: Gemini Enterprise 프로젝트에 직접 설치합니다.** Gemini Enterprise 기능 관리와 라이선스 좌석은 대표 프로젝트 기준으로 동작합니다. Antigravity 한도와 차단은 Caps API가 관할 프로젝트에 적용합니다(Caps API 문서).

  ```bash
  scripts/deploy.sh --project GE_PROJECT_ID
  ```

- **대안: 읽기 전용으로 연동합니다.** 지금 프로젝트를 대표 프로젝트로 두고 `--link-projects`로 Gemini Enterprise 프로젝트를 연결하면 사용 현황, 라이선스 좌석, 로그를 함께 봅니다. Gemini Enterprise 기능 관리는 대표 프로젝트에만 적용됩니다. 배포하는 계정에 Gemini Enterprise 프로젝트의 Owner 권한이 필요합니다.

  ```bash
  scripts/deploy.sh --project HUB_PROJECT_ID --link-projects GE_PROJECT_ID
  ```

> [!IMPORTANT]
> 설치 스크립트는 기본으로 대표 프로젝트와 연동 프로젝트의 모든 Gemini Enterprise 앱에서 관측 가능성(사용 로그)과 **프롬프트·응답 로깅**(`sensitiveLoggingEnabled`)을 켜고, Data Access 감사 로그도 켭니다. 운영 중인 Gemini Enterprise 프로젝트라면 고객 동의를 먼저 받거나 `--no-log-prompts`, `--no-data-access-logs`를 붙여 실행합니다.

이미 설치한 대시보드에 권한만 추가하려면 Gemini Enterprise 프로젝트의 Owner가 아래 명령을 실행합니다(런타임 서비스 계정 기본값 `ai-control-plane-sa`).

```bash
GE=GE_PROJECT_ID; HUB=HUB_PROJECT_ID
SA="serviceAccount:ai-control-plane-sa@${HUB}.iam.gserviceaccount.com"
# 라이선스 좌석 읽기 전용 커스텀 역할(roles/discoveryengine.viewer에는 licenseConfigs.list와 listUserLicenses가 없음).
# 역할이 이미 있으면 create 대신 update를 씁니다.
gcloud iam roles create CustomAiControlPlaneLicenseReader --project "$GE" \
  --title "AI Control Plane License Reader" --stage GA \
  --permissions discoveryengine.licenseConfigs.get,discoveryengine.licenseConfigs.list,discoveryengine.userStores.get,discoveryengine.userStores.listUserLicenses
gcloud projects add-iam-policy-binding "$GE" --member "$SA" \
  --role "projects/${GE}/roles/CustomAiControlPlaneLicenseReader" --condition=None
# (선택) 대시보드에서 이 프로젝트의 Gemini Enterprise 기능 스위치와 모델 선택까지 변경하려면 함께 부여합니다.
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

그다음 **설정 > 워크스페이스 및 데이터 소스 > 추가 스캔 프로젝트**에 Gemini Enterprise 프로젝트를 넣습니다. 그 프로젝트에 감사 로그 싱크(`ge_analytics`)가 아직 없으면 `scripts/prepare.sh --project GE_PROJECT_ID`로 만듭니다(`--no-log-prompts`, `--no-data-access-logs` 동일하게 사용 가능).

## 15. 삭제

```bash
cd ~/ai-control-plane && scripts/teardown.sh --project PROJECT_ID                # 스케줄러 작업, 서비스, 텔레메트리 라우팅 싱크, IAM 바인딩, 서비스 계정, 시크릿 삭제 (이전 릴리스의 집행 리소스가 있으면 함께)
cd ~/ai-control-plane && scripts/teardown.sh --project PROJECT_ID --delete-data  # 설정 버킷(화면 설정, 예산, 위젯 배치), 감사 로그 싱크, 대시보드가 만든 텔레메트리 데이터셋까지 삭제
cd ~/ai-control-plane && scripts/teardown.sh --project PROJECT_ID --delete-roles # 아무 바인딩도 쓰지 않는 커스텀 역할까지 삭제
cd ~/ai-control-plane && scripts/teardown.sh --project PROJECT_ID --dry-run      # 지울 대상만 출력
```

- `teardown.sh`는 `deploy.<PROJECT_ID>.env`(없으면 같은 프로젝트의 `deploy.env`, 또는 `--config`), 연동 프로젝트(`SCAN_PROJECTS` 또는 `--link-projects`, `none`이면 연동 프로젝트는 정리하지 않음), 설정 버킷에 저장된 화면 설정을 읽어 대시보드가 만든 리소스를 지웁니다. 시작 전에 프로젝트 ID를 한 번 더 입력받습니다(`--yes`로 생략). `--dry-run`으로 순서와 대상을 먼저 확인합니다.
- 이전 릴리스가 만든 집행 리소스(집행 스케줄러·작업, `SERVICE_NAME-agy-usage` Pub/Sub와 싱크, 거부 정책 `ai-control-plane-caps`, 집행 작업 서비스 계정, 조직 Deny 역할, 마커 역할)가 남아 있으면 그것도 정리 대상입니다. 업그레이드 중이라면 [14.3](#143-업그레이드)의 `scripts/acp_freeze_enforcement.sh --delete`를 먼저 씁니다.
- **Caps API는 지우지 않습니다.** 한도, 차단, 예외 규칙은 Caps API에 남고 Caps API 집행도 계속됩니다. AI Control Plane이 쓰던 Caps API 키는 Caps API에서 폐기하고(Caps API 문서의 키 관리), Caps API까지 지우려면 Caps API의 삭제 안내를 따릅니다.
- BigQuery 감사 로그 데이터셋, Artifact Registry 저장소, Data Access 감사 로그 설정, 화면에서 만든 Agent Gateway 리소스는 지우지 않고 삭제 명령이나 위치를 안내합니다. Gemini Enterprise 앱의 관측 가능성(사용 로그) 설정도 그대로 두며, 필요하면 콘솔의 앱 > 구성 > 관측 가능성에서 끕니다. 사전 점검(0단계)이 배포 계정에 스스로 부여한 역할도 회수하지 않으므로 필요하면 IAM에서 직접 뺍니다. `--delete-roles`가 없으면 커스텀 역할은 남기고 삭제 명령을 안내합니다. 지운 역할 ID는 최대 37일 동안 다시 만들 수 없습니다.

---

## 16. 개발자 가이드

### 16.1 테스트

```bash
./scripts/test.sh                                          # 전체 오프라인 검증 (단위 테스트 + 셸 문법 + 배포 전 검사 + AI 애널리스트 검증)
./scripts/test.sh --live --project PROJECT_ID --mutate     # 배포된 Cloud Run 서비스 라이브 엔드투엔드 검증 (커넥터·라우팅 생성/삭제 포함)
python3 -m unittest discover -s tests/unit -v              # 단위 테스트만 단독 실행
PYTHONPATH=tests/freshclock:src:. python3 -m unittest discover -s tests/unit   # 새 단조 시계로 다시 실행 (CI와 같음)
```

단위 테스트는 코드 동작을 검증하기 위한 것이며 Google Cloud에 접속하지 않습니다. 테스트 입력값은 예약 도메인(`example.com` 등)만 쓰고, 컨테이너 이미지에는 포함되지 않습니다. Caps API는 테스트 안의 가짜 Caps API 서버(장애 주입 포함)로 대신하고, 응답 모양은 Caps API `openapi.yaml` 계약으로 확인합니다. 한도 드릴(`scripts/caps_drill.py`)은 AI Control Plane 집행 엔진과 함께 삭제되었습니다. GitHub Actions(`.github/workflows/tests.yml`)가 푸시와 풀 리퀘스트마다 단위 테스트, 새 단조 시계(`time.monotonic()`이 0 근처인 새 Cloud Run 샌드박스와 같은 조건, `tests/freshclock`)로 한 번 더 돌리는 단위 테스트, 스크립트 `bash -n`, 배포 전 검사, AI 애널리스트 골든 데이터셋의 오프라인 검증을 실행합니다.

**배포 전 검사 (릴리스 관문).** 푸시하기 전에 실행합니다.

```bash
python3 scripts/prepublish_scan.py
```

푸시할 때마다 자동으로 실행하려면 저장소를 복제한 뒤 한 번만 `git config core.hooksPath scripts/git-hooks`로 포함된 훅을 켭니다.

Git이 공개할 파일을 검사해 비밀 정보(개인 키, API 키, OAuth 클라이언트 보안 비밀, 토큰, 웹훅), Git에서 제외된 `deploy.env`·`config.local.yaml`·`terraform/terraform.tfvars`의 값, 예시 도메인 밖의 이메일 주소, 프로젝트 번호가 들어간 Cloud Run URL, 홈 디렉터리 경로가 있으면 실패합니다. 그 밖에 절대 공개하면 안 되는 단어(예: 개인 계정 이름)는 Git에서 제외되는 `.prepublish-terms` 파일에 한 줄에 하나씩 적습니다. 공개 저장소 URL처럼 그런 단어가 들어가도 되는 공개 문구는 `!`로 시작하는 줄에 적습니다(예: `!github.com/OWNER/REPO`).

**AI 애널리스트 평가.** `eval/analyst/`에는 4단계 골든 데이터셋(정상 질문, 함정, 환각 유도, 범위 밖)과, 관리자 세션으로 어떤 배포에든 실행할 수 있는 하네스가 있습니다. 정답은 실행 시점에 고객 자신의 BigQuery 데이터로 계산하고, 결과는 Git에서 제외되는 `eval/analyst/out/`에 남습니다. 자세한 내용은 [eval/analyst/README.md](eval/analyst/README.md)를 봅니다.

### 16.2 API 계약

- 모든 응답은 `{"data": ..., "meta": {"generatedAt", "cached", "range", "sources", "warnings"}}` 형식입니다. 오류는 `{"error": {"code", "message"}}`이며 스택 트레이스나 SQL 오류 원문을 담지 않습니다.
- 데이터를 읽지 못한 필드는 `null`이고, 원인은 `meta.warnings`에 들어갑니다. 0과 "모름"을 구분합니다.
- Caps API가 필요한 경로는 Caps API가 설정되지 않았으면 `503`과 `{"error": {"code": "caps_api_not_configured", "message": 조치 안내}}`로 답합니다([8.6](#86-caps-api를-설정하지-않았거나-연결할-수-없을-때)). 여러 소스를 합치는 개요, 사용자, 모델 경로는 `200`으로 답하고 `meta.warnings`에 `caps_api_not_configured`를 넣습니다. Caps API에 연결하지 못한 쓰기는 `503`입니다.
- 권한 열: **공개**는 로그인 없이, **로그인**은 승인된 모든 계정(게스트 접속을 켜면 게스트도 GET), **관리자**는 admin만, **OIDC**는 허용된 서비스 계정의 Google OIDC 토큰(`SCHEDULER_INVOKERS`와 런타임 서비스 계정)입니다. 모듈이 꺼져 있으면 그 모듈의 경로는 `module_disabled`를 돌려줍니다.
- `src/controlplane/app.py`에 등록된 경로 전체:

| 경로 | 권한 | 설명 |
|---|---|---|
| `GET /api/v1/auth/state`, `POST /api/v1/auth/login` | 공개 | 로그인 상태(배포 후 응답 확인에도 사용), ID/비밀번호 로그인 |
| `POST /api/v1/auth/logout` | 로그인 | 로그아웃 |
| `GET /api/v1/bootstrap`, `GET /api/v1/session` | 로그인 | 화면 초기화 정보(프로젝트 목록·통화, 마지막 점검의 `capsApi` 포함), 세션과 CSRF 토큰 |
| `GET /api/v1/health` | 로그인 | 데이터 소스 상태. Caps API 점검과 `capsApi` 객체(`configured`, `reachable`, `version`, `timezone`, `timezoneMismatch`, 관리자는 `workspaceTimezone`·허브 메타 포함) |
| `POST /api/v1/system/caps-timezone` | 관리자 | Caps API 워크스페이스·초기화 시간대 1-클릭 동기화(구버전 Caps API는 `gcloud` 명령 안내) |
| `GET /api/v1/settings` | 로그인 | 설정 조회(viewer는 배포 식별자를 가린 읽기 전용 보기) |
| `POST /api/v1/settings`, `POST /api/v1/settings/reset` | 관리자 | 설정 저장, 섹션별 재설정 |
| `GET /api/v1/ai/models` | 로그인 | AI 엔진에서 쓸 수 있는 모델 |
| `POST /api/v1/ai/test` | 관리자 | AI 엔진 연결 테스트 |
| `GET /api/v1/access` | 관리자 | 계정, 역할, 접근 요청, Google 로그인 설정 |
| `POST /api/v1/access/users`, `.../users/delete`, `.../requests/dismiss` | 관리자 | 계정 승인과 역할, 삭제, 접근 요청 거절 |
| `POST /api/v1/access/iap`, `.../iap/sync`, `.../oauth`, `.../oauth/delete` | 관리자 | Google 로그인(IAP) 허용, 승인 계정 동기화, OAuth 클라이언트 연결과 해제 |
| `GET /api/v1/layouts`, `POST /api/v1/layouts` | 로그인 | 사람별 위젯 배치(자기 배치만) |
| `GET /api/v1/overview/summary` | 로그인 | 개요 |
| `GET /api/v1/gemini-enterprise/summary`, `/licenses`, `/file-uploads` | 로그인 | Gemini Enterprise |
| `GET /api/v1/gemini-enterprise/features` (`?refresh=1`로 캐시 건너뜀) | 로그인 | Gemini Enterprise 앱별 기능 스위치 |
| `POST /api/v1/gemini-enterprise/features/apply` | 관리자 | 여러 앱의 기능 스위치 일괄 변경(`engines.patch`, `updateMask=features`) |
| `GET /api/v1/gemini-enterprise/dev-tools` (`?refresh=1`로 캐시 건너뜀) | 로그인 | AI 개발자 도구(Antigravity) 설정 및 관측 모델(읽기 전용) |
| `GET /api/v1/notebooklm/summary` | 로그인 | Gemini Notebook |
| `GET /api/v1/models/usage`, `/catalog` | 로그인 | 모델 및 토큰 |
| `GET /api/v1/agent-platform/gateway`, `/registry`, `/deployments` | 로그인 | AI API 호출 감사 로그, Agent Registry, 에이전트 배포 |
| `GET /api/v1/agent-platform/gateways`, `/gateways/traffic` | 로그인 | Agent Gateway 인벤토리·거버넌스 점검, 트래픽 분석 |
| `GET /api/v1/agent-platform/gateways/operation`, `POST /api/v1/agent-platform/gateways`, `/gateways/update`, `/gateways/delete`, `/gateways/access` | 관리자 | 작업 상태 조회, 게이트웨이 생성·수정·삭제, 액세스 인가 설정 |
| `GET /api/v1/agent-platform/agent`, `/agent/telemetry`, `/agent/models`, `/agent/revisions`, `/agent/traces`, `/agent/trace`, `/agent/topology`, `/agent/evaluation` | 로그인 | 에이전트 상세(`project`, `region`, `engine`으로 배포 하나를 지정) |
| `POST /api/v1/agent-platform/agent/playground` | 관리자 | 에이전트 플레이그라운드 |
| `GET /api/v1/model-armor/summary`, `/events` | 로그인 | Model Armor |
| `GET /api/v1/users`, `/users/detail` | 로그인 | 사용자 목록과 상세(활동 기록이 없는 주소는 `part`를 지정해도 404, viewer에게는 조치 정보 없음) |
| `POST /api/v1/users/access-action` | 관리자 | 전체 AI 접근 차단과 복원(Caps API 차단·해제) |
| `GET /api/v1/governance/antigravity/status`, `/billing-report`, `/enforcement`, `/period-preview` | 로그인 | Antigravity 한도 상태(검토 대기열, 정지, 예외 규칙), 월간 사용 리포트(Caps API 정산 장부), 집행 카드(Caps API 정책, 프로젝트 한도), 정산 기간 미리 보기 |
| `GET /api/v1/governance/antigravity/usage` | 로그인 | Antigravity 과거 사용량(읽기 전용, Caps API `GET /v1/usage/users?surface=antigravity`). 매개변수는 하나만: `month=YYYY-MM`(최근 24개월), `start`·`end=YYYY-MM-DD`(최대 366일), `days=N`(1~365, 기본 30). 미래 날짜는 `400 bad_request`. 응답: `period`, `start`, `end`, `timezone`, `currency`, `usageSource`, `totals`, `users[]`(사람별 `byModel`) |
| `GET /api/v1/governance/audit-log` | 관리자 | 감사 로그 |
| `GET /api/v1/governance/antigravity/agent-activity` | 로그인 | 클라우드에서 에이전트가 실행한 작업 |
| `POST /api/v1/governance/antigravity/user-action`, `/review`, `/exceptions`, `/exceptions/delete` | 관리자 | 개별 허용·차단, 검토 결정, 예외 규칙(모두 Caps API로) |
| `POST /api/v1/governance/antigravity/enforce` | 관리자 | 지금 집행 실행(Caps API `POST /v1/caps/enforce`, `dryRun: false`). 스케줄러 OIDC 호출은 `410 Gone` |
| `POST /api/v1/governance/antigravity/cap`, `/setup`, `/usage-event` | - | 삭제된 기능(일괄 정지, 마커 역할 생성, Pub/Sub 사용 이벤트). `410 Gone` |
| `GET /api/v1/finops/summary`, `GET /api/v1/finops/pricing` | 로그인 | 비용 및 FinOps, 공식 단가·환율 상태 |
| `POST /api/v1/finops/pricing/sync` | 관리자 또는 OIDC | 공식 단가·환율 동기화 |
| `POST /api/v1/finops/pricing/ack` | 관리자 | 단가·환율 변동 알림 확인 |
| `POST /api/v1/finops/spikes/analyze` | 로그인(게스트 포함) | 비용 급증 AI 분석 |
| `GET /api/v1/chargeback/summary`, `GET /api/v1/chargeback/report`, `GET /api/v1/org/tree`, `GET /api/v1/budgets` | 로그인 | 비용 정산, 조직 트리, 월 예산 상태 |
| `POST /api/v1/chargeback/close`, `POST /api/v1/org/import`, `POST /api/v1/budgets` | 관리자 | 월 마감, 조직 CSV 가져오기(본문 최대 8 MB), 예산 저장 |
| `GET /api/v1/budgets/spend-caps`, `POST /api/v1/budgets/spend-caps/apply`, `POST /api/v1/budgets/spend-caps/lift` | 관리자 | 프로젝트 하드 캡 조회, 적용, 해제(Caps API `/v1/caps/projects`) |
| `GET /api/v1/scope/projects` | 로그인 | 워크스페이스 범위의 프로젝트 |
| `GET /api/v1/scope/candidates` | 관리자 | 범위 선택용 프로젝트·폴더·조직 검색 |
| `GET /api/v1/telemetry/discover`, `/routing` | 관리자 | 텔레메트리 확장 소스 탐지, 라우팅 상태 |
| `GET /api/v1/telemetry/connectors`, `/connectors/data` | 로그인 | 텔레메트리 확장 대시보드, 데이터 |
| `POST /api/v1/telemetry/connectors`, `/connectors/delete`, `/sources/override`, `/profiles/refresh`, `/groups/dashboard`, `/sinks`, `/routing/estimate`, `/routing/routes`, `/routing/routes/action` | 관리자 | 대시보드와 소스 관리, Gemini 분석 갱신, 라우팅 비용 추정과 경로 생성·변경 |
| `POST /api/v1/telemetry/routing/enforce` | 관리자 또는 OIDC | 라우팅 일일 예산 점검 |
| `POST /api/v1/system/maintenance` | 관리자 또는 OIDC | 유지관리 실행 |
| `POST /api/v1/analyst/chat` | 관리자(viewer와 게스트는 `analyst.allow_viewers`일 때) | AI 애널리스트 |

화면 경로(`/login`, `/auth/google/start`, `/auth/google/callback`)와 가동 확인 경로(`/health`, 로컬의 `/healthz`)는 API 밖에 있습니다.

### 16.3 화면 추가와 다국어

- 프런트엔드는 빌드 단계가 없습니다. 페이지는 `src/web/assets/js/pages/`의 모듈이며 `main.js`의 `ROUTES`에 등록합니다.
- 문자열은 영어 원문을 키로 쓰고 `src/web/assets/js/i18n/ko.js`에 한국어를 추가합니다.
- API는 로그와 지원 대응의 일관성을 위해 항상 영어로 응답합니다. 화면에서는 `src/web/assets/js/core/messages.js`가 고정 문장은 사전으로, 숫자나 식별자가 들어간 문장은 패턴으로 번역합니다. 백엔드에 새 메시지를 추가하면 `ko.js`(필요하면 `messages.js` 패턴)에도 추가합니다.
- 화이트라벨: 제품명, 조직명, 로고, 색상, 기본 언어와 테마는 설정 > 일반에서 바꾸고, 파비콘은 `src/web/assets/img/favicon.svg`를 교체합니다.

---

## 17. 라이선스

[Apache License 2.0](LICENSE)

대시보드가 자체 호스팅하는 웹 글꼴 Google Sans Flex(가변 굵기 400~700, latin·latin-ext WOFF2, `src/web/assets/fonts/`)는 SIL Open Font License 1.1([OFL.txt](src/web/assets/fonts/OFL.txt))을 따르고, 이 프로젝트의 코드는 위 Apache License 2.0을 따릅니다.
