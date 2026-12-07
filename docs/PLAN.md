# 구현 계획

> **현재 단계: 5단계 — 확장** (4단계 완료 2026-10-16). 남은 사용자 확인 없음. ISMS-P 매핑 담당자 협의는 실제 진단 프로젝트를 할 때 검토표를 전달해 진행 (2026-10-17). 저장소는 GitHub 공개 상태 (2026-11-05 확인)
> 단계를 마치면 이 줄을 갱신한다.

## 목표

1차 목표: AWS 계정 하나를 읽기 전용으로 스캔해서 IAM, S3, EC2(보안그룹·VPC), CloudTrail을 대상으로 KISA 클라우드 취약점 점검 가이드와 ISMS-P 기준 양호/취약을 판정하고, 근거와 조치 방안이 담긴 점검 보고서를 생성한다.

작업량 기준: 주당 8~10시간. 3단계까지 약 2~2.5개월, 4단계까지 약 3개월.

---

## 0단계 — 준비 (1주)

- [x] 저장소 초기화: `uv init`, `pyproject.toml`, ruff/mypy/pytest 설정, `.gitignore`
- [x] 디렉터리 골격 생성 (`docs/ARCHITECTURE.md`의 구조 참고)
- [x] KISA 클라우드 취약점 점검 가이드 원문 확보 → `knowledge/kisa/` (2026 주통 상세가이드 XII. 클라우드)
- [x] ISMS-P 인증기준 원문 확보 → `knowledge/isms_p/`
- [x] 항목 분류표 작성 → `docs/COVERAGE.md`
  - 각 항목을 `full`(API로 자동 판정) / `partial`(증적 수집만 자동) / `manual`(사람이 확인)로 분류
- [x] `docs/RULES.md`의 KISA 항목코드 칸 채우기 (원문 근거 확인 후 `verified: true`) — KISA 매핑 사용자 확인 (2026-10-13), ISMS-P는 초안
- [x] AWS 점검 전용 IAM 역할 생성 (`SecurityAudit` 관리형 정책만 부여) — 사용자가 직접. IAM 사용자 `security_manager`로 생성
- [x] `lab/` 취약 실습 환경 Terraform 작성 — `terraform validate` 통과 (Terraform 1.16.5, AWS provider 6.68.0)
  - 퍼블릭 S3 버킷(정책, ACL), 0.0.0.0/0 SSH 허용 SG, 사용 중인 기본 SG, MFA 없는 콘솔 IAM 사용자, 직접 연결된 관리자 권한, 오래된 액세스 키, 퍼블릭 서브넷만 있는 VPC, 공인 IP가 붙은 ENI, CloudTrail, OIDC 공급자 등
  - 양호 케이스 리소스도 함께 구성 (PASS 검증용)
- [x] 실습 환경 배포 — 사용자가 직접 `terraform apply` (실습 전용 계정, 리소스 60개, 2026-10-13)

**완료 기준:** 분류표가 있고, 실습 환경이 떠 있으며, 빈 CLI가 `uv run kompass --help`로 실행된다.

## 1단계 — 수집과 판정 (2~3주)

- [x] `models.py`: `Snapshot`, `Finding`, `Status`, `Severity` (+ `CollectError`, `Mappings`, `Automation`, 항목 집계 `aggregate_status`)
- [x] `aws/session.py`: 프로필·역할 기반 세션(`sts:AssumeRole`, ADR-020), 활성 리전 조회 (ADR-021)
- [x] `aws/guard.py`: 읽기 전용 가드 (botocore `before-call` 이벤트 훅) + 테스트
- [x] `collectors/base.py`: `Collector` 인터페이스, `CallRecorder`(호출 결과를 정상·설정 없음·실패로 구분), `CollectError.resource` 추가
- [x] collector: `iam.py` (계정 요약, 비밀번호 정책, 자격증명 보고서, 권한 정보, 외부 IdP, Identity Center)
- [x] collector: `s3.py` (계정/버킷 퍼블릭 액세스 차단, 정책 상태, 암호화, 로깅, 객체 소유권, ACL)
- [x] collector: `ec2.py` (리전별 보안그룹, VPC, 서브넷, 라우팅 테이블, 네트워크 인터페이스)
- [x] collector: `cloudtrail.py` (추적 목록, 추적 상태, 이벤트 선택기)
- [x] 스냅샷 저장/로드: `reports/snapshots/<account_id>/<scan_id>/<service>.json` + `scan.json` (ADR-022, ADR-027)
- [x] 룰 엔진: 룰 레지스트리, 실행기, 판정 기준값 설정(`config.py`) (ADR-023)
- [x] `docs/RULES.md`의 초기 룰 구현 (룰마다 PASS/FAIL/ERROR 테스트) — 22개 룰 모두 실습 계정 기대값 일치
- [x] CLI: `kompass collect`, `kompass evaluate`, `kompass scan` (종료 코드 0/1/2/3/4, `--fail-on`, `--account-id`, `--config`, 결과 파일 `reports/findings/`)
- [x] 실습 환경 통합 테스트: 기대 결과표와 실제 결과 비교 (`lab/expected.yaml`, `pytest -m lab`, 62개 항목 일치)

**완료 기준:** `kompass scan`이 실습 환경에서 기대한 FAIL/PASS를 모두 맞히고 `findings.json`을 출력한다.

## 2단계 — 매핑과 보고서 (1~2주)

- [x] 매핑 데이터: `kisa_items.yaml`, `rules.yaml`, `isms_p_controls.yaml` + 문서·레지스트리 대조 테스트 (ADR-025)
- [x] 매퍼: finding에 매핑 정보 부착, 매핑 누락 검증 테스트, KISA 항목 집계 (ADR-026)
- [x] ISMS-P 커버리지 리포트 (자동 점검 / 부분 / 수동 항목 현황) — 보고서의 ISMS-P 절·시트
- [x] 리포터: JSON, Markdown (UTC로 저장된 시각은 KST로 표시, ADR-019)
- [x] 리포터: 엑셀 점검표 (항목별 결과, 대상 리소스, 증적 요약, 수식 삽입 방지)
- [x] CLI: `kompass report --format md|xlsx|json`, `kompass scan --report ...`
- [x] README에 사용법과 출력 예시 추가
- [x] ISMS-P 매핑 1차 검토: 별표 7·안내서 대조, 2.10.2를 19개 항목 전체로, CA-05·06 권한 항목 수정, 근거 쪽수 기록 (ADR-046, 2026-10-16)
- [x] 담당자 협의용 검토표 작성: `docs/ISMS_P_MAPPING_REVIEW.md` (문서는 로컬·GitHub에서만 관리)
- [ ] (실제 진단 프로젝트 진행 시) ISMS-P 매핑 확정: 검토표 파일을 담당자에게 전달하고 회신받아 반영 (`isms_p_verified: true`, 매핑 YAML·검토표). 쟁점 5건과 Prowler 비교의 반복되는 차이
  - 검토표는 바로 전달할 수 있는 양식으로 유지한다. 매핑과 어긋나면 테스트가 실패한다 (`test_review_*`). 전달 전에 기준일만 고친다
- [x] 저장소 공개 여부 결정 — 포트폴리오 링크를 위해 공개로 전환 (2026-10-19 결정, 2026-11-05 공개 확인)

**완료 기준:** LLM 없이도 실무에서 쓸 수 있는 점검표가 나온다. 이 시점에 README와 데모를 정리해서 공개 가능한 상태로 만든다.

## 3단계 — LLM 해석 (2주)

- [x] finding 식별자 정의: `Finding.key` = `룰:리전:리소스` (전역은 리전 `-`), 점검 안에서 유일성 검사. 해설·인용을 finding에 연결하는 데 필요
- [x] LLM 공급자 인터페이스 (Claude API 구현체 + 로컬 LLM 구현체 자리) — `interpreter/llm.py`, 구조화 출력·대체 모델·비용 계산 (ADR-030)
- [x] 마스킹 레이어: 계정 ID, IP, ARN, 리소스명 치환 및 복원 + 테스트 (`interpreter/masking.py`, 종류 보존 자리표시자 `MASKED_<종류>_n`)
- [x] RAG: KISA 가이드·ISMS-P 원문을 항목 코드 단위로 색인 (`scripts/build_source_index.py` → `knowledge/index.json`, KISA 19 · ISMS-P 별표 7 101개) (Chroma 벡터 검색은 4단계로 미뤘으나 4단계에서 쓰지 않음 → 5단계 증적 문서 검토에서 필요 여부 결정, ADR-029·035)
- [x] 룰별 해설: 항목 근거 인용, 위험 설명 (조치 필요 finding을 룰 단위로 묶음, ADR-029) — `interpreter/explainer.py`
- [x] 인용 검증: LLM이 인용한 항목코드가 실제 매핑/원문에 존재하는지 확인 (+ 모르는 finding_key, 지어낸 자리표시자 검사, 1회 재시도 후 "검증되지 않음")
- [x] 위험 우선순위: 여러 finding을 엮은 종합 평가 — 룰별 우선순위 의견 + 종합 위험 평가(시나리오·조치 순서, `--assessment-only`로 재실행, ADR-034)
- [x] 조치 방안: AWS CLI 명령 + Terraform 수정안 (룰별 해설 스키마에 포함. 유효성은 평가셋에서 측정)
- [x] 평가셋: 실습 환경 결과 기반 골든셋, 인용 정확도·조치 유효성 측정 (ADR-033)
  - [x] 케이스 40개 사용자 승인, 정답·채점기·오라클/널 테스트, 실행기, 파일럿 채점 사용자 승인, 기준선 실행 — 구성과 실행 기록은 [evals/README.md](../evals/README.md)
- [x] CLI: `kompass explain` (--dry-run 예상 비용, 비용 확인, --report로 보고서 반영. ADR-031)

**완료 기준:** 평가셋에서 인용 정확도와 조치 유효성 수치를 보고서로 낼 수 있다.

## 4단계 — 에이전트화 (2~3주)

- [x] collector 기능을 에이전트 도구로 노출 (읽기 전용 가드 유지) — 목적별 읽기 도구 12개(`agent/tools.py`), 결과에 새 이름 목록 첨부, 허용 목록 확대(ADR-035·036)
- [x] 에이전트 루프: 도구 러너 + 공급자 인터페이스, 마스킹 다리, 예산(호출·반복·토큰), 조사 로그 — `agent/llm.py`·`agent/toolbox.py`, 실제 API로 러너+구조화 출력 확인
- [x] 추가 조사 루프: 예) 퍼블릭 S3 발견 → 버킷 정책·ACL·CloudTrail 데이터 이벤트 추가 조회 — 사실마다 도구 호출 참조 검증(`agent/investigator.py`), `kompass investigate`(최대 비용 확인, `--dry-run`), 보고서 "추가 조사 (참고)" 절·시트
- [x] 수동 항목 인터뷰: 담당자에게 증적 요청 (업로드 문서 RAG 검토는 5단계로, ADR-035) — 고정 카탈로그 `mappings/evidence_requests.yaml`(근거 구절 원문 대조), 보고서 "증적 요청 목록" 절·시트, `kompass evidence` 요청서(ADR-037)
  - [x] 사용자 확인: 요청 문구 원문 대조 후 `verified: true` — 19개 항목 확인, CA-12-2·CA-17-2 문구 수정 (2026-10-16). 대조 중 발견한 CA-11 요청 누락으로 CA-11을 `partial`로 재분류 (ADR-047)
- [x] MCP 서버로 도구 노출 — `kompass mcp`(stdio), 판정 결과 조회 + 조사 도구 12개, 세션 단위 마스킹 다리·호출 상한·호출 로그, 가드 위반 시 세션 중단 (ADR-038)
- [x] 에이전트가 status를 변경할 수 없음을 보장하는 테스트 — 응답 스키마에 status·severity 없음, 조사 전후 finding 불변, Finding 동결 (`tests/agent/test_investigator.py`)

- [x] 실습 계정 실행: 추가 조사 16개 룰 근거 검증 16/16, 약 $2.24, 식별정보 노출 없음. 증적 요청서·MCP 연결 확인 (ADR-035 실행 기록)

**완료 기준:** 에이전트가 1차 결과를 근거로 추가 조사를 스스로 수행하고, 그 과정이 로그로 남는다.

## 5단계 — 확장 (이후)

### 서비스 추가·수동 항목 자동화 (완료)

- [x] 서비스 추가: CloudTrail(CT-002), RDS, VPC 흐름 로그, GuardDuty, CloudWatch Logs. KMS는 KISA 대응 항목이 없어 후보로 내림 (2026-10-16 사용자 결정)
  - [x] RDS collector + RDS-001~004 (CA-11·CA-08·CA-15·CA-18, ADR-039). 실습 환경 `enable_public_rds`로 인스턴스 2개
  - [x] RDS 실습 계정 확인: RDS-001~004 기대값 일치, 로그 내보내기가 없으면 `EnabledCloudwatchLogsExports` 키 생략, VPC-002가 공개 RDS 인터페이스를 REVIEW로 냄 (2026-10-16)
  - [x] VPC 흐름 로그: VPC-003 (CA-14, ADR-040). 실습 `mixed` VPC에 흐름 로그
  - [x] GuardDuty: GD-001~002 (CA-19, ADR-041). 기본값(`enable_guardduty = false`) 결과도 실습 계정에서 확인
  - [x] S3 HTTPS 강제: S3-007 (CA-12, ADR-042). 실습 `private` 버킷에 HTTP 거부 정책
  - [x] 로그 보관 기간: CT-002·LOG-001 (CA-17, ADR-043). 실습 추적 버킷 30일 삭제 규칙, 로그 그룹 2개
  - [x] 권한 보유 주체 현황: IAM-010~011 (CA-05·CA-06, ADR-044). KISA 19개 항목 모두 자동 점검 룰 보유
  - [x] 실습 계정 확인 (2026-10-16, `enable_public_rds`·`enable_guardduty` 켬): VPC-003·S3-007·CT-002·LOG-001·IAM-010~011·GD-001~002·RDS-001~004 기대값 일치. `expected.yaml`에 선택 변수별 기대값(`when`)
  - [x] 발견한 결함 수정: 자격증명 보고서 재사용으로 새 사용자가 빠지던 문제 → ERROR (ADR-045)
  - [x] 평가 케이스 추가: 5단계 룰 20개(실습 가공 10, 보강 10)와 실제 모델 실행 (evals/README.md)

### 남은 확인

- [x] 사용자 확인: 5단계 룰 12개 KISA 매핑 원문 근거 (`kisa_verified`) — RDS-001~004, VPC-003, GD-001~002, S3-007, CT-002, LOG-001, IAM-010~011. S3-007 근거 구절을 판단 기준으로 교체 (2026-10-17, ADR-048)
- [x] 재실습 통합 테스트 재실행 (2026-10-17, `enable_public_rds`·`enable_elb` 켬): `pytest -m lab` 통과
  - [x] IAM-003·005: 자격증명 보고서(09:50Z)가 `console-no-mfa` 생성(09:35Z) 뒤에 새로 만들어져 IAM-003 FAIL·IAM-005 PASS로 판정됨 (ERROR 아님, ADR-045)
  - [x] RDS-005: 기본 그룹 `default.postgres18`이 `rds.force_ssl` 값 `1`(`Source: system`)을 돌려줌 → `private` PASS, `public` FAIL (ADR-051)
  - [x] ELB-001~002: `weak` FAIL·FAIL, `strict` PASS·PASS (ADR-052)
  - [x] 실습 가공 평가 케이스 생성: `make_eval_cases.py --lab-rules RDS-005,ELB-001,ELB-002`
- [x] 사용자 확인: RDS-005 KISA 매핑 원문 근거 (`kisa_verified`, CA-12 판단 기준 구절, 근거 수준 직접) (2026-10-17, ADR-051)

### 다음 작업 (규모가 커서 진행할 때 범위부터 정함)

- [x] 제출된 증적 문서 검토 — 범위 결정 (2026-10-17, ADR-049). Chroma 벡터 검색은 쓰지 않음
  - [x] 증적 폴더 읽기·텍스트 추출 (요청 ID 폴더, PDF·xlsx·텍스트류, `pypdf` 런타임 의존성) — `interpreter/documents.py`
  - [x] 개인정보 마스킹: 이메일·전화번호·주민등록번호 패턴, 사용자 사전(이름 등, 2자부터) — `Masker(personal=True, terms=…)`, `load_terms`. 해설·조사에는 켜지 않음
  - [x] 검토기: 요청별 사실(문서 발췌 대조 검증)·부족한 점·추가 요청. status 없음 — `interpreter/evidence_reviewer.py`, 문서 안의 지시는 따르지 않도록 프롬프트에 명시
  - [x] `kompass review-evidence` (마스킹 결과 미리보기·확인, 비용 확인, `--dry-run`, 검토 결과 파일) — `reports/evidence-reviews/<계정>/<점검 ID>.evidence-review.json`, 미리보기 `.evidence-preview.md`
  - [x] 보고서 "증적 검토 (참고)" 절 (md·xlsx·json) — `AuditReport.with_evidence_reviews`, 같은 판정 결과의 검토만 붙음. `review-evidence --report`
  - [x] 평가셋(가공 증적 문서 8개)과 실제 호출 확인 (evals/README.md)
  - [x] 프롬프트 다듬기 v1: 과한 지적·빈 확인 대상 언급·필드 이름·자리표시자 뒤 조사 (지표 `gap_budget`·`no_field_names` 추가)
- [x] 룰: RDS SSL 연결 강제 RDS-005 (CA-12, ADR-051) — 파라미터 그룹 SSL 강제 파라미터 수집, 실습 `public`에 `rds.force_ssl=0` 그룹 (실습 계정 확인 2026-10-17)
  - [x] 평가 케이스 추가: 보강 2개, 실습 가공 1개(`lab-rds-005`)와 실제 모델 실행 (evals/README.md)
- [x] 룰: 로드 밸런서 평문 리스너·TLS 정책 ELB-001~002 (CA-12, ADR-052) — ALB·NLB·Classic, TCP 리스너 REVIEW, 기준 `elb.min_tls_version`. 실습 `enable_elb`로 internal ALB 2개
  - [x] 사용자 확인: KISA 매핑 원문 근거 (`kisa_verified`). ELB-001 판단 기준 구절(직접), ELB-002 판단 기준 + 조치 사례의 "TLS v1.2 이상" 예시(해석) (2026-10-17)
  - [x] 실습 계정 확인 (2026-10-17): 기대값 일치
  - [x] 평가 케이스 추가: 실습 가공 2개, 보강 3개와 실제 모델 실행 (evals/README.md)
- [x] 룰: RDS 공개 스냅샷 RDS-006 (CA-10, ADR-053) — 수동 스냅샷·공유 속성 수집, 실습 `public` 스냅샷 공개 (실습 계정 확인 2026-10-17)
  - [x] 룰·collector·테스트, 매핑 `kisa_verified: false`, 실습 Terraform·기대값
  - [x] 사용자 확인: KISA CA-10 매핑 원문 근거 (근거 수준 해석) (2026-10-18)
  - [x] 실습 계정 확인 (2026-10-17, `enable_public_rds = true`): `pytest -m lab` 통과. 공개 스냅샷 FAIL, 비공유 스냅샷 PASS. 공유하지 않은 스냅샷도 `restore` 속성을 빈 목록으로 돌려줌
  - [x] 평가 케이스 추가: 실습 가공 1개, 보강 2개와 실제 모델 실행 (evals/README.md)
- [x] 룰: AWS Backup 계획·보존 기간·최근 백업 BKP-001~003 (CA-18, ADR-054) — 새 collector `backup`, 계획 없음은 REVIEW. 실습 `enable_backup`으로 계획 2개·빈 DynamoDB 테이블
  - [x] 룰·collector·테스트, 매핑 `kisa_verified: false`, 실습 Terraform·기대값, ISMS-P 검토표·Prowler 비교(`backup_plans_exist` 2.9.3·2.12.1)
  - [x] 실습 통합 테스트 결함 수정: `LAB_FLAGS`에 `enable_elb`가 없어 ELB 기대값 6개가 대조에서 빠지던 문제 (기본 실행 검사 `tests/test_lab_expected.py` 추가)
  - [x] 사용자 확인: KISA CA-18 매핑 원문 근거 (BKP-001·003 직접, BKP-002 해석) (2026-10-18). RDS-004에 7일 기준은 해석이라는 비고 추가
  - [x] 실습 계정 확인 (2026-10-18, `enable_backup`·`enable_elb` 켬, 첫 백업 뒤): `pytest -m lab` 통과. `SecurityAudit`으로 backup 조회 실패 없음, BKP-001 PASS·BKP-002 `daily` PASS·`short` FAIL·BKP-003 PASS. ELB 기대값 6개 처음으로 실제 대조해 일치. 백업 서비스 역할이 IAM-010 REVIEW(`ssm:SendCommand`)라 기대값에 추가. 끈 뒤(`enable_backup`·`enable_elb` false)에도 통과: BKP-001 REVIEW, BKP-002·003 N/A
  - [x] 평가 케이스 추가: 실습 가공 1개(`lab-bkp-002`, BKP-001·003은 실습에서 PASS라 없음), 보강 5개와 실제 모델 실행 (evals/README.md). 오라클이 찾은 BKP-002 증적의 계획 ID 누락 수정
- [x] Prowler OCSF 출력 어댑터 필요성 검토 — 보류, 후보로 내림 (2026-10-17, ADR-050). 대신 Prowler ISMS-P 대응표를 매핑 협의 참고 자료로 비교
  - [x] Prowler `kisa_isms_p_2023_aws` 대응표와 ISMS-P 매핑 초안 비교표 (`docs/ISMS_P_MAPPING_REVIEW.md` 참고 절) — 같음 10·다름 21·대응 없음 4, 협의 쟁점 4건에 참고 의견. RDS-005 추가 후 같음 11 (Prowler `rds_instance_transport_encrypted`도 2.7.1·2.10.2)
- [x] HTML 결과 뷰어와 공개 데모 (ADR-055, 2026-11-05) — 사용 편의·시연용 GUI. 실행 마법사·로컬 서버는 이후로 미룸
  - [x] `--format html` 리포터: 파일 하나짜리 오프라인 뷰어, JSON 이스케이프·해시 CSP, `textContent`만 사용 (`kompass/reporters/html_reporter.py`, `html/`)
  - [x] `kompass report --open`
  - [x] 화면: 개요·KISA 항목·Finding(필터·검색)·ISMS-P(초안)·증적 탭, finding 상세(판정·매핑·증적·AI 해설·추가 조사), 주소 해시
  - [x] 공개 데모: 가공 시나리오 `kompass/demo.py`, `scripts/build_demo.py` → `docs/demo/index.html`, 동기화 테스트
  - [ ] GitHub Pages 켜기 (사용자, 저장소 설정 `main` `/docs`)
- [x] 실제 계정 첫 점검 후속 (2026-11-27)
  - [x] 매뉴얼 보강: uv 설치·PATH·사내망 인증서, AWS 설정 파일 작성(Windows), 역할 프로필 콘솔 설명, 연결 확인, 문제 해결
  - [x] AWS 설정 파일 형식 오류(`ConfigParseError`)를 세션 오류 안내 메시지로 처리
  - [x] CT-002: 추적 버킷이 없으면(`NoSuchBucket`) FAIL, 추적·로깅 상태 증적, ERROR 메시지에 오류 코드 (ADR-056)
- [x] 클라우드 공급자별 구조 전환 (ADR-057, 2026-11-30~12-01). 2~3은 출력이 바이트 단위로 같음, 4~6은 저장 형식·경로·CLI 모양만 바뀌고 판정 결과와 기존 파일·명령·설정 호환 유지
  - [x] 결합 지점 검토와 구조 결정 (2026-11-30, ADR-057)
  - [x] CLAUDE.md 갱신: 원칙 2·5 공급자 일반화, 공급자 경계 규칙 (2026-11-30, 사용자 확인)
  - [x] 이동만 하는 커밋: AWS 코드 → `providers/aws/`, 공용 코드 → `core/`·`standards/`, import 경로만 수정 (2026-11-30). CLAUDE.md·ARCHITECTURE.md·RULES.md 경로 갱신. 파일을 쪼개지 않았으므로 레지스트리(룰 목록+실행기), `collectors/base.py`, 마스킹 패턴, `config.py`는 통째로 옮기거나 그대로 둠. 데모는 매핑 파일 주석 경로가 바뀌어 `mapping_digest`만 달라짐
  - [x] 경계 정리 세부 검토와 AWS 동작 영향 검토 (2026-11-30, ADR-057 "경계 정리 세부")
  - [x] 경계 정리 (3단계, 출력 바이트 동일) (2026-11-30)
    - [x] 바꾸기 전 출력 저장: 가공 데이터로 findings.json, 보고서 4종, 해설·종합 평가·추가 조사 LLM 전송 내용, MCP 도구 목록, CLI 도움말
    - [x] import 방향 규칙 테스트 (함수 안·`TYPE_CHECKING`·`importlib` 포함, SDK 목록, 룰 ID 유일·접두사), 알려진 위반 목록(줄어들기만 함)
    - [x] `ReadOnlyViolation`을 `core/guard.py`로 (클래스 하나, AWS 가드가 다시 내보냄)
    - [x] 룰 실행기·collector 인터페이스를 `core`로, AWS 레지스트리에는 룰 목록만 (순서 유지)
    - [x] `Provider` 프로토콜(이름·collector·룰·조사 도구)과 `providers/registry.py`, 룰 카탈로그(룰 ID → 제목 `rule_titles`)
    - [x] 룰 카탈로그를 필수 인자로: explainer·assessor·리포터·investigator·MCP 서버, `build_demo.py`·평가 실행기 호출부
    - [x] 조사 도구 공용 틀을 `agent/`로 (`agent/tooling.py`의 `Toolset`, AWS는 `AwsToolset`), `tests/agent/test_tools.py`와 픽스처를 `tests/providers/aws/`로
    - [x] 평가 채점기의 AWS CLI 검증기(botocore)를 `providers/aws/cli_check.py`로, 필수 인자로 넘김
    - [x] 바뀐 뒤 출력 비교 (78개 파일 차이 0), 공개 데모 동일, 남은 위반은 `core/snapshots.py`뿐
    - [x] 실제 계정 점검 전후 비교 (2026-12-01, 4단계 완료 시점에 함께 확인). 실습 계정 프로필이 이 PC에 없어 사용자 개인 계정(IAM 사용자, `SecurityAudit`)으로 `main`과 브랜치를 연달아 점검: 활성 리전 17개, finding 462건, 수집 실패 0건. 키·상태·메시지·심각도 모두 같음. 다른 것은 실제 AWS 쪽 변화뿐: CloudTrail 최근 전달 시각, IAM 역할 최근 사용 시각, EC2 응답의 목록 순서(VPC-002 finding 순서, 순서를 무시하면 스냅샷 같음). 보고서는 매핑 데이터 해시만 다름(주석 경로 수정, 예상한 차이). `main`이 쓴 버전 1 파일만 있는 저장소로 브랜치에서 보고서를 만들어도 같음. 실습 통합 테스트(`pytest -m lab`)는 실습 계정 준비 후
    - 위반 (이동 시점, 8곳, 3단계에서 7곳 해소): 룰 제목 조회로 AWS 룰 목록을 읽는 `interpreter/explainer.py`·`assessor.py`, `reporters/_format.py`, `agent/investigator.py`·`mcp_server.py`. AWS 세션·도구를 쓰는 `core/snapshots.py`, `agent/toolbox.py`. botocore를 쓰는 `evals/grader.py`
  - [x] 스키마 v2와 CLI (4단계) (2026-12-01)
    - [x] `provider`·`scope_id` 스키마, v1 읽기 호환 (기한 없음) (2026-12-01). `ScanTarget`·`Provider.scan_target`, 남은 경계 위반(`core/snapshots.py`) 해소, AWS 계정 ID 형식 검사는 AWS 공급자로. 디스크의 버전 1 점검·판정 결과로 재판정·보고서 테스트
    - [x] 저장 경로 `reports/<provider>-<scope_id>/`, 기존 경로 함께 찾기, 판정·해설·조사·증적 검토 경로를 한 함수에서 (2026-12-01). 기계용 결과는 `<종류>/<공급자>/<대상 ID>/`, 위치 규칙은 `SnapshotStore`, 읽는 위치는 `pipeline.existing_artifact`
    - [x] CLI 공급자 하위 명령 `kompass aws scan|collect|investigate|mcp`, 공통 옵션 한 곳, 기존 최상위 명령은 별칭(안내만, 결과 같음) (2026-12-01). AWS 옵션·세션 열기는 `providers/aws/cli.py`
    - [x] `--target <provider>-<scope_id>`, `--account-id`는 AWS 별칭. 판정 결과와 명령의 공급자가 다르면 중단. `evaluate`는 공급자를 `scan.json`에서 정함
    - [x] HTML 뷰어·MCP 출력의 필드 이름 (같은 커밋에서 스키마와 함께). MCP는 새 이름만 (사용자 결정, 2026-12-01)
    - [x] 호환 테스트: 옛 경로 점검으로 해설→보고서까지(완료: 버전 1 파일·위치로 재판정·보고서, 버전 1 위치 해설 부착, 두 배치에 걸친 최근 점검), 예전 명령·옵션(완료: 별칭 결과 동일, `--target`·`--account-id`, 공급자 불일치)
  - [x] 공급자별 커버리지(`coverage.yaml`)·룰 매핑·증적 요청 분리, COVERAGE.md 공급자별 표 (2026-12-01)
    - [x] 데모·평가셋을 AWS 공급자 패키지로 (`providers/aws/demo.py`, `providers/aws/evals/`, 사용자 결정)
    - [x] 자동화 분류는 `providers/aws/coverage.yaml`, 룰 매핑·증적 요청은 문구 그대로 `providers/aws/`로. 증적 요청의 공통분 분리는 두 번째 공급자를 더할 때 (사용자 결정)
    - [x] `Provider.mappings()`, 보고서 집계는 점검한 공급자의 매핑으로. 출력 비교: 매핑 데이터 해시만 다름
    - COVERAGE.md는 지금 AWS 표 하나다. 공급자별 표는 두 번째 공급자를 더할 때 만든다
  - [x] 공용 부품 추출: 수집 오류 분류기, 마스킹 식별자 체계, 가드 계약 테스트 (2026-12-01)
    - [x] 수집 실패 3분류 `FailureLog`·`ErrorClassifier`, `SessionError`를 `core`로. AWS는 `AwsErrorClassifier`
    - [x] 가드 계약 테스트: 등록된 공급자마다 사례 필수 (`tests/providers/test_guard_contract.py`)
    - [x] 마스킹: `IdentifierScheme`, AWS 식별자 체계(`providers/aws/identifiers.py`), `ProviderProfile`(룰 제목·식별자 체계)을 공용 코드의 필수 인자로. 출력 비교 78개 파일 차이 없음(마스킹된 LLM 전송 내용 포함)
    - GUID 공용 패턴은 지금 AWS 출력을 바꿀 수 있어 넣지 않음. 필요한 공급자(Azure)의 식별자 체계에서 정함
  - [x] 기준값 `aws:` 아래로 이동, 예전 모양 읽기·안내, 섞이면 중단 (2026-12-01). AWS 기준값은 `providers/aws/settings.py`, 룰은 `BaseRule[AwsSettings]`. 판정 결과의 기준값 모양은 그대로. MANUAL 부록 B·RULES.md·COVERAGE.md 키에 `aws.` 접두어
  - [x] ARCHITECTURE.md·RULES.md·MANUAL.md 갱신 (CLI 명령 예시 포함) (2026-12-01). 단계마다 고친 뒤 최종 점검: ARCHITECTURE 계층도·모델 정의·AWS 전용 절 표시, "공급자 추가" 절(새 공급자가 갖출 것), README 공급자 구조 소개, CLAUDE.md 모델 위치 규칙
- [ ] SG-005 공개 허용 포트 외 전체 개방 (ADR-059, 2026-12-07) — SSH를 비표준 포트로 옮긴 보안그룹이 SG-001에 걸리지 않던 문제
  - [x] 룰·테스트, `aws.ec2.public_ports` 기준값, 매핑(`kisa_verified: false`)·RULES.md·COVERAGE.md·매핑 검토표·MANUAL 부록 B·해설 평가 정답·조사 힌트, 공개 데모 재생성
  - [x] 실습 Terraform `kompass-lab-moved-ssh`와 기대값 (코드만)
  - [ ] KISA CA-09 매핑 원문 확인 (사용자)
  - [ ] 실습 계정 적용(`terraform apply`, 사용자)과 `pytest -m lab` 확인
- [ ] Azure 지원 (공급자 ADR 먼저: 의존성, 가드 방식, 1차 범위)
  - [x] ADR-058 초안 검토·미결 결정 (2026-12-02): 의존성 선택 설치 `azure`, Entra ID 포함(`Policy.Read.All`만), 실습 구독 Terraform, 인증 기본값 `az login`. 가드 위치 확인: ARM은 파이프라인 정책, Graph는 전송 계층(미들웨어는 직접 호출 시 건너뜀)
  - [ ] 실습 Terraform (`lab/azure/`, 사용자 실행)
  - [x] Azure 세션·읽기 전용 가드(ARM 전송 계층+파이프라인 정책, Graph 전송 계층)·가드 계약 테스트 (2026-12-02). ARM도 전송 계층에 둔 이유: SDK 자동 공급자 등록 정책의 POST가 파이프라인 정책을 거치지 않음 (ADR-058 확인 결과). Azure 테스트는 선택 설치가 없으면 건너뜀
  - [ ] Azure 공급자 등록 (`AzureProvider`): 선택 설치가 없는 환경에서도 AWS 점검이 동작하도록 등록 방식 결정
  - [ ] 실습 구독에서 가드·권한 확인
  - [ ] 1차 룰 (AZST-001~003, AZNSG-001~003, AZLOG-001, AZDEF-001, AZENT-001 후보), 룰마다 테스트 먼저
  - [ ] KISA 매핑 원문 확인 (사용자)
  - [ ] 문구·`Remediation.commands` 일반화 (Azure 해설이 필요할 때, 평가셋 재실행)
- [ ] 다른 기준 추가 (CSAP 등)

### 후보 (결정 기록에서 미룬 것, 우선순위 미정)

- 룰: S3 최소 TLS 버전 (CA-12, ADR-042·051. 2026-10-18 재검토 후 보류 유지, ADR-054), CloudWatch 경보 (CA-19, ADR-041), KMS 고객 관리형 키 자동 교체 (KISA 대응 항목 없음, ISMS-P 2.7.2 후보)
- 연동: Prowler OCSF 출력 어댑터 (ADR-050에서 보류. KISA 축 밖의 점검이 필요해지거나 다른 기준을 더할 때 다시 검토)
- LLM: 로컬 LLM 공급자 구현체 (ADR-007·029에서 자리만 둠), 종합 위험 평가의 평가 (ADR-034), 평가셋 난이도 보강과 LLM 판정자 지표 (ADR-033)
