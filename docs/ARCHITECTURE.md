# 아키텍처

## 계층 구조

```
Collector ──► Snapshot ──► Rule Engine ──► Finding ──► Mapper ──► Interpreter ──► Reporter
(공급자 SDK, (원본 설정    (결정론적       (판정 결과)   (KISA/       (LLM, 원문 조회, (JSON/MD/
 읽기 전용)    JSON 저장)    PASS/FAIL)                  ISMS-P 부착)  해석·조치안)     XLSX)
```

수집과 판정을 분리한다. 스냅샷을 저장해 두면 클라우드를 다시 호출하지 않고 룰만 바꿔 재판정할 수 있고, 감사 시 "어떤 데이터로 어떻게 판정했는지"를 재현할 수 있다.

LLM(Interpreter)은 파이프라인 맨 뒤에서 이미 확정된 finding을 읽기만 한다. finding의 `status`는 Rule Engine 이후 변경되지 않는다.

판정 뒤의 LLM 단계는 모두 선택이며 같은 원칙을 따른다: 룰별 해설·종합 위험 평가(Interpreter), 읽기 전용 추가 조사([Agent](#agent-추가-조사)), MCP 서버([MCP](#mcp-서버)), 제출된 증적 문서 검토([증적 문서 검토](#증적-문서-검토)). 결과는 판정 결과와 따로 저장하고, 같은 판정 결과에만 보고서에 붙인다.

## 디렉터리 구조

```
kompass-isms/
├── kompass/
│   ├── cli.py
│   ├── config.py            # kompass.yaml 읽기: 공급자별 판정 기준값 + 공용 LLM 설정
│   ├── pipeline.py          # 수집 → 저장 → 판정 → 결과 파일 (공급자를 고르는 곳)
│   ├── core/                # 공급자를 모르는 공용 코드 (ADR-057)
│   │   ├── models.py        # 공용 pydantic 모델
│   │   ├── rules/
│   │   │   ├── base.py      # BaseRule, 수집 오류 조회, 날짜 파싱
│   │   │   └── engine.py    # 룰 실행기 (실행할 룰은 호출하는 쪽이 넘김)
│   │   ├── collect.py       # Collector 인터페이스, 수집 실패 3분류(FailureLog·ErrorClassifier)
│   │   ├── errors.py        # SessionError (세션 전체를 쓸 수 없음)
│   │   ├── guard.py         # ReadOnlyViolation (모든 공급자 가드가 같은 예외를 냄)
│   │   ├── snapshots.py     # 점검 폴더 저장·불러오기·해시 대조
│   │   ├── masking.py       # LLM 전송 전 마스킹·전송 직전 검사, IdentifierScheme 인터페이스
│   │   └── profile.py       # ProviderProfile: 공용 코드가 쓰는 공급자 정보 (룰 제목, 식별자 체계)
│   ├── providers/           # 클라우드 공급자별 구현. 공급자끼리 서로 import하지 않는다 (ADR-057)
│   │   ├── base.py          # Provider 인터페이스 (이름, collector, 룰, 조사 도구)
│   │   ├── registry.py      # 공급자 목록, 룰 ID → 제목 (cli·pipeline만 씀)
│   │   └── aws/
│   │       ├── provider.py  # AwsProvider, collector 목록
│   │       ├── session.py   # 세션, 리전
│   │       ├── guard.py     # 읽기 전용 가드
│   │       ├── identifiers.py  # AWS 식별자 체계 (ARN, 리소스·고유·계정 ID, 이름 키)
│   │       ├── settings.py  # AWS 판정 기준값 (kompass.yaml의 aws:)
│   │       ├── tools.py     # 목적별 읽기 전용 조사 도구 (가드가 걸린 점검 세션만 사용)
│   │       ├── cli_check.py # 해설 평가용 AWS CLI 명령 검사 (botocore 모델)
│   │       ├── coverage.yaml  # KISA 항목별 자동화 분류 (AWS 룰 커버리지)
│   │       ├── rules.yaml     # AWS 룰 → KISA 항목, 룰별 ISMS-P 후보
│   │       ├── evidence_requests.yaml  # KISA 항목별 담당자 증적 요청 (ADR-037)
│   │       ├── demo.py      # 공개 데모용 가공 AWS 보고서 (ADR-055)
│   │       ├── evals/       # AWS 해설·증적 평가셋 케이스 로더·채점기·실행기 (ADR-033, ADR-049)
│   │       ├── collectors/  # 서비스마다 하나 (아래는 수집 대상)
│   │       │   ├── base.py
│   │       │   ├── iam.py
│   │       │   ├── s3.py
│   │       │   ├── ec2.py         # 보안그룹, VPC·서브넷·라우팅 테이블·ENI, 흐름 로그
│   │       │   ├── cloudtrail.py  # 추적, 추적 버킷 수명주기
│   │       │   ├── logs.py        # CloudWatch Logs 로그 그룹 (ADR-043)
│   │       │   ├── rds.py         # DB 인스턴스·클러스터·파라미터·스냅샷 (ADR-039)
│   │       │   ├── elb.py         # ALB·NLB·Classic 리스너·보안 정책 (ADR-052)
│   │       │   ├── guardduty.py   # 탐지기, GuardDuty 알림 규칙 (ADR-041)
│   │       │   └── backup.py      # AWS Backup 계획·선택·보호 리소스 (ADR-054)
│   │       └── rules/
│   │           ├── registry.py    # AWS 룰 목록 (순서가 finding 순서)
│   │           └── <서비스>/       # collector와 같은 이름, 룰 하나 = 파일 하나
│   ├── standards/           # 기준 데이터와 매핑 (공급자 공통)
│   │   ├── kisa_items.yaml  # KISA 항목 속성 (이름, 중요도, 쪽, ISMS-P 후보)
│   │   ├── isms_p_controls.yaml  # 별표 7 통제항목 101개
│   │   ├── data.py          # 공용 매핑 + 공급자 매핑 읽기·검증
│   │   └── mapper.py
│   ├── interpreter/         # LLM 해설·종합 평가·증적 검토
│   │   ├── llm.py           # 공급자 인터페이스, Claude 구현체 (ADR-030)
│   │   ├── explainer.py     # 룰별 해설·인용 검증 (explain_system.txt: 시스템 프롬프트)
│   │   ├── assessor.py      # 종합 위험 평가 (assess_system.txt, ADR-034)
│   │   ├── sources.py       # 원문 색인 조회·인용 검증 (ADR-029)
│   │   ├── documents.py     # 제출된 증적 문서 읽기·텍스트 추출 (ADR-049)
│   │   └── evidence_reviewer.py  # 요청별 증적 검토·발췌 대조 검증 (evidence_review_system.txt)
│   ├── reporters/
│   │   ├── json_reporter.py
│   │   ├── markdown_reporter.py
│   │   ├── xlsx_reporter.py
│   │   ├── html_reporter.py # 파일 하나짜리 HTML 뷰어 조립·이스케이프·CSP (ADR-055)
│   │   └── html/            # 뷰어 템플릿·viewer.js·viewer.css (패키지 데이터)
│   └── agent/               # 추가 조사, MCP 서버 (ADR-035). 조사 도구는 공급자 패키지에 있다
│       ├── tooling.py       # 조사 도구 인터페이스 (Toolset, ToolResult, 입력 검사)
│       ├── toolbox.py       # 마스킹 다리·도구 호출 예산·호출 기록 (T1, T2, …)
│       ├── investigator.py  # 룰별 추가 조사·사실↔호출 검증 (investigate_system.txt)
│       ├── mcp_server.py    # 판정 결과·조사 도구를 MCP 서버(stdio)로 노출 (ADR-038)
│       └── llm.py           # 에이전트 공급자 인터페이스, Claude 구현(SDK 도구 러너)
├── knowledge/               # 기준 문서 원문 (커밋 안 함), SOURCES.md, index.json(생성물, 커밋 안 함)
├── evals/                   # 평가 케이스·정답 (evals/README.md)
├── scripts/                 # 원문 색인 생성, 평가 케이스 생성, 평가 실행, 공개 데모 생성
├── lab/                     # 취약 실습 환경 Terraform, 기대 결과(expected.yaml)
├── tests/                   # kompass/ 구조를 따름. 실습 계정 통합 테스트는 tests/lab/
└── docs/
```

공급자 경계 (ADR-057):

- 공용 코드는 공급자 패키지·레지스트리와 클라우드 SDK를 import하지 않는다. 공급자 패키지끼리도 서로 import하지 않는다. 공급자를 고르는 곳은 `cli.py`, `pipeline.py`, `providers/registry.py`뿐이다. `tests/test_boundaries.py`가 함수 안·`TYPE_CHECKING`·`importlib` import까지 검사한다.
- 공용 코드가 공급자 정보(룰 제목, 마스킹 식별자 체계)를 써야 하면 고르는 곳이 판정 결과의 공급자로 `ProviderProfile`을 만들어 넘긴다. 해설·종합 평가·추가 조사·MCP 서버·증적 검토·Markdown·HTML 리포터의 필수 인자다. 기본값은 없다: 제목을 못 찾으면 룰 ID나 빈 문자열로 대체하는 코드라 연결을 빠뜨려도 오류 없이 제목만 사라지고, 식별자 체계를 빠뜨리면 식별자가 가려지지 않을 수 있다.
- 공급자마다 읽기 전용 가드 계약 사례가 있어야 한다 (`tests/providers/test_guard_contract.py`). 쓰기 API는 공용 `ReadOnlyViolation`으로 막히고, 허용한 조회는 가드를 통과해야 한다.
- 구조 전환은 마쳤다 (ADR-057, 2026-12-01). 새 공급자를 더하는 절차는 [공급자 추가](#공급자-추가).

## 핵심 모델

아래는 개요이며 정본은 [kompass/core/models.py](../kompass/core/models.py)다. 모든 모델은 frozen(생성 후 변경 불가)이고 정의되지 않은 필드를 거부하며, 시각은 시간대가 있는 값만 받는다.

```python
class Status(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    ERROR = "ERROR"               # 수집 실패, 권한 없음
    REVIEW = "REVIEW"             # 수집은 자동, 양호/취약 판단은 사람이 함
    NOT_APPLICABLE = "N/A"        # 점검 대상 리소스 없음

class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

class ScanTarget(BaseModel):     # 공급자가 점검 세션에서 만든다 (Provider.scan_target)
    provider: str                 # "aws" | "azure" | "gcp"
    scope_id: str                 # AWS 계정 ID, Azure 구독 ID, GCP 프로젝트 ID (경로에 안전한 문자만)
    principal: str                # 점검 수행 주체 (AWS 호출자 ARN 등)
    home_location: str            # AWS 기본 리전 등
    locations: tuple[str, ...]    # 위치 단위 리소스를 점검할 위치 (AWS 리전 등)
    excluded_locations: tuple[tuple[str, str], ...]  # 접근 거부로 범위에서 뺀 위치 (ADR-028)
    provider_details: dict[str, Any]  # 공급자 전용 값 (AWS: partition)

class Snapshot(BaseModel):
    service: str                  # collector 이름 ("iam", "s3", "ec2", ...)
    scope_id: str                 # 점검 대상. 공급자는 scan.json에 있다
    locations: tuple[str, ...]    # 수집한 위치 (AWS 리전 등)
    collected_at: datetime        # UTC
    data: dict[str, Any]          # API 응답 원본(필요한 부분), JSON 호환으로 정규화
    errors: tuple[CollectError, ...]  # API별 실패 기록

class Finding(BaseModel):
    rule_id: str                  # "S3-001" (형식 ^[A-Z][A-Z0-9]*-\d{3}$)
    resource: str                 # ARN 또는 리소스 ID(EC2: sg-…, vpc-…), 계정·리전 단위면 "account"
    region: str | None            # 위치 (AWS 리전 등). 전역 리소스는 None
    status: Status
    severity: Severity
    message: str                  # 사람이 읽는 판정 요약
    evidence: dict[str, Any]      # 판정 근거가 된 원본 설정 (증적), JSON 호환으로 정규화
    collected_at: datetime        # UTC
    mappings: Mappings | None     # Mapper가 with_mappings()로 채움

class Mappings(BaseModel):
    kisa: tuple[str, ...]
    isms_p: tuple[str, ...]
    kisa_verified: bool           # KISA 매핑의 원문 근거를 사용자가 확인했다
    isms_p_verified: bool         # ISMS-P 매핑은 공식 대응표가 없는 초안이다
```

`evidence`에는 판정에 실제로 쓴 값만 원본 그대로 담는다. 이것이 ISMS-P 증적이 된다.

`data`와 `evidence`는 생성 시 JSON으로 한 번 왕복시켜 정규화한다 (ADR-019). SDK 응답(boto3 등)의 `datetime`은 ISO 8601 문자열(`"2026-01-01T00:00:00Z"`)이, 튜플은 리스트가 된다. 바로 수집한 스냅샷과 저장했다 불러온 스냅샷이 같은 모양이므로 룰은 두 경우를 구분하지 않는다. 날짜 계산이 필요한 룰은 `core/rules/base.py`의 공용 파싱 함수를 쓴다.

`REVIEW`는 룰이 결정론적으로 내리는 상태다. "사람이 판단할 영역"임을 룰 정의에서 미리 정해 두는 것이며, LLM이나 에이전트가 다른 상태를 `REVIEW`로 바꾸는 것이 아니다.

## 항목 단위 집계

finding은 리소스 단위(버킷별, 사용자별, 보안그룹별)로 나오지만, KISA·ISMS-P 점검표는 항목 단위로 결과를 적는다. 항목 결과는 그 항목에 매핑된 모든 finding의 상태를 아래 우선순위로 집계한다.

```
FAIL > ERROR > REVIEW > PASS > N/A
```

| 항목 결과 | 조건 | 점검표 표기 |
|---|---|---|
| FAIL | FAIL이 하나라도 있음 | 취약 |
| ERROR | FAIL 없음, ERROR가 하나라도 있음 | 확인 불가 |
| REVIEW | FAIL·ERROR 없음, REVIEW가 하나라도 있음 | 검토 필요 |
| PASS | 모두 PASS 또는 N/A이고 PASS가 하나 이상 | 양호 |
| N/A | 모두 N/A | 해당 없음 |

- FAIL과 ERROR가 섞여 있으면 FAIL이다. 확인된 취약점이 있으면 항목은 취약이며, 확인 불가 리소스 수는 별도로 표시한다.
- ERROR가 섞인 항목은 절대 양호가 되지 않는다 (ADR-005).
- 집계 함수는 `models.py`에 두고, 우선순위 조합 전체에 대한 테스트를 둔다.

### `partial` 항목의 상한 (ADR-013)

[COVERAGE.md](COVERAGE.md)에서 `partial`로 분류한 항목은 위 규칙으로 PASS가 나오더라도 항목 결과를 `REVIEW`(검토 필요)로 낮춘다. 룰은 자기가 검사한 범위에서 정직하게 PASS를 내고(예: "이 보안그룹에는 전체 개방된 관리 포트가 없음"), 항목 기준 중 API로 확인할 수 없는 나머지(예: "주기적 검토")가 있다는 사실은 집계 단계가 반영한다.

- `partial` 항목에서 자동으로 나올 수 있는 결과: 취약, 확인 불가, 검토 필요. 양호는 나오지 않는다.
- 항목별 분류(full/partial/manual)는 매핑 데이터에 둔다.

## 인터페이스

```python
class Provider[S](Protocol):  # providers/base.py. S는 공급자의 점검 세션 정보 (AWS는 ScanContext)
    name: str
    collectors: Mapping[str, Callable[[], Collector[S]]]  # 순서가 수집 순서
    rules: Sequence[BaseRule]  # 순서가 finding 순서
    def toolset(self, scan: S) -> Toolset: ...  # agent/tooling.py

class Collector[S](Protocol):  # core/collect.py
    service: str
    def collect(self, scan: S) -> Snapshot: ...

class Rule(Protocol):
    id: str
    service: str
    title: str
    severity: Severity
    def evaluate(self, snapshot: Snapshot, settings: Settings) -> list[Finding]: ...  # core/rules/base.py BaseRule
```

- collector는 AWS 호출을 `providers/aws/collectors/base.py`의 `CallRecorder`로 감싼다. 실패를 아래 세 가지로 나눈 뒤의 처리는 공용 `FailureLog`(`core/collect.py`)가 하고, AWS 예외를 어디에 넣을지는 `AwsErrorClassifier`가 정한다.
  - 정상 응답은 데이터로, collector가 지정한 "설정 없음" 오류 코드(예: `NoSuchBucketPolicy`, 비밀번호 정책 `NoSuchEntity`)는 `Absent`로 받아 데이터로 기록한다.
  - 그 외 실패(권한 오류, 연결 실패, 호출 제한)는 `CollectError`(operation, region, error_code, message, resource)로 스냅샷 `errors`에 남긴다. 리소스 단위 호출이면 `resource`에 대상(버킷 이름 등)을 적어 그 리소스만 ERROR로 판정할 수 있게 한다.
  - 페이지 조회가 중간에 실패하면 받은 페이지도 버리고 실패로 기록한다. 목록 일부만 보고 "리소스 없음"으로 판정하지 않기 위해서다.
  - 정상 응답에서는 `ResponseMetadata`(HTTP 헤더, 요청 ID 등)를 뺀다. 헤더의 날짜 때문에 같은 설정도 매번 다른 스냅샷이 되는 것을 막는다.
  - 세션 전체 실패(`ExpiredToken`, `InvalidClientTokenId`, `UnrecognizedClientException`, `SignatureDoesNotMatch`, 자격증명 없음)는 기록하지 않고 `SessionError`로 중단한다. 호출마다 ERROR로 쌓으면 보고서 전체가 "확인 불가"로 채워질 뿐이다 (ADR-021).
  - kompass 코드 버그는 잡지 않고 실행을 중단한다: 가드 위반(`ReadOnlyViolation`), 잘못된 파라미터(`ParamValidationError`), 페이지 조회가 안 되는 API(`OperationNotPageableError`), 응답 형식에 없는 `result_key`. 특히 `result_key` 오타는 빈 목록, 즉 "리소스 없음"으로 둔갑하므로 호출 전에 응답 형식과 대조한다.
  - "설정 없음" 오류 코드는 호출마다 collector가 지정한다. 같은 코드가 다른 상황에서도 나올 수 있으므로(예: `GetLoginProfile`의 `NoSuchEntity`는 사용자 자체가 없을 때도 나온다) 호출별로 의미를 확인한다.
- 룰은 하나의 서비스 스냅샷만 입력으로 받는다. 여러 서비스를 엮는 판단은 Interpreter나 Agent의 몫이다.
- 룰은 스냅샷의 `errors`를 확인해서, 필요한 데이터 수집이 실패했으면 `ERROR` finding을 낸다.
- 점검 대상 리소스가 없으면 `NOT_APPLICABLE` finding 하나를 낸다.
- 실행기(`core/rules/engine.py`)의 규칙 (ADR-023). 실행할 룰은 점검한 공급자의 `rules`다
  - 스냅샷이 없는 서비스의 룰은 실행하지 않고 "건너뛴 룰"로 따로 돌려준다. PASS가 아니며, 해당 항목은 집계에서 "점검하지 않음"이 된다.
  - 룰은 항상 finding을 하나 이상 내야 하고, 자기 ID의 finding만 내야 한다. 어기면 실행을 중단한다.
  - 룰 코드의 예외는 잡지 않는다. 버그를 ERROR finding으로 숨기지 않는다.
  - finding의 `collected_at`은 스냅샷의 수집 시각이다 (판정 시각이 아니다).
  - 등록된 룰의 ID와 제목이 RULES.md와 일치하는지 테스트로 검사한다.
- 룰은 점검한 공급자의 판정 기준값(AWS: `providers/aws/settings.py`의 `AwsSettings`)만 받는다 (`BaseRule[S]`). 정의되지 않은 키는 거부한다. 오타가 조용히 무시되어 기본값으로 판정되는 것을 막는다.

## 스냅샷 저장

`snapshots.py`가 점검 결과를 파일로 남긴다 (ADR-003, ADR-022, ADR-027).

저장 위치와 결과 파일 경로는 [MANUAL.md 12장](MANUAL.md#12-결과물-구조)이 정본이다. 어느 폴더에서 실행해도 결과가 저장소 최상위의 `reports/` 한곳에 모인다 (ADR-027). 스냅샷은 `reports/snapshots/<공급자>/<대상 ID>/<scan_id>/`에 서비스별 JSON과 `scan.json`(ScanManifest: 공급자·대상, 수행 주체, 위치, kompass 버전, 시작·종료 시각, 파일별 SHA-256)으로 저장한다.

- 위치 규칙은 `SnapshotStore` 한곳에 있다 (ADR-057): 기계가 읽는 결과는 `<root>/<종류>/<공급자>/<대상 ID>/`, 사람이 보는 보고서는 `<root>/<공급자>-<대상 ID>/`(`Target.name`). 형식 버전 1 위치(`<root>/<종류>/<12자리 계정 ID>/`)도 읽는다. 결과를 찾을 때는 `find`(새 위치 → 버전 1 위치), 쓸 때는 `target_dir`만 쓴다. 해설·조사·증적 검토는 파일이 없으면 경고 없이 붙이지 않으므로, 읽는 위치를 `pipeline.existing_artifact` 하나로만 정한다.

- `scan.json`은 맨 마지막에 쓴다. 이 파일이 없는 폴더는 중단된 점검이므로 불러오지 않는다.
- 불러올 때 파일별 SHA-256을 `scan.json`과 대조해 손상·수정을 찾는다. 증적 신뢰성을 위한 장치이며, `scan.json` 자체까지 바꾸는 의도적 위조는 막지 못한다.
- 모든 파일은 UTF-8로 쓰고, 임시 파일에 쓴 뒤 이름을 바꾼다. 점검 폴더는 이미 있으면 덮어쓰지 않고 실패하며, POSIX에서는 소유자 전용 권한(0700)으로 만든다.
- 최신 점검 찾기는 완료된 점검 중 시작 시각이 가장 늦은 것이다 (두 배치를 함께 본다). 대상을 지정하지 않았는데 여러 대상의 점검이 있으면 오류를 낸다.
- `format_version`을 기록하고, 모르는 버전은 불러오지 않는다. 지금은 버전 2다 (ADR-057). 버전 1(AWS 전용: `account_id`, `partition`, `caller_arn`, `home_region`, `regions`, `excluded_regions`)은 기한 없이 읽으며, 불러올 때 `provider="aws"`, `scope_id`, `provider_details.partition`, `principal`, `home_location`, `locations`, `excluded_locations`로 바꾼다. 버전 2 파일에 예전 필드가 섞이면 바꾸지 않고 검증 오류로 드러낸다.
- 오래된 스냅샷은 자동으로 지우지 않는다.

## CLI 구조

- 클라우드에 접속하는 명령은 공급자 하위 명령이다: `kompass aws collect|scan|investigate|mcp` (ADR-057). 공급자 패키지가 인증·대상 옵션과 세션 열기를 정의하고(`providers/aws/cli.py`), 그 뒤의 흐름은 공용이다.
- 저장 파일만 읽는 명령(`evaluate`, `report`, `evidence`, `explain`, `review-evidence`)은 최상위에 두고, 공급자는 저장 파일(`scan.json`)에서 정한다. 이 버전이 모르는 공급자의 점검은 판정하지 않는다.
- 예전 최상위 명령(`kompass scan` 등)은 `kompass aws …`의 별칭이다. 안내만 표준 오류로 출력하고 결과는 같다.
- 저장 위치에 대상이 여럿이면 `--target <공급자>-<대상 ID>`로 고른다. `--account-id`는 AWS 대상의 별칭이다.
- `aws investigate`·`aws mcp`는 판정 결과의 공급자가 AWS가 아니면 시작하지 않는다.

## 점검 세션 (AWS)

공급자마다 점검 세션을 열고(`providers/<공급자>/cli.py`), 공용 흐름에는 `Provider.scan_target()`으로 만든 `ScanTarget`만 넘긴다. 아래는 AWS다.

`providers/aws/session.py`의 `open_scan()`이 한 번의 점검 실행에 쓸 `ScanContext`를 만든다 (ADR-021).

- 가드가 걸린 세션(`read_only_session()`), 계정 ID, 파티션, 호출자 ARN(점검 수행 주체), 기본 리전, 점검 리전을 묶는다. 모든 collector가 같은 값을 쓰므로 스냅샷 간 계정·리전이 어긋나지 않는다.
- 자격증명은 AWS 프로필로만 받는다: 액세스 키 프로필, 또는 `role_arn` + `source_profile` 역할 프로필. 역할 자격증명 발급·갱신은 botocore가 하며 `sts:AssumeRole`이 가드를 통과한다 (ADR-020, 확인됨). SSO 프로필은 지원하지 않는다(토큰 갱신이 가드에 막힐 수 있음, 미검증).
- 기본 리전은 `--region` → 프로필 리전 순서로 정하고, 없으면 중단한다. 다른 파티션에서 틀릴 수 있으므로 몰래 대체하지 않는다.
- 점검 리전은 `DescribeRegions(AllRegions=True)`의 활성 리전(`opt-in-not-required`, `opted-in`) 중에서 고른다. `--regions`에 알 수 없거나 비활성인 리전이 있으면 점검 전에 중단한다.
- 세션 단계 실패는 `SessionError`로 실행을 중단한다. 계정 ID조차 모르는 상태라 스냅샷을 만들 수 없기 때문이다. 개별 API의 권한 오류를 ERROR finding으로 기록하는 것(ADR-005)과 구분한다.
- `--regions`를 지정하지 않으면 리전마다 EC2 조회(`DescribeVpcs`)를 동시에 한 번 시도한다. 기본 리전은 되는데 접근이 거부되는 리전(`AccessDenied`, `UnauthorizedOperation` 등, SCP 리전 제한)은 점검 범위에서 빼고 `scan.json`의 `excluded_regions`와 보고서에 "점검 범위 밖"으로 남긴다. 기본 리전까지 거부되면 권한 부족이므로 빼지 않는다. 직접 지정한 리전은 확인하지도 빼지도 않는다 (ADR-028).
- `--regions`는 리전 리소스(EC2·VPC 등)에만 적용한다. S3 버킷은 버킷 목록이 전역이므로 리전과 관계없이 모두 점검하고 버킷 리전을 증적에 남긴다. IAM과 계정 단위 설정은 전역이다.
- 모든 client는 점검 도구용 기본 설정을 쓴다: 재시도 `standard` 방식 최대 10회(호출 제한 대응), 연결 대기 10초, 요청 식별자 `kompass/<버전>`. 요청 식별자로 점검 대상 계정의 CloudTrail에서 kompass의 호출을 구분할 수 있다.
- `expected_account_id`(CLI `--account-id`)를 주면 실제 계정이 다를 때 중단한다. 엉뚱한 프로필로 다른 계정을 점검하는 실수를 막는다.
- `regions`에 문자열 하나를 넘기면 `TypeError`. 리전 상태 필드(`OptInStatus`)가 없는 리전은 활성으로 넣는다 (조용히 빠지지 않고 collector 단계에서 드러나도록).
- MFA가 필요한 역할 프로필(`mfa_serial`)은 botocore가 터미널에서 코드를 물으므로 대화형 실행에서만 쓴다.
- boto3 세션은 스레드 안전하지 않다. 병렬 수집을 도입하면 client를 미리 만들거나 스레드마다 `read_only_session()`으로 세션을 만든다.

## 읽기 전용 가드

공급자마다 가드를 두고, 모든 가드는 공용 `ReadOnlyViolation`(`core/guard.py`)을 낸다. 등록된 공급자마다 계약 사례가 있어야 한다 (`tests/providers/test_guard_contract.py`). AWS 외 공급자는 이름 접두사나 HTTP 메서드가 아니라 오퍼레이션 허용 목록으로 판정한다 (ADR-057, CLAUDE.md 원칙 2). 아래는 AWS다.

`providers/aws/guard.py`는 boto3 세션에 botocore `before-call` 이벤트 훅을 등록해서, 허용 목록에 없는 오퍼레이션 호출 시 예외를 발생시킨다.

- 허용: 이름이 `Describe`, `Get`, `List`로 시작하는 오퍼레이션, `GenerateCredentialReport`
- 예외 (서비스까지 일치해야 함): `sts:AssumeRole`은 역할 기반 점검 세션에 필요하다 (ADR-020). `AssumeRoleWithSAML`, `AssumeRoleWithWebIdentity` 등 변형은 허용하지 않는다. `cloudtrail:LookupEvents`, `iam:SimulatePrincipalPolicy`는 에이전트 추가 조사에 쓴다 (ADR-036). 접두어 전체(`Lookup*`, `Simulate*`)가 아니라 이 작업만 허용한다
- 그 외 모든 오퍼레이션은 `ReadOnlyViolation` 예외. 요청이 나가기 전에 막으며 paginator, waiter, resource API도 같은 경로로 막힌다
- 모든 collector와 에이전트 도구는 가드가 적용된 세션만 사용한다
- 세션은 `read_only_session()`으로만 만든다. botocore client는 생성 시점의 이벤트 훅만 복사하므로, 이미 있는 세션에 나중에 가드를 걸면 그 전에 만든 client는 보호되지 않는다 (확인됨). 그래서 기존 세션에 가드를 "설치"하는 함수는 두지 않는다
- `ReadOnlyViolation`은 botocore 예외(`ClientError`, `BotoCoreError`)를 상속하지 않는다. collector가 수집 실패를 잡아 ERROR로 기록할 때 가드 위반을 함께 삼키지 않게 하기 위해서다. 가드 위반은 수집 실패가 아니라 코드 버그이므로 실행을 중단시킨다

IAM 역할을 `SecurityAudit`로 제한하는 것과 별개로, 코드 레벨에서도 이중으로 막는다.

## 매핑 데이터

매핑은 YAML 파일 5개로 나눈다 (ADR-025, ADR-037, ADR-057). 공급자와 무관한 KISA 항목 속성과 ISMS-P 통제항목은 `kompass/standards/`에, 공급자마다 다른 자동화 분류·룰 매핑·증적 요청은 `kompass/providers/<공급자>/`에 둔다. 중요도는 KISA 항목의 속성이고 자동화 분류는 (공급자, 항목)의 속성이므로 룰마다 적지 않는다. 공급자가 `mappings()`로 두 쪽을 합친 `MappingData`를 넘기고, 보고서 집계는 점검한 공급자의 것을 쓴다. 증적 요청은 문구에 AWS 용어가 있어 지금은 통째로 AWS 데이터이며, 클라우드 공통 요청은 두 번째 공급자를 더할 때 나눈다.

```yaml
# standards/kisa_items.yaml — 공급자와 무관한 항목 속성의 정본 (COVERAGE.md 요약표와 테스트로 대조)
items:
  CA-10:
    title: 스토리지 리소스 퍼블릭 접근 관리
    importance: 중              # KISA 원문 중요도 (상 | 중 | 하)
    page: 863
    isms_p: ["2.10.2"]          # 항목 → ISMS-P 후보
    isms_p_verified: false

# providers/aws/coverage.yaml — 항목별 자동화 분류 (full | partial | manual). 항목과 하나씩 맞아야 한다
items:
  CA-10: partial

# providers/aws/rules.yaml — 룰 → KISA 항목 (RULES.md "KISA" 칸과 테스트로 대조)
rules:
  S3-001: {kisa: [CA-10], isms_p: ["2.10.2"], kisa_verified: true, isms_p_verified: false}

# standards/isms_p_controls.yaml — 별표 7의 101개 통제항목 번호와 명칭
controls:
  "2.10.2": 클라우드 보안

# providers/aws/evidence_requests.yaml — KISA 항목별 담당자 증적 요청 (근거 구절은 원문 색인과 테스트로 대조)
items:
  CA-09:
    verified: false             # 요청 문구를 사용자가 원문과 대조해 확인했는가
    requests:
      - request: 보안그룹·방화벽 규칙 주기적 검토 기록
        purpose: 접근 제어 정책의 주기적 검토 수행 여부 확인
        basis: 접근 제어 정책을 주기적으로 검토하고 불필요한 규칙이 존재하지 않는 경우
```

- 매핑은 판정(`findings.json`) 때가 아니라 보고서를 만들 때 붙인다. 매핑을 고쳐도 다시 판정할 필요 없이 보고서만 다시 만든다. 보고서에는 네 파일의 SHA-256을 남긴다.
- 증적 요청 목록(`AuditReport.evidence_requests`)도 보고서를 만들 때 정한다. partial·manual 항목은 항상, full 항목은 결과가 확정되지 않았거나(검토 필요·확인 불가·점검하지 않음·미구현) 검토 필요·확인 불가 finding이 있을 때만 넣고, 그 finding을 확인 대상으로 붙인다. LLM을 쓰지 않는다.
- `kisa_verified`(원문 근거를 사용자가 확인)와 `isms_p_verified`(공식 대응표가 없는 초안)를 나눠 기록하고, 보고서에 ISMS-P 매핑이 초안임을 표시한다.

## 설정

`config.py`의 `load_settings`가 `kompass.yaml`을 읽는다 (ADR-057). 판정 기준값은 공급자 이름 아래(`aws:`)에 두고, 모양은 공급자가 정한다(`Provider.settings_model`, AWS: `AwsSettings`). `llm:`은 공용이다. 키와 기본값은 [MANUAL.md 부록 B](MANUAL.md#b-kompassyaml-전체-키)가 정본이며, 테스트(`tests/test_config.py`)가 기본값과 대조한다.

- 이전 버전의 모양(맨 위의 `iam:`·`ec2:` 등)은 AWS 기준값으로 읽고, 실행할 때 `aws:` 아래로 옮기라고 안내한다. 예전 모양과 `aws:`가 한 파일에 함께 있으면 판정 전에 중단한다.

- 섹션마다 pydantic 모델이고 정의되지 않은 키를 거부한다 (ADR-023). 오타가 조용히 기본값으로 판정되는 것을 막는다.
- 기본값은 일반적인 권고 수준이다. "기관 정책에 따라"가 설정값으로 표현되는 기준은 여기서 받아 판정한다 (ADR-017).
- 판정 결과 파일과 보고서에는 점검한 공급자의 판정 기준값만 남긴다 (`Settings.for_provider`). 모양은 형식이 바뀌기 전과 같다(`ec2`·`iam` … 섹션). `llm` 섹션은 판정과 무관하므로 남기지 않는다 (ADR-030).
- 키는 그 값을 쓰는 룰을 구현할 때 더한다.

## Interpreter (LLM 해설)

1. finding을 마스킹한다 (`core/masking.py`, 치환 테이블은 `Masker` 인스턴스 안에만 있고 저장·전송하지 않는다). 공급자 식별자(AWS ARN·리소스 ID·계정 ID)는 공급자의 식별자 체계(`providers/aws/identifiers.py`)가 알아보고, 치환 순서·이름·IP·개인정보는 공용이다. 이름은 보고서 전체 finding에서 모으고, dict 키도 마스킹한다. 보내기 직전에 원본 리소스 값·일부만 가려진 값·남은 이름이 있으면 그 룰은 보내지 않는다 (ADR-032).
   - ARN은 서비스·리소스 종류(첫 구간)만 남기고 계정과 경로 구간을 모두 바꾼다 (`arn:aws:iam::MASKED_ACCOUNT_1:user/MASKED_NAME_1`). S3 ARN은 전부 바꾼다. 리소스 ID는 종류를 남긴다 (`MASKED_SG_1`). IAM 고유 ID·액세스 키 ID도 바꾼다.
   - AWS 관리형 ARN(계정 `aws`)과 `0.0.0.0/0`, `::/0`은 판정의 의미이므로 남긴다.
2. 매핑된 항목코드로 원문 색인(`sources.py`, `knowledge/index.json`)에서 원문을 꺼낸다 (ADR-029). 색인은 `uv run python scripts/build_source_index.py`로 만들며, 원문 PDF의 SHA-256이 `knowledge/SOURCES.md` 기록과 다르면 만들지 않는다.
3. LLM은 구조화된 출력(pydantic 스키마)으로 해설, 인용, 위험도 의견, 조치안을 낸다. 해설은 `Finding.key`(`룰:리전:리소스`)로 finding에 붙인다.
4. 인용 검증: 인용된 항목코드가 그 finding의 매핑에 있고, 인용 구절이 그 항목 원문에 있어야 한다 (공백·가운뎃점 변형 무시, 공백 제외 6자 이상). 아니면 한 번 재시도하고, 그래도 아니면 "검증되지 않음"으로 표시한다.
5. 마스킹을 복원해서 보고서에 넣는다.
6. 룰별 해설이 끝나면 보고서 전체로 종합 위험 평가를 한 번 만든다 (`assessor.py`, ADR-034). 시나리오가 참조한 finding 키와 조치 순서의 룰 목록을 코드로 검증한다.

LLM 응답 스키마에는 `status` 필드를 두지 않는다.

## Agent (추가 조사)

`kompass aws investigate`가 취약·검토 필요 finding을 룰 단위로 추가 조사한다 (ADR-035).

- 루프는 Anthropic SDK의 도구 러너로 만들고 공급자 인터페이스(`agent/llm.py`) 뒤에 둔다. 테스트는 가짜 공급자를 쓴다.
- 도구는 목적별 읽기 도구 12개(`providers/aws/tools.py`)뿐이다. 범용 "아무 읽기 API" 도구는 두지 않는다. 판정 결과와 같은 계정·리전 범위의 가드 세션으로만 호출하며, 다른 계정이면 세션 오류로 중단한다. 가드 허용 목록의 조사용 예외는 `cloudtrail:LookupEvents`, `iam:SimulatePrincipalPolicy` 두 개다 (ADR-036).
- 도구마다 반환 필드와 식별자 필드를 선언해 필드 단위로 마스킹하고, 필요 없는 자유 텍스트는 버린다.
- 마스킹 다리(`agent/toolbox.py`): LLM이 도구 입력에 쓴 자리표시자는 로컬에서 원래 값으로 바꿔 AWS를 호출하고, 도구 결과는 마스킹해 돌려준다. 결과에도 전송 직전 검사(`Masker.require_clean`)를 적용한다.
- 조사 결과 스키마에는 status가 없다. "확인된 사실"마다 근거 도구 호출 ID(`T1`, `T2`, …)를 달고, 실제로 있었던 호출만 참조해야 "근거 검증됨"이 된다.
- 룰 하나당 도구 호출·반복·토큰 상한을 둔다. 비용은 미리 셀 수 없어 상한으로 계산한 최대 비용을 보여 준다.
- 가드 위반(`ReadOnlyViolation`)은 조사 실패가 아니라 코드 버그이므로 전체 조사를 중단한다.
- LLM 응답·도구 호출·결과를 모두 `reports/investigations/`에 남긴다.

## MCP 서버

`kompass aws mcp`가 판정 결과와 조사 도구를 stdio MCP 서버로 노출한다 (ADR-038).

- 도구는 판정 결과 조회(`kompass_findings`)와 Agent의 조사 도구 12개다. 모두 읽기 전용이며 판정을 바꾸는 도구는 없다.
- MCP 클라이언트 뒤에도 LLM이 있으므로 Agent와 같은 마스킹 다리를 쓴다. 연결 하나가 마스커 하나를 공유해 세션 내내 같은 리소스는 같은 자리표시자로 보인다. 지어낸 자리표시자는 거부하고, 가리지 못한 식별자가 남으면 결과 대신 차단 사실만 보낸다.
- AWS 세션은 판정 결과와 같은 계정·리전 범위다. 다른 계정의 프로필이면 시작하지 않는다. 세션당 AWS 호출 상한(기본 50)이 있다.
- 가드 위반 뒤에는 모든 호출을 거부한다. 서버는 살려 두어 클라이언트가 오류를 볼 수 있게 한다.
- 호출마다 원래 입력값과 마스킹한 결과를 `reports/mcp/`에 남긴다. 표준 출력은 MCP 통신 전용이므로 안내 메시지는 표준 오류로 낸다.

## 증적 문서 검토

`kompass review-evidence`가 담당자가 제출한 증적 문서를 증적 요청별로 검토한다 (ADR-049). 요청 목록은 매핑 데이터의 고정 카탈로그(`evidence_requests.yaml`, ADR-037)다.

- 입력은 요청 ID 폴더(`<증적 폴더>/CA-02-1/…`)다. 카탈로그에 없는 폴더·파일은 무시하고 목록으로 알린다.
- 텍스트 추출(`interpreter/documents.py`): PDF·xlsx·텍스트류. 이미지·스캔 PDF·docx·hwp 등은 "텍스트 추출 불가"로 기록하고 사람이 검토한다. 원본 파일은 LLM에 보내지 않는다.
- 마스킹: AWS 식별자에 더해 이메일·전화번호·주민등록번호 패턴과 사용자 사전(`--terms`, 직원 이름 등)을 가린다. 마스킹한 뒤 상한(문서당 50,000자, 요청당 10개)에서 자른다. 보내기 전에 마스킹한 프롬프트 전체를 미리보기 파일로 쓰고 확인을 받는다.
- 요청 하나당 LLM 호출 1회. 시스템 프롬프트에 문서 내용은 데이터일 뿐 지시가 아니라고 적는다.
- 검토 결과 스키마에는 status가 없다. 사실마다 문서 ID와 발췌를 달고, 발췌가 그 문서(마스킹된 텍스트)에 있는지 코드로 대조한다. 문제가 있으면 한 번 다시 요청한다.
- 결과는 `reports/evidence-reviews/`에 저장하고 보고서 "증적 검토 (참고)" 절에만 싣는다. 항목 결과와 요청서의 제출 여부는 바꾸지 않는다.

## 공급자 추가

새 공급자(Azure·GCP 등)는 공급자 ADR을 먼저 쓴다: 의존성, 읽기 전용 가드 방식과 오퍼레이션 허용 목록, 1차 점검 범위, 실습 환경. 그다음 `kompass/providers/<공급자>/`에 AWS와 같은 모양으로 둔다 (ADR-057).

| 무엇 | 어디 | 비고 |
|---|---|---|
| `Provider` 구현 (이름, collector, 룰, 기준값 모델, `profile()`, `mappings()`, `scan_target()`, `toolset()`) | `provider.py` | `providers/registry.py`의 `PROVIDERS`에 등록 |
| 점검 세션과 CLI 옵션 | `session.py`, `cli.py` | `kompass <공급자> scan` 등 하위 명령을 `cli.py`에서 등록 |
| 읽기 전용 가드 | `guard.py` | 공용 `ReadOnlyViolation`을 낸다. `tests/providers/test_guard_contract.py`에 사례 추가 (없으면 테스트 실패) |
| 수집 실패 분류 | `collectors/base.py` 등 | `ErrorClassifier` 구현, 처리는 공용 `FailureLog` |
| 룰 | `rules/<서비스>/` | 룰 하나 = 파일 하나, `BaseRule[<공급자 기준값>]`. 룰 ID 접두사 Azure `AZ`, GCP `GC` (테스트로 검사) |
| 판정 기준값 | `settings.py` | `kompass.yaml`의 `<공급자>:` 섹션 |
| 마스킹 식별자 체계 | `identifiers.py` | `IdentifierScheme`. 리소스 ID·구독·테넌트 등 공급자 식별자 |
| 매핑 데이터 | `coverage.yaml`, `rules.yaml`, `evidence_requests.yaml` | 원문 근거를 확인하기 전까지 `kisa_verified: false` (원칙 7) |
| 조사 도구 (선택) | `tools.py` | `Toolset` 구현 |

공용 코드는 새 공급자를 위해 고치지 않는다. 공용 코드를 고쳐야 한다면 경계가 빠진 것이므로 먼저 공용 인터페이스로 올린다. `tests/test_boundaries.py`가 공급자 간 import와 공용 코드의 공급자 import를 막는다.
