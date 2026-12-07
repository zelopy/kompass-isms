# kompass 사용 매뉴얼

## 0. 이 문서에 대해

kompass로 AWS 계정을 점검하는 진단 담당자를 위한 문서다. 설치부터 점검, 보고서 해석, 수동 항목의 증적 처리, LLM 기능, 결과물 관리까지 다룬다.

명령·옵션, 결과물 경로, 설정 키, 종료 코드는 이 문서가 정본이다. 다른 문서는 이 문서를 가리킨다.

다루지 않는 것과 찾을 곳:

| 내용 | 문서 |
|---|---|
| 룰별 판정 기준 | [RULES.md](RULES.md) |
| KISA 항목별 자동화 범위 | [COVERAGE.md](COVERAGE.md) |
| ISMS-P 매핑 근거 | [ISMS_P_MAPPING_REVIEW.md](ISMS_P_MAPPING_REVIEW.md) |
| 내부 구조 | [ARCHITECTURE.md](ARCHITECTURE.md) |
| 설계 결정과 이유 | [DECISIONS.md](DECISIONS.md) |
| 개발 규칙, 테스트 | [CLAUDE.md](../CLAUDE.md), [PLAN.md](PLAN.md) |
| LLM 평가셋 | [evals/README.md](../evals/README.md) |
| 실습 환경 | [lab/README.md](../lab/README.md) |

표기:
- `<자리표시자>`는 실제 값으로 바꾼다.
- 💲 표시가 있는 명령은 Claude API를 호출해 비용이 발생한다.
- 명령 예시는 저장소 최상위에서 `uv run kompass …`로 실행하는 것을 기준으로 한다.

## 1. 개요

### 1.1 kompass가 하는 일과 하지 않는 일

kompass는 AWS 계정의 설정을 **읽기 전용**으로 수집하고, 코드로 작성한 룰로 양호·취약을 판정해 KISA 클라우드 취약점 점검 항목(CA-01~19)과 ISMS-P 통제항목 기준의 점검표를 만든다.

| 하는 일 | 하지 않는 일 |
|---|---|
| IAM, S3, EC2(보안그룹·VPC), CloudTrail, CloudWatch Logs, RDS, ELB, GuardDuty, AWS Backup 설정 수집 | 대상 계정의 설정 변경 (조회 외의 호출은 코드에서 막힘) |
| 룰 41개로 판정하고 판정 근거(원본 설정)를 증적으로 남김 | LLM으로 양호·취약 판정 |
| KISA 항목·ISMS-P 통제항목 단위로 집계한 보고서 (Markdown, Excel, JSON) | 정책·절차·주기적 검토처럼 API로 볼 수 없는 기준의 자동 판정 |
| 자동 점검으로 확인할 수 없는 항목의 증적 요청서 | ISMS-P 인증 심사 결과 보장 |
| (선택) LLM 해설, 에이전트 추가 조사, 제출 증적 검토 | 인스턴스 내부(OS·애플리케이션) 점검 |

결과는 점검 보조 자료다. ISMS-P 매핑은 담당자 협의 전의 초안이다.

### 1.2 동작 원칙

- **판정은 코드가 한다.** 같은 스냅샷을 판정하면 언제나 같은 결과가 나온다. LLM 해설·추가 조사·증적 검토는 판정 결과를 읽기만 하고 바꾸지 않는다.
- **읽기 전용을 두 번 막는다.** 점검 프로필에는 `SecurityAudit` 정책만 부여하고, 코드에서도 조회 외의 AWS 호출을 요청 전에 차단한다 (허용 범위는 [11장](#11-보안과-데이터-취급)).
- **확인하지 못한 것은 양호가 아니다.** 권한 오류나 수집 실패는 "확인 불가"로 보고한다. 자동 점검만으로 판단할 수 없는 항목은 "검토 필요"를 넘지 않는다.
- **LLM에는 가린 값만 보낸다.** 계정 ID, IP, ARN, 리소스 이름(증적 검토는 개인정보까지)을 자리표시자로 바꿔 보내고, 응답을 받은 뒤 로컬에서 되돌린다.

### 1.3 전체 흐름

```
 collect ──► evaluate ──► report ─────────────► 보고서 (md, xlsx, json, html)
 └───── scan ─────┘          │
                             ├─ evidence ───────► 증적 요청서 → 담당자 → 제출 문서
                             │                                            │
 (선택)                       ├─ explain 💲       ─┐                       │
                             ├─ investigate 💲   ─┼─► 보고서에 "참고" 절   │
                             ├─ review-evidence 💲 ┘◄───────────────────────┘
                             └─ mcp ─────────────► MCP 클라이언트 (Claude Code 등)
```

| 명령 | AWS 호출 | LLM 호출 | 하는 일 |
|---|---|---|---|
| `aws collect` | 함 (읽기) | 안 함 | 설정을 수집해 스냅샷으로 저장 |
| `evaluate` | 안 함 | 안 함 | 저장된 스냅샷을 판정 |
| `aws scan` | 함 (읽기) | 안 함 | collect + evaluate (+ 보고서) |
| `report` | 안 함 | 안 함 | 판정 결과에 매핑을 붙여 보고서 생성 |
| `evidence` | 안 함 | 안 함 | 담당자 증적 요청서 생성 |
| `explain` 💲 | 안 함 | 함 | 조치가 필요한 결과의 룰별 해설, 종합 위험 평가 |
| `aws investigate` 💲 | 함 (읽기) | 함 | 취약·검토 필요 결과의 추가 조사 |
| `review-evidence` 💲 | 안 함 | 함 | 제출된 증적 문서 검토 |
| `aws mcp` | 함 (읽기) | 클라이언트가 함 | 판정 결과와 조사 도구를 MCP 서버로 제공 |

클라우드에 접속하는 명령(`collect`, `scan`, `investigate`, `mcp`)은 공급자 하위 명령이다: `kompass aws scan`. 저장 파일만 읽는 명령은 공급자를 저장 파일에서 알아내므로 그대로 `kompass report`처럼 쓴다. 예전 명령(`kompass scan` 등)도 `kompass aws …`의 별칭으로 계속 동작하며, 실행하면 새 명령을 쓰라는 안내만 표준 오류로 출력한다 (ADR-057).

### 1.4 LLM 기능은 언제 쓰나

LLM 기능을 쓰지 않아도 점검 결과는 모두 나온다. 판정, KISA·ISMS-P 매핑, 판정 근거 증적, 점검표, 증적 요청서는 LLM 없이 만들어진다. 판정이 LLM에 기대면 같은 계정을 다시 점검했을 때 결과가 달라질 수 있고 감사인에게 근거를 설명하기 어렵기 때문에, LLM은 필수 단계에서 뺐다.

LLM 기능은 판정 다음에 사람이 손으로 하던 일을 줄인다. 무엇이 취약한지는 코드가 알려 주고, LLM은 그 결과를 어떻게 설명하고 무엇부터 고치며 어떻게 확인할지를 돕는다.

| 명령 | LLM 없이 할 때 | LLM이 하는 일 |
|---|---|---|
| `explain` 룰별 해설 ([8장](#8-llm-해설-explain-)) | 메시지 한 줄을 보고 KISA·ISMS-P 원문을 찾아 인용하고, 위험 설명과 조치 명령을 직접 작성 | 원문 인용, 위험 설명, 우선순위 의견, AWS CLI·Terraform 조치안 초안 작성. 인용은 원문과 대조해 검증 |
| `explain` 종합 위험 평가 ([8장](#8-llm-해설-explain-)) | finding을 하나씩 따로 봄 | 여러 결과가 겹쳐 생기는 위험 시나리오와 조치 순서 정리. 예: MFA 없는 관리자, 넓게 열린 보안그룹, 꺼진 CloudTrail이 함께 있으면 침해 뒤 추적이 어려움 |
| `investigate` 추가 조사 ([9장](#9-에이전트-추가-조사-investigate-)) | 콘솔에서 정책 전문, 변경 이력, 실제 유효 권한을 직접 확인 | 읽기 전용 도구로 CloudTrail 변경 이력, 권한 시뮬레이션 등을 스스로 조회해 판단 근거 보강 |
| `review-evidence` 증적 검토 ([7.2](#72-제출-증적-검토-review-evidence-)) | 담당자가 낸 문서를 직접 읽고 부족한 점을 정리 | 요청별로 확인된 사실, 부족한 점, 추가 요청 사항을 1차 정리. 사실마다 문서 발췌를 대조 |
| `mcp` ([10장](#10-mcp-서버-연동-mcp)) | 결과 파일을 직접 열어 찾아봄 | Claude Code 같은 클라이언트에서 질문하며 결과를 살펴보고 추가 조사 |

쓰지 않아도 되는 경우:
- 어떤 항목이 취약한지만 확인하면 되는 경우. 보고서만으로 충분하다.
- 조치가 필요한 결과(취약·확인 불가·검토 필요)가 적어 직접 정리하는 편이 빠른 경우.
- 계정 정보를 마스킹해서라도 외부 API로 보낼 수 없는 경우.

쓸 만한 경우:
- 감사인·경영진에게 낼 보고서나 담당자에게 보낼 조치 요청을 써야 하는 경우. `explain`이 원문 인용과 조치안 작성 시간을 줄인다.
- 취약 결과가 많아 조치 순서를 정해야 하는 경우. 종합 위험 평가를 본다.
- 취약 결과의 실제 영향(누가 언제 바꿨는지, 권한이 실제로 쓰일 수 있는지)을 확인해야 하는 경우. `investigate`를 쓴다.
- "검토 필요" 항목이 많아 제출 문서 검토가 오래 걸리는 경우. `review-evidence`를 쓴다.

LLM 출력은 판정을 바꾸지 않는다. 보고서의 "참고" 절에 따로 붙고, 검증하지 못한 내용은 "검증되지 않음"으로 표시된다. 조치 명령과 증적 검토 결과는 초안이므로 사람이 확인한 뒤 쓴다. 처음 써 볼 때는 `explain --dry-run`으로 대상과 예상 비용을 먼저 본다.

## 2. 설치와 준비

### 2.1 요구 사항

- Windows, macOS, Linux
- [uv](https://docs.astral.sh/uv/) (설치는 [2.2](#22-설치))
- Python 3.12. `uv sync`가 자동으로 받아 저장소의 `.venv`에만 설치하므로 따로 설치하지 않아도 된다. kompass는 3.12만 지원한다(`requires-python = ">=3.12,<3.13"`). PC에 다른 버전(3.13 이상 등)이 설치되어 있어도 그대로 두면 되고, 그 버전으로는 kompass를 설치할 수 없다.
- AWS CLI는 필요 없다. 자격증명 설정 파일만 있으면 된다 ([2.3](#23-점검용-aws-자격증명)).
- 점검 대상 AWS API에 접속할 수 있는 네트워크. LLM 기능을 쓰면 Anthropic API에도 접속해야 한다.

### 2.2 설치

**1. uv 설치**

```powershell
# Windows PowerShell
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
```

```bash
# macOS·Linux
curl -LsSf https://astral.sh/uv/install.sh | sh
```

Windows에서는 `%USERPROFILE%\.local\bin\uv.exe`에 설치되고 이 폴더가 사용자 PATH에 추가된다. 바뀐 PATH는 **새로 시작한 프로그램에만** 적용된다.

- VS Code·Cursor 같은 편집기의 터미널에서 쓸 때는 편집기의 **모든 창**을 닫아 프로세스를 완전히 끝낸 뒤 다시 실행한다. 창이 하나라도 남아 있으면 메인 프로세스가 유지되어 새 창도 예전 PATH를 물려받는다. "Reload Window"로도 반영되지 않는다.
- 편집기를 닫지 않고 지금 터미널에서만 쓰려면 PATH를 다시 읽는다. 이 터미널을 닫으면 효과가 사라진다.
  ```powershell
  $env:Path = [Environment]::GetEnvironmentVariable('Path','User') + ';' + [Environment]::GetEnvironmentVariable('Path','Machine')
  ```

**2. kompass 설치**

```bash
git clone https://github.com/zelopy/kompass-isms.git
cd kompass-isms
uv sync
uv run kompass --version
```

`uv sync`가 Python 3.12와 [uv.lock](../uv.lock)에 기록된 버전의 의존 패키지를 `.venv`에 설치한다.

**사내망 인증서 오류**: `uv sync`에서 `invalid peer certificate: UnknownIssuer`가 나면 사내 보안 장비가 HTTPS를 검사하는 환경이다. uv는 기본적으로 OS 인증서 저장소가 아닌 자체 목록을 쓰므로, OS 인증서 저장소를 쓰도록 설정한 뒤 다시 실행한다.

```powershell
[Environment]::SetEnvironmentVariable('UV_SYSTEM_CERTS', '1', 'User')   # Windows: 사용자 환경 변수로 저장 (새 터미널부터 적용)
$env:UV_SYSTEM_CERTS = '1'                                              # 지금 터미널에만 적용
```

```bash
export UV_SYSTEM_CERTS=1   # macOS·Linux
```

이 설정은 uv의 다운로드에만 적용된다. 점검 중 AWS 접속에서 인증서 오류가 나면 [13장](#13-문제-해결)을 본다.

### 2.3 점검용 AWS 자격증명

점검 주체(IAM 사용자 또는 역할)에는 AWS 관리형 정책 `SecurityAudit`만 부여한다. kompass는 AWS 설정 파일의 프로필로만 자격증명을 받는다. AWS CLI를 설치할 필요는 없다.

| 파일 | Windows | macOS·Linux | 내용 |
|---|---|---|---|
| credentials | `C:\Users\<사용자>\.aws\credentials` (`%USERPROFILE%\.aws\credentials`) | `~/.aws/credentials` | 액세스 키 |
| config | `C:\Users\<사용자>\.aws\config` | `~/.aws/config` | 리전, 역할 |

- 파일 이름에 **확장자가 없다.** `credentials.txt`로 저장되면 읽지 않는다.
- 같은 프로필을 credentials에서는 `[kompass-audit]`, config에서는 `[profile kompass-audit]`으로 쓴다. 프로필 이름(`kompass-audit`)은 마음대로 정하며 `--profile`로 고른다.
- 키가 들어 있으므로 kompass 저장소 안에 두지 않는다.

#### 2.3.1 액세스 키 프로필

**콘솔에서 준비**

1. **IAM → 사용자 → 사용자 생성**. 콘솔 접근은 주지 않는다. 권한 옵션에서 "직접 정책 연결"을 고르고 `SecurityAudit`만 체크한다.
2. 만든 사용자의 **보안 자격 증명 탭 → 액세스 키 만들기**. 사용 사례는 "Command Line Interface(CLI)"를 고른다. 비밀 액세스 키는 이 화면에서만 볼 수 있으므로 `.csv`로 내려받아 둔다.

- **루트 계정의 액세스 키는 쓰지 않는다.** 루트 키가 있다는 것 자체가 IAM-002의 취약 사항이다.
- 다른 권한이 함께 붙은 기존 사용자의 키로도 점검은 된다. 이 경우 쓰기 차단은 kompass 코드의 가드 하나만 남으므로 실제 진단에서는 점검 전용 사용자를 쓴다. 점검에 쓴 사용자도 점검 대상에 포함되어 결과에 나온다.

**파일 내용**

```ini
# credentials
[kompass-audit]
aws_access_key_id = <액세스 키 ID>
aws_secret_access_key = <비밀 액세스 키>
```

```ini
# config
[profile kompass-audit]
region = ap-northeast-2
```

액세스 키 ID는 `AKIA`로 시작하는 20자, 비밀 액세스 키는 40자다. `< >`까지 지우고 값만 넣는다.

**파일 만드는 법**

- **메모장**: 위 상자의 대괄호 줄부터 내용만 붙여 넣는다(`# credentials` 같은 설명 줄은 넣지 않아도 된다). "다른 이름으로 저장"에서 위치를 `%USERPROFILE%\.aws`(폴더가 없으면 `.aws` 폴더를 만든다), 파일 형식을 "모든 파일 (\*.\*)", 이름을 `credentials`로 하고 UTF-8로 저장한다. config도 같다.
- **Windows PowerShell 5.1**: `>`나 `Out-File`로 쓰면 UTF-16으로 저장되어 AWS SDK가 읽지 못한다. 아래처럼 `Set-Content -Encoding ascii`를 쓴다. 이 블록 전체는 **터미널에서 실행하는 명령**이다. `@'`와 `'@ | Set-Content …` 줄을 파일에 넣으면 설정 파일로 읽히지 않는다. 닫는 `'@`는 줄 맨 앞에 있어야 한다.
  ```powershell
  New-Item -ItemType Directory -Force "$env:USERPROFILE\.aws" | Out-Null

  @'
  [kompass-audit]
  aws_access_key_id = <액세스 키 ID>
  aws_secret_access_key = <비밀 액세스 키>
  '@ | Set-Content -Encoding ascii "$env:USERPROFILE\.aws\credentials"

  @'
  [profile kompass-audit]
  region = ap-northeast-2
  '@ | Set-Content -Encoding ascii "$env:USERPROFILE\.aws\config"
  ```
- **AWS CLI가 있으면**: `aws configure --profile kompass-audit`으로 키와 리전을 입력한다.

#### 2.3.2 역할 프로필

점검 대상 계정에 점검 전용 역할을 두고, 액세스 키가 있는 다른 프로필로 그 역할에 전환해 점검하는 방식이다.

```ini
# credentials: 역할로 전환할 때 쓸 원래 자격증명
[kompass-base]
aws_access_key_id = <액세스 키 ID>
aws_secret_access_key = <비밀 액세스 키>
```

```ini
# config
[profile kompass-audit]
role_arn = arn:aws:iam::<대상 계정 ID>:role/<점검 역할 이름>
source_profile = kompass-base
region = ap-northeast-2
```

| 키 | 뜻 | 콘솔에서 찾는 곳 |
|---|---|---|
| `role_arn` | 전환할 점검 역할의 ARN | **IAM → 역할 → (역할) → 요약의 ARN**을 복사한다. 계정 ID는 콘솔 오른쪽 위 계정 메뉴의 12자리 숫자 |
| `source_profile` | 역할로 전환할 때 쓸 자격증명이 있는 **credentials의 프로필 이름** (위 예시의 `kompass-base`) | 그 프로필의 키는 **IAM → 사용자 → 보안 자격 증명 → 액세스 키 만들기**로 발급한다 |
| `region` | 기본 호출 리전 ([2.3.3](#233-리전과-계정-확인)) | 콘솔 오른쪽 위 리전 선택기의 코드. 서울은 `ap-northeast-2` |
| `mfa_serial` (선택) | 전환할 때 요구할 MFA 장치 | **IAM → 사용자 → 보안 자격 증명 → MFA 디바이스**의 식별자 ARN |

**콘솔에서 역할 만들기** (점검 대상 계정에서)

1. **IAM → 역할 → 역할 생성**. 신뢰할 수 있는 엔터티 유형은 "AWS 계정"이다. `source_profile`의 사용자가 같은 계정에 있으면 "이 계정", 다른 계정에 있으면 "다른 AWS 계정"에 그 계정 ID를 넣는다.
2. 권한 정책은 `SecurityAudit`만 체크하고, 역할 이름(예: `KompassAudit`)을 정해 만든다.
3. 역할의 **신뢰 관계** 탭이 누가 이 역할로 전환할 수 있는지 정한다. `Principal`에 `source_profile` 사용자의 ARN(`arn:aws:iam::<계정 ID>:user/<사용자>`)을 넣으면 가장 좁게 허용된다.

`source_profile`의 사용자에게는 `SecurityAudit`이 아니라 **그 역할에 대한 `sts:AssumeRole` 권한**이 필요하다. 신뢰 정책에 사용자 ARN을 직접 넣었고 같은 계정이면 신뢰 정책만으로 된다. 신뢰 정책에 계정 전체(`arn:aws:iam::<계정 ID>:root`)를 넣었거나 계정이 다르면, 사용자에게도 `sts:AssumeRole`을 허용하는 정책을 붙인다.

- 역할 자격증명의 발급·갱신은 AWS SDK가 처리한다. 점검이 길어져도 다시 로그인할 필요가 없다.
- `mfa_serial`이 있는 역할 프로필은 터미널에서 MFA 코드를 묻는다. 대화형으로 실행할 때만 쓴다. MCP 클라이언트가 실행하는 `mcp`에서는 코드를 입력할 수 없으므로 쓸 수 없다 ([10장](#10-mcp-서버-연동-mcp)).
- **SSO(IAM Identity Center) 프로필은 지원하지 않는다.** 토큰 갱신 호출이 읽기 전용 가드에 막힐 수 있다.

#### 2.3.3 리전과 계정 확인

- 프로필의 `region`은 **기본 호출 리전**이다. 처음 접속해 계정과 활성 리전을 확인하는 데 쓰며, 점검 범위가 아니다. 점검할 리전은 `--regions`로 정한다 ([5.1](#51-수집-collect)).
- 기본 리전은 `--region` → 환경 변수 `AWS_DEFAULT_REGION` → 프로필의 `region` 순서로 정한다. 모두 없으면 시작하지 않는다. 환경 변수가 설정된 PC에서는 프로필의 리전보다 환경 변수가 먼저 쓰인다.
- 엉뚱한 프로필로 다른 계정을 점검하는 실수를 막으려면 `--account-id <대상 계정 ID>`를 함께 준다. 실제 계정이 다르면 아무것도 수집하지 않고 멈춘다. 계정 ID는 콘솔 오른쪽 위 계정 메뉴의 12자리 숫자다.

**연결 확인**: 점검 전에 프로필이 읽히고 어느 계정·주체로 접속되는지 확인한다. `sts:GetCallerIdentity`는 권한이 없어도 되는 조회다.

```bash
uv run python -c "import boto3; r = boto3.Session(profile_name='kompass-audit').client('sts').get_caller_identity(); print(r['Account'], r['Arn'])"
```

`<계정 ID> arn:aws:iam::<계정 ID>:user/<사용자>` 형태로 나오면 정상이다. 역할 프로필이면 `assumed-role/<역할 이름>/…`으로 나온다. ARN이 `:root`로 끝나면 루트 키이므로 쓰지 않는다. 오류가 나면 [13장](#13-문제-해결)을 본다.

### 2.4 LLM 기능 준비 (선택)

`explain`, `investigate`, `review-evidence`를 쓸 때만 필요하다.

1. Anthropic API 키를 환경 변수로 설정한다. 설정 파일에는 키를 두지 않는다.
   ```bash
   export ANTHROPIC_API_KEY=<API 키>          # macOS·Linux
   $env:ANTHROPIC_API_KEY = "<API 키>"        # Windows PowerShell
   ```
2. 원문 색인을 만든다 (`explain`, `review-evidence`에 필요). 아래 두 PDF를 [knowledge/SOURCES.md](../knowledge/SOURCES.md)의 출처에서 받아, 저장소 최상위 기준으로 표의 경로와 파일 이름 그대로 둔다. 스크립트는 이 경로를 고정해서 찾으므로 파일 이름이 다르면 "원문 파일이 없습니다" 오류가 난다.

   | 문서 | 경로 |
   |---|---|
   | KISA 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 (필수) | `knowledge/kisa/주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드.pdf` |
   | ISMS-P 고시 별표 7 인증기준 (필수) | `knowledge/isms_p/[별표 7] 인증기준(제23조 관련)(정보보호 및 개인정보보호 관리체계 인증 등에 관한 고시).pdf` |

   - ISMS-P 인증기준 안내서(2023.11)는 색인에 쓰지 않으므로 받지 않아도 된다. 보관하려면 `knowledge/isms_p/`에 둔다.
   - `knowledge/` 아래 PDF는 git에서 제외된다. 다른 폴더(예: `docs/`)에 두면 제외되지 않아 원문이 커밋될 수 있으므로 `knowledge/`에만 둔다.
   - 파일의 SHA-256 해시가 SOURCES.md의 기록과 다르면 색인을 만들지 않는다. 판이 다른 파일인지 먼저 확인한다.

   ```bash
   sha256sum knowledge/kisa/*.pdf knowledge/isms_p/*.pdf                         # macOS·Linux (macOS는 shasum -a 256)
   Get-FileHash knowledge/kisa/*.pdf, knowledge/isms_p/*.pdf -Algorithm SHA256  # Windows PowerShell
   uv run python scripts/build_source_index.py                                   # 결과: knowledge/index.json
   ```

모델과 추론 깊이(effort)는 `kompass.yaml`의 `llm:`에서 바꾼다 ([부록 B](#b-kompassyaml-전체-키)).

### 2.5 판정 기준값 파일 `kompass.yaml`

조직의 기준이 기본값과 다르면 `kompass.yaml`을 만든다. 파일이 없으면 기본값으로 판정한다.

```yaml
# kompass.yaml 예시: 바꿀 값만 적는다. 판정 기준값은 공급자 이름(aws:) 아래에 둔다
aws:
  iam:
    unused_credential_days: 60
  logs:
    min_retention_days: 730
  ec2:
    admin_ports: [22, 3389, 5985, 5986]
llm:
  effort: medium
```

- 위치: `--config <경로>`로 지정하거나, 실행하는 폴더의 `kompass.yaml`을 자동으로 읽는다.
- 정의되지 않은 키나 잘못된 값이 있으면 판정 전에 멈춘다 (종료 코드 2). 오타가 조용히 무시되어 기본값으로 판정되는 일을 막기 위해서다.
- 적용한 기준값은 판정 결과 파일과 보고서 "점검 정보"에 남는다. `llm:` 설정은 판정과 무관하므로 남기지 않는다.
- 이전 버전의 모양(맨 위에 바로 `iam:`·`ec2:` 등)도 AWS 기준값으로 읽는다. 실행하면 `aws:` 아래로 옮기라는 안내가 나오며 결과는 같다. 예전 모양과 `aws:`를 한 파일에 함께 쓰면 어느 값을 적용할지 모호하므로 판정 전에 멈춘다 (종료 코드 2).

전체 키와 기본값은 [부록 B](#b-kompassyaml-전체-키).

## 3. 빠른 시작

[2.2](#22-설치)의 설치와 [2.3](#23-점검용-aws-자격증명)의 프로필 설정, 연결 확인을 마친 뒤 실행한다.

```bash
uv run kompass aws scan --profile <점검 프로필> --account-id <대상 계정 ID> --report md --report xlsx
```

1. 계정·호출자·리전을 확인해 출력한다.
2. 서비스별로 수집하고 스냅샷을 저장한다.
3. 판정하고 룰별 상태 개수를 출력한다.
4. 보고서 경로를 출력한다: `reports/aws-<계정 ID>/<점검 ID>.md`, `.xlsx`

Excel 점검표의 "KISA 항목" 시트부터 본다. 결과 읽는 법은 [6.2](#62-보고서-읽는-법).

`--regions`를 생략하면 활성 리전 전체를 점검한다. 사용하는 리전만 보려면 `--regions ap-northeast-2,us-east-1`처럼 지정한다 ([5.1](#51-수집-collect)).

## 4. 점검 업무 절차

실제 진단 한 건의 흐름이다. 담당자와의 협의 방식은 조직마다 다르므로 필요한 부분만 쓴다.

| 단계 | 할 일 | 명령 |
|---|---|---|
| 1. 사전 협의 | 대상 계정·리전 확정, 점검용 IAM 사용자 또는 역할 발급(`SecurityAudit`만), 기관 기준값 확인 | — |
| 2. 준비 | 프로필 설정, `kompass.yaml` 작성 | [2.3](#23-점검용-aws-자격증명), [2.5](#25-판정-기준값-파일-kompassyaml) |
| 3. 점검 | 수집·판정·보고서 | `aws scan --account-id … --report md --report xlsx` |
| 4. 결과 확인 | "확인 불가" 결과의 원인(권한·SCP) 확인, 필요하면 권한 보완 후 다시 점검 | [5.4](#54-판정-상태), [13장](#13-문제-해결) |
| 5. 수동 항목 | 증적 요청서를 담당자에게 전달, 제출 문서 수령 | `evidence` |
| 6. 증적 검토 (선택) | 제출 문서를 LLM으로 1차 검토하고 사람이 최종 판단 | `review-evidence` 💲 |
| 7. 해설·조사 (선택) | 조치 방안 초안, 추가 근거 수집 | `explain` 💲, `investigate` 💲 |
| 8. 최종 보고서 | 해설·조사·검토 결과를 붙여 보고서 다시 생성 | `report --format md --format xlsx` |
| 9. 결과물 정리 | 보고서 전달, 점검 자격증명 회수, `reports/`의 계정 데이터 보관·폐기 | [11장](#11-보안과-데이터-취급) |

kompass의 "검토 필요"·"수동 점검" 항목은 사람이 증적을 보고 최종 결과를 정해야 한다. kompass는 그 판단을 대신하지 않는다.

## 5. 수집과 판정

### 5.1 수집 (`aws collect`)

```bash
uv run kompass aws collect --profile <점검 프로필> --account-id <대상 계정 ID> [--regions <리전,…>] [--service <서비스>]
```

**점검 범위**

| 대상 | 범위 |
|---|---|
| EC2·VPC·RDS·ELB·GuardDuty·AWS Backup·CloudWatch Logs (리전 리소스) | `--regions`로 지정한 리전. 생략하면 계정의 활성 리전 전체 |
| S3 버킷 | 리전과 관계없이 모든 버킷. 버킷 리전은 증적에 남는다 |
| IAM, 계정 단위 설정 | 전역 |
| IAM Identity Center 인스턴스 | 리전과 관계없이 활성 리전 전체에서 찾는다 |

- `--regions`에 모르는 리전이나 활성화되지 않은 리전이 있으면 시작하지 않는다.
- `--regions`를 생략했을 때 접근이 거부되는 리전(SCP로 리전을 제한한 조직 등)은 점검 범위에서 빼고 경고한다. 보고서 "점검 정보"에 "점검 범위 밖"으로 남는다. 기본 리전까지 거부되면 권한 부족으로 보고 빼지 않는다. 직접 지정한 리전은 빼지 않는다.
- `--service`로 일부 서비스만 수집할 수 있다 (`backup`, `cloudtrail`, `ec2`, `elb`, `guardduty`, `iam`, `logs`, `rds`, `s3`, 여러 번 지정). 수집하지 않은 서비스의 룰은 "건너뛴 룰"이 되고, 해당 KISA 항목은 "점검하지 않음"이 된다.

**수집 결과**

- 서비스별 스냅샷(원본 설정 JSON)과 점검 정보(`scan.json`: 계정, 호출자, 리전, 버전, 시각, 파일별 SHA-256)를 `reports/snapshots/aws/<계정 ID>/<점검 ID>/`에 저장한다.
- 개별 API의 권한 오류·호출 실패는 스냅샷에 기록되고 판정에서 "확인 불가"가 된다. 수집은 계속한다.
- 자격증명 만료처럼 점검 전체가 불가능한 오류는 즉시 멈춘다 (종료 코드 3).
- kompass의 AWS 호출에는 요청 식별자 `kompass/<버전>`이 붙는다. 대상 계정의 CloudTrail에서 kompass의 호출을 구분할 수 있다.

### 5.2 판정 (`evaluate`)

```bash
uv run kompass evaluate [--scan <점검 폴더>] [--config kompass.yaml] [--fail-on fail]
```

- 저장된 스냅샷을 다시 판정한다. AWS를 호출하지 않는다. `--scan`을 생략하면 가장 최근에 완료된 점검을 쓴다.
- 판정 전에 스냅샷 파일의 SHA-256을 `scan.json`과 대조한다. 다르면 판정하지 않는다 (종료 코드 4).
- 판정 결과는 `reports/findings/aws/<계정 ID>/<점검 ID>.findings.json`에 쓴다 (`--output`으로 바꿀 수 있음).
- 기준값만 바꿔 다시 판정할 때 쓴다. 같은 스냅샷과 같은 기준값이면 결과도 같다.

**`--fail-on` (CI 연동)**: 아래 상태의 결과가 하나라도 있으면 종료 코드 1로 끝난다. 지정하지 않으면 취약 결과가 있어도 0이다.

| 값 | 종료 코드 1이 되는 상태 |
|---|---|
| `fail` | 취약 |
| `error` | 취약, 확인 불가 |
| `review` | 취약, 확인 불가, 검토 필요 |

### 5.3 한 번에 실행 (`aws scan`)

`collect`와 `evaluate`를 이어서 실행하고, `--report`를 주면 보고서까지 만든다. 옵션은 두 명령의 것을 함께 쓴다. `kompass.yaml` 오류는 AWS를 호출하기 전에 드러난다.

### 5.4 판정 상태

finding(리소스 단위 판정 결과)의 상태다.

| 상태 | 보고서 표기 | 뜻 | 할 일 |
|---|---|---|---|
| `FAIL` | 취약 | 룰 기준을 어김 | 조치 |
| `ERROR` | 확인 불가 | 수집 실패·권한 없음으로 판정하지 못함 | 증적의 오류 코드 확인. `AccessDenied`면 권한·SCP를 보완해 다시 점검 |
| `REVIEW` | 검토 필요 | 수집은 자동, 판단은 사람의 몫으로 룰이 정함 (예: 그룹 경유 관리자, 외부 IdP MFA) | 증적을 보고 판단 |
| `PASS` | 양호 | 룰이 검사한 범위에서 위반 없음 | — |
| `N/A` | 해당 없음 | 점검 대상 리소스가 없음 | — |

`PASS`는 "그 룰이 본 범위에서 위반이 없음"이라는 뜻이다. KISA 항목의 양호 여부는 [6.2](#62-보고서-읽는-법)의 집계 규칙을 따른다.

## 6. 보고서

### 6.1 보고서 만들기 (`report`)

```bash
uv run kompass report [--findings <판정 결과 파일>] [--format md --format xlsx] [--format html --open]
```

| 형식 | 파일 | 내용 |
|---|---|---|
| `md` | `<점검 ID>.md` | 사람이 읽는 보고서 |
| `xlsx` | `<점검 ID>.xlsx` | 점검표. 결과별 색상과 필터 |
| `json` | `<점검 ID>.report.json` | 매핑을 붙인 finding과 전체 증적 (다른 도구 연동용) |
| `evidence` | `<점검 ID>.evidence.xlsx` | 담당자 증적 요청서 ([7.1](#71-증적-요청서-evidence)) |
| `html` | `<점검 ID>.html` | 브라우저로 여는 결과 뷰어. 탭·필터·검색, finding 상세 |

- `--format`을 생략하면 `md`와 `xlsx`를 만든다. 파일은 `reports/aws-<계정 ID>/`에 생긴다.
- 매핑(KISA·ISMS-P)은 판정 때가 아니라 보고서를 만들 때 붙인다. 매핑 데이터가 바뀌어도 다시 판정할 필요 없이 `report`만 다시 실행하면 된다. 보고서에는 매핑 데이터 해시가 남는다.
- 보고서를 만들 때도 스냅샷 해시를 다시 대조한다. 판정 뒤 증적이 바뀌었으면 보고서를 만들지 않는다.
- 같은 판정 결과에 대한 해설·추가 조사·증적 검토 결과가 있으면 "참고" 절로 함께 붙는다. 그 뒤에 다시 판정했으면 붙이지 않고 경고한다.
- `html`은 서버나 인터넷 연결 없이 파일 하나로 열린다. `--open`을 붙이면 만든 HTML을 기본 브라우저로 연다. JavaScript가 꺼져 있으면 md·xlsx를 본다.
- HTML 화면 예시는 가공 데이터로 만든 [공개 데모](https://zelopy.github.io/kompass-isms/demo/)(저장소 파일 `docs/demo/index.html`)에서 볼 수 있다.

### 6.2 보고서 읽는 법

**KISA 항목 단위 집계.** 리소스 단위 finding을 항목 단위로 모을 때 다음 우선순위를 따른다.

```
취약 > 확인 불가 > 검토 필요 > 양호 > 해당 없음
```

- 취약 finding이 하나라도 있으면 항목은 취약이다. 확인 불가 리소스 수는 따로 표시된다.
- 확인 불가가 섞인 항목은 절대 양호가 되지 않는다.

**자동화 분류(`full`/`partial`).** 각 KISA 항목은 자동 판정 범위에 따라 분류되어 있다 ([COVERAGE.md](COVERAGE.md)).

| 분류 | 뜻 | 나올 수 있는 항목 결과 |
|---|---|---|
| `full` | 판단 기준 전체를 API로 판정 | 취약, 양호, 확인 불가, 해당 없음 |
| `partial` | 명백한 취약은 자동 판정, 양호 판단에는 사람의 확인 필요 | 취약, 검토 필요, 확인 불가 |

`partial` 항목은 룰이 모두 양호여도 "검토 필요"로 표시된다. "주기적 검토"처럼 API로 볼 수 없는 기준이 남아 있기 때문이며, 증적 요청서로 확인한다.

**그 밖의 항목 결과**

| 표기 | 뜻 |
|---|---|
| 점검하지 않음 | 담당 룰을 실행하지 않음 (`--service`로 해당 서비스를 수집하지 않음) |
| 수동 점검 (미구현) | 담당 룰이 없음. 지금은 KISA 19개 항목 모두 룰이 있다 |
| 점검 범위 밖 (점검 정보) | 접근 거부로 점검 범위에서 뺀 리전 ([5.1](#51-수집-collect)) |

**Markdown 보고서 구성**: 점검 정보(수행 주체, 시각, 적용 기준값, 매핑 데이터 해시, 점검 범위 밖 리전) → 요약 → KISA 항목별 결과 → 조치가 필요한 결과(항목별 핵심 증적) → KISA 대응 항목이 없는 룰 → 증적 요청 목록 → (있을 때) AI 해설, 추가 조사, 증적 검토 → ISMS-P 통제항목(초안) → 건너뛴 룰.

**Excel 점검표 시트**: 요약, KISA 항목, 점검 결과(finding 전체와 증적), ISMS-P (초안), 증적 요청, (있을 때) AI 해설 (참고), AI 종합 평가 (참고), 추가 조사 (참고), 증적 검토 (참고).

### 6.3 ISMS-P 매핑과 검증 여부

KISA 항목과 ISMS-P 통제항목 사이에는 공식 대응표가 없다. kompass의 ISMS-P 매핑은 인증기준(고시 별표 7)과 안내서를 근거로 만든 **초안**이며, 보고서의 ISMS-P 절·시트에 "초안"으로 표시된다.

- ISMS-P 통제항목은 관련 룰이 모두 양호여도 자동으로 양호가 되지 않는다. 통제항목에는 정책·절차 같은 관리 요소가 있기 때문이다.
- KISA 매핑은 원문 근거를 확인했다 (`kisa_verified`). ISMS-P 매핑은 담당자 협의 전까지 확인되지 않은 상태다 (`isms_p_verified: false`). 근거와 협의 쟁점은 [ISMS_P_MAPPING_REVIEW.md](ISMS_P_MAPPING_REVIEW.md).

## 7. 수동 항목: 증적 요청과 검토

### 7.1 증적 요청서 (`evidence`)

```bash
uv run kompass evidence [--findings <판정 결과 파일>]
```

자동 점검만으로 확인할 수 없는 기준(검토 기록, 절차서, 기관 정책 등)을 담당자에게 요청하는 Excel 파일을 만든다. LLM과 AWS를 호출하지 않는다.

- 대상: `partial` 항목은 항상, `full` 항목은 결과가 확정되지 않았거나 검토 필요·확인 불가 finding이 있을 때.
- 요청 문구는 KISA 원문 구절을 근거로 한 고정 목록이다. 매번 같은 요청이 나온다.
- 파일: `reports/aws-<계정 ID>/<점검 ID>.evidence.xlsx`

| 시트 | 내용 |
|---|---|
| 안내 | 계정, 점검 ID, 판정 시각, 요청 범위, 작성 방법 |
| 요청 증적 | 번호(요청 ID, 예: `CA-02-1`), KISA 항목, 항목명, 결과, 요청 증적, 확인 목적, 원문 근거, 그리고 담당자가 채울 담당자·제출일·제출 여부·비고 칸 |
| 확인 대상 | 요청과 관련된 검토 필요·확인 불가 리소스 (KISA 항목, 룰, 결과, 리소스, 리전, 내용) |

담당자에게는 요청 ID별 폴더로 파일을 제출해 달라고 안내한다. [7.2](#72-제출-증적-검토-review-evidence-)의 검토 기능이 이 폴더 구조를 쓴다.

같은 요청 목록은 보고서의 "증적 요청 목록" 절·시트에도 들어간다.

### 7.2 제출 증적 검토 (`review-evidence`) 💲

```bash
uv run kompass review-evidence --dir <증적 폴더> --terms <마스킹 사전> --dry-run   # 미리보기와 비용만
uv run kompass review-evidence --dir <증적 폴더> --terms <마스킹 사전> --report md --report xlsx
```

제출된 문서가 요청의 확인 목적을 충족하는지 LLM이 요청별로 1차 검토한다. 결과는 참고 자료이며 항목 결과와 요청서의 제출 여부를 바꾸지 않는다.

**증적 폴더 구조**

```
<증적 폴더>/
├── CA-02-1/
│   ├── 권한 검토 기록.pdf
│   └── 관리자 목록.xlsx
└── CA-17-1/
    └── 로그 보관 정책.txt
```

- 요청 ID 폴더 아래는 하위 폴더까지 읽는다. 요청 ID가 아닌 폴더, 증적 폴더 바로 아래의 파일, 숨김 파일, Office 잠금 파일(`~$…`), 심볼릭 링크는 읽지 않고 경고한다.
- 증적 폴더는 저장소 밖이나 커밋하지 않는 위치에 둔다. 제출 문서에는 개인정보가 들어 있을 수 있다.

**지원 형식**: PDF, xlsx, txt·md·csv·json (CSV는 UTF-8 또는 CP949). 이미지, 스캔 PDF, docx, hwp, 20MB를 넘는 파일은 "사람이 검토할 파일"로 기록하고 보내지 않는다. 원본 파일은 LLM에 보내지 않고, 로컬에서 뽑은 텍스트만 보낸다.

**마스킹 사전 (`--terms`)**: 직원 이름, 부서명 등 LLM에 보내지 않을 용어를 UTF-8 텍스트 파일에 한 줄에 하나씩 적는다. 빈 줄과 `#`으로 시작하는 줄은 건너뛴다. 사전이 없으면 경고한다. 이메일, 전화번호, 주민등록번호는 패턴으로 자동으로 가린다.

**전송 전 확인**: 보내기 전에 마스킹한 프롬프트 전체를 미리보기 파일(`reports/evidence-reviews/aws/<계정 ID>/<점검 ID>.evidence-preview.md`)로 쓰고, 종류별로 가린 값의 수와 예상 비용을 보여 준다. 미리보기에서 가려지지 않은 이름·연락처가 없는지 확인한 뒤 진행한다. 한글 이름은 패턴으로 모두 잡을 수 없으므로 이 확인이 마지막 안전장치다.

**제한**: 문서 하나에서 50,000자까지, 요청 하나에 문서 10개까지 보낸다. 넘는 부분은 사람이 검토한다.

**검토 결과**: 요청마다 문서에서 확인된 사실(문서 발췌와 함께), 확인 목적 대비 부족한 점, 추가 요청을 낸다. 발췌가 실제 문서에 있는지 코드로 대조해 "발췌 검증됨"/"검증되지 않음"을 표시한다. 결과 파일은 `reports/evidence-reviews/aws/<계정 ID>/<점검 ID>.evidence-review.json`이며 복원된 원문 구절(개인정보 포함)이 들어 있다.

## 8. LLM 해설 (`explain`) 💲

```bash
uv run kompass explain --dry-run                       # 대상과 예상 비용만
uv run kompass explain --report md --report xlsx       # 해설 후 보고서 다시 생성
uv run kompass explain --assessment-only --report md   # 종합 위험 평가만 다시
```

조치가 필요한 결과(취약·확인 불가·검토 필요)를 룰 단위로 묶어 해설한다. 원문 색인과 `ANTHROPIC_API_KEY`가 필요하다 ([2.4](#24-llm-기능-준비-선택)). 입력 토큰을 Anthropic API로 세므로 `--dry-run`에도 API 키가 필요하다 (비용은 들지 않는다). `review-evidence --dry-run`도 같고, `investigate --dry-run`은 키 없이 된다.

**룰별 해설 내용**: KISA·ISMS-P 원문 인용, 위험 설명, 우선순위 의견, 조치 방안(AWS CLI 명령, Terraform 수정안).

- 인용 구절은 원문 색인과 대조해 "검증됨"/"검증되지 않음"을 표시한다. 문제가 있으면 한 번 다시 요청한다.
- 우선순위는 LLM의 의견이며 룰의 심각도나 판정을 바꾸지 않는다.
- 조치 명령은 초안이다. 실행 전에 대상 리소스와 영향을 반드시 확인한다.

**종합 위험 평가**: 룰별 해설 뒤 보고서 전체를 한 번 더 보내, 여러 결과가 겹쳐 생기는 위험 시나리오와 조치 순서를 만든다. `--no-assessment`로 끄고, 실패했을 때는 `--assessment-only`로 룰별 해설을 다시 만들지 않고 종합 평가만 다시 만든다.

**비용 확인**: 요청 전에 대상(룰·finding 수), 입력 토큰(마스킹한 프롬프트 기준), 예상 비용을 보여 주고 확인을 받는다. `--dry-run`은 여기서 끝내고, `--yes`는 확인을 건너뛴다.

**전송 직전 검사**: 마스킹한 뒤에도 원본 리소스 값이나 일부만 가려진 값이 남으면 그 룰은 보내지 않고 경고한다. 짧고 흔한 리소스 이름(예: `logs`)은 다른 단어 속에서도 걸려 정상 요청이 막힐 수 있다. 안전한 쪽(보내지 않음)으로 틀리는 것이다.

- 결과 파일: `reports/explanations/aws/<계정 ID>/<점검 ID>.explanations.json` (마스킹이 복원된 상태)
- 보고서: Markdown "AI 해설 (참고)" 절, Excel "AI 해설 (참고)"·"AI 종합 평가 (참고)" 시트
- 해설 뒤 다시 판정하면 해설이 보고서에 붙지 않는다. 다시 해설해야 한다.
- 모델·effort·최대 출력 토큰·시간 제한은 `kompass.yaml`의 `llm:` ([부록 B](#b-kompassyaml-전체-키)).

## 9. 에이전트 추가 조사 (`aws investigate`) 💲

```bash
uv run kompass aws investigate --dry-run                                   # 대상과 최대 비용만
uv run kompass aws investigate --profile <점검 프로필> --report md --report xlsx
```

취약·검토 필요 결과를 룰 단위로 에이전트가 추가 조사한다. 예를 들어 공개 버킷이면 버킷 정책 전문과 CloudTrail 데이터 이벤트 기록 여부를, 관리자 권한이면 정책 시뮬레이션 결과를 조회한다. 판정은 바꾸지 않는다.

- **조사 도구 12개** (모두 읽기 전용): `s3_bucket_access`, `s3_account_public_access_block`, `cloudtrail_data_events`, `cloudtrail_lookup_events`, `ec2_security_group`, `ec2_interfaces_for_security_group`, `ec2_instance`, `ec2_subnet_routes`, `iam_user_access`, `iam_policy_document`, `iam_inline_policy`, `iam_simulate_principal_policy`. 권한이 없는 조회는 도구 결과에 오류로 남고 조사는 계속한다.
- **세션**: 판정 결과와 같은 계정·리전 범위로 세션을 연다. 프로필의 계정이 다르면 시작하지 않는다. 비용 확인을 받은 뒤에 AWS에 접속한다.
- **상한**: 룰 하나당 도구 호출 `--max-calls`(기본 15회), 토큰 `--max-tokens`(기본 200,000), 반복 12회. 룰 하나에 finding은 20건까지 넘긴다.
- **비용**: 미리 셀 수 없으므로 "룰 수 × 토큰 상한 × 입력 단가"로 계산한 최대 비용을 보여 준다. 실제 비용은 보통 이보다 적다.
- **근거 검증**: 조사 결과의 사실마다 근거가 된 도구 호출 ID를 달고, 실제 호출과 대조해 "근거 검증됨"을 표시한다.
- **마스킹**: 도구 결과도 가린 뒤 LLM에 보낸다. LLM이 자리표시자로 도구를 호출하면 kompass가 로컬에서 원래 값으로 바꿔 조회한다.
- 결과 파일: `reports/investigations/aws/<계정 ID>/<점검 ID>.investigation.json` (도구 호출 기록 포함). 보고서 "추가 조사 (참고)" 절·시트.

## 10. MCP 서버 연동 (`aws mcp`)

Claude Code 같은 MCP 클라이언트에서 판정 결과를 조회하고 추가 조사를 대화형으로 할 수 있다. 클라이언트가 서버를 실행하므로 직접 실행할 일은 없다.

```bash
# Claude Code에 등록
claude mcp add kompass -- uv --directory <저장소 경로> run kompass aws mcp --profile <점검 프로필>
```

- 도구: 판정 결과 조회 `kompass_findings`(상태·룰로 거르기, 페이지 단위)와 [9장](#9-에이전트-추가-조사-investigate-)의 조사 도구 12개. 판정을 바꾸는 도구는 없다.
- 노출 대상은 가장 최근 판정 결과다. 다른 결과는 `--findings`, 여러 계정이면 `--account-id`로 고른다. 판정 결과와 다른 계정의 프로필이면 시작하지 않는다.
- 클라이언트 뒤의 LLM에도 가린 값만 보낸다. 세션 동안 같은 리소스는 같은 자리표시자로 보이며, 도구 입력에 자리표시자를 쓰면 서버가 원래 값으로 바꿔 조회한다.
- 세션당 AWS 조회 상한 `--max-calls` (기본 50회).
- 표준 입력을 MCP 통신에 쓰므로 MFA 코드를 묻는 프로필(`mfa_serial`)은 쓸 수 없다. 액세스 키 프로필이나 MFA가 없는 역할 프로필을 쓴다.
- 호출 로그: `reports/mcp/aws/<계정 ID>/<점검 ID>.<시작 시각>.mcp.jsonl` (원래 입력값과 마스킹한 결과)

## 11. 보안과 데이터 취급

**대상 계정에 대한 호출**

- 허용: 이름이 `Describe`, `Get`, `List`로 시작하는 작업, `iam:GenerateCredentialReport`, 그리고 서비스까지 일치하는 예외 3개(`sts:AssumeRole` 역할 프로필용, `cloudtrail:LookupEvents`·`iam:SimulatePrincipalPolicy` 추가 조사용).
- 그 밖의 호출은 요청이 나가기 전에 코드가 막고 실행을 멈춘다. `SecurityAudit` 정책 제한과 함께 이중으로 막는다.
- `GenerateCredentialReport`는 IAM 자격증명 보고서 생성을 요청할 뿐 설정을 바꾸지 않는다.

**외부(Anthropic API)로 나가는 데이터** (LLM 기능을 쓸 때만)

| 기능 | 보내는 것 | 가리는 것 |
|---|---|---|
| `explain` | 조치가 필요한 finding의 메시지·증적, 매핑된 원문 | 계정 ID, IP, ARN, 리소스 이름·ID, IAM 고유 ID·액세스 키 ID |
| `investigate`, `mcp` | 위 내용과 조사 도구 결과 | 위와 같음 |
| `review-evidence` | 제출 문서에서 뽑은 텍스트, 요청·확인 대상 | 위 항목 + 이메일·전화번호·주민등록번호·마스킹 사전 용어 |

`0.0.0.0/0`, AWS 관리형 정책 ARN 같은 판정의 의미가 담긴 값은 가리지 않는다.

**로컬 결과물**

- `reports/` 아래의 모든 파일은 실제 계정 데이터다. 저장소 안이면 자동으로 git에서 제외된다(`reports/.gitignore`). 보고서를 외부에 전달할 때는 전달 범위를 확인한다. HTML 보고서에는 JSON 보고서와 같은 전체 증적이 마스킹 없이 들어 있다.
- 해설·조사·검토 결과 파일은 마스킹이 복원된 원문이고, 증적 검토 결과에는 개인정보가 들어 있을 수 있다.
- 오래된 점검 결과는 자동으로 지워지지 않는다. 진단이 끝나면 조직의 보관 기준에 따라 보관하거나 폐기한다.
- 점검이 끝나면 점검용 액세스 키나 역할을 회수하도록 담당자에게 요청한다. 직접 발급한 키는 콘솔의 **IAM → 사용자 → 보안 자격 증명 → 액세스 키 → 작업**에서 비활성화하거나 삭제하고, 이 PC의 credentials 파일에서도 지운다.

## 12. 결과물 구조

저장 위치는 `--store` → 환경 변수 `KOMPASS_STORE` → kompass 저장소 최상위의 `reports/` → (저장소 밖에서 실행하면) 현재 폴더의 `reports/` 순서로 정한다.

```
reports/
├── .gitignore                                       # 자동 생성 ("*")
├── aws-<계정 ID>/                                  # 사람이 보는 결과 (<공급자>-<대상 ID>)
│   ├── <점검 ID>.md                                  # 보고서
│   ├── <점검 ID>.xlsx                                # 점검표
│   ├── <점검 ID>.report.json                         # JSON 보고서
│   ├── <점검 ID>.html                                # HTML 결과 뷰어
│   └── <점검 ID>.evidence.xlsx                       # 증적 요청서
├── findings/aws/<계정 ID>/<점검 ID>.findings.json         # 판정 결과
├── explanations/aws/<계정 ID>/<점검 ID>.explanations.json # LLM 해설
├── investigations/aws/<계정 ID>/<점검 ID>.investigation.json  # 추가 조사
├── evidence-reviews/aws/<계정 ID>/
│   ├── <점검 ID>.evidence-review.json                # 증적 검토
│   └── <점검 ID>.evidence-preview.md                 # 전송 전 미리보기
├── mcp/aws/<계정 ID>/<점검 ID>.<시작 시각>.mcp.jsonl       # MCP 호출 로그
└── snapshots/aws/<계정 ID>/<점검 ID>/
    ├── iam.json, s3.json, …                         # 서비스별 스냅샷
    └── scan.json                                     # 점검 정보, 파일별 SHA-256
```

- 점검 ID는 UTC 시작 시각과 무작위 접미사다 (예: `20261013T120000Z-a1b2`).
- `scan.json`이 없는 점검 폴더는 중단된 점검이므로 쓰지 않는다.
- 명령에서 판정 결과나 점검을 지정하지 않으면 가장 최근 것을 쓴다. 저장 위치에 여러 대상의 결과가 있으면 `--target`(AWS는 `--account-id`도 됨)으로 대상을 지정해야 한다.
- 기계가 읽는 결과는 `<종류>/<공급자>/<대상 ID>/`에, 사람이 보는 보고서는 `<공급자>-<대상 ID>/`에 둔다 (AWS는 공급자 `aws`, 대상 ID는 계정 ID). 이전 버전이 만든 `findings/<계정 ID>/`, `snapshots/<계정 ID>/` 등의 결과도 그대로 읽으며, 그 점검으로 새로 만드는 해설·조사·보고서는 새 위치에 쓴다. 이전 버전의 보고서 폴더(`reports/<계정 ID>/`)는 옮기지 않는다.

## 13. 문제 해결

**종료 코드**

| 코드 | 뜻 |
|---|---|
| 0 | 완료 (취약 결과가 있어도 0) |
| 1 | `--fail-on` 기준에 해당하는 결과가 있음 |
| 2 | 사용법·설정 오류 (`kompass.yaml`, 옵션, 원문 색인 없음, API 키 없음 등) |
| 3 | 세션 오류 (자격증명, 프로필, 리전, 계정 불일치) 또는 조사 중 읽기 전용 가드 차단 |
| 4 | 스냅샷 오류 (점검·판정 결과 없음, 중단된 점검, 해시 불일치) |
| 5 | LLM 해설·추가 조사·증적 검토가 모두 실패, 또는 마스킹 검사를 통과한 대상(해설의 룰, 증적 검토의 요청)이 없음 |

**자주 만나는 상황**

| 메시지 | 원인과 대응 |
|---|---|
| `uv` 명령을 찾을 수 없음 (`'uv' 용어가 … 인식되지 않습니다`) | 설치 뒤 PATH가 반영되지 않았다. 편집기의 모든 창을 닫고 다시 실행하거나 터미널에서 PATH를 다시 읽는다 ([2.2](#22-설치)) |
| `uv sync`에서 `invalid peer certificate: UnknownIssuer` | 사내망 HTTPS 검사 환경이다. `UV_SYSTEM_CERTS=1`을 설정한다 ([2.2](#22-설치)) |
| `uv sync`에서 Python 버전 오류 | kompass는 Python 3.12만 지원한다. 다른 버전의 Python으로 설치하지 말고 uv가 3.12를 받게 둔다 |
| 점검 중 AWS 접속에서 `CERTIFICATE_VERIFY_FAILED` | 사내망 HTTPS 검사 환경이다. boto3는 OS 인증서 저장소가 아닌 자체 목록을 쓰므로, 사내 루트 인증서(PEM)를 받아 환경 변수 `AWS_CA_BUNDLE`에 경로를 지정한다. Anthropic API 접속은 OS 인증서 저장소를 쓴다 |
| `기본 리전을 정할 수 없습니다` | `--region`을 주거나 프로필에 `region`을 설정한다 |
| `AWS 프로필을 찾을 수 없습니다` / `AWS 자격증명을 찾을 수 없습니다` | `--profile` 이름과 설정 파일을 확인한다. 흔한 원인: 파일 이름에 `.txt`가 붙음, config에 `profile `이 빠짐 ([2.3.1](#231-액세스-키-프로필)) |
| `AWS 설정 파일을 읽을 수 없습니다: <경로>` | 메시지의 파일이 설정 파일 형식이 아니다. 흔한 원인: UTF-16으로 저장됨(PowerShell 5.1의 `>`·`Out-File`), 파일 생성 명령(`@'`, `'@ \| Set-Content …`)이 파일에 들어감 ([2.3.1](#231-액세스-키-프로필)) |
| `자격증명 확인(sts:GetCallerIdentity) 실패` | 메시지의 오류 코드를 본다. `InvalidClientTokenId`: 액세스 키 ID가 틀렸거나 비활성화된 키. `SignatureDoesNotMatch`: 비밀 액세스 키가 틀림(앞뒤 공백, 일부만 복사). `AssumeRole`의 `AccessDenied`: 역할의 신뢰 관계나 `source_profile` 사용자의 `sts:AssumeRole` 권한을 확인한다 ([2.3.2](#232-역할-프로필)) |
| `점검 대상 계정이 예상과 다릅니다` | `--account-id`와 다른 계정의 프로필이다. 프로필을 확인한다 |
| `알 수 없는 리전` / `이 계정에서 활성화되지 않은 리전` | `--regions` 값을 확인한다 |
| `기본 리전 … 에 연결할 수 없습니다` | 리전 이름과 네트워크(프록시, 방화벽)를 확인한다 |
| 결과에 확인 불가가 많음 | 증적의 오류 코드를 본다. `AccessDenied`·`UnauthorizedOperation`이면 점검 주체의 정책·SCP를 확인하고 다시 점검한다 |
| IAM-003·005·006이 사용자별로 확인 불가 | 자격증명 보고서 생성 뒤에 만든 사용자다. AWS는 4시간 안에 만든 보고서를 재사용하므로 나중에 다시 점검한다 |
| `점검 대상이 여럿입니다` | `--target aws-<계정 ID>`(또는 `--account-id`)로 대상을 지정한다 |
| `판정 결과의 공급자(…)가 이 명령의 공급자(…)와 다릅니다` | 판정 결과와 같은 공급자의 명령(`kompass <공급자> investigate` 등)을 쓴다 |
| `스냅샷 파일이 기록과 다릅니다` | 판정 뒤 스냅샷이 손상되거나 수정되었다. 다시 수집한다 |
| `원문 색인이 없습니다` | [2.4](#24-llm-기능-준비-선택)의 색인 생성을 실행한다 |
| `Claude API 키가 없습니다` | `ANTHROPIC_API_KEY`를 설정한다 |
| `마스킹 검증에 실패해 보내지 않을 룰` | 가리지 못한 값이 남아 그 룰을 보내지 않았다. 짧고 흔한 리소스 이름이 원인인 경우가 많다 |
| 해설·조사가 보고서에 안 붙음 (경고) | 해설·조사 뒤에 다시 판정했다. 해설·조사를 다시 실행한다 |
| `응답이 max_tokens에서 잘림` | `kompass.yaml`의 `llm.max_tokens`를 늘린다 |

## 부록

### A. 명령·옵션 레퍼런스

**공통 옵션**

| 옵션 | 쓰는 명령 | 설명 |
|---|---|---|
| `--profile` | collect, scan, investigate, mcp | AWS CLI 프로필 |
| `--region` | collect, scan, investigate, mcp | 기본 호출 리전. 없으면 프로필의 리전 |
| `--regions` | collect, scan | 리전 리소스를 점검할 리전. 쉼표 구분 또는 여러 번 지정. 없으면 활성 리전 전체 |
| `--account-id` | 전체 | 점검 대상 계정 ID. AWS에 접속하는 명령(`aws …`)은 실제 계정이 다르면 중단하고, 그 밖의 명령은 최근 결과를 고를 계정으로 쓴다 (`--target aws-<계정 ID>`와 같음) |
| `--target` | evaluate, report, evidence, explain, review-evidence | 최근 결과를 고를 점검 대상 `<공급자>-<대상 ID>` (예: `aws-123456789012`). 저장 위치에 여러 대상의 결과가 있을 때 쓴다. `--account-id`와 함께 쓸 수 없다 |
| `--store` | 전체 | 결과 저장 위치 ([12장](#12-결과물-구조)) |
| `--config` | evaluate, scan, explain, investigate, review-evidence | 기준값·LLM 설정 파일. 없으면 현재 폴더의 `kompass.yaml` |
| `--findings` | report, evidence, explain, investigate, review-evidence, mcp | 판정 결과 파일. 없으면 가장 최근 것 |
| `--report` | scan, explain, investigate, review-evidence | 끝난 뒤 이 형식의 보고서도 만듦 (`md`, `xlsx`, `json`, `evidence`, `html`, 여러 번 지정) |
| `--dry-run` | explain, investigate, review-evidence | 요청하지 않고 대상과 비용만 보여 줌 |
| `--yes`, `-y` | explain, investigate, review-evidence | 확인 없이 진행 |

**명령별 옵션**

| 명령 | 옵션 | 설명 |
|---|---|---|
| `collect`, `scan` | `--service` | 수집할 서비스. 여러 번 지정. 없으면 전체 |
| `evaluate` | `--scan` | 판정할 점검 폴더. 없으면 가장 최근의 완료된 점검 |
| `evaluate`, `scan` | `--output` | 판정 결과 파일 경로 |
| `evaluate`, `scan` | `--fail-on` | `fail`, `error`, `review` ([5.2](#52-판정-evaluate)) |
| `report` | `--format` | 보고서 형식. 여러 번 지정. 없으면 `md`, `xlsx` |
| `report` | `--open` | 만든 HTML 보고서를 기본 브라우저로 엶 (`--format html`과 함께) |
| `explain` | `--no-assessment` | 종합 위험 평가를 하지 않음 |
| `explain` | `--assessment-only` | 저장된 룰별 해설을 두고 종합 위험 평가만 다시 만듦 |
| `aws investigate` | `--max-calls` | 룰 하나의 도구 호출 상한 (기본 15) |
| `aws investigate` | `--max-tokens` | 룰 하나의 토큰 상한 (기본 200,000, 최소 10,000) |
| `review-evidence` | `--dir` | 증적 폴더 (필수) |
| `review-evidence` | `--terms` | 마스킹 사전 파일 |
| `aws mcp` | `--max-calls` | 세션 하나의 AWS 조사 도구 호출 상한 (기본 50) |

전체 옵션은 `uv run kompass <명령> --help`로도 볼 수 있다.

### B. `kompass.yaml` 전체 키

`aws.`로 시작하는 키는 `aws:` 아래에, `llm.`으로 시작하는 키는 맨 위 `llm:` 아래에 쓴다.

| 키 | 기본값 | 쓰는 룰 | 뜻 |
|---|---|---|---|
| `aws.cloudtrail.require_read_events` | `true` | CT-001 | 관리 이벤트를 읽기·쓰기 모두 기록해야 양호. `false`면 쓰기만 기록해도 양호 |
| `aws.ec2.admin_ports` | `[22, 3389]` | SG-001 | 전체 개방되면 안 되는 관리 포트 |
| `aws.ec2.db_ports` | `[3306, 5432, 1433, 1521, 27017, 6379]` | SG-003 | 전체 개방되면 안 되는 데이터베이스 포트 |
| `aws.ec2.public_ports` | `[80, 443]` | SG-005 | 전체 개방을 허용하는 공개 서비스 포트. 이 목록·관리 포트·DB 포트 밖의 전체 개방은 검토 대상 |
| `aws.s3.require_kms` | `false` | S3-004 | `true`면 SSE-KMS일 때만 양호 |
| `aws.s3.exclude_log_target_buckets` | `false` | S3-005 | `true`면 다른 버킷의 로그를 받는 버킷은 해당 없음 |
| `aws.iam.unused_credential_days` | `90` | IAM-005 | 미사용 자격증명 기준 일수 |
| `aws.iam.access_key_rotation_days` | `90` | IAM-006 | 액세스 키 교체 주기 일수 |
| `aws.iam.root_recent_use_days` | `90` | IAM-008 | 루트 계정 최근 사용으로 볼 일수 |
| `aws.iam.password_policy.min_length_two_types` | `10` | IAM-004 | 문자 종류 2종 조합일 때 최소 길이 (KISA CA-04) |
| `aws.iam.password_policy.min_length_three_types` | `8` | IAM-004 | 문자 종류 3종 조합일 때 최소 길이 (KISA CA-04) |
| `aws.iam.instance_actions` | `[9개 작업]` | IAM-010 | 인스턴스 생성·삭제·수정·접속 작업 (`ec2:RunInstances`, `ssm:StartSession` 등). 와일드카드 허용 |
| `aws.iam.network_actions` | `[27개 작업]` | IAM-011 | 보안그룹·네트워크 ACL·VPC·라우팅·ELB·Route 53 변경 작업 |
| `aws.rds.min_backup_retention_days` | `7` | RDS-004 | RDS 자동 백업 최소 보존 일수 (1 이상) |
| `aws.backup.min_retention_days` | `7` | BKP-002 | AWS Backup 규칙 최소 보존 일수 (1 이상) |
| `aws.backup.max_backup_age_days` | `7` | BKP-003 | 마지막 백업 뒤 허용하는 최대 경과 일수 (1 이상) |
| `aws.elb.min_tls_version` | `TLSv1.2` | ELB-002 | 리스너 보안 정책이 허용해도 되는 최소 TLS 버전 (`TLSv1`, `TLSv1.1`, `TLSv1.2`, `TLSv1.3`) |
| `aws.logs.min_retention_days` | `365` | LOG-001, CT-002 | 보안 로그 최소 보존 일수 (1 이상) |
| `aws.logs.security_log_group_prefixes` | `["/aws/rds/"]` | LOG-001 | 보안 로그로 보는 로그 그룹 이름 접두사 (추적·흐름 로그 대상 그룹은 항상 포함) |
| `llm.model` | `claude-opus-5-5` | — | LLM 기능에 쓰는 모델 |
| `llm.effort` | `high` | — | 추론 깊이 (`low`, `medium`, `high`, `xhigh`, `max`) |
| `llm.max_tokens` | `16000` | — | 요청 하나의 최대 출력 토큰 (1024 이상) |
| `llm.timeout_s` | `300` | — | 요청 하나의 시간 제한(초). 연결 오류 등은 최대 2회 재시도 |

`aws.iam.instance_actions`와 `aws.iam.network_actions`의 기본 목록은 [kompass/providers/aws/settings.py](../kompass/providers/aws/settings.py)에 있다. 목록을 지정하면 기본 목록을 대신한다(추가가 아님).

### C. 점검 항목

KISA 클라우드 19개 항목과 담당 룰 요약은 [COVERAGE.md "요약"](COVERAGE.md#요약), 룰별 판정 기준은 [RULES.md](RULES.md).

### D. 실습 환경으로 사용해 보기

실제 고객 계정을 점검하기 전에, 의도적으로 취약하게 만든 실습 환경([lab/README.md](../lab/README.md))에서 결과를 확인해 볼 수 있다. 실습 환경은 Terraform으로 별도 AWS 계정에 직접 배포하며, 일부 리소스는 비용이 발생한다.

### E. 용어

| 용어 | 뜻 |
|---|---|
| 스냅샷 | 서비스별로 수집한 원본 설정 JSON. 판정의 입력이자 증적 |
| 점검 ID | 수집 한 번의 식별자. 결과 파일 이름에 쓴다 |
| finding | 룰이 리소스 하나에 내린 판정 결과 (상태, 메시지, 증적) |
| 증적 (evidence) | finding의 판정 근거가 된 원본 설정 값 |
| KISA 항목 | KISA 클라우드 취약점 점검 항목 CA-01~19 |
| `full` / `partial` | KISA 항목의 자동화 분류 ([6.2](#62-보고서-읽는-법)) |
| 건너뛴 룰 | 해당 서비스를 수집하지 않아 실행하지 않은 룰 |
| 자리표시자 | LLM에 보낼 때 식별정보 대신 쓰는 값 (예: `MASKED_SG_1`) |
| 증적 요청 | 자동 점검으로 확인할 수 없는 기준을 담당자에게 요청하는 항목 (예: `CA-02-1`) |
