"""점검 세션 생성 (ADR-021).

`open_scan()`이 가드가 걸린 세션을 만들고, 점검 대상 계정 ID·파티션·리전을 확정한다.
모든 collector는 같은 `ScanContext`를 받으므로 스냅샷 간 계정·리전이 어긋나지 않는다.

- 자격증명: AWS 프로필(액세스 키, 또는 `role_arn` + `source_profile` 역할 프로필).
  역할 자격증명 발급·갱신은 botocore가 하며 `sts:AssumeRole`은 가드가 허용한다 (ADR-020).
  SSO 프로필은 토큰 갱신(`sso-oidc:CreateToken`)이 가드에 막힐 수 있어 1단계에서 지원하지 않는다.
  MFA가 필요한 역할 프로필(`mfa_serial`)은 botocore가 터미널에서 코드를 묻으므로
  대화형 실행에서만 쓴다.
- 모든 client는 점검 도구용 기본 설정을 쓴다: 재시도 standard 방식(호출 제한 대응), 연결 대기 10초,
  요청 식별자 `kompass/<버전>`(점검 대상 계정의 CloudTrail에서 kompass의 호출을 구분할 수 있다).
- `--regions`를 지정하지 않으면 리전마다 EC2 조회를 한 번 시도해, 기본 리전은 되는데 접근이
  거부되는 리전(SCP 리전 제한 등)은 점검 범위에서 빼고 `excluded_regions`에 기록한다 (ADR-028).
- 세션 단계의 실패(자격증명 없음, 리전 없음, 잘못된 리전 지정)는 finding이 아니라
  `SessionError`로 실행을 중단한다. 계정 ID조차 모르는 상태라 스냅샷을 만들 수 없기 때문이다.
  개별 API의 권한 오류를 ERROR finding으로 기록하는 것(ADR-005)은 collector의 몫이다.
"""

from collections.abc import Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from importlib.metadata import version
from typing import Any

import botocore.session
from botocore.config import Config
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    ConfigParseError,
    EndpointConnectionError,
    NoCredentialsError,
    ProfileNotFound,
)

from kompass.providers.aws.guard import read_only_session

_NOT_ENABLED_OPT_IN_STATUS = "not-opted-in"


class SessionError(Exception):
    """점검을 시작할 수 없는 세션 단계 실패."""


@dataclass(frozen=True)
class ScanContext:
    """한 번의 점검 실행이 공유하는 세션과 대상 정보."""

    session: Any  # read_only_session()으로 만든 boto3 세션
    account_id: str
    partition: str  # "aws", "aws-cn", "aws-us-gov"
    caller_arn: str  # 점검 수행 주체 (보고서 증적)
    home_region: str  # 리전 조회 등 기본 호출에 쓰는 리전
    regions: tuple[str, ...]  # 리전 리소스(EC2·VPC 등)를 점검할 리전
    # 계정의 활성 리전 전체. --regions와 관계없이 계정 단위 조회(Identity Center 등)에 쓴다
    enabled_regions: tuple[str, ...] = ()
    # 리전 전체가 접근 거부되어 점검 범위에서 뺀 리전 → 거부 메시지 (ADR-028)
    excluded_regions: tuple[tuple[str, str], ...] = ()


# 리전 전체 접근 거부(SCP 리전 제한 등)를 뜻하는 오류 코드
_ACCESS_DENIED_CODES = frozenset({"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"})


def region_denial(client: Any) -> str | None:
    """리전의 EC2 client로 조회를 한 번 시도한다. 접근이 거부되면 거부 메시지, 아니면 None.

    연결 실패 같은 다른 오류는 None이다. 그 리전은 점검 대상에 남아 collector 단계에서
    ERROR로 드러난다.
    """
    try:
        client.describe_vpcs(MaxResults=5)
    except ClientError as exc:
        error = exc.response.get("Error", {})
        if error.get("Code") in _ACCESS_DENIED_CODES:
            return f"{error.get('Code')}: {error.get('Message', '')}"
    except BotoCoreError:
        pass
    return None


def partition_denied_regions(
    home_region: str, regions: Sequence[str], denial: Any
) -> tuple[tuple[str, ...], tuple[tuple[str, str], ...]]:
    """접근이 거부되는 리전을 점검 범위에서 뺀다 (ADR-028).

    `denial(region)`은 거부 메시지 또는 None을 돌려준다. 기본 리전까지 거부되면 리전 제한이
    아니라 점검 권한 부족이므로 아무것도 빼지 않는다. 빼면 EC2 점검이 조용히 통째로 사라진다.
    """
    if denial(home_region) is not None:
        return tuple(regions), ()
    kept: list[str] = []
    excluded: list[tuple[str, str]] = []
    for region in regions:
        message = None if region == home_region else denial(region)
        if message is None:
            kept.append(region)
        else:
            excluded.append((region, message))
    return tuple(kept), tuple(excluded)


def enabled_regions(describe_regions_response: dict[str, Any]) -> tuple[set[str], set[str]]:
    """`DescribeRegions(AllRegions=True)` 응답을 (알려진 리전, 활성 리전)으로 나눈다.

    `not-opted-in`만 비활성으로 본다. 상태 필드가 없는 리전은 활성으로 넣는다. 조용히 빼면
    점검 누락이 드러나지 않지만, 넣어 두면 실제로 비활성일 때 collector 단계에서 ERROR로 드러난다.
    """
    regions = describe_regions_response["Regions"]
    known = {r["RegionName"] for r in regions}
    enabled = {
        r["RegionName"] for r in regions if r.get("OptInStatus") != _NOT_ENABLED_OPT_IN_STATUS
    }
    return known, enabled


def select_regions(
    known: Iterable[str], enabled: Iterable[str], requested: Sequence[str] | None
) -> tuple[str, ...]:
    """점검할 리전을 정한다.

    요청이 없으면 활성 리전 전체(정렬). 요청이 있으면 요청 순서대로 중복을 빼고, 알 수 없는
    리전이나 활성화되지 않은 리전이 섞여 있으면 점검 전에 중단한다. 그대로 진행하면 결과 전체가
    ERROR로 채워진 뒤에야 오타가 드러나기 때문이다.
    """
    if isinstance(requested, str):
        # 문자열도 Sequence[str]이라 타입 검사로 걸러지지 않는다. 글자 단위로 쪼개지는 것을 막는다
        raise TypeError("requested는 리전 이름의 리스트여야 합니다 (문자열 하나가 아님)")
    known_set, enabled_set = set(known), set(enabled)
    if requested is None:
        return tuple(sorted(enabled_set))
    if not requested:
        raise SessionError("점검할 리전을 하나 이상 지정해 주십시오")
    unique = tuple(dict.fromkeys(requested))
    unknown = [r for r in unique if r not in known_set]
    if unknown:
        raise SessionError(f"알 수 없는 리전: {', '.join(unknown)}")
    not_enabled = [r for r in unique if r not in enabled_set]
    if not_enabled:
        raise SessionError(f"이 계정에서 활성화되지 않은 리전: {', '.join(not_enabled)}")
    return unique


def _client_config() -> Config:
    return Config(
        retries={"mode": "standard", "max_attempts": 10},
        connect_timeout=10,
        read_timeout=60,
        user_agent_extra=f"kompass/{version('kompass-isms')}",
    )


def open_scan(
    profile: str | None = None,
    region: str | None = None,
    regions: Sequence[str] | None = None,
    expected_account_id: str | None = None,
) -> ScanContext:
    """가드가 걸린 세션을 만들고 점검 대상 계정과 리전을 확정한다.

    `region`은 기본 호출 리전이다. 지정하지 않으면 프로필의 리전을 쓰고, 둘 다 없으면 중단한다.
    다른 파티션에서 틀릴 수 있으므로 us-east-1 같은 값으로 몰래 대체하지 않는다.
    `regions`는 리전 리소스를 점검할 범위다. 지정하지 않으면 활성 리전 전체.
    `expected_account_id`를 주면 실제 계정이 다를 때 중단한다. 엉뚱한 프로필로 다른 계정을
    점검하는 실수를 막는다.
    """
    core = botocore.session.Session()
    core.set_default_client_config(_client_config())
    try:
        session = read_only_session(botocore_session=core, profile_name=profile, region_name=region)
        home_region = session.region_name
    except ProfileNotFound as exc:
        raise SessionError(f"AWS 프로필을 찾을 수 없습니다: {profile}") from exc
    except ConfigParseError as exc:
        raise SessionError(_unparsable(exc)) from exc

    if not home_region:
        raise SessionError(
            "기본 리전을 정할 수 없습니다. --region을 지정하거나 프로필에 region을 설정해 주십시오"
        )

    try:
        identity = session.client("sts", region_name=home_region).get_caller_identity()
    except ConfigParseError as exc:
        # credentials 파일은 자격증명을 찾을 때 읽힐 수 있다
        raise SessionError(_unparsable(exc)) from exc
    except NoCredentialsError as exc:
        raise SessionError(f"AWS 자격증명을 찾을 수 없습니다 (프로필: {profile})") from exc
    except EndpointConnectionError as exc:
        raise SessionError(_unreachable(home_region)) from exc
    except (ClientError, BotoCoreError) as exc:
        raise SessionError(f"자격증명 확인(sts:GetCallerIdentity) 실패: {exc}") from exc

    account_id: str = identity["Account"]
    if expected_account_id is not None and account_id != expected_account_id:
        raise SessionError(
            f"점검 대상 계정이 예상과 다릅니다: 예상 {expected_account_id}, 실제 {account_id}"
        )

    try:
        response = session.client("ec2", region_name=home_region).describe_regions(AllRegions=True)
    except EndpointConnectionError as exc:
        raise SessionError(_unreachable(home_region)) from exc
    except (ClientError, BotoCoreError) as exc:
        raise SessionError(f"리전 목록 조회(ec2:DescribeRegions) 실패: {exc}") from exc

    known, enabled = enabled_regions(response)
    selected = select_regions(known, enabled, regions)
    excluded: tuple[tuple[str, str], ...] = ()
    if regions is None:
        # 사용자가 직접 지정한 리전은 빼지 않는다. 기본(활성 리전 전체)일 때만 확인한다
        denials = _probe_regions(session, (home_region, *selected))
        selected, excluded = partition_denied_regions(home_region, selected, denials.get)
    caller_arn: str = identity["Arn"]
    return ScanContext(
        session=session,
        account_id=account_id,
        partition=caller_arn.split(":")[1],
        caller_arn=caller_arn,
        home_region=home_region,
        regions=selected,
        enabled_regions=tuple(sorted(enabled)),
        excluded_regions=excluded,
    )


_PROBE_WORKERS = 8


def _probe_regions(session: Any, regions: Sequence[str]) -> dict[str, str | None]:
    """리전별 접근 거부 여부를 동시에 확인한다.

    boto3 세션에서 client를 만드는 일은 스레드 안전하지 않으므로 client는 먼저 차례로 만들고,
    만들어진 client의 호출만 동시에 보낸다 (17개 리전을 차례로 확인하면 20초 넘게 걸린다).
    """
    unique = list(dict.fromkeys(regions))
    clients = [session.client("ec2", region_name=region) for region in unique]
    with ThreadPoolExecutor(max_workers=_PROBE_WORKERS) as pool:
        return dict(zip(unique, pool.map(region_denial, clients), strict=True))


def _unparsable(exc: ConfigParseError) -> str:
    """AWS 설정 파일(config·credentials)을 해석하지 못했을 때의 안내.

    흔한 원인은 파일 생성 명령까지 붙여 넣은 경우와 PowerShell 5.1이 UTF-16으로 저장한 경우다.
    """
    path = exc.kwargs.get("path", "(경로 모름)")
    return (
        f"AWS 설정 파일을 읽을 수 없습니다: {path}. 파일이 [프로필 이름] 줄로 시작하고 "
        "그 아래가 '키 = 값' 줄인지, 인코딩이 UTF-8 또는 ASCII인지 확인해 주십시오"
    )


def _unreachable(home_region: str) -> str:
    return (
        f"기본 리전 {home_region}에 연결할 수 없습니다. 리전 이름과 네트워크 연결을 확인해 주십시오"
    )
