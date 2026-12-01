"""AWS 식별자 체계: 마스킹이 AWS 식별자를 알아보는 규칙 (원칙 5, ADR-007·032·057).

공용 `Masker`(`kompass.core.masking`)는 치환 순서와 이름·IP·개인정보 처리를 맡고, AWS에만 있는
식별자는 이 모듈이 맡는다.
- ARN: 서비스와 리소스 종류(`user`, `assumed-role` 등)만 남기고 계정과 경로 구간을 모두 바꾼다
  (`arn:aws:iam::MASKED_ACCOUNT_1:user/MASKED_NAME_1`). AWS가 정한 경로 구간(`aws-reserved`,
  `sso.amazonaws.com`, 리전)은 남긴다. S3는 리소스 전체가 버킷·객체 이름이므로 모두 바꾼다.
  AWS 관리형(계정 `aws`)은 그대로 둔다.
- 리소스 ID: 종류를 남긴다 (`sg-…` → `MASKED_SG_1`). 앞뒤가 이름의 일부이면 잡지 않는다.
- IAM 고유 ID·액세스 키 ID (`AIDA…`, `AROA…`, `AKIA…`).
- 계정 ID(12자리).
- 이름이 들어 있는 증적 키: AWS 룰이 증적에 쓰는 키 (실제 증적에서 확인한 키).
"""

import re
from collections.abc import Iterable, Mapping
from types import MappingProxyType
from typing import ClassVar

from kompass.core.masking import Tokenizer

_ARN = re.compile(
    r"arn:(?P<partition>aws[a-z-]*):(?P<service>[a-z0-9-]+):(?P<region>[a-z0-9-]*):"
    r"(?P<account>\d{12}|aws|):(?P<resource>[^\s\"',]+)"
)
_RESOURCE_ID = re.compile(
    r"(?<![A-Za-z0-9_.-])(?P<kind>sg|vpc|subnet|eni|igw|rtb|nat|i|vol|snap|ami|eipalloc|eipassoc|pl|acl"
    r"|tgw|vpce|pcx|fl)-[0-9a-f]{8,17}(?![A-Za-z0-9_-])"
)
_UNIQUE_ID = re.compile(
    r"(?<![A-Za-z0-9])(?:AIDA|AROA|AKIA|ASIA|AGPA|ANPA|ANVA|AIPA|APKA|ASCA)[A-Z0-9]{12,20}"
    r"(?![A-Za-z0-9])"
)
_ACCOUNT = re.compile(r"(?<!\d)\d{12}(?!\d)")
_REGION = re.compile(r"[a-z]{2}(?:-gov)?-[a-z]+-\d")
_AWS_SEGMENTS = frozenset({"aws-reserved", "aws-service-role", "service-role", "root"})
# ELB ARN의 둘째 구간은 로드 밸런서 종류다 (`loadbalancer/app/<이름>/<ID>`, `listener/net/...`)
_ELB_TYPES = frozenset({"app", "net", "gwy"})


class AwsIdentifiers:
    """`kompass.core.masking.IdentifierScheme`의 AWS 구현."""

    # AWS 기본값과 루트 사용자. AWS가 정한 고정 이름이라 식별정보가 아니다
    reserved_names: ClassVar[frozenset[str]] = frozenset({"default", "root"})
    # 이름이 들어 있는 증적·데이터 키
    name_keys: ClassVar[frozenset[str]] = frozenset(
        {
            "resource",
            "user",
            "user_name",
            "group_name",
            "name",
            "description",
            "bucket",
            "target_bucket",
            "log_target_for",
            "trail",
            "role",
            "db_identifier",
            "detector_id",
            "log_group",
            "db_cluster",
            "endpoint",
            "subnet_group",
            "parameter_group",
            "snapshot",
            "load_balancer",
            "policy_name",
            "backup_plan",
            "backup_plan_id",
            "selection",
            "rule_name",
            "vault",
            "resource_name",
            "plans_with_selections",
            "UserName",
            "GroupName",
            "RoleName",
            "Description",
        }
    )
    # 접두어가 붙은 이름: "group:관리자그룹", "inline:정책이름"
    prefixed_names: ClassVar[Mapping[str, str]] = MappingProxyType(
        {"via": "group:", "policy": "inline:"}
    )

    def mask_structured(self, text: str, token: Tokenizer) -> str:
        """ARN을 바꾼다 (이름보다 먼저: ARN 속 경로가 이름 패턴에 잘리지 않도록)."""
        return _ARN.sub(lambda m: _mask_arn(m, token), text)

    def mask_ids(self, text: str, token: Tokenizer) -> str:
        """리소스 ID, IAM 고유 ID, 계정 ID를 바꾼다.

        이름 다음 단계다. 이름 속의 ID 모양 부분이 따로 잘리지 않게 하기 위해서다.
        """
        text = _RESOURCE_ID.sub(lambda m: token(m.group("kind").upper(), m.group(0)), text)
        text = _UNIQUE_ID.sub(lambda m: token("IAMID", m.group(0)), text)
        return _ACCOUNT.sub(lambda m: token("ACCOUNT", m.group(0)), text)

    def is_identifier(self, value: str) -> bool:
        """ARN·리소스 ID·고유 ID·계정 ID. 종류를 남기는 단계가 맡으므로 이름으로 모으지 않는다."""
        return bool(
            value.startswith("arn:")
            or _RESOURCE_ID.fullmatch(value)
            or _UNIQUE_ID.fullmatch(value)
            or _ACCOUNT.fullmatch(value)
        )

    def names_in(self, value: str) -> Iterable[str]:
        """ARN 속 이름(경로 구간). 메시지 등에 따로 나올 때도 같은 자리표시자로 바꾸기 위해서다."""
        for arn in _ARN.finditer(value):
            if arn.group("account") == "aws":
                continue
            segments = arn.group("resource").partition("#")[0].split("/")
            segments = segments[_type_segments(arn.group("service"), segments) :]
            yield from (s for s in segments if not self.is_identifier(s) and _is_custom(s))


def _mask_arn(match: re.Match[str], token: Tokenizer) -> str:
    account = match.group("account")
    if account == "aws":
        return match.group(0)  # AWS 관리형 리소스(정책 등)는 식별정보가 아니다
    service = match.group("service")
    resource, _, suffix = match.group("resource").partition("#")
    segments = resource.split("/")
    # 리소스 종류 구간만 남긴다 (`_type_segments`)
    keep = _type_segments(service, segments)
    kept, masked = segments[:keep], segments[keep:]
    masked_account = token("ACCOUNT", account) if account else ""
    head = f"arn:{match.group('partition')}:{service}:{match.group('region')}"
    path = "/".join([*kept, *(_mask_segment(s, token) for s in masked)])
    tail = f"#{suffix}" if suffix else ""
    return f"{head}:{masked_account}:{path}{tail}"


def _mask_segment(segment: str, token: Tokenizer) -> str:
    if not segment or not _is_custom(segment):
        return segment
    id_match = _RESOURCE_ID.fullmatch(segment)
    return token(id_match.group("kind").upper() if id_match else "NAME", segment)


def _type_segments(service: str, segments: list[str]) -> int:
    """ARN 리소스 경로 앞쪽에서 리소스 종류라 남길 구간 수. S3는 버킷·객체 이름뿐이라 0이다."""
    if service == "s3" or len(segments) == 1:
        return 0
    if service == "elasticloadbalancing" and len(segments) > 2 and segments[1] in _ELB_TYPES:
        return 2
    return 1


def _is_custom(segment: str) -> bool:
    return not (
        segment in _AWS_SEGMENTS
        or segment.endswith(".amazonaws.com")
        or _REGION.fullmatch(segment)
        or segment == "*"
    )
