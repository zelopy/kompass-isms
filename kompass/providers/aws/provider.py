"""AWS 공급자 (ADR-057)."""

import re
from collections.abc import Callable
from functools import cache
from importlib.resources import files

from kompass.core.collect import Collector
from kompass.core.models import ScanTarget
from kompass.core.profile import ProviderProfile
from kompass.core.rules.base import BaseRule
from kompass.providers.aws.collectors.backup import BackupCollector
from kompass.providers.aws.collectors.cloudtrail import CloudTrailCollector
from kompass.providers.aws.collectors.ec2 import Ec2Collector
from kompass.providers.aws.collectors.elb import ElbCollector
from kompass.providers.aws.collectors.guardduty import GuardDutyCollector
from kompass.providers.aws.collectors.iam import IamCollector
from kompass.providers.aws.collectors.logs import LogsCollector
from kompass.providers.aws.collectors.rds import RdsCollector
from kompass.providers.aws.collectors.s3 import S3Collector
from kompass.providers.aws.identifiers import AwsIdentifiers
from kompass.providers.aws.rules.registry import RULES
from kompass.providers.aws.session import ScanContext
from kompass.providers.aws.settings import AwsSettings
from kompass.providers.aws.tools import AwsToolset, ToolContext
from kompass.standards.data import MappingData, load_mappings

_ACCOUNT_ID = re.compile(r"^\d{12}$")

# 서비스 이름 → collector. 순서가 수집 순서다
COLLECTORS: dict[str, Callable[[], Collector[ScanContext]]] = {
    "backup": BackupCollector,
    "cloudtrail": CloudTrailCollector,
    "ec2": Ec2Collector,
    "elb": ElbCollector,
    "guardduty": GuardDutyCollector,
    "iam": IamCollector,
    "logs": LogsCollector,
    "rds": RdsCollector,
    "s3": S3Collector,
}


@cache
def aws_mappings() -> MappingData:
    """AWS 매핑 데이터. 공급자 데이터 파일은 이 패키지(`coverage.yaml` 등)에 있다."""
    return load_mappings(files("kompass.providers.aws"))


@cache
def aws_profile() -> ProviderProfile:
    """AWS 룰 제목과 식별자 체계."""
    return ProviderProfile(
        name="aws",
        rule_titles={rule.id: rule.title for rule in RULES},
        identifiers=AwsIdentifiers(),
    )


class AwsProvider:
    """`kompass.providers.base.Provider[ScanContext]` 구현."""

    @property
    def name(self) -> str:
        return "aws"

    @property
    def collectors(self) -> dict[str, Callable[[], Collector[ScanContext]]]:
        return COLLECTORS

    @property
    def rules(self) -> tuple[BaseRule[AwsSettings], ...]:
        return RULES

    @property
    def settings_model(self) -> type[AwsSettings]:
        return AwsSettings

    def profile(self) -> ProviderProfile:
        return aws_profile()

    def mappings(self) -> MappingData:
        return aws_mappings()

    def scan_target(self, scan: ScanContext) -> ScanTarget:
        """점검 대상 ID는 12자리 계정 ID다 (공용 모델은 경로에 안전한 문자만 검사한다)."""
        if not _ACCOUNT_ID.match(scan.account_id):
            raise ValueError(f"AWS 계정 ID 형식이 아닙니다: {scan.account_id!r}")
        return ScanTarget(
            provider=self.name,
            scope_id=scan.account_id,
            principal=scan.caller_arn,
            home_location=scan.home_region,
            locations=scan.regions,
            excluded_locations=scan.excluded_regions,
            provider_details={"partition": scan.partition},
        )

    def toolset(self, scan: ScanContext) -> AwsToolset:
        return AwsToolset(ToolContext(scan))
