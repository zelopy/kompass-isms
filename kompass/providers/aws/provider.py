"""AWS 공급자 (ADR-057)."""

from collections.abc import Callable

from kompass.core.collect import Collector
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
from kompass.providers.aws.rules.registry import RULES
from kompass.providers.aws.session import ScanContext
from kompass.providers.aws.tools import AwsToolset, ToolContext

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


class AwsProvider:
    """`kompass.providers.base.Provider[ScanContext]` 구현."""

    @property
    def name(self) -> str:
        return "aws"

    @property
    def collectors(self) -> dict[str, Callable[[], Collector[ScanContext]]]:
        return COLLECTORS

    @property
    def rules(self) -> tuple[BaseRule, ...]:
        return RULES

    def toolset(self, scan: ScanContext) -> AwsToolset:
        return AwsToolset(ToolContext(scan))
