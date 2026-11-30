"""AWS 조사 도구 테스트 공용: moto 위의 읽기 전용 점검 세션."""

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import boto3
from moto import mock_aws

from kompass.providers.aws.guard import read_only_session
from kompass.providers.aws.session import ScanContext
from kompass.providers.aws.tools import ToolContext

ACCOUNT = "123456789012"
REGION = "ap-northeast-2"


@contextmanager
def moto_tool_context() -> Iterator[ToolContext]:
    with mock_aws():
        scan = ScanContext(
            session=read_only_session(),
            account_id=ACCOUNT,
            partition="aws",
            caller_arn=f"arn:aws:iam::{ACCOUNT}:user/audit",
            home_region=REGION,
            regions=(REGION,),
            enabled_regions=(REGION,),
        )
        yield ToolContext(scan)


def admin(service: str, region: str = REGION) -> Any:
    """테스트 리소스를 만드는 가드 없는 클라이언트 (도구는 가드가 걸린 세션만 쓴다)."""
    return boto3.client(service, region_name=region)
