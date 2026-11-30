"""AWS 공급자: 점검 대상 변환 (ADR-057)."""

import pytest

from kompass.providers.aws.session import ScanContext
from kompass.providers.registry import AWS


def _scan(account_id: str = "123456789012") -> ScanContext:
    return ScanContext(
        session=None,
        account_id=account_id,
        partition="aws-cn",
        caller_arn=f"arn:aws-cn:iam::{account_id}:user/audit",
        home_region="cn-north-1",
        regions=("cn-north-1",),
        excluded_regions=(("cn-northwest-1", "AccessDenied: scp"),),
    )


def test_scan_target_carries_scope_and_partition() -> None:
    target = AWS.scan_target(_scan())
    assert (target.provider, target.scope_id) == ("aws", "123456789012")
    assert target.principal == "arn:aws-cn:iam::123456789012:user/audit"
    assert (target.home_location, target.locations) == ("cn-north-1", ("cn-north-1",))
    assert target.excluded_locations == (("cn-northwest-1", "AccessDenied: scp"),)
    assert target.provider_details == {"partition": "aws-cn"}


@pytest.mark.parametrize("account_id", ["12345678901", "1234567890123", "12345678901a"])
def test_scan_target_rejects_non_account_ids(account_id: str) -> None:
    with pytest.raises(ValueError, match="계정 ID"):
        AWS.scan_target(_scan(account_id))
