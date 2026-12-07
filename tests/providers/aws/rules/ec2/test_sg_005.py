"""SG-005 공개 허용 포트 외 전체 개방 (ADR-059)."""

from kompass.core.models import Severity, Status
from kompass.providers.aws.rules.ec2.sg_005_unlisted_port_open import Sg005UnlistedPortOpen
from kompass.providers.aws.settings import AwsSettings, Ec2Settings
from tests.providers.aws.rules.ec2.data import (
    REGION,
    WORLD6,
    collect_error,
    permission,
    region,
    security_group,
    snapshot,
)

RULE = Sg005UnlistedPortOpen()


def _status(*rules: dict[str, object], settings: AwsSettings | None = None) -> Status:
    data = snapshot({REGION: region(security_groups=[security_group("sg-1", ingress=list(rules))])})
    [finding] = RULE.evaluate(data, settings or AwsSettings())
    return finding.status


def test_pass_no_rules() -> None:
    assert _status() == Status.PASS


def test_pass_public_ports_open() -> None:
    assert (
        _status(permission(from_port=80, to_port=80), permission(from_port=443, to_port=443))
        == Status.PASS
    )


def test_pass_unlisted_port_from_private_range() -> None:
    assert _status(permission(from_port=3323, to_port=3323, cidrs=("10.0.0.0/8",))) == Status.PASS


def test_pass_admin_and_db_ports_left_to_other_rules() -> None:
    # 관리 포트(SG-001)·DB 포트(SG-003)만 연 규칙은 그 룰이 FAIL로 판정하므로 겹쳐 내지 않는다
    assert _status(permission(), permission(from_port=3306, to_port=3306)) == Status.PASS


def test_pass_all_ports_left_to_sg002() -> None:
    assert _status(permission(protocol="-1")) == Status.PASS
    assert _status(permission(from_port=0, to_port=65535)) == Status.PASS


def test_pass_non_port_protocol() -> None:
    # ICMP 등 포트가 없는 프로토콜은 판정하지 않는다 (RULES.md SG-005 한계)
    assert _status(permission(protocol="icmp", from_port=-1, to_port=-1)) == Status.PASS


def test_review_moved_ssh_port() -> None:
    # 관리 포트를 임의 번호로 옮겨도 공개 허용 포트가 아니면 검토 대상이다
    assert _status(permission(from_port=3323, to_port=3323)) == Status.REVIEW
    assert _status(permission(from_port=5523, to_port=5523, cidrs=(WORLD6,))) == Status.REVIEW


def test_review_range_beyond_public_ports() -> None:
    assert _status(permission(from_port=80, to_port=443)) == Status.REVIEW


def test_review_udp() -> None:
    assert _status(permission(protocol="udp", from_port=500, to_port=500)) == Status.REVIEW


def test_public_ports_from_settings() -> None:
    custom = AwsSettings(ec2=Ec2Settings(public_ports=(443, 8443)))
    assert _status(permission(from_port=8443, to_port=8443), settings=custom) == Status.PASS
    assert _status(permission(from_port=80, to_port=80), settings=custom) == Status.REVIEW


def test_evidence() -> None:
    group = security_group(
        "sg-1",
        ingress=[permission(from_port=443, to_port=443), permission(from_port=3323, to_port=3323)],
    )
    [finding] = RULE.evaluate(snapshot({REGION: region(security_groups=[group])}), AwsSettings())
    assert finding.severity == Severity.MEDIUM
    assert finding.evidence["public_ports"] == [80, 443]
    assert [r["from_port"] for r in finding.evidence["open_rules"]] == [3323]


def test_error() -> None:
    data = snapshot(
        {REGION: region(missing=("security_groups",))},
        errors=(collect_error("ec2:DescribeSecurityGroups"),),
    )
    assert RULE.evaluate(data, AwsSettings())[0].status == Status.ERROR
