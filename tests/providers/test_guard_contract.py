"""읽기 전용 가드 계약 (CLAUDE.md 원칙 2, ADR-004·057).

등록된 공급자마다 계약 사례가 있어야 한다. 공급자를 더하면서 사례를 빠뜨리면 이 테스트가 실패한다.
- 쓰기 API는 실제 요청이 나가기 전에 공용 `ReadOnlyViolation`으로 막힌다 (공급자 전용 예외가
  아니어야 `except ReadOnlyViolation`이 모든 공급자의 위반을 잡는다)
- 허용한 조회 API는 가드를 통과한다
"""

import asyncio
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

import pytest
from moto import mock_aws

from kompass.core.guard import ReadOnlyViolation
from kompass.providers.aws.guard import read_only_session
from kompass.providers.registry import PROVIDERS

Call = Callable[[Any], object]


@dataclass(frozen=True)
class GuardCase:
    """공급자 하나의 계약 사례. `session`은 가드가 걸린 세션을 만드는 컨텍스트다."""

    session: Callable[[], Any]
    blocked: dict[str, Call]  # 이름 → 쓰기 호출 (막혀야 함)
    allowed: dict[str, Call]  # 이름 → 조회 호출 (가드를 통과해야 함)


def _aws_session() -> Iterator[Any]:
    with mock_aws():
        yield read_only_session(region_name="ap-northeast-2")


def _azure_session() -> Iterator[Any]:
    """가짜 자격증명·전송 계층의 Azure 컨텍스트. Azure 선택 설치가 없으면 건너뛴다."""
    pytest.importorskip("azure.identity", reason="Azure 선택 설치가 필요함 (uv sync --extra azure)")
    from kompass.providers.azure.session import AzureScanContext
    from tests.providers.azure.fakes import (
        SUBSCRIPTION_ID,
        TENANT_ID,
        FakeArmTransport,
        FakeCredential,
        FakeGraphTransport,
    )

    yield AzureScanContext(
        credential=FakeCredential(),
        subscription_id=SUBSCRIPTION_ID,
        tenant_id=TENANT_ID,
        subscription_name="kompass-lab",
        subscription_state="Enabled",
        principal="auditor@example.com",
        arm_transport=FakeArmTransport(),
        graph_transport=FakeGraphTransport(),
    )


def _storage(ctx: Any) -> Any:
    from azure.mgmt.storage import StorageManagementClient

    return ctx.arm_client(StorageManagementClient).storage_accounts


def _network(ctx: Any) -> Any:
    from azure.mgmt.network import NetworkManagementClient

    return ctx.arm_client(NetworkManagementClient)


def _graph_create_user(ctx: Any) -> object:
    from msgraph.generated.models.user import User

    return asyncio.run(ctx.graph_client().users.post(User(display_name="x")))


def _graph_security_defaults(ctx: Any) -> object:
    policies = ctx.graph_client().policies
    return asyncio.run(policies.identity_security_defaults_enforcement_policy.get())


GUARD_CASES: dict[str, GuardCase] = {
    "aws": GuardCase(
        session=_aws_session,
        blocked={
            "s3:CreateBucket": lambda s: s.client("s3").create_bucket(Bucket="x"),
            "iam:CreateAccessKey": lambda s: s.client("iam").create_access_key(UserName="u"),
            "ec2:AuthorizeSecurityGroupIngress": lambda s: s.client(
                "ec2"
            ).authorize_security_group_ingress(GroupId="sg-1", IpPermissions=[]),
            # 이름이 비슷한 예외 변형도 막는다 (AssumeRole만 허용, ADR-020)
            "sts:AssumeRoleWithWebIdentity": lambda s: s.client(
                "sts"
            ).assume_role_with_web_identity(
                RoleArn="arn:aws:iam::123456789012:role/r",
                RoleSessionName="kompass",
                WebIdentityToken="t" * 10,
            ),
        },
        allowed={
            "s3:ListBuckets": lambda s: s.client("s3").list_buckets(),
            "iam:GetAccountSummary": lambda s: s.client("iam").get_account_summary(),
            "ec2:DescribeSecurityGroups": lambda s: s.client("ec2").describe_security_groups(),
        },
    ),
    # ADR-058: 이름이 list로 시작해도 비밀값을 돌려주는 API(listKeys)를 막는다
    "azure": GuardCase(
        session=_azure_session,
        blocked={
            "storage:listKeys": lambda c: _storage(c).list_keys("rg-1", "acct1"),
            "storage:create": lambda c: _storage(c).begin_create(
                "rg-1",
                "acct1",
                {"location": "koreacentral", "sku": {"name": "Standard_LRS"}, "kind": "StorageV2"},
            ),
            "network:deleteNetworkSecurityGroup": lambda c: _network(
                c
            ).network_security_groups.begin_delete("rg-1", "nsg-1"),
            "graph:createUser": _graph_create_user,
        },
        allowed={
            "storage:listStorageAccounts": lambda c: list(_storage(c).list()),
            "network:listNetworkSecurityGroups": lambda c: list(
                _network(c).network_security_groups.list_all()
            ),
            "graph:getSecurityDefaults": _graph_security_defaults,
        },
    ),
}


def test_every_provider_has_a_guard_contract() -> None:
    assert set(PROVIDERS) <= set(GUARD_CASES)


def _cases(kind: str) -> list[Any]:
    return [
        pytest.param(name, op, id=f"{name}-{op}")
        for name, case in GUARD_CASES.items()
        for op in getattr(case, kind)
    ]


@pytest.mark.parametrize(("provider", "operation"), _cases("blocked"))
def test_write_operations_are_blocked(provider: str, operation: str) -> None:
    case = GUARD_CASES[provider]
    for session in case.session():
        with pytest.raises(ReadOnlyViolation):
            case.blocked[operation](session)


@pytest.mark.parametrize(("provider", "operation"), _cases("allowed"))
def test_read_operations_pass_the_guard(provider: str, operation: str) -> None:
    case = GUARD_CASES[provider]
    for session in case.session():
        try:
            case.allowed[operation](session)
        except ReadOnlyViolation:  # pragma: no cover - 실패 경로
            pytest.fail(f"{operation}이 가드에 막힘")
        except Exception:
            pass  # 가드를 통과한 뒤의 오류(없는 리소스 등)는 계약과 무관하다
