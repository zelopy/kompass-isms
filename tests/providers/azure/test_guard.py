"""Azure 읽기 전용 가드 (ADR-058). 가짜 전송 계층만 쓴다."""

import asyncio

import pytest

pytest.importorskip("azure.identity", reason="Azure 선택 설치가 필요함 (uv sync --extra azure)")

from azure.mgmt.network import NetworkManagementClient
from azure.mgmt.storage import StorageManagementClient
from msgraph.generated.models.user import User

from kompass.core.guard import ReadOnlyViolation
from kompass.providers.azure.guard import (
    is_allowed,
    read_only_arm_client,
    read_only_graph_client,
)
from tests.providers.azure.fakes import (
    SUBSCRIPTION_ID,
    FakeArmTransport,
    FakeCredential,
    FakeGraphTransport,
)

ARM = "https://management.azure.com"
SUB = f"/subscriptions/{SUBSCRIPTION_ID}"
ACCOUNT = f"{SUB}/resourceGroups/rg-1/providers/Microsoft.Storage/storageAccounts/acct1"
GRAPH = "https://graph.microsoft.com"


@pytest.mark.parametrize(
    "url",
    [
        f"{ARM}{SUB}?api-version=2022-12-01",
        f"{ARM}{SUB}/resourcegroups",
        f"{ARM}{SUB}/providers/Microsoft.Storage/storageAccounts?api-version=2023-05-01",
        f"{ARM}{ACCOUNT}",
        f"{ARM}{ACCOUNT}/blobServices/default",
        f"{ARM}{SUB}/providers/Microsoft.Network/networkSecurityGroups",
        f"{ARM}{SUB}/providers/microsoft.insights/diagnosticSettings",
        f"{ARM}{SUB}/providers/Microsoft.Security/pricings",
        f"{ARM}{SUB}/",  # 끝의 / 는 무시
        f"{GRAPH}/v1.0/policies/identitySecurityDefaultsEnforcementPolicy",
    ],
)
def test_allowlisted_reads_are_allowed(url: str) -> None:
    assert is_allowed("GET", url)
    assert is_allowed("get", url)


@pytest.mark.parametrize(
    ("method", "url"),
    [
        # 비밀값 API는 이름이 list로 시작해도 막는다 (ADR-058 명시적 금지)
        ("POST", f"{ARM}{ACCOUNT}/listKeys"),
        ("POST", f"{ARM}{ACCOUNT}/ListAccountSas"),
        ("POST", f"{ARM}{ACCOUNT}/listServiceSas"),
        ("GET", f"{ARM}{ACCOUNT}/listKeys"),  # 허용 목록에 없는 경로는 GET이어도 막는다
        # 쓰기
        ("PUT", f"{ARM}{ACCOUNT}"),
        ("PATCH", f"{ARM}{ACCOUNT}"),
        ("DELETE", f"{ARM}{ACCOUNT}"),
        ("POST", f"{ARM}{SUB}/providers/Microsoft.Storage/register"),
        ("POST", f"{ARM}/providers/Microsoft.ResourceGraph/resources"),
        # 허용한 경로라도 메서드가 다르면 막는다
        ("PUT", f"{ARM}{SUB}/providers/Microsoft.Security/pricings"),
        ("HEAD", f"{ARM}{SUB}"),
        # 허용 목록에 없는 조회
        ("GET", f"{ARM}{SUB}/providers/Microsoft.KeyVault/vaults"),
        ("GET", f"{ARM}/subscriptions/not-a-guid"),
        # 호스트·스킴
        ("GET", f"http://management.azure.com{SUB}"),
        ("GET", SUB),  # 상대 URL (호스트 없음)
        ("GET", f"https://evil.example.com{SUB}"),
        ("GET", f"https://management.azure.com.evil.example.com{SUB}"),
        # Graph
        ("POST", f"{GRAPH}/v1.0/users"),
        ("PATCH", f"{GRAPH}/v1.0/policies/identitySecurityDefaultsEnforcementPolicy"),
        ("GET", f"{GRAPH}/v1.0/users"),
        ("GET", f"{GRAPH}/beta/policies/identitySecurityDefaultsEnforcementPolicy"),
    ],
)
def test_other_requests_are_blocked(method: str, url: str) -> None:
    assert not is_allowed(method, url)


def _storage(transport: FakeArmTransport) -> StorageManagementClient:
    client: StorageManagementClient = read_only_arm_client(
        StorageManagementClient, FakeCredential(), SUBSCRIPTION_ID, transport=transport
    )
    return client


def test_arm_secret_api_never_reaches_the_transport() -> None:
    transport = FakeArmTransport()
    with pytest.raises(ReadOnlyViolation) as exc:
        _storage(transport).storage_accounts.list_keys("rg-1", "acct1")
    assert exc.value.service == "azure-arm"
    assert "listKeys" in exc.value.operation
    assert transport.sent == []


def test_arm_write_never_reaches_the_transport() -> None:
    transport = FakeArmTransport()
    client = read_only_arm_client(
        NetworkManagementClient, FakeCredential(), SUBSCRIPTION_ID, transport=transport
    )
    with pytest.raises(ReadOnlyViolation):
        client.network_security_groups.begin_delete("rg-1", "nsg-1")
    assert transport.sent == []


def test_arm_allowlisted_read_reaches_the_transport() -> None:
    path = f"{SUB}/providers/Microsoft.Storage/storageAccounts"
    transport = FakeArmTransport({("GET", path): (200, {"value": []})})
    assert list(_storage(transport).storage_accounts.list()) == []
    assert transport.sent == [("GET", path.lower())]


def test_arm_auto_provider_registration_is_blocked() -> None:
    """SDK 기본 정책이 409를 받고 직접 보내는 공급자 등록(POST)도 전송 계층에서 막힌다."""
    path = f"{SUB}/providers/Microsoft.Storage/storageAccounts"
    error = {
        "error": {
            "code": "MissingSubscriptionRegistration",
            "message": "The subscription is not registered to use namespace 'Microsoft.Storage'.",
        }
    }
    transport = FakeArmTransport({("GET", path): (409, error)})
    with pytest.raises(ReadOnlyViolation) as exc:
        list(_storage(transport).storage_accounts.list())
    assert "register" in exc.value.operation
    assert all(method == "GET" for method, _ in transport.sent)


def test_arm_guard_comes_before_caller_policies() -> None:
    seen: list[str] = []

    class Spy:
        def on_request(self, request: object) -> None:
            seen.append("spy")

    from azure.core.pipeline.policies import SansIOHTTPPolicy

    class SpyPolicy(SansIOHTTPPolicy, Spy):  # type: ignore[type-arg, misc]
        pass

    client = read_only_arm_client(
        StorageManagementClient,
        FakeCredential(),
        SUBSCRIPTION_ID,
        transport=FakeArmTransport(),
        per_call_policies=[SpyPolicy()],
    )
    with pytest.raises(ReadOnlyViolation):
        client.storage_accounts.list_keys("rg-1", "acct1")
    assert seen == []


def test_graph_write_via_sdk_is_blocked() -> None:
    transport = FakeGraphTransport()
    client = read_only_graph_client(FakeCredential(), transport=transport)
    with pytest.raises(ReadOnlyViolation) as exc:
        asyncio.run(client.users.post(User(display_name="x")))
    assert exc.value.service == "azure-graph"
    assert transport.sent == []


def test_graph_write_via_raw_http_client_is_blocked() -> None:
    """Kiota 미들웨어를 건너뛰는 HTTP 클라이언트 직접 호출도 막힌다 (ADR-058 확인 결과)."""
    transport = FakeGraphTransport()
    client = read_only_graph_client(FakeCredential(), transport=transport)
    http = client.request_adapter._http_client  # Kiota 어댑터가 쓰는 httpx 클라이언트
    with pytest.raises(ReadOnlyViolation):
        asyncio.run(http.post(f"{GRAPH}/v1.0/users", json={}))
    assert transport.sent == []


def test_graph_allowlisted_read_reaches_the_transport() -> None:
    transport = FakeGraphTransport({"id": "00000000000000000000", "isEnabled": True})
    client = read_only_graph_client(FakeCredential(), transport=transport)
    policy = asyncio.run(client.policies.identity_security_defaults_enforcement_policy.get())
    assert policy is not None and policy.is_enabled is True
    assert transport.sent == [("GET", "/v1.0/policies/identitySecurityDefaultsEnforcementPolicy")]
