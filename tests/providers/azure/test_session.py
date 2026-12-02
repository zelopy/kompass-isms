"""Azure 점검 세션 (ADR-021·058). 가짜 자격증명·전송 계층만 쓴다."""

from typing import Any

import pytest

pytest.importorskip("azure.identity", reason="Azure 선택 설치가 필요함 (uv sync --extra azure)")

from azure.identity import AzureCliCredential, EnvironmentCredential
from azure.mgmt.storage import StorageManagementClient

from kompass.core.errors import SessionError
from kompass.core.guard import ReadOnlyViolation
from kompass.providers.azure.session import (
    make_credential,
    open_scan,
    token_claims,
)
from tests.providers.azure.fakes import (
    OTHER_TENANT_ID,
    SUBSCRIPTION_ID,
    TENANT_ID,
    FakeArmTransport,
    FakeCredential,
    fake_jwt,
    subscription_body,
)

SUB_PATH = f"/subscriptions/{SUBSCRIPTION_ID}"


def _transport(status: int = 200, body: Any = None) -> FakeArmTransport:
    return FakeArmTransport(
        {("GET", SUB_PATH): (status, subscription_body() if body is None else body)}
    )


def test_open_scan_confirms_subscription_and_tenant() -> None:
    transport = _transport()
    ctx = open_scan(SUBSCRIPTION_ID.upper(), credential=FakeCredential(), arm_transport=transport)
    assert ctx.subscription_id == SUBSCRIPTION_ID
    assert ctx.tenant_id == TENANT_ID
    assert ctx.subscription_name == "kompass-lab"
    assert ctx.subscription_state == "Enabled"
    assert ctx.principal == "auditor@example.com"
    assert transport.sent == [("GET", SUB_PATH)]  # 구독 조회 한 번, GET만


def test_service_principal_is_identified_by_app_id() -> None:
    credential = FakeCredential({"tid": TENANT_ID, "appid": "app-123", "oid": "obj-1"})
    ctx = open_scan(SUBSCRIPTION_ID, credential=credential, arm_transport=_transport())
    assert ctx.principal == "app-123"


def test_opaque_token_falls_back_to_subscription_tenant() -> None:
    class Opaque(FakeCredential):
        def _token(self) -> str:
            return "opaque-token"

    ctx = open_scan(SUBSCRIPTION_ID, credential=Opaque(), arm_transport=_transport())
    assert ctx.tenant_id == TENANT_ID
    assert ctx.principal == "unknown"


def test_context_clients_are_guarded() -> None:
    transport = _transport()
    ctx = open_scan(SUBSCRIPTION_ID, credential=FakeCredential(), arm_transport=transport)
    with pytest.raises(ReadOnlyViolation):
        ctx.arm_client(StorageManagementClient).storage_accounts.list_keys("rg", "acct")
    assert transport.sent == [("GET", SUB_PATH)]


@pytest.mark.parametrize("value", ["", "1234", "not-a-guid", f"{SUBSCRIPTION_ID}/x"])
def test_invalid_subscription_id_stops_before_any_call(value: str) -> None:
    transport = _transport()
    with pytest.raises(SessionError, match="구독 ID 형식"):
        open_scan(value, credential=FakeCredential(), arm_transport=transport)
    assert transport.sent == []


def test_invalid_tenant_id_is_rejected() -> None:
    with pytest.raises(SessionError, match="테넌트 ID 형식"):
        open_scan(SUBSCRIPTION_ID, tenant_id="contoso", credential=FakeCredential())


def test_credential_failure_is_a_session_error() -> None:
    transport = _transport()
    with pytest.raises(SessionError, match="az login"):
        open_scan(
            SUBSCRIPTION_ID,
            credential=FakeCredential(error="Please run 'az login'"),
            arm_transport=transport,
        )
    assert transport.sent == []


@pytest.mark.parametrize(
    ("status", "message"),
    [
        (403, "권한이 없습니다"),
        (401, "권한이 없습니다"),
        (404, "찾을 수 없거나"),
        (400, "HTTP 400"),
    ],
)
def test_subscription_lookup_failure_is_a_session_error(status: int, message: str) -> None:
    with pytest.raises(SessionError, match=message):
        open_scan(
            SUBSCRIPTION_ID,
            credential=FakeCredential(),
            arm_transport=_transport(status, {"error": {"code": "x"}}),
        )


def test_unexpected_subscription_in_response_is_rejected() -> None:
    body = subscription_body(subscription_id="99999999-2222-3333-4444-555555555555")
    with pytest.raises(SessionError, match="구독이 예상과 다릅니다"):
        open_scan(SUBSCRIPTION_ID, credential=FakeCredential(), arm_transport=_transport(body=body))


def test_expected_tenant_mismatch_is_rejected() -> None:
    with pytest.raises(SessionError, match="테넌트가 예상과 다릅니다"):
        open_scan(
            SUBSCRIPTION_ID,
            tenant_id=OTHER_TENANT_ID,
            credential=FakeCredential({"tid": OTHER_TENANT_ID}),
            arm_transport=_transport(),
        )


def test_token_tenant_must_match_subscription_tenant() -> None:
    """토큰이 다른 테넌트 것이면 Entra ID 점검이 엉뚱한 테넌트를 보게 되므로 중단한다."""
    with pytest.raises(SessionError, match="--tenant-id"):
        open_scan(
            SUBSCRIPTION_ID,
            credential=FakeCredential({"tid": OTHER_TENANT_ID}),
            arm_transport=_transport(),
        )


def test_make_credential_selects_explicit_methods() -> None:
    assert isinstance(make_credential("cli"), AzureCliCredential)
    assert isinstance(make_credential("cli", TENANT_ID), AzureCliCredential)
    assert isinstance(make_credential("service-principal"), EnvironmentCredential)
    with pytest.raises(SessionError, match="알 수 없는 인증 방식"):
        make_credential("default")


@pytest.mark.parametrize("token", ["", "a.b", "a.!!!.c", f"x.{'e30'}.y"])
def test_token_claims_tolerates_unexpected_tokens(token: str) -> None:
    assert token_claims(token) == {}


def test_token_claims_reads_payload() -> None:
    assert token_claims(fake_jwt({"tid": TENANT_ID})) == {"tid": TENANT_ID}
