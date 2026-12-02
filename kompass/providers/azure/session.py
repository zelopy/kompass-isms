"""Azure 점검 세션 생성 (ADR-021·058).

`open_scan()`이 자격증명을 고르고 점검 대상 구독과 테넌트를 확정한다. 모든 Azure collector는 같은
`AzureScanContext`를 받고, 클라이언트는 그 컨텍스트의 `arm_client()`·`graph_client()`로만 만든다.
두 메서드는 읽기 전용 가드가 걸린 클라이언트만 돌려준다.

- 자격증명은 명시적으로 고른다 (ADR-058). `cli`(기본값): `az login` 세션. `service-principal`:
  환경 변수(`AZURE_TENANT_ID`·`AZURE_CLIENT_ID`·`AZURE_CLIENT_SECRET` 또는 인증서)의 서비스 주체.
  여러 자격증명을 차례로 시도하는 `DefaultAzureCredential`은 어느 주체로 점검했는지 흐려지므로
  쓰지 않는다.
- 구독은 ARM 구독 조회(GET)로 확인한다. 이 요청도 가드를 거친다.
- 토큰의 테넌트와 구독의 테넌트가 다르면 중단한다. 그대로 진행하면 Entra ID 점검(Graph)이 구독과
  다른 테넌트를 보게 된다.
- 세션 단계의 실패는 finding이 아니라 `SessionError`로 실행을 중단한다 (AWS와 같다, ADR-021).
"""

import base64
import binascii
import json
import re
from dataclasses import dataclass
from typing import Any, Literal

from azure.core.exceptions import AzureError, ClientAuthenticationError, ServiceRequestError
from azure.core.rest import HttpRequest
from azure.identity import AzureCliCredential, EnvironmentCredential

from kompass.core.errors import SessionError as SessionError
from kompass.providers.azure.guard import (
    ARM_HOST,
    ARM_SCOPE,
    read_only_arm_client,
    read_only_arm_pipeline,
    read_only_graph_client,
)

AuthMethod = Literal["cli", "service-principal"]
AUTH_METHODS: tuple[AuthMethod, ...] = ("cli", "service-principal")
SUBSCRIPTION_API_VERSION = "2022-12-01"

_GUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


@dataclass(frozen=True)
class AzureScanContext:
    """한 번의 점검 실행이 공유하는 자격증명과 대상 정보."""

    credential: Any  # azure-identity 자격증명 (TokenCredential)
    subscription_id: str  # 소문자 GUID
    tenant_id: str  # 구독이 속한 테넌트 (소문자 GUID)
    subscription_name: str
    subscription_state: str  # Enabled, Warned, PastDue, Disabled, Deleted
    principal: str  # 점검 수행 주체 (UPN, 앱 ID 또는 개체 ID, 보고서 증적)
    # 테스트용 전송 계층. None이면 실제 HTTP 전송. 어느 쪽이든 가드가 감싼다
    arm_transport: Any = None
    graph_transport: Any = None

    def arm_client(self, client_cls: Any, **kwargs: Any) -> Any:
        """가드가 걸린 ARM 관리 클라이언트 (예: `ctx.arm_client(StorageManagementClient)`)."""
        return read_only_arm_client(
            client_cls,
            self.credential,
            self.subscription_id,
            transport=self.arm_transport,
            **kwargs,
        )

    def graph_client(self) -> Any:
        """가드가 걸린 Microsoft Graph 클라이언트."""
        return read_only_graph_client(self.credential, transport=self.graph_transport)


def normalize_guid(value: str, label: str) -> str:
    """GUID 형식을 확인하고 소문자로 돌려준다. 형식이 틀리면 점검 전에 중단한다."""
    guid = value.strip().lower()
    if not _GUID.fullmatch(guid):
        raise SessionError(f"{label} 형식이 올바르지 않습니다 (GUID여야 함): {value}")
    return guid


def make_credential(auth: str, tenant_id: str | None = None) -> Any:
    """인증 방식에 맞는 자격증명을 만든다. 토큰은 아직 받지 않는다."""
    if auth == "cli":
        return AzureCliCredential(tenant_id=tenant_id or "")
    if auth == "service-principal":
        return EnvironmentCredential()
    raise SessionError(f"알 수 없는 인증 방식입니다: {auth} (가능한 값: {', '.join(AUTH_METHODS)})")


def token_claims(token: str) -> dict[str, Any]:
    """액세스 토큰(JWT)의 본문을 읽는다. 서명은 검증하지 않는다 (표시·대조용).

    형식이 다르면 빈 dict. 토큰 형식은 발급자가 바꿀 수 있으므로 읽지 못해도 중단하지 않고,
    테넌트는 구독 조회 결과로 확정한다.
    """
    parts = token.split(".")
    if len(parts) != 3:
        return {}
    payload = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        claims = json.loads(base64.urlsafe_b64decode(payload))
    except (binascii.Error, ValueError):
        return {}
    return claims if isinstance(claims, dict) else {}


def _principal(claims: dict[str, Any]) -> str:
    for key in ("upn", "unique_name", "appid", "azp", "oid"):
        value = claims.get(key)
        if isinstance(value, str) and value:
            return value
    return "unknown"


def _auth_hint(auth: str) -> str:
    if auth == "cli":
        return "az login으로 로그인했는지 확인해 주십시오"
    return "AZURE_TENANT_ID·AZURE_CLIENT_ID·AZURE_CLIENT_SECRET 환경 변수를 확인해 주십시오"


def _get_subscription(credential: Any, subscription_id: str, transport: Any) -> dict[str, Any]:
    pipeline = read_only_arm_pipeline(credential, transport=transport)
    request = HttpRequest(
        "GET",
        f"https://{ARM_HOST}/subscriptions/{subscription_id}",
        params={"api-version": SUBSCRIPTION_API_VERSION},
    )
    try:
        response = pipeline.send_request(request)
    except ServiceRequestError as exc:
        raise SessionError(f"Azure Resource Manager에 연결할 수 없습니다: {exc}") from exc
    except AzureError as exc:
        raise SessionError(f"구독 조회 실패: {exc}") from exc
    status = response.status_code
    if status in (401, 403):
        raise SessionError(
            f"구독 조회 권한이 없습니다: {subscription_id} "
            f"(Reader 역할이 필요합니다, HTTP {status})"
        )
    if status == 404:
        raise SessionError(
            f"구독을 찾을 수 없거나 이 자격증명으로 접근할 수 없습니다: {subscription_id}"
        )
    if status != 200:
        raise SessionError(f"구독 조회 실패: {subscription_id} (HTTP {status})")
    body = response.json()
    if not isinstance(body, dict):
        raise SessionError("구독 조회 응답의 형식이 올바르지 않습니다")
    return body


def open_scan(
    subscription_id: str,
    *,
    tenant_id: str | None = None,
    auth: str = "cli",
    credential: Any = None,
    arm_transport: Any = None,
    graph_transport: Any = None,
) -> AzureScanContext:
    """자격증명을 확인하고 점검 대상 구독과 테넌트를 확정한다.

    `tenant_id`를 주면 그 테넌트로 토큰을 받고, 구독의 테넌트가 다르면 중단한다.
    `credential`·`arm_transport`·`graph_transport`는 테스트용이다.
    """
    subscription_id = normalize_guid(subscription_id, "구독 ID")
    expected_tenant = normalize_guid(tenant_id, "테넌트 ID") if tenant_id else None
    if credential is None:
        credential = make_credential(auth, expected_tenant)

    try:
        token = credential.get_token(ARM_SCOPE)
    except ClientAuthenticationError as exc:
        raise SessionError(
            f"Azure 자격증명을 확인할 수 없습니다 (인증: {auth}). {_auth_hint(auth)}: {exc.message}"
        ) from exc
    claims = token_claims(token.token)

    body = _get_subscription(credential, subscription_id, arm_transport)
    actual_id = str(body.get("subscriptionId", "")).lower()
    if actual_id != subscription_id:
        raise SessionError(
            f"점검 대상 구독이 예상과 다릅니다: 예상 {subscription_id}, 실제 {actual_id or '없음'}"
        )
    tenant = str(body.get("tenantId") or claims.get("tid") or "").lower()
    if not tenant:
        raise SessionError(f"구독의 테넌트를 확인할 수 없습니다: {subscription_id}")
    if expected_tenant is not None and tenant != expected_tenant:
        raise SessionError(
            f"점검 대상 테넌트가 예상과 다릅니다: 예상 {expected_tenant}, 실제 {tenant}"
        )
    token_tenant = str(claims.get("tid", "")).lower()
    if token_tenant and token_tenant != tenant:
        raise SessionError(
            f"자격증명의 테넌트({token_tenant})와 구독의 테넌트({tenant})가 다릅니다. "
            "--tenant-id로 구독의 테넌트를 지정해 주십시오"
        )

    return AzureScanContext(
        credential=credential,
        subscription_id=subscription_id,
        tenant_id=tenant,
        subscription_name=str(body.get("displayName", "")),
        subscription_state=str(body.get("state", "")),
        principal=_principal(claims),
        arm_transport=arm_transport,
        graph_transport=graph_transport,
    )
