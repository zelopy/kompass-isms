"""Azure 읽기 전용 가드 (CLAUDE.md 원칙 2, ADR-004·057·058).

Azure는 이름 규칙으로 읽기 전용을 판정할 수 없다. 스토리지 계정 키를 돌려주는 `listKeys`는
POST이고 이름이 `list`로 시작한다. 그래서 (HTTP 메서드, 호스트, 경로) 허용 목록에 있는 요청만
내보내고, 나머지는 요청이 나가기 전에 공용 `ReadOnlyViolation`으로 막는다.

- ARM(`azure-mgmt-*`): 클라이언트를 `read_only_arm_client()`로만 만든다. 두 곳에서 막는다.
  - 전송 계층 `ArmGuardTransport`: 실제 전송 직전이라 모든 요청이 거친다. SDK 기본 파이프라인의
    리소스 공급자 자동 등록 정책은 409(`MissingSubscriptionRegistration`)를 받으면
    `POST .../providers/<공급자>/register`를 자기 뒤의 정책으로 직접 보낸다. 파이프라인 맨 앞의
    정책만으로는 이 쓰기를 놓침을 가짜 전송 계층으로 확인했다 (ADR-058 "확인 결과").
  - 파이프라인 정책 `ArmGuardPolicy` (`per_call_policies` 맨 앞): 토큰 발급 전에 일찍 막는다.
- Graph(`msgraph-sdk`): httpx 전송 계층에 `GraphGuardTransport`를 둔다. Kiota 미들웨어는 HTTP
  클라이언트를 직접 호출하면 실행되지 않음을 확인했다 (ADR-058 "확인 결과"). 전송 계층은 모든 요청이
  거친다.
- 토큰 발급(`login.microsoftonline.com`)은 자격증명 라이브러리 자체의 요청이라 이 파이프라인을
  거치지 않는다. 점검 대상 리소스를 바꾸지 않는다 (AWS `sts:AssumeRole` 예외와 같은 성격, ADR-058).

허용 목록을 늘리는 변경은 사용자 확인 후 ADR로 기록한다.
"""

import re
from collections.abc import Sequence
from typing import Any
from urllib.parse import urlsplit

import httpx
from azure.core import PipelineClient
from azure.core.pipeline import PipelineRequest
from azure.core.pipeline.policies import BearerTokenCredentialPolicy, RetryPolicy, SansIOHTTPPolicy
from azure.core.pipeline.transport import HttpTransport, RequestsTransport
from kiota_authentication_azure.azure_identity_authentication_provider import (
    AzureIdentityAuthenticationProvider,
)
from msgraph.graph_request_adapter import GraphRequestAdapter
from msgraph.graph_service_client import GraphServiceClient
from msgraph_core import GraphClientFactory

from kompass.core.guard import ReadOnlyViolation as ReadOnlyViolation

ARM_HOST = "management.azure.com"
GRAPH_HOST = "graph.microsoft.com"
ARM_SCOPE = "https://management.azure.com/.default"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"

_GUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_NAME = r"[^/]+"
_SUB = rf"/subscriptions/{_GUID}"
_STORAGE_ACCOUNT = (
    rf"{_SUB}/resourcegroups/{_NAME}/providers/microsoft\.storage/storageaccounts/{_NAME}"
)

# (메서드, 경로 정규식). 경로는 소문자로 바꿔 전체 일치로 비교한다
# (ARM 경로는 대소문자를 구분하지 않음).
# ADR-058 1차 허용 목록. 모두 GET이다
ARM_ALLOWED: tuple[tuple[str, str], ...] = (
    ("GET", _SUB),  # 구독 조회 (세션 확인)
    ("GET", rf"{_SUB}/resourcegroups"),  # 리소스 그룹 목록
    ("GET", rf"{_SUB}/providers/microsoft\.storage/storageaccounts"),  # 스토리지 계정 목록
    ("GET", _STORAGE_ACCOUNT),  # 스토리지 계정 조회
    ("GET", rf"{_STORAGE_ACCOUNT}/blobservices/default"),  # Blob 서비스 속성
    (
        "GET",
        rf"{_SUB}/providers/microsoft\.network/networksecuritygroups",
    ),  # 네트워크 보안 그룹 목록
    ("GET", rf"{_SUB}/providers/microsoft\.insights/diagnosticsettings"),  # 활동 로그 진단 설정
    ("GET", rf"{_SUB}/providers/microsoft\.security/pricings"),  # Defender for Cloud 플랜
)
GRAPH_ALLOWED: tuple[tuple[str, str], ...] = (
    ("GET", r"/v1\.0/policies/identitysecuritydefaultsenforcementpolicy"),  # 보안 기본값
)
_RULES: dict[str, tuple[tuple[str, re.Pattern[str]], ...]] = {
    ARM_HOST: tuple((m, re.compile(p)) for m, p in ARM_ALLOWED),
    GRAPH_HOST: tuple((m, re.compile(p)) for m, p in GRAPH_ALLOWED),
}


def is_allowed(method: str, url: str) -> bool:
    """요청이 허용 목록에 있는가. 호스트·메서드·경로가 모두 맞아야 한다 (쿼리는 보지 않는다)."""
    parts = urlsplit(url)
    if parts.scheme != "https":
        return False
    rules = _RULES.get((parts.hostname or "").lower())
    if rules is None:
        return False
    path = parts.path.rstrip("/").lower()
    return any(method.upper() == m and pattern.fullmatch(path) for m, pattern in rules)


def _check(service: str, method: str, url: str) -> None:
    if not is_allowed(method, url):
        parts = urlsplit(url)
        raise ReadOnlyViolation(service, f"{method.upper()} {parts.hostname}{parts.path}")


class ArmGuardPolicy(SansIOHTTPPolicy[Any, Any]):
    """azure-core 파이프라인에서 요청을 보내기 전에 허용 목록과 대조한다."""

    def on_request(self, request: PipelineRequest[Any]) -> None:
        http = request.http_request
        _check("azure-arm", http.method, http.url)


class ArmGuardTransport(HttpTransport[Any, Any]):
    """ARM 요청을 실제 전송 직전에 허용 목록과 대조한다.

    파이프라인 정책이 자기 뒤로 직접 보낸 요청(자동 공급자 등록 등)도 여기를 거친다.
    """

    def __init__(self, inner: HttpTransport[Any, Any]) -> None:
        self._inner = inner

    def __enter__(self) -> "ArmGuardTransport":
        self._inner.__enter__()
        return self

    def __exit__(self, *args: Any) -> None:
        self._inner.__exit__(*args)

    def open(self) -> None:
        self._inner.open()

    def close(self) -> None:
        self._inner.close()

    def send(self, request: Any, **kwargs: Any) -> Any:
        _check("azure-arm", request.method, request.url)
        return self._inner.send(request, **kwargs)


def read_only_arm_client(
    client_cls: Any,
    credential: Any,
    subscription_id: str,
    *,
    transport: HttpTransport[Any, Any] | None = None,
    **kwargs: Any,
) -> Any:
    """가드가 걸린 ARM 관리 클라이언트. Azure collector는 이 함수로 만든 클라이언트만 쓴다.

    `transport`는 테스트용 (기본은 실제 HTTP 전송). 넘긴 전송도 가드로 감싼다.
    가드 정책은 호출자가 넘긴 정책보다 앞에 둔다.
    """
    extra: Sequence[Any] = kwargs.pop("per_call_policies", ())
    return client_cls(
        credential,
        subscription_id,
        transport=ArmGuardTransport(transport or RequestsTransport()),
        per_call_policies=[ArmGuardPolicy(), *extra],
        **kwargs,
    )


class GraphGuardTransport(httpx.AsyncBaseTransport):
    """Graph 요청을 실제 전송 직전에 허용 목록과 대조한다 (리디렉션된 요청도 여기를 거친다)."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self._inner = inner

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        _check("azure-graph", request.method, str(request.url))
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self._inner.aclose()


def read_only_graph_client(
    credential: Any, *, transport: httpx.AsyncBaseTransport | None = None
) -> GraphServiceClient:
    """가드가 걸린 Graph 클라이언트. `transport`는 테스트용 (기본은 실제 HTTP 전송)."""
    guarded = GraphGuardTransport(transport or httpx.AsyncHTTPTransport())
    http = GraphClientFactory.create_with_default_middleware(
        client=httpx.AsyncClient(transport=guarded)
    )
    auth = AzureIdentityAuthenticationProvider(credential, scopes=[GRAPH_SCOPE])
    return GraphServiceClient(request_adapter=GraphRequestAdapter(auth, client=http))


def read_only_arm_pipeline(
    credential: Any, *, transport: HttpTransport[Any, Any] | None = None
) -> PipelineClient[Any, Any]:
    """관리 SDK에 없는 ARM 조회(구독 조회 등)를 직접 보낼 때 쓰는 가드 파이프라인.

    자동 공급자 등록 같은 SDK 기본 정책은 넣지 않는다. 가드는 정책과 전송 계층 두 곳에 둔다.
    """
    return PipelineClient(
        base_url=f"https://{ARM_HOST}",
        policies=[
            ArmGuardPolicy(),
            RetryPolicy(retry_total=3),
            BearerTokenCredentialPolicy(credential, ARM_SCOPE),
        ],
        transport=ArmGuardTransport(transport or RequestsTransport()),
    )
