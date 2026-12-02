"""Azure 테스트용 가짜 자격증명·전송 계층. 실제 Azure로 요청을 보내지 않는다."""

import base64
import json
from typing import Any
from urllib.parse import urlsplit

import httpx
from azure.core.credentials import AccessToken, AccessTokenInfo
from azure.core.exceptions import ClientAuthenticationError
from azure.core.pipeline.transport import HttpTransport
from azure.core.rest._http_response_impl import HttpResponseImpl

SUBSCRIPTION_ID = "11111111-2222-3333-4444-555555555555"
TENANT_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
OTHER_TENANT_ID = "ffffffff-0000-0000-0000-000000000000"
EXPIRES = 9999999999


def fake_jwt(claims: dict[str, Any]) -> str:
    """서명 없는 JWT 모양 토큰 (본문만 의미 있음)."""

    def part(data: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")

    return f"{part({'alg': 'none'})}.{part(claims)}.sig"


class FakeCredential:
    """azure-core TokenCredential 흉내. `error`를 주면 토큰 요청이 실패한다."""

    def __init__(self, claims: dict[str, Any] | None = None, error: str | None = None) -> None:
        self.claims = (
            claims if claims is not None else {"tid": TENANT_ID, "upn": "auditor@example.com"}
        )
        self.error = error

    def _token(self) -> str:
        if self.error is not None:
            raise ClientAuthenticationError(message=self.error)
        return fake_jwt(self.claims)

    def get_token(self, *scopes: str, **kwargs: Any) -> AccessToken:
        return AccessToken(self._token(), EXPIRES)

    def get_token_info(self, *scopes: str, **kwargs: Any) -> AccessTokenInfo:
        return AccessTokenInfo(self._token(), EXPIRES)


class _Response(HttpResponseImpl):
    def __init__(self, request: Any, status: int, body: Any) -> None:
        super().__init__(
            request=request,
            internal_response=None,
            status_code=status,
            reason="fake",
            content_type="application/json",
            headers={"content-type": "application/json"},
            stream_download_generator=None,
        )
        self._content = json.dumps(body).encode()
        self._is_closed = True

    def body(self) -> bytes:
        return self._content


class FakeArmTransport(HttpTransport[Any, Any]):
    """경로(소문자)별로 정해 둔 응답을 돌려주고 받은 요청을 기록한다. 없는 경로는 404."""

    def __init__(self, routes: dict[tuple[str, str], tuple[int, Any]] | None = None) -> None:
        self.routes = {(m, p.lower()): r for (m, p), r in (routes or {}).items()}
        self.sent: list[tuple[str, str]] = []

    def __enter__(self) -> "FakeArmTransport":
        return self

    def __exit__(self, *args: Any) -> None:
        pass

    def open(self) -> None:
        pass

    def close(self) -> None:
        pass

    def send(self, request: Any, **kwargs: Any) -> Any:
        path = urlsplit(request.url).path.lower()
        self.sent.append((request.method, path))
        status, body = self.routes.get(
            (request.method, path), (404, {"error": {"code": "NotFound"}})
        )
        return _Response(request, status, body)


class FakeGraphTransport(httpx.AsyncBaseTransport):
    """모든 요청에 200과 `body`를 돌려주고 받은 요청을 기록한다."""

    def __init__(self, body: Any = None) -> None:
        self.body = body if body is not None else {}
        self.sent: list[tuple[str, str]] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.sent.append((request.method, request.url.path))
        return httpx.Response(200, json=self.body)


def subscription_body(
    subscription_id: str = SUBSCRIPTION_ID, tenant_id: str = TENANT_ID
) -> dict[str, Any]:
    return {
        "id": f"/subscriptions/{subscription_id}",
        "subscriptionId": subscription_id,
        "tenantId": tenant_id,
        "displayName": "kompass-lab",
        "state": "Enabled",
    }
