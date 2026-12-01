"""AWS collector 공용 부품.

`CallRecorder`는 AWS 호출을 감싼다. 정상 응답은 `ResponseMetadata`를 뺀 dict로 돌려주고, 실패는
공용 `FailureLog`가 처리한다 (`kompass.core.collect`). AWS 예외를 어느 쪽으로 나눌지는
`AwsErrorClassifier`가 정한다.
- 설정 없음(collector가 지정한 오류 코드, 예: `NoSuchBucketPolicy`): `Absent`
- 세션 전체 실패: `ExpiredToken`·`InvalidClientTokenId` 등 `SESSION_WIDE_ERROR_CODES`, 자격증명 없음
- 그 밖의 `ClientError`·`BotoCoreError`: `CollectError`로 기록 (ERROR finding)
- kompass 코드 버그는 분류하지 않아 그대로 올라간다
  - `ReadOnlyViolation`: 가드 위반 (botocore 예외가 아니다)
  - `ParamValidationError`: 잘못된 호출 파라미터 (`BotoCoreError`의 하위 클래스라 먼저 거른다)
  - `OperationNotPageableError`, 응답 형식에 없는 `result_key`: 잘못된 paginate 사용

`absent_codes` 주의: 같은 오류 코드가 다른 상황에서도 나올 수 있다. 예를 들어
`iam:GetLoginProfile`의 `NoSuchEntity`는 "콘솔 비밀번호 없음"과 "사용자 자체가 없음"
(목록 조회 직후 삭제) 모두에서 나온다. collector는 호출마다 이 코드가 정말 "설정 없음"만
뜻하는지 확인하고 지정한다.
"""

from collections.abc import Collection
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError, ParamValidationError

from kompass.core.collect import Absent as Absent
from kompass.core.collect import ClassifiedError, FailureKind, FailureLog
from kompass.core.models import CollectError

_GLOBAL_REGION = "aws-global"
_RESPONSE_METADATA = "ResponseMetadata"

# 리소스가 아니라 세션 전체가 쓸 수 없게 된 상태를 뜻하는 오류 코드
SESSION_WIDE_ERROR_CODES = frozenset(
    {
        "ExpiredToken",
        "ExpiredTokenException",
        "InvalidClientTokenId",
        "UnrecognizedClientException",
        "SignatureDoesNotMatch",
    }
)


class AwsErrorClassifier:
    """botocore 예외를 설정 없음·세션 전체 실패·호출 실패로 나눈다 (`ErrorClassifier`)."""

    def classify(self, exc: Exception, absent_codes: Collection[str]) -> ClassifiedError | None:
        if isinstance(exc, ClientError):
            code = _error_code(exc)
            if code in absent_codes:
                return ClassifiedError(FailureKind.ABSENT, code, str(exc))
            if code in SESSION_WIDE_ERROR_CODES:
                return ClassifiedError(FailureKind.SESSION, code, str(exc))
            return ClassifiedError(FailureKind.FAILURE, code, str(exc))
        if isinstance(exc, ParamValidationError):
            return None  # 코드 버그
        if isinstance(exc, NoCredentialsError):
            return ClassifiedError(FailureKind.SESSION, type(exc).__name__, str(exc))
        if isinstance(exc, BotoCoreError):
            return ClassifiedError(FailureKind.FAILURE, type(exc).__name__, str(exc))
        return None


class CallRecorder:
    """collector 실행 한 번 동안의 AWS 호출과 수집 실패를 기록한다."""

    def __init__(self) -> None:
        self._log = FailureLog(AwsErrorClassifier())

    @property
    def errors(self) -> list[CollectError]:
        return self._log.errors

    def call(
        self,
        client: Any,
        method: str,
        *,
        resource: str | None = None,
        absent_codes: Collection[str] = frozenset(),
        **params: Any,
    ) -> dict[str, Any] | Absent | None:
        """API를 한 번 호출한다. 실패하면 기록하고 None을 돌려준다."""
        try:
            response: dict[str, Any] = getattr(client, method)(**params)
        except Exception as exc:  # 분류는 FailureLog가 한다. 모르는 예외는 다시 올라간다
            return self._log.handle(
                exc,
                operation=_operation_name(client, method),
                region=_region(client),
                resource=resource,
                absent_codes=absent_codes,
            )
        return {k: v for k, v in response.items() if k != _RESPONSE_METADATA}

    def paginate(
        self,
        client: Any,
        method: str,
        result_key: str,
        *,
        resource: str | None = None,
        **params: Any,
    ) -> list[Any] | None:
        """모든 페이지의 `result_key` 항목을 모은다.

        중간 페이지에서 실패하면 이미 받은 페이지도 버리고 None을 돌려준다. 목록 일부만 보고
        "해당 리소스 없음"으로 판정하는 일을 막기 위해서다.
        """
        result = self.paginate_keys(client, method, (result_key,), resource=resource, **params)
        return None if result is None else result[result_key]

    def paginate_keys(
        self,
        client: Any,
        method: str,
        result_keys: tuple[str, ...],
        *,
        resource: str | None = None,
        **params: Any,
    ) -> dict[str, list[Any]] | None:
        """여러 결과 키를 함께 페이지 조회한다 (예: `GetAccountAuthorizationDetails`).

        한 키라도 중간에 실패하면 모든 키의 데이터를 버리고 None을 돌려준다.
        """
        # 호출 전에 사용법을 검증한다. 페이지 조회가 안 되는 API면 여기서 예외가 나고,
        # result_key 오타는 빈 목록("리소스 없음")으로 둔갑하므로 응답 형식과 대조한다
        paginator = client.get_paginator(method)
        for key in result_keys:
            _require_output_member(client, method, key)

        items: dict[str, list[Any]] = {key: [] for key in result_keys}
        try:
            for page in paginator.paginate(**params):
                for key in result_keys:
                    items[key].extend(page.get(key, []))
        except Exception as exc:  # 설정 없음 코드를 지정하지 않으므로 Absent는 나오지 않는다
            self._log.handle(
                exc,
                operation=_operation_name(client, method),
                region=_region(client),
                resource=resource,
            )
            return None
        return items

    def record_failure(
        self, client: Any, method: str, error_code: str, message: str, resource: str | None = None
    ) -> None:
        """API 예외가 아닌 수집 실패를 기록한다 (예: 보고서 생성 대기 시간 초과)."""
        self._log.record(
            operation=_operation_name(client, method),
            region=_region(client),
            error_code=error_code,
            message=message,
            resource=resource,
        )


def _region(client: Any) -> str | None:
    region: str = client.meta.region_name
    return None if region == _GLOBAL_REGION else region


def _operation_name(client: Any, method: str) -> str:
    meta = client.meta
    return f"{meta.service_model.service_name}:{meta.method_to_api_mapping[method]}"


def _require_output_member(client: Any, method: str, result_key: str) -> None:
    meta = client.meta
    operation = meta.service_model.operation_model(meta.method_to_api_mapping[method])
    members = operation.output_shape.members if operation.output_shape else {}
    if result_key not in members:
        raise ValueError(
            f"{_operation_name(client, method)} 응답에 {result_key!r} 필드가 없습니다. "
            f"가능한 필드: {', '.join(sorted(members))}"
        )


def _error_code(exc: ClientError) -> str:
    code: str = exc.response.get("Error", {}).get("Code", "Unknown")
    return code
