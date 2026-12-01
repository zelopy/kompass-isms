"""수집기 공용 부품 (ADR-005, ADR-021, ADR-057).

collector는 공급자 패키지에 있다. 실행 흐름(`pipeline`)은 `Collector` 인터페이스만 본다.

수집 실패는 공급자와 관계없이 세 가지로 나눈다. 어떤 예외가 어디에 속하는지는 공급자의
`ErrorClassifier`가 정하고, 나눈 뒤의 처리는 `FailureLog`가 한곳에서 한다.
- 설정 없음(collector가 지정한 오류 코드): `Absent`. 오류가 아니라 데이터다
- 세션 전체 실패(자격증명 만료·무효, 자격증명 없음): `SessionError`로 실행을 중단한다
- 그 밖의 실패(권한 오류, 연결 실패, 호출 제한 등): `CollectError`로 기록한다.
  룰은 이 기록을 보고 ERROR finding을 낸다 (권한 오류는 PASS가 아니다)

분류기가 모르는 예외(가드 위반, 잘못된 호출 파라미터 등 kompass 코드 버그)는 잡지 않고 다시
올려 실행을 멈춘다. 버그를 ERROR로 숨기지 않기 위해서다 (ADR-023).
"""

from collections.abc import Collection
from dataclasses import dataclass
from enum import StrEnum
from typing import NoReturn, Protocol

from kompass.core.errors import SessionError
from kompass.core.models import CollectError, Snapshot


class Collector[S](Protocol):
    """서비스 하나의 설정을 수집해 스냅샷을 만든다. `S`는 공급자의 점검 세션 정보다."""

    service: str

    def collect(self, scan: S) -> Snapshot: ...


@dataclass(frozen=True)
class Absent:
    """ "설정 없음"을 뜻하는 오류 응답. 예: 비밀번호 정책 `NoSuchEntity`."""

    error_code: str


class FailureKind(StrEnum):
    ABSENT = "absent"  # 설정 없음 (데이터)
    SESSION = "session"  # 세션 전체를 쓸 수 없음 (중단)
    FAILURE = "failure"  # 이 호출만 실패 (ERROR로 기록)


@dataclass(frozen=True)
class ClassifiedError:
    kind: FailureKind
    code: str  # 공급자 오류 코드 ("AccessDenied" 등)
    message: str


class ErrorClassifier(Protocol):
    """공급자 SDK 예외를 세 가지로 나눈다."""

    def classify(self, exc: Exception, absent_codes: Collection[str]) -> ClassifiedError | None:
        """`absent_codes`는 호출한 collector가 "설정 없음"으로 지정한 오류 코드다.

        None이면 분류할 수 없는 예외(kompass 코드 버그 등)이므로 호출한 쪽이 다시 올린다.
        """
        ...


class FailureLog:
    """collector 실행 한 번 동안의 수집 실패 기록."""

    def __init__(self, classifier: ErrorClassifier) -> None:
        self._classifier = classifier
        self._errors: list[CollectError] = []

    @property
    def errors(self) -> list[CollectError]:
        return list(self._errors)

    def handle(
        self,
        exc: Exception,
        *,
        operation: str,
        region: str | None,
        resource: str | None = None,
        absent_codes: Collection[str] = frozenset(),
    ) -> Absent | None:
        """호출 하나의 예외를 처리한다. 설정 없음이면 `Absent`, 기록했으면 None.

        세션 전체 실패면 `SessionError`, 분류할 수 없는 예외면 그 예외를 그대로 올린다.
        """
        classified = self._classifier.classify(exc, absent_codes)
        if classified is None:
            raise exc
        if classified.kind is FailureKind.ABSENT:
            return Absent(classified.code)
        if classified.kind is FailureKind.SESSION:
            _abort(operation, classified.code, exc)
        self.record(
            operation=operation,
            region=region,
            resource=resource,
            error_code=classified.code,
            message=classified.message,
        )
        return None

    def record(
        self,
        *,
        operation: str,
        region: str | None,
        error_code: str,
        message: str,
        resource: str | None = None,
    ) -> None:
        """수집 실패를 기록한다. API 예외가 아닌 실패(보고서 생성 대기 초과 등)도 여기에 쓴다."""
        self._errors.append(
            CollectError(
                operation=operation,
                region=region,
                error_code=error_code,
                message=message,
                resource=resource,
            )
        )


def _abort(operation: str, code: str, exc: Exception) -> NoReturn:
    raise SessionError(
        f"점검 중 자격증명을 쓸 수 없게 되었습니다 ({code}, {operation}). "
        "자격증명을 갱신한 뒤 다시 실행해 주십시오"
    ) from exc
