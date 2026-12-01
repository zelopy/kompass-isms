"""수집 실패 처리 (공급자 공통, ADR-005·021·023·057). 가짜 분류기만 쓴다."""

from collections.abc import Collection

import pytest

from kompass.core.collect import Absent, ClassifiedError, FailureKind, FailureLog
from kompass.core.errors import SessionError


class _Boom(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(f"boom {code}")
        self.code = code


class _Classifier:
    def classify(self, exc: Exception, absent_codes: Collection[str]) -> ClassifiedError | None:
        if not isinstance(exc, _Boom):
            return None
        if exc.code in absent_codes:
            return ClassifiedError(FailureKind.ABSENT, exc.code, str(exc))
        if exc.code == "Expired":
            return ClassifiedError(FailureKind.SESSION, exc.code, str(exc))
        return ClassifiedError(FailureKind.FAILURE, exc.code, str(exc))


def _log() -> FailureLog:
    return FailureLog(_Classifier())


def test_absent_is_data_not_an_error() -> None:
    log = _log()
    result = log.handle(
        _Boom("NoSuchThing"), operation="svc:Get", region="r", absent_codes={"NoSuchThing"}
    )
    assert result == Absent("NoSuchThing")
    assert log.errors == []


def test_failure_is_recorded_for_error_findings() -> None:
    # 권한 오류는 PASS가 아니라 기록되어 ERROR finding이 된다 (원칙 3)
    log = _log()
    assert log.handle(_Boom("AccessDenied"), operation="svc:Get", region="r", resource="x") is None
    [error] = log.errors
    assert (error.operation, error.region, error.resource, error.error_code) == (
        "svc:Get",
        "r",
        "x",
        "AccessDenied",
    )


def test_session_wide_failure_stops_the_scan() -> None:
    with pytest.raises(SessionError, match=r"\(Expired, svc:Get\)"):
        _log().handle(_Boom("Expired"), operation="svc:Get", region=None)


def test_unclassified_exception_is_reraised_not_hidden() -> None:
    # 가드 위반·코드 버그를 ERROR로 숨기지 않는다 (ADR-023)
    log = _log()
    with pytest.raises(KeyError):
        log.handle(KeyError("bug"), operation="svc:Get", region=None)
    assert log.errors == []
