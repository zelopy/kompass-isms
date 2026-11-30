"""수집기 공용 인터페이스 (ADR-057).

collector는 공급자 패키지에 있다. 실행 흐름(`pipeline`)은 이 인터페이스만 본다.
"""

from typing import Protocol

from kompass.core.models import Snapshot


class Collector[S](Protocol):
    """서비스 하나의 설정을 수집해 스냅샷을 만든다. `S`는 공급자의 점검 세션 정보다."""

    service: str

    def collect(self, scan: S) -> Snapshot: ...
