"""클라우드 공급자 인터페이스 (ADR-057).

공급자 패키지가 공용 코드에 넘기는 것은 이 인터페이스뿐이다. 지금 쓰는 것만 두고, 커버리지·
식별자 체계·기준값은 그것을 쓰는 단계에서 더한다.
"""

from collections.abc import Callable, Mapping, Sequence
from typing import Any, Protocol

from pydantic import BaseModel

from kompass.agent.tooling import Toolset
from kompass.core.collect import Collector
from kompass.core.models import ScanTarget
from kompass.core.profile import ProviderProfile
from kompass.core.rules.base import BaseRule
from kompass.standards.data import MappingData


class Provider[S](Protocol):
    """클라우드 공급자 하나. `S`는 그 공급자의 점검 세션 정보다 (AWS는 `ScanContext`)."""

    @property
    def name(self) -> str:
        """공급자 이름 (`aws`, `azure`, `gcp`)."""
        ...

    @property
    def collectors(self) -> Mapping[str, Callable[[], Collector[S]]]:
        """서비스 이름 → collector 생성 함수. 순서가 수집 순서와 `--service` 도움말 순서다."""
        ...

    @property
    def rules(self) -> Sequence[BaseRule[Any]]:
        """룰 목록. 순서가 finding 순서다."""
        ...

    @property
    def settings_model(self) -> type[BaseModel]:
        """`kompass.yaml`의 이 공급자 섹션 모델 (AWS: `aws:` → `AwsSettings`).

        룰이 받는 판정 기준값이다.
        """
        ...

    def profile(self) -> ProviderProfile:
        """공용 코드가 쓰는 공급자 정보 (룰 제목, 식별자 체계)."""
        ...

    def mappings(self) -> MappingData:
        """공용 매핑(KISA 항목·ISMS-P)과 이 공급자의 매핑(자동화 분류·룰 매핑·증적 요청)."""
        ...

    def scan_target(self, scan: S) -> ScanTarget:
        """점검 세션의 대상·범위를 공용 모델로 (`scan.json`에 남는다)."""
        ...

    def toolset(self, scan: S) -> Toolset:
        """점검 세션에 묶인 조사 도구 모음."""
        ...
