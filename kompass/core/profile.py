"""공용 코드가 쓰는 공급자 정보 (ADR-057).

공용 코드(해설·종합 평가·추가 조사·MCP 서버·증적 검토·리포터)는 공급자 패키지를 import하지
않는다. 공급자 정보가 필요하면 공급자를 고르는 곳(`cli`, `pipeline`)이 판정 결과의 공급자로
이 묶음을 만들어 넘긴다. 기본값을 두지 않는다: 빠뜨리면 룰 제목이 조용히 사라지거나 식별자가
가려지지 않은 채 LLM으로 갈 수 있다.
"""

from collections.abc import Mapping
from dataclasses import dataclass

from kompass.core.masking import IdentifierScheme


@dataclass(frozen=True)
class ProviderProfile:
    name: str  # 공급자 이름 ("aws")
    rule_titles: Mapping[str, str]  # 룰 ID → 제목 (순서가 룰 순서)
    identifiers: IdentifierScheme  # 마스킹이 공급자 식별자를 알아보는 규칙
