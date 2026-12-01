"""매핑 데이터 로드 (ADR-002, ADR-025, ADR-057).

공용 데이터 (`kompass/standards/`):
- `kisa_items.yaml`: KISA 클라우드 항목의 공급자와 무관한 속성 (이름, 중요도, 쪽, ISMS-P 후보)
- `isms_p_controls.yaml`: ISMS-P 통제항목 101개 (별표 7)

공급자 데이터 (`kompass/providers/<공급자>/`, 공급자가 폴더를 넘긴다):
- `coverage.yaml`: KISA 항목별 자동화 분류 (공급자마다 룰 커버리지가 다르다)
- `rules.yaml`: 룰 → KISA 항목, 룰별 ISMS-P 후보, 확인 여부
- `evidence_requests.yaml`: KISA 항목별 담당자 증적 요청 목록 (ADR-037)

다섯 파일의 SHA-256(`digest`)을 보고서에 남겨, 어떤 매핑으로 보고서를 만들었는지 재현할 수
있게 한다.
"""

import hashlib
from dataclasses import dataclass
from importlib.resources import files
from importlib.resources.abc import Traversable
from typing import Any

import yaml

from kompass.core.models import (
    Automation,
    EvidenceCatalogItem,
    EvidenceRequest,
    KisaItem,
    RuleMapping,
)

_CRLF = bytes([13, 10])
_LF = bytes([10])


@dataclass(frozen=True)
class MappingData:
    kisa_items: dict[str, KisaItem]  # 공용 속성 + 공급자의 자동화 분류
    rules: dict[str, RuleMapping]
    isms_p_controls: dict[str, str]  # 항목 번호 → 명칭
    isms_p_areas: dict[str, str]  # "1" → "관리체계 수립 및 운영"
    evidence: dict[str, EvidenceCatalogItem]  # KISA 항목 코드 → 증적 요청 목록
    digest: str  # 매핑 파일 내용의 SHA-256

    def rules_for_item(self, code: str) -> list[str]:
        return [rule_id for rule_id, m in self.rules.items() if code in m.kisa]


def _read(directory: Traversable, name: str) -> tuple[bytes, Any]:
    # git 체크아웃 설정(CRLF 변환)과 관계없이 같은 해시가 나오도록 줄바꿈을 통일한다
    raw = directory.joinpath(name).read_bytes().replace(_CRLF, _LF)
    return raw, yaml.safe_load(raw.decode("utf-8"))


def load_mappings(provider_dir: Traversable) -> MappingData:
    """공용 매핑과 공급자 매핑(`provider_dir`의 파일)을 합친다.

    공급자가 결과를 캐시한다 (`AwsProvider.mappings`). 공급자의 자동화 분류가 KISA 항목과
    하나씩 맞지 않으면 ValueError.
    빠지거나 남으면 항목 결과 집계가 틀린다.
    """
    common = files("kompass.standards")
    kisa_raw, kisa = _read(common, "kisa_items.yaml")
    coverage_raw, coverage = _read(provider_dir, "coverage.yaml")
    rules_raw, rules = _read(provider_dir, "rules.yaml")
    controls_raw, controls = _read(common, "isms_p_controls.yaml")
    evidence_raw, evidence = _read(provider_dir, "evidence_requests.yaml")

    items: dict[str, Any] = kisa["items"]
    automation: dict[str, str] = coverage["items"]
    if set(automation) != set(items):
        missing = sorted(set(items) - set(automation))
        extra = sorted(set(automation) - set(items))
        raise ValueError(f"자동화 분류가 KISA 항목과 맞지 않습니다: 빠짐 {missing}, 남음 {extra}")
    return MappingData(
        kisa_items={
            code: KisaItem(code=code, automation=Automation(automation[code]), **attrs)
            for code, attrs in items.items()
        },
        rules={rule_id: RuleMapping(**attrs) for rule_id, attrs in rules["rules"].items()},
        isms_p_controls={str(k): v for k, v in controls["controls"].items()},
        isms_p_areas={str(k): v for k, v in controls["areas"].items()},
        evidence={code: _evidence(code, attrs) for code, attrs in evidence["items"].items()},
        digest=hashlib.sha256(
            kisa_raw + coverage_raw + rules_raw + controls_raw + evidence_raw
        ).hexdigest(),
    )


def _evidence(code: str, attrs: dict[str, Any]) -> EvidenceCatalogItem:
    return EvidenceCatalogItem(
        verified=attrs["verified"],
        requests=tuple(
            EvidenceRequest(id=f"{code}-{n}", **request)
            for n, request in enumerate(attrs["requests"], start=1)
        ),
    )
