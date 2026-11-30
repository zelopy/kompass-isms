"""AWS 룰 목록 테스트: 문서(RULES.md)와 대조."""

import re
from pathlib import Path

from kompass.providers.aws.rules.registry import RULES

RULES_DOC = Path(__file__).parents[4] / "docs" / "RULES.md"


# --- 등록된 룰 ---


def test_registered_rule_ids_are_unique() -> None:
    ids = [rule.id for rule in RULES]
    assert len(ids) == len(set(ids))


def test_registered_rules_are_documented() -> None:
    # 룰 ID는 docs/RULES.md와 일치해야 한다 (CLAUDE.md 코드 규칙)
    documented = set(
        re.findall(r"^### ([A-Z][A-Z0-9]*-\d{3}) ", RULES_DOC.read_text("utf-8"), re.M)
    )
    assert {rule.id for rule in RULES} <= documented


def test_registered_rule_titles_match_docs() -> None:
    text = RULES_DOC.read_text(encoding="utf-8")
    for rule in RULES:
        assert f"### {rule.id} {rule.title}\n" in text
