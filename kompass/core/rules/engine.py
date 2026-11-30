"""룰 실행기. 공급자를 모른다 (ADR-057).

실행할 룰 목록은 호출하는 쪽이 넘긴다. 점검한 공급자의 룰만 넘겨야 `skipped`가 그 공급자 안에서
스냅샷이 없는 룰만 뜻한다 (ADR-026).
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from kompass.config import Settings
from kompass.core.models import Finding, Snapshot
from kompass.core.rules.base import BaseRule


@dataclass(frozen=True)
class Evaluation:
    findings: tuple[Finding, ...]
    # 스냅샷이 없어서 실행하지 않은 룰. PASS가 아니며, 해당 항목은 "점검하지 않음"이다
    skipped: tuple[str, ...]


def evaluate(
    snapshots: Mapping[str, Snapshot],
    settings: Settings,
    rules: Sequence[BaseRule],
) -> Evaluation:
    """룰을 실행한다. 룰 코드의 예외는 잡지 않는다 (버그를 ERROR로 숨기지 않는다)."""
    _require_unique_ids(rules)
    findings: list[Finding] = []
    skipped: list[str] = []
    for rule in rules:
        snapshot = snapshots.get(rule.service)
        if snapshot is None:
            skipped.append(rule.id)
            continue
        produced = rule.evaluate(snapshot, settings)
        if not produced:
            raise RuntimeError(f"{rule.id}가 finding을 내지 않았다. 룰은 항상 하나 이상 내야 한다")
        foreign = {f.rule_id for f in produced} - {rule.id}
        if foreign:
            raise RuntimeError(f"{rule.id}가 다른 룰 ID의 finding을 냈다: {sorted(foreign)}")
        findings.extend(produced)
    _require_unique_keys(findings)
    return Evaluation(findings=tuple(findings), skipped=tuple(skipped))


def _require_unique_ids(rules: Sequence[BaseRule]) -> None:
    seen: set[str] = set()
    for rule in rules:
        if rule.id in seen:
            raise ValueError(f"룰 ID가 중복된다: {rule.id}")
        seen.add(rule.id)


def _require_unique_keys(findings: Sequence[Finding]) -> None:
    """finding 식별자(`Finding.key`)는 점검 안에서 유일해야 한다. 해설을 붙일 때 기준이 된다."""
    seen: set[str] = set()
    for finding in findings:
        if finding.key in seen:
            raise RuntimeError(f"finding 식별자가 중복된다: {finding.key}")
        seen.add(finding.key)
