"""점검 실행 흐름: 수집(collect) → 저장 → 판정(evaluate) → 결과 파일.

CLI는 이 모듈을 호출하기만 한다. 공급자는 호출하는 쪽이 넘긴다 (ADR-057). 판정은 룰만 하며
(원칙 1), 결과 파일에는 어떤 스냅샷을 어떤 기준값과 버전으로 판정했는지 함께 남긴다.
"""

import os
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ValidationError

from kompass.config import Settings
from kompass.core.models import (
    AuditReport,
    EvaluationReport,
    EvidenceReviewReport,
    ExplanationReport,
    InvestigationReport,
    ScanManifest,
    Snapshot,
    Status,
)
from kompass.core.profile import ProviderProfile
from kompass.core.rules.engine import evaluate
from kompass.core.snapshots import SNAPSHOTS_DIR, SnapshotStore, Target, load_scan
from kompass.providers.base import Provider
from kompass.providers.registry import provider_for
from kompass.reporters.html_reporter import render_html
from kompass.reporters.json_reporter import render_json
from kompass.reporters.markdown_reporter import render_markdown
from kompass.reporters.xlsx_reporter import render_evidence_xlsx, render_xlsx
from kompass.standards.mapper import build_report

FINDINGS_DIR = "findings"
EXPLANATIONS_DIR = "explanations"
INVESTIGATIONS_DIR = "investigations"
EVIDENCE_REVIEWS_DIR = "evidence-reviews"

# 결과 종류 → (폴더, 파일 이름 뒤붙임). 위치 규칙은 `SnapshotStore`가 한곳에서 정한다 (ADR-057)
ARTIFACTS: dict[str, tuple[str, str]] = {
    "findings": (FINDINGS_DIR, ".findings.json"),
    "explanations": (EXPLANATIONS_DIR, ".explanations.json"),
    "investigations": (INVESTIGATIONS_DIR, ".investigation.json"),
    "evidence_review": (EVIDENCE_REVIEWS_DIR, ".evidence-review.json"),
    "evidence_preview": (EVIDENCE_REVIEWS_DIR, ".evidence-preview.md"),
}

# 보고서 형식 → (파일 확장자, 렌더러). 렌더러는 보고서와 공급자 정보(룰 제목 등)를 받는다
Renderer = Callable[[AuditReport, ProviderProfile], str | bytes]
REPORT_FORMATS: dict[str, tuple[str, Renderer]] = {
    "md": (".md", render_markdown),
    "xlsx": (".xlsx", lambda report, _titles: render_xlsx(report)),
    "json": (".report.json", lambda report, _titles: render_json(report)),
    "evidence": (".evidence.xlsx", lambda report, _titles: render_evidence_xlsx(report)),
    "html": (".html", render_html),
}

# --fail-on 기준: 이 상태 중 하나라도 있으면 종료 코드 1
FAIL_ON: dict[str, frozenset[Status]] = {
    "fail": frozenset({Status.FAIL}),
    "error": frozenset({Status.FAIL, Status.ERROR}),
    "review": frozenset({Status.FAIL, Status.ERROR, Status.REVIEW}),
}


@dataclass(frozen=True)
class CollectResult:
    scan_path: Path
    errors_by_service: dict[str, int]


def collect[S](
    provider: Provider[S],
    scan: S,
    store: SnapshotStore,
    services: Sequence[str] | None = None,
    on_service: Callable[[str, Snapshot], None] | None = None,
) -> CollectResult:
    """서비스별로 수집해 저장하고 점검을 완료한다.

    세션 단계 실패(`SessionError`)가 나면 `scan.json`을 쓰지 않으므로 그 폴더는 미완료 점검으로
    남고 불러오지 않는다 (ADR-022).
    """
    collectors = provider.collectors
    selected = list(services or collectors)
    unknown = [s for s in selected if s not in collectors]
    if unknown:
        raise ValueError(f"알 수 없는 서비스: {', '.join(unknown)}")
    writer = store.begin(provider.scan_target(scan))
    errors: dict[str, int] = {}
    for service in selected:
        snapshot = collectors[service]().collect(scan)
        writer.write(snapshot)
        errors[service] = len(snapshot.errors)
        if on_service is not None:
            on_service(service, snapshot)
    return CollectResult(scan_path=writer.finish(), errors_by_service=errors)


def evaluate_scan(
    provider: Provider[Any], scan_path: Path, settings: Settings
) -> tuple[ScanManifest, EvaluationReport]:
    """완료된 점검 폴더를 불러와 공급자의 룰로 판정한다. 스냅샷 해시를 대조한다."""
    manifest, snapshots = load_scan(scan_path)
    if manifest.provider != provider.name:
        raise ValueError(
            f"점검의 공급자({manifest.provider})와 판정할 공급자({provider.name})가 다릅니다"
        )
    # 룰은 점검한 공급자의 기준값만 받는다. 판정 결과에 남기는 기준값도 이것이다 (ADR-057)
    criteria = settings.for_provider(provider.name)
    result = evaluate(snapshots, criteria, provider.rules)
    report = EvaluationReport(
        scan_id=manifest.scan_id,
        provider=manifest.provider,
        scope_id=manifest.scope_id,
        kompass_version=version("kompass-isms"),
        evaluated_at=datetime.now(UTC),
        settings=criteria.model_dump(mode="json"),
        skipped_rules=result.skipped,
        findings=result.findings,
    )
    return manifest, report


def artifact_path(store: SnapshotStore, kind: str, target: Target, scan_id: str) -> Path:
    """결과 파일을 새로 쓰는 위치: `<root>/<종류>/<공급자>/<대상 ID>/<점검 ID><뒤붙임>`."""
    directory, suffix = ARTIFACTS[kind]
    return store.target_dir(directory, target) / f"{scan_id}{suffix}"


def existing_artifact(store: SnapshotStore, kind: str, target: Target, scan_id: str) -> Path:
    """결과 파일을 읽는 위치. 새 위치에 없으면 형식 버전 1 위치를 보고, 둘 다 없으면 새 위치.

    해설·조사·증적 검토를 붙일 때 파일이 없으면 조용히 넘어가므로, 읽는 위치와 쓰는 위치가
    어긋나지 않게 이 함수 하나로만 찾는다.
    """
    directory, suffix = ARTIFACTS[kind]
    name = f"{scan_id}{suffix}"
    return store.find(directory, target, name) or artifact_path(store, kind, target, scan_id)


def default_findings_path(store: SnapshotStore, report: EvaluationReport) -> Path:
    return artifact_path(store, "findings", Target.of(report), report.scan_id)


def write_report(
    report: EvaluationReport | ExplanationReport | InvestigationReport | EvidenceReviewReport,
    path: Path,
) -> Path:
    """판정·해설 결과를 UTF-8 JSON으로 쓴다. 임시 파일에 쓴 뒤 이름을 바꾼다."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    os.replace(temp, path)
    return path


def exceeds(report: EvaluationReport, fail_on: str | None) -> bool:
    """`--fail-on` 기준에 해당하는 finding이 있는가."""
    if fail_on is None:
        return False
    statuses = FAIL_ON[fail_on]
    return any(f.status in statuses for f in report.findings)


def latest_findings(store: SnapshotStore, target: Target | None = None) -> Path | None:
    """가장 최근에 판정한 결과 파일. 대상이 여럿인데 지정하지 않으면 ValueError."""
    selected = store.select_target(FINDINGS_DIR, target)
    if selected is None:
        return None
    files = sorted(
        path
        for directory in store.target_dirs(FINDINGS_DIR, selected)
        for path in directory.glob("*.findings.json")
    )
    if not files:
        return None
    return max(files, key=lambda p: read_evaluation(p).evaluated_at)


def read_evaluation(path: Path) -> EvaluationReport:
    """판정 결과 파일을 읽는다 (형식 버전 1도 읽는다)."""
    return EvaluationReport.model_validate_json(path.read_text(encoding="utf-8"))


def make_report(store: SnapshotStore, findings_path: Path) -> AuditReport:
    """판정 결과에 매핑을 붙여 보고서 데이터를 만든다 (ADR-025).

    해당 점검의 스냅샷을 다시 불러와 해시를 대조한다. 증적이 바뀌었으면 보고서를 만들지 않는다.
    """
    evaluation = read_evaluation(findings_path)
    target = Target.of(evaluation)
    scan_path = store.find(SNAPSHOTS_DIR, target, evaluation.scan_id) or (
        store.target_dir(SNAPSHOTS_DIR, target) / evaluation.scan_id
    )
    manifest, _ = load_scan(scan_path)
    # 항목 집계는 점검한 공급자의 자동화 분류·룰 매핑으로 한다 (ADR-057)
    return build_report(manifest, evaluation, provider_for(evaluation.provider).mappings())


def write_reports(
    report: AuditReport,
    formats: Sequence[str],
    out_dir: Path,
    profile: ProviderProfile,
) -> list[Path]:
    unknown = [f for f in formats if f not in REPORT_FORMATS]
    if unknown:
        raise ValueError(f"알 수 없는 보고서 형식: {', '.join(unknown)}")
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for name in dict.fromkeys(formats):
        suffix, render = REPORT_FORMATS[name]
        path = out_dir / f"{report.scan.scan_id}{suffix}"
        content = render(report, profile)
        temp = path.with_name(path.name + ".tmp")
        if isinstance(content, bytes):
            temp.write_bytes(content)
        else:
            temp.write_text(content, encoding="utf-8")
        os.replace(temp, path)
        written.append(path)
    return written


def default_reports_dir(store: SnapshotStore, report: AuditReport) -> Path:
    """사람이 보는 보고서는 저장 위치 바로 아래 `<공급자>-<대상 ID>/`에 둔다 (ADR-027·057)."""
    return store.report_dir(Target.of(report.scan))


def default_explanations_path(store: SnapshotStore, target: Target, scan_id: str) -> Path:
    return artifact_path(store, "explanations", target, scan_id)


def default_investigations_path(store: SnapshotStore, target: Target, scan_id: str) -> Path:
    return artifact_path(store, "investigations", target, scan_id)


def default_evidence_review_path(store: SnapshotStore, target: Target, scan_id: str) -> Path:
    return artifact_path(store, "evidence_review", target, scan_id)


def default_evidence_preview_path(store: SnapshotStore, target: Target, scan_id: str) -> Path:
    """전송 전 미리보기 (마스킹한 프롬프트). 로컬에서 확인용이며 커밋하지 않는다."""
    return artifact_path(store, "evidence_preview", target, scan_id)


def attach_explanations(
    store: SnapshotStore, report: AuditReport
) -> tuple[AuditReport, str | None]:
    """저장된 해설이 이 판정 결과의 것이면 보고서에 붙인다. (보고서, 경고)를 돌려준다.

    해설 뒤에 다시 판정했으면 finding이 달라졌을 수 있으므로 붙이지 않고 경고한다.
    """
    path = existing_artifact(store, "explanations", Target.of(report.scan), report.scan.scan_id)
    return _attach(path, report, ExplanationReport, report.with_explanations, "해설", "explain")


def attach_investigations(
    store: SnapshotStore, report: AuditReport
) -> tuple[AuditReport, str | None]:
    """저장된 조사 결과가 이 판정 결과의 것이면 보고서에 붙인다 (해설과 같은 규칙)."""
    path = existing_artifact(store, "investigations", Target.of(report.scan), report.scan.scan_id)
    return _attach(
        path, report, InvestigationReport, report.with_investigations, "조사 결과", "investigate"
    )


def attach_evidence_reviews(
    store: SnapshotStore, report: AuditReport
) -> tuple[AuditReport, str | None]:
    """저장된 증적 검토가 이 판정 결과의 것이면 보고서에 붙인다 (해설과 같은 규칙)."""
    path = existing_artifact(store, "evidence_review", Target.of(report.scan), report.scan.scan_id)
    return _attach(
        path,
        report,
        EvidenceReviewReport,
        report.with_evidence_reviews,
        "증적 검토",
        "review-evidence",
    )


def _attach[M: BaseModel](
    path: Path,
    report: AuditReport,
    model: type[M],
    attach: Callable[[M], AuditReport],
    label: str,
    command: str,
) -> tuple[AuditReport, str | None]:
    if not path.is_file():
        return report, None
    try:
        loaded = model.model_validate_json(path.read_bytes())
    except (OSError, ValidationError):
        return report, (
            f"{label} 파일({path.name})을 읽을 수 없어 보고서에 붙이지 않았습니다. "
            f"kompass {command}을 다시 실행해 주십시오"
        )
    try:
        return attach(loaded), None
    except ValueError:
        return report, (
            f"{label}({path.name})이 이전 판정 결과를 대상으로 해 보고서에 붙이지 않았습니다. "
            f"kompass {command}을 다시 실행해 주십시오"
        )
