"""매퍼: finding 매핑 부착, KISA 항목·ISMS-P 통제항목 집계."""

from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

from kompass.core.models import (
    AuditReport,
    EvaluationReport,
    Finding,
    ItemOutcome,
    ScanManifest,
    Severity,
    Status,
)
from kompass.providers.aws.provider import aws_mappings
from kompass.standards.mapper import build_report

T0 = datetime(2026, 10, 14, 0, 0, tzinfo=UTC)
ACCOUNT = "123456789012"
MAPPINGS = aws_mappings()


def _finding(rule_id: str, status: Status, resource: str = "account") -> Finding:
    return Finding(
        rule_id=rule_id,
        resource=resource,
        region=None,
        status=status,
        severity=Severity.HIGH,
        message="m",
        evidence={},
        collected_at=T0,
    )


def _manifest() -> ScanManifest:
    return ScanManifest(
        scan_id="20261014T000000Z-abcd",
        account_id=ACCOUNT,
        partition="aws",
        caller_arn=f"arn:aws:iam::{ACCOUNT}:user/security_manager",
        home_region="ap-northeast-2",
        regions=("ap-northeast-2",),
        kompass_version="0.1.0",
        started_at=T0,
        finished_at=T0,
        snapshots={},
    )


def _report(*findings: Finding, skipped: tuple[str, ...] = ()) -> AuditReport:
    evaluation = EvaluationReport(
        scan_id="20261014T000000Z-abcd",
        account_id=ACCOUNT,
        kompass_version="0.1.0",
        evaluated_at=T0,
        settings={},
        skipped_rules=skipped,
        findings=findings,
    )
    return build_report(_manifest(), evaluation, MAPPINGS)


def _item(report: AuditReport, code: str) -> Any:
    return next(i for i in report.kisa_items if i.code == code)


def _control(report: AuditReport, code: str) -> Any:
    return next(c for c in report.isms_p_controls if c.code == code)


# --- finding 매핑 ---


def test_findings_get_mappings() -> None:
    report = _report(_finding("S3-001", Status.FAIL), _finding("S3-004", Status.PASS, "b"))
    by_rule = {f.rule_id: f for f in report.findings}
    s3001 = by_rule["S3-001"].mappings
    assert s3001 is not None
    assert s3001.kisa == ("CA-10",)
    assert s3001.isms_p == ("2.10.2",)
    assert s3001.kisa_verified is True
    assert s3001.isms_p_verified is False
    s3004 = by_rule["S3-004"].mappings
    assert s3004 is not None and s3004.kisa == ()  # KISA 대응 항목이 없는 룰


def test_status_is_unchanged_by_mapping() -> None:
    report = _report(_finding("SG-001", Status.FAIL, "sg-1"))
    assert report.findings[0].status == Status.FAIL


def test_report_records_mapping_digest() -> None:
    assert _report().mapping_digest == MAPPINGS.digest


# --- KISA 항목 ---


def test_all_19_items_present_in_order() -> None:
    codes = [i.code for i in _report().kisa_items]
    assert codes == [f"CA-{n:02d}" for n in range(1, 20)]


def test_full_item_can_pass() -> None:
    report = _report(
        _finding("IAM-001", Status.PASS),
        _finding("IAM-003", Status.PASS, "u"),
        _finding("IAM-009", Status.NOT_APPLICABLE),
    )
    item = _item(report, "CA-03")
    assert item.outcome == ItemOutcome.PASS
    assert item.rule_ids == ("IAM-001", "IAM-003", "IAM-009")
    assert item.status_counts == {"PASS": 2, "N/A": 1}


def test_partial_item_caps_pass_at_review() -> None:
    # ADR-013: partial 항목은 자동으로 양호가 되지 않는다
    report = _report(*(_finding(r, Status.PASS, "sg-1") for r in ("SG-001", "SG-002", "SG-003")))
    assert _item(report, "CA-09").outcome == ItemOutcome.REVIEW


def test_item_fail_wins() -> None:
    report = _report(
        _finding("SG-001", Status.FAIL, "sg-1"), _finding("SG-002", Status.ERROR, "sg-1")
    )
    assert _item(report, "CA-09").outcome == ItemOutcome.FAIL


def test_item_without_rules_is_not_implemented() -> None:
    # 현재 매핑에는 룰이 없는 항목이 없으므로 IAM-010을 뺀 매핑으로 확인한다
    mappings = replace(MAPPINGS, rules={k: v for k, v in MAPPINGS.rules.items() if k != "IAM-010"})
    evaluation = _report().evaluation
    report = build_report(_manifest(), evaluation, mappings)
    item = _item(report, "CA-05")
    assert item.outcome == ItemOutcome.NOT_IMPLEMENTED
    assert item.rule_ids == ()
    assert "자동 점검 룰 없음" in _group(report, "CA-05").reason


def test_every_kisa_item_has_rules() -> None:
    assert all(item.rule_ids for item in _report().kisa_items)


def test_item_with_skipped_rules_is_not_evaluated() -> None:
    # 수집하지 않은 서비스의 항목은 PASS도 N/A도 아니다
    report = _report(skipped=("CT-001",))
    assert _item(report, "CA-13").outcome == ItemOutcome.NOT_EVALUATED


def test_item_partly_skipped_keeps_definite_fail() -> None:
    report = _report(_finding("IAM-007", Status.FAIL, "u"), skipped=("IAM-002", "IAM-008"))
    assert _item(report, "CA-02").outcome == ItemOutcome.FAIL


def test_item_partly_skipped_without_fail_is_not_evaluated() -> None:
    report = _report(_finding("IAM-007", Status.PASS), skipped=("IAM-002", "IAM-008"))
    assert _item(report, "CA-02").outcome == ItemOutcome.NOT_EVALUATED


# --- ISMS-P 통제항목 ---


def test_all_101_controls_present() -> None:
    assert len(_report().isms_p_controls) == 101


def test_control_without_rules_is_out_of_scope() -> None:
    control = _control(_report(), "1.1.1")
    assert control.name == "경영진의 참여"
    assert control.outcome == ItemOutcome.NOT_IMPLEMENTED


def test_control_never_passes_automatically() -> None:
    # ISMS-P 통제는 관리 절차까지 포함하므로 자동 점검 결과는 참고 증적이다 (항상 partial)
    report = _report(_finding("IAM-004", Status.PASS))
    control = _control(report, "2.5.4")
    assert control.outcome == ItemOutcome.REVIEW
    assert control.rule_ids == ("IAM-004",)
    assert control.kisa_items == ("CA-04",)


def test_control_fail_from_rule() -> None:
    report = _report(_finding("S3-004", Status.FAIL, "b"))
    assert _control(report, "2.7.1").outcome == ItemOutcome.FAIL


def test_control_with_only_skipped_rules_is_not_evaluated() -> None:
    report = _report(skipped=("IAM-004",))
    assert _control(report, "2.5.4").outcome == ItemOutcome.NOT_EVALUATED


# --- 증적 요청 목록 (ADR-037) ---


def _group(report: AuditReport, code: str) -> Any:
    return next((g for g in report.evidence_requests if g.code == code), None)


def test_partial_and_manual_items_always_get_requests() -> None:
    report = _report(_finding("SG-001", Status.PASS, "sg-1"))
    codes = {g.code for g in report.evidence_requests}
    non_full = {c for c, i in MAPPINGS.kisa_items.items() if i.automation != "full"}
    assert non_full <= codes
    assert _group(report, "CA-09").targets == ()  # PASS는 확인 대상이 아니다


def test_rds_encryption_pass_still_requests_self_managed_db_evidence() -> None:
    # RDS-001이 모두 PASS여도 직접 운영 DB·중요정보 암호화는 사람이 확인한다 (ADR-047)
    report = _report(_finding("RDS-001", Status.PASS, "db-1"))
    ca11 = _group(report, "CA-11")
    assert ca11 is not None and ca11.outcome == ItemOutcome.REVIEW  # partial 상한
    assert [r.id for r in ca11.requests] == ["CA-11-1", "CA-11-2"]


def test_settled_full_item_gets_no_requests() -> None:
    report = _report(
        _finding("IAM-001", Status.PASS),
        _finding("IAM-003", Status.FAIL, "alice"),
        _finding("IAM-009", Status.PASS),
        _finding("CT-001", Status.PASS),
    )
    assert _group(report, "CA-03") is None  # 취약으로 확정: 증적이 아니라 조치 대상
    assert _group(report, "CA-13") is None


def test_failed_full_item_with_review_findings_gets_requests() -> None:
    # 취약이 확정돼도 외부 IdP처럼 사람이 확인할 결과가 있으면 증적을 요청한다
    report = _report(
        _finding("IAM-001", Status.PASS),
        _finding("IAM-003", Status.FAIL, "alice"),
        _finding("IAM-009", Status.REVIEW, "saml-idp"),
    )
    ca03 = _group(report, "CA-03")
    assert ca03.outcome == ItemOutcome.FAIL and "취약 판정과 별도로" in ca03.reason
    assert [t.finding_key for t in ca03.targets] == ["IAM-009:-:saml-idp"]


def test_unsettled_full_items_get_requests() -> None:
    report = _report(
        _finding("IAM-001", Status.PASS),
        _finding("IAM-003", Status.PASS, "alice"),
        _finding("IAM-009", Status.REVIEW, "saml-idp"),
        _finding("CT-001", Status.ERROR),
        skipped=("S3-005",),
    )
    ca03 = _group(report, "CA-03")
    assert ca03.outcome == ItemOutcome.REVIEW and "검토 필요" in ca03.reason
    assert [t.finding_key for t in ca03.targets] == ["IAM-009:-:saml-idp"]
    assert "수집 실패" in _group(report, "CA-13").reason
    assert _group(report, "CA-16").outcome == ItemOutcome.NOT_EVALUATED
    assert _group(report, "CA-11").outcome == ItemOutcome.NOT_EVALUATED  # RDS 스냅샷 없음
    assert _group(report, "CA-05").outcome == ItemOutcome.NOT_EVALUATED  # IAM 스냅샷 없음


def test_evidence_targets_are_review_and_error_findings() -> None:
    report = _report(
        _finding("IAM-007", Status.REVIEW, "admins"),
        _finding("IAM-008", Status.ERROR),
        _finding("IAM-002", Status.FAIL),
        _finding("IAM-007", Status.PASS, "dev"),
    )
    ca02 = _group(report, "CA-02")
    assert {(t.rule_id, t.status) for t in ca02.targets} == {
        ("IAM-007", Status.REVIEW),
        ("IAM-008", Status.ERROR),
    }
    assert ca02.requests == MAPPINGS.evidence["CA-02"].requests
    assert ca02.verified is MAPPINGS.evidence["CA-02"].verified


def test_evidence_requests_do_not_change_status() -> None:
    findings = (_finding("IAM-007", Status.REVIEW, "admins"), _finding("SG-001", Status.FAIL))
    report = _report(*findings)
    assert [f.status for f in report.findings] == [Status.REVIEW, Status.FAIL]
    assert _item(report, "CA-02").outcome == ItemOutcome.REVIEW
