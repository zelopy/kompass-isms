"""룰별 해설 흐름: 묶기, 마스킹, 원문 첨부, 인용 검증·재시도, 복원 (ADR-029, ADR-030)."""

from datetime import UTC, datetime
from typing import Any

import pytest

from kompass.core.models import (
    Citation,
    Remediation,
    ResourceNote,
    RuleExplanationDraft,
    SourceDocument,
    SourceEntry,
    SourceIndex,
    Status,
)
from kompass.interpreter.explainer import estimate_explanation, explain_report, select_groups
from kompass.interpreter.llm import LLMError
from kompass.interpreter.sources import SourceLookup
from kompass.providers.registry import rule_titles
from tests.interpreter.fakes import FakeProvider, payload_of
from tests.reporters.sample import ACCOUNT, finding, sample_report

SG = "sg-0a1b2c3d4e5f67890"
USER_ARN = f"arn:aws:iam::{ACCOUNT}:user/alice-admin"
CA09_QUOTE = "불필요한 포트는 허용하지 않도록 접근 제어 설정을 적용해야 함"
CA03_QUOTE = "각 계정별 2차 인증을 사용해 계정 탈취를 방지해야 함"

REPORT = sample_report(
    finding(
        "SG-001",
        Status.FAIL,
        SG,
        "ap-northeast-2",
        f"관리 포트가 전체 개방: {SG}",
        {"group_name": "prod-bastion", "open_rules": [{"port": 22, "cidrs": ["0.0.0.0/0"]}]},
    ),
    finding("SG-001", Status.PASS, "sg-0fedcba9876543210", "ap-northeast-2"),
    finding("IAM-003", Status.FAIL, USER_ARN, None, "MFA 없는 콘솔 사용자: alice-admin",
            {"user": "alice-admin"}),
    finding("CT-001", Status.PASS),
)  # fmt: skip


def _entry(title: str, text: str) -> SourceEntry:
    return SourceEntry(title=title, page=1, text=text)


INDEX = SourceIndex(
    built_at=datetime(2026, 10, 14, tzinfo=UTC),
    documents={"kisa": SourceDocument(file="kisa.pdf", sha256="a" * 64)},
    kisa={
        "CA-09": _entry("접근 제어 설정 관리", f"§ {CA09_QUOTE}"),
        "CA-03": _entry("MFA 설정", f"§ {CA03_QUOTE}"),
    },
    isms_p={
        code: _entry(code, f"통제항목 {code}의 본문이다.")
        for code in ("2.6.1", "2.6.6", "2.10.1", "2.10.2", "2.5.3")
    },
)
LOOKUP = SourceLookup(INDEX)


def _draft(
    payload: dict[str, Any], citations: list[Citation], cli: str = ""
) -> RuleExplanationDraft:
    first = payload["findings"][0]
    return RuleExplanationDraft(
        summary=f"{first['resource']} 문제",
        risk="위험",
        priority="high",
        priority_reason="외부 노출",
        citations=citations,
        remediation=Remediation(steps=["조치"], aws_cli=[cli] if cli else [], terraform=None),
        resource_notes=[ResourceNote(finding_key=first["key"], note="메모")],
    )


def _good(payload: dict[str, Any], attempt: int) -> RuleExplanationDraft:
    if payload["rule"]["id"] == "SG-001":
        cite = Citation(scheme="kisa", code="CA-09", quote=CA09_QUOTE)
        sg = payload["findings"][0]["resource"]
        return _draft(payload, [cite], f"aws ec2 revoke-security-group-ingress --group-id {sg}")
    return _draft(payload, [Citation(scheme="kisa", code="CA-03", quote=CA03_QUOTE)])


# --- 묶기 ---


def test_groups_only_findings_needing_action_by_rule() -> None:
    groups = select_groups(REPORT)
    assert [g.rule_id for g in groups] == ["IAM-003", "SG-001"]
    assert [f.status for g in groups for f in g.findings] == [Status.FAIL, Status.FAIL]


# --- 마스킹 (원칙 5) ---


def test_prompt_contains_no_raw_identifiers() -> None:
    provider = FakeProvider(_good)
    explain_report(REPORT, provider, LOOKUP, effort="high", rule_titles=rule_titles())
    sent = "\n".join(system + prompt for system, prompt in provider.calls)
    for raw in (ACCOUNT, SG, "alice-admin", "prod-bastion", USER_ARN):
        assert raw not in sent
    assert "0.0.0.0/0" in sent  # 판정의 의미는 남긴다


def test_prompt_includes_mapped_source_text() -> None:
    provider = FakeProvider(_good)
    explain_report(REPORT, provider, LOOKUP, effort="high", rule_titles=rule_titles())
    sg_payload = next(payload_of(p) for _, p in provider.calls if "SG-001" in p)
    codes = {(s["scheme"], s["code"]) for s in sg_payload["sources"]}
    assert ("kisa", "CA-09") in codes and ("isms_p", "2.6.1") in codes
    assert ("kisa", "CA-03") not in codes  # 다른 룰의 원문은 보내지 않는다
    assert any(CA09_QUOTE in s["text"] for s in sg_payload["sources"])


# --- 검증·복원 ---


def test_verified_explanation_is_unmasked() -> None:
    result = explain_report(
        REPORT, FakeProvider(_good), LOOKUP, effort="high", rule_titles=rule_titles()
    )
    sg = next(e for e in result.explanations if e.rule_id == "SG-001")
    assert sg.verified and sg.problems == () and sg.attempts == 1
    assert sg.finding_keys == (f"SG-001:ap-northeast-2:{SG}",)
    assert sg.explanation.remediation.aws_cli == [
        f"aws ec2 revoke-security-group-ingress --group-id {SG}"
    ]
    assert sg.explanation.resource_notes[0].finding_key == f"SG-001:ap-northeast-2:{SG}"
    iam = next(e for e in result.explanations if e.rule_id == "IAM-003")
    assert iam.explanation.summary == f"{USER_ARN} 문제"


def test_bad_quote_is_retried_once_with_feedback() -> None:
    def responder(payload: dict[str, Any], attempt: int) -> RuleExplanationDraft:
        if payload["rule"]["id"] == "SG-001" and attempt == 1:
            return _draft(
                payload, [Citation(scheme="kisa", code="CA-09", quote="원문에 없는 지어낸 문장")]
            )
        return _good(payload, attempt)

    provider = FakeProvider(responder)
    result = explain_report(REPORT, provider, LOOKUP, effort="high", rule_titles=rule_titles())
    sg = next(e for e in result.explanations if e.rule_id == "SG-001")
    assert sg.verified and sg.attempts == 2
    retry_prompt = [p for _, p in provider.calls if "SG-001" in p][1]
    assert "원문에 없는 구절" in retry_prompt


def test_still_invalid_after_retry_is_marked_unverified() -> None:
    def responder(payload: dict[str, Any], attempt: int) -> RuleExplanationDraft:
        return _draft(payload, [Citation(scheme="kisa", code="CA-05", quote=CA09_QUOTE)])

    result = explain_report(
        REPORT, FakeProvider(responder), LOOKUP, effort="high", rule_titles=rule_titles()
    )
    sg = next(e for e in result.explanations if e.rule_id == "SG-001")
    assert not sg.verified and sg.attempts == 2
    assert any("매핑에 없는 항목" in p and "CA-05" in p for p in sg.problems)


def test_missing_citation_is_a_problem() -> None:
    result = explain_report(
        REPORT,
        FakeProvider(lambda payload, _: _draft(payload, [])),
        LOOKUP,
        effort="high",
        rule_titles=rule_titles(),
    )
    assert all(not e.verified for e in result.explanations)
    assert all(any("인용이 없음" in p for p in e.problems) for e in result.explanations)


def test_invented_placeholder_is_a_problem() -> None:
    def responder(payload: dict[str, Any], attempt: int) -> RuleExplanationDraft:
        data = _good(payload, attempt).model_dump()
        data["remediation"]["steps"] = ["MASKED_SG_77 규칙을 지운다"]
        return RuleExplanationDraft.model_validate(data)

    result = explain_report(
        REPORT, FakeProvider(responder), LOOKUP, effort="high", rule_titles=rule_titles()
    )
    sg = next(e for e in result.explanations if e.rule_id == "SG-001")
    assert not sg.verified
    assert any("MASKED_SG_77" in p for p in sg.problems)


def test_unknown_finding_key_is_a_problem() -> None:
    def responder(payload: dict[str, Any], attempt: int) -> RuleExplanationDraft:
        data = _good(payload, attempt).model_dump()
        data["resource_notes"] = [{"finding_key": "X:-:y", "note": "n"}]
        return RuleExplanationDraft.model_validate(data)

    result = explain_report(
        REPORT, FakeProvider(responder), LOOKUP, effort="high", rule_titles=rule_titles()
    )
    assert all(any("X:-:y" in p for p in e.problems) for e in result.explanations)


# --- 실패·집계 ---


def test_llm_error_for_one_rule_does_not_stop_others() -> None:
    def responder(payload: dict[str, Any], attempt: int) -> RuleExplanationDraft | Exception:
        if payload["rule"]["id"] == "IAM-003":
            return LLMError("거부")
        return _good(payload, attempt)

    result = explain_report(
        REPORT, FakeProvider(responder), LOOKUP, effort="high", rule_titles=rule_titles()
    )
    assert [e.rule_id for e in result.explanations] == ["SG-001"]
    [failure] = result.failures
    assert failure.rule_id == "IAM-003" and "거부" in failure.error
    assert failure.finding_keys == (f"IAM-003:-:{USER_ARN}",)


def test_report_metadata_and_usage() -> None:
    result = explain_report(
        REPORT, FakeProvider(_good), LOOKUP, effort="high", rule_titles=rule_titles()
    )
    assert (
        result.scan_id == REPORT.scan.scan_id
        and result.scope_id == ACCOUNT
        and result.provider == "aws"
    )
    assert result.findings_evaluated_at == REPORT.evaluation.evaluated_at
    assert result.model == "fake-model" and result.effort == "high"
    assert result.source_documents == INDEX.documents
    # 룰 2개 + 종합 평가 1회
    assert result.usage.input_tokens == 300 and result.usage.output_tokens == 150
    assert result.estimated_cost_usd is None  # 단가를 모르는 모델


def test_findings_are_not_modified() -> None:
    before = REPORT.model_dump()
    explain_report(REPORT, FakeProvider(_good), LOOKUP, effort="high", rule_titles=rule_titles())
    assert REPORT.model_dump() == before


def test_progress_callback() -> None:
    seen: list[str] = []
    explain_report(
        REPORT,
        FakeProvider(_good),
        LOOKUP,
        effort="high",
        on_progress=seen.append,
        rule_titles=rule_titles(),
    )
    assert seen == ["IAM-003", "SG-001", "종합 평가"]


# --- 예상 비용 ---


def test_estimate_counts_input_and_assumes_output() -> None:
    provider = FakeProvider(_good)
    estimate = estimate_explanation(
        REPORT, provider, LOOKUP, output_tokens_per_rule=3000, rule_titles=rule_titles()
    )
    assert estimate.rules == 2 and estimate.findings == 2
    assert estimate.input_tokens == 3000 + 2 * 250  # 룰 2개 + 종합 평가 1회 (요약 분량 포함)
    assert estimate.assumed_output_tokens == 9000
    assert provider.calls == []  # 해설 요청은 보내지 않는다


def test_no_findings_needing_action() -> None:
    report = sample_report(finding("CT-001", Status.PASS))
    result = explain_report(
        report, FakeProvider(_good), LOOKUP, effort="high", rule_titles=rule_titles()
    )
    assert result.explanations == () and result.failures == ()


@pytest.mark.parametrize("status", [Status.ERROR, Status.REVIEW])
def test_error_and_review_are_explained(status: Status) -> None:
    report = sample_report(finding("IAM-003", status, USER_ARN))
    assert [g.rule_id for g in select_groups(report)] == ["IAM-003"]


def test_system_prompt_states_core_rules() -> None:
    from kompass.interpreter.explainer import SYSTEM_PROMPT

    assert "status" in SYSTEM_PROMPT and "MASKED_" in SYSTEM_PROMPT and "sources" in SYSTEM_PROMPT


# --- 전송 직전 마스킹 검사 (fail closed) ---


def test_unmaskable_resource_is_not_sent() -> None:
    # 2자짜리 이름은 마스킹하지 않으므로 그대로 남는다 → 보내지 않고 실패로 기록
    report = sample_report(
        finding("S3-004", Status.FAIL, "ab", "ap-northeast-2", "암호화 없음: ab")
    )
    provider = FakeProvider(_good)
    result = explain_report(report, provider, LOOKUP, effort="high", rule_titles=rule_titles())
    assert provider.calls == []
    [failure] = result.failures
    assert "마스킹 검증 실패" in failure.error and "ab" not in failure.error.split("(")[0]


def test_names_from_findings_outside_the_group_are_masked() -> None:
    log_bucket, private_bucket = "corp-logs-bucket", "corp-private-bucket"
    report = sample_report(
        finding("S3-005", Status.FAIL, log_bucket, "ap-northeast-2", "로깅 꺼짐",
                {"log_target_for": [private_bucket]}),
        finding("S3-005", Status.PASS, private_bucket, "ap-northeast-2", "로깅 켜짐",
                {"target_prefix": f"s3-access/{private_bucket}/"}),
    )  # fmt: skip
    provider = FakeProvider(lambda payload, attempt: _draft(payload, []))
    explain_report(report, provider, LOOKUP, effort="high", rule_titles=rule_titles())
    [(_, prompt), *_] = provider.calls
    assert log_bucket not in prompt and private_bucket not in prompt


def test_estimate_reports_blocked_rules() -> None:
    report = sample_report(finding("S3-004", Status.FAIL, "ab", "ap-northeast-2"))
    estimate = estimate_explanation(report, FakeProvider(_good), LOOKUP, rule_titles=rule_titles())
    assert estimate.blocked == ("S3-004",) and estimate.rules == 0


def test_boilerplate_citation_is_a_problem() -> None:
    common = "조치 시 영향 일반적인 경우 영향 없음"
    index = SourceIndex(
        built_at=datetime(2026, 10, 14, tzinfo=UTC),
        documents={},
        kisa={
            **{f"CA-1{n}": _entry("x", common) for n in range(5)},
            "CA-09": _entry("접근 제어", f"§ {CA09_QUOTE}\n{common}"),
        },
        isms_p=INDEX.isms_p,
    )

    def responder(payload: dict[str, Any], attempt: int) -> RuleExplanationDraft:
        return _draft(payload, [Citation(scheme="kisa", code="CA-09", quote=common)])

    report = sample_report(REPORT.findings[0])
    result = explain_report(
        report,
        FakeProvider(responder),
        SourceLookup(index),
        effort="high",
        rule_titles=rule_titles(),
    )
    [explanation] = result.explanations
    assert not explanation.verified
    assert any("형식 문구" in p for p in explanation.problems)
