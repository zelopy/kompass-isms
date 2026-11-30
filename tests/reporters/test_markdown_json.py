"""JSON·Markdown 리포터."""

import pytest

from kompass.core.models import AuditReport
from kompass.providers.registry import rule_titles
from kompass.reporters.json_reporter import render_json
from kompass.reporters.markdown_reporter import render_markdown
from tests.reporters.sample import DEFAULT, EXPLAINED, sample_report

MD = render_markdown(DEFAULT, rule_titles=rule_titles())


# --- JSON ---


def test_json_round_trips() -> None:
    assert AuditReport.model_validate_json(render_json(DEFAULT)) == DEFAULT


def test_json_keeps_korean_readable() -> None:
    assert "관리 포트가 전체 개방" in render_json(DEFAULT)


# --- Markdown: 머리말과 점검 정보 ---


def test_disclaimers() -> None:
    assert "인증 심사 결과를 보장하지 않음" in MD
    assert "ISMS-P 매핑은 원문 검증 전 초안" in MD


def test_scan_information_in_kst() -> None:
    assert "123456789012" in MD
    assert "arn:aws:iam::123456789012:user/security_manager" in MD
    assert "2026-10-14 08:07:54 KST" in MD
    assert DEFAULT.mapping_digest[:12] in MD
    assert "admin_ports: [22, 3389]" in MD


# --- KISA 항목 ---


def test_all_kisa_items_listed_with_korean_outcomes() -> None:
    for code in ("CA-01", "CA-09", "CA-13", "CA-19"):
        assert f"| {code} |" in MD
    assert "| CA-09 | 접근 제어 설정 관리 | 상 | partial | 취약 |" in MD
    assert "| CA-13 | 클라우드 서비스 사용자 계정 로깅 설정 | 상 | full | 양호 |" in MD
    assert "| CA-05 | 인스턴스 서비스 정책 관리 | 상 | partial | 점검하지 않음 |" in MD
    assert "| CA-03 | MFA(Multi-Factor Authentication) 설정 | 상 | full | 점검하지 않음 |" in MD


def test_summary_counts() -> None:
    assert "취약 1" in MD  # CA-09
    assert "수동 점검 (미구현) 0" in MD
    assert "finding: 취약 2, 확인 불가 0, 검토 필요 1, 양호 4, 해당 없음 0" in MD


# --- 조치가 필요한 결과 ---


def test_action_findings_with_escaped_evidence() -> None:
    assert "관리 포트가 전체 개방: sg-1" in MD
    assert "open\\|ssh" in MD  # 표 구분자 이스케이프
    assert "루트 비밀번호 사용 이력을 확인할 수 없다" in MD


def test_pass_findings_not_listed_in_action_section() -> None:
    action = MD.split("## 조치가 필요한 결과", 1)[1].split("\n## ", 1)[0]
    assert "sg-2" not in action


def test_rules_without_kisa_section() -> None:
    section = MD.split("## KISA 대응 항목이 없는 룰", 1)[1].split("\n## ", 1)[0]
    assert "S3-004" in section
    assert "기본 암호화가 없다" in section


# --- ISMS-P ---


def test_isms_p_only_related_controls_listed() -> None:
    section = MD.split("## ISMS-P 통제항목", 1)[1].split("\n## ", 1)[0]
    assert "| 2.6.1 | 네트워크 접근 |" in section
    assert "| 1.1.1 |" not in section
    assert "자동 점검 범위 밖" in section


# --- 건너뛴 룰 ---


def test_skipped_rules() -> None:
    assert "IAM-001, IAM-002" in MD


def test_empty_report_renders() -> None:
    text = render_markdown(sample_report(), rule_titles=rule_titles())
    assert "조치가 필요한 결과가 없음" in text


def test_excluded_regions_are_shown_as_out_of_scope() -> None:
    from kompass.core.models import AuditReport

    scan = DEFAULT.scan.model_validate(
        {**DEFAULT.scan.model_dump(), "excluded_locations": {"eu-west-1": "AccessDenied: scp|deny"}}
    )
    report = AuditReport.model_validate({**DEFAULT.model_dump(), "scan": scan})
    text = render_markdown(report, rule_titles=rule_titles())
    assert "| 점검 제외 리전 (접근 거부) | eu-west-1 |" in text
    assert "점검 범위 밖 리전 1개" in text
    assert "양호가 아니라 확인하지 않은 것" in text
    assert r"scp\|deny" in text  # 표 구분자 이스케이프


def test_no_excluded_regions() -> None:
    assert "| 점검 제외 리전 (접근 거부) | 없음 |" in MD
    assert "점검 범위 밖 리전" not in MD


# --- AI 해설 ---

EXPLAINED_MD = render_markdown(EXPLAINED, rule_titles=rule_titles())


def test_no_explanation_section_without_explanations() -> None:
    assert "## AI 해설" not in MD
    assert "| AI 해설 | 없음 |" in MD


def test_explanation_section_states_it_does_not_change_judgment() -> None:
    assert "## AI 해설 (참고)" in EXPLAINED_MD
    assert "판정과 심각도는 룰이 정했고" in EXPLAINED_MD
    assert "| AI 해설 | claude-opus-5-5 (effort high)" in EXPLAINED_MD


def test_explanation_per_rule_with_verification_label() -> None:
    assert "### SG-001 " in EXPLAINED_MD and "원문 인용 검증됨" in EXPLAINED_MD
    assert "### S3-004 " in EXPLAINED_MD and "검증되지 않음" in EXPLAINED_MD
    assert '원문에 없는 구절: kisa CA-10 "지어낸 문장"' in EXPLAINED_MD
    assert '- KISA CA-09: "불필요한 포트를 차단해야 함"' in EXPLAINED_MD
    assert "`SG-001:ap-northeast-2:sg-1`: bastion 용도 확인" in EXPLAINED_MD


def test_explanation_failures_are_listed() -> None:
    assert "IAM-008: 거부됨" in EXPLAINED_MD


def test_llm_text_cannot_inject_markdown() -> None:
    # 줄바꿈을 접어 제목을 만들 수 없고, HTML은 이스케이프한다
    assert "\n# 제목 아님" not in EXPLAINED_MD
    assert "<b>" not in EXPLAINED_MD and "&lt;b&gt;굵게" in EXPLAINED_MD


def test_code_fence_longer_than_backticks_in_command() -> None:
    assert "````bash\n=cmd|' /C calc'!A0\naws ec2 revoke-security-group-ingress" in EXPLAINED_MD
    assert "--group-id sg-1 ```\n````\n" in EXPLAINED_MD


def test_json_includes_explanations() -> None:
    assert AuditReport.model_validate_json(render_json(EXPLAINED)) == EXPLAINED


def test_multiline_llm_text_becomes_nested_list() -> None:
    from kompass.reporters.markdown_reporter import _labeled

    assert _labeled("요약", "- 첫째 항목\n- 둘째 <b>항목</b>") == [
        "- 요약:",
        "  - 첫째 항목",
        "  - 둘째 &lt;b&gt;항목&lt;/b&gt;",
    ]
    assert _labeled("위험", "한 줄 설명") == ["- 위험: 한 줄 설명"]
    # 목록 항목 안의 "# "는 제목으로 렌더링되므로 이스케이프한다
    assert _labeled("위험", "# 제목\n• 점 목록") == ["- 위험:", "  - \\# 제목", "  - 점 목록"]


def test_assessment_section_comes_first_with_order_and_scenarios() -> None:
    section = EXPLAINED_MD.split("## AI 해설 (참고)")[1]
    assert section.index("### 종합 위험 평가 — 참조 검증됨") < section.index("### SG-001 ")
    assert "1. SG-001 관리 포트 전체 개방 — 외부 접근 경로 차단 우선" in section
    assert "(영향 긴급)" in section and "&lt;script&gt;" in section and "<script>" not in section
    assert (
        "  - 관련 finding: `SG-001:ap-northeast-2:sg-1`, `S3-004:ap-northeast-2:bucket-a`"
        in section
    )
    assert "- 요약:\n  - 외부 노출 경로가 겹쳐 있음" in section
    assert "종합 평가 검증됨" in EXPLAINED_MD  # 점검 정보 표


def test_assessment_failure_is_shown() -> None:
    from kompass.reporters.markdown_reporter import _assessment_section

    explained = EXPLAINED.explanations
    assert explained is not None
    failed = EXPLAINED.model_validate(
        {
            **EXPLAINED.model_dump(),
            "explanations": {**explained.model_dump(), "assessment": None,
                             "assessment_failure": "모델이 요청을 거부함"},
        }
    )  # fmt: skip
    assert "- 만들지 못함: 모델이 요청을 거부함" in _assessment_section(failed, rule_titles())


def test_multiline_scenario_description_becomes_nested_list() -> None:
    from kompass.reporters.markdown_reporter import _assessment_section

    explained = EXPLAINED.explanations
    assert explained is not None and explained.assessment is not None
    data = EXPLAINED.model_dump()
    data["explanations"]["assessment"]["assessment"]["scenarios"][0]["description"] = (
        "- 관리 포트 개방\n- 버킷 노출"
    )
    lines = _assessment_section(EXPLAINED.model_validate(data), rule_titles())
    i = next(n for n, line in enumerate(lines) if line.startswith("- **공개 SSH"))
    assert lines[i].endswith("(영향 긴급):")
    assert lines[i + 1 : i + 4] == [
        "  - 관리 포트 개방",
        "  - 버킷 노출",
        "  - 관련 finding: `SG-001:ap-northeast-2:sg-1`, `S3-004:ap-northeast-2:bucket-a`",
    ]


# --- 추가 조사 ---


def test_investigation_section() -> None:
    from tests.reporters.sample import INVESTIGATED

    md = render_markdown(INVESTIGATED, rule_titles=rule_titles())
    section = md.split("## 추가 조사 (참고)")[1]
    assert "판정과 심각도는 바꾸지 않음" in section
    assert "### SG-001 관리 포트 전체 개방 — 근거 검증됨" in section
    assert "&lt;b&gt;0개&lt;/b&gt; (근거: T1)" in section and "<b>" not in section
    assert "- 보안그룹 삭제 가능 여부 담당자 확인 필요" in section
    assert '| T1 | ec2_interfaces_for_security_group | {"group_id": "sg-1"} | 정상 |' in section
    assert "| T2 | cloudtrail_lookup_events |" in section and "오류: AccessDenied" in section
    assert "- IAM-008: 조사 결과 없음 (종료 사유: max_iterations)" in section
    assert "| 추가 조사 | claude-opus-5-5 (effort high)" in md
    assert "## 추가 조사" not in MD and "| 추가 조사 | 없음 |" in MD


def test_json_includes_investigations() -> None:
    from tests.reporters.sample import INVESTIGATED

    assert AuditReport.model_validate_json(render_json(INVESTIGATED)) == INVESTIGATED


# --- 증적 요청 (ADR-037) ---


def test_evidence_section_lists_requests_and_targets() -> None:
    section = MD.split("## 증적 요청 목록", 1)[1].split("\n## ", 1)[0]
    assert "원문 대조 확인 전 초안임" not in section  # 카탈로그 확인됨
    assert "### CA-02 사용자 정책 관리 (중, partial, 결과: 점검하지 않음)" in section
    assert "| CA-02-4 | 루트(최초 가입) 계정 사용 내역과 사용 사유 |" in section
    assert "확인 대상 (1건):" in section and "| IAM-008 | 검토 필요 | account |" in section
    assert "### CA-03" in section and "### CA-13" not in section
    assert "| 증적 요청 | KISA 항목" in MD  # 점검 정보 표


def test_evidence_section_marks_unverified_catalog_as_draft() -> None:
    data = DEFAULT.model_dump(mode="json")
    for group in data["evidence_requests"]:
        group["verified"] = False
    md = render_markdown(AuditReport.model_validate(data), rule_titles=rule_titles())
    section = md.split("## 증적 요청 목록", 1)[1].split("\n## ", 1)[0]
    assert "원문 대조 확인 전 초안임" in section


def test_evidence_section_precedes_ai_sections() -> None:
    from tests.reporters.sample import INVESTIGATED

    md = render_markdown(INVESTIGATED, rule_titles=rule_titles())
    assert md.index("## 증적 요청 목록") < md.index("## AI 해설 (참고)")


# --- 증적 검토 (ADR-049) ---


def test_evidence_review_section_lists_facts_gaps_and_unreadable_files() -> None:
    from tests.reporters.sample import REVIEWED

    md = render_markdown(REVIEWED, rule_titles=rule_titles())
    section = md.split("## 증적 검토 (참고)", 1)[1].split("\n## ", 1)[0]
    assert "판정·항목 결과와 증적 요청서의 제출 여부는 바꾸지 않으며" in section
    assert "### CA-02-2 — 발췌 검증됨" in section
    assert "- D1: `CA-02-2/권한 검토.pdf` (앞부분만 검토)" in section
    assert '(D1: "2026-09-30 권한 검토 수행. 검토자 홍길동")' in section
    assert "&lt;b&gt;수행&lt;/b&gt;" in section and "<b>" not in section
    assert "- \\# 제목처럼 시작하는 문장" in section
    assert "- 권한 검토 절차서 요청" in section
    assert "- CA-09-1: Claude API 호출 실패" in section
    assert (
        "| CA-09-2 | CA-09-2/scan.png | 지원하지 않는 형식 (.png). 사람이 검토해야 함 |" in section
    )
    assert "읽지 않은 경로 (요청 ID 폴더가 아님): misc" in section
    assert "| 증적 검토 | claude-opus-5-5 (effort high)" in md
    assert "## 증적 검토" not in MD and "| 증적 검토 | 없음 |" in MD


def test_list_items_drop_bullets_written_by_the_model() -> None:
    from kompass.core.models import EvidenceReviewDraft
    from tests.reporters.sample import REVIEWED

    assert REVIEWED.evidence_reviews is not None
    data = REVIEWED.evidence_reviews.model_dump(mode="json")
    data["reviews"][0]["review"] = EvidenceReviewDraft(
        summary="요약", facts=[], gaps=["- 검토 주기 확인 안 됨", "• 승인 기록 없음"],
        follow_up_requests=[],
    ).model_dump(mode="json")  # fmt: skip
    md = render_markdown(
        DEFAULT.with_evidence_reviews(type(REVIEWED.evidence_reviews).model_validate(data)),
        rule_titles=rule_titles(),
    )
    assert "- 검토 주기 확인 안 됨" in md and "- - " not in md and "- • " not in md


def test_json_includes_evidence_reviews() -> None:
    from tests.reporters.sample import REVIEWED

    assert AuditReport.model_validate_json(render_json(REVIEWED)) == REVIEWED


def test_evidence_reviews_must_match_the_evaluation() -> None:
    from tests.reporters.sample import REVIEWED

    assert REVIEWED.evidence_reviews is not None
    other = sample_report()  # 다른 판정 결과
    with pytest.raises(ValueError, match="증적 검토"):
        other.with_evidence_reviews(
            REVIEWED.evidence_reviews.model_validate(
                {**REVIEWED.evidence_reviews.model_dump(), "scan_id": "other-scan"}
            )
        )
