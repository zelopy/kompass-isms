"""룰별 해설: 조치가 필요한 finding을 룰 단위로 묶어 LLM에 설명을 요청한다 (ADR-029, ADR-030).

흐름 (룰 하나마다):
1. FAIL·ERROR·REVIEW finding을 모은다. PASS·N/A는 해설하지 않는다.
2. finding을 마스킹한다 (원칙 5). 원문(공개 문서)은 마스킹하지 않는다.
3. 그 finding들에 매핑된 KISA·ISMS-P 항목의 원문을 붙여 요청한다.
4. 응답을 검증한다: 인용 코드가 매핑에 있는가, 구절이 그 항목 원문에 있는가, 모르는 finding이나
   지어낸 자리표시자가 없는가. 문제가 있으면 문제를 알려 주고 한 번 다시 요청한다.
   그래도 문제가 있으면 마지막 응답을 "검증되지 않음"으로 남긴다.
5. 마스킹을 복원해 저장한다.

해설은 finding의 판정을 바꾸지 않는다 (원칙 1). 결과는 별도 파일에 담기고 finding과는
`Finding.key`로만 연결된다.
"""

import json
from collections import defaultdict
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib.resources import files
from typing import Any

from kompass.core.masking import Masker, MaskingError
from kompass.core.models import (
    NEEDS_ACTION,
    AuditReport,
    ExplanationFailure,
    ExplanationReport,
    Finding,
    RiskAssessment,
    RiskAssessmentDraft,
    RuleExplanation,
    RuleExplanationDraft,
    TokenUsage,
)
from kompass.core.profile import ProviderProfile
from kompass.core.rules.base import ACCOUNT_RESOURCE
from kompass.interpreter.assessor import SYSTEM_PROMPT as ASSESS_SYSTEM_PROMPT
from kompass.interpreter.assessor import assess_report, prepare_assessment
from kompass.interpreter.llm import LLMError, LLMProvider, Usage, estimate_cost
from kompass.interpreter.sources import SourceLookup, SourceScheme

MAX_FINDINGS_PER_REQUEST = 30  # 이보다 많으면 앞의 것만 보내고 나머지 건수를 알린다
MAX_ATTEMPTS = 2
_SUMMARY_TOKENS = 250  # 종합 평가 입력에 들어갈 룰별 해설 요약 하나의 대략적 토큰 수 (실측)

SYSTEM_PROMPT = (
    files("kompass.interpreter").joinpath("explain_system.txt").read_text(encoding="utf-8").strip()
)


@dataclass(frozen=True)
class RuleGroup:
    rule_id: str
    findings: tuple[Finding, ...]


@dataclass(frozen=True)
class PreparedRequest:
    masker: Masker
    prompt: str
    allowed: frozenset[tuple[SourceScheme, str]]
    masked_keys: frozenset[str]


@dataclass(frozen=True)
class ExplanationEstimate:
    rules: int
    findings: int
    input_tokens: int
    assumed_output_tokens: int
    cost_usd: float | None
    blocked: tuple[str, ...] = ()  # 마스킹 검증에 실패해 보내지 않을 룰


def select_groups(report: AuditReport) -> list[RuleGroup]:
    grouped: dict[str, list[Finding]] = defaultdict(list)
    for finding in report.findings:
        if finding.status in NEEDS_ACTION:
            grouped[finding.rule_id].append(finding)
    return [RuleGroup(rule_id, tuple(grouped[rule_id])) for rule_id in sorted(grouped)]


def explain_report(
    report: AuditReport,
    provider: LLMProvider,
    lookup: SourceLookup,
    *,
    profile: ProviderProfile,
    effort: str,
    on_progress: Callable[[str], None] | None = None,
    assess: bool = True,
) -> ExplanationReport:
    """룰별 해설을 만들고, `assess`면 이어서 종합 위험 평가를 한 번 만든다 (ADR-034)."""
    explanations: list[RuleExplanation] = []
    failures: list[ExplanationFailure] = []
    total = Usage(0, 0, 0, 0)
    cost: float | None = 0.0
    names = report_names(report, profile)
    for group in select_groups(report):
        if on_progress:
            on_progress(group.rule_id)
        keys = tuple(f.key for f in group.findings)
        try:
            explanation, usages = _explain_group(group, provider, lookup, names, profile)
        except (LLMError, MaskingError) as exc:
            failures.append(
                ExplanationFailure(rule_id=group.rule_id, finding_keys=keys, error=str(exc))
            )
            continue
        explanations.append(explanation)
        for model, usage in usages:
            total = total + usage
            call_cost = estimate_cost(model, usage)
            cost = None if cost is None or call_cost is None else cost + call_cost
    assessment: RiskAssessment | None = None
    assessment_failure: str | None = None
    if assess and explanations:
        if on_progress:
            on_progress("종합 평가")
        try:
            assessment, usages = assess_report(report, explanations, provider, names, profile)
        except (LLMError, MaskingError) as exc:
            assessment_failure = str(exc)
        else:
            for model, usage in usages:
                total = total + usage
                call_cost = estimate_cost(model, usage)
                cost = None if cost is None or call_cost is None else cost + call_cost
    return ExplanationReport(
        scan_id=report.scan.scan_id,
        provider=report.scan.provider,
        scope_id=report.scan.scope_id,
        findings_evaluated_at=report.evaluation.evaluated_at,
        generated_at=datetime.now(UTC),
        model=provider.model,
        effort=effort,
        source_documents=lookup.documents,
        explanations=tuple(explanations),
        failures=tuple(failures),
        usage=_token_usage(total),
        estimated_cost_usd=cost,
        assessment=assessment,
        assessment_failure=assessment_failure,
    )


def reassess_report(
    report: AuditReport,
    existing: ExplanationReport,
    provider: LLMProvider,
    *,
    profile: ProviderProfile,
) -> ExplanationReport:
    """저장된 룰별 해설은 그대로 두고 종합 위험 평가만 다시 만든다 (`--assessment-only`).

    사용량·비용은 기존 합계에 더한다. 실패하면 `assessment_failure`에 이유를 남긴다.
    """
    total = Usage(
        existing.usage.input_tokens,
        existing.usage.output_tokens,
        existing.usage.cache_read_input_tokens,
        existing.usage.cache_write_input_tokens,
    )
    cost = existing.estimated_cost_usd
    assessment: RiskAssessment | None = None
    failure: str | None = None
    try:
        assessment, usages = assess_report(
            report, existing.explanations, provider, report_names(report, profile), profile
        )
    except (LLMError, MaskingError) as exc:
        failure = str(exc)
    else:
        for model, usage in usages:
            total = total + usage
            call_cost = estimate_cost(model, usage)
            cost = None if cost is None or call_cost is None else cost + call_cost
    return ExplanationReport.model_validate(
        {
            **existing.model_dump(),
            "assessment": assessment,
            "assessment_failure": failure,
            "usage": _token_usage(total),
            "estimated_cost_usd": cost,
        }
    )


def estimate_assessment(
    report: AuditReport,
    explanations: Sequence[RuleExplanation],
    provider: LLMProvider,
    output_tokens: int = 4000,
    *,
    profile: ProviderProfile,
) -> ExplanationEstimate:
    """종합 평가 1회의 예상 비용. 마스킹 검증에 실패하면 MaskingError (보내지 않는다)."""
    prepared = prepare_assessment(report, explanations, report_names(report, profile), profile)
    input_tokens = provider.count_input_tokens(
        ASSESS_SYSTEM_PROMPT, prepared.prompt, RiskAssessmentDraft
    )
    return ExplanationEstimate(
        rules=len(prepared.rule_ids),
        findings=len(prepared.finding_keys),
        input_tokens=input_tokens,
        assumed_output_tokens=output_tokens,
        cost_usd=estimate_cost(provider.model, Usage(input_tokens, output_tokens, 0, 0)),
    )


def estimate_explanation(
    report: AuditReport,
    provider: LLMProvider,
    lookup: SourceLookup,
    output_tokens_per_rule: int = 4000,
    assess: bool = True,
    *,
    profile: ProviderProfile,
) -> ExplanationEstimate:
    """해설 요청을 보내지 않고 입력 토큰을 세어 비용을 어림한다 (재시도는 셈하지 않는다).

    토큰 계산에도 마스킹한 프롬프트만 보낸다.
    """
    names = report_names(report, profile)
    prompts: list[str] = []
    blocked: list[str] = []
    groups = select_groups(report)
    for group in groups:
        try:
            prompts.append(prepare_request(group, lookup, names, profile).prompt)
        except MaskingError:
            blocked.append(group.rule_id)
    input_tokens = sum(
        provider.count_input_tokens(SYSTEM_PROMPT, prompt, RuleExplanationDraft)
        for prompt in prompts
    )
    output_tokens = output_tokens_per_rule * len(prompts)
    if assess and prompts:
        # 종합 평가 1회. 룰별 해설 요약이 아직 없으므로 요약 없이 센다
        try:
            prepared = prepare_assessment(report, [], names, profile)
        except MaskingError:
            blocked.append("종합 평가")
        else:
            input_tokens += provider.count_input_tokens(
                ASSESS_SYSTEM_PROMPT, prepared.prompt, RiskAssessmentDraft
            ) + _SUMMARY_TOKENS * len(prepared.rule_ids)  # 아직 없는 룰별 요약 분량
            output_tokens += output_tokens_per_rule
    return ExplanationEstimate(
        rules=len(prompts),
        findings=sum(len(g.findings) for g in groups if g.rule_id not in blocked),
        input_tokens=input_tokens,
        assumed_output_tokens=output_tokens,
        cost_usd=estimate_cost(provider.model, Usage(input_tokens, output_tokens, 0, 0)),
        blocked=tuple(blocked),
    )


# --- 내부 ---


def _explain_group(
    group: RuleGroup,
    provider: LLMProvider,
    lookup: SourceLookup,
    names: tuple[str, ...],
    profile: ProviderProfile,
) -> tuple[RuleExplanation, list[tuple[str, Usage]]]:
    prepared = prepare_request(group, lookup, names, profile)
    prompt = prepared.prompt
    usages: list[tuple[str, Usage]] = []
    fallback_used = False
    for attempt in range(1, MAX_ATTEMPTS + 1):
        response = provider.complete(SYSTEM_PROMPT, prompt, RuleExplanationDraft)
        usages.append((response.model, response.usage))
        fallback_used = fallback_used or response.fallback_used
        problems = check_draft(response.parsed, prepared, lookup)
        if not problems or attempt == MAX_ATTEMPTS:
            break
        prompt = prepared.prompt + _feedback(problems)
    masker = prepared.masker
    explanation = RuleExplanation(
        rule_id=group.rule_id,
        finding_keys=tuple(f.key for f in group.findings),
        explanation=RuleExplanationDraft.model_validate(
            masker.unmask(response.parsed.model_dump(mode="json"))
        ),
        verified=not problems,
        problems=tuple(masker.unmask_text(p) for p in problems),
        model=response.model,
        fallback_used=fallback_used,
        attempts=attempt,
        usage=_token_usage(sum((u for _, u in usages), Usage(0, 0, 0, 0))),
    )
    return explanation, usages


def _raw(finding: Finding) -> dict[str, Any]:
    return {
        "key": finding.key,
        "resource": finding.resource,
        "region": finding.region,
        "status": finding.status.value,
        "message": finding.message,
        "evidence": finding.evidence,
    }


def report_names(report: AuditReport, profile: ProviderProfile) -> tuple[str, ...]:
    """보고서 전체 finding의 이름. 다른 finding의 이름이 증적에서 참조되기 때문이다."""
    return Masker.for_values((_raw(f) for f in report.findings), profile.identifiers).names


def prepare_request(
    group: RuleGroup,
    lookup: SourceLookup,
    names: tuple[str, ...],
    profile: ProviderProfile,
) -> PreparedRequest:
    shown = group.findings[:MAX_FINDINGS_PER_REQUEST]
    raw = [_raw(f) for f in shown]
    masker = Masker(names, identifiers=profile.identifiers)
    masked: list[dict[str, Any]] = masker.mask(raw)
    require_masked(masker, shown, json.dumps(masked, ensure_ascii=False))

    allowed: set[tuple[SourceScheme, str]] = set()
    for finding in group.findings:
        if finding.mappings:
            allowed |= {("kisa", code) for code in finding.mappings.kisa}
            allowed |= {("isms_p", code) for code in finding.mappings.isms_p}
    sources = []
    for scheme, code in sorted(allowed):
        entry = lookup.entry(scheme, code)
        if entry is not None:
            sources.append(
                {"scheme": scheme, "code": code, "title": entry.title, "text": entry.text}
            )

    payload = {
        "rule": {
            "id": group.rule_id,
            "title": profile.rule_titles.get(group.rule_id, group.rule_id),
            "severity": group.findings[0].severity.value,
        },
        "findings": masked,
        "omitted_findings": len(group.findings) - len(shown),
        "sources": sources,
    }
    body = json.dumps(payload, ensure_ascii=False, indent=1, sort_keys=True)
    prompt = f"다음 룰의 finding을 해설한다.\n\n```json\n{body}\n```"
    return PreparedRequest(
        masker=masker,
        prompt=prompt,
        allowed=frozenset(allowed),
        masked_keys=frozenset(item["key"] for item in masked),
    )


def require_masked(masker: Masker, findings: Sequence[Finding], text: str) -> None:
    """보내기 직전 검사 (원칙 5, fail closed). `Masker.require_clean` 참고."""
    masker.require_clean(text, [f.resource for f in findings if f.resource != ACCOUNT_RESOURCE])


def check_draft(
    draft: RuleExplanationDraft, prepared: PreparedRequest, lookup: SourceLookup
) -> list[str]:
    problems: list[str] = []
    if not draft.citations:
        problems.append("인용이 없음. sources의 원문에서 근거 구절을 하나 이상 인용해야 함")
    for citation in draft.citations:
        if (citation.scheme, citation.code) not in prepared.allowed:
            problems.append(f"매핑에 없는 항목 인용: {citation.scheme} {citation.code}")
        elif not lookup.contains_quote(citation.scheme, citation.code, citation.quote):
            problems.append(
                f'원문에 없는 구절: {citation.scheme} {citation.code} "{citation.quote}"'
            )
        elif lookup.is_boilerplate(citation.scheme, citation.quote):
            problems.append(
                f"여러 항목에 공통인 형식 문구라 근거가 아님: {citation.scheme} {citation.code} "
                f'"{citation.quote}"'
            )
    for note in draft.resource_notes:
        if note.finding_key not in prepared.masked_keys:
            problems.append(f"findings에 없는 finding_key: {note.finding_key}")
    invented = prepared.masker.unknown_tokens(draft.model_dump_json())
    if invented:
        problems.append(f"주어지지 않은 자리표시자: {', '.join(sorted(invented))}")
    return problems


def _feedback(problems: list[str]) -> str:
    lines = "\n".join(f"- {p}" for p in problems)
    return f"\n\n이전 응답에서 다음 문제가 있었다. 고쳐서 처음부터 다시 답한다.\n{lines}"


def _token_usage(usage: Usage) -> TokenUsage:
    return TokenUsage(
        input_tokens=usage.input_tokens,
        output_tokens=usage.output_tokens,
        cache_read_input_tokens=usage.cache_read_input_tokens,
        cache_write_input_tokens=usage.cache_write_input_tokens,
    )
