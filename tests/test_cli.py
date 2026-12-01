"""CLI 테스트. moto와 임시 AWS 설정 파일만 쓴다 (tests/conftest.py)."""

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import boto3
import pytest
from moto import mock_aws
from typer.testing import CliRunner

from kompass import cli
from kompass.agent.llm import AgentTool
from kompass.cli import EXIT_FAIL_ON, EXIT_LLM, EXIT_SESSION, EXIT_SNAPSHOT, EXIT_USAGE, app
from kompass.core.masking import MaskingError
from kompass.core.models import (
    EvidenceReviewReport,
    ExplanationReport,
    InvestigationDraft,
    InvestigationFact,
    InvestigationNote,
    InvestigationReport,
    SourceEntry,
    SourceIndex,
)
from kompass.interpreter.llm import LLMError
from kompass.interpreter.sources import INDEX_ENV
from kompass.providers.aws.provider import aws_mappings
from kompass.reporters.html_reporter import extract_payload
from tests.agent.fakes import ScriptedAgent
from tests.conftest import AwsFiles
from tests.interpreter.fakes import (
    FakeProvider,
    ReviewProvider,
    cite_first_source,
    quote_first_line,
)

runner = CliRunner()
REGION = "ap-northeast-2"


@pytest.fixture
def aws(isolated_aws_env: AwsFiles) -> Iterator[None]:
    isolated_aws_env.config.write_text(f"[profile audit]\nregion = {REGION}\n", encoding="utf-8")
    isolated_aws_env.credentials.write_text(
        "[audit]\naws_access_key_id = testing\naws_secret_access_key = testing\n", encoding="utf-8"
    )
    with mock_aws():
        yield


@pytest.fixture
def store(tmp_path: Path) -> Path:
    return tmp_path / ".kompass"


@pytest.fixture(autouse=True)
def no_default_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # 현재 디렉터리의 kompass.yaml이 테스트에 섞이지 않게 한다
    monkeypatch.chdir(tmp_path)


def _open_ssh_group() -> None:
    ec2 = boto3.client("ec2", region_name=REGION)
    group = ec2.create_security_group(GroupName="open-ssh", Description="d")["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=group, IpProtocol="tcp", FromPort=22, ToPort=22, CidrIp="0.0.0.0/0"
    )


def _scan_args(store: Path, *extra: str) -> list[str]:
    return [
        "aws", "scan",
        "--profile", "audit",
        "--regions", REGION,
        "--service", "ec2",
        "--service", "cloudtrail",
        "--store", str(store),
        *extra,
    ]  # fmt: skip


# --- 기본 ---


def test_help_lists_commands() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for command in ("collect", "evaluate", "scan"):
        assert command in result.output


def test_version_prints_package_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.output.startswith("kompass ")


# --- scan ---


def test_scan_writes_findings_and_summary(aws: None, store: Path) -> None:
    result = runner.invoke(app, _scan_args(store))
    assert result.exit_code == 0, result.output
    assert "점검 계정: 123456789012" in result.output
    assert "호출자: arn:aws:sts::123456789012:" in result.output
    assert "수집 ec2: 수집 실패 0건" in result.output
    assert "SG-001" in result.output
    assert "건너뛴 룰" in result.output  # s3·iam을 수집하지 않았으므로
    [findings] = (store / "findings" / "aws" / "123456789012").glob("*.findings.json")
    report = json.loads(findings.read_text(encoding="utf-8"))
    assert report["scope_id"] == "123456789012" and report["provider"] == "aws"
    assert {f["rule_id"] for f in report["findings"]} >= {"CT-001", "SG-001", "VPC-001"}


def test_fail_findings_exit_zero_by_default(aws: None, store: Path) -> None:
    _open_ssh_group()
    assert runner.invoke(app, _scan_args(store)).exit_code == 0


def test_fail_on_fail_exits_one(aws: None, store: Path) -> None:
    _open_ssh_group()
    result = runner.invoke(app, _scan_args(store, "--fail-on", "fail"))
    assert result.exit_code == EXIT_FAIL_ON


def test_regions_accept_commas(aws: None, store: Path) -> None:
    result = runner.invoke(
        app,
        ["aws", "collect", "--profile", "audit", "--regions", f"{REGION},us-east-1",
         "--service", "ec2", "--store", str(store)],
    )  # fmt: skip
    assert result.exit_code == 0, result.output
    assert "점검 리전: 2개" in result.output


def test_custom_output_path(aws: None, store: Path, tmp_path: Path) -> None:
    output = tmp_path / "out" / "result.findings.json"
    result = runner.invoke(app, _scan_args(store, "--output", str(output)))
    assert result.exit_code == 0, result.output
    assert output.is_file()


# --- collect + evaluate ---


def test_evaluate_latest_scan(aws: None, store: Path) -> None:
    collected = runner.invoke(
        app, ["aws", "collect", "--profile", "audit", "--regions", REGION, "--service", "ec2",
              "--store", str(store)],
    )  # fmt: skip
    assert collected.exit_code == 0, collected.output
    result = runner.invoke(app, ["evaluate", "--store", str(store)])
    assert result.exit_code == 0, result.output
    assert "점검: " in result.output
    assert "판정 기준: 기본값" in result.output


@pytest.mark.parametrize(
    ("text", "legacy"),
    [
        ("aws:\n  ec2:\n    admin_ports: [2222]\n", False),
        # 이전 버전의 모양도 같은 결과를 내고, aws: 아래로 옮기라고 안내만 한다 (ADR-057)
        ("ec2:\n  admin_ports: [2222]\n", True),
    ],
)
def test_evaluate_uses_config_file(
    aws: None, store: Path, tmp_path: Path, text: str, legacy: bool
) -> None:
    config = tmp_path / "kompass.yaml"
    config.write_text(text, encoding="utf-8")
    result = runner.invoke(app, _scan_args(store))
    assert result.exit_code == 0
    assert "판정 기준: kompass.yaml" in result.output  # 현재 디렉터리의 kompass.yaml
    assert ("aws: 아래로 옮겨 주십시오" in result.output) is legacy
    [findings] = (store / "findings" / "aws" / "123456789012").glob("*.findings.json")
    report = json.loads(findings.read_text(encoding="utf-8"))
    # 판정 결과에 남는 기준값은 AWS 기준값 그대로다 (형식이 바뀌기 전과 같은 모양)
    assert report["settings"]["ec2"]["admin_ports"] == [2222]
    assert "aws" not in report["settings"] and "llm" not in report["settings"]


# --- 오류 ---


def test_unknown_profile_is_session_error(aws: None, store: Path) -> None:
    result = runner.invoke(app, ["aws", "collect", "--profile", "nope", "--store", str(store)])
    assert result.exit_code == EXIT_SESSION
    assert "nope" in result.output


def test_unparsable_aws_config_is_session_error(
    aws: None, isolated_aws_env: AwsFiles, store: Path
) -> None:
    # 트레이스백이 아니라 안내 메시지와 세션 오류 코드로 끝나야 한다
    config = isolated_aws_env.config
    config.write_text("@'\n" + config.read_text(encoding="utf-8"), encoding="utf-8")
    result = runner.invoke(app, ["aws", "collect", "--profile", "audit", "--store", str(store)])
    assert result.exit_code == EXIT_SESSION
    assert "AWS 설정 파일을 읽을 수 없습니다" in result.output


def test_account_mismatch_is_session_error(aws: None, store: Path) -> None:
    result = runner.invoke(
        app,
        [
            "aws",
            "collect",
            "--profile",
            "audit",
            "--account-id",
            "999999999999",
            "--store",
            str(store),
        ],
    )
    assert result.exit_code == EXIT_SESSION


def test_bad_config_stops_before_aws(store: Path, tmp_path: Path) -> None:
    # aws 픽스처 없이도 실패해야 한다: 설정 오류는 AWS 호출 전에 드러난다
    config = tmp_path / "bad.yaml"
    config.write_text("ec2:\n  admin_port: [22]\n", encoding="utf-8")
    result = runner.invoke(app, _scan_args(store, "--config", str(config)))
    assert result.exit_code == EXIT_USAGE
    assert "admin_port" in result.output


def test_unknown_service_is_usage_error(aws: None, store: Path) -> None:
    result = runner.invoke(
        app, ["aws", "collect", "--profile", "audit", "--service", "kms", "--store", str(store)]
    )
    assert result.exit_code == EXIT_USAGE


def test_evaluate_without_scans(store: Path) -> None:
    result = runner.invoke(app, ["evaluate", "--store", str(store)])
    assert result.exit_code == EXIT_SNAPSHOT


def test_evaluate_incomplete_scan(store: Path) -> None:
    incomplete = store / "snapshots" / "aws" / "123456789012" / "20261014T000000Z-abcd"
    incomplete.mkdir(parents=True)
    result = runner.invoke(app, ["evaluate", "--scan", str(incomplete), "--store", str(store)])
    assert result.exit_code == EXIT_SNAPSHOT


# --- report ---


def test_scan_with_reports(aws: None, store: Path) -> None:
    result = runner.invoke(app, _scan_args(store, "--report", "md", "--report", "xlsx"))
    assert result.exit_code == 0, result.output
    reports = store / "aws-123456789012"
    assert len(list(reports.glob("*.md"))) == 1
    assert len(list(reports.glob("*.xlsx"))) == 1
    md = next(reports.glob("*.md")).read_text(encoding="utf-8")
    assert "## KISA 항목별 결과" in md


def test_report_from_latest_findings(aws: None, store: Path) -> None:
    assert runner.invoke(app, _scan_args(store)).exit_code == 0
    result = runner.invoke(app, ["report", "--store", str(store), "--format", "json"])
    assert result.exit_code == 0, result.output
    assert "판정 결과: " in result.output
    [report] = (store / "aws-123456789012").glob("*.report.json")
    data = json.loads(report.read_text(encoding="utf-8"))
    assert len(data["kisa_items"]) == 19


def test_report_defaults_to_md_and_xlsx(aws: None, store: Path) -> None:
    assert runner.invoke(app, _scan_args(store)).exit_code == 0
    assert runner.invoke(app, ["report", "--store", str(store)]).exit_code == 0
    suffixes = sorted(p.suffix for p in (store / "aws-123456789012").iterdir())
    assert suffixes == [".md", ".xlsx"]


def test_report_without_findings(store: Path) -> None:
    result = runner.invoke(app, ["report", "--store", str(store)])
    assert result.exit_code == EXIT_SNAPSHOT


def test_report_refuses_tampered_snapshot(aws: None, store: Path) -> None:
    # 증적(스냅샷)이 판정 후 바뀌었으면 보고서를 만들지 않는다
    assert runner.invoke(app, _scan_args(store)).exit_code == 0
    [snapshot] = (store / "snapshots" / "aws" / "123456789012").glob("*/ec2.json")
    snapshot.write_text(snapshot.read_text(encoding="utf-8") + " ", encoding="utf-8")
    result = runner.invoke(app, ["report", "--store", str(store)])
    assert result.exit_code == EXIT_SNAPSHOT


def test_unknown_report_format_is_usage_error(aws: None, store: Path) -> None:
    result = runner.invoke(app, ["report", "--store", str(store), "--format", "pdf"])
    assert result.exit_code == EXIT_USAGE


# --- explain ---


@pytest.fixture
def source_index(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    mappings = aws_mappings()
    index = SourceIndex(
        built_at=datetime(2026, 10, 14, tzinfo=UTC),
        documents={},
        kisa={
            code: SourceEntry(title=item.title, page=1, text=f"KISA {code} 원문 구절이다.")
            for code, item in mappings.kisa_items.items()
        },
        isms_p={
            code: SourceEntry(title=name, page=1, text=f"ISMS-P {code} 원문 구절이다.")
            for code, name in mappings.isms_p_controls.items()
        },
    )
    path = tmp_path / "index.json"
    path.write_text(index.model_dump_json(), encoding="utf-8")
    monkeypatch.setenv(INDEX_ENV, str(path))
    return path


@pytest.fixture
def fake_llm(monkeypatch: pytest.MonkeyPatch) -> FakeProvider:
    provider = FakeProvider(cite_first_source)
    monkeypatch.setattr("kompass.cli.make_provider", lambda settings: provider)
    return provider


def _scanned(store: Path) -> None:
    _open_ssh_group()
    assert runner.invoke(app, _scan_args(store)).exit_code == 0


def test_explain_dry_run_sends_no_explanation_request(
    aws: None, store: Path, source_index: Path, fake_llm: FakeProvider
) -> None:
    _scanned(store)
    result = runner.invoke(app, ["explain", "--store", str(store), "--dry-run"])
    assert result.exit_code == 0, result.output
    assert "해설 대상: 룰" in result.output and "입력 토큰" in result.output
    assert fake_llm.calls == [] and fake_llm.count_calls > 0
    assert not (store / "explanations").exists()


def test_explain_writes_file_and_reports(
    aws: None, store: Path, source_index: Path, fake_llm: FakeProvider
) -> None:
    _scanned(store)
    result = runner.invoke(app, ["explain", "--store", str(store), "--yes", "--report", "md"])
    assert result.exit_code == 0, result.output
    assert "해설 SG-001" in result.output and "검증됨" in result.output
    [path] = (store / "explanations").rglob("*.explanations.json")
    explained = ExplanationReport.model_validate_json(path.read_text(encoding="utf-8"))
    assert {e.rule_id for e in explained.explanations} >= {"SG-001"}
    assert all(e.verified for e in explained.explanations)
    [md] = store.rglob("*.md")
    assert "## AI 해설 (참고)" in md.read_text(encoding="utf-8")


def test_explain_asks_before_spending(
    aws: None, store: Path, source_index: Path, fake_llm: FakeProvider
) -> None:
    _scanned(store)
    result = runner.invoke(app, ["explain", "--store", str(store)], input="n\n")
    assert result.exit_code == 0
    assert "취소했습니다" in result.output and fake_llm.calls == []


def test_report_attaches_existing_explanations(
    aws: None, store: Path, source_index: Path, fake_llm: FakeProvider
) -> None:
    _scanned(store)
    assert runner.invoke(app, ["explain", "--store", str(store), "--yes"]).exit_code == 0
    result = runner.invoke(app, ["report", "--store", str(store), "--format", "md"])
    assert result.exit_code == 0
    [md] = store.rglob("*.md")
    assert "## AI 해설 (참고)" in md.read_text(encoding="utf-8")


def test_report_warns_about_stale_explanations(
    aws: None, store: Path, source_index: Path, fake_llm: FakeProvider
) -> None:
    _scanned(store)
    assert runner.invoke(app, ["explain", "--store", str(store), "--yes"]).exit_code == 0
    [scan_dir] = (store / "snapshots").glob("*/*/*")
    evaluate = ["evaluate", "--store", str(store), "--scan", str(scan_dir)]
    assert runner.invoke(app, evaluate).exit_code == 0  # 다시 판정
    result = runner.invoke(app, ["report", "--store", str(store), "--format", "md"])
    assert result.exit_code == 0
    assert "kompass explain을 다시 실행해 주십시오" in result.output
    [md] = store.rglob("*.md")
    assert "## AI 해설" not in md.read_text(encoding="utf-8")


def test_explain_all_failed_exit_code(
    aws: None, store: Path, source_index: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _scanned(store)
    provider = FakeProvider(lambda payload, attempt: LLMError("인증 실패"))
    monkeypatch.setattr("kompass.cli.make_provider", lambda settings: provider)
    result = runner.invoke(app, ["explain", "--store", str(store), "--yes"])
    assert result.exit_code == EXIT_LLM
    assert "인증 실패" in result.output


def test_explain_without_index_is_usage_error(
    aws: None, store: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_llm: FakeProvider
) -> None:
    _scanned(store)
    monkeypatch.setenv(INDEX_ENV, str(tmp_path / "missing.json"))
    result = runner.invoke(app, ["explain", "--store", str(store), "--yes"])
    assert result.exit_code == EXIT_USAGE
    assert "build_source_index" in result.output


def test_explain_without_api_key_is_usage_error(
    aws: None, store: Path, source_index: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _scanned(store)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    result = runner.invoke(app, ["explain", "--store", str(store), "--yes"])
    assert result.exit_code == EXIT_USAGE
    assert "ANTHROPIC_API_KEY" in result.output


def test_explain_includes_assessment_by_default(
    aws: None, store: Path, source_index: Path, fake_llm: FakeProvider
) -> None:
    _scanned(store)
    result = runner.invoke(app, ["explain", "--store", str(store), "--yes", "--report", "md"])
    assert result.exit_code == 0, result.output
    assert "종합 평가: 검증됨" in result.output and len(fake_llm.assessment_calls) == 1
    [md] = store.rglob("*.md")
    assert "### 종합 위험 평가 — 참조 검증됨" in md.read_text(encoding="utf-8")


def test_explain_without_assessment(
    aws: None, store: Path, source_index: Path, fake_llm: FakeProvider
) -> None:
    _scanned(store)
    result = runner.invoke(app, ["explain", "--store", str(store), "--yes", "--no-assessment"])
    assert result.exit_code == 0, result.output
    assert fake_llm.assessment_calls == [] and "종합 평가" not in result.output


def test_assessment_only_reuses_saved_explanations(
    aws: None, store: Path, source_index: Path, fake_llm: FakeProvider
) -> None:
    _scanned(store)
    args = ["explain", "--store", str(store), "--yes"]
    assert runner.invoke(app, [*args, "--no-assessment"]).exit_code == 0
    explained_calls = len(fake_llm.calls)
    result = runner.invoke(app, [*args, "--assessment-only", "--report", "md"])
    assert result.exit_code == 0, result.output
    assert len(fake_llm.calls) == explained_calls  # 룰별 해설은 다시 요청하지 않는다
    assert len(fake_llm.assessment_calls) == 1 and "종합 평가: 검증됨" in result.output
    [path] = (store / "explanations").rglob("*.explanations.json")
    saved = ExplanationReport.model_validate_json(path.read_text(encoding="utf-8"))
    assert saved.assessment is not None and saved.explanations
    [md] = store.rglob("*.md")
    assert "### 종합 위험 평가" in md.read_text(encoding="utf-8")


def test_assessment_only_needs_saved_explanations(
    aws: None, store: Path, source_index: Path, fake_llm: FakeProvider
) -> None:
    _scanned(store)
    result = runner.invoke(app, ["explain", "--store", str(store), "--yes", "--assessment-only"])
    assert result.exit_code == EXIT_USAGE
    assert "저장된 해설이 없습니다" in result.output and fake_llm.assessment_calls == []


def test_assessment_only_conflicts_with_no_assessment(store: Path) -> None:
    result = runner.invoke(
        app, ["explain", "--store", str(store), "--assessment-only", "--no-assessment"]
    )
    assert result.exit_code == EXIT_USAGE and "함께 쓸 수 없습니다" in result.output


# --- 추가 조사 ---


def _investigate_sg(
    payload: dict[str, Any], tools: dict[str, AgentTool]
) -> InvestigationDraft | None:
    if payload["rule"]["id"] != "SG-001":
        return None  # 다른 룰은 결과 없이 끝난 것으로 둔다
    first = payload["findings"][0]
    result = json.loads(
        tools["ec2_interfaces_for_security_group"].call(
            {"group_id": first["resource"], "region": first["region"]}
        )
    )
    return InvestigationDraft(
        summary="연결된 인터페이스 확인",
        facts=[InvestigationFact(statement="인터페이스 조회함", call_ids=[result["call_id"]])],
        finding_notes=[InvestigationNote(finding_key=first["key"], note="사용 여부 확인 필요")],
        open_questions=[],
    )


@pytest.fixture
def fake_agent(monkeypatch: pytest.MonkeyPatch) -> ScriptedAgent:
    agent = ScriptedAgent(_investigate_sg)
    monkeypatch.setattr("kompass.cli.make_agent_provider", lambda settings: agent)
    return agent


def test_investigate_dry_run_calls_nothing(
    aws: None, store: Path, fake_agent: ScriptedAgent
) -> None:
    _scanned(store)
    result = runner.invoke(app, ["aws", "investigate", "--store", str(store), "--dry-run"])
    assert result.exit_code == 0, result.output
    assert "조사 대상: 룰" in result.output and "SG-001" not in result.output
    assert fake_agent.tasks == []
    assert not (store / "investigations").exists()


def test_investigate_writes_file_and_reports(
    aws: None, store: Path, fake_agent: ScriptedAgent
) -> None:
    _scanned(store)
    args = [
        "aws",
        "investigate",
        "--store",
        str(store),
        "--profile",
        "audit",
        "--yes",
        "--report",
        "md",
    ]
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    assert "조사 SG-001" in result.output and "근거 검증됨 1" in result.output
    [path] = (store / "investigations").rglob("*.investigation.json")
    report = InvestigationReport.model_validate_json(path.read_text(encoding="utf-8"))
    [investigation] = report.investigations
    assert investigation.rule_id == "SG-001" and investigation.verified
    assert investigation.tool_calls[0].tool == "ec2_interfaces_for_security_group"
    [md] = store.rglob("*.md")
    assert "## 추가 조사 (참고)" in md.read_text(encoding="utf-8")


def test_investigate_asks_before_spending(
    aws: None, store: Path, fake_agent: ScriptedAgent
) -> None:
    _scanned(store)
    result = runner.invoke(app, ["aws", "investigate", "--store", str(store)], input="n\n")
    assert result.exit_code == 0
    assert "취소했습니다" in result.output and fake_agent.tasks == []


def test_investigate_all_failed_exit_code(
    aws: None, store: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _scanned(store)
    agent = ScriptedAgent(lambda payload, tools: None)
    monkeypatch.setattr("kompass.cli.make_agent_provider", lambda settings: agent)
    args = ["aws", "investigate", "--store", str(store), "--profile", "audit", "--yes"]
    result = runner.invoke(app, args)
    assert result.exit_code == EXIT_LLM
    assert "조사 실패" in result.output


def test_investigate_rejects_other_account(
    aws: None, store: Path, fake_agent: ScriptedAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    _scanned(store)
    monkeypatch.setenv("MOTO_ACCOUNT_ID", "999999999999")  # 판정 때와 다른 계정의 자격증명
    args = ["aws", "investigate", "--store", str(store), "--profile", "audit", "--yes"]
    result = runner.invoke(app, args)
    assert result.exit_code == EXIT_SESSION
    assert fake_agent.tasks == []


# --- 증적 요청서 ---


def test_evidence_writes_request_workbook(aws: None, store: Path) -> None:
    _scanned(store)
    result = runner.invoke(app, ["evidence", "--store", str(store)])
    assert result.exit_code == 0, result.output
    assert "증적 요청: KISA 항목" in result.output and "초안입니다" not in result.output
    [path] = store.rglob("*.evidence.xlsx")
    assert path.parent == store / "aws-123456789012"
    assert f"요청서: {path}" in result.output.replace("\n", "")


def test_evidence_is_also_a_report_format(aws: None, store: Path) -> None:
    _scanned(store)
    result = runner.invoke(app, ["report", "--store", str(store), "--format", "evidence"])
    assert result.exit_code == 0, result.output
    assert len(list(store.rglob("*.evidence.xlsx"))) == 1


def test_report_html_format(aws: None, store: Path) -> None:
    _scanned(store)
    result = runner.invoke(app, ["report", "--store", str(store), "--format", "html"])
    assert result.exit_code == 0, result.output
    [path] = (store / "aws-123456789012").glob("*.html")
    payload = extract_payload(path.read_text(encoding="utf-8"))
    assert payload["report"]["scan"]["scope_id"] == "123456789012"


def test_report_open_calls_browser(aws: None, store: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    opened: list[Path] = []
    monkeypatch.setattr(cli, "open_in_browser", lambda p: opened.append(p) or True)
    _scanned(store)
    args = ["report", "--store", str(store), "--format", "html", "--open"]
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    [path] = (store / "aws-123456789012").glob("*.html")
    assert opened == [path]


def test_report_open_without_html_does_not_open(
    aws: None, store: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    opened: list[Path] = []
    monkeypatch.setattr(cli, "open_in_browser", lambda p: opened.append(p) or True)
    _scanned(store)
    result = runner.invoke(app, ["report", "--store", str(store), "--format", "md", "--open"])
    assert result.exit_code == 0, result.output
    assert opened == []
    assert "--open은 HTML 보고서를 만들 때만" in result.output


def test_report_open_failure_warns(aws: None, store: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "open_in_browser", lambda p: False)
    _scanned(store)
    args = ["report", "--store", str(store), "--format", "html", "--open"]
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    assert "브라우저를 열지 못했습니다" in result.output
    [path] = (store / "aws-123456789012").glob("*.html")
    assert str(path) in result.output.replace("\n", "")


def test_evidence_without_findings(store: Path) -> None:
    result = runner.invoke(app, ["evidence", "--store", str(store)])
    assert result.exit_code == EXIT_SNAPSHOT


# --- MCP 서버 ---


def test_mcp_serves_session_without_stdout_noise(
    aws: None, store: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _scanned(store)
    served: list[Any] = []
    monkeypatch.setattr("kompass.cli.serve_stdio", served.append)
    result = runner.invoke(app, ["aws", "mcp", "--store", str(store), "--profile", "audit"])
    assert result.exit_code == 0, result.output
    assert result.stdout == ""  # 표준 출력은 MCP 통신 전용이다
    assert "MCP 서버: 계정 123456789012" in result.stderr
    [server] = served
    assert server.name == "kompass"


def test_mcp_rejects_other_account(aws: None, store: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _scanned(store)
    served: list[Any] = []
    monkeypatch.setattr("kompass.cli.serve_stdio", served.append)
    monkeypatch.setenv("MOTO_ACCOUNT_ID", "999999999999")
    result = runner.invoke(app, ["aws", "mcp", "--store", str(store), "--profile", "audit"])
    assert result.exit_code == EXIT_SESSION and served == []
    assert result.stdout == ""


# --- 증적 검토 (ADR-049) ---


@pytest.fixture
def review_llm(monkeypatch: pytest.MonkeyPatch) -> ReviewProvider:
    provider = ReviewProvider(quote_first_line)
    monkeypatch.setattr("kompass.cli.make_provider", lambda settings: provider)
    return provider


@pytest.fixture
def evidence_dir(tmp_path: Path) -> Path:
    root = tmp_path / "evidence"
    (root / "CA-09-1").mkdir(parents=True)
    (root / "CA-09-1" / "검토 기록.txt").write_text(
        "보안그룹 검토 기록\n2026-09-30 검토자 홍길동 (hong@corp.example)\n", encoding="utf-8"
    )
    (root / "CA-09-2").mkdir()
    (root / "CA-09-2" / "scan.png").write_bytes(b"\x89PNG")
    (root / "misc").mkdir()
    return root


def _review_args(store: Path, evidence_dir: Path, terms: Path, *extra: str) -> list[str]:
    return ["review-evidence", "--store", str(store), "--dir", str(evidence_dir),
            "--terms", str(terms), *extra]  # fmt: skip


@pytest.fixture
def terms_file(tmp_path: Path) -> Path:
    path = tmp_path / "terms.txt"
    path.write_text("홍길동\n", encoding="utf-8")
    return path


def test_review_evidence_dry_run_writes_preview_only(
    aws: None, store: Path, source_index: Path, review_llm: ReviewProvider,
    evidence_dir: Path, terms_file: Path,
) -> None:  # fmt: skip
    _scanned(store)
    result = runner.invoke(app, _review_args(store, evidence_dir, terms_file, "--dry-run"))
    assert result.exit_code == 0, result.output
    assert "검토 대상: 요청 1개, 문서 1개" in result.output
    assert "가린 값: EMAIL 1, TERM 1" in result.output
    assert "사람이 검토할 파일: CA-09-2/scan.png" in result.output
    assert "요청 ID 폴더가 아니어서 읽지 않음: misc" in result.output
    assert review_llm.calls == [] and review_llm.count_calls == 1
    [preview] = (store / "evidence-reviews").rglob("*.evidence-preview.md")
    text = preview.read_text(encoding="utf-8")
    assert "MASKED_TERM_1" in text and "홍길동" not in text and "hong@corp.example" not in text
    assert not list((store / "evidence-reviews").rglob("*.evidence-review.json"))


def test_review_evidence_writes_review_file(
    aws: None, store: Path, source_index: Path, review_llm: ReviewProvider,
    evidence_dir: Path, terms_file: Path,
) -> None:  # fmt: skip
    _scanned(store)
    result = runner.invoke(app, _review_args(store, evidence_dir, terms_file, "--yes"))
    assert result.exit_code == 0, result.output
    assert "검토 CA-09-1" in result.output and "발췌 검증됨 1" in result.output
    [path] = (store / "evidence-reviews").rglob("*.evidence-review.json")
    review = EvidenceReviewReport.model_validate_json(path.read_text(encoding="utf-8"))
    assert [r.request_id for r in review.reviews] == ["CA-09-1"]
    assert "홍길동" in review.reviews[0].review.facts[0].excerpt  # 복원된 값
    assert [u.path for u in review.unreadable] == ["CA-09-2/scan.png"]
    assert "홍길동" not in review_llm.calls[0][1]


def test_review_evidence_asks_and_warns_without_terms(
    aws: None, store: Path, source_index: Path, review_llm: ReviewProvider, evidence_dir: Path
) -> None:
    _scanned(store)
    args = ["review-evidence", "--store", str(store), "--dir", str(evidence_dir)]
    result = runner.invoke(app, args, input="n\n")
    assert result.exit_code == 0
    assert "마스킹 사전이 없습니다" in result.output
    assert "확인하셨습니까?" in result.output and "취소했습니다" in result.output
    assert review_llm.calls == []


def test_review_evidence_missing_folder_is_usage_error(
    aws: None, store: Path, source_index: Path, review_llm: ReviewProvider, tmp_path: Path
) -> None:
    _scanned(store)
    args = ["review-evidence", "--store", str(store), "--dir", str(tmp_path / "nope")]
    result = runner.invoke(app, args)
    assert result.exit_code == EXIT_USAGE and "증적 폴더가 없습니다" in result.output


def test_review_evidence_without_readable_files_sends_nothing(
    aws: None, store: Path, source_index: Path, review_llm: ReviewProvider,
    tmp_path: Path, terms_file: Path,
) -> None:  # fmt: skip
    _scanned(store)
    root = tmp_path / "only-scans"
    (root / "CA-09-1").mkdir(parents=True)
    (root / "CA-09-1" / "a.png").write_bytes(b"x")
    result = runner.invoke(app, _review_args(store, root, terms_file, "--yes"))
    assert result.exit_code == 0, result.output
    assert "검토할 것이 없습니다" in result.output and review_llm.calls == []


def test_review_evidence_all_blocked_by_masking_exit_code(
    aws: None, store: Path, source_index: Path, review_llm: ReviewProvider,
    evidence_dir: Path, terms_file: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    def blocked(*args: Any, **kwargs: Any) -> Any:
        raise MaskingError("일부만 가려진 값")

    monkeypatch.setattr("kompass.interpreter.evidence_reviewer.prepare_review", blocked)
    _scanned(store)
    result = runner.invoke(app, _review_args(store, evidence_dir, terms_file, "--yes"))
    assert result.exit_code == EXIT_LLM
    assert "보내지 않을 요청: CA-09-1" in result.output
    assert "마스킹 검증을 통과한 요청이 없어" in result.output
    assert "검토할 것이 없습니다" not in result.output and review_llm.calls == []


def test_review_evidence_all_failed_exit_code(
    aws: None, store: Path, source_index: Path, monkeypatch: pytest.MonkeyPatch,
    evidence_dir: Path, terms_file: Path,
) -> None:  # fmt: skip
    provider = ReviewProvider(lambda payload, attempt: LLMError("Claude API 호출 실패"))
    monkeypatch.setattr("kompass.cli.make_provider", lambda settings: provider)
    _scanned(store)
    result = runner.invoke(app, _review_args(store, evidence_dir, terms_file, "--yes"))
    assert result.exit_code == EXIT_LLM
    assert "CA-09-1 검토 실패" in result.output


def test_review_evidence_report_includes_review_section(
    aws: None, store: Path, source_index: Path, review_llm: ReviewProvider,
    evidence_dir: Path, terms_file: Path,
) -> None:  # fmt: skip
    _scanned(store)
    args = _review_args(store, evidence_dir, terms_file, "--yes", "--report", "md")
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    [md] = (store / "aws-123456789012").glob("*.md")
    text = md.read_text(encoding="utf-8")
    assert "## 증적 검토 (참고)" in text and "### CA-09-1 — 발췌 검증됨" in text
    # 나중에 report만 다시 만들어도 저장된 검토가 붙는다
    md.unlink()
    assert runner.invoke(app, ["report", "--store", str(store), "--format", "md"]).exit_code == 0
    [md] = (store / "aws-123456789012").glob("*.md")
    assert "## 증적 검토 (참고)" in md.read_text(encoding="utf-8")


# --- 공급자 하위 명령·예전 명령 별칭·점검 대상 (ADR-057) ---


def test_help_groups_provider_commands_and_aliases() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "aws" in result.output and "예전 명령 (별칭)" in result.output
    sub = runner.invoke(app, ["aws", "--help"])
    for command in ("collect", "scan", "investigate", "mcp"):
        assert command in sub.output


def _rows(store: Path) -> set[tuple[str, str, str]]:
    [path] = (store / "findings" / "aws" / "123456789012").glob("*.findings.json")
    data = json.loads(path.read_text(encoding="utf-8"))
    return {(f["rule_id"], f["status"], f["resource"]) for f in data["findings"]}


def test_old_top_level_scan_is_an_alias_with_same_result(aws: None, tmp_path: Path) -> None:
    _open_ssh_group()
    new, old = tmp_path / "new", tmp_path / "old"
    assert runner.invoke(app, _scan_args(new)).exit_code == 0
    result = runner.invoke(app, _scan_args(old)[1:])  # "aws" 없이 예전 명령으로
    assert result.exit_code == 0, result.output
    assert "다음부터는 `kompass aws scan`을 사용해 주십시오" in result.output
    assert _rows(old) == _rows(new)


def _scanned_twice(store: Path) -> None:
    """같은 점검 결과를 다른 계정(가짜 대상) 아래에도 두어 대상이 둘인 저장소를 만든다."""
    import shutil

    _scanned(store)
    for kind in ("findings", "snapshots"):
        source = store / kind / "aws" / "123456789012"
        shutil.copytree(source, store / kind / "aws" / "210987654321")


def test_report_requires_target_when_several(aws: None, store: Path) -> None:
    _scanned_twice(store)
    result = runner.invoke(app, ["report", "--store", str(store)])
    assert result.exit_code == EXIT_USAGE
    assert "aws-123456789012, aws-210987654321" in result.output
    for args in (["--target", "aws-123456789012"], ["--account-id", "123456789012"]):
        chosen = runner.invoke(app, ["report", "--store", str(store), "--format", "json", *args])
        assert chosen.exit_code == 0, chosen.output
        assert "findings" in chosen.output and "123456789012" in chosen.output


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--target", "aws-1", "--account-id", "123456789012"], "함께 쓸 수 없습니다"),
        (["--target", "123456789012"], "<공급자>-<대상 ID>"),
    ],
)
def test_bad_target_options_are_usage_errors(store: Path, args: list[str], message: str) -> None:
    result = runner.invoke(app, ["report", "--store", str(store), *args])
    assert result.exit_code == EXIT_USAGE
    assert message in result.output


def _as_other_provider(store: Path) -> tuple[Path, Path]:
    """점검·판정 결과를 다른 공급자(azure)의 것으로 바꿔 둔다. 스냅샷 해시는 그대로다."""
    [scan_dir] = (store / "snapshots" / "aws" / "123456789012").iterdir()
    target = store / "snapshots" / "azure" / "sub-1" / scan_dir.name
    target.parent.mkdir(parents=True)
    scan_dir.rename(target)
    manifest = json.loads((target / "scan.json").read_text(encoding="utf-8"))
    manifest.update(provider="azure", scope_id="sub-1")
    (target / "scan.json").write_text(json.dumps(manifest), encoding="utf-8")
    [findings] = (store / "findings" / "aws" / "123456789012").glob("*.findings.json")
    data = json.loads(findings.read_text(encoding="utf-8"))
    data.update(provider="azure", scope_id="sub-1")
    moved = store / "findings" / "azure" / "sub-1" / findings.name
    moved.parent.mkdir(parents=True)
    moved.write_text(json.dumps(data), encoding="utf-8")
    findings.unlink()
    return target, moved


def test_aws_commands_refuse_other_provider_results(aws: None, store: Path) -> None:
    _scanned(store)
    scan_dir, findings = _as_other_provider(store)
    for command in ("investigate", "mcp"):
        args = ["aws", command, "--store", str(store), "--findings", str(findings)]
        result = runner.invoke(app, [*args, "--dry-run"] if command == "investigate" else args)
        assert result.exit_code == EXIT_USAGE, result.output
        assert f"kompass azure {command}" in result.output
    # 이 버전이 모르는 공급자의 점검은 판정하지 않는다
    result = runner.invoke(app, ["evaluate", "--store", str(store), "--scan", str(scan_dir)])
    assert result.exit_code == EXIT_SNAPSHOT
    assert "지원하지 않는 공급자" in result.output
