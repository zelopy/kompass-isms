"""실행 흐름(collect → evaluate → 결과 파일)과 설정 파일 로드 테스트. moto만 쓴다."""

import json
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

from kompass.config import ConfigError, load_settings
from kompass.core.models import EvaluationReport, Finding, Severity, Status
from kompass.core.snapshots import SnapshotStore, Target
from kompass.pipeline import (
    attach_explanations,
    collect,
    default_explanations_path,
    default_findings_path,
    evaluate_scan,
    exceeds,
    make_report,
    write_report,
)
from kompass.providers.aws.collectors.iam import IamCollector
from kompass.providers.aws.guard import read_only_session
from kompass.providers.aws.provider import COLLECTORS
from kompass.providers.aws.session import ScanContext
from kompass.providers.aws.settings import AwsSettings
from kompass.providers.registry import AWS, default_settings, settings_models

ACCOUNT = "123456789012"
HOME = "ap-northeast-2"


@pytest.fixture
def aws() -> Iterator[None]:
    with mock_aws():
        yield


def _scan() -> ScanContext:
    return ScanContext(
        session=read_only_session(),
        account_id=ACCOUNT,
        partition="aws",
        caller_arn=f"arn:aws:iam::{ACCOUNT}:user/security_manager",
        home_region=HOME,
        regions=(HOME,),
        enabled_regions=(HOME,),
    )


@pytest.fixture
def store(tmp_path: Path) -> SnapshotStore:
    return SnapshotStore(tmp_path / ".kompass")


# --- collect → evaluate ---


def test_collect_and_evaluate_selected_services(aws: None, store: SnapshotStore) -> None:
    boto3.client("ec2", region_name=HOME)  # 기본 VPC·SG는 moto가 만든다
    seen: list[str] = []
    result = collect(AWS, _scan(), store, ["ec2"], on_service=lambda s, _: seen.append(s))
    assert seen == ["ec2"]
    assert result.errors_by_service == {"ec2": 0}

    manifest, report = evaluate_scan(AWS, result.scan_path, default_settings())
    assert manifest.scan_id == report.scan_id
    assert report.scope_id == ACCOUNT and report.provider == "aws"
    assert {f.rule_id for f in report.findings} >= {"SG-001", "VPC-001"}
    assert "CT-001" in report.skipped_rules  # 수집하지 않은 서비스는 PASS가 아니라 건너뜀
    assert report.settings["ec2"]["admin_ports"] == [22, 3389]
    assert "llm" not in report.settings  # LLM 설정은 판정 기준값이 아니다


def test_collect_all_services_by_default(
    aws: None, store: SnapshotStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 자격증명 보고서 생성 대기를 테스트에서 실제로 기다리지 않는다
    monkeypatch.setitem(COLLECTORS, "iam", lambda: IamCollector(sleep=lambda _: None))
    result = collect(AWS, _scan(), store)
    _, report = evaluate_scan(AWS, result.scan_path, default_settings())
    assert set(result.errors_by_service) == {
        "backup",
        "cloudtrail",
        "ec2",
        "elb",
        "guardduty",
        "iam",
        "logs",
        "rds",
        "s3",
    }
    assert report.skipped_rules == ()


def test_unknown_service_rejected(aws: None, store: SnapshotStore) -> None:
    with pytest.raises(ValueError, match="kms"):
        collect(AWS, _scan(), store, ["kms"])


def test_report_round_trips(aws: None, store: SnapshotStore) -> None:
    result = collect(AWS, _scan(), store, ["ec2"])
    _, report = evaluate_scan(AWS, result.scan_path, default_settings())
    path = write_report(report, default_findings_path(store, report))
    assert path == store.root / "findings" / "aws" / ACCOUNT / f"{report.scan_id}.findings.json"
    assert EvaluationReport.model_validate_json(path.read_text(encoding="utf-8")) == report
    assert not list(path.parent.glob("*.tmp"))


def test_v1_files_on_disk_still_evaluate_and_report(store: SnapshotStore) -> None:
    # ADR-057 이전(형식 버전 1, AWS 전용)에 저장한 점검·판정 결과를 그대로 다시 판정하고
    # 보고서를 만들 수 있어야 한다. 해시 대조는 저장된 바이트 기준이라 영향이 없다
    import hashlib
    import json

    scan_id = "20261001T000000Z-ab12"
    folder = store.root / "snapshots" / ACCOUNT / scan_id
    folder.mkdir(parents=True)
    snapshot = json.dumps(
        {
            "service": "ec2",
            "account_id": ACCOUNT,
            "regions": [HOME],
            "collected_at": "2026-10-01T00:00:00Z",
            "data": {"regions": {HOME: {"security_groups": [], "network_interfaces": []}}},
            "errors": [],
        }
    ).encode("utf-8")
    (folder / "ec2.json").write_bytes(snapshot)
    manifest = {
        "format_version": 1,
        "scan_id": scan_id,
        "account_id": ACCOUNT,
        "partition": "aws",
        "caller_arn": f"arn:aws:iam::{ACCOUNT}:user/security_manager",
        "home_region": HOME,
        "regions": [HOME],
        "kompass_version": "0.1.0",
        "started_at": "2026-10-01T00:00:00Z",
        "finished_at": "2026-10-01T00:00:00Z",
        "snapshots": {"ec2": hashlib.sha256(snapshot).hexdigest()},
        "excluded_regions": {"eu-west-1": "AccessDenied: scp"},
    }
    (folder / "scan.json").write_text(json.dumps(manifest), encoding="utf-8")

    loaded, report = evaluate_scan(AWS, folder, default_settings())
    assert (loaded.provider, loaded.scope_id) == ("aws", ACCOUNT)
    assert loaded.excluded_locations == {"eu-west-1": "AccessDenied: scp"}
    assert (report.provider, report.scope_id, report.format_version) == ("aws", ACCOUNT, 2)

    # 버전 1 판정 결과 파일도 보고서로 만든다
    v1 = report.model_dump(mode="json")
    v1["account_id"] = v1.pop("scope_id")
    del v1["provider"]
    v1["format_version"] = 1
    findings_path = store.root / "findings" / ACCOUNT / f"{scan_id}.findings.json"
    findings_path.parent.mkdir(parents=True)
    findings_path.write_text(json.dumps(v1), encoding="utf-8")
    audit = make_report(store, findings_path)
    assert audit.scan.scope_id == ACCOUNT and audit.evaluation.scope_id == ACCOUNT
    assert audit.scan.provider_details == {"partition": "aws"}


# --- --fail-on ---


def _report(*statuses: Status) -> EvaluationReport:
    findings = tuple(
        Finding(
            rule_id="SG-001",
            resource=f"sg-{i}",
            region=HOME,
            status=status,
            severity=Severity.HIGH,
            message="m",
            evidence={},
            collected_at="2026-10-14T00:00:00Z",  # type: ignore[arg-type]
        )
        for i, status in enumerate(statuses)
    )
    return EvaluationReport(
        scan_id="s",
        account_id=ACCOUNT,
        kompass_version="0.1.0",
        evaluated_at="2026-10-14T00:00:00Z",  # type: ignore[arg-type]
        settings={},
        skipped_rules=(),
        findings=findings,
    )


@pytest.mark.parametrize(
    ("statuses", "fail_on", "expected"),
    [
        ((Status.FAIL,), None, False),
        ((Status.FAIL,), "fail", True),
        ((Status.ERROR,), "fail", False),
        ((Status.ERROR,), "error", True),
        ((Status.REVIEW,), "error", False),
        ((Status.REVIEW,), "review", True),
        ((Status.PASS, Status.NOT_APPLICABLE), "review", False),
    ],
)
def test_exceeds(statuses: tuple[Status, ...], fail_on: str | None, expected: bool) -> None:
    assert exceeds(_report(*statuses), fail_on) is expected


# --- 설정 파일 ---


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "kompass.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_load_settings_default_when_no_file() -> None:
    settings = load_settings(None, settings_models())
    assert settings == default_settings()
    assert settings.for_provider("aws") == AwsSettings()
    assert not settings.legacy_layout


@pytest.mark.parametrize(
    ("text", "legacy"),
    [
        ("aws:\n  ec2:\n    admin_ports: [22, 2222]\n  s3:\n    require_kms: true\n", False),
        # 형식이 바뀌기 전의 모양 (맨 위 서비스 키)도 AWS 기준값으로 읽는다 (ADR-057)
        ("ec2:\n  admin_ports: [22, 2222]\ns3:\n  require_kms: true\n", True),
    ],
)
def test_load_settings_from_yaml(tmp_path: Path, text: str, legacy: bool) -> None:
    settings = load_settings(_write(tmp_path, text), settings_models())
    aws = settings.for_provider("aws")
    assert isinstance(aws, AwsSettings)
    assert aws.ec2.admin_ports == (22, 2222)
    assert aws.s3.require_kms is True
    assert aws.iam == AwsSettings().iam
    assert settings.legacy_layout is legacy


def test_load_settings_empty_file(tmp_path: Path) -> None:
    assert load_settings(_write(tmp_path, ""), settings_models()) == default_settings()


def test_llm_settings_stay_at_top_level(tmp_path: Path) -> None:
    settings = load_settings(_write(tmp_path, "llm:\n  effort: low\n"), settings_models())
    assert settings.llm.effort == "low"
    assert not settings.legacy_layout


@pytest.mark.parametrize(
    "text",
    [
        "aws:\n  ec2:\n    admin_port: [22]\n",  # 오타 (정의되지 않은 키)
        "ec2:\n  admin_port: [22]\n",  # 예전 모양의 오타도 막는다
        "ec22:\n  admin_ports: [22]\n",  # 모르는 섹션
        "- just\n- a list\n",  # 최상위가 키-값이 아님
        "ec2: [unclosed\n",  # YAML 문법 오류
        "aws:\n  iam:\n    unused_credential_days: soon\n",  # 잘못된 값
        "llm:\n",  # LLM 섹션이 비어 있음
    ],
)
def test_load_settings_rejects_bad_files(tmp_path: Path, text: str) -> None:
    with pytest.raises(ConfigError):
        load_settings(_write(tmp_path, text), settings_models())


def test_mixed_layouts_are_rejected(tmp_path: Path) -> None:
    # 같은 기준값이 두 곳에 있으면 어느 값을 적용했는지 모호하다
    text = "ec2:\n  admin_ports: [2222]\naws:\n  ec2:\n    admin_ports: [22]\n"
    with pytest.raises(ConfigError, match="함께 있습니다"):
        load_settings(_write(tmp_path, text), settings_models())


def test_load_settings_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_settings(tmp_path / "absent.yaml", settings_models())


# --- 해설 부착 ---


def _explanation_file(store: SnapshotStore, evaluated_at: datetime) -> Path:
    from kompass.core.models import ExplanationReport, TokenUsage
    from tests.reporters.sample import DEFAULT

    report = ExplanationReport(
        scan_id=DEFAULT.scan.scan_id,
        account_id=DEFAULT.scan.scope_id,
        findings_evaluated_at=evaluated_at,
        generated_at=evaluated_at,
        model="m",
        effort="high",
        source_documents={},
        explanations=(),
        failures=(),
        usage=TokenUsage(),
        estimated_cost_usd=None,
    )
    path = default_explanations_path(store, Target.of(DEFAULT.scan), DEFAULT.scan.scan_id)
    return write_report(report, path)


def test_explanations_in_v1_location_are_still_attached(tmp_path: Path) -> None:
    # 버전 1 시절(`explanations/<계정 ID>/`)에 저장한 해설도 보고서에 붙어야 한다.
    # 파일이 없으면 경고 없이 넘어가므로, 읽는 위치가 어긋나면 해설이 조용히 빠진다
    from tests.reporters.sample import DEFAULT

    store = SnapshotStore(tmp_path)
    new_path = _explanation_file(store, DEFAULT.evaluation.evaluated_at)
    legacy = tmp_path / "explanations" / DEFAULT.scan.scope_id / new_path.name
    legacy.parent.mkdir(parents=True)
    data = json.loads(new_path.read_text(encoding="utf-8"))
    data["account_id"] = data.pop("scope_id")
    del data["provider"]
    data["format_version"] = 1
    legacy.write_text(json.dumps(data), encoding="utf-8")
    new_path.unlink()
    attached, warning = attach_explanations(store, DEFAULT)
    assert attached.explanations is not None and warning is None

    # 새 위치에 다시 만든 해설이 있으면 그것을 쓴다
    _explanation_file(store, DEFAULT.evaluation.evaluated_at)
    assert attach_explanations(store, DEFAULT)[0].explanations is not None


def test_lookups_span_both_layouts(store: SnapshotStore) -> None:
    # 버전 1 위치와 새 위치에 같은 대상의 점검·판정 결과가 섞여 있어도 한 대상으로 본다
    legacy_scan = store.root / "snapshots" / ACCOUNT / "20261001T000000Z-aaaa"
    new_scan = store.root / "snapshots" / "aws" / ACCOUNT / "20261002T000000Z-bbbb"
    for folder, day in ((legacy_scan, "01"), (new_scan, "02")):
        folder.mkdir(parents=True)
        (folder / "scan.json").write_text(
            json.dumps(
                {
                    "format_version": 2,
                    "scan_id": folder.name,
                    "provider": "aws",
                    "scope_id": ACCOUNT,
                    "principal": "p",
                    "home_location": HOME,
                    "locations": [HOME],
                    "kompass_version": "0.1.0",
                    "started_at": f"2026-10-{day}T00:00:00Z",
                    "finished_at": f"2026-10-{day}T00:00:00Z",
                    "snapshots": {},
                }
            ),
            encoding="utf-8",
        )
    assert store.targets("snapshots") == [Target("aws", ACCOUNT)]
    assert store.latest_scan() == new_scan
    assert store.latest_scan(Target("aws", ACCOUNT)) == new_scan

    other = store.root / "snapshots" / "aws" / "210987654321" / "x"
    other.mkdir(parents=True)
    with pytest.raises(ValueError, match="aws-123456789012, aws-210987654321"):
        store.latest_scan()


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("aws-123456789012", Target("aws", "123456789012")),
        ("azure-a1b2-c3", Target("azure", "a1b2-c3")),
    ],
)
def test_target_names_round_trip(text: str, expected: Target) -> None:
    assert Target.parse(text) == expected and expected.name == text


@pytest.mark.parametrize("text", ["123456789012", "aws-", "AWS-1", "aws-../x"])
def test_bad_target_names_are_rejected(text: str) -> None:
    with pytest.raises(ValueError, match="<공급자>-<대상 ID>"):
        Target.parse(text)


def test_attach_matching_explanations(tmp_path: Path) -> None:
    from tests.reporters.sample import DEFAULT

    store = SnapshotStore(tmp_path)
    path = _explanation_file(store, DEFAULT.evaluation.evaluated_at)
    assert path.parent == tmp_path / "explanations" / "aws" / DEFAULT.scan.scope_id
    attached, warning = attach_explanations(store, DEFAULT)
    assert attached.explanations is not None and warning is None


def test_stale_explanations_are_not_attached(tmp_path: Path) -> None:
    from tests.reporters.sample import DEFAULT

    store = SnapshotStore(tmp_path)
    _explanation_file(store, DEFAULT.evaluation.evaluated_at - timedelta(hours=1))
    attached, warning = attach_explanations(store, DEFAULT)
    assert attached.explanations is None
    assert warning and "kompass explain" in warning


def test_no_explanations(tmp_path: Path) -> None:
    from tests.reporters.sample import DEFAULT

    assert attach_explanations(SnapshotStore(tmp_path), DEFAULT) == (DEFAULT, None)


def test_corrupt_explanations_are_skipped_with_warning(tmp_path: Path) -> None:
    from tests.reporters.sample import DEFAULT

    store = SnapshotStore(tmp_path)
    path = default_explanations_path(store, Target.of(DEFAULT.scan), DEFAULT.scan.scan_id)
    path.parent.mkdir(parents=True)
    path.write_text("{broken", encoding="utf-8")
    attached, warning = attach_explanations(store, DEFAULT)
    assert attached.explanations is None
    assert warning and "읽을 수 없어" in warning


def test_attach_matching_investigations(tmp_path: Path) -> None:
    from kompass.pipeline import attach_investigations, default_investigations_path
    from tests.reporters.sample import DEFAULT, INVESTIGATED

    store = SnapshotStore(tmp_path)
    assert INVESTIGATED.investigations is not None
    path = default_investigations_path(store, Target.of(DEFAULT.scan), DEFAULT.scan.scan_id)
    write_report(INVESTIGATED.investigations, path)
    assert path.parent == tmp_path / "investigations" / "aws" / DEFAULT.scan.scope_id
    attached, warning = attach_investigations(store, DEFAULT)
    assert attached.investigations is not None and warning is None


def test_attach_matching_evidence_reviews(tmp_path: Path) -> None:
    from kompass.pipeline import attach_evidence_reviews, default_evidence_review_path
    from tests.reporters.sample import DEFAULT, REVIEWED

    store = SnapshotStore(tmp_path)
    assert REVIEWED.evidence_reviews is not None
    path = default_evidence_review_path(store, Target.of(DEFAULT.scan), DEFAULT.scan.scan_id)
    write_report(REVIEWED.evidence_reviews, path)
    assert path.parent == tmp_path / "evidence-reviews" / "aws" / DEFAULT.scan.scope_id
    attached, warning = attach_evidence_reviews(store, DEFAULT)
    assert attached.evidence_reviews == REVIEWED.evidence_reviews and warning is None
