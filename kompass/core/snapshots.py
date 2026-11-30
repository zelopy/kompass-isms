"""스냅샷 저장·로드 (ADR-003, ADR-022, ADR-027).

저장 위치(`<root>`)는 `default_store_root()`가 정한다: `KOMPASS_STORE` 환경 변수, 없으면 kompass
저장소 최상위의 `reports/`, 저장소 밖이면 현재 디렉터리의 `reports/`.

배치 (ADR-057): `<root>/snapshots/<공급자>/<점검 대상 ID>/<scan_id>/`
- `<service>.json`: 서비스별 스냅샷
- `scan.json`: 점검 정보와 스냅샷 파일별 SHA-256. **맨 마지막에** 쓴다.
  이 파일이 없는 폴더는 중단된 점검이므로 불러오지 않는다.

모든 파일은 UTF-8로 쓰고, 임시 파일에 쓴 뒤 이름을 바꿔서 반쯤 쓰인 파일이 남지 않게 한다.
`<root>`에는 모든 파일을 무시하는 `.gitignore`를 둔다. 스냅샷은 실제 계정 데이터다 (원칙 4).

기계가 읽는 결과(스냅샷·판정·해설·조사·증적 검토·MCP 로그)는 모두
`<root>/<종류>/<공급자>/<대상 ID>/`에 쓰고, 사람이 보는 보고서는 `<root>/<공급자>-<대상 ID>/`에
둔다. 형식 버전 1(AWS 전용) 시절의 `<root>/<종류>/<12자리 계정 ID>/`도 읽는다. 위치는 이 모듈의
`SnapshotStore`가 한곳에서 정한다.
"""

import hashlib
import os
import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from typing import Protocol

from kompass.core.models import (
    PROVIDER_PATTERN,
    SCOPE_ID_PATTERN,
    ScanManifest,
    ScanTarget,
    Snapshot,
)

STORE_ENV = "KOMPASS_STORE"
STORE_DIR_NAME = "reports"
_PROJECT_MARKER = 'name = "kompass-isms"'
MANIFEST_NAME = "scan.json"
SNAPSHOTS_DIR = "snapshots"
_SERVICE_NAME = re.compile(r"^[a-z][a-z0-9_]*$")
_PRIVATE_DIR_MODE = 0o700  # POSIX 전용. Windows에서는 무시된다
# 형식 버전 1(AWS 전용)의 대상 폴더 이름: 12자리 계정 ID. 공급자 폴더 이름과 겹치지 않는다
_LEGACY_SCOPE = re.compile(r"^\d{12}$")
_PROVIDER = re.compile(PROVIDER_PATTERN)
_SCOPE_ID = re.compile(SCOPE_ID_PATTERN)


@dataclass(frozen=True, order=True)
class Target:
    """점검 대상 하나. 이름(`aws-123456789012`)은 보고서 폴더 이름·CLI `--target` 값과 같다."""

    provider: str
    scope_id: str

    @property
    def name(self) -> str:
        return f"{self.provider}-{self.scope_id}"

    @classmethod
    def parse(cls, text: str) -> "Target":
        """`<공급자>-<대상 ID>`를 읽는다. 형식이 틀리면 ValueError."""
        provider, _, scope_id = text.partition("-")
        if not (_PROVIDER.match(provider) and _SCOPE_ID.match(scope_id)):
            raise ValueError(
                "점검 대상은 <공급자>-<대상 ID> 형식으로 지정해 주십시오 "
                f"(예: aws-123456789012): {text}"
            )
        return cls(provider, scope_id)

    @classmethod
    def of(cls, item: "HasTarget") -> "Target":
        """점검 대상을 가진 모델(`ScanManifest`, `EvaluationReport`, 해설·조사 결과 등)에서."""
        return cls(item.provider, item.scope_id)


class HasTarget(Protocol):
    @property
    def provider(self) -> str: ...

    @property
    def scope_id(self) -> str: ...


class IncompleteScanError(Exception):
    """`scan.json`이 없는 점검 폴더. 중단된 점검이다."""


class SnapshotIntegrityError(Exception):
    """스냅샷 파일이 없거나 `scan.json`에 기록된 해시와 다르다."""


class ScanWriter:
    """점검 한 번의 스냅샷을 폴더에 쓴다. `finish()`로 `scan.json`을 써야 완료된다."""

    def __init__(self, path: Path, target: ScanTarget, scan_id: str, started_at: datetime):
        self.path = path
        self._target = target
        self._scan_id = scan_id
        self._started_at = started_at
        self._hashes: dict[str, str] = {}
        self._finished = False

    def write(self, snapshot: Snapshot) -> None:
        if self._finished:
            raise RuntimeError("이미 완료된 점검에는 스냅샷을 추가할 수 없습니다")
        if not _SERVICE_NAME.match(snapshot.service):
            raise ValueError(f"파일 이름으로 쓸 수 없는 서비스 이름: {snapshot.service!r}")
        if snapshot.service in self._hashes:
            raise ValueError(f"이미 저장한 서비스: {snapshot.service}")
        if snapshot.scope_id != self._target.scope_id:
            raise ValueError(
                f"점검 대상({self._target.scope_id})과 다른 대상의 스냅샷: {snapshot.scope_id}"
            )
        content = snapshot.model_dump_json(indent=2)
        self._hashes[snapshot.service] = _write_atomic(
            self.path / f"{snapshot.service}.json", content
        )

    def finish(self, finished_at: datetime | None = None) -> Path:
        """`scan.json`을 써서 점검을 완료한다. 완료된 폴더 경로를 돌려준다."""
        if self._finished:
            raise RuntimeError("이미 완료된 점검입니다")
        manifest = ScanManifest(
            scan_id=self._scan_id,
            provider=self._target.provider,
            scope_id=self._target.scope_id,
            principal=self._target.principal,
            home_location=self._target.home_location,
            locations=self._target.locations,
            kompass_version=version("kompass-isms"),
            started_at=self._started_at,
            finished_at=finished_at or datetime.now(UTC),
            snapshots=self._hashes,
            excluded_locations=dict(self._target.excluded_locations),
            provider_details=self._target.provider_details,
        )
        _write_atomic(self.path / MANIFEST_NAME, manifest.model_dump_json(indent=2))
        self._finished = True
        return self.path


def default_store_root(cwd: Path | None = None) -> Path:
    """결과 저장 위치. 어느 폴더에서 실행해도 같은 곳에 모이도록 저장소 최상위를 찾는다."""
    configured = os.environ.get(STORE_ENV)
    if configured:
        return Path(configured)
    start = (cwd or Path.cwd()).resolve()
    return (project_root(start) or start) / STORE_DIR_NAME


def project_root(cwd: Path | None = None) -> Path | None:
    """kompass 저장소 최상위 폴더. 저장소 밖에서 실행하면 None."""
    start = (cwd or Path.cwd()).resolve()
    for directory in (start, *start.parents):
        pyproject = directory / "pyproject.toml"
        if pyproject.is_file() and _PROJECT_MARKER in pyproject.read_text(
            encoding="utf-8", errors="ignore"
        ):
            return directory
    return None


class SnapshotStore:
    """스냅샷·판정 결과·보고서 저장소. 기본 위치는 `default_store_root()`."""

    def __init__(self, root: Path | None = None):
        self.root = root if root is not None else default_store_root()

    def begin(self, target: ScanTarget, started_at: datetime | None = None) -> ScanWriter:
        """새 점검 폴더를 만든다. 같은 이름의 폴더가 있으면 덮어쓰지 않고 실패한다."""
        started = (started_at or datetime.now(UTC)).astimezone(UTC)
        self._ensure_root()
        account_dir = self.target_dir(SNAPSHOTS_DIR, Target.of(target))
        account_dir.mkdir(parents=True, exist_ok=True)
        scan_id = f"{started:%Y%m%dT%H%M%SZ}-{secrets.token_hex(2)}"
        path = account_dir / scan_id
        path.mkdir(mode=_PRIVATE_DIR_MODE)
        return ScanWriter(path, target, scan_id, started)

    # --- 위치 (ADR-057) ---

    def target_dir(self, kind: str, target: Target) -> Path:
        """새로 쓰는 위치: `<root>/<종류>/<공급자>/<대상 ID>/`."""
        return self.root / kind / target.provider / target.scope_id

    def report_dir(self, target: Target) -> Path:
        """사람이 보는 보고서 위치: `<root>/<공급자>-<대상 ID>/` (얕은 위치, ADR-027)."""
        return self.root / target.name

    def target_dirs(self, kind: str, target: Target) -> list[Path]:
        """이 대상의 결과가 있을 수 있는 폴더 중 실제로 있는 것 (새 위치, 버전 1 위치 순)."""
        candidates = [self.target_dir(kind, target)]
        if target.provider == "aws" and _LEGACY_SCOPE.match(target.scope_id):
            candidates.append(self.root / kind / target.scope_id)
        return [d for d in candidates if d.is_dir()]

    def find(self, kind: str, target: Target, name: str) -> Path | None:
        """이 대상의 결과 파일·폴더. 새 위치를 먼저 보고, 없으면 버전 1 위치를 본다."""
        for directory in self.target_dirs(kind, target):
            if (directory / name).exists():
                return directory / name
        return None

    def targets(self, kind: str) -> list[Target]:
        """이 종류의 결과가 있는 점검 대상 (두 배치를 함께 본다)."""
        kind_dir = self.root / kind
        if not kind_dir.is_dir():
            return []
        found: set[Target] = set()
        for entry in kind_dir.iterdir():
            if not entry.is_dir():
                continue
            if _LEGACY_SCOPE.match(entry.name):
                found.add(Target("aws", entry.name))
            elif _PROVIDER.match(entry.name):
                found |= {Target(entry.name, d.name) for d in entry.iterdir() if d.is_dir()}
        return sorted(found)

    def select_target(self, kind: str, target: Target | None) -> Target | None:
        """대상을 지정하지 않았으면 결과가 있는 대상이 하나일 때만 그것을 고른다.

        여러 대상이 있으면 다른 대상의 결과를 쓰는 실수를 막기 위해 ValueError를 낸다.
        """
        if target is not None:
            return target
        targets = self.targets(kind)
        if len(targets) > 1:
            names = ", ".join(t.name for t in targets)
            raise ValueError(
                f"점검 대상이 여럿입니다 ({names}). --target으로 대상을 지정해 주십시오 "
                "(AWS는 --account-id로 계정을 지정해도 됩니다)"
            )
        return targets[0] if targets else None

    def latest_scan(self, target: Target | None = None) -> Path | None:
        """완료된 점검 중 가장 최근 것의 폴더. 없으면 None.

        대상을 지정하지 않았는데 여러 대상의 점검이 있으면 ValueError (`select_target`).
        """
        selected = self.select_target(SNAPSHOTS_DIR, target)
        if selected is None:
            return None
        complete = [
            p
            for directory in self.target_dirs(SNAPSHOTS_DIR, selected)
            for p in directory.iterdir()
            if (p / MANIFEST_NAME).is_file()
        ]
        if not complete:
            return None
        return max(complete, key=lambda p: _read_manifest(p).started_at)

    def _ensure_root(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True, mode=_PRIVATE_DIR_MODE)
        gitignore = self.root / ".gitignore"
        if not gitignore.exists():
            gitignore.write_text("*\n", encoding="utf-8")


def load_scan(path: Path) -> tuple[ScanManifest, dict[str, Snapshot]]:
    """완료된 점검 폴더를 불러온다. 파일 해시를 `scan.json`과 대조한다."""
    if not (path / MANIFEST_NAME).is_file():
        raise IncompleteScanError(f"완료되지 않은 점검 폴더: {path}")
    manifest = _read_manifest(path)
    snapshots: dict[str, Snapshot] = {}
    for service, expected_hash in manifest.snapshots.items():
        file = path / f"{service}.json"
        if not file.is_file():
            raise SnapshotIntegrityError(f"스냅샷 파일이 없습니다: {service}")
        content = file.read_bytes()
        if hashlib.sha256(content).hexdigest() != expected_hash:
            raise SnapshotIntegrityError(
                f"스냅샷 파일이 기록과 다릅니다 (손상 또는 수정): {service}"
            )
        snapshots[service] = Snapshot.model_validate_json(content.decode("utf-8"))
    return manifest, snapshots


def read_manifest(path: Path) -> ScanManifest:
    """점검 폴더의 `scan.json`만 읽는다 (스냅샷 해시는 대조하지 않는다).

    완료되지 않은 점검이면 IncompleteScanError.
    """
    if not (path / MANIFEST_NAME).is_file():
        raise IncompleteScanError(f"완료되지 않은 점검 폴더: {path}")
    return _read_manifest(path)


def _read_manifest(path: Path) -> ScanManifest:
    return ScanManifest.model_validate_json((path / MANIFEST_NAME).read_text(encoding="utf-8"))


def _write_atomic(path: Path, content: str) -> str:
    """임시 파일에 쓴 뒤 이름을 바꾼다. 쓴 내용의 SHA-256을 돌려준다."""
    data = content.encode("utf-8")
    temp = path.with_name(path.name + ".tmp")
    with open(temp, "wb") as file:
        file.write(data)
        file.flush()
        os.fsync(file.fileno())
    os.replace(temp, path)
    return hashlib.sha256(data).hexdigest()
