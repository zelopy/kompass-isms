"""공급자 경계 (ADR-057): import 방향 규칙과 룰 ID 규칙.

- 공용 코드는 공급자 패키지(`kompass.providers.*`)와 클라우드 SDK를 import하지 않는다.
- 공급자 패키지끼리는 서로 import하지 않는다.
- 공급자를 고르는 곳(`cli`, `pipeline`, `providers/registry`)만 공급자 구현을 import한다.

다음 단계로 넘긴 위반은 `KNOWN_VIOLATIONS`에 적는다. 목록에 없는 위반이 생겨도, 목록의 위반이
이미 고쳐졌는데 남아 있어도 실패하므로 목록은 줄어들기만 한다.
"""

import ast
from pathlib import Path

from kompass.providers.registry import PROVIDERS, RESERVED_RULE_PREFIXES, rule_titles

ROOT = Path(__file__).parents[1]
SDKS = frozenset({"boto3", "botocore", "moto", "azure", "msgraph", "google"})
SELECTORS = frozenset({"kompass/cli.py", "kompass/pipeline.py", "kompass/providers/registry.py"})
# (파일, import한 모듈) — 고친 단계에서 지운다
KNOWN_VIOLATIONS = frozenset(
    {
        # AWS ScanContext로 점검 정보를 쓴다. 스키마 v2의 공용 점검 대상 모델에서 해소 (4단계)
        ("kompass/core/snapshots.py", "kompass.providers.aws.session"),
    }
)


def imported_modules(source: str, package: str) -> set[str]:
    """소스가 import하는 모듈. 함수 안·`TYPE_CHECKING` 블록·`importlib.import_module`도 본다.

    `from a import b`는 `a`와 `a.b`를 모두 돌려준다 (`b`가 하위 모듈일 수 있다).
    """
    modules: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            modules |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                parent = package.split(".")[: len(package.split(".")) - node.level + 1]
                base = ".".join([*parent, base] if base else parent)
            modules.add(base)
            modules |= {f"{base}.{alias.name}" for alias in node.names}
        elif (
            isinstance(node, ast.Call)
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
            and (
                (isinstance(node.func, ast.Attribute) and node.func.attr == "import_module")
                or (
                    isinstance(node.func, ast.Name)
                    and node.func.id in {"import_module", "__import__"}
                )
            )
        ):
            modules.add(node.args[0].value)
    return modules


def _provider_of(relative: str) -> str | None:
    """`kompass/providers/<공급자>/...`이면 공급자 이름."""
    parts = relative.split("/")
    if len(parts) > 3 and parts[1] == "providers":
        return parts[2]
    return None


def _owner(module: str) -> str | None:
    """`kompass.providers.<공급자>...`이면 공급자 이름. `base`·`registry`는 공급자가 아니다."""
    parts = module.split(".")
    if len(parts) > 2 and parts[:2] == ["kompass", "providers"]:
        return None if parts[2] in {"base", "registry"} else parts[2]
    return None


def violations() -> set[tuple[str, str]]:
    found: set[tuple[str, str]] = set()
    for path in sorted((ROOT / "kompass").rglob("*.py")):
        relative = path.relative_to(ROOT).as_posix()
        if relative in SELECTORS:
            continue
        package = ".".join(path.relative_to(ROOT).with_suffix("").parts[:-1])
        provider = _provider_of(relative)
        for module in imported_modules(path.read_text(encoding="utf-8"), package):
            top = module.split(".")[0]
            owner = _owner(module)
            if provider is None:
                # 공용 코드 (providers/base.py 포함)
                bad = top in SDKS or owner is not None or module == "kompass.providers.registry"
            else:
                # 공급자 코드: 다른 공급자와 레지스트리를 쓰지 않는다. SDK는 자기 것을 쓴다
                bad = (owner is not None and owner != provider) or (
                    module == "kompass.providers.registry"
                )
            if bad:
                found.add((relative, module))
    # `from a import b`가 `a`와 `a.b`를 함께 내므로, 같은 파일의 더 짧은 쪽만 남긴다
    return {
        (f, m)
        for f, m in found
        if not any(f == f2 and m != m2 and m.startswith(m2 + ".") for f2, m2 in found)
    }


def test_no_new_boundary_violations() -> None:
    assert violations() - KNOWN_VIOLATIONS == set()


def test_known_violations_are_still_present() -> None:
    # 고친 위반은 목록에서 지운다. 목록은 줄어들기만 한다
    assert KNOWN_VIOLATIONS - violations() == set()


def test_import_scan_sees_every_import_form() -> None:
    source = """
import boto3
from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from kompass.providers.aws.session import ScanContext
def f():
    from botocore import xform_name
    import importlib
    importlib.import_module("azure.identity")
    __import__("google.cloud")
from . import sibling
"""
    found = imported_modules(source, "kompass.core")
    assert {
        "boto3",
        "kompass.providers.aws.session",
        "botocore",
        "azure.identity",
        "google.cloud",
        "kompass.core.sibling",
    } <= found


def test_rule_ids_are_unique_across_providers() -> None:
    titles = rule_titles()  # 중복이면 ValueError
    assert len(titles) == sum(len(p.rules) for p in PROVIDERS.values())


def test_rule_id_prefixes_belong_to_their_provider() -> None:
    for name, provider in PROVIDERS.items():
        for rule in provider.rules:
            for prefix, owner in RESERVED_RULE_PREFIXES.items():
                if owner == name:
                    continue
                assert not rule.id.startswith(prefix), f"{name} 룰이 {owner} 접두사를 씀: {rule.id}"
            own = [p for p, o in RESERVED_RULE_PREFIXES.items() if o == name]
            if own:
                assert rule.id.startswith(tuple(own)), f"{name} 룰은 {own}로 시작해야 함: {rule.id}"
