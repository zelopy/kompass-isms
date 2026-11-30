"""조사 도구 공용 인터페이스 (ADR-035, ADR-057).

도구 구현은 공급자 패키지에 있다 (예: `kompass.providers.aws.tools`). 조사 루프·MCP 서버·
도구 상자는 이 인터페이스만 본다.

- 입력이 잘못되면 `ToolInputError` (LLM에 알려 고치게 한다)
- 클라우드 오류(권한 없음, 없는 리소스 등)는 결과의 `error`로 돌려준다 (예외 아님)
- 읽기 전용 가드 위반(`ReadOnlyViolation`)은 도구의 버그이므로 그대로 올린다
"""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol


class ToolInputError(ValueError):
    """도구 입력이 잘못되었다."""


@dataclass(frozen=True)
class ToolResult:
    data: dict[str, Any]  # 원본 값 (마스킹 전)
    names: tuple[str, ...] = ()  # 결과에 새로 나온 이름 (마스킹 다리가 치환표에 더한다)


class ToolSpec(Protocol):
    """LLM·MCP 클라이언트에 보여 주는 도구 정보."""

    @property
    def name(self) -> str: ...

    @property
    def description(self) -> str: ...

    @property
    def input_schema(self) -> dict[str, Any]: ...


class Toolset(Protocol):
    """점검 세션 하나에 묶인 조사 도구 모음. 가드가 걸린 점검 세션으로만 호출한다."""

    @property
    def tools(self) -> Sequence[ToolSpec]: ...

    def call(self, name: str, arguments: dict[str, Any]) -> ToolResult: ...


def check_input(schema: dict[str, Any], arguments: dict[str, Any]) -> None:
    """필수 키, 알 수 없는 키, 기본 타입만 확인한다 (JSON 스키마 라이브러리 없이)."""
    properties: dict[str, Any] = schema.get("properties", {})
    missing = [key for key in schema.get("required", []) if key not in arguments]
    unknown = [key for key in arguments if key not in properties]
    if missing or unknown:
        raise ToolInputError(f"입력 오류: 빠진 값 {missing}, 알 수 없는 값 {unknown}")
    types = {"string": str, "integer": int, "array": list, "boolean": bool}
    for key, value in arguments.items():
        expected = types.get(properties[key].get("type", ""))
        if expected and not isinstance(value, expected):
            raise ToolInputError(f"입력 오류: {key}는 {properties[key]['type']}이어야 함")
        allowed = properties[key].get("enum")
        if allowed and value not in allowed:
            raise ToolInputError(f"입력 오류: {key}는 {allowed} 중 하나여야 함")
