"""에이전트 테스트 공용: moto 위의 AWS 조사 도구 세션 (AWS 도구로 조사 루프를 시험한다)."""

from collections.abc import Iterator

import pytest

from kompass.providers.aws.tools import ToolContext
from tests.providers.aws.tool_context import moto_tool_context


@pytest.fixture
def context() -> Iterator[ToolContext]:
    with moto_tool_context() as tool_context:
        yield tool_context
