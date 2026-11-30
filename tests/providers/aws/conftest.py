"""AWS 공급자 테스트 공용 픽스처."""

from collections.abc import Iterator

import pytest

from kompass.providers.aws.tools import ToolContext
from tests.providers.aws.tool_context import moto_tool_context


@pytest.fixture
def context() -> Iterator[ToolContext]:
    with moto_tool_context() as tool_context:
        yield tool_context
