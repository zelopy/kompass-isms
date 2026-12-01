"""공급자 레지스트리 (ADR-057).

공용 코드는 이 모듈을 import하지 않는다. 공급자를 고르는 곳(`cli`, `pipeline`)만 쓰고, 공용 코드가
공급자 정보(룰 제목 등)를 써야 하면 인자로 넘긴다.
"""

from typing import Any

from pydantic import BaseModel

from kompass.config import Settings, load_settings
from kompass.providers.aws.provider import AwsProvider
from kompass.providers.base import Provider

AWS = AwsProvider()
_AWS_CHECK: Provider[Any] = AWS  # 프로토콜을 만족하는지 mypy가 검사한다

PROVIDERS: dict[str, Provider[Any]] = {AWS.name: AWS}

# 룰 ID 접두사 → 그 접두사를 쓰는 공급자. AWS 룰은 이 접두사를 쓸 수 없다
RESERVED_RULE_PREFIXES = {"AZ": "azure", "GC": "gcp"}


class UnknownProviderError(ValueError):
    """이 버전이 지원하지 않는 공급자 (저장 파일의 `provider`)."""


def provider_for(name: str) -> Provider[Any]:
    """저장 파일의 공급자 이름으로 공급자를 찾는다. 없으면 UnknownProviderError."""
    provider = PROVIDERS.get(name)
    if provider is None:
        raise UnknownProviderError(f"이 버전이 지원하지 않는 공급자의 점검입니다: {name}")
    return provider


def settings_models() -> dict[str, type[BaseModel]]:
    """공급자 이름 → `kompass.yaml`의 그 공급자 섹션 모델."""
    return {name: provider.settings_model for name, provider in PROVIDERS.items()}


def default_settings() -> Settings:
    """설정 파일이 없을 때의 기준값 (모든 공급자의 기본값)."""
    return load_settings(None, settings_models())


def rule_titles() -> dict[str, str]:
    """모든 공급자의 룰 ID → 제목. 공급자 순서, 공급자 안의 룰 순서를 지킨다.

    룰 ID는 공급자 전체에서 유일해야 한다 (ADR-057). 겹치면 ValueError.
    """
    titles: dict[str, str] = {}
    for provider in PROVIDERS.values():
        for rule in provider.rules:
            if rule.id in titles:
                raise ValueError(f"룰 ID가 공급자 사이에서 중복된다: {rule.id}")
            titles[rule.id] = rule.title
    return titles
