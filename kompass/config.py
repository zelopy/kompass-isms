"""설정 파일 (`kompass.yaml`, ADR-017·057).

공급자별 판정 기준값은 공급자 이름 아래에 둔다 (`aws:` 아래 `iam:`·`ec2:` …). 기준값의 모양은
공급자가 정하며(AWS: `kompass.providers.aws.settings`), 이 모듈은 공급자 모델을 넘겨받아 읽는다.
LLM 설정(`llm:`)은 공용이다.

형식이 바뀌기 전의 모양(맨 위의 `iam:`·`ec2:` …)은 AWS 기준값으로 계속 읽고, 실행할 때 `aws:`
아래로 옮기라고 안내한다. 한 파일에 예전 모양과 `aws:`가 함께 있으면 어느 값을 적용했는지
모호하므로 판정 전에 중단한다.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

LLM_KEY = "llm"
# 형식이 바뀌기 전의 맨 위 서비스 키는 이 공급자의 기준값이다 (그때는 AWS만 있었다)
LEGACY_PROVIDER = "aws"


class _Section(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class LlmSettings(_Section):
    """LLM 해설 설정 (3단계, ADR-029). 판정에는 쓰이지 않으므로 판정 결과 파일에 남기지 않는다."""

    model: str = "claude-opus-5-5"
    # 추론 깊이. 인용 정확도가 중요해 high를 기본으로 한다 (모델 기본값은 medium)
    effort: Literal["low", "medium", "high", "xhigh", "max"] = "high"
    max_tokens: int = Field(default=16000, ge=1024)
    # 요청 하나의 시간 제한(초). SDK가 연결 오류·429·5xx를 최대 2회 재시도하므로 최악은 약 3배
    timeout_s: float = Field(default=300.0, gt=0)


class ConfigError(Exception):
    """`kompass.yaml`을 읽을 수 없거나 형식이 틀리다. 판정 전에 중단한다."""


@dataclass(frozen=True)
class Settings:
    """읽은 설정. 공급자 이름 → 그 공급자의 판정 기준값 모델, 그리고 공용 LLM 설정."""

    providers: Mapping[str, BaseModel]
    llm: LlmSettings = field(default_factory=LlmSettings)
    # 예전 모양(맨 위 서비스 키)을 읽었다. 실행할 때 `aws:` 아래로 옮기라고 안내한다
    legacy_layout: bool = False

    def for_provider(self, name: str) -> BaseModel:
        """공급자의 판정 기준값. 판정 결과 파일에 남기는 것도 이 값이다 (LLM 설정은 남기지 않음)."""
        try:
            return self.providers[name]
        except KeyError:
            raise ConfigError(f"판정 기준값이 없는 공급자입니다: {name}") from None


def load_settings(path: Path | None, models: Mapping[str, type[BaseModel]]) -> Settings:
    """설정 파일을 읽는다. `path`가 None이면 기본값. `models`는 공급자 이름 → 기준값 모델이다.

    정의되지 않은 키나 잘못된 값은 ConfigError다. 오타가 조용히 무시되어 기본값으로 판정되는
    것을 막는다 (ADR-023).
    """
    raw: Any = None
    if path is not None:
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise ConfigError(f"설정 파일을 읽을 수 없습니다: {path}: {exc}") from exc
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ConfigError(f"설정 파일의 최상위는 키-값 형식이어야 합니다: {path}")

    legacy = {key: value for key, value in raw.items() if key not in {LLM_KEY, *models}}
    if legacy:
        if LEGACY_PROVIDER in raw:
            raise ConfigError(
                f"설정 파일에 예전 모양의 기준값({', '.join(sorted(legacy))})과 "
                f"{LEGACY_PROVIDER}:가 함께 있습니다. {LEGACY_PROVIDER}: 아래 한곳에 적어 "
                f"주십시오: {path}"
            )
        raw = {key: value for key, value in raw.items() if key not in legacy}
        raw[LEGACY_PROVIDER] = legacy

    try:
        llm = LlmSettings.model_validate(raw.get(LLM_KEY, {}))
        providers = {
            name: model.model_validate(raw.get(name) or {}) for name, model in models.items()
        }
    except ValidationError as exc:
        raise ConfigError(f"설정 파일 형식이 맞지 않습니다: {path}\n{exc}") from exc
    return Settings(providers=providers, llm=llm, legacy_layout=bool(legacy))
