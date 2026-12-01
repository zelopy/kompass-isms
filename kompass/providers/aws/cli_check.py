"""AWS CLI 조치 명령 검사: botocore 모델로 서비스·작업·옵션을 확인한다 (ADR-033, ADR-057).

해설 평가 채점기(`kompass.providers.aws.evals.grader`)의 `CliChecker` 구현이다.
채점기는 넘겨받은 검사기를 쓴다.
"""

import shlex
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from functools import cache
from typing import Any, Literal

import botocore.session
from botocore import xform_name

_GLOBAL_WITH_VALUE = frozenset(
    {
        "region",
        "profile",
        "output",
        "query",
        "endpoint-url",
        "ca-bundle",
        "color",
        "cli-read-timeout",
        "cli-connect-timeout",
        "cli-binary-format",
    }
)
_GLOBAL_FLAGS = frozenset(
    {
        "debug",
        "no-verify-ssl",
        "no-paginate",
        "no-sign-request",
        "no-cli-pager",
        "cli-auto-prompt",
        "no-cli-auto-prompt",
    }
)
_COMMON_OPTIONS = frozenset(
    {
        "cli-input-json",
        "cli-input-yaml",
        "generate-cli-skeleton",
        "starting-token",
        "page-size",
        "max-items",
    }
)
_SERVICE_ALIASES = {"s3api": "s3", "configservice": "config"}
_HIGH_LEVEL = frozenset({"s3", "configure", "help", "history", "deploy", "ddb"})
# CLI가 덧붙인 옵션 (botocore 모델에 없는 사용자 편의 옵션)
_SG_SHORTHAND = frozenset({"protocol", "port", "cidr", "source-group", "group-owner"})
_CUSTOM_OPTIONS: dict[tuple[str, str], frozenset[str]] = {
    ("ec2", "AuthorizeSecurityGroupIngress"): _SG_SHORTHAND,
    ("ec2", "AuthorizeSecurityGroupEgress"): _SG_SHORTHAND,
    ("ec2", "RevokeSecurityGroupIngress"): _SG_SHORTHAND,
    ("ec2", "RevokeSecurityGroupEgress"): _SG_SHORTHAND,
    ("ec2", "RunInstances"): frozenset(
        {
            "count",
            "secondary-private-ip-addresses",
            "secondary-private-ip-address-count",
            "associate-public-ip-address",
        }
    ),
    ("iam", "CreateVirtualMFADevice"): frozenset({"outfile", "bootstrap-method"}),
    # `Endpoint`는 전역 `--endpoint-url`과 겹치지 않게 CLI에서 이름이 바뀐다
    ("sns", "Subscribe"): frozenset({"notification-endpoint"}),
}
_WRITE_PREFIXES = (
    "Put",
    "Delete",
    "Revoke",
    "Authorize",
    "Modify",
    "Update",
    "Attach",
    "Detach",
    "Disassociate",
    "Release",
    "Enable",
    "Disable",
    "Create",
    "Stop",
    "Start",
    "Remove",
    "Associate",
    "Replace",
    "Set",
    "Deactivate",
    "Add",
    "Reset",
)

CliStatus = Literal["valid", "invalid", "unverifiable"]


@dataclass(frozen=True)
class CliCommand:
    text: str
    status: CliStatus
    service: str | None = None  # botocore 서비스 이름
    operation: str | None = None  # botocore 작업 이름
    problem: str | None = None

    @property
    def action(self) -> str | None:
        return f"{self.service}:{self.operation}" if self.service and self.operation else None

    @property
    def is_write(self) -> bool:
        return self.status == "valid" and (self.operation or "").startswith(_WRITE_PREFIXES)


@cache
def _session() -> Any:
    return botocore.session.get_session()


@cache
def _services() -> frozenset[str]:
    return frozenset(_session().get_available_services())


@cache
def _operations(service: str) -> dict[str, str]:
    model = _session().get_service_model(service)
    return {xform_name(name, "-"): name for name in model.operation_names}


@cache
def _options(service: str, operation: str) -> frozenset[str]:
    shape = _session().get_service_model(service).operation_model(operation).input_shape
    names: set[str] = set()
    for member, member_shape in shape.members.items() if shape else []:
        option = xform_name(member, "-")
        names.add(option)
        if member_shape.type_name == "boolean" or _is_boolean_value(member_shape):
            names.add(f"no-{option}")
    return frozenset(
        names
        | _GLOBAL_WITH_VALUE
        | _GLOBAL_FLAGS
        | _COMMON_OPTIONS
        | _CUSTOM_OPTIONS.get((service, operation), frozenset())
    )


def _is_boolean_value(shape: Any) -> bool:
    """`{Value: boolean}` 구조체. CLI는 이를 `--x`/`--no-x` 플래그로 받는다
    (예: `ec2 modify-subnet-attribute --no-map-public-ip-on-launch`)."""
    members = getattr(shape, "members", None) or {}
    return list(members) == ["Value"] and members["Value"].type_name == "boolean"


def split_commands(text: str) -> list[list[str]]:
    """명령 문자열에서 `aws` 명령을 토큰 목록으로 꺼낸다. `&&`, `|`, `;`, `$( )` 안의 명령도 꺼낸다.

    따옴표는 지키고, `<관리자_IP>` 같은 자리표시자는 구분자로 보지 않는다.
    따옴표가 맞지 않으면 ValueError.
    """
    lexer = shlex.shlex(text.replace("\\\n", " "), posix=True, punctuation_chars="();|&")
    lexer.whitespace_split = True
    commands: list[list[str]] = []
    current: list[str] = []
    for token in lexer:
        if token and set(token) <= set("();|&"):
            commands.append(current)
            current = []
        else:
            current.append(token.removeprefix("$") if not current else token)
    commands.append(current)
    return [c for c in commands if c and c[0] == "aws"]


def check_command(tokens: Sequence[str], text: str) -> CliCommand:
    rest = list(tokens[1:])
    while rest and rest[0].startswith("--"):  # aws --region x ec2 ...
        name = rest.pop(0)[2:].split("=")[0]
        if name in _GLOBAL_WITH_VALUE and rest:
            rest.pop(0)
    if len(rest) < 2:
        return CliCommand(text, "invalid", problem="서비스나 작업이 없음")
    service_cli, operation_cli, *args = rest
    if service_cli in _HIGH_LEVEL or operation_cli == "wait":
        return CliCommand(text, "unverifiable", problem="botocore 모델 밖의 CLI 명령")
    service = _SERVICE_ALIASES.get(service_cli, service_cli)
    if service not in _services():
        return CliCommand(text, "invalid", problem=f"없는 서비스: {service_cli}")
    operation = _operations(service).get(operation_cli)
    if operation is None:
        return CliCommand(text, "invalid", service, problem=f"없는 작업: {operation_cli}")
    allowed = _options(service, operation)
    for arg in args:
        if arg.startswith("--"):
            name = arg[2:].split("=")[0]
            if name not in allowed:
                return CliCommand(text, "invalid", service, operation, f"없는 옵션: --{name}")
    return CliCommand(text, "valid", service, operation)


def parse_cli(lines: Iterable[str]) -> list[CliCommand]:
    commands: list[CliCommand] = []
    for line in lines:
        try:
            parsed = split_commands(line)
        except ValueError:
            commands.append(CliCommand(line, "invalid", problem="따옴표가 맞지 않음"))
            continue
        commands += [check_command(tokens, line) for tokens in parsed]
    return commands


def _iam_action_to_botocore(operation: str) -> str | None:
    """`cloudtrail:DescribeTrails` → 같은 형식. 서비스 접두어가 botocore 이름과 다르면 None."""
    service, _, name = operation.partition(":")
    if service not in _services() or name not in _operations(service).values():
        return None
    return f"{service}:{name}"


class AwsCliChecker:
    """`kompass.providers.aws.evals.grader.CliChecker` 구현."""

    def parse(self, lines: Iterable[str]) -> list[CliCommand]:
        return parse_cli(lines)

    def to_action(self, operation: str) -> str | None:
        return _iam_action_to_botocore(operation)
