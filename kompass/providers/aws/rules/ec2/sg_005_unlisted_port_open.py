"""SG-005 공개 허용 포트 외 전체 개방 (KISA CA-09, docs/RULES.md, ADR-059).

관리 포트를 22가 아닌 번호로 옮기면 포트 번호만으로는 서비스를 알 수 없다. 그래서 차단 목록
대신 공개 허용 목록(`aws.ec2.public_ports`) 밖의 전체 개방 규칙을 모두 검토 대상(REVIEW)으로 낸다.
관리 포트·DB 포트·전체 포트 규칙은 SG-001~003이 FAIL로 판정하므로 겹쳐 내지 않는다.
"""

from typing import Any, ClassVar

from kompass.core.models import Severity, Status
from kompass.providers.aws.rules.ec2 import _network as net
from kompass.providers.aws.rules.ec2._open_ports import OpenPortRule
from kompass.providers.aws.settings import AwsSettings


class Sg005UnlistedPortOpen(OpenPortRule):
    id: ClassVar[str] = "SG-005"
    title: ClassVar[str] = "공개 허용 포트 외 전체 개방"
    severity: ClassVar[Severity] = Severity.MEDIUM
    _violation = "공개 허용 포트 외의 포트가 전체 개방된 인바운드 규칙"
    _violation_status: ClassVar[Status] = Status.REVIEW

    def _matches(self, permission: dict[str, Any], settings: AwsSettings) -> bool:
        if net.is_all_ports(permission):
            return False
        ec2 = settings.ec2
        known = frozenset(ec2.public_ports) | frozenset(ec2.admin_ports) | frozenset(ec2.db_ports)
        return net.outside_ports(permission, known)

    def _extra_evidence(self, settings: AwsSettings) -> dict[str, Any]:
        return {"public_ports": list(settings.ec2.public_ports)}
