"""SG-001~003 공통: 전체 개방된 인바운드 규칙을 보안그룹별로 판정한다."""

from typing import Any, ClassVar

from kompass.core.models import Finding, Snapshot, Status
from kompass.core.rules.base import ACCOUNT_RESOURCE, BaseRule
from kompass.providers.aws.rules.ec2 import _network as net
from kompass.providers.aws.settings import AwsSettings


class OpenPortRule(BaseRule[AwsSettings]):
    """하위 룰은 `_matches`로 "이 규칙이 위반인가"만 정한다."""

    service = "ec2"
    _violation: str  # 위반 메시지에 쓸 설명. "…규칙"으로 끝난다
    # 위반일 때의 상태. 위험이 명백하면 FAIL, 필요성을 사람이 판단해야 하면 REVIEW (SG-005)
    _violation_status: ClassVar[Status] = Status.FAIL

    def _matches(self, permission: dict[str, Any], settings: AwsSettings) -> list[int] | bool:
        """위반이면 포함된 포트 목록(또는 True), 아니면 빈 목록(또는 False)."""
        raise NotImplementedError

    def _extra_evidence(self, settings: AwsSettings) -> dict[str, Any]:
        return {}

    def evaluate(self, snapshot: Snapshot, settings: AwsSettings) -> list[Finding]:
        findings: list[Finding] = []
        for region, data in net.regions(snapshot):
            groups = data.get("security_groups")
            if groups is None:
                findings.append(
                    self._region_finding(
                        snapshot,
                        region,
                        Status.ERROR,
                        "보안그룹 목록을 수집하지 못함",
                        {"errors": net.region_errors(snapshot, region, ("security_groups",))},
                    )
                )
                continue
            if not groups:
                findings.append(
                    self._region_finding(
                        snapshot, region, Status.NOT_APPLICABLE, "보안그룹이 없음", {}
                    )
                )
                continue
            attached = net.attached_counts(data)
            findings.extend(
                self._group_finding(snapshot, region, g, attached, settings) for g in groups
            )
        return findings

    def _group_finding(
        self,
        snapshot: Snapshot,
        region: str,
        group: dict[str, Any],
        attached: dict[str, int] | None,
        settings: AwsSettings,
    ) -> Finding:
        open_rules: list[dict[str, Any]] = []
        for permission in group.get("IpPermissions", []):
            cidrs = net.open_cidrs(permission)
            if not cidrs:
                continue
            matched = self._matches(permission, settings)
            if not matched:
                continue
            entry: dict[str, Any] = {
                "protocol": permission.get("IpProtocol"),
                "from_port": permission.get("FromPort"),
                "to_port": permission.get("ToPort"),
                "cidrs": cidrs,
            }
            if isinstance(matched, list):
                entry["matched_ports"] = matched
            open_rules.append(entry)

        group_id: str = group["GroupId"]
        evidence: dict[str, Any] = {
            "group_name": group.get("GroupName"),
            "vpc_id": group.get("VpcId"),
            "open_rules": open_rules,
            "prefix_lists": net.prefix_lists(group),
            "attached_interfaces": None if attached is None else attached.get(group_id, 0),
            **self._extra_evidence(settings),
        }
        if open_rules:
            status, message = self._violation_status, f"{self._violation}: {group_id}"
        else:
            status, message = Status.PASS, f"{self._violation}이 없음: {group_id}"
        return self.finding(
            snapshot,
            resource=group_id,
            region=region,
            status=status,
            message=message,
            evidence=evidence,
        )

    def _region_finding(
        self,
        snapshot: Snapshot,
        region: str,
        status: Status,
        message: str,
        evidence: dict[str, Any],
    ) -> Finding:
        return self.finding(
            snapshot,
            resource=ACCOUNT_RESOURCE,
            region=region,
            status=status,
            message=message,
            evidence=evidence,
        )
