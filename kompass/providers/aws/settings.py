"""AWS 판정 기준값 (`kompass.yaml`의 `aws:`, ADR-017·057).

기본값은 일반적인 권고 수준이다. 조직 기준이 다르면 `kompass.yaml`의 `aws:` 아래에서 바꾼다.
판정 결과에는 적용한 기준값을 함께 남긴다. 항목은 그 값을 쓰는 룰을 구현할 때 추가한다.
"""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class _Section(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class CloudTrailSettings(_Section):
    # true면 관리 이벤트를 읽기·쓰기 모두 기록해야 CT-001 PASS
    require_read_events: bool = True


class Ec2Settings(_Section):
    # SG-001: 전체 개방되면 안 되는 관리 포트
    admin_ports: tuple[int, ...] = (22, 3389)
    # SG-003: 전체 개방되면 안 되는 데이터베이스 포트
    db_ports: tuple[int, ...] = (3306, 5432, 1433, 1521, 27017, 6379)
    # SG-005: 전체 개방을 허용하는 공개 서비스 포트. 이 밖의 전체 개방은 검토 대상 (ADR-059)
    public_ports: tuple[int, ...] = (80, 443)


class S3Settings(_Section):
    # S3-004: true면 SSE-KMS(aws:kms, aws:kms:dsse)일 때만 PASS
    require_kms: bool = False
    # S3-005: true면 다른 버킷의 서버 액세스 로그를 받는 버킷은 판정에서 제외(N/A)
    exclude_log_target_buckets: bool = False


class PasswordPolicySettings(_Section):
    # IAM-004 (KISA CA-04, ADR-014): 영문자·숫자·특수문자 중 2종이면 10자, 3종이면 8자 이상
    min_length_two_types: int = 10
    min_length_three_types: int = 8


class IamSettings(_Section):
    unused_credential_days: int = 90  # IAM-005
    access_key_rotation_days: int = 90  # IAM-006
    root_recent_use_days: int = 90  # IAM-008
    password_policy: PasswordPolicySettings = PasswordPolicySettings()
    # IAM-010 (KISA CA-05): 인스턴스 생성·삭제·수정·접속 작업. 와일드카드(*, ?) 허용
    instance_actions: tuple[str, ...] = (
        "ec2:RunInstances",
        "ec2:TerminateInstances",
        "ec2:StartInstances",
        "ec2:StopInstances",
        "ec2:ModifyInstanceAttribute",
        "ssm:StartSession",
        "ssm:SendCommand",
        "ec2-instance-connect:SendSSHPublicKey",
        "ec2-instance-connect:SendSerialConsoleSSHPublicKey",
    )
    # IAM-011 (KISA CA-06): 방화벽·라우팅·로드 밸런서·DNS 등 네트워크 리소스 생성·삭제·수정 작업
    network_actions: tuple[str, ...] = (
        "ec2:CreateSecurityGroup",
        "ec2:DeleteSecurityGroup",
        "ec2:AuthorizeSecurityGroupIngress",
        "ec2:AuthorizeSecurityGroupEgress",
        "ec2:RevokeSecurityGroupIngress",
        "ec2:ModifySecurityGroupRules",
        "ec2:CreateNetworkAclEntry",
        "ec2:ReplaceNetworkAclEntry",
        "ec2:CreateVpc",
        "ec2:DeleteVpc",
        "ec2:CreateSubnet",
        "ec2:ModifySubnetAttribute",
        "ec2:CreateRoute",
        "ec2:ReplaceRoute",
        "ec2:CreateRouteTable",
        "ec2:AssociateRouteTable",
        "ec2:CreateInternetGateway",
        "ec2:AttachInternetGateway",
        "ec2:CreateNatGateway",
        "ec2:CreateVpcPeeringConnection",
        "ec2:AssociateAddress",
        "elasticloadbalancing:CreateLoadBalancer",
        "elasticloadbalancing:DeleteLoadBalancer",
        "elasticloadbalancing:CreateListener",
        "elasticloadbalancing:ModifyListener",
        "route53:CreateHostedZone",
        "route53:ChangeResourceRecordSets",
    )


class RdsSettings(_Section):
    # RDS-004 (KISA CA-18): 자동 백업 보존 기간 최소 일수. 0이면 자동 백업 꺼짐
    min_backup_retention_days: int = Field(default=7, ge=1)


class BackupSettings(_Section):
    # BKP-002 (KISA CA-18): 백업 계획 규칙의 최소 보존 일수. RDS-004 기본값과 같다
    min_retention_days: int = Field(default=7, ge=1)
    # BKP-003 (KISA CA-18): 마지막 백업 뒤 허용하는 최대 경과 일수
    max_backup_age_days: int = Field(default=7, ge=1)


class ElbSettings(_Section):
    # ELB-002 (KISA CA-12): 리스너 보안 정책이 허용해도 되는 최소 TLS 버전
    min_tls_version: Literal["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"] = "TLSv1.2"


class LogsSettings(_Section):
    # LOG-001·CT-002 (KISA CA-17): 보안 로그 최소 보존 일수
    min_retention_days: int = Field(default=365, ge=1)
    # LOG-001: 보안 로그로 보는 CloudWatch 로그 그룹 이름 접두사 (추적·흐름 로그 대상 그룹 외)
    security_log_group_prefixes: tuple[str, ...] = ("/aws/rds/",)


class AwsSettings(_Section):
    """AWS 룰이 쓰는 판정 기준값. 필드 순서가 판정 결과 파일의 기준값 순서다."""

    cloudtrail: CloudTrailSettings = CloudTrailSettings()
    ec2: Ec2Settings = Ec2Settings()
    s3: S3Settings = S3Settings()
    iam: IamSettings = IamSettings()
    rds: RdsSettings = RdsSettings()
    backup: BackupSettings = BackupSettings()
    elb: ElbSettings = ElbSettings()
    logs: LogsSettings = LogsSettings()
