"""AWS 룰 목록. 실행기는 `kompass.core.rules.engine`에 있다 (ADR-057).

순서가 finding 순서가 된다.
"""

from kompass.core.rules.base import BaseRule
from kompass.providers.aws.rules.backup.bkp_001_backup_plan import Bkp001BackupPlan
from kompass.providers.aws.rules.backup.bkp_002_retention import Bkp002Retention
from kompass.providers.aws.rules.backup.bkp_003_recent_backup import Bkp003RecentBackup
from kompass.providers.aws.rules.cloudtrail.ct_001_multi_region_trail import Ct001MultiRegionTrail
from kompass.providers.aws.rules.cloudtrail.ct_002_log_bucket_retention import (
    Ct002LogBucketRetention,
)
from kompass.providers.aws.rules.ec2.sg_001_admin_port_open import Sg001AdminPortOpen
from kompass.providers.aws.rules.ec2.sg_002_all_ports_open import Sg002AllPortsOpen
from kompass.providers.aws.rules.ec2.sg_003_db_port_open import Sg003DbPortOpen
from kompass.providers.aws.rules.ec2.sg_004_default_group_in_use import Sg004DefaultGroupInUse
from kompass.providers.aws.rules.ec2.sg_005_unlisted_port_open import Sg005UnlistedPortOpen
from kompass.providers.aws.rules.ec2.vpc_001_subnet_separation import Vpc001SubnetSeparation
from kompass.providers.aws.rules.ec2.vpc_002_public_ip_interface import Vpc002PublicIpInterface
from kompass.providers.aws.rules.ec2.vpc_003_flow_logs import Vpc003FlowLogs
from kompass.providers.aws.rules.elb.elb_001_plaintext_listener import Elb001PlaintextListener
from kompass.providers.aws.rules.elb.elb_002_tls_policy import Elb002TlsPolicy
from kompass.providers.aws.rules.guardduty.gd_001_detector_enabled import Gd001DetectorEnabled
from kompass.providers.aws.rules.guardduty.gd_002_finding_alerts import Gd002FindingAlerts
from kompass.providers.aws.rules.iam.iam_001_root_mfa import Iam001RootMfa
from kompass.providers.aws.rules.iam.iam_002_root_access_key import Iam002RootAccessKey
from kompass.providers.aws.rules.iam.iam_003_console_user_mfa import Iam003ConsoleUserMfa
from kompass.providers.aws.rules.iam.iam_004_password_policy import Iam004PasswordPolicy
from kompass.providers.aws.rules.iam.iam_005_unused_credentials import Iam005UnusedCredentials
from kompass.providers.aws.rules.iam.iam_006_access_key_rotation import Iam006AccessKeyRotation
from kompass.providers.aws.rules.iam.iam_007_admin_users import Iam007AdminUsers
from kompass.providers.aws.rules.iam.iam_008_root_recent_use import Iam008RootRecentUse
from kompass.providers.aws.rules.iam.iam_009_external_identity import Iam009ExternalIdentity
from kompass.providers.aws.rules.iam.iam_010_instance_permissions import Iam010InstancePermissions
from kompass.providers.aws.rules.iam.iam_011_network_permissions import Iam011NetworkPermissions
from kompass.providers.aws.rules.logs.log_001_security_log_retention import (
    Log001SecurityLogRetention,
)
from kompass.providers.aws.rules.rds.rds_001_storage_encryption import Rds001StorageEncryption
from kompass.providers.aws.rules.rds.rds_002_public_access import Rds002PublicAccess
from kompass.providers.aws.rules.rds.rds_003_log_exports import Rds003LogExports
from kompass.providers.aws.rules.rds.rds_004_backup_retention import Rds004BackupRetention
from kompass.providers.aws.rules.rds.rds_005_ssl_enforcement import Rds005SslEnforcement
from kompass.providers.aws.rules.rds.rds_006_public_snapshot import Rds006PublicSnapshot
from kompass.providers.aws.rules.s3.s3_001_account_public_access_block import (
    S3001AccountPublicAccessBlock,
)
from kompass.providers.aws.rules.s3.s3_002_bucket_public_access_block import (
    S3002BucketPublicAccessBlock,
)
from kompass.providers.aws.rules.s3.s3_003_public_bucket_policy import S3003PublicBucketPolicy
from kompass.providers.aws.rules.s3.s3_004_default_encryption import S3004DefaultEncryption
from kompass.providers.aws.rules.s3.s3_005_access_logging import S3005AccessLogging
from kompass.providers.aws.rules.s3.s3_006_public_bucket_acl import S3006PublicBucketAcl
from kompass.providers.aws.rules.s3.s3_007_secure_transport import S3007SecureTransport
from kompass.providers.aws.settings import AwsSettings

RULES: tuple[BaseRule[AwsSettings], ...] = (
    Ct001MultiRegionTrail(),
    Ct002LogBucketRetention(),
    Sg001AdminPortOpen(),
    Sg002AllPortsOpen(),
    Sg003DbPortOpen(),
    Sg004DefaultGroupInUse(),
    Sg005UnlistedPortOpen(),
    Vpc001SubnetSeparation(),
    Vpc002PublicIpInterface(),
    Vpc003FlowLogs(),
    S3001AccountPublicAccessBlock(),
    S3002BucketPublicAccessBlock(),
    S3003PublicBucketPolicy(),
    S3004DefaultEncryption(),
    S3005AccessLogging(),
    S3006PublicBucketAcl(),
    S3007SecureTransport(),
    Iam001RootMfa(),
    Iam002RootAccessKey(),
    Iam003ConsoleUserMfa(),
    Iam004PasswordPolicy(),
    Iam005UnusedCredentials(),
    Iam006AccessKeyRotation(),
    Iam007AdminUsers(),
    Iam008RootRecentUse(),
    Iam009ExternalIdentity(),
    Iam010InstancePermissions(),
    Iam011NetworkPermissions(),
    Rds001StorageEncryption(),
    Rds002PublicAccess(),
    Rds003LogExports(),
    Rds004BackupRetention(),
    Rds005SslEnforcement(),
    Rds006PublicSnapshot(),
    Elb001PlaintextListener(),
    Elb002TlsPolicy(),
    Gd001DetectorEnabled(),
    Gd002FindingAlerts(),
    Log001SecurityLogRetention(),
    Bkp001BackupPlan(),
    Bkp002Retention(),
    Bkp003RecentBackup(),
)
