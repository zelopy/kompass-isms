"""AWS 점검 세션 옵션 (ADR-057).

`kompass aws collect|scan|investigate|mcp`가 쓰는 인증·대상 옵션과 세션 열기. 옵션을 세션으로 바꾼
뒤의 흐름(수집·판정·보고서·조사)은 공용이다.
"""

import typer

from kompass.providers.aws.session import ScanContext, open_scan

ProfileOption = typer.Option(None, "--profile", help="AWS CLI 프로필 (SecurityAudit 권한 권장).")
RegionOption = typer.Option(None, "--region", help="기본 호출 리전. 없으면 프로필의 리전.")
RegionsOption = typer.Option(
    None,
    "--regions",
    help=(
        "리전 리소스(EC2·VPC·RDS·ELB·GuardDuty·Backup·Logs)를 점검할 리전. "
        "쉼표로 구분하거나 여러 번 지정. 없으면 활성 리전 전체."
    ),
)
AccountOption = typer.Option(
    None, "--account-id", help="점검 대상 계정 ID. 실제 계정이 다르면 중단합니다."
)


def split_regions(values: list[str] | None) -> list[str] | None:
    if not values:
        return None
    return [r.strip() for value in values for r in value.split(",") if r.strip()]


def open_session(
    profile: str | None,
    region: str | None,
    regions: list[str] | None,
    account_id: str | None,
    *,
    err: bool = False,
) -> ScanContext:
    """읽기 전용 점검 세션을 열고 점검 정보를 출력한다. 실패하면 `SessionError`.

    `err`면 안내를 표준 오류로 출력한다 (MCP 서버는 표준 출력을 통신에 쓴다).
    """
    scan = open_scan(
        profile=profile,
        region=region,
        regions=split_regions(regions),
        expected_account_id=account_id,
    )
    if err:
        return scan
    typer.echo(f"점검 계정: {scan.account_id} ({scan.partition})")
    typer.echo(f"호출자: {scan.caller_arn}")
    typer.echo(f"기본 리전: {scan.home_region}, 점검 리전: {len(scan.regions)}개")
    if scan.excluded_regions:
        names = ", ".join(region for region, _ in scan.excluded_regions)
        typer.echo(
            f"경고: 접근이 거부된 리전 {len(scan.excluded_regions)}개를 점검 범위에서 뺐습니다 "
            f"(보고서에 범위 밖으로 표시): {names}",
            err=True,
        )
    return scan
