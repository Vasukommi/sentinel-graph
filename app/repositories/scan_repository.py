from typing import Optional

from app.core.database import get_connection
from app.schemas.scan import Finding, ScanDetail, ScanSummary


def save_scan(scan: ScanDetail) -> None:
    with get_connection() as connection:
        connection.execute(
            """
            INSERT INTO scans (
                scan_id, cloud_provider, account_name, region, status, message, created_at, completed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan.scan_id,
                scan.cloud_provider,
                scan.account_name,
                scan.region,
                scan.status,
                scan.message,
                scan.created_at.isoformat(),
                scan.completed_at.isoformat() if scan.completed_at else None,
            ),
        )
        connection.executemany(
            """
            INSERT INTO findings (
                id, scan_id, resource_type, resource_id, severity, control_id, title, description,
                recommended_fix
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    finding.id,
                    scan.scan_id,
                    finding.resource_type,
                    finding.resource_id,
                    finding.severity,
                    finding.control_id,
                    finding.title,
                    finding.description,
                    finding.recommended_fix,
                )
                for finding in scan.findings
            ],
        )


def list_scans() -> list[ScanSummary]:
    with get_connection() as connection:
        rows = connection.execute(
            """
            SELECT
                scans.scan_id,
                scans.cloud_provider,
                scans.account_name,
                scans.region,
                scans.status,
                scans.message,
                scans.created_at,
                scans.completed_at,
                COUNT(findings.id) AS findings_count
            FROM scans
            LEFT JOIN findings ON findings.scan_id = scans.scan_id
            GROUP BY scans.scan_id
            ORDER BY scans.created_at DESC
            """
        ).fetchall()

    return [
        ScanSummary(
            scan_id=row["scan_id"],
            cloud_provider=row["cloud_provider"],
            account_name=row["account_name"],
            region=row["region"],
            status=row["status"],
            message=row["message"],
            created_at=row["created_at"],
            completed_at=row["completed_at"],
            findings_count=row["findings_count"],
        )
        for row in rows
    ]


def get_scan(scan_id: str) -> Optional[ScanDetail]:
    with get_connection() as connection:
        row = connection.execute(
            """
            SELECT scan_id, cloud_provider, account_name, region, status, message, created_at, completed_at
            FROM scans
            WHERE scan_id = ?
            """,
            (scan_id,),
        ).fetchone()

    if row is None:
        return None

    findings = get_findings(scan_id)
    if findings is None:
        return None

    return ScanDetail(
        scan_id=row["scan_id"],
        cloud_provider=row["cloud_provider"],
        account_name=row["account_name"],
        region=row["region"],
        status=row["status"],
        message=row["message"],
        created_at=row["created_at"],
        completed_at=row["completed_at"],
        findings_count=len(findings),
        findings=findings,
    )


def get_findings(scan_id: str) -> Optional[list[Finding]]:
    with get_connection() as connection:
        scan_exists = connection.execute(
            "SELECT 1 FROM scans WHERE scan_id = ?",
            (scan_id,),
        ).fetchone()
        if scan_exists is None:
            return None

        rows = connection.execute(
            """
            SELECT id, resource_type, resource_id, severity, control_id, title, description, recommended_fix
            FROM findings
            WHERE scan_id = ?
            ORDER BY severity DESC, title ASC
            """,
            (scan_id,),
        ).fetchall()

    return [
        Finding(
            id=row["id"],
            resource_type=row["resource_type"],
            resource_id=row["resource_id"],
            severity=row["severity"],
            control_id=row["control_id"],
            title=row["title"],
            description=row["description"],
            recommended_fix=row["recommended_fix"],
        )
        for row in rows
    ]
