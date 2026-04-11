from datetime import datetime, timezone
from typing import Optional
from uuid import uuid4

from app.repositories.scan_repository import (
    get_findings as get_scan_findings,
    get_scan as get_saved_scan,
    list_scans as list_saved_scans,
    save_scan,
)
from app.schemas.scan import ScanDetail, ScanRequest, ScanSummary
from app.services.scanner import build_mock_findings


def create_scan(payload: ScanRequest) -> ScanDetail:
    created_at = datetime.now(timezone.utc)
    findings = build_mock_findings(payload)
    completed_at = datetime.now(timezone.utc)

    scan = ScanDetail(
        scan_id=f"scan-{uuid4().hex[:12]}",
        cloud_provider=payload.cloud_provider,
        account_name=payload.account_name,
        region=payload.region,
        status="completed",
        message=(
            f"Scan completed for {payload.account_name} in {payload.region}. "
            f"Sentinel-Graph identified {len(findings)} findings."
        ),
        created_at=created_at,
        completed_at=completed_at,
        findings_count=len(findings),
        findings=findings,
    )
    save_scan(scan)
    return scan


def list_scans() -> list[ScanSummary]:
    return list_saved_scans()


def get_scan(scan_id: str) -> Optional[ScanDetail]:
    return get_saved_scan(scan_id)


def get_findings(scan_id: str):
    return get_scan_findings(scan_id)
