from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field

ScanStatus = Literal["queued", "running", "completed", "failed"]
Severity = Literal["critical", "high", "medium", "low"]
FindingSource = Literal["aws_live", "mock"]


class ScanRequest(BaseModel):
    cloud_provider: Literal["aws"] = Field(
        ...,
        description="Cloud provider that Sentinel-Graph should scan.",
    )
    account_name: str = Field(..., min_length=1, description="Friendly name for the target account.")
    region: str = Field(..., min_length=1, description="Primary AWS region for the scan.")


class Finding(BaseModel):
    id: str
    source: FindingSource
    resource_type: str
    resource_id: str
    severity: Severity
    control_id: str
    title: str
    description: str
    recommended_fix: str


class ScanSummary(BaseModel):
    scan_id: str
    cloud_provider: str
    account_name: str
    region: str
    status: ScanStatus
    message: str
    notes: list[str] = Field(default_factory=list)
    created_at: datetime
    completed_at: Optional[datetime] = None
    findings_count: int


class ScanDetail(ScanSummary):
    findings: list[Finding]
