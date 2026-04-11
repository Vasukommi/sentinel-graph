from datetime import datetime

from pydantic import BaseModel


class FindingAnalysis(BaseModel):
    finding_id: str
    scan_id: str
    model: str
    risk_summary: str
    impact: str
    reasoning: list[str]
    remediation_steps: list[str]
    terraform_fix: str
    created_at: datetime
