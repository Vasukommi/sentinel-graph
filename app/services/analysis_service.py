import json
from datetime import datetime, timezone
from typing import Optional

from openai import OpenAI

from app.core.config import get_openai_api_key, get_openai_model, get_openai_timeout_seconds
from app.repositories.scan_repository import (
    get_finding,
    get_finding_analysis as get_saved_finding_analysis,
    get_scan,
    save_finding_analysis,
)
from app.schemas.analysis import FindingAnalysis
from app.schemas.scan import Finding, ScanDetail


def request_openai_finding_analysis(scan: ScanDetail, finding: Finding) -> FindingAnalysis:
    client = OpenAI(
        api_key=get_openai_api_key(),
        timeout=get_openai_timeout_seconds(),
        max_retries=1,
    )
    model = get_openai_model()

    completion = client.chat.completions.create(
        model=model,
        response_format={"type": "json_object"},
        messages=[
            {
                "role": "system",
                "content": (
                    "You are Sentinel-Graph, a cloud security analyst. "
                    "Analyze the AWS finding and return only valid JSON with keys: "
                    "risk_summary, impact, reasoning, remediation_steps, terraform_fix. "
                    "reasoning and remediation_steps must be arrays of short strings."
                ),
            },
            {
                "role": "user",
                "content": (
                    f"Scan context:\n"
                    f"- cloud_provider: {scan.cloud_provider}\n"
                    f"- account_name: {scan.account_name}\n"
                    f"- region: {scan.region}\n"
                    f"- scan_id: {scan.scan_id}\n\n"
                    f"Finding:\n"
                    f"- finding_id: {finding.id}\n"
                    f"- source: {finding.source}\n"
                    f"- resource_type: {finding.resource_type}\n"
                    f"- resource_id: {finding.resource_id}\n"
                    f"- severity: {finding.severity}\n"
                    f"- control_id: {finding.control_id}\n"
                    f"- title: {finding.title}\n"
                    f"- description: {finding.description}\n"
                    f"- recommended_fix: {finding.recommended_fix}\n"
                ),
            },
        ],
    )

    content = completion.choices[0].message.content
    payload = json.loads(content)

    return FindingAnalysis(
        finding_id=finding.id,
        scan_id=scan.scan_id,
        model=model,
        risk_summary=payload["risk_summary"],
        impact=payload["impact"],
        reasoning=payload["reasoning"],
        remediation_steps=payload["remediation_steps"],
        terraform_fix=payload["terraform_fix"],
        created_at=datetime.now(timezone.utc),
    )


def create_finding_analysis(scan_id: str, finding_id: str) -> FindingAnalysis:
    existing_analysis = get_saved_finding_analysis(scan_id, finding_id)
    if existing_analysis is not None:
        return existing_analysis

    scan = get_scan(scan_id)
    if scan is None:
        raise ValueError("Scan not found")

    finding = get_finding(scan_id, finding_id)
    if finding is None:
        raise ValueError("Finding not found")

    analysis = request_openai_finding_analysis(scan, finding)
    save_finding_analysis(analysis)
    return analysis


def get_finding_analysis(scan_id: str, finding_id: str) -> Optional[FindingAnalysis]:
    return get_saved_finding_analysis(scan_id, finding_id)
