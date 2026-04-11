from dataclasses import dataclass, field
from uuid import uuid4

from app.integrations.aws.s3_collector import AwsCollectionError, collect_public_s3_bucket_findings
from app.schemas.scan import Finding, ScanRequest


@dataclass
class ScanBuildResult:
    findings: list[Finding]
    notes: list[str] = field(default_factory=list)


def build_scan_findings(payload: ScanRequest) -> ScanBuildResult:
    findings: list[Finding] = []
    notes: list[str] = []

    try:
        s3_result = collect_public_s3_bucket_findings(region=payload.region)
        findings.extend(s3_result.findings)
        notes.extend(s3_result.notes)
    except AwsCollectionError as error:
        findings.append(build_mock_s3_finding(payload))
        notes.append(
            "Live S3 collector unavailable: "
            f"{str(error).rstrip('.')}. Falling back to a mock S3 finding."
        )

    findings.extend(build_mock_infrastructure_findings(payload))
    if not notes:
        notes.append("Scan completed with mocked findings only.")

    return ScanBuildResult(findings=findings, notes=notes)


def build_mock_s3_finding(payload: ScanRequest) -> Finding:
    return Finding(
        id=f"finding-{uuid4().hex[:12]}",
        source="mock",
        resource_type="s3_bucket",
        resource_id=f"{payload.account_name}-uploads",
        severity="high",
        control_id="CIS-AWS-3.1",
        title="S3 bucket allows public access",
        description=(
            "The bucket policy or public access configuration allows data to be accessed "
            "from the internet."
        ),
        recommended_fix=(
            "Block public access for the bucket and restrict access through IAM roles only."
        ),
    )


def build_mock_infrastructure_findings(payload: ScanRequest) -> list[Finding]:
    return [
        Finding(
            id=f"finding-{uuid4().hex[:12]}",
            source="mock",
            resource_type="security_group",
            resource_id=f"sg-{payload.region}-open-ssh",
            severity="high",
            control_id="CIS-AWS-4.1",
            title="Security group exposes SSH to the internet",
            description=(
                "Port 22 is open to 0.0.0.0/0, which increases the risk of brute-force attacks."
            ),
            recommended_fix=(
                "Restrict SSH access to a trusted IP range or remove the rule entirely."
            ),
        ),
        Finding(
            id=f"finding-{uuid4().hex[:12]}",
            source="mock",
            resource_type="iam_policy",
            resource_id="policy/AdminAccessLike",
            severity="medium",
            control_id="CIS-AWS-1.16",
            title="IAM policy grants broad administrative permissions",
            description=(
                "A policy attached to a principal includes wildcard actions or resources that "
                "violate least-privilege expectations."
            ),
            recommended_fix=(
                "Replace wildcard permissions with scoped actions and resource-level constraints."
            ),
        ),
    ]
