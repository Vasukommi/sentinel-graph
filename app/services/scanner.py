from uuid import uuid4

from app.schemas.scan import Finding, ScanRequest


def build_mock_findings(payload: ScanRequest) -> list[Finding]:
    return [
        Finding(
            id=f"finding-{uuid4().hex[:12]}",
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
        ),
        Finding(
            id=f"finding-{uuid4().hex[:12]}",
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
