from dataclasses import dataclass, field
from typing import Optional
from uuid import uuid4

import boto3
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError, PartialCredentialsError

from app.schemas.scan import Finding

PUBLIC_ACL_URIS = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}


class AwsCollectionError(RuntimeError):
    pass


@dataclass
class CollectorResult:
    findings: list[Finding]
    notes: list[str] = field(default_factory=list)


def collect_public_s3_bucket_findings(region: str, s3_client=None) -> CollectorResult:
    client = s3_client or boto3.client("s3", region_name=region)

    try:
        buckets = client.list_buckets().get("Buckets", [])
    except (NoCredentialsError, PartialCredentialsError) as error:
        raise AwsCollectionError("AWS credentials are not configured for live S3 collection.") from error
    except (ClientError, BotoCoreError) as error:
        raise AwsCollectionError(f"Unable to list S3 buckets: {error}") from error

    findings: list[Finding] = []
    notes: list[str] = []
    inspected_buckets = 0

    for bucket in buckets:
        bucket_name = bucket["Name"]
        try:
            bucket_region = _get_bucket_region(client, bucket_name)
        except (ClientError, BotoCoreError) as error:
            notes.append(f"Skipped bucket {bucket_name}: unable to determine region ({error}).")
            continue

        if bucket_region not in {None, region}:
            continue

        inspected_buckets += 1
        try:
            evaluation = _evaluate_bucket_public_access(client, bucket_name)
        except (ClientError, BotoCoreError) as error:
            notes.append(f"Skipped bucket {bucket_name}: unable to evaluate public access ({error}).")
            continue
        notes.extend(evaluation["notes"])

        if evaluation["is_public"]:
            findings.append(
                Finding(
                    id=f"finding-{uuid4().hex[:12]}",
                    source="aws_live",
                    resource_type="s3_bucket",
                    resource_id=bucket_name,
                    severity="high",
                    control_id="CIS-AWS-3.1",
                    title="S3 bucket allows public access",
                    description=(
                        f"S3 bucket '{bucket_name}' appears publicly accessible in {region}. "
                        f"Evidence: {', '.join(evaluation['reasons'])}."
                    ),
                    recommended_fix=(
                        "Enable all four S3 Block Public Access settings and remove any public "
                        "bucket policy or ACL grants."
                    ),
                )
            )

    notes.insert(0, f"Live S3 collector inspected {inspected_buckets} bucket(s) in region {region}.")
    return CollectorResult(findings=findings, notes=notes)


def _evaluate_bucket_public_access(client, bucket_name: str) -> dict:
    notes: list[str] = []
    reasons: list[str] = []

    public_access_block = _get_public_access_block(client, bucket_name, notes)
    policy_is_public = _get_bucket_policy_status(client, bucket_name, notes)
    acl_is_public = _bucket_acl_is_public(client, bucket_name, notes)

    policy_restricted = public_access_block["BlockPublicPolicy"] or public_access_block["RestrictPublicBuckets"]
    acl_restricted = public_access_block["BlockPublicAcls"] or public_access_block["IgnorePublicAcls"]

    if policy_is_public and not policy_restricted:
        reasons.append("bucket policy is public while public policy blocking is disabled")
    if acl_is_public and not acl_restricted:
        reasons.append("bucket ACL grants public access while ACL blocking is disabled")

    return {
        "is_public": bool(reasons),
        "reasons": reasons,
        "notes": notes,
    }


def _get_bucket_region(client, bucket_name: str) -> Optional[str]:
    response = client.head_bucket(Bucket=bucket_name)
    return response.get("BucketRegion") or response.get("ResponseMetadata", {}).get(
        "HTTPHeaders", {}
    ).get("x-amz-bucket-region")


def _get_public_access_block(client, bucket_name: str, notes: list[str]) -> dict:
    default_block = {
        "BlockPublicAcls": False,
        "IgnorePublicAcls": False,
        "BlockPublicPolicy": False,
        "RestrictPublicBuckets": False,
    }

    try:
        response = client.get_public_access_block(Bucket=bucket_name)
        return response.get("PublicAccessBlockConfiguration", default_block)
    except ClientError as error:
        error_code = error.response["Error"]["Code"]
        if error_code == "NoSuchPublicAccessBlockConfiguration":
            notes.append(f"Bucket {bucket_name} has no bucket-level Block Public Access configuration.")
            return default_block
        notes.append(f"Skipped bucket-level public access block check for {bucket_name}: {error_code}.")
        return default_block


def _get_bucket_policy_status(client, bucket_name: str, notes: list[str]) -> bool:
    try:
        response = client.get_bucket_policy_status(Bucket=bucket_name)
        return response.get("PolicyStatus", {}).get("IsPublic", False)
    except ClientError as error:
        error_code = error.response["Error"]["Code"]
        if error_code in {"NoSuchBucketPolicy", "NoSuchBucket"}:
            return False
        notes.append(f"Skipped bucket policy status check for {bucket_name}: {error_code}.")
        return False


def _bucket_acl_is_public(client, bucket_name: str, notes: list[str]) -> bool:
    try:
        response = client.get_bucket_acl(Bucket=bucket_name)
    except ClientError as error:
        notes.append(f"Skipped bucket ACL check for {bucket_name}: {error.response['Error']['Code']}.")
        return False

    for grant in response.get("Grants", []):
        grantee = grant.get("Grantee", {})
        permission = grant.get("Permission")
        if (
            grantee.get("Type") == "Group"
            and grantee.get("URI") in PUBLIC_ACL_URIS
            and permission in {"READ", "FULL_CONTROL"}
        ):
            return True

    return False
