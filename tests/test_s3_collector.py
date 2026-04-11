import boto3
from botocore.stub import Stubber

from app.integrations.aws.s3_collector import collect_public_s3_bucket_findings


def test_collect_public_s3_bucket_findings_detects_public_bucket() -> None:
    client = boto3.client(
        "s3",
        region_name="us-east-1",
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
    )
    stubber = Stubber(client)

    stubber.add_response(
        "list_buckets",
        {
            "Buckets": [
                {"Name": "public-demo-bucket"},
                {"Name": "private-demo-bucket"},
            ],
            "Owner": {"DisplayName": "demo", "ID": "owner-id"},
        },
    )
    stubber.add_response("head_bucket", {"BucketRegion": "us-east-1"}, {"Bucket": "public-demo-bucket"})
    stubber.add_response(
        "get_public_access_block",
        {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": False,
                "IgnorePublicAcls": False,
                "BlockPublicPolicy": False,
                "RestrictPublicBuckets": False,
            }
        },
        {"Bucket": "public-demo-bucket"},
    )
    stubber.add_response(
        "get_bucket_policy_status",
        {"PolicyStatus": {"IsPublic": True}},
        {"Bucket": "public-demo-bucket"},
    )
    stubber.add_response(
        "get_bucket_acl",
        {
            "Owner": {"DisplayName": "demo", "ID": "owner-id"},
            "Grants": [],
        },
        {"Bucket": "public-demo-bucket"},
    )
    stubber.add_response("head_bucket", {"BucketRegion": "us-east-1"}, {"Bucket": "private-demo-bucket"})
    stubber.add_response(
        "get_public_access_block",
        {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            }
        },
        {"Bucket": "private-demo-bucket"},
    )
    stubber.add_response(
        "get_bucket_policy_status",
        {"PolicyStatus": {"IsPublic": False}},
        {"Bucket": "private-demo-bucket"},
    )
    stubber.add_response(
        "get_bucket_acl",
        {
            "Owner": {"DisplayName": "demo", "ID": "owner-id"},
            "Grants": [],
        },
        {"Bucket": "private-demo-bucket"},
    )

    stubber.activate()
    result = collect_public_s3_bucket_findings(region="us-east-1", s3_client=client)
    stubber.deactivate()

    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.source == "aws_live"
    assert finding.resource_id == "public-demo-bucket"
    assert result.notes[0] == "Live S3 collector inspected 2 bucket(s) in region us-east-1."
