from fastapi.testclient import TestClient

from app.integrations.aws.s3_collector import CollectorResult
from app.main import create_app
from app.schemas.analysis import FindingAnalysis
from app.schemas.scan import Finding


def test_health_check(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SENTINEL_GRAPH_DB_PATH", str(tmp_path / "test.db"))

    with TestClient(create_app()) as client:
        response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "sentinel-graph"}


def test_scan_workflow_persists_records(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SENTINEL_GRAPH_DB_PATH", str(tmp_path / "test.db"))
    monkeypatch.setattr(
        "app.services.scanner.collect_public_s3_bucket_findings",
        lambda region: CollectorResult(
            findings=[
                Finding(
                    id="finding-live-s3",
                    source="aws_live",
                    resource_type="s3_bucket",
                    resource_id="production-demo-public",
                    severity="high",
                    control_id="CIS-AWS-3.1",
                    title="S3 bucket allows public access",
                    description="A live S3 collector detected a public bucket.",
                    recommended_fix="Enable S3 Block Public Access and remove the public bucket policy.",
                )
            ],
            notes=["Live S3 collector inspected 1 bucket(s) in region us-east-1."],
        ),
    )

    with TestClient(create_app()) as client:
        create_response = client.post(
            "/scans",
            json={
                "cloud_provider": "aws",
                "account_name": "production-demo",
                "region": "us-east-1",
            },
        )

        assert create_response.status_code == 201
        created_scan = create_response.json()
        scan_id = created_scan["scan_id"]
        assert created_scan["findings_count"] == 3
        assert created_scan["notes"] == ["Live S3 collector inspected 1 bucket(s) in region us-east-1."]
        assert created_scan["findings"][0]["source"] == "aws_live"

        detail_response = client.get(f"/scans/{scan_id}")
        findings_response = client.get(f"/scans/{scan_id}/findings")
        list_response = client.get("/scans")

    assert detail_response.status_code == 200
    assert detail_response.json()["scan_id"] == scan_id
    assert detail_response.json()["notes"] == ["Live S3 collector inspected 1 bucket(s) in region us-east-1."]
    assert findings_response.status_code == 200
    assert len(findings_response.json()) == 3
    assert list_response.status_code == 200
    assert list_response.json()[0]["scan_id"] == scan_id


def test_finding_analysis_workflow_persists_records(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SENTINEL_GRAPH_DB_PATH", str(tmp_path / "test.db"))
    monkeypatch.setattr(
        "app.services.scanner.collect_public_s3_bucket_findings",
        lambda region: CollectorResult(
            findings=[
                Finding(
                    id="finding-live-analysis",
                    source="aws_live",
                    resource_type="s3_bucket",
                    resource_id="analysis-demo-public",
                    severity="high",
                    control_id="CIS-AWS-3.1",
                    title="S3 bucket allows public access",
                    description="A live S3 collector detected a public bucket.",
                    recommended_fix="Enable S3 Block Public Access and remove the public bucket policy.",
                )
            ],
            notes=["Live S3 collector inspected 1 bucket(s) in region us-east-1."],
        ),
    )

    def fake_request_openai_finding_analysis(scan, finding):
        return FindingAnalysis(
            finding_id=finding.id,
            scan_id=scan.scan_id,
            model="test-model",
            risk_summary="Public access allows unintended data exposure.",
            impact="Sensitive data in the bucket could be read from the internet.",
            reasoning=[
                "The bucket is reachable beyond trusted principals.",
                "The configuration violates the mapped CIS control.",
            ],
            remediation_steps=[
                "Enable S3 Block Public Access.",
                "Tighten the bucket policy to trusted IAM roles only.",
            ],
            terraform_fix='resource "aws_s3_bucket_public_access_block" "this" {}',
            created_at="2026-04-11T00:00:00Z",
        )

    monkeypatch.setattr(
        "app.services.analysis_service.request_openai_finding_analysis",
        fake_request_openai_finding_analysis,
    )

    with TestClient(create_app()) as client:
        create_scan_response = client.post(
            "/scans",
            json={
                "cloud_provider": "aws",
                "account_name": "analysis-demo",
                "region": "us-east-1",
            },
        )

        scan = create_scan_response.json()
        finding_id = scan["findings"][0]["id"]

        create_analysis_response = client.post(f"/scans/{scan['scan_id']}/findings/{finding_id}/analysis")
        get_analysis_response = client.get(f"/scans/{scan['scan_id']}/findings/{finding_id}/analysis")

    assert create_analysis_response.status_code == 201
    assert create_analysis_response.json()["model"] == "test-model"
    assert get_analysis_response.status_code == 200
    assert get_analysis_response.json()["finding_id"] == finding_id
