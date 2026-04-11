from fastapi.testclient import TestClient

from app.main import create_app


def test_health_check(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SENTINEL_GRAPH_DB_PATH", str(tmp_path / "test.db"))

    with TestClient(create_app()) as client:
        response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "sentinel-graph"}


def test_scan_workflow_persists_records(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SENTINEL_GRAPH_DB_PATH", str(tmp_path / "test.db"))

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

        detail_response = client.get(f"/scans/{scan_id}")
        findings_response = client.get(f"/scans/{scan_id}/findings")
        list_response = client.get("/scans")

    assert detail_response.status_code == 200
    assert detail_response.json()["scan_id"] == scan_id
    assert findings_response.status_code == 200
    assert len(findings_response.json()) == 3
    assert list_response.status_code == 200
    assert list_response.json()[0]["scan_id"] == scan_id
