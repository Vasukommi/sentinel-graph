from fastapi import APIRouter, HTTPException, status
from openai import OpenAIError

from app.schemas.analysis import FindingAnalysis
from app.schemas.scan import Finding, ScanDetail, ScanRequest, ScanSummary
from app.services.analysis_service import create_finding_analysis, get_finding_analysis
from app.services.scan_service import create_scan, get_findings, get_scan, list_scans

router = APIRouter(prefix="/scans", tags=["scans"])


@router.post("", response_model=ScanDetail, status_code=status.HTTP_201_CREATED)
def create_scan_route(payload: ScanRequest) -> ScanDetail:
    return create_scan(payload)


@router.get("", response_model=list[ScanSummary])
def list_scans_route() -> list[ScanSummary]:
    return list_scans()


@router.get("/{scan_id}", response_model=ScanDetail)
def get_scan_route(scan_id: str) -> ScanDetail:
    scan = get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    return scan


@router.get("/{scan_id}/findings", response_model=list[Finding])
def get_scan_findings_route(scan_id: str) -> list[Finding]:
    findings = get_findings(scan_id)
    if findings is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    return findings


@router.post(
    "/{scan_id}/findings/{finding_id}/analysis",
    response_model=FindingAnalysis,
    status_code=status.HTTP_201_CREATED,
)
def create_finding_analysis_route(scan_id: str, finding_id: str) -> FindingAnalysis:
    try:
        return create_finding_analysis(scan_id, finding_id)
    except ValueError as error:
        detail = str(error)
        if detail == "Scan not found":
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=detail) from error
        if detail == "Finding not found":
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=detail) from error
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=detail) from error
    except RuntimeError as error:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(error)) from error
    except OpenAIError as error:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"OpenAI analysis failed: {error}",
        ) from error


@router.get("/{scan_id}/findings/{finding_id}/analysis", response_model=FindingAnalysis)
def get_finding_analysis_route(scan_id: str, finding_id: str) -> FindingAnalysis:
    analysis = get_finding_analysis(scan_id, finding_id)
    if analysis is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding analysis not found")
    return analysis
