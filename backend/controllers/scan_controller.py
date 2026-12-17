"""FastAPI routes for scan orchestration."""
from __future__ import annotations

import logging
import shutil
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import asdict

from fastapi import APIRouter, Depends, HTTPException, Query, status

from backend.models.scan_models import utc_now
from backend.schemas.scan_schemas import (
    ErrorPayload,
    ErrorResponse,
    HealthResponse,
    ScanAcceptedResponse,
    ScanCreateRequest,
    ScanStatusResponse,
    ScanSummaryResponse,
)
from backend.services.scan_service import ScanService

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api", tags=["scans"])

# Scans run for minutes. A dedicated pool caps how many run at once (the rest
# stay "pending") and keeps them out of the threads that serve requests.
MAX_CONCURRENT_SCANS = 2
_scan_pool = ThreadPoolExecutor(max_workers=MAX_CONCURRENT_SCANS, thread_name_prefix="scan")


def _log_scan_failure(scan_id: str):
    """run_scan records its own errors; anything escaping it would otherwise vanish inside the pool."""
    def callback(future: Future) -> None:
        exc = future.exception()
        if exc is not None:
            logger.error("scan %s crashed outside its error handling", scan_id, exc_info=exc)
    return callback


def shutdown_scan_pool() -> None:
    """Drop queued scans and stop waiting for running ones, so a reload or stop is not held hostage."""
    _scan_pool.shutdown(wait=False, cancel_futures=True)


def get_scan_service() -> ScanService:
    """Dependency placeholder overridden in app bootstrap."""
    raise RuntimeError("ScanService dependency is not configured")


def generate_trace_id() -> str:
    return str(uuid.uuid4())[:8]


def error_response(code: str, message: str) -> dict:
    error_resp = ErrorResponse(
        error=ErrorPayload(code=code, message=message, trace_id=generate_trace_id())
    )
    return asdict(error_resp)


@router.get("/health", response_model=HealthResponse, tags=["health"])
async def get_health() -> HealthResponse:
    return HealthResponse(
        status="ok",
        service="secval-api",
        version="0.1.0",
        time=utc_now(),
        dependencies={
            "scanner_engine": "up",
            "nmap": "up" if shutil.which("nmap") else "missing",
        },
    )


@router.post("/scans", response_model=ScanAcceptedResponse, status_code=status.HTTP_202_ACCEPTED)
def create_scan(
    request: ScanCreateRequest,
    service: ScanService = Depends(get_scan_service),
) -> ScanAcceptedResponse:
    try:
        job = service.create_job(request)
        _scan_pool.submit(service.run_scan, job.scan_id).add_done_callback(_log_scan_failure(job.scan_id))
        return ScanAcceptedResponse(
            scan_id=job.scan_id,
            status=job.status,
            created_at=job.created_at,
            message="Scan accepted",
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=error_response("BAD_REQUEST", str(exc)),
        ) from exc


@router.get("/scans/{scan_id}", response_model=ScanStatusResponse)
def get_scan_status(
    scan_id: str,
    include_results: bool = Query(
        True,
        description="Set false while polling progress; fetch once with true when the scan finishes.",
    ),
    service: ScanService = Depends(get_scan_service),
) -> ScanStatusResponse:
    # A plain def: building and serializing thousands of rows must not run on
    # the event loop, where it would stall every other request meanwhile.
    try:
        return service.get_status(scan_id, include_results=include_results)
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=error_response("SCAN_NOT_FOUND", f"scanId '{scan_id}' not found"),
        ) from exc


@router.post("/scans/{scan_id}/cancel", response_model=ScanStatusResponse)
def cancel_scan(
    scan_id: str,
    service: ScanService = Depends(get_scan_service),
) -> ScanStatusResponse:
    """Stop a queued or running scan and free its slot. Results gathered so far are kept."""
    try:
        service.cancel(scan_id)
        return service.get_status(scan_id, include_results=False)
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=error_response("SCAN_NOT_FOUND", f"scanId '{scan_id}' not found"),
        ) from exc


@router.get("/scans/{scan_id}/summary", response_model=ScanSummaryResponse)
def get_scan_summary(
    scan_id: str,
    service: ScanService = Depends(get_scan_service),
) -> ScanSummaryResponse:
    try:
        return service.get_summary(scan_id)
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=error_response("SCAN_NOT_FOUND", f"scanId '{scan_id}' not found"),
        ) from exc
