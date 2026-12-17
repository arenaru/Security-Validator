"""
FastAPI application entry point.
Replaces Streamlit app.py for MVC migration.

Run with: uvicorn backend.app_fastapi:app --host 0.0.0.0 --port 8000 --reload
"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.controllers.scan_controller import get_scan_service as controller_get_scan_service
from backend.controllers.scan_controller import router as scan_router
from backend.controllers.scan_controller import shutdown_scan_pool
from backend.models.scan_models import utc_now
from backend.services.scan_service import InMemoryScanStore, ScanService

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)

# Initialize services (singleton)
_scan_store = InMemoryScanStore()
_scan_service = ScanService(store=_scan_store)


def get_scan_service() -> ScanService:
    """Dependency injection: provide ScanService to routes."""
    return _scan_service


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Log startup/shutdown events."""
    logger.info(f"FastAPI app started at {utc_now().isoformat()}")
    yield
    shutdown_scan_pool()
    logger.info(f"FastAPI app shutdown at {utc_now().isoformat()}")


# Create FastAPI app
app = FastAPI(
    title="SecVal Scan API",
    version="0.1.0",
    description="Vulnerability scanner with MVC + service layer architecture",
    openapi_url="/api/docs/openapi.json",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    lifespan=lifespan,
)

# CORS only matters for a dev UI served from another port; production serves
# UI and API from one origin behind nginx. Wildcard origins with credentials
# would let any site drive the scanner from a logged-in browser.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register routers with dependency injection
app.dependency_overrides[controller_get_scan_service] = get_scan_service
app.include_router(scan_router)

# Health check root endpoint
@app.get("/", tags=["root"])
async def root():
    """Root endpoint - redirects to docs."""
    return {
        "message": "SecVal API - Vulnerability Scanner",
        "version": "0.1.0",
        "docs_url": "/api/docs",
        "redoc_url": "/api/redoc",
        "openapi_url": "/api/docs/openapi.json",
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "backend.app_fastapi:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info",
    )
