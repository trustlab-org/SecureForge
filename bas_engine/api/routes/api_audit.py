"""
API Security Audit endpoints.
OpenAPI / Swagger spec ingestion, scoping verification, and OWASP API Top 10 automated testing.
"""
import aiohttp
import json
import logging
from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from bas_engine.database.connection import AsyncSessionLocal
from bas_engine.database.models import ApiAuditScanDB
from bas_engine.core.scoping import ScopingValidator
from bas_engine.attack_modules.api_audit.openapi_parser import OpenAPIParser
from bas_engine.attack_modules.api_audit.api_scanner import APISecurityScanner

router = APIRouter()
logger = logging.getLogger("secureforge.api.api_audit")


async def get_db():
    async with AsyncSessionLocal() as session:
        yield session


class ApiScanCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    target_url: str = Field(..., description="Base API URL e.g. http://localhost:8000")
    spec_url: Optional[str] = Field(None, description="Optional URL to OpenAPI/Swagger JSON")
    spec_json: Optional[Dict[str, Any]] = Field(None, description="Inline OpenAPI specification")
    options: Optional[Dict[str, Any]] = Field(default_factory=dict)


@router.get("/scans")
async def list_scans(db: AsyncSession = Depends(get_db)):
    """List all API security audit scans."""
    stmt = select(ApiAuditScanDB).order_by(ApiAuditScanDB.created_at.desc())
    res = await db.execute(stmt)
    scans = res.scalars().all()
    return [
        {
            "id": s.id,
            "name": s.name,
            "target_url": s.target_url,
            "spec_url": s.spec_url,
            "status": s.status,
            "stats": s.stats or {},
            "findings_count": len(s.vulnerabilities_found or []),
            "created_by": s.created_by,
            "created_at": s.created_at.isoformat() if s.created_at else None
        }
        for s in scans
    ]


@router.post("/scans", status_code=status.HTTP_201_CREATED)
async def start_scan(
    payload: ApiScanCreate,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    """Launch an automated OpenAPI security audit scan."""
    creator = getattr(request.state, "role", "Operator")

    # 1. Scope Verification
    validator = ScopingValidator()
    in_scope, reason = validator.is_target_in_scope(payload.target_url)
    if not in_scope:
        raise HTTPException(status_code=400, detail=f"Target URL is out of authorized scope: {reason}")

    # 2. Extract or Fetch OpenAPI Specification
    spec_data = payload.spec_json
    spec_format = "inline_json" if spec_data else "endpoints_fallback"

    if not spec_data and payload.spec_url:
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(payload.spec_url, timeout=5) as resp:
                    if resp.status == 200:
                        spec_data = await resp.json()
                        spec_format = "openapi_url"
        except Exception as e:
            logger.debug(f"Failed to fetch remote spec from {payload.spec_url}: {e}")

    # Fallback default endpoints if spec couldn't be loaded
    endpoints = []
    if spec_data:
        endpoints = OpenAPIParser.parse_spec(spec_data, base_url=payload.target_url)
    else:
        # Standard common API routes to test
        endpoints = [
            {"path": "/api/v1/health", "method": "GET", "has_auth": False},
            {"path": "/api/v1/simulations", "method": "GET", "has_auth": True},
            {"path": "/api/v1/modules", "method": "GET", "has_auth": True},
            {"path": "/api/v1/results/1", "method": "GET", "has_auth": True},
            {"path": "/docs", "method": "GET", "has_auth": False}
        ]

    # Create Scan Record
    scan = ApiAuditScanDB(
        name=payload.name,
        target_url=payload.target_url,
        spec_url=payload.spec_url,
        spec_format=spec_format,
        status="RUNNING",
        created_by=creator
    )
    db.add(scan)
    await db.commit()
    await db.refresh(scan)

    # 3. Execute Scan Battery
    scanner = APISecurityScanner()
    scan_results = await scanner.scan_endpoints(
        target_url=payload.target_url,
        endpoints=endpoints,
        options=payload.options
    )

    # Update DB record with completed results
    scan.status = "COMPLETED"
    scan.endpoints_scanned = scan_results.get("endpoints_scanned", [])
    scan.vulnerabilities_found = scan_results.get("vulnerabilities_found", [])
    scan.stats = scan_results.get("stats", {})
    await db.commit()
    await db.refresh(scan)

    return {
        "status": "success",
        "scan_id": scan.id,
        "name": scan.name,
        "stats": scan.stats,
        "findings": scan.vulnerabilities_found
    }


@router.get("/scans/{scan_id}")
async def get_scan_details(scan_id: str, db: AsyncSession = Depends(get_db)):
    """Retrieve full results of an API audit scan."""
    stmt = select(ApiAuditScanDB).where(ApiAuditScanDB.id == scan_id)
    res = await db.execute(stmt)
    scan = res.scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    return {
        "id": scan.id,
        "name": scan.name,
        "target_url": scan.target_url,
        "spec_url": scan.spec_url,
        "status": scan.status,
        "stats": scan.stats or {},
        "endpoints_scanned": scan.endpoints_scanned or [],
        "vulnerabilities_found": scan.vulnerabilities_found or [],
        "created_by": scan.created_by,
        "created_at": scan.created_at.isoformat() if scan.created_at else None
    }
