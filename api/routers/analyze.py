"""
Analysis endpoints
"""
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from typing import Optional
from sqlalchemy.ext.asyncio import AsyncSession

from database import get_db
from services import ThreatAnalyzer, CacheService, DeduplicationService
from slowapi import Limiter
from slowapi.util import get_remote_address

router = APIRouter()
limiter = Limiter(key_func=get_remote_address)


class AnalyzeRequest(BaseModel):
    """Request model for analysis"""
    value: str = Field(..., description="The value to analyze (IP, domain, URL, or hash)")
    use_cache: Optional[bool] = Field(True, description="Whether to use cached results")


class AnalyzeResponse(BaseModel):
    """Response model for analysis"""
    success: bool
    data: dict


@router.post("/ip", response_model=AnalyzeResponse)
@limiter.limit("10/minute")
async def analyze_ip(
    request: Request,
    analyze_req: AnalyzeRequest,
    db: AsyncSession = Depends(get_db)
):
    """
    Analyze an IP address across all threat intelligence sources
    """
    try:
        cache = CacheService()
        await cache.connect()
        dedup = DeduplicationService()
        analyzer = ThreatAnalyzer(cache, dedup)

        result = await analyzer.analyze_ip(
            db,
            analyze_req.value,
            use_cache=analyze_req.use_cache
        )

        await cache.disconnect()

        return {
            "success": True,
            "data": result
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/domain", response_model=AnalyzeResponse)
@limiter.limit("10/minute")
async def analyze_domain(
    request: Request,
    analyze_req: AnalyzeRequest,
    db: AsyncSession = Depends(get_db)
):
    """
    Analyze a domain across all threat intelligence sources
    """
    try:
        cache = CacheService()
        await cache.connect()
        dedup = DeduplicationService()
        analyzer = ThreatAnalyzer(cache, dedup)

        result = await analyzer.analyze_domain(
            db,
            analyze_req.value,
            use_cache=analyze_req.use_cache
        )

        await cache.disconnect()

        return {
            "success": True,
            "data": result
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/url", response_model=AnalyzeResponse)
@limiter.limit("10/minute")
async def analyze_url(
    request: Request,
    analyze_req: AnalyzeRequest,
    db: AsyncSession = Depends(get_db)
):
    """
    Analyze a URL across all threat intelligence sources
    """
    try:
        cache = CacheService()
        await cache.connect()
        dedup = DeduplicationService()
        analyzer = ThreatAnalyzer(cache, dedup)

        result = await analyzer.analyze_url(
            db,
            analyze_req.value,
            use_cache=analyze_req.use_cache
        )

        await cache.disconnect()

        return {
            "success": True,
            "data": result
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/hash", response_model=AnalyzeResponse)
@limiter.limit("10/minute")
async def analyze_hash(
    request: Request,
    analyze_req: AnalyzeRequest,
    db: AsyncSession = Depends(get_db)
):
    """
    Analyze a file hash across all threat intelligence sources
    """
    try:
        cache = CacheService()
        await cache.connect()
        dedup = DeduplicationService()
        analyzer = ThreatAnalyzer(cache, dedup)

        result = await analyzer.analyze_hash(
            db,
            analyze_req.value,
            use_cache=analyze_req.use_cache
        )

        await cache.disconnect()

        return {
            "success": True,
            "data": result
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
