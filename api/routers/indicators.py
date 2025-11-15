"""
Threat indicators endpoints
"""
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from typing import List, Optional
from sqlalchemy import select, desc
from sqlalchemy.ext.asyncio import AsyncSession

from database import get_db, ThreatIndicator, ThreatEnrichment
from services import CorrelationEngine

router = APIRouter()


class IndicatorResponse(BaseModel):
    """Response model for indicator"""
    id: int
    type: str
    value: str
    threat_score: float
    is_malicious: bool
    first_seen: str
    last_seen: str
    sources: List[str]
    tags: List[str]


@router.get("/", response_model=List[IndicatorResponse])
async def list_indicators(
    indicator_type: Optional[str] = Query(None, description="Filter by type"),
    malicious_only: Optional[bool] = Query(False, description="Show only malicious indicators"),
    limit: int = Query(100, le=1000, description="Maximum number of results"),
    offset: int = Query(0, description="Offset for pagination"),
    db: AsyncSession = Depends(get_db)
):
    """
    List threat indicators with optional filtering
    """
    query = select(ThreatIndicator)

    if indicator_type:
        query = query.where(ThreatIndicator.indicator_type == indicator_type)

    if malicious_only:
        query = query.where(ThreatIndicator.is_malicious == True)

    query = query.order_by(desc(ThreatIndicator.last_seen)).limit(limit).offset(offset)

    result = await db.execute(query)
    indicators = result.scalars().all()

    return [
        {
            "id": i.id,
            "type": i.indicator_type,
            "value": i.value,
            "threat_score": i.threat_score,
            "is_malicious": i.is_malicious,
            "first_seen": i.first_seen.isoformat(),
            "last_seen": i.last_seen.isoformat(),
            "sources": i.sources or [],
            "tags": i.tags or []
        }
        for i in indicators
    ]


@router.get("/{indicator_id}")
async def get_indicator(
    indicator_id: int,
    db: AsyncSession = Depends(get_db)
):
    """
    Get detailed information about a specific indicator
    """
    result = await db.execute(
        select(ThreatIndicator).where(ThreatIndicator.id == indicator_id)
    )
    indicator = result.scalar_one_or_none()

    if not indicator:
        raise HTTPException(status_code=404, detail="Indicator not found")

    # Get enrichments
    result = await db.execute(
        select(ThreatEnrichment).where(
            ThreatEnrichment.indicator_id == indicator_id
        ).order_by(desc(ThreatEnrichment.collected_at))
    )
    enrichments = result.scalars().all()

    return {
        "id": indicator.id,
        "type": indicator.indicator_type,
        "value": indicator.value,
        "threat_score": indicator.threat_score,
        "confidence": indicator.confidence,
        "is_malicious": indicator.is_malicious,
        "first_seen": indicator.first_seen.isoformat(),
        "last_seen": indicator.last_seen.isoformat(),
        "sources": indicator.sources or [],
        "tags": indicator.tags or [],
        "metadata": indicator.metadata or {},
        "enrichments": [
            {
                "source": e.source,
                "reputation_score": e.reputation_score,
                "collected_at": e.collected_at.isoformat(),
                "data": e.data
            }
            for e in enrichments
        ]
    }


@router.get("/{indicator_id}/related")
async def get_related_indicators(
    indicator_id: int,
    hours: int = Query(24, description="Time window in hours"),
    db: AsyncSession = Depends(get_db)
):
    """
    Find indicators related to the given one
    """
    correlation_engine = CorrelationEngine()
    related = await correlation_engine.find_related_indicators(
        db,
        indicator_id,
        hours
    )

    return {
        "indicator_id": indicator_id,
        "related_count": len(related),
        "related_indicators": related
    }


@router.delete("/{indicator_id}")
async def delete_indicator(
    indicator_id: int,
    db: AsyncSession = Depends(get_db)
):
    """
    Delete a threat indicator
    """
    result = await db.execute(
        select(ThreatIndicator).where(ThreatIndicator.id == indicator_id)
    )
    indicator = result.scalar_one_or_none()

    if not indicator:
        raise HTTPException(status_code=404, detail="Indicator not found")

    await db.delete(indicator)
    await db.commit()

    return {"success": True, "message": "Indicator deleted"}
