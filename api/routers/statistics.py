"""
Statistics endpoints
"""
from fastapi import APIRouter, Depends, Query
from datetime import datetime, timedelta
from sqlalchemy import select, func, and_
from sqlalchemy.ext.asyncio import AsyncSession

from database import get_db, ThreatIndicator, DataSource, CorrelationEvent
from services import CorrelationEngine

router = APIRouter()


@router.get("/overview")
async def get_overview(
    db: AsyncSession = Depends(get_db)
):
    """
    Get overview statistics
    """
    # Total indicators
    result = await db.execute(select(func.count(ThreatIndicator.id)))
    total_indicators = result.scalar()

    # Malicious indicators
    result = await db.execute(
        select(func.count(ThreatIndicator.id)).where(
            ThreatIndicator.is_malicious == True
        )
    )
    malicious_count = result.scalar()

    # By type
    result = await db.execute(
        select(
            ThreatIndicator.indicator_type,
            func.count(ThreatIndicator.id)
        ).group_by(ThreatIndicator.indicator_type)
    )
    by_type = dict(result.all())

    # Recent activity (last 24h)
    cutoff = datetime.utcnow() - timedelta(hours=24)
    result = await db.execute(
        select(func.count(ThreatIndicator.id)).where(
            ThreatIndicator.last_seen >= cutoff
        )
    )
    recent_activity = result.scalar()

    return {
        "total_indicators": total_indicators,
        "malicious_count": malicious_count,
        "clean_count": total_indicators - malicious_count,
        "by_type": by_type,
        "recent_activity_24h": recent_activity
    }


@router.get("/trends")
async def get_trends(
    hours: int = Query(24, description="Time window in hours"),
    db: AsyncSession = Depends(get_db)
):
    """
    Get trend data for the specified time period
    """
    cutoff = datetime.utcnow() - timedelta(hours=hours)

    # Get indicators by hour
    result = await db.execute(
        select(ThreatIndicator).where(
            ThreatIndicator.last_seen >= cutoff
        ).order_by(ThreatIndicator.last_seen)
    )
    indicators = result.scalars().all()

    # Group by hour
    hourly_counts = {}
    hourly_malicious = {}

    for indicator in indicators:
        hour = indicator.last_seen.replace(minute=0, second=0, microsecond=0)
        hour_str = hour.isoformat()

        hourly_counts[hour_str] = hourly_counts.get(hour_str, 0) + 1
        if indicator.is_malicious:
            hourly_malicious[hour_str] = hourly_malicious.get(hour_str, 0) + 1

    return {
        "timeframe_hours": hours,
        "hourly_counts": hourly_counts,
        "hourly_malicious": hourly_malicious
    }


@router.get("/sources")
async def get_source_statistics(
    db: AsyncSession = Depends(get_db)
):
    """
    Get statistics about data sources
    """
    result = await db.execute(select(DataSource))
    sources = result.scalars().all()

    return {
        "sources": [
            {
                "name": s.name,
                "status": s.status,
                "last_update": s.last_update.isoformat() if s.last_update else None,
                "total_indicators": s.total_indicators,
                "error_message": s.error_message
            }
            for s in sources
        ]
    }


@router.get("/patterns")
async def detect_patterns(
    indicator_type: str = Query("ip", description="Type of indicator to analyze"),
    hours: int = Query(24, description="Time window in hours"),
    db: AsyncSession = Depends(get_db)
):
    """
    Detect patterns in threat indicators
    """
    correlation_engine = CorrelationEngine()
    patterns = await correlation_engine.detect_patterns(
        db,
        indicator_type,
        hours
    )

    return {
        "indicator_type": indicator_type,
        "timeframe_hours": hours,
        "patterns_detected": len(patterns),
        "patterns": patterns
    }


@router.get("/correlation-events")
async def get_correlation_events(
    hours: int = Query(24, description="Time window in hours"),
    severity: str = Query(None, description="Filter by severity"),
    db: AsyncSession = Depends(get_db)
):
    """
    Get recent correlation events
    """
    cutoff = datetime.utcnow() - timedelta(hours=hours)

    query = select(CorrelationEvent).where(
        CorrelationEvent.detected_at >= cutoff
    )

    if severity:
        query = query.where(CorrelationEvent.severity == severity)

    query = query.order_by(CorrelationEvent.detected_at.desc())

    result = await db.execute(query)
    events = result.scalars().all()

    return {
        "timeframe_hours": hours,
        "event_count": len(events),
        "events": [
            {
                "id": e.id,
                "rule_id": e.rule_id,
                "severity": e.severity,
                "description": e.description,
                "detected_at": e.detected_at.isoformat(),
                "indicators": e.indicators,
                "metadata": e.metadata
            }
            for e in events
        ]
    }
