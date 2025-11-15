"""
Reports endpoints
"""
from fastapi import APIRouter, Depends, HTTPException, Query
from typing import Optional
from sqlalchemy.ext.asyncio import AsyncSession

from database import get_db
from services import ReportGenerator

router = APIRouter()


@router.get("/indicator/{indicator_id}")
async def get_indicator_report(
    indicator_id: int,
    db: AsyncSession = Depends(get_db)
):
    """
    Generate detailed report for a specific indicator
    """
    generator = ReportGenerator()
    report = await generator.generate_indicator_report(db, indicator_id)

    if 'error' in report:
        raise HTTPException(status_code=404, detail=report['error'])

    return report


@router.get("/summary")
async def get_summary_report(
    hours: int = Query(24, description="Time window in hours"),
    db: AsyncSession = Depends(get_db)
):
    """
    Generate summary report for recent threats
    """
    generator = ReportGenerator()
    report = await generator.generate_summary_report(db, hours)
    return report


@router.get("/correlation")
async def get_correlation_report(
    hours: int = Query(24, description="Time window in hours"),
    db: AsyncSession = Depends(get_db)
):
    """
    Generate correlation analysis report
    """
    generator = ReportGenerator()
    report = await generator.generate_correlation_report(db, hours)
    return report
