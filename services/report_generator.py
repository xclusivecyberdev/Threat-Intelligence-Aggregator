"""
Automated report generation service
"""
import logging
from typing import Dict, Any, List, Optional
from datetime import datetime, timedelta
from sqlalchemy import select, func, and_
from sqlalchemy.ext.asyncio import AsyncSession
from database import (
    ThreatIndicator, ThreatReport, CorrelationEvent,
    ThreatEnrichment
)

logger = logging.getLogger(__name__)


class ReportGenerator:
    """Service for generating threat intelligence reports"""

    async def generate_indicator_report(
        self,
        db: AsyncSession,
        indicator_id: int
    ) -> Dict[str, Any]:
        """
        Generate detailed report for a specific indicator
        """
        # Get indicator with enrichments
        result = await db.execute(
            select(ThreatIndicator).where(ThreatIndicator.id == indicator_id)
        )
        indicator = result.scalar_one_or_none()

        if not indicator:
            return {'error': 'Indicator not found'}

        # Get enrichments
        result = await db.execute(
            select(ThreatEnrichment).where(
                ThreatEnrichment.indicator_id == indicator_id
            ).order_by(ThreatEnrichment.collected_at.desc())
        )
        enrichments = result.scalars().all()

        # Compile findings
        findings = []

        # Threat assessment
        findings.append({
            'category': 'Threat Assessment',
            'severity': self._get_severity(indicator.threat_score),
            'details': f'Threat score: {indicator.threat_score:.1f}/100',
            'is_malicious': indicator.is_malicious
        })

        # Source analysis
        if indicator.sources:
            findings.append({
                'category': 'Source Detection',
                'severity': 'info',
                'details': f'Detected by {len(indicator.sources)} source(s): {", ".join(indicator.sources)}'
            })

        # Timeline
        age = datetime.utcnow() - indicator.first_seen
        findings.append({
            'category': 'Timeline',
            'severity': 'info',
            'details': f'First seen: {indicator.first_seen.isoformat()}, '
                      f'Last seen: {indicator.last_seen.isoformat()}, '
                      f'Age: {age.days} days'
        })

        # Enrichment summary
        if enrichments:
            for enrich in enrichments[:5]:  # Top 5 most recent
                findings.append({
                    'category': f'{enrich.source} Analysis',
                    'severity': self._get_severity(100 - enrich.reputation_score),
                    'details': f'Reputation score: {enrich.reputation_score:.1f}/100',
                    'collected_at': enrich.collected_at.isoformat()
                })

        # Generate report content
        content = self._format_report(indicator, enrichments, findings)

        # Save report to database
        report = ThreatReport(
            indicator_id=indicator_id,
            report_type='detailed',
            title=f'Threat Analysis: {indicator.indicator_type.upper()} - {indicator.value}',
            content=content,
            findings=findings,
            severity=self._get_severity(indicator.threat_score)
        )
        db.add(report)
        await db.commit()

        return {
            'report_id': report.id,
            'indicator': {
                'id': indicator.id,
                'type': indicator.indicator_type,
                'value': indicator.value,
                'threat_score': indicator.threat_score,
                'is_malicious': indicator.is_malicious
            },
            'title': report.title,
            'severity': report.severity,
            'findings': findings,
            'content': content,
            'generated_at': report.generated_at.isoformat()
        }

    async def generate_summary_report(
        self,
        db: AsyncSession,
        hours: int = 24
    ) -> Dict[str, Any]:
        """
        Generate summary report for recent threats
        """
        cutoff_time = datetime.utcnow() - timedelta(hours=hours)

        # Get statistics
        result = await db.execute(
            select(func.count(ThreatIndicator.id)).where(
                ThreatIndicator.last_seen >= cutoff_time
            )
        )
        total_indicators = result.scalar()

        result = await db.execute(
            select(func.count(ThreatIndicator.id)).where(
                and_(
                    ThreatIndicator.last_seen >= cutoff_time,
                    ThreatIndicator.is_malicious == True
                )
            )
        )
        malicious_count = result.scalar()

        # Get top threats
        result = await db.execute(
            select(ThreatIndicator).where(
                ThreatIndicator.last_seen >= cutoff_time
            ).order_by(ThreatIndicator.threat_score.desc()).limit(10)
        )
        top_threats = result.scalars().all()

        # Get recent correlation events
        result = await db.execute(
            select(CorrelationEvent).where(
                CorrelationEvent.detected_at >= cutoff_time
            ).order_by(CorrelationEvent.detected_at.desc()).limit(10)
        )
        events = result.scalars().all()

        # Type breakdown
        result = await db.execute(
            select(
                ThreatIndicator.indicator_type,
                func.count(ThreatIndicator.id)
            ).where(
                ThreatIndicator.last_seen >= cutoff_time
            ).group_by(ThreatIndicator.indicator_type)
        )
        type_breakdown = dict(result.all())

        findings = [
            {
                'category': 'Overview',
                'severity': 'info',
                'details': f'Total indicators: {total_indicators}, '
                          f'Malicious: {malicious_count} '
                          f'({(malicious_count/max(total_indicators,1)*100):.1f}%)'
            },
            {
                'category': 'Type Distribution',
                'severity': 'info',
                'details': ', '.join(f'{k}: {v}' for k, v in type_breakdown.items())
            },
            {
                'category': 'Correlation Events',
                'severity': 'medium' if events else 'low',
                'details': f'{len(events)} correlation events detected'
            }
        ]

        content = f"""
# Threat Intelligence Summary Report
**Time Period:** Last {hours} hours
**Generated:** {datetime.utcnow().isoformat()}

## Overview
- Total Indicators: {total_indicators}
- Malicious Indicators: {malicious_count}
- Detection Rate: {(malicious_count/max(total_indicators,1)*100):.1f}%

## Type Distribution
{chr(10).join(f'- {k}: {v}' for k, v in type_breakdown.items())}

## Top Threats
{chr(10).join(f'{i+1}. [{t.indicator_type}] {t.value} (Score: {t.threat_score:.1f})' for i, t in enumerate(top_threats))}

## Recent Correlation Events
{chr(10).join(f'- [{e.severity.upper()}] {e.description}' for e in events) if events else 'None detected'}
"""

        return {
            'title': f'Threat Intelligence Summary - Last {hours} Hours',
            'timeframe_hours': hours,
            'summary': {
                'total_indicators': total_indicators,
                'malicious_count': malicious_count,
                'detection_rate': malicious_count / max(total_indicators, 1) * 100,
                'type_breakdown': type_breakdown,
                'correlation_events': len(events)
            },
            'top_threats': [
                {
                    'id': t.id,
                    'type': t.indicator_type,
                    'value': t.value,
                    'threat_score': t.threat_score
                } for t in top_threats
            ],
            'findings': findings,
            'content': content,
            'generated_at': datetime.utcnow().isoformat()
        }

    async def generate_correlation_report(
        self,
        db: AsyncSession,
        hours: int = 24
    ) -> Dict[str, Any]:
        """
        Generate correlation analysis report
        """
        cutoff_time = datetime.utcnow() - timedelta(hours=hours)

        # Get correlation events
        result = await db.execute(
            select(CorrelationEvent).where(
                CorrelationEvent.detected_at >= cutoff_time
            ).order_by(CorrelationEvent.severity.desc())
        )
        events = result.scalars().all()

        # Group by severity
        by_severity = {}
        for event in events:
            severity = event.severity
            if severity not in by_severity:
                by_severity[severity] = []
            by_severity[severity].append(event)

        findings = []
        for severity, evts in by_severity.items():
            findings.append({
                'category': f'{severity.upper()} Severity Events',
                'severity': severity,
                'details': f'{len(evts)} events detected',
                'events': [e.description for e in evts[:5]]
            })

        content = f"""
# Correlation Analysis Report
**Time Period:** Last {hours} hours
**Generated:** {datetime.utcnow().isoformat()}

## Summary
Total correlation events: {len(events)}

## By Severity
{chr(10).join(f'- {sev.upper()}: {len(evts)} events' for sev, evts in by_severity.items())}

## Event Details
{chr(10).join(f'- [{e.severity.upper()}] {e.description} ({e.detected_at.isoformat()})' for e in events[:20])}
"""

        return {
            'title': f'Correlation Analysis - Last {hours} Hours',
            'timeframe_hours': hours,
            'total_events': len(events),
            'by_severity': {k: len(v) for k, v in by_severity.items()},
            'findings': findings,
            'content': content,
            'generated_at': datetime.utcnow().isoformat()
        }

    def _get_severity(self, threat_score: float) -> str:
        """Determine severity level from threat score"""
        if threat_score >= 80:
            return 'critical'
        elif threat_score >= 60:
            return 'high'
        elif threat_score >= 40:
            return 'medium'
        else:
            return 'low'

    def _format_report(
        self,
        indicator: ThreatIndicator,
        enrichments: List[ThreatEnrichment],
        findings: List[Dict[str, Any]]
    ) -> str:
        """Format report as markdown"""
        content = f"""
# Threat Analysis Report

## Indicator Information
- **Type:** {indicator.indicator_type.upper()}
- **Value:** `{indicator.value}`
- **Threat Score:** {indicator.threat_score:.1f}/100
- **Status:** {'MALICIOUS' if indicator.is_malicious else 'CLEAN/UNKNOWN'}
- **First Seen:** {indicator.first_seen.isoformat()}
- **Last Seen:** {indicator.last_seen.isoformat()}

## Detection Sources
{chr(10).join(f'- {source}' for source in indicator.sources) if indicator.sources else 'None'}

## Tags
{chr(10).join(f'- {tag}' for tag in indicator.tags) if indicator.tags else 'None'}

## Findings
{chr(10).join(f'### {f["category"]} [{f["severity"].upper()}]{chr(10)}{f["details"]}' for f in findings)}

## Enrichment Data
{len(enrichments)} enrichment record(s) available from various sources.

---
*Report generated at {datetime.utcnow().isoformat()}*
"""
        return content
