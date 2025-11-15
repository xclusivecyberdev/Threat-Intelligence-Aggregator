"""
Correlation engine for threat indicators
"""
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta
from sqlalchemy import select, func, and_, or_
from sqlalchemy.ext.asyncio import AsyncSession
from database import (
    ThreatIndicator, CorrelationRule, CorrelationEvent,
    ThreatEnrichment
)

logger = logging.getLogger(__name__)


class CorrelationEngine:
    """Engine for correlating threat indicators"""

    async def find_related_indicators(
        self,
        db: AsyncSession,
        indicator_id: int,
        hours: int = 24
    ) -> List[Dict[str, Any]]:
        """
        Find indicators related to the given one
        """
        # Get the base indicator
        result = await db.execute(
            select(ThreatIndicator).where(ThreatIndicator.id == indicator_id)
        )
        base_indicator = result.scalar_one_or_none()

        if not base_indicator:
            return []

        related = []
        cutoff_time = datetime.utcnow() - timedelta(hours=hours)

        # Find indicators with shared tags
        if base_indicator.tags:
            result = await db.execute(
                select(ThreatIndicator).where(
                    and_(
                        ThreatIndicator.id != indicator_id,
                        ThreatIndicator.last_seen >= cutoff_time
                    )
                )
            )
            candidates = result.scalars().all()

            for candidate in candidates:
                if candidate.tags:
                    shared_tags = set(base_indicator.tags) & set(candidate.tags)
                    if shared_tags:
                        related.append({
                            'indicator_id': candidate.id,
                            'type': candidate.indicator_type,
                            'value': candidate.value,
                            'correlation_type': 'shared_tags',
                            'shared_tags': list(shared_tags),
                            'confidence': len(shared_tags) / max(
                                len(base_indicator.tags),
                                len(candidate.tags)
                            )
                        })

        # Find indicators from same sources with high threat scores
        if base_indicator.sources and base_indicator.is_malicious:
            result = await db.execute(
                select(ThreatIndicator).where(
                    and_(
                        ThreatIndicator.id != indicator_id,
                        ThreatIndicator.is_malicious == True,
                        ThreatIndicator.last_seen >= cutoff_time
                    )
                )
            )
            candidates = result.scalars().all()

            for candidate in candidates:
                if candidate.sources:
                    shared_sources = set(base_indicator.sources) & set(candidate.sources)
                    if len(shared_sources) >= 2:  # At least 2 shared sources
                        related.append({
                            'indicator_id': candidate.id,
                            'type': candidate.indicator_type,
                            'value': candidate.value,
                            'correlation_type': 'shared_sources',
                            'shared_sources': list(shared_sources),
                            'confidence': len(shared_sources) / 3.0  # Max 3 sources
                        })

        return related

    async def detect_patterns(
        self,
        db: AsyncSession,
        indicator_type: str,
        hours: int = 24
    ) -> List[Dict[str, Any]]:
        """
        Detect patterns in threat indicators
        """
        cutoff_time = datetime.utcnow() - timedelta(hours=hours)

        # Get recent indicators
        result = await db.execute(
            select(ThreatIndicator).where(
                and_(
                    ThreatIndicator.indicator_type == indicator_type,
                    ThreatIndicator.last_seen >= cutoff_time
                )
            ).order_by(ThreatIndicator.threat_score.desc())
        )
        indicators = result.scalars().all()

        patterns = []

        # Pattern 1: Spike in malicious indicators
        malicious_count = sum(1 for i in indicators if i.is_malicious)
        if malicious_count > 10:
            patterns.append({
                'type': 'spike',
                'indicator_type': indicator_type,
                'description': f'Spike in malicious {indicator_type} indicators',
                'count': malicious_count,
                'severity': 'high' if malicious_count > 50 else 'medium',
                'timeframe_hours': hours
            })

        # Pattern 2: Common tags clustering
        tag_counts = {}
        for indicator in indicators:
            if indicator.tags:
                for tag in indicator.tags:
                    tag_counts[tag] = tag_counts.get(tag, 0) + 1

        for tag, count in tag_counts.items():
            if count >= 5:  # At least 5 indicators with same tag
                patterns.append({
                    'type': 'tag_cluster',
                    'indicator_type': indicator_type,
                    'description': f'Clustering of indicators with tag: {tag}',
                    'tag': tag,
                    'count': count,
                    'severity': 'medium' if count > 10 else 'low',
                    'timeframe_hours': hours
                })

        # Pattern 3: Source correlation
        source_indicators = {}
        for indicator in indicators:
            if indicator.is_malicious and indicator.sources:
                source_combo = tuple(sorted(indicator.sources))
                if source_combo not in source_indicators:
                    source_indicators[source_combo] = []
                source_indicators[source_combo].append(indicator)

        for sources, inds in source_indicators.items():
            if len(inds) >= 3:  # At least 3 indicators from same source combo
                patterns.append({
                    'type': 'source_correlation',
                    'indicator_type': indicator_type,
                    'description': f'Multiple threats detected by: {", ".join(sources)}',
                    'sources': list(sources),
                    'count': len(inds),
                    'severity': 'high' if len(inds) > 10 else 'medium',
                    'indicators': [i.value for i in inds[:5]]  # Sample
                })

        return patterns

    async def apply_rules(
        self,
        db: AsyncSession,
        indicator: ThreatIndicator
    ) -> List[CorrelationEvent]:
        """
        Apply correlation rules to an indicator
        """
        # Get active rules
        result = await db.execute(
            select(CorrelationRule).where(CorrelationRule.enabled == True)
        )
        rules = result.scalars().all()

        events = []

        for rule in rules:
            if self._check_rule_conditions(indicator, rule.conditions):
                # Create correlation event
                event = CorrelationEvent(
                    rule_id=rule.id,
                    severity=self._calculate_severity(indicator, rule),
                    indicators=[indicator.id],
                    description=f"Rule '{rule.name}' triggered for {indicator.value}",
                    metadata={
                        'indicator_type': indicator.indicator_type,
                        'indicator_value': indicator.value,
                        'threat_score': indicator.threat_score,
                        'rule_type': rule.rule_type
                    }
                )
                db.add(event)
                events.append(event)

                logger.info(f"Correlation rule '{rule.name}' triggered for {indicator.value}")

        if events:
            await db.commit()

        return events

    def _check_rule_conditions(
        self,
        indicator: ThreatIndicator,
        conditions: Dict[str, Any]
    ) -> bool:
        """
        Check if indicator matches rule conditions
        """
        try:
            # Check threat score threshold
            if 'min_threat_score' in conditions:
                if indicator.threat_score < conditions['min_threat_score']:
                    return False

            # Check indicator type
            if 'indicator_types' in conditions:
                if indicator.indicator_type not in conditions['indicator_types']:
                    return False

            # Check required tags
            if 'required_tags' in conditions:
                if not indicator.tags:
                    return False
                required = set(conditions['required_tags'])
                if not required.issubset(set(indicator.tags)):
                    return False

            # Check required sources
            if 'required_sources' in conditions:
                if not indicator.sources:
                    return False
                required = set(conditions['required_sources'])
                if not required.issubset(set(indicator.sources)):
                    return False

            # Check malicious flag
            if 'is_malicious' in conditions:
                if indicator.is_malicious != conditions['is_malicious']:
                    return False

            return True

        except Exception as e:
            logger.error(f"Error checking rule conditions: {e}")
            return False

    def _calculate_severity(
        self,
        indicator: ThreatIndicator,
        rule: CorrelationRule
    ) -> str:
        """
        Calculate event severity based on indicator and rule
        """
        score = indicator.threat_score

        # Rule-specific adjustments
        if rule.rule_type == 'critical':
            return 'critical'

        if score >= 80:
            return 'critical'
        elif score >= 60:
            return 'high'
        elif score >= 40:
            return 'medium'
        else:
            return 'low'

    async def create_default_rules(self, db: AsyncSession):
        """
        Create default correlation rules
        """
        default_rules = [
            {
                'name': 'High Threat Score',
                'description': 'Triggers when threat score is very high',
                'rule_type': 'statistical',
                'conditions': {'min_threat_score': 75},
                'actions': {'alert': True, 'report': True}
            },
            {
                'name': 'Multiple Source Detection',
                'description': 'Triggers when detected by multiple sources',
                'rule_type': 'pattern',
                'conditions': {'required_sources': ['AlienVault OTX', 'VirusTotal']},
                'actions': {'alert': True}
            },
            {
                'name': 'Malware Indicators',
                'description': 'Triggers for malware-related indicators',
                'rule_type': 'pattern',
                'conditions': {
                    'is_malicious': True,
                    'indicator_types': ['hash', 'url']
                },
                'actions': {'report': True}
            }
        ]

        for rule_data in default_rules:
            # Check if rule already exists
            result = await db.execute(
                select(CorrelationRule).where(
                    CorrelationRule.name == rule_data['name']
                )
            )
            existing = result.scalar_one_or_none()

            if not existing:
                rule = CorrelationRule(**rule_data)
                db.add(rule)
                logger.info(f"Created default rule: {rule_data['name']}")

        await db.commit()
