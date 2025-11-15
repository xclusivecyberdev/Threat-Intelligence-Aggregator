"""
Deduplication service for threat indicators
"""
import hashlib
import logging
from typing import Dict, Any, List, Optional
from datetime import datetime
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from database import ThreatIndicator, ThreatEnrichment

logger = logging.getLogger(__name__)


class DeduplicationService:
    """Service for deduplicating threat indicators"""

    @staticmethod
    def normalize_indicator(
        indicator_type: str,
        value: str
    ) -> str:
        """
        Normalize indicator value for consistent storage
        """
        value = value.strip().lower()

        if indicator_type == 'ip':
            # Remove any protocol or path
            value = value.split('://')[-1].split('/')[0].split(':')[0]
        elif indicator_type == 'domain':
            # Remove www. prefix and any trailing dots
            value = value.replace('www.', '').rstrip('.')
        elif indicator_type == 'url':
            # Normalize URL (basic normalization)
            if not value.startswith(('http://', 'https://')):
                value = 'http://' + value
        elif indicator_type == 'hash':
            # Hashes should already be normalized
            value = value.lower()

        return value

    @staticmethod
    def calculate_hash(data: Dict[str, Any]) -> str:
        """
        Calculate hash of enrichment data for deduplication
        """
        # Create deterministic string representation
        normalized = json.dumps(data, sort_keys=True, default=str)
        return hashlib.sha256(normalized.encode()).hexdigest()

    async def find_or_create_indicator(
        self,
        db: AsyncSession,
        indicator_type: str,
        value: str,
        metadata: Optional[Dict[str, Any]] = None
    ) -> ThreatIndicator:
        """
        Find existing indicator or create new one
        """
        normalized_value = self.normalize_indicator(indicator_type, value)

        # Try to find existing indicator
        result = await db.execute(
            select(ThreatIndicator).where(
                ThreatIndicator.indicator_type == indicator_type,
                ThreatIndicator.value == normalized_value
            )
        )
        indicator = result.scalar_one_or_none()

        if indicator:
            # Update last seen
            indicator.last_seen = datetime.utcnow()
            logger.debug(f"Found existing indicator: {indicator_type}:{normalized_value}")
        else:
            # Create new indicator
            indicator = ThreatIndicator(
                indicator_type=indicator_type,
                value=normalized_value,
                tags=[],
                sources=[],
                metadata=metadata or {}
            )
            db.add(indicator)
            await db.flush()
            logger.info(f"Created new indicator: {indicator_type}:{normalized_value}")

        return indicator

    async def add_enrichment(
        self,
        db: AsyncSession,
        indicator: ThreatIndicator,
        source: str,
        data: Dict[str, Any],
        reputation_score: float
    ) -> Optional[ThreatEnrichment]:
        """
        Add enrichment data, avoiding duplicates
        """
        # Check for recent enrichment from same source
        result = await db.execute(
            select(ThreatEnrichment).where(
                ThreatEnrichment.indicator_id == indicator.id,
                ThreatEnrichment.source == source
            ).order_by(ThreatEnrichment.collected_at.desc())
        )
        existing = result.first()

        # If we have recent data from this source, skip
        if existing:
            age = datetime.utcnow() - existing[0].collected_at
            if age.total_seconds() < 3600:  # Less than 1 hour old
                logger.debug(
                    f"Skipping duplicate enrichment for {indicator.value} "
                    f"from {source} (age: {age.total_seconds()}s)"
                )
                return None

        # Create new enrichment
        enrichment = ThreatEnrichment(
            indicator_id=indicator.id,
            source=source,
            data=data,
            reputation_score=reputation_score
        )
        db.add(enrichment)

        # Update indicator sources
        if source not in indicator.sources:
            indicator.sources = indicator.sources + [source]

        logger.info(f"Added enrichment for {indicator.value} from {source}")
        return enrichment

    async def merge_indicators(
        self,
        db: AsyncSession,
        keep_id: int,
        merge_id: int
    ) -> bool:
        """
        Merge duplicate indicators
        """
        try:
            # Get both indicators
            result_keep = await db.execute(
                select(ThreatIndicator).where(ThreatIndicator.id == keep_id)
            )
            keep = result_keep.scalar_one_or_none()

            result_merge = await db.execute(
                select(ThreatIndicator).where(ThreatIndicator.id == merge_id)
            )
            merge = result_merge.scalar_one_or_none()

            if not keep or not merge:
                return False

            # Update enrichments to point to keep indicator
            await db.execute(
                f"UPDATE threat_enrichments SET indicator_id = {keep_id} "
                f"WHERE indicator_id = {merge_id}"
            )

            # Update reports
            await db.execute(
                f"UPDATE threat_reports SET indicator_id = {keep_id} "
                f"WHERE indicator_id = {merge_id}"
            )

            # Merge sources and tags
            keep.sources = list(set(keep.sources + merge.sources))
            keep.tags = list(set(keep.tags + merge.tags))

            # Use earliest first_seen
            if merge.first_seen < keep.first_seen:
                keep.first_seen = merge.first_seen

            # Use latest last_seen
            if merge.last_seen > keep.last_seen:
                keep.last_seen = merge.last_seen

            # Delete merged indicator
            await db.delete(merge)
            await db.commit()

            logger.info(f"Merged indicator {merge_id} into {keep_id}")
            return True

        except Exception as e:
            logger.error(f"Error merging indicators: {e}")
            await db.rollback()
            return False


# Import json for calculate_hash
import json
