"""
Main threat analysis service
"""
import logging
from typing import Dict, Any, List, Optional
from datetime import datetime
import asyncio
from sqlalchemy.ext.asyncio import AsyncSession
from collectors import OTXCollector, VirusTotalCollector, AbuseIPDBCollector
from .cache_service import CacheService
from .deduplication_service import DeduplicationService
from database import ThreatIndicator
from config import get_settings

logger = logging.getLogger(__name__)
settings = get_settings()


class ThreatAnalyzer:
    """Main service for analyzing threat indicators"""

    def __init__(
        self,
        cache_service: CacheService,
        dedup_service: DeduplicationService
    ):
        self.cache = cache_service
        self.dedup = dedup_service

        # Initialize collectors
        self.collectors = {}
        if settings.otx_api_key:
            self.collectors['otx'] = OTXCollector(
                settings.otx_api_key,
                settings.otx_base_url
            )
        if settings.vt_api_key:
            self.collectors['virustotal'] = VirusTotalCollector(
                settings.vt_api_key,
                settings.vt_base_url
            )
        if settings.abuseipdb_api_key:
            self.collectors['abuseipdb'] = AbuseIPDBCollector(
                settings.abuseipdb_api_key,
                settings.abuseipdb_base_url
            )

    async def analyze_ip(
        self,
        db: AsyncSession,
        ip: str,
        use_cache: bool = True
    ) -> Dict[str, Any]:
        """
        Analyze IP address from all sources
        """
        # Check cache
        if use_cache:
            cache_key = self.cache.make_key("ip", ip)
            cached = await self.cache.get(cache_key)
            if cached:
                logger.info(f"Cache hit for IP: {ip}")
                return cached

        # Find or create indicator
        indicator = await self.dedup.find_or_create_indicator(
            db, 'ip', ip
        )

        # Collect data from all sources
        results = {}
        tasks = []

        for name, collector in self.collectors.items():
            async with collector:
                tasks.append(self._safe_check_ip(name, collector, ip))

        enrichments = await asyncio.gather(*tasks)

        # Process enrichments
        total_score = 0
        count = 0

        for enrichment in enrichments:
            if enrichment and 'source' in enrichment:
                source = enrichment['source']
                results[source] = enrichment

                # Add to database
                await self.dedup.add_enrichment(
                    db,
                    indicator,
                    source,
                    enrichment.get('data', {}),
                    enrichment.get('reputation_score', 50.0)
                )

                score = enrichment.get('reputation_score', 50.0)
                total_score += score
                count += 1

        # Calculate overall threat score
        if count > 0:
            indicator.threat_score = 100 - (total_score / count)
            indicator.is_malicious = indicator.threat_score > 50

        await db.commit()

        # Prepare response
        response = {
            'indicator_id': indicator.id,
            'type': 'ip',
            'value': ip,
            'threat_score': indicator.threat_score,
            'is_malicious': indicator.is_malicious,
            'first_seen': indicator.first_seen.isoformat(),
            'last_seen': indicator.last_seen.isoformat(),
            'sources': results,
            'enrichments_count': count
        }

        # Cache results
        if use_cache:
            await self.cache.set(cache_key, response)

        return response

    async def analyze_domain(
        self,
        db: AsyncSession,
        domain: str,
        use_cache: bool = True
    ) -> Dict[str, Any]:
        """
        Analyze domain from all sources
        """
        if use_cache:
            cache_key = self.cache.make_key("domain", domain)
            cached = await self.cache.get(cache_key)
            if cached:
                return cached

        indicator = await self.dedup.find_or_create_indicator(
            db, 'domain', domain
        )

        results = {}
        tasks = []

        for name, collector in self.collectors.items():
            async with collector:
                tasks.append(self._safe_check_domain(name, collector, domain))

        enrichments = await asyncio.gather(*tasks)

        total_score = 0
        count = 0

        for enrichment in enrichments:
            if enrichment and 'source' in enrichment:
                source = enrichment['source']
                results[source] = enrichment

                await self.dedup.add_enrichment(
                    db,
                    indicator,
                    source,
                    enrichment.get('data', {}),
                    enrichment.get('reputation_score', 50.0)
                )

                score = enrichment.get('reputation_score', 50.0)
                total_score += score
                count += 1

        if count > 0:
            indicator.threat_score = 100 - (total_score / count)
            indicator.is_malicious = indicator.threat_score > 50

        await db.commit()

        response = {
            'indicator_id': indicator.id,
            'type': 'domain',
            'value': domain,
            'threat_score': indicator.threat_score,
            'is_malicious': indicator.is_malicious,
            'first_seen': indicator.first_seen.isoformat(),
            'last_seen': indicator.last_seen.isoformat(),
            'sources': results,
            'enrichments_count': count
        }

        if use_cache:
            await self.cache.set(cache_key, response)

        return response

    async def analyze_url(
        self,
        db: AsyncSession,
        url: str,
        use_cache: bool = True
    ) -> Dict[str, Any]:
        """
        Analyze URL from all sources
        """
        if use_cache:
            cache_key = self.cache.make_key("url", url)
            cached = await self.cache.get(cache_key)
            if cached:
                return cached

        indicator = await self.dedup.find_or_create_indicator(
            db, 'url', url
        )

        results = {}
        tasks = []

        for name, collector in self.collectors.items():
            async with collector:
                tasks.append(self._safe_check_url(name, collector, url))

        enrichments = await asyncio.gather(*tasks)

        total_score = 0
        count = 0

        for enrichment in enrichments:
            if enrichment and 'source' in enrichment:
                source = enrichment['source']
                results[source] = enrichment

                await self.dedup.add_enrichment(
                    db,
                    indicator,
                    source,
                    enrichment.get('data', {}),
                    enrichment.get('reputation_score', 50.0)
                )

                score = enrichment.get('reputation_score', 50.0)
                total_score += score
                count += 1

        if count > 0:
            indicator.threat_score = 100 - (total_score / count)
            indicator.is_malicious = indicator.threat_score > 50

        await db.commit()

        response = {
            'indicator_id': indicator.id,
            'type': 'url',
            'value': url,
            'threat_score': indicator.threat_score,
            'is_malicious': indicator.is_malicious,
            'first_seen': indicator.first_seen.isoformat(),
            'last_seen': indicator.last_seen.isoformat(),
            'sources': results,
            'enrichments_count': count
        }

        if use_cache:
            await self.cache.set(cache_key, response)

        return response

    async def analyze_hash(
        self,
        db: AsyncSession,
        file_hash: str,
        use_cache: bool = True
    ) -> Dict[str, Any]:
        """
        Analyze file hash from all sources
        """
        if use_cache:
            cache_key = self.cache.make_key("hash", file_hash)
            cached = await self.cache.get(cache_key)
            if cached:
                return cached

        indicator = await self.dedup.find_or_create_indicator(
            db, 'hash', file_hash
        )

        results = {}
        tasks = []

        for name, collector in self.collectors.items():
            async with collector:
                tasks.append(self._safe_check_hash(name, collector, file_hash))

        enrichments = await asyncio.gather(*tasks)

        total_score = 0
        count = 0

        for enrichment in enrichments:
            if enrichment and 'source' in enrichment:
                source = enrichment['source']
                results[source] = enrichment

                await self.dedup.add_enrichment(
                    db,
                    indicator,
                    source,
                    enrichment.get('data', {}),
                    enrichment.get('reputation_score', 50.0)
                )

                score = enrichment.get('reputation_score', 50.0)
                total_score += score
                count += 1

        if count > 0:
            indicator.threat_score = 100 - (total_score / count)
            indicator.is_malicious = indicator.threat_score > 50

        await db.commit()

        response = {
            'indicator_id': indicator.id,
            'type': 'hash',
            'value': file_hash,
            'threat_score': indicator.threat_score,
            'is_malicious': indicator.is_malicious,
            'first_seen': indicator.first_seen.isoformat(),
            'last_seen': indicator.last_seen.isoformat(),
            'sources': results,
            'enrichments_count': count
        }

        if use_cache:
            await self.cache.set(cache_key, response)

        return response

    async def _safe_check_ip(self, name: str, collector, ip: str) -> Optional[Dict]:
        """Safely check IP with error handling"""
        try:
            return await collector.check_ip(ip)
        except Exception as e:
            logger.error(f"Error checking IP with {name}: {e}")
            return None

    async def _safe_check_domain(self, name: str, collector, domain: str) -> Optional[Dict]:
        """Safely check domain with error handling"""
        try:
            return await collector.check_domain(domain)
        except Exception as e:
            logger.error(f"Error checking domain with {name}: {e}")
            return None

    async def _safe_check_url(self, name: str, collector, url: str) -> Optional[Dict]:
        """Safely check URL with error handling"""
        try:
            return await collector.check_url(url)
        except Exception as e:
            logger.error(f"Error checking URL with {name}: {e}")
            return None

    async def _safe_check_hash(self, name: str, collector, file_hash: str) -> Optional[Dict]:
        """Safely check hash with error handling"""
        try:
            return await collector.check_hash(file_hash)
        except Exception as e:
            logger.error(f"Error checking hash with {name}: {e}")
            return None
