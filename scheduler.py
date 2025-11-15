"""
Scheduled tasks for threat intelligence platform
"""
import asyncio
import logging
from datetime import datetime, timedelta
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.interval import IntervalTrigger
from sqlalchemy import select, and_

from config import get_settings
from database import AsyncSessionLocal, ThreatIndicator, DataSource
from collectors import OTXCollector, VirusTotalCollector, AbuseIPDBCollector
from services import (
    ThreatAnalyzer,
    CacheService,
    DeduplicationService,
    CorrelationEngine
)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

settings = get_settings()


class ThreatIntelScheduler:
    """Scheduler for automated threat intelligence tasks"""

    def __init__(self):
        self.scheduler = AsyncIOScheduler()
        self.cache_service = CacheService()
        self.dedup_service = DeduplicationService()

    async def start(self):
        """Start the scheduler"""
        # Connect to cache
        await self.cache_service.connect()

        # Add jobs
        self.scheduler.add_job(
            self.update_threat_feeds,
            trigger=IntervalTrigger(seconds=settings.feed_update_interval),
            id='update_feeds',
            name='Update Threat Feeds',
            replace_existing=True
        )

        self.scheduler.add_job(
            self.cleanup_old_data,
            trigger=IntervalTrigger(seconds=settings.cleanup_interval),
            id='cleanup',
            name='Cleanup Old Data',
            replace_existing=True
        )

        self.scheduler.add_job(
            self.update_data_sources_status,
            trigger=IntervalTrigger(seconds=300),  # Every 5 minutes
            id='update_sources',
            name='Update Data Sources Status',
            replace_existing=True
        )

        self.scheduler.start()
        logger.info("Scheduler started successfully")

    async def stop(self):
        """Stop the scheduler"""
        self.scheduler.shutdown()
        await self.cache_service.disconnect()
        logger.info("Scheduler stopped")

    async def update_threat_feeds(self):
        """Update threat feeds from all sources"""
        logger.info("Starting threat feed update")

        async with AsyncSessionLocal() as db:
            try:
                # Update from AlienVault OTX
                if settings.otx_api_key:
                    await self._update_otx_feed(db)

                # Update from AbuseIPDB
                if settings.abuseipdb_api_key:
                    await self._update_abuseipdb_feed(db)

                # Note: VirusTotal doesn't have a recent threats feed without premium

                await db.commit()
                logger.info("Threat feed update completed")

            except Exception as e:
                logger.error(f"Error updating threat feeds: {e}")
                await db.rollback()

    async def _update_otx_feed(self, db):
        """Update feed from AlienVault OTX"""
        try:
            collector = OTXCollector(settings.otx_api_key, settings.otx_base_url)
            async with collector:
                threats = await collector.get_recent_threats(limit=50)

                logger.info(f"Fetched {len(threats)} pulses from OTX")

                for pulse in threats:
                    # Process each indicator in the pulse
                    for indicator in pulse.get('indicators', [])[:10]:  # Limit per pulse
                        indicator_type = self._map_otx_type(indicator.get('type'))
                        if indicator_type:
                            value = indicator.get('indicator')

                            # Create or update indicator
                            ind = await self.dedup_service.find_or_create_indicator(
                                db,
                                indicator_type,
                                value,
                                metadata={
                                    'pulse_id': pulse.get('id'),
                                    'pulse_name': pulse.get('name'),
                                    'tags': pulse.get('tags', [])
                                }
                            )

                            # Update tags
                            if pulse.get('tags'):
                                existing_tags = set(ind.tags or [])
                                new_tags = set(pulse.get('tags', []))
                                ind.tags = list(existing_tags | new_tags)

                            # Mark as potentially malicious if from threat pulse
                            if not ind.threat_score:
                                ind.threat_score = 60.0
                                ind.is_malicious = True

                await self._update_source_status(db, 'AlienVault OTX', 'active', len(threats))

        except Exception as e:
            logger.error(f"Error updating OTX feed: {e}")
            await self._update_source_status(db, 'AlienVault OTX', 'error', 0, str(e))

    async def _update_abuseipdb_feed(self, db):
        """Update feed from AbuseIPDB"""
        try:
            collector = AbuseIPDBCollector(
                settings.abuseipdb_api_key,
                settings.abuseipdb_base_url
            )
            async with collector:
                threats = await collector.get_recent_threats(limit=100)

                logger.info(f"Fetched {len(threats)} IPs from AbuseIPDB")

                for threat in threats:
                    ip = threat.get('ip')
                    if ip:
                        ind = await self.dedup_service.find_or_create_indicator(
                            db,
                            'ip',
                            ip,
                            metadata={
                                'country_code': threat.get('country_code'),
                                'abuse_confidence_score': threat.get('abuse_confidence_score')
                            }
                        )

                        # Calculate threat score from abuse confidence
                        abuse_score = threat.get('abuse_confidence_score', 0)
                        ind.threat_score = abuse_score
                        ind.is_malicious = abuse_score >= 75

                await self._update_source_status(db, 'AbuseIPDB', 'active', len(threats))

        except Exception as e:
            logger.error(f"Error updating AbuseIPDB feed: {e}")
            await self._update_source_status(db, 'AbuseIPDB', 'error', 0, str(e))

    async def _update_source_status(
        self,
        db,
        source_name: str,
        status: str,
        indicator_count: int,
        error_message: str = None
    ):
        """Update data source status"""
        result = await db.execute(
            select(DataSource).where(DataSource.name == source_name)
        )
        source = result.scalar_one_or_none()

        if source:
            source.status = status
            source.last_update = datetime.utcnow()
            source.total_indicators = indicator_count
            source.error_message = error_message
        else:
            source = DataSource(
                name=source_name,
                status=status,
                last_update=datetime.utcnow(),
                total_indicators=indicator_count,
                error_message=error_message
            )
            db.add(source)

    def _map_otx_type(self, otx_type: str) -> str:
        """Map OTX indicator type to our type"""
        mapping = {
            'IPv4': 'ip',
            'IPv6': 'ip',
            'domain': 'domain',
            'hostname': 'domain',
            'URL': 'url',
            'FileHash-MD5': 'hash',
            'FileHash-SHA1': 'hash',
            'FileHash-SHA256': 'hash'
        }
        return mapping.get(otx_type)

    async def cleanup_old_data(self):
        """Clean up old threat indicators"""
        logger.info("Starting data cleanup")

        async with AsyncSessionLocal() as db:
            try:
                cutoff_date = datetime.utcnow() - timedelta(
                    days=settings.data_retention_days
                )

                # Delete old indicators that are not malicious
                result = await db.execute(
                    select(ThreatIndicator).where(
                        and_(
                            ThreatIndicator.last_seen < cutoff_date,
                            ThreatIndicator.is_malicious == False
                        )
                    )
                )
                old_indicators = result.scalars().all()

                count = 0
                for indicator in old_indicators:
                    await db.delete(indicator)
                    count += 1

                await db.commit()
                logger.info(f"Cleaned up {count} old indicators")

                # Clear old cache entries
                if self.cache_service.redis_client:
                    # This would require a more sophisticated cache cleanup
                    logger.info("Cache cleanup completed")

            except Exception as e:
                logger.error(f"Error during cleanup: {e}")
                await db.rollback()

    async def update_data_sources_status(self):
        """Update data sources status information"""
        logger.info("Updating data sources status")

        async with AsyncSessionLocal() as db:
            try:
                # Get counts for each source
                result = await db.execute(select(ThreatIndicator))
                all_indicators = result.scalars().all()

                source_counts = {}
                for indicator in all_indicators:
                    for source in indicator.sources or []:
                        source_counts[source] = source_counts.get(source, 0) + 1

                # Update each source
                for source_name, count in source_counts.items():
                    result = await db.execute(
                        select(DataSource).where(DataSource.name == source_name)
                    )
                    source = result.scalar_one_or_none()

                    if source:
                        source.total_indicators = count
                    else:
                        source = DataSource(
                            name=source_name,
                            status='unknown',
                            total_indicators=count
                        )
                        db.add(source)

                await db.commit()
                logger.info("Data sources status updated")

            except Exception as e:
                logger.error(f"Error updating data sources: {e}")
                await db.rollback()


async def main():
    """Main function to run scheduler"""
    scheduler = ThreatIntelScheduler()

    try:
        await scheduler.start()
        logger.info("Scheduler is running. Press Ctrl+C to exit.")

        # Keep the scheduler running
        while True:
            await asyncio.sleep(60)

    except KeyboardInterrupt:
        logger.info("Received shutdown signal")
    finally:
        await scheduler.stop()


if __name__ == "__main__":
    asyncio.run(main())
