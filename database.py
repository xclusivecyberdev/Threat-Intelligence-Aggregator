"""
Database models and setup for Threat Intelligence Platform
"""
from datetime import datetime
from sqlalchemy import (
    create_engine, Column, Integer, String, DateTime,
    Float, Boolean, Text, JSON, Index, ForeignKey
)
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, relationship
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession
from config import get_settings

settings = get_settings()
Base = declarative_base()


class ThreatIndicator(Base):
    """Main threat indicator model"""
    __tablename__ = "threat_indicators"

    id = Column(Integer, primary_key=True, index=True)
    indicator_type = Column(String(50), index=True)  # ip, domain, url, hash
    value = Column(String(500), unique=True, index=True)
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)
    threat_score = Column(Float, default=0.0)
    confidence = Column(Float, default=0.0)
    tags = Column(JSON)
    sources = Column(JSON)  # List of sources that reported this
    is_malicious = Column(Boolean, default=False)
    metadata = Column(JSON)

    # Relationships
    enrichments = relationship("ThreatEnrichment", back_populates="indicator", cascade="all, delete-orphan")
    reports = relationship("ThreatReport", back_populates="indicator", cascade="all, delete-orphan")

    __table_args__ = (
        Index('idx_type_value', 'indicator_type', 'value'),
        Index('idx_last_seen', 'last_seen'),
    )


class ThreatEnrichment(Base):
    """Enrichment data from various sources"""
    __tablename__ = "threat_enrichments"

    id = Column(Integer, primary_key=True, index=True)
    indicator_id = Column(Integer, ForeignKey('threat_indicators.id'))
    source = Column(String(50), index=True)  # otx, virustotal, abuseipdb
    collected_at = Column(DateTime, default=datetime.utcnow)
    data = Column(JSON)
    reputation_score = Column(Float)

    indicator = relationship("ThreatIndicator", back_populates="enrichments")

    __table_args__ = (
        Index('idx_source_collected', 'source', 'collected_at'),
    )


class ThreatReport(Base):
    """Generated threat reports"""
    __tablename__ = "threat_reports"

    id = Column(Integer, primary_key=True, index=True)
    indicator_id = Column(Integer, ForeignKey('threat_indicators.id'))
    report_type = Column(String(50))  # summary, detailed, correlation
    generated_at = Column(DateTime, default=datetime.utcnow)
    title = Column(String(200))
    content = Column(Text)
    findings = Column(JSON)
    severity = Column(String(20))  # low, medium, high, critical

    indicator = relationship("ThreatIndicator", back_populates="reports")


class DataSource(Base):
    """Track data source status and statistics"""
    __tablename__ = "data_sources"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(50), unique=True, index=True)
    last_update = Column(DateTime)
    status = Column(String(20))  # active, error, disabled
    total_indicators = Column(Integer, default=0)
    error_message = Column(Text)
    metadata = Column(JSON)


class CorrelationRule(Base):
    """Correlation rules for threat indicators"""
    __tablename__ = "correlation_rules"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100))
    description = Column(Text)
    rule_type = Column(String(50))  # pattern, statistical, ml
    conditions = Column(JSON)
    actions = Column(JSON)
    enabled = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class CorrelationEvent(Base):
    """Correlated threat events"""
    __tablename__ = "correlation_events"

    id = Column(Integer, primary_key=True, index=True)
    rule_id = Column(Integer, ForeignKey('correlation_rules.id'))
    detected_at = Column(DateTime, default=datetime.utcnow)
    severity = Column(String(20))
    indicators = Column(JSON)  # List of related indicator IDs
    description = Column(Text)
    metadata = Column(JSON)

    __table_args__ = (
        Index('idx_detected_severity', 'detected_at', 'severity'),
    )


# Database setup
engine = create_async_engine(
    settings.database_url,
    echo=settings.debug,
    future=True
)

AsyncSessionLocal = sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False
)


async def init_db():
    """Initialize database tables"""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def get_db():
    """Dependency for getting database session"""
    async with AsyncSessionLocal() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()
