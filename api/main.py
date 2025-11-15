"""
Main FastAPI application
"""
import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from config import get_settings
from database import init_db
from services import CacheService, CorrelationEngine
from .routers import analyze, indicators, reports, statistics

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

settings = get_settings()

# Rate limiter
limiter = Limiter(key_func=get_remote_address)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup and shutdown events"""
    # Startup
    logger.info("Starting Threat Intelligence Platform API")

    # Initialize database
    await init_db()
    logger.info("Database initialized")

    # Initialize cache
    cache_service = CacheService()
    await cache_service.connect()
    app.state.cache = cache_service

    # Create default correlation rules
    from database import AsyncSessionLocal
    from services import CorrelationEngine
    async with AsyncSessionLocal() as db:
        correlation_engine = CorrelationEngine()
        await correlation_engine.create_default_rules(db)

    logger.info("API ready to accept requests")

    yield

    # Shutdown
    logger.info("Shutting down API")
    if hasattr(app.state, 'cache'):
        await app.state.cache.disconnect()


# Create FastAPI app
app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="Comprehensive threat intelligence platform aggregating data from multiple OSINT sources",
    lifespan=lifespan
)

# Add rate limiting
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routers
app.include_router(analyze.router, prefix="/api/v1/analyze", tags=["Analysis"])
app.include_router(indicators.router, prefix="/api/v1/indicators", tags=["Indicators"])
app.include_router(reports.router, prefix="/api/v1/reports", tags=["Reports"])
app.include_router(statistics.router, prefix="/api/v1/stats", tags=["Statistics"])


@app.get("/")
async def root():
    """Root endpoint"""
    return {
        "name": settings.app_name,
        "version": settings.app_version,
        "status": "operational",
        "documentation": "/docs"
    }


@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "timestamp": "2025-11-15T00:00:00Z"
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "api.main:app",
        host=settings.api_host,
        port=settings.api_port,
        workers=settings.api_workers,
        reload=settings.debug
    )
