"""
Configuration management for Threat Intelligence Platform
"""
from pydantic_settings import BaseSettings
from functools import lru_cache


class Settings(BaseSettings):
    """Application settings loaded from environment variables"""

    # Application
    app_name: str = "Threat Intelligence Platform"
    app_version: str = "1.0.0"
    debug: bool = False
    log_level: str = "INFO"

    # API
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    api_workers: int = 4

    # Database
    database_url: str = "sqlite+aiosqlite:///./threat_intel.db"

    # Redis
    redis_url: str = "redis://localhost:6379/0"
    cache_ttl: int = 3600

    # AlienVault OTX
    otx_api_key: str = ""
    otx_base_url: str = "https://otx.alienvault.com/api/v1"

    # VirusTotal
    vt_api_key: str = ""
    vt_base_url: str = "https://www.virustotal.com/api/v3"

    # AbuseIPDB
    abuseipdb_api_key: str = ""
    abuseipdb_base_url: str = "https://api.abuseipdb.com/api/v2"

    # Scheduler
    feed_update_interval: int = 3600
    cleanup_interval: int = 86400
    data_retention_days: int = 90

    # Rate Limiting
    rate_limit_per_minute: int = 60

    # Dashboard
    dashboard_host: str = "0.0.0.0"
    dashboard_port: int = 8050
    dashboard_debug: bool = False

    # Security
    secret_key: str = "change-this-to-a-random-secret-key"
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 30

    class Config:
        env_file = ".env"
        case_sensitive = False


@lru_cache()
def get_settings() -> Settings:
    """Get cached settings instance"""
    return Settings()
