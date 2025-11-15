"""
Base collector class for threat intelligence sources
"""
from abc import ABC, abstractmethod
from typing import Dict, List, Any, Optional
import aiohttp
import asyncio
from datetime import datetime
import logging

logger = logging.getLogger(__name__)


class BaseCollector(ABC):
    """Base class for all threat intelligence collectors"""

    def __init__(self, api_key: str, base_url: str, name: str):
        self.api_key = api_key
        self.base_url = base_url
        self.name = name
        self.session: Optional[aiohttp.ClientSession] = None
        self.rate_limit_delay = 1.0  # seconds between requests

    async def __aenter__(self):
        """Async context manager entry"""
        self.session = aiohttp.ClientSession()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit"""
        if self.session:
            await self.session.close()

    async def _make_request(
        self,
        method: str,
        endpoint: str,
        headers: Optional[Dict] = None,
        params: Optional[Dict] = None,
        data: Optional[Dict] = None
    ) -> Optional[Dict]:
        """
        Make HTTP request with error handling and rate limiting
        """
        if not self.session:
            self.session = aiohttp.ClientSession()

        url = f"{self.base_url}{endpoint}"

        try:
            await asyncio.sleep(self.rate_limit_delay)

            async with self.session.request(
                method=method,
                url=url,
                headers=headers,
                params=params,
                json=data,
                timeout=aiohttp.ClientTimeout(total=30)
            ) as response:
                if response.status == 200:
                    return await response.json()
                elif response.status == 429:
                    logger.warning(f"{self.name}: Rate limit exceeded")
                    await asyncio.sleep(60)  # Wait 1 minute
                    return None
                else:
                    logger.error(
                        f"{self.name}: Request failed with status {response.status}"
                    )
                    return None
        except asyncio.TimeoutError:
            logger.error(f"{self.name}: Request timeout")
            return None
        except Exception as e:
            logger.error(f"{self.name}: Request error: {str(e)}")
            return None

    @abstractmethod
    async def check_ip(self, ip: str) -> Dict[str, Any]:
        """Check IP address reputation"""
        pass

    @abstractmethod
    async def check_domain(self, domain: str) -> Dict[str, Any]:
        """Check domain reputation"""
        pass

    @abstractmethod
    async def check_url(self, url: str) -> Dict[str, Any]:
        """Check URL reputation"""
        pass

    @abstractmethod
    async def check_hash(self, file_hash: str) -> Dict[str, Any]:
        """Check file hash reputation"""
        pass

    @abstractmethod
    async def get_recent_threats(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get recent threat indicators"""
        pass

    def normalize_response(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Normalize response to standard format
        """
        return {
            'source': self.name,
            'collected_at': datetime.utcnow().isoformat(),
            'data': data,
            'reputation_score': self._calculate_reputation(data)
        }

    @abstractmethod
    def _calculate_reputation(self, data: Dict[str, Any]) -> float:
        """Calculate reputation score from source data (0-100)"""
        pass
