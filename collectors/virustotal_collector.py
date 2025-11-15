"""
VirusTotal Collector
"""
from typing import Dict, List, Any
import base64
from .base_collector import BaseCollector
import logging

logger = logging.getLogger(__name__)


class VirusTotalCollector(BaseCollector):
    """Collector for VirusTotal threat intelligence"""

    def __init__(self, api_key: str, base_url: str):
        super().__init__(api_key, base_url, "VirusTotal")
        self.rate_limit_delay = 15.0  # VT free tier: 4 requests/minute

    def _get_headers(self) -> Dict[str, str]:
        """Get headers for VirusTotal API requests"""
        return {
            'x-apikey': self.api_key,
            'Accept': 'application/json'
        }

    async def check_ip(self, ip: str) -> Dict[str, Any]:
        """Check IP address in VirusTotal"""
        endpoint = f"/ip_addresses/{ip}"
        data = await self._make_request(
            'GET',
            endpoint,
            headers=self._get_headers()
        )

        return self.normalize_response(data or {})

    async def check_domain(self, domain: str) -> Dict[str, Any]:
        """Check domain in VirusTotal"""
        endpoint = f"/domains/{domain}"
        data = await self._make_request(
            'GET',
            endpoint,
            headers=self._get_headers()
        )

        return self.normalize_response(data or {})

    async def check_url(self, url: str) -> Dict[str, Any]:
        """Check URL in VirusTotal"""
        # URL needs to be base64 encoded (without padding)
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip('=')
        endpoint = f"/urls/{url_id}"

        data = await self._make_request(
            'GET',
            endpoint,
            headers=self._get_headers()
        )

        return self.normalize_response(data or {})

    async def scan_url(self, url: str) -> Dict[str, Any]:
        """Submit URL for scanning"""
        endpoint = "/urls"
        data = await self._make_request(
            'POST',
            endpoint,
            headers=self._get_headers(),
            data={'url': url}
        )

        return data or {}

    async def check_hash(self, file_hash: str) -> Dict[str, Any]:
        """Check file hash in VirusTotal"""
        endpoint = f"/files/{file_hash}"
        data = await self._make_request(
            'GET',
            endpoint,
            headers=self._get_headers()
        )

        return self.normalize_response(data or {})

    async def get_recent_threats(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get recent malicious files (requires premium API)"""
        # This endpoint requires premium access
        # Using a simplified version for demonstration
        logger.warning(
            f"{self.name}: get_recent_threats requires premium API access"
        )
        return []

    async def get_comments(self, resource_type: str, resource_id: str) -> List[Dict[str, Any]]:
        """Get comments for a resource"""
        endpoint = f"/{resource_type}/{resource_id}/comments"
        data = await self._make_request(
            'GET',
            endpoint,
            headers=self._get_headers()
        )

        if data and 'data' in data:
            return data['data']
        return []

    async def get_votes(self, resource_type: str, resource_id: str) -> Dict[str, Any]:
        """Get votes for a resource"""
        endpoint = f"/{resource_type}/{resource_id}/votes"
        data = await self._make_request(
            'GET',
            endpoint,
            headers=self._get_headers()
        )

        return data or {}

    def _calculate_reputation(self, data: Dict[str, Any]) -> float:
        """Calculate reputation score from VirusTotal data"""
        if not data or 'data' not in data:
            return 50.0  # Neutral if no data

        attributes = data.get('data', {}).get('attributes', {})

        # Get last analysis stats
        stats = attributes.get('last_analysis_stats', {})
        if not stats:
            return 50.0

        malicious = stats.get('malicious', 0)
        suspicious = stats.get('suspicious', 0)
        harmless = stats.get('harmless', 0)
        undetected = stats.get('undetected', 0)

        total = malicious + suspicious + harmless + undetected
        if total == 0:
            return 50.0

        # Calculate score (0 = malicious, 100 = clean)
        malicious_ratio = (malicious + suspicious * 0.5) / total
        score = max(0.0, 100.0 * (1 - malicious_ratio))

        # Adjust based on community reputation if available
        reputation = attributes.get('reputation', 0)
        if reputation < 0:
            score = max(0.0, score - 10)
        elif reputation > 10:
            score = min(100.0, score + 5)

        return score
