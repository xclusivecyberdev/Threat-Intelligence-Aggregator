"""
AbuseIPDB Collector
"""
from typing import Dict, List, Any
from .base_collector import BaseCollector
import logging

logger = logging.getLogger(__name__)


class AbuseIPDBCollector(BaseCollector):
    """Collector for AbuseIPDB threat intelligence"""

    def __init__(self, api_key: str, base_url: str):
        super().__init__(api_key, base_url, "AbuseIPDB")
        self.rate_limit_delay = 1.0

    def _get_headers(self) -> Dict[str, str]:
        """Get headers for AbuseIPDB API requests"""
        return {
            'Key': self.api_key,
            'Accept': 'application/json'
        }

    async def check_ip(self, ip: str) -> Dict[str, Any]:
        """Check IP address in AbuseIPDB"""
        endpoint = "/check"
        params = {
            'ipAddress': ip,
            'maxAgeInDays': 90,
            'verbose': True
        }

        data = await self._make_request(
            'GET',
            endpoint,
            headers=self._get_headers(),
            params=params
        )

        return self.normalize_response(data or {})

    async def check_domain(self, domain: str) -> Dict[str, Any]:
        """AbuseIPDB doesn't support domain lookup"""
        logger.info(f"{self.name}: Domain lookup not supported")
        return self.normalize_response({})

    async def check_url(self, url: str) -> Dict[str, Any]:
        """AbuseIPDB doesn't support URL lookup"""
        logger.info(f"{self.name}: URL lookup not supported")
        return self.normalize_response({})

    async def check_hash(self, file_hash: str) -> Dict[str, Any]:
        """AbuseIPDB doesn't support hash lookup"""
        logger.info(f"{self.name}: Hash lookup not supported")
        return self.normalize_response({})

    async def get_recent_threats(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get recently reported IPs"""
        endpoint = "/blacklist"
        params = {
            'confidenceMinimum': 75,
            'limit': min(limit, 10000)
        }

        data = await self._make_request(
            'GET',
            endpoint,
            headers=self._get_headers(),
            params=params
        )

        threats = []
        if data and 'data' in data:
            for item in data['data'][:limit]:
                threats.append({
                    'ip': item.get('ipAddress'),
                    'abuse_confidence_score': item.get('abuseConfidenceScore'),
                    'country_code': item.get('countryCode'),
                    'last_reported_at': item.get('lastReportedAt')
                })

        return threats

    async def report_ip(
        self,
        ip: str,
        categories: List[int],
        comment: str
    ) -> Dict[str, Any]:
        """Report an IP address to AbuseIPDB"""
        endpoint = "/report"
        data = {
            'ip': ip,
            'categories': ','.join(map(str, categories)),
            'comment': comment
        }

        result = await self._make_request(
            'POST',
            endpoint,
            headers=self._get_headers(),
            data=data
        )

        return result or {}

    async def get_ip_reports(
        self,
        ip: str,
        max_age_days: int = 90,
        page: int = 1
    ) -> List[Dict[str, Any]]:
        """Get detailed reports for an IP"""
        endpoint = "/reports"
        params = {
            'ipAddress': ip,
            'maxAgeInDays': max_age_days,
            'page': page,
            'perPage': 25
        }

        data = await self._make_request(
            'GET',
            endpoint,
            headers=self._get_headers(),
            params=params
        )

        if data and 'data' in data:
            return data['data'].get('results', [])
        return []

    async def check_cidr(self, network: str) -> Dict[str, Any]:
        """Check a CIDR network block"""
        endpoint = "/check-block"
        params = {
            'network': network,
            'maxAgeInDays': 90
        }

        data = await self._make_request(
            'GET',
            endpoint,
            headers=self._get_headers(),
            params=params
        )

        return data or {}

    def _calculate_reputation(self, data: Dict[str, Any]) -> float:
        """Calculate reputation score from AbuseIPDB data"""
        if not data or 'data' not in data:
            return 50.0

        ip_data = data.get('data', {})

        # Get abuse confidence score (0-100, higher = more malicious)
        abuse_score = ip_data.get('abuseConfidenceScore', 0)

        # Invert score (we want 100 = good, 0 = bad)
        reputation = 100.0 - abuse_score

        # Adjust based on number of reports
        total_reports = ip_data.get('totalReports', 0)
        if total_reports > 100:
            reputation = max(0.0, reputation - 10)
        elif total_reports > 50:
            reputation = max(0.0, reputation - 5)

        # Check if whitelisted
        is_whitelisted = ip_data.get('isWhitelisted', False)
        if is_whitelisted:
            reputation = 100.0

        return max(0.0, min(100.0, reputation))
