"""
AlienVault OTX (Open Threat Exchange) Collector
"""
from typing import Dict, List, Any
from .base_collector import BaseCollector
import logging

logger = logging.getLogger(__name__)


class OTXCollector(BaseCollector):
    """Collector for AlienVault OTX threat intelligence"""

    def __init__(self, api_key: str, base_url: str):
        super().__init__(api_key, base_url, "AlienVault OTX")

    def _get_headers(self) -> Dict[str, str]:
        """Get headers for OTX API requests"""
        return {
            'X-OTX-API-KEY': self.api_key,
            'Content-Type': 'application/json'
        }

    async def check_ip(self, ip: str) -> Dict[str, Any]:
        """Check IP address in OTX"""
        endpoint = f"/indicators/IPv4/{ip}/general"
        data = await self._make_request(
            'GET',
            endpoint,
            headers=self._get_headers()
        )

        if data:
            # Get additional context
            reputation = await self._make_request(
                'GET',
                f"/indicators/IPv4/{ip}/reputation",
                headers=self._get_headers()
            )
            if reputation:
                data['reputation'] = reputation

        return self.normalize_response(data or {})

    async def check_domain(self, domain: str) -> Dict[str, Any]:
        """Check domain in OTX"""
        endpoint = f"/indicators/domain/{domain}/general"
        data = await self._make_request(
            'GET',
            endpoint,
            headers=self._get_headers()
        )

        return self.normalize_response(data or {})

    async def check_url(self, url: str) -> Dict[str, Any]:
        """Check URL in OTX"""
        endpoint = f"/indicators/url/{url}/general"
        data = await self._make_request(
            'GET',
            endpoint,
            headers=self._get_headers()
        )

        return self.normalize_response(data or {})

    async def check_hash(self, file_hash: str) -> Dict[str, Any]:
        """Check file hash in OTX"""
        endpoint = f"/indicators/file/{file_hash}/general"
        data = await self._make_request(
            'GET',
            endpoint,
            headers=self._get_headers()
        )

        if data:
            # Get malware analysis
            analysis = await self._make_request(
                'GET',
                f"/indicators/file/{file_hash}/analysis",
                headers=self._get_headers()
            )
            if analysis:
                data['analysis'] = analysis

        return self.normalize_response(data or {})

    async def get_recent_threats(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get recent threat pulses from OTX"""
        endpoint = "/pulses/subscribed"
        params = {'limit': min(limit, 100)}

        data = await self._make_request(
            'GET',
            endpoint,
            headers=self._get_headers(),
            params=params
        )

        threats = []
        if data and 'results' in data:
            for pulse in data['results']:
                threats.append({
                    'id': pulse.get('id'),
                    'name': pulse.get('name'),
                    'description': pulse.get('description'),
                    'tags': pulse.get('tags', []),
                    'created': pulse.get('created'),
                    'modified': pulse.get('modified'),
                    'indicators': pulse.get('indicators', []),
                    'tlp': pulse.get('TLP'),
                    'adversary': pulse.get('adversary')
                })

        return threats

    async def get_pulse_details(self, pulse_id: str) -> Dict[str, Any]:
        """Get detailed information about a specific pulse"""
        endpoint = f"/pulses/{pulse_id}"
        data = await self._make_request(
            'GET',
            endpoint,
            headers=self._get_headers()
        )

        return data or {}

    def _calculate_reputation(self, data: Dict[str, Any]) -> float:
        """Calculate reputation score from OTX data"""
        if not data:
            return 0.0

        score = 50.0  # Neutral starting point

        # Check pulse count
        pulse_count = data.get('pulse_info', {}).get('count', 0)
        if pulse_count > 10:
            score -= 30
        elif pulse_count > 5:
            score -= 20
        elif pulse_count > 0:
            score -= 10

        # Check reputation data
        reputation = data.get('reputation')
        if reputation:
            rep_score = reputation.get('reputation', {}).get('reputation_score', 0)
            if rep_score:
                score = max(0, 100 - rep_score)

        # Check validation
        validation = data.get('validation', [])
        if validation:
            for val in validation:
                if val.get('name') == 'whitelist':
                    score = min(100, score + 30)

        return max(0.0, min(100.0, score))
