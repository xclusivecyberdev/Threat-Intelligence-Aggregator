# API Usage Examples

Complete examples for using the Threat Intelligence Platform API.

## Table of Contents

1. [Authentication](#authentication)
2. [Analysis Endpoints](#analysis-endpoints)
3. [Indicators Management](#indicators-management)
4. [Reports](#reports)
5. [Statistics](#statistics)
6. [Python Examples](#python-examples)
7. [JavaScript Examples](#javascript-examples)

## Base URL

```
http://localhost:8000/api/v1
```

## Authentication

Currently, the API does not require authentication. Rate limiting is applied based on IP address (60 requests/minute by default).

## Analysis Endpoints

### Analyze IP Address

**Endpoint:** `POST /api/v1/analyze/ip`

**Request:**
```bash
curl -X POST "http://localhost:8000/api/v1/analyze/ip" \
  -H "Content-Type: application/json" \
  -d '{
    "value": "1.2.3.4",
    "use_cache": true
  }'
```

**Response:**
```json
{
  "success": true,
  "data": {
    "indicator_id": 1,
    "type": "ip",
    "value": "1.2.3.4",
    "threat_score": 75.5,
    "is_malicious": true,
    "first_seen": "2025-11-15T10:30:00",
    "last_seen": "2025-11-15T12:45:00",
    "sources": {
      "AlienVault OTX": {
        "source": "AlienVault OTX",
        "reputation_score": 25.0,
        "collected_at": "2025-11-15T12:45:00",
        "data": { ... }
      },
      "AbuseIPDB": {
        "source": "AbuseIPDB",
        "reputation_score": 20.0,
        "collected_at": "2025-11-15T12:45:00",
        "data": { ... }
      }
    },
    "enrichments_count": 2
  }
}
```

### Analyze Domain

**Endpoint:** `POST /api/v1/analyze/domain`

```bash
curl -X POST "http://localhost:8000/api/v1/analyze/domain" \
  -H "Content-Type: application/json" \
  -d '{
    "value": "malicious-site.com",
    "use_cache": true
  }'
```

### Analyze URL

**Endpoint:** `POST /api/v1/analyze/url`

```bash
curl -X POST "http://localhost:8000/api/v1/analyze/url" \
  -H "Content-Type: application/json" \
  -d '{
    "value": "https://suspicious-site.com/malware.exe",
    "use_cache": true
  }'
```

### Analyze File Hash

**Endpoint:** `POST /api/v1/analyze/hash`

```bash
curl -X POST "http://localhost:8000/api/v1/analyze/hash" \
  -H "Content-Type: application/json" \
  -d '{
    "value": "44d88612fea8a8f36de82e1278abb02f",
    "use_cache": true
  }'
```

## Indicators Management

### List Indicators

**Endpoint:** `GET /api/v1/indicators/`

**All indicators:**
```bash
curl "http://localhost:8000/api/v1/indicators/?limit=100&offset=0"
```

**Malicious only:**
```bash
curl "http://localhost:8000/api/v1/indicators/?malicious_only=true&limit=50"
```

**Filter by type:**
```bash
curl "http://localhost:8000/api/v1/indicators/?indicator_type=ip&limit=100"
```

**Response:**
```json
[
  {
    "id": 1,
    "type": "ip",
    "value": "1.2.3.4",
    "threat_score": 75.5,
    "is_malicious": true,
    "first_seen": "2025-11-15T10:30:00",
    "last_seen": "2025-11-15T12:45:00",
    "sources": ["AlienVault OTX", "AbuseIPDB"],
    "tags": ["malware", "botnet"]
  }
]
```

### Get Indicator Details

**Endpoint:** `GET /api/v1/indicators/{indicator_id}`

```bash
curl "http://localhost:8000/api/v1/indicators/1"
```

**Response:**
```json
{
  "id": 1,
  "type": "ip",
  "value": "1.2.3.4",
  "threat_score": 75.5,
  "confidence": 0.85,
  "is_malicious": true,
  "first_seen": "2025-11-15T10:30:00",
  "last_seen": "2025-11-15T12:45:00",
  "sources": ["AlienVault OTX", "AbuseIPDB"],
  "tags": ["malware", "botnet"],
  "metadata": {},
  "enrichments": [
    {
      "source": "AlienVault OTX",
      "reputation_score": 25.0,
      "collected_at": "2025-11-15T12:45:00",
      "data": { ... }
    }
  ]
}
```

### Find Related Indicators

**Endpoint:** `GET /api/v1/indicators/{indicator_id}/related`

```bash
curl "http://localhost:8000/api/v1/indicators/1/related?hours=24"
```

**Response:**
```json
{
  "indicator_id": 1,
  "related_count": 3,
  "related_indicators": [
    {
      "indicator_id": 2,
      "type": "domain",
      "value": "malicious-site.com",
      "correlation_type": "shared_tags",
      "shared_tags": ["malware", "botnet"],
      "confidence": 0.8
    }
  ]
}
```

### Delete Indicator

**Endpoint:** `DELETE /api/v1/indicators/{indicator_id}`

```bash
curl -X DELETE "http://localhost:8000/api/v1/indicators/1"
```

## Reports

### Generate Indicator Report

**Endpoint:** `GET /api/v1/reports/indicator/{indicator_id}`

```bash
curl "http://localhost:8000/api/v1/reports/indicator/1"
```

**Response:**
```json
{
  "report_id": 1,
  "indicator": {
    "id": 1,
    "type": "ip",
    "value": "1.2.3.4",
    "threat_score": 75.5,
    "is_malicious": true
  },
  "title": "Threat Analysis: IP - 1.2.3.4",
  "severity": "high",
  "findings": [
    {
      "category": "Threat Assessment",
      "severity": "high",
      "details": "Threat score: 75.5/100",
      "is_malicious": true
    }
  ],
  "content": "# Threat Analysis Report\n\n...",
  "generated_at": "2025-11-15T13:00:00"
}
```

### Generate Summary Report

**Endpoint:** `GET /api/v1/reports/summary`

```bash
curl "http://localhost:8000/api/v1/reports/summary?hours=24"
```

**Response:**
```json
{
  "title": "Threat Intelligence Summary - Last 24 Hours",
  "timeframe_hours": 24,
  "summary": {
    "total_indicators": 150,
    "malicious_count": 45,
    "detection_rate": 30.0,
    "type_breakdown": {
      "ip": 80,
      "domain": 40,
      "url": 20,
      "hash": 10
    },
    "correlation_events": 5
  },
  "top_threats": [...],
  "findings": [...],
  "content": "# Threat Intelligence Summary Report\n...",
  "generated_at": "2025-11-15T13:00:00"
}
```

### Generate Correlation Report

**Endpoint:** `GET /api/v1/reports/correlation`

```bash
curl "http://localhost:8000/api/v1/reports/correlation?hours=24"
```

## Statistics

### Get Overview Statistics

**Endpoint:** `GET /api/v1/stats/overview`

```bash
curl "http://localhost:8000/api/v1/stats/overview"
```

**Response:**
```json
{
  "total_indicators": 500,
  "malicious_count": 150,
  "clean_count": 350,
  "by_type": {
    "ip": 250,
    "domain": 150,
    "url": 70,
    "hash": 30
  },
  "recent_activity_24h": 45
}
```

### Get Trend Data

**Endpoint:** `GET /api/v1/stats/trends`

```bash
curl "http://localhost:8000/api/v1/stats/trends?hours=24"
```

**Response:**
```json
{
  "timeframe_hours": 24,
  "hourly_counts": {
    "2025-11-15T00:00:00": 5,
    "2025-11-15T01:00:00": 8,
    ...
  },
  "hourly_malicious": {
    "2025-11-15T00:00:00": 2,
    "2025-11-15T01:00:00": 3,
    ...
  }
}
```

### Get Source Statistics

**Endpoint:** `GET /api/v1/stats/sources`

```bash
curl "http://localhost:8000/api/v1/stats/sources"
```

### Detect Patterns

**Endpoint:** `GET /api/v1/stats/patterns`

```bash
curl "http://localhost:8000/api/v1/stats/patterns?indicator_type=ip&hours=24"
```

### Get Correlation Events

**Endpoint:** `GET /api/v1/stats/correlation-events`

```bash
curl "http://localhost:8000/api/v1/stats/correlation-events?hours=24&severity=high"
```

## Python Examples

### Simple Analysis Script

```python
import requests
import json

API_URL = "http://localhost:8000/api/v1"

def analyze_ip(ip_address):
    """Analyze an IP address"""
    response = requests.post(
        f"{API_URL}/analyze/ip",
        json={"value": ip_address, "use_cache": True}
    )

    if response.status_code == 200:
        result = response.json()
        if result["success"]:
            data = result["data"]
            print(f"\n{'='*60}")
            print(f"Analysis Results for IP: {ip_address}")
            print(f"{'='*60}")
            print(f"Threat Score: {data['threat_score']:.1f}/100")
            print(f"Status: {'MALICIOUS' if data['is_malicious'] else 'CLEAN'}")
            print(f"Sources: {', '.join(data['sources'].keys())}")
            print(f"First Seen: {data['first_seen']}")
            print(f"Last Seen: {data['last_seen']}")
            return data
    else:
        print(f"Error: {response.status_code}")
        return None

# Example usage
analyze_ip("8.8.8.8")
```

### Batch Analysis

```python
import requests
from concurrent.futures import ThreadPoolExecutor

API_URL = "http://localhost:8000/api/v1"

def analyze_indicator(indicator_type, value):
    """Analyze a single indicator"""
    response = requests.post(
        f"{API_URL}/analyze/{indicator_type}",
        json={"value": value, "use_cache": True}
    )
    return response.json() if response.status_code == 200 else None

def batch_analyze(indicators):
    """Analyze multiple indicators in parallel"""
    results = []

    with ThreadPoolExecutor(max_workers=5) as executor:
        futures = []
        for indicator_type, value in indicators:
            future = executor.submit(analyze_indicator, indicator_type, value)
            futures.append((value, future))

        for value, future in futures:
            result = future.result()
            if result and result.get("success"):
                data = result["data"]
                results.append({
                    "value": value,
                    "threat_score": data["threat_score"],
                    "is_malicious": data["is_malicious"]
                })

    return results

# Example usage
indicators = [
    ("ip", "1.2.3.4"),
    ("ip", "8.8.8.8"),
    ("domain", "google.com"),
    ("domain", "malicious-site.com"),
]

results = batch_analyze(indicators)
for result in results:
    print(f"{result['value']}: Score={result['threat_score']:.1f}, "
          f"Malicious={result['is_malicious']}")
```

### Generate Daily Report

```python
import requests
from datetime import datetime

API_URL = "http://localhost:8000/api/v1"

def generate_daily_report():
    """Generate and save daily summary report"""
    response = requests.get(f"{API_URL}/reports/summary?hours=24")

    if response.status_code == 200:
        report = response.json()

        # Save to file
        filename = f"threat_report_{datetime.now().strftime('%Y%m%d')}.txt"
        with open(filename, 'w') as f:
            f.write(report['content'])

        print(f"Report saved to: {filename}")
        print(f"\nSummary:")
        print(f"  Total Indicators: {report['summary']['total_indicators']}")
        print(f"  Malicious: {report['summary']['malicious_count']}")
        print(f"  Detection Rate: {report['summary']['detection_rate']:.1f}%")

        return report

# Example usage
generate_daily_report()
```

## JavaScript Examples

### Fetch API Example

```javascript
const API_URL = 'http://localhost:8000/api/v1';

async function analyzeIP(ipAddress) {
  try {
    const response = await fetch(`${API_URL}/analyze/ip`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        value: ipAddress,
        use_cache: true
      })
    });

    const result = await response.json();

    if (result.success) {
      const data = result.data;
      console.log(`Threat Score: ${data.threat_score}`);
      console.log(`Is Malicious: ${data.is_malicious}`);
      console.log(`Sources: ${Object.keys(data.sources).join(', ')}`);
      return data;
    }
  } catch (error) {
    console.error('Error:', error);
  }
}

// Usage
analyzeIP('8.8.8.8');
```

### Axios Example

```javascript
const axios = require('axios');

const API_URL = 'http://localhost:8000/api/v1';

class ThreatIntelClient {
  constructor(baseURL) {
    this.client = axios.create({
      baseURL: baseURL,
      timeout: 30000,
      headers: {'Content-Type': 'application/json'}
    });
  }

  async analyzeIP(ip) {
    const response = await this.client.post('/analyze/ip', {
      value: ip,
      use_cache: true
    });
    return response.data;
  }

  async getIndicators(options = {}) {
    const response = await this.client.get('/indicators/', {
      params: options
    });
    return response.data;
  }

  async getStatistics() {
    const response = await this.client.get('/stats/overview');
    return response.data;
  }
}

// Usage
const client = new ThreatIntelClient(API_URL);

client.analyzeIP('1.2.3.4')
  .then(result => {
    if (result.success) {
      console.log('Threat Score:', result.data.threat_score);
    }
  })
  .catch(error => console.error(error));
```

## Rate Limiting

The API implements rate limiting:
- Default: 60 requests per minute per IP
- Analysis endpoints: 10 requests per minute

When rate limited, you'll receive a `429 Too Many Requests` response.

## Error Responses

### 400 Bad Request
```json
{
  "detail": "Invalid input data"
}
```

### 404 Not Found
```json
{
  "detail": "Indicator not found"
}
```

### 429 Too Many Requests
```json
{
  "detail": "Rate limit exceeded"
}
```

### 500 Internal Server Error
```json
{
  "detail": "Internal server error message"
}
```

## Best Practices

1. **Use Caching**: Set `use_cache: true` to improve performance
2. **Batch Requests**: Use parallel requests for multiple indicators
3. **Handle Rate Limits**: Implement exponential backoff
4. **Error Handling**: Always check response status codes
5. **Pagination**: Use `limit` and `offset` for large datasets

---

For more examples and detailed API documentation, visit: http://localhost:8000/docs
