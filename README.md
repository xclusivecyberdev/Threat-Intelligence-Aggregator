# 🛡️ Threat Intelligence Platform

A comprehensive threat intelligence platform that aggregates data from multiple OSINT sources (AlienVault OTX, VirusTotal, AbuseIPDB) to provide IP reputation checking, domain/URL analysis, malware hash lookups, threat indicators correlation, and automated reporting.

## ✨ Features

- **Multi-Source OSINT Data Collection**
  - AlienVault OTX (Open Threat Exchange)
  - VirusTotal
  - AbuseIPDB

- **Threat Analysis**
  - IP address reputation checking
  - Domain and URL analysis
  - Malware hash lookup (MD5, SHA1, SHA256)
  - Automated threat scoring

- **Advanced Capabilities**
  - Threat indicators correlation engine
  - Data enrichment from multiple sources
  - Automatic deduplication
  - Intelligent caching with Redis
  - Scheduled feed updates
  - Pattern detection

- **Reporting & Visualization**
  - Automated report generation
  - Interactive Plotly/Dash dashboard
  - REST API for integration
  - Real-time statistics

## 🏗️ Architecture

```
threat-intelligence-platform/
├── api/                    # FastAPI REST API
│   ├── main.py
│   └── routers/           # API endpoints
├── collectors/            # OSINT data collectors
│   ├── otx_collector.py
│   ├── virustotal_collector.py
│   └── abuseipdb_collector.py
├── services/              # Business logic
│   ├── threat_analyzer.py
│   ├── correlation_engine.py
│   ├── cache_service.py
│   ├── deduplication_service.py
│   └── report_generator.py
├── dashboard/             # Visualization dashboard
│   └── app.py
├── database.py           # Database models
├── config.py             # Configuration
└── scheduler.py          # Automated tasks
```

## 🚀 Quick Start

### Prerequisites

- Python 3.9+
- Redis (optional, for caching)
- SQLite or PostgreSQL

### Installation

1. **Clone the repository**
```bash
git clone https://github.com/yourusername/threat-intelligence-platform.git
cd threat-intelligence-platform
```

2. **Create virtual environment**
```bash
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

3. **Install dependencies**
```bash
pip install -r requirements.txt
```

4. **Configure environment variables**
```bash
cp .env.example .env
```

Edit `.env` and add your API keys:
```env
# Get your API keys from:
# AlienVault OTX: https://otx.alienvault.com/
# VirusTotal: https://www.virustotal.com/gui/my-apikey
# AbuseIPDB: https://www.abuseipdb.com/account/api

OTX_API_KEY=your_otx_api_key_here
VT_API_KEY=your_virustotal_api_key_here
ABUSEIPDB_API_KEY=your_abuseipdb_api_key_here
```

5. **Initialize the database**
```bash
python -c "import asyncio; from database import init_db; asyncio.run(init_db())"
```

### Running the Platform

#### Start the API Server
```bash
python -m uvicorn api.main:app --host 0.0.0.0 --port 8000 --reload
```

API will be available at: `http://localhost:8000`
Interactive API docs: `http://localhost:8000/docs`

#### Start the Dashboard
```bash
python dashboard/app.py
```

Dashboard will be available at: `http://localhost:8050`

#### Start the Scheduler (Optional)
```bash
python scheduler.py
```

This will automatically update threat feeds and clean up old data.

## 📖 Usage Examples

### Using the REST API

#### Analyze an IP Address
```bash
curl -X POST "http://localhost:8000/api/v1/analyze/ip" \
  -H "Content-Type: application/json" \
  -d '{"value": "1.2.3.4", "use_cache": true}'
```

#### Analyze a Domain
```bash
curl -X POST "http://localhost:8000/api/v1/analyze/domain" \
  -H "Content-Type: application/json" \
  -d '{"value": "example.com", "use_cache": true}'
```

#### Analyze a URL
```bash
curl -X POST "http://localhost:8000/api/v1/analyze/url" \
  -H "Content-Type: application/json" \
  -d '{"value": "https://suspicious-site.com", "use_cache": true}'
```

#### Analyze a File Hash
```bash
curl -X POST "http://localhost:8000/api/v1/analyze/hash" \
  -H "Content-Type: application/json" \
  -d '{"value": "44d88612fea8a8f36de82e1278abb02f", "use_cache": true}'
```

#### Get Recent Indicators
```bash
curl "http://localhost:8000/api/v1/indicators/?malicious_only=true&limit=10"
```

#### Generate Summary Report
```bash
curl "http://localhost:8000/api/v1/reports/summary?hours=24"
```

#### Get Statistics
```bash
curl "http://localhost:8000/api/v1/stats/overview"
```

### Using Python SDK

```python
import requests

API_URL = "http://localhost:8000/api/v1"

# Analyze an IP
response = requests.post(
    f"{API_URL}/analyze/ip",
    json={"value": "8.8.8.8", "use_cache": True}
)
result = response.json()

if result["success"]:
    data = result["data"]
    print(f"Threat Score: {data['threat_score']}")
    print(f"Is Malicious: {data['is_malicious']}")
    print(f"Sources: {list(data['sources'].keys())}")
```

## 🔧 Configuration

Key configuration options in `.env`:

| Variable | Description | Default |
|----------|-------------|---------|
| `DATABASE_URL` | Database connection string | `sqlite+aiosqlite:///./threat_intel.db` |
| `REDIS_URL` | Redis connection string | `redis://localhost:6379/0` |
| `CACHE_TTL` | Cache time-to-live (seconds) | `3600` |
| `FEED_UPDATE_INTERVAL` | Feed update interval (seconds) | `3600` |
| `DATA_RETENTION_DAYS` | Data retention period | `90` |
| `RATE_LIMIT_PER_MINUTE` | API rate limit | `60` |

## 📊 Dashboard Features

The interactive dashboard provides:

- **Real-time Statistics**: Total indicators, malicious count, recent activity
- **Threat Analysis**: Analyze IPs, domains, URLs, and hashes directly from the UI
- **Visualizations**:
  - Indicator type distribution (pie chart)
  - Threat score distribution (histogram)
  - Activity trends over time (line chart)
- **Tables**:
  - Recent malicious indicators
  - Correlation events
- **Auto-refresh**: Updates every 30 seconds

## 🔌 API Endpoints

### Analysis
- `POST /api/v1/analyze/ip` - Analyze IP address
- `POST /api/v1/analyze/domain` - Analyze domain
- `POST /api/v1/analyze/url` - Analyze URL
- `POST /api/v1/analyze/hash` - Analyze file hash

### Indicators
- `GET /api/v1/indicators/` - List indicators
- `GET /api/v1/indicators/{id}` - Get indicator details
- `GET /api/v1/indicators/{id}/related` - Find related indicators
- `DELETE /api/v1/indicators/{id}` - Delete indicator

### Reports
- `GET /api/v1/reports/indicator/{id}` - Generate indicator report
- `GET /api/v1/reports/summary` - Generate summary report
- `GET /api/v1/reports/correlation` - Generate correlation report

### Statistics
- `GET /api/v1/stats/overview` - Get overview statistics
- `GET /api/v1/stats/trends` - Get trend data
- `GET /api/v1/stats/sources` - Get source statistics
- `GET /api/v1/stats/patterns` - Detect patterns
- `GET /api/v1/stats/correlation-events` - Get correlation events

## 🧪 Testing

Run tests with pytest:
```bash
pytest tests/ -v
```

## 🔐 Security Considerations

- **API Keys**: Never commit API keys to version control
- **Rate Limiting**: Built-in rate limiting to prevent abuse
- **Input Validation**: All inputs are validated using Pydantic models
- **SQL Injection**: Protected by SQLAlchemy ORM
- **CORS**: Configure CORS appropriately for production

## 📈 Performance

- **Caching**: Redis caching reduces API calls and improves response times
- **Deduplication**: Prevents duplicate data storage
- **Async Operations**: All I/O operations are asynchronous
- **Connection Pooling**: Database connection pooling for efficiency

## 🤝 Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests
5. Submit a pull request

## 📝 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🙏 Acknowledgments

- [AlienVault OTX](https://otx.alienvault.com/) - Open Threat Exchange
- [VirusTotal](https://www.virustotal.com/) - Malware and URL scanning
- [AbuseIPDB](https://www.abuseipdb.com/) - IP address abuse reporting
- [FastAPI](https://fastapi.tiangolo.com/) - Modern web framework
- [Plotly/Dash](https://plotly.com/dash/) - Interactive visualizations

## 📧 Support

For issues, questions, or contributions, please open an issue on GitHub.

## 🗺️ Roadmap

- [ ] Add support for more threat intelligence sources
- [ ] Machine learning-based threat classification
- [ ] Email alerting for critical threats
- [ ] Export reports to PDF
- [ ] Threat hunting capabilities
- [ ] Integration with SIEM systems
- [ ] Advanced correlation rules engine
- [ ] Multi-tenancy support

---

**⚠️ Disclaimer**: This tool is for authorized security research and threat intelligence purposes only. Always ensure you have proper authorization before analyzing domains, IPs, or other indicators.
