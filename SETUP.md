# Setup Guide

This guide will help you set up the Threat Intelligence Platform.

## Table of Contents

1. [Prerequisites](#prerequisites)
2. [Installation](#installation)
3. [Configuration](#configuration)
4. [Database Setup](#database-setup)
5. [Running the Platform](#running-the-platform)
6. [Docker Deployment](#docker-deployment)
7. [Troubleshooting](#troubleshooting)

## Prerequisites

### Required

- Python 3.9 or higher
- pip (Python package manager)
- Git

### Optional (but recommended)

- Redis (for caching)
- PostgreSQL (for production use)
- Docker and Docker Compose (for containerized deployment)

### API Keys

You'll need API keys from the following services:

1. **AlienVault OTX**
   - Sign up at: https://otx.alienvault.com/
   - Get your API key from: Account Settings → API Integration

2. **VirusTotal**
   - Sign up at: https://www.virustotal.com/
   - Get your API key from: https://www.virustotal.com/gui/my-apikey
   - Note: Free tier allows 4 requests/minute

3. **AbuseIPDB**
   - Sign up at: https://www.abuseipdb.com/
   - Get your API key from: Account → API

## Installation

### Step 1: Clone the Repository

```bash
git clone https://github.com/yourusername/threat-intelligence-platform.git
cd threat-intelligence-platform
```

### Step 2: Create Virtual Environment

**Linux/Mac:**
```bash
python3 -m venv venv
source venv/bin/activate
```

**Windows:**
```cmd
python -m venv venv
venv\Scripts\activate
```

### Step 3: Install Dependencies

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

## Configuration

### Step 1: Create Environment File

```bash
cp .env.example .env
```

### Step 2: Edit Configuration

Edit the `.env` file with your preferred text editor:

```bash
nano .env  # or vim, code, etc.
```

### Required Configuration

```env
# API Keys (REQUIRED)
OTX_API_KEY=your_otx_api_key_here
VT_API_KEY=your_virustotal_api_key_here
ABUSEIPDB_API_KEY=your_abuseipdb_api_key_here
```

### Optional Configuration

```env
# Database (SQLite by default, PostgreSQL for production)
DATABASE_URL=sqlite+aiosqlite:///./threat_intel.db
# For PostgreSQL:
# DATABASE_URL=postgresql://user:password@localhost/threat_intel

# Redis Cache (optional but recommended)
REDIS_URL=redis://localhost:6379/0
CACHE_TTL=3600

# API Settings
API_HOST=0.0.0.0
API_PORT=8000

# Dashboard Settings
DASHBOARD_HOST=0.0.0.0
DASHBOARD_PORT=8050

# Scheduler Settings
FEED_UPDATE_INTERVAL=3600  # 1 hour
DATA_RETENTION_DAYS=90
```

## Database Setup

### Using SQLite (Default - Development)

Initialize the database:

```bash
python run.py init-db
```

That's it! SQLite requires no additional setup.

### Using PostgreSQL (Recommended for Production)

1. **Install PostgreSQL**

**Ubuntu/Debian:**
```bash
sudo apt-get install postgresql postgresql-contrib
```

**Mac:**
```bash
brew install postgresql
brew services start postgresql
```

2. **Create Database and User**

```bash
sudo -u postgres psql

# In PostgreSQL console:
CREATE DATABASE threat_intel;
CREATE USER threat_intel WITH PASSWORD 'your_secure_password';
GRANT ALL PRIVILEGES ON DATABASE threat_intel TO threat_intel;
\q
```

3. **Update .env**

```env
DATABASE_URL=postgresql://threat_intel:your_secure_password@localhost/threat_intel
```

4. **Initialize Database**

```bash
python run.py init-db
```

### Using Redis (Optional - for Caching)

**Ubuntu/Debian:**
```bash
sudo apt-get install redis-server
sudo systemctl start redis-server
```

**Mac:**
```bash
brew install redis
brew services start redis
```

**Verify Redis is running:**
```bash
redis-cli ping
# Should return: PONG
```

## Running the Platform

### Option 1: Run Individual Components

**Terminal 1 - API Server:**
```bash
python run.py api
```
API will be available at: http://localhost:8000
API docs at: http://localhost:8000/docs

**Terminal 2 - Dashboard:**
```bash
python run.py dashboard
```
Dashboard will be available at: http://localhost:8050

**Terminal 3 - Scheduler (optional):**
```bash
python run.py scheduler
```

### Option 2: Using uvicorn and gunicorn (Production)

**API Server:**
```bash
uvicorn api.main:app --host 0.0.0.0 --port 8000 --workers 4
```

**Dashboard:**
```bash
gunicorn dashboard.app:server -b 0.0.0.0:8050 --workers 2
```

## Docker Deployment

### Prerequisites

- Docker
- Docker Compose

### Step 1: Build and Start

```bash
docker-compose up -d
```

This will start:
- PostgreSQL database
- Redis cache
- API server (port 8000)
- Dashboard (port 8050)
- Scheduler

### Step 2: Initialize Database

```bash
docker-compose exec api python run.py init-db
```

### Step 3: View Logs

```bash
# All services
docker-compose logs -f

# Specific service
docker-compose logs -f api
docker-compose logs -f dashboard
```

### Step 4: Stop Services

```bash
docker-compose down
```

### Step 5: Stop and Remove Data

```bash
docker-compose down -v
```

## Verification

### Test API

```bash
curl http://localhost:8000/health
```

Expected response:
```json
{
  "status": "healthy",
  "timestamp": "2025-11-15T00:00:00Z"
}
```

### Test Analysis

```bash
curl -X POST "http://localhost:8000/api/v1/analyze/ip" \
  -H "Content-Type: application/json" \
  -d '{"value": "8.8.8.8", "use_cache": true}'
```

### Access Dashboard

Open browser to: http://localhost:8050

## Troubleshooting

### Issue: Database Connection Error

**Solution:**
- Verify database is running: `sudo systemctl status postgresql`
- Check DATABASE_URL in .env
- Ensure database exists: `psql -U threat_intel -d threat_intel`

### Issue: Redis Connection Error

**Solution:**
- Verify Redis is running: `redis-cli ping`
- Check REDIS_URL in .env
- The platform will work without Redis, but caching will be disabled

### Issue: API Key Errors

**Solution:**
- Verify API keys are correct in .env
- Check API key quotas (especially VirusTotal free tier)
- Ensure no extra spaces in .env file

### Issue: Port Already in Use

**Solution:**
```bash
# Find process using port 8000
sudo lsof -i :8000
# Kill the process
kill -9 <PID>
```

Or change the port in .env:
```env
API_PORT=8001
DASHBOARD_PORT=8051
```

### Issue: Module Not Found

**Solution:**
```bash
# Ensure virtual environment is activated
source venv/bin/activate  # Linux/Mac
venv\Scripts\activate     # Windows

# Reinstall dependencies
pip install -r requirements.txt
```

### Enable Debug Mode

Set in .env:
```env
DEBUG=True
LOG_LEVEL=DEBUG
```

## Next Steps

1. ✅ Platform is running
2. 📖 Read [API Documentation](http://localhost:8000/docs)
3. 🎨 Explore the [Dashboard](http://localhost:8050)
4. 🔍 Start analyzing threat indicators
5. 📊 Review automated reports

## Support

For issues or questions:
- Check the main [README.md](README.md)
- Open an issue on GitHub
- Review API documentation at `/docs`

---

**Need help?** Open an issue on GitHub with:
- Your operating system
- Python version (`python --version`)
- Error messages
- Steps to reproduce
