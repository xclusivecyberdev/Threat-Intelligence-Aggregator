#!/usr/bin/env python3
"""
Verification script for Threat Intelligence Platform setup
"""
import sys
import os


def check_python_version():
    """Check Python version"""
    version = sys.version_info
    if version.major >= 3 and version.minor >= 9:
        print(f"✅ Python version: {version.major}.{version.minor}.{version.micro}")
        return True
    else:
        print(f"❌ Python version too old: {version.major}.{version.minor}.{version.micro}")
        print("   Required: Python 3.9+")
        return False


def check_dependencies():
    """Check if required packages are installed"""
    required_packages = [
        'fastapi',
        'uvicorn',
        'sqlalchemy',
        'pydantic',
        'aiohttp',
        'redis',
        'plotly',
        'dash',
        'apscheduler',
        'requests',
        'pandas'
    ]

    missing = []
    for package in required_packages:
        try:
            __import__(package)
            print(f"✅ {package}")
        except ImportError:
            print(f"❌ {package}")
            missing.append(package)

    if missing:
        print(f"\n❌ Missing packages: {', '.join(missing)}")
        print("   Run: pip install -r requirements.txt")
        return False

    return True


def check_env_file():
    """Check if .env file exists"""
    if os.path.exists('.env'):
        print("✅ .env file exists")

        # Check for API keys
        with open('.env', 'r') as f:
            content = f.read()

        keys_to_check = ['OTX_API_KEY', 'VT_API_KEY', 'ABUSEIPDB_API_KEY']
        missing_keys = []

        for key in keys_to_check:
            if key in content and 'your_' not in content.split(key)[1].split('\n')[0]:
                print(f"✅ {key} is set")
            else:
                print(f"⚠️  {key} not configured")
                missing_keys.append(key)

        if missing_keys:
            print(f"\n⚠️  Warning: Some API keys are not configured")
            print("   The platform will work with limited functionality")

        return True
    else:
        print("❌ .env file not found")
        print("   Run: cp .env.example .env")
        return False


def check_file_structure():
    """Check if all required files exist"""
    required_files = [
        'config.py',
        'database.py',
        'scheduler.py',
        'run.py',
        'api/main.py',
        'collectors/otx_collector.py',
        'collectors/virustotal_collector.py',
        'collectors/abuseipdb_collector.py',
        'services/threat_analyzer.py',
        'dashboard/app.py'
    ]

    all_exist = True
    for file in required_files:
        if os.path.exists(file):
            print(f"✅ {file}")
        else:
            print(f"❌ {file}")
            all_exist = False

    return all_exist


def check_optional_services():
    """Check if optional services are available"""
    print("\nOptional Services:")

    # Check Redis
    try:
        import redis
        r = redis.Redis(host='localhost', port=6379, db=0, socket_timeout=2)
        r.ping()
        print("✅ Redis is running (caching enabled)")
    except Exception:
        print("⚠️  Redis not available (caching disabled)")

    # Check PostgreSQL
    try:
        import psycopg2
        print("✅ psycopg2 installed (PostgreSQL support)")
    except ImportError:
        print("ℹ️  psycopg2 not installed (using SQLite)")


def main():
    """Main verification function"""
    print("="*60)
    print("Threat Intelligence Platform - Setup Verification")
    print("="*60)

    print("\n📋 Checking Python version...")
    python_ok = check_python_version()

    print("\n📦 Checking dependencies...")
    deps_ok = check_dependencies()

    print("\n⚙️  Checking configuration...")
    env_ok = check_env_file()

    print("\n📁 Checking file structure...")
    files_ok = check_file_structure()

    check_optional_services()

    print("\n" + "="*60)
    if python_ok and deps_ok and env_ok and files_ok:
        print("✅ Setup verification PASSED")
        print("\nYou're ready to start the platform!")
        print("\nNext steps:")
        print("  1. Initialize database: python run.py init-db")
        print("  2. Start API server:   python run.py api")
        print("  3. Start dashboard:    python run.py dashboard")
        print("\nFor more information, see SETUP.md")
        return 0
    else:
        print("❌ Setup verification FAILED")
        print("\nPlease fix the issues above and run this script again.")
        print("See SETUP.md for detailed setup instructions.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
