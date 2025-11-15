#!/usr/bin/env python3
"""
Main entry point for Threat Intelligence Platform
"""
import asyncio
import sys
import argparse
from config import get_settings

settings = get_settings()


def run_api():
    """Run the API server"""
    import uvicorn
    print("🚀 Starting Threat Intelligence Platform API...")
    print(f"📍 API will be available at: http://{settings.api_host}:{settings.api_port}")
    print(f"📚 API Documentation at: http://{settings.api_host}:{settings.api_port}/docs")

    uvicorn.run(
        "api.main:app",
        host=settings.api_host,
        port=settings.api_port,
        reload=settings.debug,
        log_level=settings.log_level.lower()
    )


def run_dashboard():
    """Run the dashboard"""
    from dashboard.app import app
    print("🎨 Starting Threat Intelligence Dashboard...")
    print(f"📍 Dashboard will be available at: http://{settings.dashboard_host}:{settings.dashboard_port}")

    app.run_server(
        host=settings.dashboard_host,
        port=settings.dashboard_port,
        debug=settings.dashboard_debug
    )


async def run_scheduler():
    """Run the scheduler"""
    from scheduler import ThreatIntelScheduler

    print("⏰ Starting Threat Intelligence Scheduler...")
    print("📡 Automated feed updates and maintenance tasks enabled")

    scheduler = ThreatIntelScheduler()

    try:
        await scheduler.start()
        print("✅ Scheduler is running. Press Ctrl+C to exit.")

        while True:
            await asyncio.sleep(60)

    except KeyboardInterrupt:
        print("\n🛑 Received shutdown signal")
    finally:
        await scheduler.stop()


async def init_database():
    """Initialize the database"""
    from database import init_db
    print("🗄️  Initializing database...")

    try:
        await init_db()
        print("✅ Database initialized successfully")
    except Exception as e:
        print(f"❌ Error initializing database: {e}")
        sys.exit(1)


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description="Threat Intelligence Platform",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python run.py api              # Run API server
  python run.py dashboard        # Run dashboard
  python run.py scheduler        # Run scheduler
  python run.py init-db          # Initialize database
  python run.py all              # Run API + Dashboard (requires multiple terminals)
        """
    )

    parser.add_argument(
        'command',
        choices=['api', 'dashboard', 'scheduler', 'init-db', 'all'],
        help='Command to execute'
    )

    args = parser.parse_args()

    if args.command == 'api':
        run_api()
    elif args.command == 'dashboard':
        run_dashboard()
    elif args.command == 'scheduler':
        asyncio.run(run_scheduler())
    elif args.command == 'init-db':
        asyncio.run(init_database())
    elif args.command == 'all':
        print("⚠️  To run all components, please use multiple terminals:")
        print("\n  Terminal 1: python run.py api")
        print("  Terminal 2: python run.py dashboard")
        print("  Terminal 3: python run.py scheduler (optional)")
        sys.exit(0)


if __name__ == "__main__":
    main()
