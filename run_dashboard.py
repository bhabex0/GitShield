"""Start the GitShield dashboard with proper configuration."""
import os
import sys
from pathlib import Path

# Load .env if it exists
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

# Set defaults if not provided
if not os.getenv("DATABASE_URL"):
    os.environ["DATABASE_URL"] = "sqlite:///./data/gitshield.db"

if not os.getenv("DEMO_MODE"):
    os.environ["DEMO_MODE"] = "true"  # Default to demo mode for ease of use

if not os.getenv("LOG_LEVEL"):
    os.environ["LOG_LEVEL"] = "INFO"

if not os.getenv("DASHBOARD_HOST"):
    os.environ["DASHBOARD_HOST"] = "127.0.0.1"

if not os.getenv("DASHBOARD_PORT"):
    os.environ["DASHBOARD_PORT"] = "8080"

print("=" * 60)
print("GitShield - Dashboard")
print("=" * 60)
print(f"Database: {os.getenv('DATABASE_URL')}")
print(f"Demo mode: {os.getenv('DEMO_MODE')}")
print(f"Host: {os.getenv('DASHBOARD_HOST')}:{os.getenv('DASHBOARD_PORT')}")
print("=" * 60)
print()
print("Login credentials (if DEMO_MODE=false):")
print("  Bearer Token: irm-analyst-token   (Analyst - can triage)")
print("  Bearer Token: irm-viewer-token    (Viewer - read-only)")
print("  Bearer Token: api-service-token   (API - read-only)")
print()
print("Demo access: DEMO_MODE=true (no login required)")
print("=" * 60)
print()

import uvicorn
uvicorn.run(
    "src.dashboard.app:app",
    host=os.getenv("DASHBOARD_HOST"),
    port=int(os.getenv("DASHBOARD_PORT")),
    reload=False,
)