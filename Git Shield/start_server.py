"""GitShield server launcher (port 8080, no watchdog reload).

DEMO_MODE is a development convenience only: it accepts the hardcoded demo
tokens (including the Super Admin one) and grants anonymous viewer access.
It is NEVER forced on by this launcher anymore (security audit 2026-12-26):
to run in demo mode set BOTH DEMO_MODE=true and GITSHIELD_ALLOW_DEMO=true.
For production: DEMO_MODE=false + real RBAC tokens.
"""
import os

os.environ.setdefault('DASHBOARD_RELOAD', 'false')
os.environ.setdefault('DATABASE_URL', 'sqlite:///./data/gitshield.db')

_demo_requested = os.environ.get('DEMO_MODE', '').lower() in {'1', 'true', 'yes'}
_allow_demo = os.environ.get('GITSHIELD_ALLOW_DEMO', '').lower() in {'1', 'true', 'yes'}
if _demo_requested and not _allow_demo:
    raise SystemExit(
        'DEMO_MODE=true requires GITSHIELD_ALLOW_DEMO=true as an explicit\n'
        'acknowledgement: demo mode accepts hardcoded tokens (incl. Super\n'
        'Admin) and anonymous viewer access. For production set\n'
        'DEMO_MODE=false and use real RBAC tokens.'
    )

if _demo_requested:
    print('=' * 70)
    print('WARNING: DEMO MODE ACTIVE - hardcoded demo tokens are accepted.')
    print('Development only. Set DEMO_MODE=false for production.')
    print('=' * 70)

import uvicorn

uvicorn.run('src.dashboard.app:app', host='127.0.0.1', port=8080, reload=False)