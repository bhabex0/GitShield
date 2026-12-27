"""Backward-compatible import for GitShield's operational dashboard.

The production application lives in :mod:`src.dashboard.app`.  Keeping this
re-export avoids running the obsolete SQLAlchemy demo dashboard by accident.
"""
from src.dashboard.app import app

__all__ = ["app"]


def create_app():
    return app
