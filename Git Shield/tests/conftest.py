"""Pytest configuration."""
import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import pytest

from gitshield.core.config import config
from gitshield.db.connection import init_db, session_scope
from gitshield.db.models import User


@pytest.fixture(scope="function", autouse=True)
def db(tmp_path_factory):
    """Initialize an isolated temporary database for tests."""
    import gitshield.db.connection as connection

    test_dir = tmp_path_factory.mktemp("gitshield-test-db")
    config.database_url = f"sqlite:///{(test_dir / 'test.db').as_posix()}"
    connection._engine = None
    connection._session_factory = None
    init_db()
    yield
    if connection._engine is not None:
        connection._engine.dispose()
    connection._engine = None
    connection._session_factory = None


@pytest.fixture
def db_session(db):
    """Provide a transactional session for tests."""
    with session_scope() as session:
        yield session


@pytest.fixture
def demo_user(db_session):
    """Create a demo user for tests."""
    user = User(
        company_user_id="EMP-001",
        github_username="demo-user",
        email="demo@company.example",
        department="Security",
        status="active",
        approved_by="security-manager",
    )
    db_session.add(user)
    db_session.flush()
    return user