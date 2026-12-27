"""Tests for Security Audit Service."""

# Test configuration
import pytest
import pytest_asyncio

pytest_plugins = ["pytest_asyncio"]

# Test configuration
pytest_configure = lambda config: config.addinivalue_line(
    "markers", "integration: marks tests as integration tests"
)