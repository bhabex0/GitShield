"""Credential verification lifecycle tests using the real result contract."""
import sqlite3
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from src.scanner.credential_verifier import VerificationResult
from src.scanner import secret_lifecycle


RAW_SECRET = "ghp_unit_test_secret_do_not_persist"


def _result(*, verified: bool, confidence: float, error: str | None = None) -> VerificationResult:
    return VerificationResult(
        provider="github",
        secret_type="github_token",
        secret_value_redacted="ghp_****",
        verified=verified,
        confidence=confidence,
        detail=f"provider diagnostic for {RAW_SECRET}",
        error=f"{error}; request included {RAW_SECRET}" if error else None,
        checked_at="2026-01-01T00:00:00Z",
    )


@pytest.fixture
def finding_conn(tmp_path):
    conn = sqlite3.connect(tmp_path / "verification.db")
    conn.row_factory = sqlite3.Row
    conn.execute("CREATE TABLE findings (id INTEGER PRIMARY KEY, severity TEXT)")
    conn.execute("INSERT INTO findings (id, severity) VALUES (1, 'critical')")
    conn.commit()
    secret_lifecycle.ensure_verification_schema(conn)
    yield conn
    conn.close()


def _verify(conn, monkeypatch, result, tracker):
    verifier = SimpleNamespace(verify=Mock(return_value=result))
    monkeypatch.setattr(secret_lifecycle, "get_verifier", lambda _name: verifier)
    summary = secret_lifecycle.verify_and_track(
        conn,
        finding_id=1,
        rule_id="SEC-GITHUB-001",
        rule_name="GitHub Personal Access Token",
        category="secret",
        severity="critical",
        raw_secret=RAW_SECRET,
        repository="octo/example",
        file_path=".env",
        fingerprint="fingerprint",
        rotation_tracker=tracker,
    )
    return summary, verifier


@pytest.mark.parametrize(
    ("result", "expected_status", "expected_live"),
    [
        (_result(verified=True, confidence=0.99), "live", True),
        (_result(verified=False, confidence=0.95), "invalid", False),
        (_result(verified=False, confidence=0.3), "inconclusive", False),
        (_result(verified=False, confidence=0.3, error="timed out"), "network", False),
        (_result(verified=False, confidence=0.0, error="dependency missing"), "inconclusive", False),
        (_result(verified=True, confidence=0.99, error="ambiguous response"), "network", False),
    ],
)
def test_actual_verification_fields_drive_status_and_rotation(
    finding_conn, monkeypatch, result, expected_status, expected_live
):
    tracker = Mock()
    tracker.open_case.return_value = {"status": "opened", "case_id": "ROT-1"}

    summary, verifier = _verify(finding_conn, monkeypatch, result, tracker)

    assert summary["status"] == expected_status
    assert summary["verified_live"] is expected_live
    assert summary["confidence"] == result.confidence
    verifier.verify.assert_called_once()
    assert tracker.open_case.call_count == int(expected_live)

    row = finding_conn.execute(
        "SELECT verified_live, verification_status, verification_detail FROM findings WHERE id=1"
    ).fetchone()
    assert row["verified_live"] == int(expected_live)
    assert row["verification_status"] == expected_status
    assert RAW_SECRET not in row["verification_detail"]
    assert RAW_SECRET not in repr(summary)
    if expected_live:
        assert tracker.open_case.call_args.kwargs["verified_live"] is True
    else:
        assert summary["rotation_case"] is None


def test_verifier_exception_is_network_and_never_live(finding_conn, monkeypatch):
    tracker = Mock()
    verifier = SimpleNamespace(
        verify=Mock(side_effect=TimeoutError(f"timed out verifying {RAW_SECRET}"))
    )
    monkeypatch.setattr(secret_lifecycle, "get_verifier", lambda _name: verifier)

    summary = secret_lifecycle.verify_and_track(
        finding_conn,
        finding_id=1,
        rule_id="SEC-GITHUB-001",
        rule_name="GitHub Personal Access Token",
        category="secret",
        severity="high",
        raw_secret=RAW_SECRET,
        rotation_tracker=tracker,
    )

    assert summary["status"] == "network"
    assert summary["verified_live"] is False
    assert summary["rotation_case"] is None
    tracker.open_case.assert_not_called()
    row = finding_conn.execute(
        "SELECT verified_live, verification_status, verification_detail FROM findings WHERE id=1"
    ).fetchone()
    assert row["verified_live"] == 0
    assert row["verification_status"] == "network"
    assert RAW_SECRET not in row["verification_detail"]
    assert RAW_SECRET not in repr(summary)


def test_persistence_rejects_live_error_state(finding_conn):
    with pytest.raises(ValueError, match="verified_live"):
        secret_lifecycle.persist_verification(
            finding_conn,
            1,
            status="network",
            live=True,
            detail="must not be marked live",
        )
