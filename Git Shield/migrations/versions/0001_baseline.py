"""Baseline schema from sql/schema.sql (idempotent).

Revision ID: 0001_baseline
Revises:
Create Date: 2026-12-17
"""
from pathlib import Path

from alembic import op

revision = "0001_baseline"
down_revision = None
branch_labels = None
depends_on = None

ROOT = Path(__file__).resolve().parents[2]


def upgrade() -> None:
    schema = (ROOT / "sql" / "schema.sql").read_text(encoding="utf-8")
    bind = op.get_bind()
    raw = bind.connection.driver_connection
    raw.executescript(schema)
    try:
        raw.commit()
    except Exception:
        pass


def downgrade() -> None:
    # Baseline down-migration is intentionally disabled to avoid dropping
    # production audit data. Restore from a backup instead.
    raise NotImplementedError("Baseline downgrade is disabled; restore from backup instead.")
