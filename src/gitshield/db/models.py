"""Database models for GitShield."""
from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy import (
    DateTime, ForeignKey, Integer, String, Text, Index
)
from sqlalchemy.orm import DeclarativeBase, relationship, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class User(Base):
    """Monitored users - company users whose GitHub accounts are tracked."""
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    company_user_id: Mapped[str] = mapped_column(
        String(100), unique=True, index=True, nullable=False)
    github_username: Mapped[str] = mapped_column(
        String(200), unique=True, index=True, nullable=False)
    email: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    department: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    status: Mapped[str] = mapped_column(String(50), default="active", nullable=False)
    approved_by: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    approved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(
            timezone=True), default=lambda: datetime.now(
            timezone.utc), onupdate=lambda: datetime.now(
                timezone.utc))






class MonitoredUser(Base):
    """Approved company users whose public GitHub accounts are monitored."""
    __tablename__ = "monitored_users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    company_user_id: Mapped[str] = mapped_column(
        String(100), unique=True, index=True, nullable=False)
    github_username: Mapped[str] = mapped_column(
        String(200), unique=True, index=True, nullable=False)
    email: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    department: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    status: Mapped[str] = mapped_column(String(50), default="active", nullable=False)
    approved_by: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    approved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))

    findings: Mapped[List["Finding"]] = relationship(
        "Finding", back_populates="monitored_user", cascade="all, delete-orphan")
    dark_web_correlations: Mapped[List["DarkWebCorrelation"]] = relationship(
        "DarkWebCorrelation", back_populates="monitored_user", cascade="all, delete-orphan")


class Repository(Base):
    """Repositories being monitored."""
    __tablename__ = "repositories"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    monitored_user_id: Mapped[int] = mapped_column(Integer, ForeignKey("monitored_users.id"), nullable=False)
    repo_full_name: Mapped[str] = mapped_column(String(300), nullable=False)
    html_url: Mapped[str] = mapped_column(String(500), nullable=False)
    default_branch: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    visibility: Mapped[str] = mapped_column(String(50), default="public", nullable=False)
    last_scanned_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True)
    last_commit_sha: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(
            timezone=True), default=lambda: datetime.now(
            timezone.utc), onupdate=lambda: datetime.now(
                timezone.utc))

    findings: Mapped[List["Finding"]] = relationship(
        "Finding", back_populates="repository", cascade="all, delete-orphan")
    file_snapshots: Mapped[List["FileSnapshot"]] = relationship(
        "FileSnapshot", back_populates="repository", cascade="all, delete-orphan")


class Finding(Base):
    """Data leakage findings."""
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    finding_fingerprint: Mapped[str] = mapped_column(
        String(256), unique=True, index=True, nullable=False)
    scan_id: Mapped[Optional[int]] = mapped_column(Integer, ForeignKey("scans.id"), nullable=True)
    repository_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("repositories.id"), nullable=False)
    monitored_user_id: Mapped[int] = mapped_column(Integer, ForeignKey("monitored_users.id"), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(100), nullable=False)
    rule_name: Mapped[str] = mapped_column(String(200), nullable=False)
    category: Mapped[str] = mapped_column(String(100), nullable=False)
    severity: Mapped[str] = mapped_column(String(50), nullable=False)
    file_path: Mapped[str] = mapped_column(Text, nullable=False)
    file_url: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    commit_sha: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    file_hash_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    evidence_redacted: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    match_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    status: Mapped[str] = mapped_column(String(50), default="new", nullable=False, index=True)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(
            timezone=True), default=lambda: datetime.now(
            timezone.utc), onupdate=lambda: datetime.now(
                timezone.utc))

    repository: Mapped["Repository"] = relationship("Repository", back_populates="findings")
    monitored_user: Mapped["MonitoredUser"] = relationship("MonitoredUser", back_populates="findings")
    scan: Mapped[Optional["Scan"]] = relationship("Scan", back_populates="findings")
    alerts: Mapped[List["Alert"]] = relationship(
        "Alert", back_populates="finding", cascade="all, delete-orphan")
    dark_web_correlations: Mapped[List["DarkWebCorrelation"]] = relationship(
        "DarkWebCorrelation", back_populates="finding", cascade="all, delete-orphan")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "finding_fingerprint": self.finding_fingerprint,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "category": self.category,
            "severity": self.severity,
            "file_path": self.file_path,
            "file_url": self.file_url,
            "commit_sha": self.commit_sha,
            "file_hash_sha256": self.file_hash_sha256,
            "evidence_redacted": self.evidence_redacted,
            "match_count": self.match_count,
            "risk_score": self.risk_score,
            "status": self.status,
            "first_seen_at": self.first_seen_at.isoformat() if self.first_seen_at else None,
            "last_seen_at": self.last_seen_at.isoformat() if self.last_seen_at else None,
        }


class Scan(Base):
    """Scan runs."""
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_uuid: Mapped[str] = mapped_column(String(256), unique=True, index=True, nullable=False)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(50), default="running", nullable=False)
    total_users: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_repos: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_files: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_findings: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    findings: Mapped[List["Finding"]] = relationship("Finding", back_populates="scan")


class FileSnapshot(Base):
    """File hash snapshots for change detection."""
    __tablename__ = "file_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(Integer, ForeignKey("scans.id"), nullable=False)
    repository_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("repositories.id"), nullable=False)
    file_path: Mapped[str] = mapped_column(Text, nullable=False)
    commit_sha: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    blob_sha: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    file_hash_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    file_size: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    status: Mapped[str] = mapped_column(String(50), default="new", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    repository: Mapped["Repository"] = relationship("Repository", back_populates="file_snapshots")


class Alert(Base):
    """Alert records for findings."""
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    finding_id: Mapped[int] = mapped_column(Integer, ForeignKey("findings.id"), nullable=False)
    channel: Mapped[str] = mapped_column(String(50), nullable=False)
    target: Mapped[str] = mapped_column(String(500), nullable=False)
    payload_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(50), default="sent", nullable=False)
    error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    sent_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    finding: Mapped["Finding"] = relationship("Finding", back_populates="alerts")


class AuditLog(Base):
    """Append-only audit log."""
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_time: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)
    actor: Mapped[str] = mapped_column(String(200), nullable=False)
    event_type: Mapped[str] = mapped_column(String(100), nullable=False)
    entity_type: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    entity_id: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)
    scan_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    finding_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    details_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)


class DarkWebAlert(Base):
    """Dark web threat intelligence alerts."""
    __tablename__ = "dark_web_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    provider: Mapped[str] = mapped_column(String(100), nullable=False)
    provider_alert_id: Mapped[str] = mapped_column(String(256), nullable=False)
    indicator_type: Mapped[str] = mapped_column(String(100), nullable=False)
    indicator_value_redacted: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    raw_metadata_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(50), default="new", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    __table_args__ = (Index("ux_dark_web_provider_alert",
                      "provider", "provider_alert_id", unique=True),)

    correlations: Mapped[List["DarkWebCorrelation"]] = relationship(
        "DarkWebCorrelation", back_populates="dark_web_alert", cascade="all, delete-orphan")


class DarkWebCorrelation(Base):
    """Correlations between dark web alerts and findings."""
    __tablename__ = "dark_web_correlations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    dark_web_alert_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("dark_web_alerts.id"), nullable=False)
    finding_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("findings.id"), nullable=True)
    monitored_user_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("monitored_users.id"), nullable=True)
    correlation_reason: Mapped[str] = mapped_column(String(200), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    dark_web_alert: Mapped["DarkWebAlert"] = relationship(
        "DarkWebAlert", back_populates="correlations")
    finding: Mapped[Optional["Finding"]] = relationship(
        "Finding", back_populates="dark_web_correlations")
    monitored_user: Mapped[Optional["MonitoredUser"]] = relationship(
        "MonitoredUser", back_populates="dark_web_correlations")


class UserRole(Base):
    """RBAC user roles for dashboard access."""
    __tablename__ = "user_roles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(200), unique=True, index=True, nullable=False)
    role: Mapped[str] = mapped_column(String(50), default="viewer", nullable=False)
    api_token: Mapped[Optional[str]] = mapped_column(
        String(256), unique=True, index=True, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(
            timezone=True), default=lambda: datetime.now(
            timezone.utc), onupdate=lambda: datetime.now(
                timezone.utc))


class ThreatIntelIndicator(Base):
    """Threat intelligence indicators from MISP/CSV/STIX."""
    __tablename__ = "threat_intel_indicators"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    provider: Mapped[str] = mapped_column(String(100), nullable=False)
    indicator_type: Mapped[str] = mapped_column(String(100), nullable=False)
    indicator_value_redacted: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    raw_metadata_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
