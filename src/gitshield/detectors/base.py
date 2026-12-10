"""Base detector class and Finding data model."""
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class Finding:
    """A data leakage finding."""
    id: str
    rule_id: str
    rule_name: str
    category: str
    severity: str
    file_path: str
    evidence_redacted: str
    match_count: int
    confidence_score: float
    source: str
    timestamp: str
    file_hash_sha256: Optional[str] = None
    commit_sha: Optional[str] = None
    repo_full_name: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "category": self.category,
            "severity": self.severity,
            "file_path": self.file_path,
            "evidence_redacted": self.evidence_redacted,
            "match_count": self.match_count,
            "confidence_score": self.confidence_score,
            "source": self.source,
            "timestamp": self.timestamp,
            "file_hash_sha256": self.file_hash_sha256,
            "commit_sha": self.commit_sha,
            "repo_full_name": self.repo_full_name,
            "metadata": self.metadata,
        }


class Detector(ABC):
    """Base class for all detectors."""

    def __init__(self, name: str, enabled: bool = True) -> None:
        self.name = name
        self.enabled = enabled

    @abstractmethod
    def detect(self, content: str, file_path: str, repo_name: str = "", **kwargs) -> List[Finding]:
        pass

    def redact_evidence(self, evidence: str) -> str:
        if not evidence:
            return ""
        if len(evidence) <= 8:
            return "***REDACTED***"
        return evidence[:4] + "***REDACTED***"