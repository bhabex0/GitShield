"""
Threat Detection Engine for Security Audit Service.

Implements detection logic for:
- High-volume downloads
- Repeated authentication failures
- Unauthorized access attempts
- Suspicious token usage
- Secret exposure
- Cross-repo token reuse
- Time anomalies

All detection logic respects privacy constraints and uses only
authenticated, first-party events from GitHub/GitLab APIs.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from collections import deque

from security_audit.core.config import get_config, Config
from security_audit.core.models import (
    AuditEvent, ThreatType, ThreatSeverity, ThreatDetection,
    EventType, EventStatus, ThreatDetection as ThreatDetectionModel,
    generate_event_id
)
from security_audit.storage.repository import AuditRepository

logger = logging.getLogger(__name__)


@dataclass
class DetectionRule:
    """Configuration for a detection rule."""
    threat_type: ThreatType
    severity: ThreatSeverity
    enabled: bool = True
    # Rule-specific parameters
    params: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DetectionContext:
    """Context for detection decisions."""
    event: AuditEvent
    # Historical data for context
    recent_events: List[AuditEvent] = field(default_factory=list)
    # Actor-specific history
    actor_history: List[AuditEvent] = field(default_factory=list)
    # Repository-specific history
    repo_history: List[AuditEvent] = field(default_factory=list)


class DetectionEngine:
    """
    Main threat detection engine.
    
    Runs detection rules against audit events and produces threat detections.
    All detection logic uses only authenticated, first-party events from
    GitHub/GitLab APIs and respects privacy constraints.
    """
    
    def __init__(self, config: Config, repository: AuditRepository):
        self.config = config
        self.repository = repository
        self.rules = self._load_rules()
        
        # In-memory state for detection (in production, use Redis)
        self._download_history: Dict[str, deque] = defaultdict(lambda: deque(maxlen=1000))
        self._auth_failure_history: Dict[str, deque] = defaultdict(lambda: deque(maxlen=1000))
        self._access_history: Dict[str, deque] = defaultdict(lambda: deque(maxlen=1000))
        self._token_usage: Dict[str, Dict] = defaultdict(lambda: {
            "locations": set(),
            "times": [],
            "repos": set(),
        })
        self._secret_patterns = self._compile_secret_patterns()
    
    def _load_rules(self) -> List[DetectionRule]:
        """Load detection rules from configuration."""
        rules = []
        det_config = self.config.detection
        
        # High-volume download detection
        if det_config.high_volume_download.get("enabled", True):
            rules.append(DetectionRule(
                threat_type=ThreatType.HIGH_VOLUME_DOWNLOAD,
                severity=ThreatSeverity.HIGH,
                enabled=True,
                params=det_config.high_volume_download,
            ))
        
        # Repeated auth failures
        if det_config.repeated_auth_failures.get("enabled", True):
            rules.append(DetectionRule(
                threat_type=ThreatType.REPEATED_AUTH_FAILURE,
                severity=ThreatSeverity.HIGH,
                enabled=True,
                params=det_config.repeated_auth_failures,
            ))
        
        # Unauthorized access
        if det_config.unauthorized_access.get("enabled", True):
            rules.append(DetectionRule(
                threat_type=ThreatType.UNAUTHORIZED_ACCESS,
                severity=ThreatSeverity.HIGH,
                enabled=True,
                params=det_config.unauthorized_access,
            ))
        
        # Suspicious token usage
        if det_config.suspicious_token_usage.get("enabled", True):
            rules.append(DetectionRule(
                threat_type=ThreatType.SUSPICIOUS_TOKEN_USAGE,
                severity=ThreatSeverity.MEDIUM,
                enabled=True,
                params=det_config.suspicious_token_usage,
            ))
            
            # Cross-repo token reuse
            if det_config.suspicious_token_usage.get("cross_repo_token_reuse", True):
                rules.append(DetectionRule(
                    threat_type=ThreatType.CROSS_REPO_TOKEN_REUSE,
                    severity=ThreatSeverity.HIGH,
                    enabled=True,
                    params=det_config.suspicious_token_usage,
                ))
            
            # Time anomaly detection
            if det_config.suspicious_token_usage.get("time_anomaly_detection", True):
                rules.append(DetectionRule(
                    threat_type=ThreatType.TIME_ANOMALY,
                    severity=ThreatSeverity.MEDIUM,
                    enabled=True,
                    params=det_config.suspicious_token_usage,
                ))
        
        # Secret exposure
        if det_config.secret_exposure.get("enabled", True):
            rules.append(DetectionRule(
                threat_type=ThreatType.SECRET_EXPOSURE,
                severity=ThreatSeverity.CRITICAL,
                enabled=True,
                params=det_config.secret_exposure,
            ))
        
        logger.info(f"Loaded {len(rules)} detection rules")
        return rules
    
    def _compile_secret_patterns(self) -> List[re.Pattern]:
        """Compile secret detection regex patterns."""
        patterns = []
        det_config = self.config.detection.secret_exposure
        
        for pattern_config in det_config.get("patterns", []):
            try:
                pattern = re.compile(pattern_config["regex"])
                patterns.append((pattern_config["name"], pattern))
            except re.error as e:
                logger.warning(f"Invalid regex pattern {pattern_config['name']}: {e}")
        
        return patterns
    
    async def detect(self, event: AuditEvent) -> List[ThreatDetection]:
        """
        Run all enabled detection rules against an audit event.
        
        Args:
            event: Audit event to analyze
            
        Returns:
            List of threat detections
        """
        detections = []
        
        # Build detection context
        context = await self._build_context(event)
        
        # Run each enabled rule
        for rule in self.rules:
            if not rule.enabled:
                continue
            
            try:
                detections.extend(await self._run_rule(rule, event, context))
            except Exception as e:
                logger.error(f"Error running rule {rule.threat_type}: {e}")
        
        # Store detections
        for detection in detections:
            await self.repository.store_threat_detection(detection)
        
        return detections
    
    async def _build_context(self, event: AuditEvent) -> Dict[str, Any]:
        """Build detection context for an event."""
        # Get recent events for context (in production, query database)
        recent_events = await self.repository.get_recent_events(
            organization=event.organization,
            actor=event.actor,
            hours=24,
        )
        
        actor_events = [e for e in recent_events if e.actor == event.actor]
        repo_events = [e for e in recent_events if e.repository == event.repository]
        
        return {
            "event": event,
            "recent_events": recent_events,
            "actor_events": actor_events,
            "repo_events": repo_events,
        }
    
    async def _run_rule(
        self,
        rule: DetectionRule,
        event: AuditEvent,
        context: Dict[str, Any],
    ) -> List[ThreatDetection]:
        """Run a single detection rule."""
        
        if rule.threat_type == ThreatType.HIGH_VOLUME_DOWNLOAD:
            return await self._detect_high_volume_download(event, context)
        
        elif rule.threat_type == ThreatType.REPEATED_AUTH_FAILURE:
            return await self._detect_repeated_auth_failure(event, context)
        
        elif rule.threat_type == ThreatType.UNAUTHORIZED_ACCESS:
            return await self._detect_unauthorized_access(event, context)
        
        elif rule.threat_type == ThreatType.SUSPICIOUS_TOKEN_USAGE:
            return await self._detect_suspicious_token_usage(event, context)
        
        elif rule.threat_type == ThreatType.CROSS_REPO_TOKEN_REUSE:
            return await self._detect_cross_repo_token_reuse(event, context)
        
        elif rule.threat_type == ThreatType.TIME_ANOMALY:
            return await self._detect_time_anomaly(event, context)
        
        elif rule.threat_type == ThreatType.SECRET_EXPOSURE:
            return await self._detect_secret_exposure(event, context)
        
        return []
    
    async def _detect_high_volume_download(
        self,
        event: AuditEvent,
        context: Dict[str, Any],
    ) -> List[ThreatDetection]:
        """Detect high-volume downloads from repositories."""
        detections = []
        
        # Only check push events with large diffs
        if event.event_type not in (EventType.PUSH, EventType.FORCE_PUSH):
            return detections
        
        # Extract download size from metadata
        download_mb = event.metadata.get("download_size_mb", 0)
        if download_mb == 0:
            # Estimate from commit count and file sizes
            commit_count = event.metadata.get("commit_count", 1)
            file_count = event.metadata.get("file_count", 1)
            avg_file_size_kb = event.metadata.get("avg_file_size_kb", 100)
            download_mb = (commit_count * file_count * avg_file_size_kb) / 1024
        
        params = self.config.detection.high_volume_download
        threshold = params.get("threshold_mb_per_minute", 100)
        window_minutes = params.get("window_minutes", 5)
        
        # Track download history per actor+repo
        key = f"{event.actor}:{event.repository}"
        now = time.time()
        window_start = now - (window_minutes * 60)
        
        # Add to history
        self._download_history[f"{key}:{now}"].append(download_mb)
        
        # Calculate total in window
        total_mb = sum(
            mb for ts, mb in self._download_history[key]
            if ts > time.time() - (window_minutes * 60)
        )
        
        if total_mb > threshold:
            detection = ThreatDetection(
                id=generate_event_id(),
                event_id=event.id,
                threat_type=ThreatType.HIGH_VOLUME_DOWNLOAD,
                severity=ThreatSeverity.HIGH,
                description=(
                    f"High-volume download detected: {total_mb:.1f} MB in "
                    f"{window_minutes} minutes (threshold: {threshold} MB/min)"
                ),
                evidence={
                    "total_mb": total_mb,
                    "threshold_mb": threshold,
                    "window_minutes": window_minutes,
                    "actor": event.actor,
                    "repository": event.repository,
                },
                confidence=0.9,
            )
            return [detection]
        
        return []
    
    async def _detect_repeated_auth_failure(
        self,
        event: AuditEvent,
        context: Dict[str, Any],
    ) -> List[ThreatDetection]:
        """Detect repeated authentication failures."""
        detections = []
        
        if event.event_type not in (EventType.AUTH_FAILURE, EventType.MFA_FAILURE):
            return detections
        
        params = self.config.detection.repeated_auth_failures
        threshold = params.get("threshold", 5)
        window_minutes = params.get("window_minutes", 15)
        
        # Track failures per actor
        key = f"auth_fail:{event.actor}"
        now = time.time()
        window_start = now - (window_minutes * 60)
        
        self._auth_failure_history[key].append(now)
        
        # Count failures in window
        failures = sum(
            1 for ts in self._auth_failure_history[key]
            if ts > window_start
        )
        
        if failures >= threshold:
            detection = ThreatDetection(
                id=generate_event_id(),
                event_id=event.id,
                threat_type=ThreatType.REPEATED_AUTH_FAILURE,
                severity=ThreatSeverity.HIGH,
                description=(
                    f"Repeated authentication failures: {failures} failures in "
                    f"{window_minutes} minutes for actor {event.actor}"
                ),
                evidence={
                    "failure_count": failures,
                    "threshold": threshold,
                    "window_minutes": window_minutes,
                    "actor": event.actor,
                },
                confidence=0.95,
            )
            return [detection]
        
        return []
    
    async def _detect_unauthorized_access(
        self,
        event: AuditEvent,
        context: Dict[str, Any],
    ) -> List[ThreatDetection]:
        """Detect unauthorized access attempts."""
        detections = []
        
        # Check for access denied events
        if event.status != EventStatus.FAILURE:
            return detections
        
        # Check for access-related events
        access_events = {
            EventType.MEMBER_PERMISSION_CHANGED,
            EventType.DEPLOY_KEY_ADDED,
            EventType.DEPLOY_KEY_REMOVED,
            EventType.AUTH_FAILURE,
            EventType.MFA_FAILURE,
            EventType.UNAUTHORIZED_ACCESS,
        }
        
        if event.event_type not in access_events:
            return detections
        
        params = self.config.detection.unauthorized_access
        threshold = params.get("threshold", 3)
        window_minutes = params.get("window_minutes", 10)
        
        key = f"unauth_access:{event.actor}"
        now = time.time()
        window_start = now - (window_minutes * 60)
        
        self._access_history[key].append(now)
        
        attempts = sum(
            1 for ts in self._access_history[key]
            if ts > window_start
        )
        
        if attempts >= threshold:
            detection = ThreatDetection(
                id=generate_event_id(),
                event_id=event.id,
                threat_type=ThreatType.UNAUTHORIZED_ACCESS,
                severity=ThreatSeverity.HIGH,
                description=(
                    f"Unauthorized access attempts: {attempts} failed attempts in "
                    f"{window_minutes} minutes for actor {event.actor}"
                ),
                evidence={
                    "attempt_count": attempts,
                    "threshold": threshold,
                    "window_minutes": window_minutes,
                    "actor": event.actor,
                    "event_type": event.event_type.value,
                },
                confidence=0.9,
            )
            return [detection]
        
        return []
    
    async def _detect_suspicious_token_usage(
        self,
        event: AuditEvent,
        context: Dict[str, Any],
    ) -> List[ThreatDetection]:
        """Detect suspicious token usage patterns."""
        detections = []
        
        # Track token usage from metadata
        token_id = event.metadata.get("token_id")
        if not token_id:
            return detections
        
        # Track token usage
        token_data = self._token_usage[token_id]
        token_data["times"].append(time.time())
        
        if "repository" in event.metadata:
            token_data["repos"].add(event.metadata["repository"])
        
        if "ip_hash" in event.metadata:
            token_data["locations"].add(event.metadata["ip_hash"])
        
        # Check for cross-repo reuse
        if len(token_data["repos"]) > 3:
            detection = ThreatDetection(
                id=generate_event_id(),
                event_id=event.id,
                threat_type=ThreatType.CROSS_REPO_TOKEN_REUSE,
                severity=ThreatSeverity.HIGH,
                description=(
                    f"Token used across {len(token_data['repos'])} repositories: "
                    f"{', '.join(token_data['repos'])}"
                ),
                evidence={
                    "token_id": token_id,
                    "repo_count": len(token_data["repos"]),
                    "repositories": list(token_data["repos"]),
                },
                confidence=0.85,
            )
            detections.append(detection)
        
        # Check for time anomalies (token used at unusual hours)
        if len(token_data["times"]) > 10:
            hours = [datetime.fromtimestamp(t, timezone.utc).hour for t in token_data["times"]]
            hour_counts = defaultdict(int)
            for h in hours:
                hour_counts[h] += 1
            
            # Flag if activity at unusual hours (2-5 AM)
            unusual_hours = sum(count for h, count in hour_counts.items() if 2 <= h <= 5)
            total = sum(hour_counts.values())
            
            if unusual_hours / total > 0.3:  # More than 30% at unusual hours
                detection = ThreatDetection(
                    id=generate_event_id(),
                    event_id=event.id,
                    threat_type=ThreatType.TIME_ANOMALY,
                    severity=ThreatSeverity.MEDIUM,
                    description=(
                        f"Token used at unusual hours: {unusual_hours}/{total} "
                        f"events between 2-5 AM UTC"
                    ),
                    evidence={
                        "token_id": token_id,
                        "unusual_hour_events": unusual_hours,
                        "total_events": total,
                        "unusual_percentage": unusual_hours / total * 100,
                    },
                    confidence=0.7,
                )
                detections.append(detection)
        
        return detections
    
    async def _detect_cross_repo_token_reuse(
        self,
        event: AuditEvent,
        context: Dict[str, Any],
    ) -> List[ThreatDetection]:
        """Detect token reuse across multiple repositories."""
        # This is handled in _detect_suspicious_token_usage
        return []
    
    async def _detect_time_anomaly(
        self,
        event: AuditEvent,
        context: Dict[str, Any],
    ) -> List[ThreatDetection]:
        """Detect unusual timing patterns."""
        detections = []
        
        # Check if event occurred at unusual time for this actor
        actor_events = context.get("actor_events", [])
        if len(actor_events) < 20:
            return detections
        
        # Analyze historical activity hours
        hours = [
            e.timestamp.hour for e in actor_events
            if e.timestamp.tzinfo is not None
        ]
        
        if len(hours) < 20:
            return []
        
        hour_counts = defaultdict(int)
        for h in hours:
            hour_counts[h] += 1
        
        # Current event hour
        current_hour = event.timestamp.hour
        
        # Check if current hour is unusual
        total = sum(hour_counts.values())
        current_count = hour_counts.get(current_hour, 0)
        
        # If actor has never been active at this hour before
        if current_count == 0 and total > 20:
            detection = ThreatDetection(
                id=generate_event_id(),
                event_id=event.id,
                threat_type=ThreatType.TIME_ANOMALY,
                severity=ThreatSeverity.MEDIUM,
                description=(
                    f"First activity at hour {current_hour}:00 UTC for actor "
                    f"{event.actor} (historical activity in {len(hour_counts)} hours)"
                ),
                evidence={
                    "actor": event.actor,
                    "current_hour": current_hour,
                    "historical_hours": len(hour_counts),
                    "total_events": sum(hour_counts.values()),
                },
                confidence=0.75,
            )
            return [detection]
        
        return []
    
    async def _detect_secret_exposure(
        self,
        event: AuditEvent,
        context: Dict[str, Any],
    ) -> List[ThreatDetection]:
        """Detect secret exposure in commits, files, or metadata."""
        detections = []
        
        # Check event metadata for secrets
        metadata_str = json.dumps(event.metadata, default=str)
        
        for pattern_name, pattern in self._secret_patterns:
            matches = pattern.findall(metadata_str)
            if matches:
                # Redact matches in evidence
                redacted_matches = ["[REDACTED]" for _ in matches]
                
                detection = ThreatDetection(
                    id=generate_event_id(),
                    event_id=event.id,
                    threat_type=ThreatType.SECRET_EXPOSURE,
                    severity=ThreatSeverity.CRITICAL,
                    description=(
                        f"Potential {pattern_name} exposure detected in {event.event_type.value} "
                        f"for repository {event.repository}"
                    ),
                    evidence={
                        "pattern_name": pattern_name,
                        "match_count": len(matches),
                        "matches_redacted": True,
                        "repository": event.repository,
                        "actor": event.actor,
                        "event_type": event.event_type.value,
                    },
                    confidence=0.9,
                )
                detections.append(detection)
        
        # Also check for secret scanning alerts from GitHub
        if event.event_type == EventType.SECRET_SCANNING_ALERT:
            detection = ThreatDetection(
                id=generate_event_id(),
                event_id=event.id,
                threat_type=ThreatType.SECRET_SCANNING_ALERT,
                severity=ThreatSeverity.CRITICAL,
                description=(
                    f"GitHub secret scanning alert for repository {event.repository}"
                ),
                evidence={
                    "repository": event.repository,
                    "actor": event.actor,
                    "alert_details": event.metadata,
                },
                confidence=0.95,
            )
            detections.append(detection)
        
        return detections


# ============================================================================
# Utility Functions
# ============================================================================

def calculate_risk_score(detections: List[ThreatDetection]) -> int:
    """
    Calculate overall risk score from detections.
    
    Returns:
        Score from 0-100
    """
    severity_weights = {
        ThreatSeverity.CRITICAL: 25,
        ThreatSeverity.HIGH: 15,
        ThreatSeverity.MEDIUM: 8,
        ThreatSeverity.LOW: 3,
        ThreatSeverity.INFO: 1,
    }
    
    score = sum(
        severity_weights.get(d.severity, 0) * d.confidence
        for d in detections
    )
    
    return min(int(score * 10), 100)


def classify_threat_severity(detections: List[ThreatDetection]) -> ThreatSeverity:
    """Determine overall threat severity from detections."""
    if not detections:
        return ThreatSeverity.INFO
    
    severity_order = [
        ThreatSeverity.CRITICAL,
        ThreatSeverity.HIGH,
        ThreatSeverity.MEDIUM,
        ThreatSeverity.LOW,
        ThreatSeverity.INFO,
    ]
    
    for severity in severity_order:
        if any(d.severity == severity for d in detections):
            return severity
    
    return ThreatSeverity.INFO