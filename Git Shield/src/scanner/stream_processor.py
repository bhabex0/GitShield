"""
Stream Processing Layer - Real-time Egress Monitoring, UEBA
Lightweight stream processor with windowing, aggregation, and alerting
"""

import os
import json
import logging
import threading
import time
import hashlib
import queue
import numpy as np
from pathlib import Path
from typing import Dict, List, Optional, Any, Callable, Set
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from collections import defaultdict, deque
from enum import Enum
from abc import ABC, abstractmethod
import statistics

logger = logging.getLogger(__name__)


class EventType(Enum):
    # Data Access
    FILE_READ = "file_read"
    FILE_WRITE = "file_write"
    FILE_DELETE = "file_delete"
    DB_QUERY = "db_query"
    DB_EXPORT = "db_export"
    API_CALL = "api_call"
    
    # Network
    NETWORK_CONNECTION = "network_connection"
    DNS_QUERY = "dns_query"
    HTTP_REQUEST = "http_request"
    DATA_UPLOAD = "data_upload"
    DATA_DOWNLOAD = "data_download"
    
    # Auth
    LOGIN = "login"
    LOGOUT = "logout"
    MFA_CHALLENGE = "mfa_challenge"
    PERMISSION_CHANGE = "permission_change"
    
    # Code
    GIT_PUSH = "git_push"
    GIT_CLONE = "git_clone"
    PR_CREATE = "pr_create"
    PR_MERGE = "pr_merge"
    DEPLOY = "deploy"
    
    # Security
    ALERT_TRIGGERED = "alert_triggered"
    POLICY_VIOLATION = "policy_violation"
    ANOMALY_DETECTED = "anomaly_detected"


@dataclass
class StreamEvent:
    event_id: str
    event_type: EventType
    timestamp: str
    source: str  # user, service, IP, host
    target: str  # resource, system, destination
    action: str
    metadata: Dict[str, Any] = field(default_factory=dict)
    severity: str = "info"  # info, low, medium, high, critical
    tenant_id: str = "default"
    
    def to_dict(self) -> Dict:
        return {
            'event_id': self.event_id,
            'event_type': self.event_type.value,
            'timestamp': self.timestamp,
            'source': self.source,
            'target': self.target,
            'action': self.action,
            'metadata': self.metadata,
            'severity': self.severity,
            'tenant_id': self.tenant_id
        }


@dataclass
class Alert:
    alert_id: str
    rule_id: str
    rule_name: str
    severity: str
    message: str
    source_events: List[str]
    metadata: Dict[str, Any] = field(default_factory=dict)
    triggered_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    status: str = "open"  # open, acknowledged, resolved, dismissed


class WindowType(Enum):
    TUMBLING = "tumbling"       # Fixed non-overlapping windows
    SLIDING = "sliding"         # Fixed-size overlapping windows
    SESSION = "session"         # Activity-based windows
    COUNT = "count"             # Count-based windows


@dataclass
class WindowConfig:
    window_type: WindowType
    size: int  # seconds for time windows, count for count windows
    slide: int = 0  # slide interval for sliding windows (seconds)
    session_gap: int = 300  # session gap in seconds
    name: str = ""


class AggregationFunction(Enum):
    COUNT = "count"
    SUM = "sum"
    AVG = "avg"
    MIN = "min"
    MAX = "max"
    DISTINCT_COUNT = "distinct_count"
    PERCENTILE = "percentile"
    STDDEV = "stddev"
    RATE = "rate"  # per second


class StreamProcessor:
    """
    Lightweight stream processor with windowing, aggregation, and pattern detection.
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.event_queue: queue.Queue = queue.Queue(maxsize=100000)
        self.windows: Dict[str, 'Window'] = {}
        self.rules: Dict[str, 'DetectionRule'] = {}
        self.aggregations: Dict[str, 'Aggregation'] = {}
        self.alerts: List[Alert] = []
        self.alert_callbacks: List[Callable[[Alert], None]] = []
        
        self._running = False
        self._worker_thread = None
        self._cleanup_thread = None
        self._event_buffer: List[StreamEvent] = []
        self._buffer_lock = threading.RLock()
        
        # UEBA baselines
        self.user_baselines: Dict[str, 'UserBaseline'] = {}
        self.baseline_lock = threading.RLock()
        
        # Register default windows
        self._register_default_windows()
    
    def _register_default_windows(self):
        """Register standard time windows."""
        self.register_window(WindowConfig(
            window_type=WindowType.TUMBLING,
            size=60,  # 1 minute
            name="1min"
        ))
        self.register_window(WindowConfig(
            window_type=WindowType.TUMBLING,
            size=300,  # 5 minutes
            name="5min"
        ))
        self.register_window(WindowConfig(
            window_type=WindowType.TUMBLING,
            size=3600,  # 1 hour
            name="1hour"
        ))
        self.register_window(WindowConfig(
            window_type=WindowType.SLIDING,
            size=300,  # 5 minutes
            slide=60,  # slide every minute
            name="5min_sliding"
        ))
        self.register_window(WindowConfig(
            window_type=WindowType.COUNT,
            size=1000,  # 1000 events
            name="1k_events"
        ))
    
    def register_window(self, config: WindowConfig, name: str = None):
        """Register a time window."""
        window_name = name or config.name or f"{config.window_type.value}_{config.size}"
        self.windows[window_name] = Window(config)
    
    def register_aggregation(self, name: str, window: str, group_by: List[str],
                             field: str, func: AggregationFunction, 
                             percentiles: List[float] = None):
        """Register a continuous aggregation."""
        self.aggregations[name] = Aggregation(
            name=name,
            window_name=window,
            group_by=group_by,
            field=field,
            function=func,
            percentiles=percentiles or [50, 90, 95, 99]
        )
    
    def add_rule(self, rule: 'DetectionRule'):
        """Add a detection rule."""
        self.rules[rule.rule_id] = rule
    
    def register_alert_callback(self, callback: Callable[[Alert], None]):
        """Register callback for alert notifications."""
        self.alert_callbacks.append(callback)
    
    def start(self):
        """Start the stream processor."""
        if self._running:
            return
        
        self._running = True
        self._worker_thread = threading.Thread(target=self._process_loop, daemon=True)
        self._worker_thread.start()
        
        self._cleanup_thread = threading.Thread(target=self._cleanup_loop, daemon=True)
        self._cleanup_thread.start()
        
        logger.info("Stream processor started")
    
    def stop(self):
        """Stop the stream processor."""
        self._running = False
        if self._worker_thread:
            self._worker_thread.join(timeout=10)
        if self._cleanup_thread:
            self._cleanup_thread.join(timeout=5)
        logger.info("Stream processor stopped")
    
    def ingest(self, event: StreamEvent):
        """Ingest an event into the stream."""
        try:
            self.event_queue.put_nowait(event)
        except queue.Full:
            logger.warning("Event queue full, dropping event")
    
    def ingest_batch(self, events: List[StreamEvent]):
        """Ingest multiple events."""
        for event in events:
            self.ingest(event)

    def process_events(self, events: List[StreamEvent]) -> None:
        """Synchronously process a batch of events.

        Useful for API calls and tests that need deterministic results without
        starting the background worker threads.
        """
        if events:
            with self._buffer_lock:
                self._process_batch(events)
    
    def _process_loop(self):
        """Main processing loop."""
        while self._running:
            try:
                # Batch process events
                batch = []
                try:
                    while len(batch) < 100:
                        event = self.event_queue.get_nowait()
                        batch.append(event)
                except queue.Empty:
                    pass
                
                if batch:
                    self._process_batch(batch)
                
                time.sleep(0.01)  # Small sleep to prevent CPU spinning
                
            except Exception as e:
                logger.error(f"Stream processing error: {e}")
                time.sleep(1)
    
    def _process_batch(self, events: List[StreamEvent]):
        """Process a batch of events."""
        timestamp = datetime.now(timezone.utc)
        
        # Feed events to windows
        for window in self.windows.values():
            window.add_events(events)
        
        # Update aggregations
        for agg in self.aggregations.values():
            agg.update(events)
        
        # Update UEBA baselines
        self._update_baselines(events)
        
        # Run detection rules
        for rule in self.rules.values():
            if rule.enabled:
                alerts = rule.evaluate(events, self)
                for alert in alerts:
                    self._trigger_alert(alert)
        
        # Check aggregation-based rules
        for agg in self.aggregations.values():
            self._check_aggregation_thresholds(agg)
    
    def _update_baselines(self, events: List[StreamEvent]):
        """Update UEBA baselines from events."""
        with self.baseline_lock:
            for event in events:
                source = event.source
                if source not in self.user_baselines:
                    self.user_baselines[source] = UserBaseline(user_id=source)
                
                self.user_baselines[source].update(event)
    
    def _check_aggregation_thresholds(self, agg: 'Aggregation'):
        """Check if aggregation values exceed thresholds."""
        results = agg.get_results()
        for group_key, value in results.items():
            # Check configured thresholds
            for threshold in agg.thresholds:
                if self._evaluate_threshold(value, threshold):
                    alert = Alert(
                        alert_id=f"agg_{agg.name}_{group_key}_{int(time.time())}",
                        rule_id=f"agg_threshold_{agg.name}",
                        rule_name=f"Aggregation Threshold: {agg.name}",
                        severity=threshold.get('severity', 'medium'),
                        message=f"{agg.name} for {group_key} = {value:.2f} {threshold['operator']} {threshold['value']}",
                        source_events=[],
                        metadata={
                            'aggregation': agg.name,
                            'group': group_key,
                            'value': value,
                            'threshold': threshold['value'],
                            'operator': threshold['operator']
                        }
                    )
                    self._trigger_alert(alert)
    
    def _evaluate_threshold(self, value: float, threshold: Dict) -> bool:
        """Evaluate threshold condition."""
        op = threshold.get('operator', '>')
        threshold_value = threshold['value']
        
        if op == '>':
            return value > threshold_value
        elif op == '>=':
            return value >= threshold_value
        elif op == '<':
            return value < threshold_value
        elif op == '<=':
            return value <= threshold_value
        elif op == '==':
            return value == threshold_value
        elif op == '!=':
            return value != threshold_value
        return False
    
    def _trigger_alert(self, alert: Alert):
        """Trigger alert and notify callbacks."""
        self.alerts.append(alert)
        logger.warning(f"ALERT: {alert.rule_name} - {alert.message}")
        
        for callback in self.alert_callbacks:
            try:
                callback(alert)
            except Exception as e:
                logger.error(f"Alert callback failed: {e}")
    
    def _cleanup_loop(self):
        """Periodic cleanup of old data."""
        while self._running:
            time.sleep(300)  # Every 5 minutes
            
            # Clean old alerts (keep last 10000)
            if len(self.alerts) > 10000:
                self.alerts = self.alerts[-10000:]
            
            # Clean old baselines (inactive for 24h)
            with self.baseline_lock:
                cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
                inactive = [
                    uid for uid, baseline in self.user_baselines.items()
                    if baseline.last_activity < cutoff
                ]
                for uid in inactive:
                    del self.user_baselines[uid]
    
    # Query methods
    def get_alerts(self, status: str = None, severity: str = None, 
                   limit: int = 100) -> List[Alert]:
        """Get alerts with filters."""
        alerts = self.alerts
        
        if status:
            alerts = [a for a in alerts if a.status == status]
        if severity:
            alerts = [a for a in alerts if a.severity == severity]
        
        return sorted(alerts, key=lambda a: a.triggered_at, reverse=True)[:limit]
    
    def get_window_data(self, window_name: str, group_by: str = None) -> Dict:
        """Get windowed aggregation data."""
        if window_name in self.windows:
            return self.windows[window_name].get_aggregations(group_by)
        return {}
    
    def get_aggregation(self, name: str) -> Dict:
        """Get aggregation results."""
        if name in self.aggregations:
            return self.aggregations[name].get_results()
        return {}
    
    def get_user_baseline(self, user_id: str) -> Optional['UserBaseline']:
        """Get user baseline."""
        with self.baseline_lock:
            return self.user_baselines.get(user_id)
    
    def get_anomalous_users(self, threshold: float = 3.0) -> List[Dict]:
        """Get users with anomalous behavior."""
        anomalies = []
        with self.baseline_lock:
            for uid, baseline in self.user_baselines.items():
                anomaly_score = baseline.get_anomaly_score()
                if anomaly_score > threshold:
                    anomalies.append({
                        'user_id': uid,
                        'anomaly_score': anomaly_score,
                        'details': baseline.get_anomaly_details()
                    })
        return sorted(anomalies, key=lambda x: x['anomaly_score'], reverse=True)


class Window:
    """Time/count window for event aggregation."""
    
    def __init__(self, config: WindowConfig):
        self.config = config
        self.events: deque = deque()
        self.aggregations: Dict[str, Any] = defaultdict(lambda: defaultdict(list))
        self.start_time = datetime.now(timezone.utc)
        self.last_slide = datetime.now(timezone.utc)
        self._lock = threading.RLock()
    
    def add_events(self, events: List[StreamEvent]):
        """Add events to window."""
        with self._lock:
            now = datetime.now(timezone.utc)
            
            for event in events:
                self.events.append((event, now))
                
                # Aggregate by various dimensions
                self._aggregate(event)
            
            # Handle sliding window
            if self.config.window_type == WindowType.SLIDING:
                self._slide_window(now)
            elif self.config.window_type == WindowType.TUMBLING:
                self._check_tumbling_boundary(now)
            elif self.config.window_type == WindowType.COUNT:
                self._check_count_boundary()
    
    def _aggregate(self, event: StreamEvent):
        """Aggregate event into window statistics."""
        for key, value in (
            ('count_by_type', event.event_type.value),
            ('count_by_source', event.source),
            ('count_by_target', event.target),
            ('count_by_severity', event.severity),
        ):
            bucket = self.aggregations.get(key)
            if not isinstance(bucket, dict):
                bucket = defaultdict(int)
                self.aggregations[key] = bucket
            bucket[value] += 1

        # Track unique sources/targets
        sources = self.aggregations.get('unique_sources')
        if not isinstance(sources, set):
            sources = set()
            self.aggregations['unique_sources'] = sources
        sources.add(event.source)
        targets = self.aggregations.get('unique_targets')
        if not isinstance(targets, set):
            targets = set()
            self.aggregations['unique_targets'] = targets
        targets.add(event.target)

        # Data volume (if available)
        if 'bytes' in event.metadata:
            self.aggregations['total_bytes'] = self.aggregations.get('total_bytes', 0) + event.metadata.get('bytes', 0)
    
    def _slide_window(self, now: datetime):
        """Slide the window forward."""
        cutoff = now - timedelta(seconds=self.config.size)
        if self.config.slide > 0:
            slide_cutoff = self.last_slide + timedelta(seconds=self.config.slide)
            if now >= slide_cutoff:
                # Remove old events
                while self.events and self.events[0][1] < cutoff:
                    self.events.popleft()
                self.last_slide = now
    
    def _check_tumbling_boundary(self, now: datetime):
        """Check if tumbling window should reset."""
        elapsed = (now - self.start_time).total_seconds()
        if elapsed >= self.config.size:
            # Reset window
            self.events.clear()
            self.aggregations = {}
            self.start_time = now
    
    def _check_count_boundary(self):
        """Check if count window is full."""
        if len(self.events) >= self.config.size:
            # Remove oldest
            self.events.popleft()
    
    def get_aggregations(self, group_by: str = None) -> Dict:
        """Get window aggregations."""
        with self._lock:
            if group_by:
                value = self.aggregations.get(group_by, {})
                return dict(value) if isinstance(value, dict) else value
            result = {}
            for k, v in self.aggregations.items():
                if isinstance(v, defaultdict):
                    result[k] = dict(v)
                elif isinstance(v, set):
                    result[k] = sorted(v)
                else:
                    result[k] = v
            return result


class Aggregation:
    """Continuous aggregation over a window."""
    
    def __init__(self, name: str, window_name: str, group_by: List[str],
                 field: str, function: AggregationFunction, percentiles: List[float]):
        self.name = name
        self.window_name = window_name
        self.group_by = group_by
        self.field = field
        self.function = function
        self.percentiles = percentiles
        self.thresholds: List[Dict] = []
        self.data: Dict[str, List[float]] = defaultdict(list)
        self._lock = threading.RLock()
    
    def add_threshold(self, operator: str, value: float, severity: str = 'medium'):
        """Add threshold for alerting."""
        self.thresholds.append({
            'operator': operator,
            'value': value,
            'severity': severity
        })
    
    def update(self, events: List[StreamEvent]):
        """Update aggregation with new events."""
        with self._lock:
            for event in events:
                # Build group key
                group_key = self._get_group_key(event)
                value = self._extract_field(event)
                
                if value is not None:
                    self.data[group_key].append(value)
    
    def _get_group_key(self, event: StreamEvent) -> str:
        """Build group key from event."""
        parts = []
        for field in self.group_by:
            if field == 'source':
                parts.append(event.source)
            elif field == 'target':
                parts.append(event.target)
            elif field == 'event_type':
                parts.append(event.event_type.value)
            elif field == 'severity':
                parts.append(event.severity)
            elif field in event.metadata:
                parts.append(str(event.metadata[field]))
            else:
                parts.append('unknown')
        return '|'.join(parts)
    
    def _extract_field(self, event: StreamEvent) -> Optional[float]:
        """Extract numeric field from event."""
        if self.field == 'bytes':
            return float(event.metadata.get('bytes', 0))
        elif self.field == 'duration':
            return float(event.metadata.get('duration', 0))
        elif self.field == 'count':
            return 1.0
        elif self.field in event.metadata:
            try:
                return float(event.metadata[self.field])
            except (ValueError, TypeError):
                pass
        return None
    
    def get_results(self) -> Dict[str, float]:
        """Compute aggregation results."""
        with self._lock:
            results = {}
            for group, values in self.data.items():
                if not values:
                    continue
                
                if self.function == AggregationFunction.COUNT:
                    results[group] = len(values)
                elif self.function == AggregationFunction.SUM:
                    results[group] = sum(values)
                elif self.function == AggregationFunction.AVG:
                    results[group] = statistics.mean(values)
                elif self.function == AggregationFunction.MIN:
                    results[group] = min(values)
                elif self.function == AggregationFunction.MAX:
                    results[group] = max(values)
                elif self.function == AggregationFunction.DISTINCT_COUNT:
                    results[group] = len(set(values))
                elif self.function == AggregationFunction.STDDEV:
                    results[group] = statistics.stdev(values) if len(values) > 1 else 0
                elif self.function == AggregationFunction.RATE:
                    # Events per second (would need time window context)
                    results[group] = len(values) / 60.0  # Approximate per minute
                elif self.function == AggregationFunction.PERCENTILE:
                    results[group] = {}
                    for p in self.percentiles:
                        results[group][f'p{p}'] = np.percentile(values, p)
            
            return results


class UserBaseline:
    """UEBA user behavioral baseline."""
    
    def __init__(self, user_id: str):
        self.user_id = user_id
        self.created_at = datetime.now(timezone.utc)
        self.last_activity = datetime.now(timezone.utc)
        
        # Behavioral patterns
        self.typical_hours: Set[int] = set()
        self.typical_days: Set[int] = set()
        self.typical_sources: Dict[str, int] = defaultdict(int)  # IP, device
        self.typical_targets: Dict[str, int] = defaultdict(int)
        self.typical_actions: Dict[str, int] = defaultdict(int)
        self.typical_data_volume: List[float] = []
        self.session_durations: List[float] = []
        
        # Statistics
        self.total_events = 0
        self.alert_count = 0
        
        # For anomaly detection
        self._feature_vectors: List[List[float]] = []
        self._mean_vector: Optional[List[float]] = None
        self._cov_matrix: Optional[np.ndarray] = None
    
    def update(self, event: StreamEvent):
        """Update baseline with new event."""
        self.last_activity = datetime.now(timezone.utc)
        self.total_events += 1
        
        dt = datetime.fromisoformat(event.timestamp.replace('Z', '+00:00'))
        self.typical_hours.add(dt.hour)
        self.typical_days.add(dt.weekday())
        
        self.typical_sources[event.source] += 1
        self.typical_targets[event.target] += 1
        self.typical_actions[event.action] += 1
        
        if 'bytes' in event.metadata:
            self.typical_data_volume.append(event.metadata['bytes'])
        
        # Keep only recent data (last 10000 events)
        if len(self.typical_data_volume) > 10000:
            self.typical_data_volume = self.typical_data_volume[-10000:]
        
        # Recompute model periodically
        if self.total_events % 100 == 0:
            self._recompute_model()
    
    def _recompute_model(self):
        """Recompute statistical model for anomaly detection."""
        try:
            # Build feature vector: [hour_entropy, source_entropy, action_entropy, 
            #                        avg_bytes, event_rate, unique_sources, unique_targets]
            features = self._build_feature_vector()
            self._feature_vectors.append(features)
            
            # Keep last 1000 feature vectors
            if len(self._feature_vectors) > 1000:
                self._feature_vectors = self._feature_vectors[-1000:]
            
            # Compute mean and covariance
            if len(self._feature_vectors) >= 10:
                arr = np.array(self._feature_vectors)
                self._mean_vector = np.mean(arr, axis=0).tolist()
                self._cov_matrix = np.cov(arr.T)
        except Exception as e:
            logger.warning(f"Baseline model update failed: {e}")
    
    def _build_feature_vector(self) -> List[float]:
        """Build feature vector for current state."""
        # Hour distribution entropy
        hour_counts = np.array(list(self.typical_hours))
        hour_entropy = self._entropy(hour_counts) if len(hour_counts) > 0 else 0
        
        # Source entropy
        source_total = sum(self.typical_sources.values())
        source_entropy = self._entropy(list(self.typical_sources.values())) if source_total > 0 else 0
        
        # Action entropy
        action_total = sum(self.typical_actions.values())
        action_entropy = self._entropy(list(self.typical_actions.values())) if action_total > 0 else 0
        
        # Average data volume
        avg_bytes = np.mean(self.typical_data_volume) if self.typical_data_volume else 0
        
        # Event rate (events per hour)
        hours_active = max(1, len(self.typical_hours))
        event_rate = self.total_events / hours_active
        
        return [
            hour_entropy, source_entropy, action_entropy,
            avg_bytes, event_rate,
            len(self.typical_sources), len(self.typical_targets)
        ]
    
    def _entropy(self, counts: List[float]) -> float:
        """Calculate Shannon entropy."""
        if not counts or sum(counts) == 0:
            return 0
        probs = np.array(counts) / sum(counts)
        probs = probs[probs > 0]
        return -np.sum(probs * np.log2(probs))
    
    def get_anomaly_score(self) -> float:
        """Calculate anomaly score using Mahalanobis distance."""
        if self._mean_vector is None or self._cov_matrix is None:
            return 0.0
        
        try:
            current = self._build_feature_vector()
            diff = np.array(current) - np.array(self._mean_vector)
            
            # Regularize covariance matrix
            reg_cov = self._cov_matrix + np.eye(len(self._cov_matrix)) * 1e-6
            
            # Mahalanobis distance
            inv_cov = np.linalg.inv(reg_cov)
            distance = np.sqrt(diff @ inv_cov @ diff.T)
            
            return float(distance)
        except Exception:
            return 0.0
    
    def get_anomaly_details(self) -> Dict:
        """Get details about anomalous behavior."""
        score = self.get_anomaly_score()
        details = {'anomaly_score': score}
        
        if score > 3:
            # Check which features are anomalous
            current = self._build_feature_vector()
            if self._mean_vector:
                feature_names = ['hour_entropy', 'source_entropy', 'action_entropy', 
                               'avg_bytes', 'event_rate', 'unique_sources', 'unique_targets']
                for i, (name, curr, mean) in enumerate(zip(feature_names, current, self._mean_vector)):
                    if abs(curr - mean) > 2 * np.sqrt(self._cov_matrix[i, i] + 1e-6):
                        details[f'anomalous_{name}'] = {'current': curr, 'expected': mean}
        
        return details
    
    def is_anomalous_event(self, event: StreamEvent) -> bool:
        """Check if a specific event is anomalous."""
        # Check hour
        dt = datetime.fromisoformat(event.timestamp.replace('Z', '+00:00'))
        if dt.hour not in self.typical_hours and len(self.typical_hours) > 3:
            return True
        
        # Check source
        if event.source not in self.typical_sources and len(self.typical_sources) > 3:
            return True
        
        # Check action
        if event.action not in self.typical_actions and len(self.typical_actions) > 5:
            return True
        
        # Check data volume
        if 'bytes' in event.metadata:
            if self.typical_data_volume:
                mean_bytes = np.mean(self.typical_data_volume)
                std_bytes = np.std(self.typical_data_volume) + 1e-6
                if event.metadata['bytes'] > mean_bytes + 3 * std_bytes:
                    return True
        
        return False


class DetectionRule:
    """Pattern detection rule for stream events."""
    
    def __init__(self, rule_id: str, name: str, description: str = "",
                 severity: str = 'medium', enabled: bool = True):
        self.rule_id = rule_id
        self.name = name
        self.description = description
        self.severity = severity
        self.enabled = enabled
        self.conditions: List[Callable[[StreamEvent], bool]] = []
        self.sequence_patterns: List[List[EventType]] = []
        self.time_window = 300  # seconds
        self.min_occurrences = 1
        self.group_by: List[str] = []
        self.suppression_window = 3600  # Don't re-alert for 1 hour
        self.last_triggered: Dict[str, datetime] = {}
    
    def add_condition(self, condition: Callable[[StreamEvent], bool]):
        """Add event condition."""
        self.conditions.append(condition)
    
    def add_sequence(self, pattern: List[EventType], window: int = 300):
        """Add sequence pattern to detect."""
        self.sequence_patterns.append(pattern)
        self.time_window = window
    
    def set_group_by(self, fields: List[str]):
        """Set grouping fields for detection."""
        self.group_by = fields
    
    def evaluate(self, events: List[StreamEvent], processor: StreamProcessor) -> List[Alert]:
        """Evaluate rule against events."""
        alerts = []
        
        # Group events if needed
        grouped = self._group_events(events)
        
        for group_key, group_events in grouped.items():
            # Check suppression
            if self._is_suppressed(group_key):
                continue
            
            # Check conditions
            matching = [e for e in group_events if all(c(e) for c in self.conditions)]
            
            if len(matching) >= self.min_occurrences:
                alert = Alert(
                    alert_id=f"{self.rule_id}_{group_key}_{int(time.time())}",
                    rule_id=self.rule_id,
                    rule_name=self.name,
                    severity=self.severity,
                    message=f"{self.name}: {len(matching)} matching events for {group_key}",
                    source_events=[e.event_id for e in matching],
                    metadata={
                        'group': group_key,
                        'match_count': len(matching),
                        'description': self.description
                    }
                )
                alerts.append(alert)
                self.last_triggered[group_key] = datetime.now(timezone.utc)
            
            # Check sequences
            for pattern in self.sequence_patterns:
                if self._detect_sequence(group_events, pattern):
                    alert = Alert(
                        alert_id=f"{self.rule_id}_seq_{group_key}_{int(time.time())}",
                        rule_id=self.rule_id,
                        rule_name=f"{self.name} (Sequence)",
                        severity=self.severity,
                        message=f"Sequence detected: {' -> '.join([p.value for p in pattern])}",
                        source_events=[],
                        metadata={
                            'group': group_key,
                            'pattern': [p.value for p in pattern]
                        }
                    )
                    alerts.append(alert)
                    self.last_triggered[group_key] = datetime.now(timezone.utc)
        
        return alerts
    
    def _group_events(self, events: List[StreamEvent]) -> Dict[str, List[StreamEvent]]:
        """Group events by group_by fields."""
        if not self.group_by:
            return {'default': events}
        
        grouped = defaultdict(list)
        for event in events:
            key_parts = []
            for field in self.group_by:
                if field == 'source':
                    key_parts.append(event.source)
                elif field == 'target':
                    key_parts.append(event.target)
                elif field == 'event_type':
                    key_parts.append(event.event_type.value)
                elif field in event.metadata:
                    key_parts.append(str(event.metadata[field]))
                else:
                    key_parts.append('unknown')
            group_key = '|'.join(key_parts)
            grouped[group_key].append(event)
        
        return grouped
    
    def _detect_sequence(self, events: List[StreamEvent], pattern: List[EventType]) -> bool:
        """Detect event sequence pattern."""
        if len(events) < len(pattern):
            return False
        
        # Sort by timestamp
        sorted_events = sorted(events, key=lambda e: e.timestamp)
        
        # Sliding window match
        for i in range(len(sorted_events) - len(pattern) + 1):
            window = sorted_events[i:i+len(pattern)]
            if all(w.event_type == p for w, p in zip(window, pattern)):
                # Check time window
                first = datetime.fromisoformat(window[0].timestamp.replace('Z', '+00:00'))
                last = datetime.fromisoformat(window[-1].timestamp.replace('Z', '+00:00'))
                if (last - first).total_seconds() <= self.time_window:
                    return True
        return False
    
    def _is_suppressed(self, group_key: str) -> bool:
        """Check if alert is suppressed."""
        if group_key in self.last_triggered:
            elapsed = (datetime.now(timezone.utc) - self.last_triggered[group_key]).total_seconds()
            if elapsed < self.suppression_window:
                return True
        return False


def create_stream_processor(config: Dict = None) -> StreamProcessor:
    return StreamProcessor(config)