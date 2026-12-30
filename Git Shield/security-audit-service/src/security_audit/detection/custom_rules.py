"""
Custom Rules Engine for GitShield Detection Engine.
Allows users to define custom detection rules with custom patterns and logic.
"""

import re
import json
import logging
import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Any, Optional, Callable, Any
from datetime import datetime
from enum import Enum
from pathlib import Path

logger = logging.getLogger(__name__)


class RuleAction(str, Enum):
    """Action to take when rule matches."""
    ALERT = "alert"
    BLOCK = "block"
    LOG = "log"
    QUARANTINE = "quarantine"
    CUSTOM = "custom"


class RuleSeverity(str, Enum):
    """Severity levels for custom rules."""
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RuleStatus(str, Enum):
    """Rule status."""
    ENABLED = "enabled"
    DISABLED = "disabled"
    DRAFT = "draft"
    ARCHIVED = "archived"


class TriggerType(str, Enum):
    """Trigger types for custom rules."""
    PATTERN_MATCH = "pattern_match"
    THRESHOLD = "threshold"
    ANOMALY = "anomaly"
    CUSTOM = "custom"


@dataclass
class CustomRule:
    """Custom detection rule definition."""
    id: str
    name: str
    description: str
    status: RuleStatus = RuleStatus.DRAFT
    severity: RuleSeverity = RuleSeverity.MEDIUM
    severity_score: int = 50  # 1-100 scale
    trigger_type: TriggerType = TriggerType.PATTERN_MATCH
    pattern: str = ""
    pattern_flags: int = re.IGNORECASE | re.MULTILINE
    threshold_config: Dict[str, Any] = None
    conditions: List[Dict[str, Any]] = None
    actions: List[Dict[str, Any]] = None
    tags: List[str] = None
    created_by: str = ""
    created_at: datetime = None
    updated_at: datetime = None
    metadata: Dict[str, Any] = None
    is_enabled: bool = True
    version: int = 1
    compiled_pattern: Any = None
    
    def __post_init__(self):
        if self.threshold_config is None:
            self.threshold_config = {}
        if self.conditions is None:
            self.conditions = []
        if self.actions is None:
            self.actions = []
        if self.tags is None:
            self.tags = []
        if self.metadata is None:
            self.metadata = {}
        if self.compiled_pattern and self.pattern:
            try:
                self.compiled_pattern = re.compile(self.pattern, self.pattern_flags)
            except re.error as e:
                logger.warning(f"Failed to compile pattern for rule {self.id}: {e}")
                self.compiled_pattern = None

    def compile_pattern(self):
        """Compile the regex pattern."""
        try:
            self.compiled_pattern = re.compile(self.pattern, self.pattern_flags)
            return True
        except re.error as e:
            logger.error(f"Failed to compile pattern for rule {self.id}: {e}")
            self.compiled_pattern = None
            return False

    def matches(self, content: str) -> bool:
        """Check if content matches the rule pattern."""
        if not self.compiled_pattern:
            if not self.compile_pattern():
                return False
        return bool(self.compiled_pattern.search(content))

    def evaluate_conditions(self, context: Dict[str, Any]) -> bool:
        """Evaluate additional conditions."""
        if not self.conditions:
            return True
        
        for condition in self.conditions:
            field = condition.get("field")
            operator = condition.get("operator")
            value = condition.get("value")
            
            if field not in context:
                return False
            
            field_value = context[field]
            
            if operator == "equals" and field_value != value:
                return False
            elif operator == "not_equals" and field_value == value:
                return False
            elif operator == "contains" and value not in str(field_value):
                return False
            elif operator == "not_contains" and value in str(field_value):
                return False
            elif operator == "gt" and not (field_value > value):
                return False
            elif operator == "lt" and not (field_value < value):
                return False
            elif operator == "gte" and not (field_value >= value):
                return False
            elif operator == "lte" and not (field_value <= value):
                return False
            elif operator == "regex" and not re.search(value, str(field_value)):
                return False
            elif operator == "in" and field_value not in value:
                return False
            elif operator == "not_in" and field_value in value:
                return False
        
        return True

    def execute_actions(self, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Execute rule actions."""
        results = []
        if not self.actions:
            return results
        
        for action in self.actions:
            action_type = action.get("type")
            params = action.get("params", {})
            
            if action_type == "alert":
                results.append({
                    "type": "alert",
                    "message": params.get("message", f"Rule {self.id} triggered"),
                    "severity": self.severity.value,
                    "rule_id": self.id
                })
            elif action_type == "webhook":
                results.append({
                    "type": "webhook",
                    "url": params.get("url"),
                    "payload": params.get("payload", {})
                })
            elif action_type == "script":
                results.append({
                    "type": "script",
                    "script": params.get("script"),
                    "params": params.get("params", {})
                })
            elif action_type == "tag":
                results.append({
                    "type": "tag",
                    "tags": params.get("tags", [])
                })
            elif action_type == "block":
                results.append({
                    "type": "block",
                    "target": params.get("target", "event")
                })
            elif action_type == "custom":
                results.append({
                    "type": "custom",
                    "handler": params.get("handler"),
                    "params": params.get("params", {})
                })
        
        return results


class CustomRuleEngine:
    """Manages custom detection rules."""
    
    def __init__(self, storage_path: Optional[str] = None):
        self.rules: Dict[str, CustomRule] = {}
        self.storage_path = storage_path or "./data/custom_rules.json"
        self.custom_actions: Dict[str, Callable] = {}
        self._load_rules()
    
    def _load_rules(self):
        """Load rules from storage."""
        try:
            path = Path(self.storage_path)
            if path.exists():
                with open(path, 'r') as f:
                    data = json.load(f)
                for rule_data in data.get("rules", []):
                    if not isinstance(rule_data, dict):
                        continue
                    try:
                        rule = self._rule_from_dict(rule_data)
                        self.rules[rule.id] = rule
                    except Exception as exc:  # honest per-rule skip
                        logger.error(
                            f"Skipping unreadable custom rule "
                            f"{rule_data.get('id', '?')}: {exc}")
                logger.info(f"Loaded {len(self.rules)} custom rules")
        except Exception as e:
            logger.error(f"Failed to load custom rules: {e}")
    
    @staticmethod
    def _rule_from_dict(rule_data: Dict[str, Any]) -> "CustomRule":
        """Rebuild a CustomRule from storage, coercing fields that were
        serialized to strings back to runtime types (enums/datetime).

        The old `CustomRule(**rule_data)` kept status/severity/trigger_type
        as plain strings and dates as strings after a restart, so every
        consumer calling .value/.isoformat() crashed. One corrupt rule must
        never lose the whole file - the caller skips it honestly.
        """
        data = dict(rule_data)
        data["id"] = str(data.get("id") or "rule_unknown")
        data["name"] = str(data.get("name") or "Untitled Rule")
        data["description"] = str(data.get("description") or "")
        data["status"] = RuleStatus(data.get("status", "draft"))
        data["severity"] = RuleSeverity(data.get("severity", "medium"))
        data["trigger_type"] = TriggerType(data.get("trigger_type", "pattern_match"))
        for dt_field in ("created_at", "updated_at"):
            raw = data.get(dt_field)
            if isinstance(raw, str):
                try:
                    data[dt_field] = datetime.fromisoformat(raw)
                except ValueError:
                    data[dt_field] = None
        allowed = set(CustomRule.__dataclass_fields__)
        data = {k: v for k, v in data.items() if k in allowed}
        rule = CustomRule(**data)
        if not rule.compile_pattern():
            raise ValueError(f"pattern does not compile: {rule.pattern!r}")
        return rule

    def _save_rules(self):
        """Save rules to storage."""
        try:
            path = Path(self.storage_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            
            data = {
                "rules": [self._rule_to_dict(rule) for rule in self.rules.values()],
                "updated_at": datetime.utcnow().isoformat()
            }
            
            with open(path, 'w') as f:
                json.dump(data, f, indent=2, default=str)
        except Exception as e:
            logger.error(f"Failed to save custom rules: {e}")
    
    def _rule_to_dict(self, rule: CustomRule) -> Dict[str, Any]:
        """Convert rule to dictionary for serialization."""
        return {
            "id": rule.id,
            "name": rule.name,
            "description": rule.description,
            "status": rule.status.value,
            "severity": rule.severity.value,
            "severity_score": rule.severity_score,
            "trigger_type": rule.trigger_type.value,
            "pattern": rule.pattern,
            "pattern_flags": rule.pattern_flags,
            "threshold_config": rule.threshold_config,
            "conditions": rule.conditions,
            "actions": rule.actions,
            "tags": rule.tags,
            "created_by": rule.created_by,
            "created_at": rule.created_at.isoformat() if rule.created_at else None,
            "updated_at": rule.updated_at.isoformat() if rule.updated_at else None,
            "metadata": rule.metadata,
            "is_enabled": rule.is_enabled,
            "version": rule.version,
        }
    
    def create_rule(self, rule_data: Dict[str, Any]) -> CustomRule:
        """Create a new custom rule."""
        rule = CustomRule(
            # 2026-12-30 fix: second-granularity timestamps collided when
            # rules were created in a burst (seeding 18 rules left 1) - the
            # uuid suffix makes ids unique without changing the format.
            id=rule_data.get("id") or f"rule_{int(datetime.utcnow().timestamp())}_{uuid.uuid4().hex[:8]}",
            name=rule_data.get("name", "Untitled Rule"),
            description=rule_data.get("description", ""),
            status=RuleStatus(rule_data.get("status", "draft")),
            severity=RuleSeverity(rule_data.get("severity", "medium")),
            severity_score=rule_data.get("severity_score", 50),
            trigger_type=TriggerType(rule_data.get("trigger_type", "pattern_match")),
            pattern=rule_data.get("pattern", ""),
            pattern_flags=rule_data.get("pattern_flags", re.IGNORECASE | re.MULTILINE),
            threshold_config=rule_data.get("threshold_config", {}),
            conditions=rule_data.get("conditions", []),
            actions=rule_data.get("actions", []),
            tags=rule_data.get("tags", []),
            created_by=rule_data.get("created_by", "system"),
            created_at=datetime.utcnow(),
            updated_at=datetime.utcnow(),
            metadata=rule_data.get("metadata", {}),
            is_enabled=rule_data.get("is_enabled", True),
            version=1,
        )
        
        if not rule.compile_pattern():
            raise ValueError(f"Invalid regex pattern: {rule.pattern}")
        
        self.rules[rule.id] = rule
        self._save_rules()
        return rule
    
    def get_rule(self, rule_id: str) -> Optional[CustomRule]:
        """Get a rule by ID."""
        return self.rules.get(rule_id)
    
    def get_all_rules(self, status: Optional[RuleStatus] = None) -> List[CustomRule]:
        """Get all rules, optionally filtered by status."""
        rules = list(self.rules.values())
        if status:
            rules = [r for r in rules if r.status == status]
        return rules
    
    def update_rule(self, rule_id: str, updates: Dict[str, Any]) -> Optional[CustomRule]:
        """Update an existing rule."""
        rule = self.rules.get(rule_id)
        if not rule:
            return None
        
        # Update fields
        for key, value in updates.items():
            if hasattr(rule, key) and key not in ["id", "created_at", "created_by"]:
                if key == "pattern" and value != rule.pattern:
                    rule.pattern = value
                    if not rule.compile_pattern():
                        raise ValueError(f"Invalid regex pattern: {value}")
                elif key == "status":
                    rule.status = RuleStatus(value)
                elif key == "severity":
                    rule.severity = RuleSeverity(value)
                elif key == "trigger_type":
                    rule.trigger_type = TriggerType(value)
                else:
                    setattr(rule, key, value)
        
        rule.updated_at = datetime.utcnow()
        rule.version += 1
        self._save_rules()
        return rule
    
    def delete_rule(self, rule_id: str) -> bool:
        """Delete a rule."""
        if rule_id in self.rules:
            del self.rules[rule_id]
            self._save_rules()
            return True
        return False
    
    def enable_rule(self, rule_id: str) -> bool:
        """Enable a rule."""
        rule = self.rules.get(rule_id)
        if rule:
            rule.is_enabled = True
            rule.updated_at = datetime.utcnow()
            self._save_rules()
            return True
        return False
    
    def disable_rule(self, rule_id: str) -> bool:
        """Disable a rule."""
        rule = self.rules.get(rule_id)
        if rule:
            rule.is_enabled = False
            rule.updated_at = datetime.utcnow()
            self._save_rules()
            return True
        return False
    
    def evaluate(self, content: str, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Evaluate all enabled rules against content."""
        results = []
        
        for rule in self.rules.values():
            if not rule.is_enabled:
                continue
            
            if not rule.evaluate_conditions(context):
                continue
            
            if rule.trigger_type == TriggerType.PATTERN_MATCH:
                if rule.matches(content):
                    results.append({
                        "rule_id": rule.id,
                        "rule_name": rule.name,
                        "severity": rule.severity.value,
                        "actions": rule.execute_actions(context),
                        "matched_content": content[:200] if len(content) > 200 else content
                    })
            elif rule.trigger_type == TriggerType.THRESHOLD:
                # Threshold-based evaluation would go here
                pass
            elif rule.trigger_type == TriggerType.ANOMALY:
                # Anomaly detection would go here
                pass
        
        return results
    
    def register_custom_action(self, action_name: str, handler: Callable):
        """Register a custom action handler."""
        self.custom_actions[action_name] = handler
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get statistics about rules."""
        rules = list(self.rules.values())
        total = len(rules)
        enabled = sum(1 for r in rules if r.is_enabled)
        by_status = {}
        by_severity = {}
        by_trigger = {}
        
        for rule in rules:
            by_status[rule.status.value] = by_status.get(rule.status.value, 0) + 1
            by_severity[rule.severity.value] = by_severity.get(rule.severity.value, 0) + 1
            by_trigger[rule.trigger_type.value] = by_trigger.get(rule.trigger_type.value, 0) + 1
        
        return {
            "total": total,
            "enabled": enabled,
            "disabled": total - enabled,
            "by_status": by_status,
            "by_severity": by_severity,
            "by_trigger_type": by_trigger,
        }
    
    def export_rules(self, file_path: str) -> bool:
        """Export rules to a file."""
        try:
            data = {
                "rules": [self._rule_to_dict(rule) for rule in self.rules.values()],
                "exported_at": datetime.utcnow().isoformat(),
                "version": 1
            }
            
            with open(file_path, 'w') as f:
                json.dump(data, f, indent=2, default=str)
            return True
        except Exception as e:
            logger.error(f"Failed to export rules: {e}")
            return False
    
    def import_rules(self, file_path: str) -> bool:
        """Import rules from a file."""
        try:
            with open(file_path, 'r') as f:
                data = json.load(f)
            
            for rule_data in data.get("rules", []):
                rule = CustomRule(**rule_data)
                if rule.compile_pattern():
                    self.rules[rule.id] = rule
            
            self._save_rules()
            return True
        except Exception as e:
            logger.error(f"Failed to import rules: {e}")
            return False


# ============================================================
# RULE TEMPLATES
# ============================================================

RULE_TEMPLATES = {
    "secret_detection": {
        "name": "Secret Detection",
        "description": "Detect secrets in code/config files",
        "trigger_type": "pattern_match",
        "severity": "critical",
        "pattern": r"(?i)(?:api[_-]?key|secret|token|password|credential)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{20,})['\"]?",
        "actions": [
            {"type": "alert", "params": {"message": "Potential secret detected: {{matched_content}}"}},
            {"type": "tag", "params": {"tags": ["secret", "credential"]}}
        ],
        "tags": ["secret", "credential", "security"]
    },
    "sql_injection": {
        "name": "SQL Injection Attempt",
        "description": "Detect potential SQL injection attempts",
        "trigger_type": "pattern_match",
        "severity": "high",
        "pattern": r"(?i)(union\s+select|drop\s+table|drop\s+database|insert\s+into|delete\s+from|update\s+set|';\s*--|';\s*;|'\\s*or\\s*'1'\\s*=\\s*'1)",
        "actions": [
            {"type": "alert", "params": {"message": "Potential SQL injection detected"}},
            {"type": "tag", "params": {"tags": ["sql-injection", "attack"]}}
        ],
        "tags": ["sql-injection", "attack", "security"]
    },
    "xss_attempt": {
        "name": "XSS Attempt",
        "description": "Detect potential XSS payloads",
        "trigger_type": "pattern_match",
        "severity": "high",
        "pattern": r"(?i)(<script>|javascript:|onload=|onerror=|onclick=|onmouseover=|alert\(|eval\(|document\.cookie)",
        "actions": [
            {"type": "alert", "params": {"message": "Potential XSS attempt detected"}},
            {"type": "tag", "params": {"tags": ["xss", "attack"]}}
        ],
        "tags": ["xss", "attack", "security"]
    },
    "path_traversal": {
        "name": "Path Traversal Attempt",
        "description": "Detect directory traversal attempts",
        "trigger_type": "pattern_match",
        "severity": "high",
        "pattern": r"(?:\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\\.\\./|\\.\\.\\)",
        "actions": [
            {"type": "alert", "params": {"message": "Path traversal attempt detected"}},
            {"type": "tag", "params": {"tags": ["path-traversal", "attack"]}}
        ],
        "tags": ["path-traversal", "attack", "security"]
    },
    "command_injection": {
        "name": "Command Injection Attempt",
        "description": "Detect command injection attempts",
        "trigger_type": "pattern_match",
        "severity": "critical",
        "pattern": r"(?i)(;|&&|\|\||`|\$\(|\${|<\s*\(|>\s*\(|\\|\|)",
        "actions": [
            {"type": "alert", "params": {"message": "Potential command injection detected"}},
            {"type": "tag", "params": {"tags": ["command-injection", "attack", "critical"]}}
        ],
        "tags": ["command-injection", "attack", "critical"]
    },
    "sensitive_file_access": {
        "name": "Sensitive File Access",
        "description": "Detect access to sensitive files",
        "trigger_type": "pattern_match",
        "severity": "high",
        "pattern": r"(?i)(/etc/passwd|/etc/shadow|/etc/sudoers|\.ssh/id_rsa|\.ssh/id_dsa|\.aws/credentials|\.docker/config\.json|config\.json|\.env)",
        "actions": [
            {"type": "alert", "params": {"message": "Sensitive file access detected"}},
            {"type": "tag", "params": {"tags": ["sensitive-file", "credential-access"]}}
        ],
        "tags": ["sensitive-file", "credential", "security"]
    },
    "pii_exposure": {
        "name": "PII Exposure",
        "description": "Detect potential PII exposure",
        "trigger_type": "pattern_match",
        "severity": "high",
        "pattern": r"(?:\b\d{3}-\d{2}-\d{4}\b|\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b|[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})",
        "actions": [
            {"type": "alert", "params": {"message": "Potential PII exposure detected"}},
            {"type": "tag", "params": {"tags": ["pii", "data-leak", "privacy"]}}
        ],
        "tags": ["pii", "data-leak", "privacy", "gdpr"]
    },
    "crypto_key_exposure": {
        "name": "Cryptographic Key Exposure",
        "description": "Detect private key exposure",
        "trigger_type": "pattern_match",
        "severity": "critical",
        "pattern": r"-----BEGIN (?:RSA|DSA|EC|OPENSSH|PGP) PRIVATE KEY-----",
        "actions": [
            {"type": "alert", "params": {"message": "Private key exposure detected"}},
            {"type": "tag", "params": {"tags": ["private-key", "crypto", "critical"]}}
        ],
        "tags": ["private-key", "crypto", "encryption", "critical"]
    },
}


def get_rule_template(template_name: str) -> Optional[Dict[str, Any]]:
    """Get a rule template by name."""
    return RULE_TEMPLATES.get(template_name)


def list_rule_templates() -> List[str]:
    """List available rule templates."""
    return list(RULE_TEMPLATES.keys())


def create_rule_from_template(template_name: str, overrides: Dict[str, Any] = None) -> Optional[Dict[str, Any]]:
    """Create a rule from a template with optional overrides."""
    template = get_rule_template(template_name)
    if not template:
        return None
    
    rule = template.copy()
    if overrides:
        rule.update(overrides)
    
    # Generate new ID
    import uuid
    rule["id"] = f"rule_{uuid.uuid4().hex[:8]}"
    
    return rule