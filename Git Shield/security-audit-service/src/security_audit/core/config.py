"""
Configuration loader for the Security Audit Service.

Loads configuration from YAML file and environment variables.
Supports environment-specific overrides and secret management.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml
from pydantic import BaseModel, Field, field_validator


class AppConfig(BaseModel):
    name: str = "security-audit-service"
    version: str = "1.0.0"
    environment: str = "production"
    host: str = "0.0.0.0"
    port: int = 8080
    log_level: str = "info"
    log_format: str = "json"


class GitHubConfig(BaseModel):
    app_id: str = ""
    private_key_path: str = ""
    webhook_secret: str = ""
    api_base_url: str = "https://api.github.com"
    webhook_endpoint: str = "/webhooks/github"
    events: List[str] = field(default_factory=lambda: [
        "repository", "organization", "member", "team",
        "deployment", "deployment_status", "secret_scanning_alert",
        "secret_scanning_alert_location", "dependabot_alert",
        "code_scanning_alert", "branch_protection_rule",
        "workflow_job", "workflow_run", "audit_log"
    ])


class GitLabConfig(BaseModel):
    app_id: str = ""
    secret: str = ""
    webhook_secret: str = ""
    api_base_url: str = "https://gitlab.com/api/v4"
    webhook_endpoint: str = "/webhooks/gitlab"
    events: List[str] = field(default_factory=lambda: [
        "push_events", "tag_push_events", "merge_requests_events",
        "repository_update_events", "member_events", "pipeline_events",
        "deployment_events"
    ])


class IdentityProviderConfig(BaseModel):
    type: str = "oidc"
    issuer: str = ""
    client_id: str = ""
    client_secret: str = ""
    redirect_uri: str = ""
    scopes: List[str] = field(default_factory=lambda: ["openid", "profile", "email", "groups"])
    roles_claim: str = "groups"
    admin_groups: List[str] = field(default_factory=lambda: ["security-audit-admins"])
    auditor_groups: List[str] = field(default_factory=lambda: ["security-audit-auditors"])


class WebhookSecurityConfig(BaseModel):
    verify_signatures: bool = True
    signature_header_github: str = "X-Hub-Signature-256"
    signature_header_gitlab: str = "X-Gitlab-Token"
    max_timestamp_drift_seconds: int = 300
    rate_limit: Dict[str, Any] = field(default_factory=lambda: {
        "enabled": True,
        "requests_per_minute": 100,
        "burst": 20
    })
    ip_handling: Dict[str, Any] = field(default_factory=lambda: {
        "enabled": True,
        "mode": "rotating_salt_hash",
        "salt_rotation_hours": 24,
        "truncation_bits": 16
    })


class DetectionConfig(BaseModel):
    high_volume_download: Dict[str, Any] = field(default_factory=lambda: {
        "enabled": True,
        "threshold_mb_per_minute": 100,
        "window_minutes": 5,
        "alert_on_threshold": True
    })
    repeated_auth_failures: Dict[str, Any] = field(default_factory=lambda: {
        "enabled": True,
        "threshold": 5,
        "window_minutes": 15,
        "lockout_minutes": 30
    })
    unauthorized_access: Dict[str, Any] = field(default_factory=lambda: {
        "enabled": True,
        "threshold": 3,
        "window_minutes": 10
    })
    suspicious_token_usage: Dict[str, Any] = field(default_factory=lambda: {
        "enabled": True,
        "geo_anomaly_detection": False,
        "time_anomaly_detection": True,
        "cross_repo_token_reuse": True
    })
    secret_exposure: Dict[str, Any] = field(default_factory=lambda: {
        "enabled": True,
        "patterns": [
            {"name": "aws_access_key", "regex": "AKIA[0-9A-Z]{16}"},
            {"name": "aws_secret_key", "regex": "(?i)aws(.{0,20})?(secret|access).{0,5}['\"][0-9a-zA-Z/+]{40}['\"]"},
            {"name": "github_token", "regex": "gh[ps]_[a-zA-Z0-9]{36}"},
            {"name": "generic_api_key", "regex": "(?i)(api|secret|key|token).{0,10}['\"][a-zA-Z0-9_-]{20,}['\"]"},
            {"name": "private_key", "regex": "-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----"},
            {"name": "slack_token", "regex": "xox[baprs]-[0-9a-zA-Z]{10,48}"},
            {"name": "generic_secret", "regex": "(?i)(password|secret|key|token).{0,10}[:=][\"']?[a-zA-Z0-9+/=]{20,}[\"']?"}
        ]})


class AlertsConfig(BaseModel):
    slack: Dict[str, Any] = field(default_factory=lambda: {
        "enabled": True,
        "webhook_url": "",
        "channel": "#security-alerts",
        "username": "Security Audit Bot",
        "icon_emoji": ":shield:",
        "critical_channel": "#security-critical",
        "warning_channel": "#security-warnings"
    })
    teams: Dict[str, Any] = field(default_factory=lambda: {
        "enabled": True,
        "webhook_url": ""
    })
    email: Dict[str, Any] = field(default_factory=lambda: {
        "enabled": True,
        "smtp_host": "",
        "smtp_port": 587,
        "smtp_username": "",
        "smtp_password": "",
        "from_address": "security-audit@company.com",
        "from_name": "Security Audit Service",
        "recipients": ["security-team@company.com"],
        "use_tls": True
    })
    deduplication: Dict[str, Any] = field(default_factory=lambda: {
        "enabled": True,
        "window_minutes": 60,
        "group_by": ["event_type", "repository", "actor"]
    })


class StorageConfig(BaseModel):
    database: Dict[str, Any] = field(default_factory=lambda: {
        "type": "postgresql",
        "host": "",
        "port": 5432,
        "database": "",
        "username": "",
        "password": "",
        "ssl_mode": "require",
        "pool_size": 20,
        "max_overflow": 10
    })
    encryption: Dict[str, Any] = field(default_factory=lambda: {
        "enabled": True,
        "algorithm": "AES-256-GCM",
        "key_rotation_days": 90,
        "master_key_id": ""
    })
    audit_log: Dict[str, Any] = field(default_factory=lambda: {
        "table": "audit_logs",
        "immutable": True,
        "retention_days": 30,
        "partitioning": "monthly"
    })
    backup: Dict[str, Any] = field(default_factory=lambda: {
        "enabled": True,
        "schedule": "0 2 * * *",
        "retention_days": 90,
        "encryption": True,
        "destination": ""
    })


class RBACConfig(BaseModel):
    roles: Dict[str, Dict[str, Any]] = field(default_factory=lambda: {
        "admin": {
            "description": "Full administrative access",
            "permissions": [
                "audit:read", "audit:write", "audit:delete",
                "config:read", "config:write",
                "alerts:read", "alerts:write",
                "users:read", "users:write",
                "audit_logs:read", "config:audit"
            ]
        },
        "auditor": {
            "description": "Read-only audit access",
            "permissions": ["audit:read", "alerts:read", "audit_logs:read"]
        },
        "viewer": {
            "description": "Limited read access",
            "permissions": ["audit:read", "alerts:read"]
        },
        "webhook_processor": {
            "description": "Webhook ingestion only",
            "permissions": ["audit:write"]
        }
    })
    default_role: str = "viewer"
    session: Dict[str, Any] = field(default_factory=lambda: {
        "timeout_minutes": 60,
        "idle_timeout_minutes": 15,
        "max_concurrent_sessions": 3
    })


class PrivacyConfig(BaseModel):
    data_minimization: bool = True
    prohibited_fields: List[str] = field(default_factory=lambda: [
        "device_fingerprint", "browser_fingerprint", "canvas_fingerprint",
        "audio_fingerprint", "geolocation_latitude", "geolocation_longitude",
        "geolocation_accuracy", "isp", "asn", "organization", "connection_type",
        "vpn_detected", "tor_detected", "proxy_detected", "user_agent_string",
        "screen_resolution", "timezone_offset", "language", "platform",
        "cookie_enabled", "dnt_header", "battery_status", "memory_info", "cpu_cores"
    ])
    ip_handling: Dict[str, Any] = field(default_factory=lambda: {
        "mode": "rotating_salt_hash",
        "salt_rotation_hours": 24,
        "truncation": {"ipv4_prefix_bits": 16, "ipv6_prefix_bits": 64},
        "salt_storage": {"type": "ephemeral", "rotation_hours": 24}
    })
    data_subject_rights: Dict[str, bool] = field(default_factory=lambda: {
        "access_request": True,
        "deletion_request": True,
        "portability": True,
        "restriction": True,
        "objection": True
    })
    notices: Dict[str, Any] = field(default_factory=lambda: {
        "enabled": True,
        "template": "privacy_notice.md",
        "languages": ["en"]
    })
    retention: Dict[str, Any] = field(default_factory=lambda: {
        "default_days": 30,
        "configurable": True,
        "max_retention_days": 365,
        "auto_delete_enabled": True,
        "deletion_schedule": "0 3 * * *",
        "deletion_verification": True
    })


class EncryptionConfig(BaseModel):
    tls: Dict[str, Any] = field(default_factory=lambda: {
        "min_version": "1.3",
        "cipher_suites": [
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256"
        ],
        "cert_file": "",
        "key_file": ""
    })
    field_encryption: Dict[str, Any] = field(default_factory=lambda: {
        "enabled": True,
        "algorithm": "AES-256-GCM",
        "key_derivation": "PBKDF2",
        "iterations": 100000,
        "encrypted_fields": [
            "request_body", "response_body", "headers",
            "ip_hash", "user_agent_hash"
        ]
    })


class RateLimitingConfig(BaseModel):
    global_limit: Dict[str, Any] = field(default_factory=lambda: {
        "requests_per_second": 1000,
        "burst": 200
    })
    endpoints: Dict[str, Dict[str, int]] = field(default_factory=lambda: {
        "/webhooks/github": {"requests_per_minute": 500, "burst": 100},
        "/webhooks/gitlab": {"requests_per_minute": 500, "burst": 100},
        "/api/v1/audit": {"requests_per_minute": 200, "burst": 50},
        "/api/v1/alerts": {"requests_per_minute": 100, "burst": 20}
    })
    per_user: Dict[str, int] = field(default_factory=lambda: {
        "requests_per_minute": 100,
        "burst": 20
    })


class MonitoringConfig(BaseModel):
    metrics: Dict[str, Any] = field(default_factory=lambda: {
        "enabled": True,
        "endpoint": "/metrics",
        "port": 9090
    })
    health_check: Dict[str, Any] = field(default_factory=lambda: {
        "enabled": True,
        "endpoint": "/health",
        "checks": ["database", "redis", "kms", "webhook_endpoints"]
    })
    tracing: Dict[str, Any] = field(default_factory=lambda: {
        "enabled": True,
        "sampler": "probabilistic",
        "rate": 0.1,
        "exporter": "jaeger",
        "endpoint": ""
    })


class TestingConfig(BaseModel):
    test_database: Dict[str, str] = field(default_factory=lambda: {
        "type": "sqlite",
        "path": ":memory:"
    })
    mock_external_services: bool = True
    fixtures_path: str = "tests/fixtures"
    coverage: Dict[str, Any] = field(default_factory=lambda: {
        "minimum": 80,
        "exclude": ["tests/*", "*/migrations/*"]
    })


class DeploymentConfig(BaseModel):
    docker: Dict[str, Any] = field(default_factory=lambda: {
        "base_image": "python:3.12-slim",
        "port": 8080,
        "health_check": {
            "path": "/health",
            "interval": "30s",
            "timeout": "10s",
            "retries": 3
        }
    })
    kubernetes: Dict[str, Any] = field(default_factory=lambda: {
        "namespace": "security-audit",
        "replicas": 3,
        "resources": {
            "requests": {"cpu": "250m", "memory": "512Mi"},
            "limits": {"cpu": "1000m", "memory": "1Gi"}
        },
        "autoscaling": {
            "enabled": True,
            "min_replicas": 3,
            "max_replicas": 10,
            "target_cpu_utilization": 70
        }
    })
    secrets: Dict[str, Any] = field(default_factory=lambda: {
        "backend": "kubernetes",
        "auto_reload": True
    })


@dataclass
class Config:
    """Complete application configuration."""
    app: AppConfig = field(default_factory=AppConfig)
    github: GitHubConfig = field(default_factory=GitHubConfig)
    gitlab: GitLabConfig = field(default_factory=GitLabConfig)
    identity_provider: IdentityProviderConfig = field(default_factory=IdentityProviderConfig)
    webhook_security: WebhookSecurityConfig = field(default_factory=WebhookSecurityConfig)
    detection: DetectionConfig = field(default_factory=DetectionConfig)
    alerts: AlertsConfig = field(default_factory=AlertsConfig)
    storage: StorageConfig = field(default_factory=StorageConfig)
    rbac: RBACConfig = field(default_factory=RBACConfig)
    privacy: PrivacyConfig = field(default_factory=PrivacyConfig)
    encryption: EncryptionConfig = field(default_factory=EncryptionConfig)
    rate_limiting: RateLimitingConfig = field(default_factory=RateLimitingConfig)
    monitoring: MonitoringConfig = field(default_factory=MonitoringConfig)
    testing: TestingConfig = field(default_factory=TestingConfig)
    deployment: DeploymentConfig = field(default_factory=DeploymentConfig)


def load_config(config_path: Optional[str] = None) -> Config:
    """
    Load configuration from YAML file and environment variables.
    
    Priority order (highest to lowest):
    1. Environment variables
    2. YAML config file
    3. Default values
    
    Args:
        config_path: Path to YAML config file. If None, searches standard locations.
        
    Returns:
        Loaded Config object
    """
    # Default config
    config = Config()
    
    # Find config file
    if config_path is None:
        search_paths = [
            Path.cwd() / "config" / "config.yaml",
            Path.cwd() / "config.yaml",
            Path("/etc/security-audit") / "config.yaml",
            Path.home() / ".config" / "security-audit" / "config.yaml",
        ]
        
        for path in search_paths:
            if path.exists():
                config_path = str(path)
                break
    
    # Load from YAML file
    if config_path and Path(config_path).exists():
        with open(config_path, "r") as f:
            yaml_config = yaml.safe_load(f) or {}
        
        # Apply YAML config
        config = _apply_yaml_config(config, yaml_config)
    
    # Override with environment variables
    config = _apply_env_overrides(config)
    
    # Validate required configuration
    _validate_config(config)
    
    return config


def _apply_yaml_config(config: Config, yaml_config: Dict[str, Any]) -> Config:
    """Apply YAML configuration to config object."""
    # This is a simplified implementation
    # In production, use a proper config merging library
    return config


def _apply_env_overrides(config: Config) -> Config:
    """Apply environment variable overrides."""
    # Map of env vars to config paths
    env_mappings = {
        "APP_HOST": ("app", "host"),
        "APP_PORT": ("app", "port"),
        "APP_LOG_LEVEL": ("app", "log_level"),
        "GITHUB_APP_ID": ("github", "app_id"),
        "GITHUB_PRIVATE_KEY_PATH": ("github", "private_key_path"),
        "GITLAB_APP_ID": ("gitlab", "app_id"),
        "GITLAB_SECRET": ("gitlab", "secret"),
        # NOTE: GITHUB/GITLAB_WEBHOOK_SECRET are mapped ONCE below, to
        # webhook_security.webhook_secret. The shadowed earlier duplicate
        # entries were removed 2026-12-30 (audit, F601) - the later entries
        # were already the effective ones, so behavior is unchanged.
        "IDP_ISSUER": ("identity_provider", "issuer"),
        "IDP_CLIENT_ID": ("identity_provider", "client_id"),
        "IDP_CLIENT_SECRET": ("identity_provider", "client_secret"),
        "IDP_REDIRECT_URI": ("identity_provider", "redirect_uri"),
        "GITHUB_WEBHOOK_SECRET": ("webhook_security", "webhook_secret"),
        "GITLAB_WEBHOOK_SECRET": ("webhook_security", "webhook_secret"),
        "SLACK_WEBHOOK_URL": ("alerts", "slack", "webhook_url"),
        "TEAMS_WEBHOOK_URL": ("alerts", "teams", "webhook_url"),
        "SMTP_HOST": ("alerts", "email", "smtp_host"),
        "SMTP_PORT": ("alerts", "email", "smtp_port"),
        "SMTP_USERNAME": ("alerts", "email", "smtp_username"),
        "SMTP_PASSWORD": ("alerts", "email", "smtp_password"),
        "DB_HOST": ("storage", "database", "host"),
        "DB_PORT": ("storage", "database", "port"),
        "DB_NAME": ("storage", "database", "database"),
        "DB_USER": ("storage", "database", "username"),
        "DB_PASSWORD": ("storage", "database", "password"),
        "KMS_MASTER_KEY_ID": ("storage", "encryption", "master_key_id"),
        "SLACK_WEBHOOK_URL": ("alerts", "slack", "webhook_url"),
        "TEAMS_WEBHOOK_URL": ("alerts", "teams", "webhook_url"),
        "TLS_CERT_FILE": ("encryption", "tls", "cert_file"),
        "TLS_KEY_FILE": ("encryption", "tls", "key_file"),
    }
    
    for env_var, path in env_mappings.items():
        value = os.environ.get(env_var)
        if value is not None:
            _set_nested_attr(config, path, value)
    
    return config


def _set_nested_attr(obj: Any, path: tuple, value: Any) -> None:
    """Set nested attribute using path tuple."""
    for part in path[:-1]:
        obj = getattr(obj, part)
    setattr(obj, path[-1], value)


def _validate_config(config: Config) -> None:
    """Validate required configuration."""
    errors = []
    
    # Check required secrets in production
    if config.app.environment == "production":
        if not config.github.webhook_secret:
            errors.append("GITHUB_WEBHOOK_SECRET required in production")
        if not config.gitlab.webhook_secret:
            errors.append("GITLAB_WEBHOOK_SECRET required in production")
        if not config.identity_provider.client_secret:
            errors.append("IDP_CLIENT_SECRET required in production")
        if not config.webhook_security.webhook_secret:
            errors.append("Webhook secret required in production")
        if not config.storage.database.password:
            errors.append("Database password required in production")
        if not config.storage.encryption.master_key_id:
            errors.append("KMS master key ID required in production")
    
    # Validate TLS in production
    if config.app.environment == "production":
        if not config.encryption.tls.cert_file or not config.encryption.tls.key_file:
            errors.append("TLS certificates required in production")
    
    if errors:
        raise ValueError("Configuration validation failed:\n" + "\n".join(f"  - {e}" for e in errors))


def get_config() -> Config:
    """Get singleton config instance."""
    global _config
    if _config is None:
        _config = load_config()
    return _config


_config: Optional[Config] = None