"""Configuration management for GitShield."""
import os
from pathlib import Path
from typing import Any, Dict, Optional, Callable

try:
    from dotenv import load_dotenv as _load_dotenv

    def load_dotenv_fn(env_file: Optional[str] = None) -> bool:
        if env_file is not None:
            return _load_dotenv(Path(env_file))
        return _load_dotenv()
except ImportError:
    def load_dotenv_fn(env_file: Optional[str] = None) -> bool:
        return False


class Config:
    """Central configuration for GitShield."""

    def __init__(self, env_file: Optional[str] = None) -> None:
        if env_file:
            load_dotenv_fn(env_file)
        else:
            load_dotenv_fn()

        self.app_name = os.getenv("GITSHIELD_APP_NAME", "GitShield")
        self.app_version = os.getenv("GITSHIELD_APP_VERSION", "0.2.0")  # single source: src/__init__.__version__
        self.environment = os.getenv("GITSHIELD_ENV", "development")
        self.debug = os.getenv("GITSHIELD_DEBUG", "false").lower() == "true"

        self.database_url = os.getenv("DATABASE_URL", "sqlite:///./data/gitshield.db")
        self.db_pool_size = int(os.getenv("DB_POOL_SIZE", "5"))
        self.db_max_overflow = int(os.getenv("DB_MAX_OVERFLOW", "10"))

        self.github_token = os.getenv("GITHUB_TOKEN", "")
        self.github_app_id = os.getenv("GITHUB_APP_ID", "")
        self.github_app_private_key = os.getenv("GITHUB_APP_PRIVATE_KEY", "")
        self.github_installation_id = os.getenv("GITHUB_APP_INSTALLATION_ID", "")
        self.github_api_base = os.getenv("GITHUB_API_BASE", "https://api.github.com")
        self.github_rate_limit_retries = int(os.getenv("GITHUB_RATE_LIMIT_RETRIES", "3"))
        self.github_request_timeout = int(os.getenv("GITHUB_REQUEST_TIMEOUT", "30"))

        self.enable_regex_detector = os.getenv("ENABLE_REGEX_DETECTOR", "true").lower() == "true"
        self.enable_entropy_detector = os.getenv(
            "ENABLE_ENTROPY_DETECTOR", "true").lower() == "true"
        self.enable_ml_detector = os.getenv("ENABLE_ML_DETECTOR", "false").lower() == "true"
        self.entropy_threshold = float(os.getenv("ENTROPY_THRESHOLD", "3.5"))
        self.min_secret_length = int(os.getenv("MIN_SECRET_LENGTH", "8"))
        self.max_file_size_kb = int(os.getenv("MAX_FILE_SIZE_KB", "512"))

        self.alerting_enabled = os.getenv("ALERTING_ENABLED", "true").lower() == "true"
        self.alert_min_severity = os.getenv("ALERT_MIN_SEVERITY", "medium")
        self.email_enabled = os.getenv("EMAIL_ENABLED", "false").lower() == "true"
        self.smtp_host = os.getenv("SMTP_HOST", "")
        self.smtp_port = int(os.getenv("SMTP_PORT", "587"))
        self.smtp_user = os.getenv("SMTP_USER", "")
        self.smtp_password = os.getenv("SMTP_PASSWORD", "")
        self.smtp_from = os.getenv("SMTP_FROM", "gitshield@company.example")
        self.webhook_enabled = os.getenv("WEBHOOK_ENABLED", "false").lower() == "true"
        self.webhook_url = os.getenv("WEBHOOK_URL", "")
        self.webhook_secret = os.getenv("WEBHOOK_SECRET", "")

        self.dark_web_enabled = os.getenv("DARK_WEB_ENABLED", "false").lower() == "true"
        self.misp_url = os.getenv("MISP_URL", "")
        self.misp_api_key = os.getenv("MISP_API_KEY", "")
        self.stix_file_path = os.getenv("STIX_FILE_PATH", "")
        self.csv_import_path = os.getenv("CSV_IMPORT_PATH", "")

        self.compliance_reports_enabled = os.getenv(
            "COMPLIANCE_REPORTS_ENABLED", "true").lower() == "true"
        self.data_retention_days = int(os.getenv("DATA_RETENTION_DAYS", "90"))
        self.audit_retention_days = int(os.getenv("AUDIT_RETENTION_DAYS", "365"))

        self.secret_key = os.getenv("SECRET_KEY", "dev-secret-change-in-production")
        self.api_rate_limit = int(os.getenv("API_RATE_LIMIT", "100"))
        self.cors_origins = os.getenv("CORS_ORIGINS", "*")

        self.data_dir = Path(os.getenv("DATA_DIR", "./data"))
        self.log_dir = Path(os.getenv("LOG_DIR", "./logs"))
        self.reports_dir = Path(os.getenv("REPORTS_DIR", "./reports"))
        self.config_dir = Path(os.getenv("CONFIG_DIR", "./config"))

        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def get(self, key: str, default: Any = None) -> Any:
        return getattr(self, key, default)

    def to_dict(self) -> Dict[str, Any]:
        return {k: v for k, v in self.__dict__.items()
                if not k.startswith("_") and not callable(v)}

    def is_postgres(self) -> bool:
        return self.database_url.startswith("postgresql")

    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")


config = Config()
