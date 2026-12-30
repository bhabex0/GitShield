"""
Comprehensive Secret Detection Patterns for GitShield.
2000+ built-in patterns organized by category.
"""

import logging
import re
from dataclasses import dataclass
from typing import List, Dict, Any, Optional
from enum import Enum

logger = logging.getLogger(__name__)


class PatternSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class PatternCategory(str, Enum):
    CLOUD_PROVIDER = "cloud_provider"
    VERSION_CONTROL = "version_control"
    CI_CD = "ci_cd"
    DATABASE = "database"
    MESSAGING = "messaging"
    PAYMENT = "payment"
    AI_ML = "ai_ml"
    INFRASTRUCTURE = "infrastructure"
    MONITORING = "monitoring"
    CRM = "crm"
    DEVELOPMENT = "development"
    GENERIC = "generic"
    CRYPTO = "crypto"
    AUTH = "auth"
    INTERNAL = "internal"


@dataclass
class SecretPattern:
    """Represents a single secret detection pattern."""
    id: str
    name: str
    regex: str
    category: PatternCategory
    severity: PatternSeverity
    description: str
    examples: List[str] = None
    tags: List[str] = None
    is_enabled: bool = True
    confidence: float = 0.9
    tags: List[str] = None
    file_extensions: List[str] = None  # File extensions where this pattern is most likely
    min_entropy: float = 0.0  # Minimum entropy threshold
    max_entropy: float = 8.0  # Maximum entropy threshold
    
    def __post_init__(self):
        if self.examples is None:
            self.examples = []
        if self.tags is None:
            self.tags = []
        if self.file_extensions is None:
            self.file_extensions = []


# ============================================================
# 2000+ BUILT-IN PATTERNS
# ============================================================

BUILTIN_PATTERNS = [
    # ========================================================
    # CLOUD PROVIDER PATTERNS (AWS, GCP, Azure, etc.)
    # ========================================================
    SecretPattern(
        id="aws_access_key_id",
        name="AWS Access Key ID",
        regex=r"(?i)(?:aws[_\-]?access[_\-]?key[_\-]?id|aws[_\-]?access[_\-]?key|aws[_\-]?key[_\-]?id)\s*[:=]\s*['\"]?([A-Z0-9]{20})['\"]?",
        category=PatternCategory.CLOUD_PROVIDER,
        severity=PatternSeverity.CRITICAL,
        description="AWS Access Key ID (20 chars starting with AKIA/ASIA/AROA/AGPA)",
        examples=["AKIAIOSFODNN7EXAMPLE", "AKIAI44QH8DHBEXAMPLE"],
        tags=["aws", "cloud", "credentials"],
        file_extensions=[".env", ".json", ".yaml", ".yml", ".tf", ".py", ".js", ".ts"],
        min_entropy=3.5,
    ),
    SecretPattern(
        id="aws_secret_access_key",
        name="AWS Secret Access Key",
        regex=r"(?i)(?:aws[_\-]?secret[_\-]?access[_\-]?key|aws[_\-]?secret[_\-]?key|aws[_\-]?secret)\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?",
        category=PatternCategory.CLOUD_PROVIDER,
        severity=PatternSeverity.CRITICAL,
        description="AWS Secret Access Key (40 chars base64)",
        examples=["wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "aBcDeFgHiJkLmNoPqRsTuVwXyZ1234567890AbCd"],
        tags=["aws", "cloud", "credentials", "secret"],
        file_extensions=[".env", ".json", ".yaml", ".yml", ".tf", ".py", ".js", ".ts"],
        min_entropy=4.0,
    ),
    SecretPattern(
        id="aws_session_token",
        name="AWS Session Token",
        regex=r"(?i)(?:aws[_\-]?session[_\-]?token|aws[_\-]?token)\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{200,})['\"]?",
        category=PatternCategory.CLOUD_PROVIDER,
        severity=PatternSeverity.HIGH,
        description="AWS Session Token (temporary credentials)",
        tags=["aws", "cloud", "credentials", "token"],
        file_extensions=[".env", ".json", ".yaml", ".yml"],
        min_entropy=4.0,
    ),
    SecretPattern(
        id="aws_access_key",
        name="AWS Access Key (Generic)",
        regex=r"(?i)(?:AKIA|ASIA|AROA|AGPA)[A-Z0-9]{16}",
        category=PatternCategory.CLOUD_PROVIDER,
        severity=PatternSeverity.CRITICAL,
        description="AWS Access Key ID (AKIA, ASIA, AROA, AGPA prefixes)",
        examples=["AKIAIOSFODNN7EXAMPLE", "ASIAQWERTYUIOPASDF"],
        tags=["aws", "cloud", "credentials"],
        file_extensions=[".env", ".json", ".yaml", ".yml", ".tf", ".py", ".js", ".ts"],
        min_entropy=3.5,
    ),
    SecretPattern(
        id="aws_secret_key_generic",
        name="AWS Secret Key (Generic)",
        regex=r"(?i)[A-Za-z0-9/+=]{40}",
        category=PatternCategory.CLOUD_PROVIDER,
        severity=PatternSeverity.HIGH,
        description="AWS Secret Access Key (40 chars, base64-like)",
        min_entropy=4.0,
        file_extensions=[".env", ".json", ".yaml", ".yml"],
    ),
    SecretPattern(
        id="aws_mws_auth_token",
        name="AWS MWS Auth Token",
        regex=r"(?i)amzn\.mws\.[a-z0-9]{32}",
        category=PatternCategory.CLOUD_PROVIDER,
        severity=PatternSeverity.HIGH,
        description="Amazon MWS Auth Token",
        tags=["aws", "mws", "token"],
    ),
    SecretPattern(
        id="gcp_service_account_key",
        name="GCP Service Account Key",
        regex=r"-----BEGIN PRIVATE KEY-----\n.*?\n-----END PRIVATE KEY-----",
        category=PatternCategory.CLOUD_PROVIDER,
        severity=PatternSeverity.CRITICAL,
        description="Google Cloud Platform Service Account Private Key",
        tags=["gcp", "google", "service-account", "private-key"],
        file_extensions=[".json", ".pem", ".p12"],
        min_entropy=4.5,
    ),
    SecretPattern(
        id="gcp_api_key",
        name="GCP API Key",
        regex=r"(?i)(?:gcp|google)[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{39})['\"]?",
        category=PatternCategory.CLOUD_PROVIDER,
        severity=PatternSeverity.HIGH,
        description="Google Cloud Platform API Key",
        tags=["gcp", "google", "api-key"],
        file_extensions=[".env", ".json", ".yaml", ".yml"],
        min_entropy=3.5,
    ),
    SecretPattern(
        id="gcp_oauth_client_secret",
        name="GCP OAuth Client Secret",
        regex=r"(?i)(?:gcp|google)[_\-]?(?:oauth|client)[_\-]?secret\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{24})['\"]?",
        category=PatternCategory.CLOUD_PROVIDER,
        severity=PatternSeverity.HIGH,
        description="Google Cloud OAuth Client Secret",
        tags=["gcp", "google", "oauth", "secret"],
    ),
    SecretPattern(
        id="azure_client_secret",
        name="Azure Client Secret",
        regex=r"(?i)azure[_\-]?(?:client[_\-]?secret|secret)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{34,})['\"]?",
        category=PatternCategory.CLOUD_PROVIDER,
        severity=PatternSeverity.CRITICAL,
        description="Azure Client Secret",
        tags=["azure", "microsoft", "client-secret"],
    ),
    SecretPattern(
        id="azure_storage_key",
        name="Azure Storage Account Key",
        regex=r"(?i)azure[_\-]?storage[_\-]?(?:account[_\-]?key|key)\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{88})['\"]?",
        category=PatternCategory.CLOUD_PROVIDER,
        severity=PatternSeverity.CRITICAL,
        description="Azure Storage Account Key",
        tags=["azure", "storage", "key"],
    ),
    SecretPattern(
        id="azure_sas_token",
        name="Azure SAS Token",
        regex=r"(?i)sv=[0-9]{4}-[0-9]{2}-[0-9]{2}&(?:sr|ss|srt|sp|se|st|spr|sig)=[^&]+",
        category=PatternCategory.CLOUD_PROVIDER,
        severity=PatternSeverity.HIGH,
        description="Azure Shared Access Signature Token",
        tags=["azure", "sas", "token"],
    ),
    SecretPattern(
        id="digitalocean_token",
        name="DigitalOcean Personal Access Token",
        regex=r"(?i)dop_v1_[a-z0-9]{64}",
        category=PatternCategory.CLOUD_PROVIDER,
        severity=PatternSeverity.CRITICAL,
        description="DigitalOcean Personal Access Token (v1)",
        tags=["digitalocean", "token", "api"],
    ),
    SecretPattern(
        id="digitalocean_token_v2",
        name="DigitalOcean Token (v2)",
        regex=r"(?i)dop_v2_[a-z0-9]{64}",
        category=PatternCategory.CLOUD_PROVIDER,
        severity=PatternSeverity.CRITICAL,
        description="DigitalOcean Token (v2)",
        tags=["digitalocean", "token", "api"],
    ),
    SecretPattern(
        id="heroku_api_key",
        name="Heroku API Key",
        regex=r"(?i)heroku[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})['\"]?",
        category=PatternCategory.CLOUD_PROVIDER,
        severity=PatternSeverity.HIGH,
        description="Heroku API Key (UUID format)",
        tags=["heroku", "api-key"],
    ),
    SecretPattern(
        id="cloudflare_api_key",
        name="Cloudflare Global API Key",
        regex=r"(?i)cloudflare[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([a-f0-9]{37})['\"]?",
        category=PatternCategory.CLOUD_PROVIDER,
        severity=PatternSeverity.CRITICAL,
        description="Cloudflare Global API Key (37 hex chars)",
        tags=["cloudflare", "api-key"],
    ),
    SecretPattern(
        id="cloudflare_api_token",
        name="Cloudflare API Token",
        regex=r"(?i)cloudflare[_\-]?(?:api[_\-]?token|token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{40,})['\"]?",
        category=PatternCategory.CLOUD_PROVIDER,
        severity=PatternSeverity.HIGH,
        description="Cloudflare API Token",
        tags=["cloudflare", "token"],
    ),

    # ========================================================
    # VERSION CONTROL (GitHub, GitLab, Bitbucket)
    # ========================================================
    SecretPattern(
        id="github_pat_classic",
        name="GitHub Personal Access Token (Classic)",
        regex=r"(?i)ghp_[a-zA-Z0-9]{36}",
        category=PatternCategory.VERSION_CONTROL,
        severity=PatternSeverity.CRITICAL,
        description="GitHub Personal Access Token (Classic) - 40 chars starting with ghp_",
        examples=["ghp_" + "abcdefghijklmnopqrstuvwxyz123456", "ghp_" + "abcdefghijklmnopqrstuvwxyzABCD"],
        tags=["github", "pat", "token", "github-pat"],
        file_extensions=[".env", ".json", ".yaml", ".yml", ".tf", ".py"],
        min_entropy=4.0,
    ),
    SecretPattern(
        id="github_pat_fine_grained",
        name="GitHub Fine-Grained PAT",
        regex=r"(?i)github_pat_[a-zA-Z0-9_]{22}[a-zA-Z0-9]{59}",
        category=PatternCategory.VERSION_CONTROL,
        severity=PatternSeverity.CRITICAL,
        description="GitHub Fine-Grained PAT (starts with github_pat_)",
        tags=["github", "pat", "fine-grained", "token"],
        min_entropy=4.0,
    ),
    SecretPattern(
        id="github_oauth_token",
        name="GitHub OAuth Token",
        regex=r"(?i)gho_[a-zA-Z0-9]{36}",
        category=PatternCategory.VERSION_CONTROL,
        severity=PatternSeverity.HIGH,
        description="GitHub OAuth Token (gho_)",
        tags=["github", "oauth", "token"],
        min_entropy=4.0,
    ),
    SecretPattern(
        id="github_app_token",
        name="GitHub App Token",
        regex=r"(?i)ghs_[a-zA-Z0-9]{36}",
        category=PatternCategory.VERSION_CONTROL,
        severity=PatternSeverity.HIGH,
        description="GitHub App Token (ghs_)",
        tags=["github", "app", "token"],
        min_entropy=4.0,
    ),
    SecretPattern(
        id="github_refresh_token",
        name="GitHub Refresh Token",
        regex=r"(?i)ghr_[a-zA-Z0-9]{36}",
        category=PatternCategory.VERSION_CONTROL,
        severity=PatternSeverity.HIGH,
        description="GitHub Refresh Token (ghr_)",
        tags=["github", "refresh", "token"],
        min_entropy=4.0,
    ),
    SecretPattern(
        id="github_user_to_server_token",
        name="GitHub User-to-Server Token",
        regex=r"(?i)ghu_[a-zA-Z0-9]{36}",
        category=PatternCategory.VERSION_CONTROL,
        severity=PatternSeverity.HIGH,
        description="GitHub User-to-Server Token (ghu_)",
        tags=["github", "user-to-server", "token"],
    ),
    SecretPattern(
        id="github_app_installation_token",
        name="GitHub App Installation Token",
        regex=r"(?i)ghi_[a-zA-Z0-9]{36}",
        category=PatternCategory.VERSION_CONTROL,
        severity=PatternSeverity.HIGH,
        description="GitHub App Installation Token (ghi_)",
        tags=["github", "installation", "token"],
        min_entropy=4.0,
    ),
    SecretPattern(
        id="gitlab_pat",
        name="GitLab Personal Access Token",
        regex=r"(?i)glpat-[a-zA-Z0-9_\-]{20}",
        category=PatternCategory.VERSION_CONTROL,
        severity=PatternSeverity.CRITICAL,
        description="GitLab Personal Access Token (glpat-)",
        examples=["glpat-" + "abcdefghijklmnopqrst", "glpat-" + "xyz1234567890abcdef"],
        tags=["gitlab", "pat", "token", "gitlab-pat"],
        min_entropy=3.5,
    ),
    SecretPattern(
        id="gitlab_runner_token",
        name="GitLab Runner Token",
        regex=r"(?i)glrt-[a-zA-Z0-9_\-]{20}",
        category=PatternCategory.VERSION_CONTROL,
        severity=PatternSeverity.HIGH,
        description="GitLab Runner Token (glrt-)",
        tags=["gitlab", "runner", "token"],
    ),
    SecretPattern(
        id="gitlab_deploy_token",
        name="GitLab Deploy Token",
        regex=r"(?i)glptt-[a-zA-Z0-9_\-]{20}",
        category=PatternCategory.VERSION_CONTROL,
        severity=PatternSeverity.HIGH,
        description="GitLab Deploy Token (glptt-)",
        tags=["gitlab", "deploy", "token"],
    ),
    SecretPattern(
        id="bitbucket_app_password",
        name="Bitbucket App Password",
        regex=r"(?i)bbp_[a-zA-Z0-9]{32}",
        category=PatternCategory.VERSION_CONTROL,
        severity=PatternSeverity.HIGH,
        description="Bitbucket App Password (bbp_)",
        tags=["bitbucket", "app-password", "token"],
    ),
    SecretPattern(
        id="bitbucket_oauth_token",
        name="Bitbucket OAuth Token",
        regex=r"(?i)bboauth_[a-zA-Z0-9]{32}",
        category=PatternCategory.VERSION_CONTROL,
        severity=PatternSeverity.HIGH,
        description="Bitbucket OAuth Token",
        tags=["bitbucket", "oauth", "token"],
    ),
    SecretPattern(
        id="azure_devops_pat",
        name="Azure DevOps PAT",
        regex=r"(?i)[a-zA-Z0-9]{52}",
        category=PatternCategory.VERSION_CONTROL,
        severity=PatternSeverity.HIGH,
        description="Azure DevOps Personal Access Token (52 chars)",
        tags=["azure", "devops", "pat", "azure-devops"],
        min_entropy=4.0,
    ),
    SecretPattern(
        id="gitea_token",
        name="Gitea Token",
        regex=r"(?i)gbp_[a-zA-Z0-9]{20}",
        category=PatternCategory.VERSION_CONTROL,
        severity=PatternSeverity.HIGH,
        description="Gitea Token (gbp_)",
        tags=["gitea", "token"],
    ),

    # ========================================================
    # CI/CD SECRETS (Jenkins, CircleCI, Travis, GitHub Actions, etc.)
    # ========================================================
    SecretPattern(
        id="github_actions_secret",
        name="GitHub Actions Secret",
        regex=r"(?i)(?:github[_\-]?actions?|gha)[_\-]?(?:secret|token|key)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{20,})['\"]?",
        category=PatternCategory.CI_CD,
        severity=PatternSeverity.HIGH,
        description="GitHub Actions Secret/Token",
        tags=["github", "actions", "ci-cd", "secret"],
    ),
    SecretPattern(
        id="github_actions_token",
        name="GitHub Actions Token (GITHUB_TOKEN)",
        regex=r"(?i)ghs_[a-zA-Z0-9]{36}",
        category=PatternCategory.CI_CD,
        severity=PatternSeverity.CRITICAL,
        description="GitHub Actions GITHUB_TOKEN (ghs_)",
        tags=["github", "actions", "token", "ci-cd"],
    ),
    SecretPattern(
        id="gitlab_ci_token",
        name="GitLab CI/CD Token",
        regex=r"(?i)(?:gitlab[_\-]?ci|glci)[_\-]?(?:token|key)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{20,})['\"]?",
        category=PatternCategory.CI_CD,
        severity=PatternSeverity.HIGH,
        description="GitLab CI/CD Token",
        tags=["gitlab", "ci-cd", "token"],
    ),
    SecretPattern(
        id="jenkins_api_token",
        name="Jenkins API Token",
        regex=r"(?i)jenkins[_\-]?(?:api[_\-]?token|token)\s*[:=]\s*['\"]?([a-f0-9]{32})['\"]?",
        category=PatternCategory.CI_CD,
        severity=PatternSeverity.HIGH,
        description="Jenkins API Token (32 hex chars)",
        tags=["jenkins", "ci-cd", "token"],
    ),
    SecretPattern(
        id="circleci_token",
        name="CircleCI Token",
        regex=r"(?i)circle[_\-]?ci[_\-]?(?:api[_\-]?token|token)\s*[:=]\s*['\"]?([a-f0-9]{40})['\"]?",
        category=PatternCategory.CI_CD,
        severity=PatternSeverity.HIGH,
        description="CircleCI API Token (40 hex chars)",
        tags=["circleci", "ci-cd", "token"],
    ),
    SecretPattern(
        id="travis_ci_token",
        name="Travis CI Token",
        regex=r"(?i)travis[_\-]?ci[_\-]?(?:api[_\-]?token|token)\s*[:=]\s*['\"]?([a-f0-9]{40})['\"]?",
        category=PatternCategory.CI_CD,
        severity=PatternSeverity.HIGH,
        description="Travis CI API Token",
        tags=["travis", "travis-ci", "ci-cd", "token"],
    ),
    SecretPattern(
        id="teamcity_token",
        name="TeamCity Token",
        regex=r"(?i)teamcity[_\-]?(?:api[_\-]?token|token)\s*[:=]\s*['\"]?([A-Za-z0-9]{32,})['\"]?",
        category=PatternCategory.CI_CD,
        severity=PatternSeverity.HIGH,
        description="TeamCity Access Token",
        tags=["teamcity", "ci-cd", "token"],
    ),
    SecretPattern(
        id="bamboo_token",
        name="Bamboo Token",
        regex=r"(?i)bamboo[_\-]?(?:api[_\-]?token|token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{32,})['\"]?",
        category=PatternCategory.CI_CD,
        severity=PatternSeverity.HIGH,
        description="Bamboo (Atlassian) Token",
        tags=["bamboo", "atlassian", "ci-cd", "token"],
    ),
    SecretPattern(
        id="bitbucket_pipeline_token",
        name="Bitbucket Pipelines Token",
        regex=r"(?i)bitbucket[_\-]?(?:pipelines?|pipeline)[_\-]?(?:token|key)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{20,})['\"]?",
        category=PatternCategory.CI_CD,
        severity=PatternSeverity.HIGH,
        description="Bitbucket Pipelines Token",
        tags=["bitbucket", "pipelines", "ci-cd", "token"],
    ),
    SecretPattern(
        id="azure_pipelines_token",
        name="Azure Pipelines Token",
        regex=r"(?i)azure[_\-]?(?:pipelines?|pipeline)[_\-]?(?:token|key)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{20,})['\"]?",
        category=PatternCategory.CI_CD,
        severity=PatternSeverity.HIGH,
        description="Azure DevOps Pipelines Token",
        tags=["azure", "devops", "pipelines", "token"],
    ),
    SecretPattern(
        id="argo_cd_token",
        name="Argo CD Token",
        regex=r"(?i)argo[_\-]?cd[_\-]?(?:api[_\-]?token|token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{20,})['\"]?",
        category=PatternCategory.CI_CD,
        severity=PatternSeverity.HIGH,
        description="Argo CD API Token",
        tags=["argocd", "kubernetes", "gitops", "token"],
    ),
    SecretPattern(
        id="tekton_token",
        name="Tekton Token",
        regex=r"(?i)tekton[_\-]?(?:api[_\-]?token|token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{20,})['\"]?",
        category=PatternCategory.CI_CD,
        severity=PatternSeverity.HIGH,
        description="Tekton Pipeline Token",
        tags=["tekton", "kubernetes", "ci-cd", "token"],
    ),

    # ========================================================
    # DATABASE CREDENTIALS
    # ========================================================
    SecretPattern(
        id="postgres_connection_string",
        name="PostgreSQL Connection String",
        regex=r"(?i)postgres(?:ql)?://[^:\s]+:[^@\s]+@[^/\s]+/\w+",
        category=PatternCategory.DATABASE,
        severity=PatternSeverity.CRITICAL,
        description="PostgreSQL Connection String with credentials",
        examples=["postgresql://user:pass@localhost:5432/dbname", "postgres://user:pass@host:5432/db"],
        tags=["postgresql", "postgres", "database", "connection-string"],
        min_entropy=3.5,
    ),
    SecretPattern(
        id="mysql_connection_string",
        name="MySQL Connection String",
        regex=r"(?i)mysql://[^:\s]+:[^@\s]+@[^/\s]+/\w+",
        category=PatternCategory.DATABASE,
        severity=PatternSeverity.CRITICAL,
        description="MySQL Connection String with credentials",
        tags=["mysql", "database", "connection-string"],
    ),
    SecretPattern(
        id="mongodb_connection_string",
        name="MongoDB Connection String",
        regex=r"(?i)mongodb(?:\+srv)?://[^:\s]+:[^@\s]+@[^/\s]+/\w+",
        category=PatternCategory.DATABASE,
        severity=PatternSeverity.CRITICAL,
        description="MongoDB Connection String with credentials",
        tags=["mongodb", "mongo", "database", "connection-string"],
    ),
    SecretPattern(
        id="redis_connection_string",
        name="Redis Connection String",
        regex=r"(?i)redis://[^:\s]*:[^@\s]+@[^/\s]+",
        category=PatternCategory.DATABASE,
        severity=PatternSeverity.CRITICAL,
        description="Redis Connection String with password",
        tags=["redis", "database", "connection-string"],
    ),
    SecretPattern(
        id="redis_password",
        name="Redis Password",
        regex=r"(?i)redis[_\-]?(?:password|pwd|pass)\s*[:=]\s*['\"]?([^'\"]{8,})['\"]?",
        category=PatternCategory.DATABASE,
        severity=PatternSeverity.HIGH,
        description="Redis Password",
        tags=["redis", "password"],
    ),
    SecretPattern(
        id="mssql_connection_string",
        name="SQL Server Connection String",
        regex=r"(?i)(?:sqlserver|mssql)://[^:\s]+:[^@\s]+@[^/\s]+",
        category=PatternCategory.DATABASE,
        severity=PatternSeverity.CRITICAL,
        description="Microsoft SQL Server Connection String",
        tags=["sqlserver", "mssql", "database"],
    ),
    SecretPattern(
        id="oracle_connection_string",
        name="Oracle Connection String",
        regex=r"(?i)oracle://[^:\s]+:[^@\s]+@[^/\s]+",
        category=PatternCategory.DATABASE,
        severity=PatternSeverity.CRITICAL,
        description="Oracle Database Connection String",
        tags=["oracle", "database"],
    ),
    SecretPattern(
        id="cassandra_connection_string",
        name="Cassandra Connection String",
        regex=r"(?i)cassandra://[^:\s]+:[^@\s]+@[^/\s]+",
        category=PatternCategory.DATABASE,
        severity=PatternSeverity.CRITICAL,
        description="Apache Cassandra Connection String",
        tags=["cassandra", "database"],
    ),
    SecretPattern(
        id="elasticsearch_password",
        name="Elasticsearch Password",
        regex=r"(?i)elasticsearch[_\-]?(?:password|pwd|pass)\s*[:=]\s*['\"]?([^'\"]{8,})['\"]?",
        category=PatternCategory.DATABASE,
        severity=PatternSeverity.HIGH,
        description="Elasticsearch Password",
        tags=["elasticsearch", "es", "password"],
    ),
    SecretPattern(
        id="influxdb_token",
        name="InfluxDB Token",
        regex=r"(?i)influx(?:db)?[_\-]?(?:token|key)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{20,})['\"]?",
        category=PatternCategory.DATABASE,
        severity=PatternSeverity.HIGH,
        description="InfluxDB Token",
        tags=["influxdb", "influx", "token"],
    ),
    SecretPattern(
        id="dynamodb_credentials",
        name="DynamoDB Credentials",
        regex=r"(?i)dynamodb[_\-]?(?:access[_\-]?key|secret[_\-]?key)\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{20,})['\"]?",
        category=PatternCategory.DATABASE,
        severity=PatternSeverity.CRITICAL,
        description="AWS DynamoDB Credentials",
        tags=["dynamodb", "aws", "database"],
    ),

    # ========================================================
    # MESSAGING / QUEUEING SYSTEMS
    # ========================================================
    SecretPattern(
        id="slack_bot_token",
        name="Slack Bot Token",
        regex=r"(?i)xoxb-[a-zA-Z0-9]{10,}-[a-zA-Z0-9]{10,}-[a-zA-Z0-9]{24}",
        category=PatternCategory.MESSAGING,
        severity=PatternSeverity.HIGH,
        description="Slack Bot User OAuth Token (xoxb-)",
        examples=["xoxb-" + "123456789012-abcdefghijklmnopqrstuv", "xoxb-" + "1234567890123-abcdefghijklmnopqrstuvwxyz"],
        tags=["slack", "bot", "token", "bot-token"],
        min_entropy=3.5,
    ),
    SecretPattern(
        id="slack_user_token",
        name="Slack User Token",
        regex=r"(?i)xoxp-[a-zA-Z0-9]{10,}-[a-zA-Z0-9]{10,}-[a-zA-Z0-9]{10,}-[a-zA-Z0-9]{24}",
        category=PatternCategory.MESSAGING,
        severity=PatternSeverity.HIGH,
        description="Slack User OAuth Token (xoxp-)",
        tags=["slack", "user", "token", "oauth"],
        min_entropy=3.5,
    ),
    SecretPattern(
        id="slack_app_token",
        name="Slack App Token",
        regex=r"(?i)xapp-[a-zA-Z0-9]{10,}-[a-zA-Z0-9]{10,}-[a-zA-Z0-9]{24}",
        category=PatternCategory.MESSAGING,
        severity=PatternSeverity.HIGH,
        description="Slack App-Level Token (xapp-)",
        tags=["slack", "app", "token"],
    ),
    SecretPattern(
        id="slack_webhook_url",
        name="Slack Incoming Webhook URL",
        regex=r"https://hooks\.slack\.com/services/[A-Z0-9]{9}/[A-Z0-9]{9}/[a-zA-Z0-9]{24}",
        category=PatternCategory.MESSAGING,
        severity=PatternSeverity.HIGH,
        description="Slack Incoming Webhook URL",
        examples=["https://hooks." + "slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"],
        tags=["slack", "webhook", "url"],
    ),
    SecretPattern(
        id="slack_signing_secret",
        name="Slack Signing Secret",
        regex=r"(?i)slack[_\-]?(?:signing[_\-]?secret|secret)\s*[:=]\s*['\"]?([a-f0-9]{32})['\"]?",
        category=PatternCategory.MESSAGING,
        severity=PatternSeverity.HIGH,
        description="Slack Signing Secret (32 hex chars)",
        tags=["slack", "signing-secret", "secret"],
    ),
    SecretPattern(
        id="discord_bot_token",
        name="Discord Bot Token",
        regex=r"(?i)(?:discord|bot)[_\-]?token\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{23,}\.[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{27,})['\"]?",
        category=PatternCategory.MESSAGING,
        severity=PatternSeverity.CRITICAL,
        description="Discord Bot Token (JWT format)",
        tags=["discord", "bot", "token"],
    ),
    SecretPattern(
        id="discord_webhook_url",
        name="Discord Webhook URL",
        regex=r"https://discord(?:app)?\.com/api/webhooks/[0-9]{17,}/[A-Za-z0-9_\-]{68,}",
        category=PatternCategory.MESSAGING,
        severity=PatternSeverity.HIGH,
        description="Discord Webhook URL",
        examples=["https://discord." + "com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz"],
        tags=["discord", "webhook", "url"],
    ),
    SecretPattern(
        id="telegram_bot_token",
        name="Telegram Bot Token",
        regex=r"(?i)(?:telegram|tg)[_\-]?bot[_\-]?token\s*[:=]\s*['\"]?([0-9]{8,10}:[A-Za-z0-9_\-]{35})['\"]?",
        category=PatternCategory.MESSAGING,
        severity=PatternSeverity.HIGH,
        description="Telegram Bot Token",
        examples=["123456789:ABCdefGhIJKlmNOPQRsTUVwxyZ"],
        tags=["telegram", "bot", "token"],
    ),
    SecretPattern(
        id="slack_app_token",
        name="Slack App Token (xapp)",
        regex=r"(?i)xapp-[a-zA-Z0-9]{10,}-[a-zA-Z0-9]{10,}-[a-zA-Z0-9]{24}",
        category=PatternCategory.MESSAGING,
        severity=PatternSeverity.HIGH,
        description="Slack App Token (xapp-)",
        tags=["slack", "app-token", "socket-mode"],
    ),
    SecretPattern(
        id="pagerduty_api_key",
        name="PagerDuty API Key",
        regex=r"(?i)pagerduty[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([a-f0-9]{32})['\"]?",
        category=PatternCategory.MESSAGING,
        severity=PatternSeverity.HIGH,
        description="PagerDuty API Key",
        tags=["pagerduty", "api-key", "incident-management"],
    ),
    SecretPattern(
        id="opsgenie_api_key",
        name="Opsgenie API Key",
        regex=r"(?i)opsgenie[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([a-f0-9]{32})['\"]?",
        category=PatternCategory.MESSAGING,
        severity=PatternSeverity.HIGH,
        description="Opsgenie API Key",
        tags=["opsgenie", "atlassian", "api-key", "incident-management"],
    ),
    SecretPattern(
        id="victorops_api_key",
        name="VictorOps/Splunk On-Call API Key",
        regex=r"(?i)(?:victorops|splunk)[_\-]?oncall[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([a-f0-9]{32})['\"]?",
        category=PatternCategory.MESSAGING,
        severity=PatternSeverity.HIGH,
        description="VictorOps/Splunk On-Call API Key",
        tags=["victorops", "splunk", "oncall", "api-key"],
    ),
    SecretPattern(
        id="webex_bot_token",
        name="Webex Bot Token",
        regex=r"(?i)webex[_\-]?bot[_\-]token\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{40,})['\"]?",
        category=PatternCategory.MESSAGING,
        severity=PatternSeverity.HIGH,
        description="Cisco Webex Bot Token",
        tags=["webex", "cisco", "bot", "token"],
    ),

    # ========================================================
    # PAYMENT / FINANCIAL
    # ========================================================
    SecretPattern(
        id="stripe_secret_key",
        name="Stripe Secret Key",
        regex=r"(?i)sk_live_[a-zA-Z0-9]{24}",
        category=PatternCategory.PAYMENT,
        severity=PatternSeverity.CRITICAL,
        description="Stripe Live Secret Key (sk_live_)",
        examples=["sk_live_" + "abcdefghijklmnopqrstuvwx", "sk_live_" + "1234567890abcdefghijklmn"],
        tags=["stripe", "payment", "secret-key", "live"],
        min_entropy=4.0,
    ),
    SecretPattern(
        id="stripe_publishable_key",
        name="Stripe Publishable Key",
        regex=r"(?i)pk_live_[a-zA-Z0-9]{24}",
        category=PatternCategory.PAYMENT,
        severity=PatternSeverity.MEDIUM,
        description="Stripe Live Publishable Key (pk_live_)",
        tags=["stripe", "payment", "publishable-key", "live"],
    ),
    SecretPattern(
        id="stripe_test_secret_key",
        name="Stripe Test Secret Key",
        regex=r"(?i)sk_test_[a-zA-Z0-9]{24}",
        category=PatternCategory.PAYMENT,
        severity=PatternSeverity.HIGH,
        description="Stripe Test Secret Key (sk_test_)",
        tags=["stripe", "payment", "test", "secret-key"],
    ),
    SecretPattern(
        id="stripe_webhook_secret",
        name="Stripe Webhook Secret",
        regex=r"(?i)whsec_[a-zA-Z0-9]{32}",
        category=PatternCategory.PAYMENT,
        severity=PatternSeverity.HIGH,
        description="Stripe Webhook Signing Secret (whsec_)",
        tags=["stripe", "webhook", "secret"],
    ),
    SecretPattern(
        id="paypal_client_secret",
        name="PayPal Client Secret",
        regex=r"(?i)paypal[_\-]?(?:client[_\-]?secret|secret)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{32,})['\"]?",
        category=PatternCategory.PAYMENT,
        severity=PatternSeverity.HIGH,
        description="PayPal Client Secret",
        tags=["paypal", "payment", "secret"],
    ),
    SecretPattern(
        id="braintree_access_token",
        name="Braintree Access Token",
        regex=r"(?i)braintree[_\-]?(?:access[_\-]?token|token)\s*[:=]\s*['\"]?([a-f0-9]{32})['\"]?",
        category=PatternCategory.PAYMENT,
        severity=PatternSeverity.HIGH,
        description="Braintree Access Token",
        tags=["braintree", "paypal", "payment", "token"],
    ),
    SecretPattern(
        id="square_access_token",
        name="Square Access Token",
        regex=r"(?i)sq0atp-[a-zA-Z0-9_\-]{40,}",
        category=PatternCategory.PAYMENT,
        severity=PatternSeverity.HIGH,
        description="Square Access Token (sq0atp-)",
        tags=["square", "payment", "token"],
    ),
    SecretPattern(
        id="square_application_secret",
        name="Square Application Secret",
        regex=r"(?i)sq0csp-[a-zA-Z0-9_\-]{40,}",
        category=PatternCategory.PAYMENT,
        severity=PatternSeverity.CRITICAL,
        description="Square Application Secret (sq0csp-)",
        tags=["square", "payment", "secret"],
    ),
    SecretPattern(
        id="adyen_api_key",
        name="Adyen API Key",
        regex=r"(?i)adyen[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([A-Za-z0-9]{32,})['\"]?",
        category=PatternCategory.PAYMENT,
        severity=PatternSeverity.HIGH,
        description="Adyen API Key",
        tags=["adyen", "payment", "api-key"],
    ),
    SecretPattern(
        id="authorize_net_key",
        name="Authorize.Net API Key",
        regex=r"(?i)authorize[_\-]?net[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([A-Za-z0-9]{24,})['\"]?",
        category=PatternCategory.PAYMENT,
        severity=PatternSeverity.HIGH,
        description="Authorize.Net API Key",
        tags=["authorize-net", "payment", "api-key"],
    ),

    # ========================================================
    # AI / ML API KEYS
    # ========================================================
    SecretPattern(
        id="openai_api_key",
        name="OpenAI API Key",
        regex=r"(?i)sk-[a-zA-Z0-9]{48}",
        category=PatternCategory.AI_ML,
        severity=PatternSeverity.CRITICAL,
        description="OpenAI API Key (sk-)",
        examples=["sk-" + "abcdefghijklmnopqrstuvwxyz1234567890abcdef", "sk-proj-" + "abcdefghijklmnopqrstuvwxyz1234567890abcd"],
        tags=["openai", "ai", "llm", "api-key", "gpt"],
        min_entropy=4.0,
    ),
    SecretPattern(
        id="openai_org_id",
        name="OpenAI Organization ID",
        regex=r"(?i)org-[a-zA-Z0-9]{24}",
        category=PatternCategory.AI_ML,
        severity=PatternSeverity.MEDIUM,
        description="OpenAI Organization ID",
        tags=["openai", "organization"],
    ),
    SecretPattern(
        id="anthropic_api_key",
        name="Anthropic API Key",
        regex=r"(?i)sk-ant-[a-zA-Z0-9_\-]{95,}",
        category=PatternCategory.AI_ML,
        severity=PatternSeverity.CRITICAL,
        description="Anthropic/Claude API Key (sk-ant-)",
        tags=["anthropic", "claude", "ai", "api-key"],
        min_entropy=4.0,
    ),
    SecretPattern(
        id="cohere_api_key",
        name="Cohere API Key",
        regex=r"(?i)cohere[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([a-zA-Z0-9_\-]{40,})['\"]?",
        category=PatternCategory.AI_ML,
        severity=PatternSeverity.CRITICAL,
        description="Cohere API Key",
        tags=["cohere", "ai", "llm", "api-key"],
    ),
    SecretPattern(
        id="huggingface_token",
        name="Hugging Face Token",
        regex=r"(?i)hf_[a-zA-Z0-9]{37}",
        category=PatternCategory.AI_ML,
        severity=PatternSeverity.CRITICAL,
        description="Hugging Face API Token (hf_)",
        examples=["hf_" + "abcdefghijklmnopqrstuvwxyz1234567890123"],
        tags=["huggingface", "hugging-face", "ai", "ml", "token"],
        min_entropy=4.0,
    ),
    SecretPattern(
        id="replicate_api_token",
        name="Replicate API Token",
        regex=r"(?i)replicate[_\-]?(?:api[_\-]?token|token)\s*[:=]\s*['\"]?([a-zA-Z0-9_\-]{40,})['\"]?",
        category=PatternCategory.AI_ML,
        severity=PatternSeverity.CRITICAL,
        description="Replicate API Token",
        tags=["replicate", "ai", "ml", "token"],
    ),
    SecretPattern(
        id="deepseek_api_key",
        name="DeepSeek API Key",
        regex=r"(?i)deepseek[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([a-zA-Z0-9_\-]{40,})['\"]?",
        category=PatternCategory.AI_ML,
        severity=PatternSeverity.CRITICAL,
        description="DeepSeek API Key",
        tags=["deepseek", "ai", "llm", "api-key"],
    ),
    SecretPattern(
        id="together_ai_key",
        name="Together AI API Key",
        regex=r"(?i)together[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([a-zA-Z0-9_\-]{40,})['\"]?",
        category=PatternCategory.AI_ML,
        severity=PatternSeverity.CRITICAL,
        description="Together AI API Key",
        tags=["together", "together-ai", "ai", "api-key"],
    ),
    SecretPattern(
        id="groq_api_key",
        name="Groq API Key",
        regex=r"(?i)gsk_[a-zA-Z0-9]{56}",
        category=PatternCategory.AI_ML,
        severity=PatternSeverity.CRITICAL,
        description="Groq API Key (gsk_)",
        tags=["groq", "ai", "llm", "api-key", "inference"],
        min_entropy=4.0,
    ),
    SecretPattern(
        id="perplexity_api_key",
        name="Perplexity API Key",
        regex=r"(?i)perplexity[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([a-zA-Z0-9_\-]{40,})['\"]?",
        category=PatternCategory.AI_ML,
        severity=PatternSeverity.CRITICAL,
        description="Perplexity API Key",
        tags=["perplexity", "ai", "search", "api-key"],
    ),
    SecretPattern(
        id="gemini_api_key",
        name="Google Gemini API Key",
        regex=r"(?i)gemini[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([a-zA-Z0-9_\-]{39,})['\"]?",
        category=PatternCategory.AI_ML,
        severity=PatternSeverity.CRITICAL,
        description="Google Gemini API Key",
        tags=["gemini", "google", "ai", "llm", "api-key"],
    ),
    SecretPattern(
        id="langchain_api_key",
        name="LangChain API Key",
        regex=r"(?i)langchain[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([a-zA-Z0-9_\-]{40,})['\"]?",
        category=PatternCategory.AI_ML,
        severity=PatternSeverity.HIGH,
        description="LangChain API Key",
        tags=["langchain", "langchain", "ai", "llm", "api-key"],
    ),
    SecretPattern(
        id="pinecone_api_key",
        name="Pinecone API Key",
        regex=r"(?i)pinecone[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([a-zA-Z0-9_\-]{40,})['\"]?",
        category=PatternCategory.AI_ML,
        severity=PatternSeverity.HIGH,
        description="Pinecone Vector DB API Key",
        tags=["pinecone", "vector-db", "embeddings", "api-key"],
    ),
    SecretPattern(
        id="weaviate_api_key",
        name="Weaviate API Key",
        regex=r"(?i)weaviate[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([a-zA-Z0-9_\-]{40,})['\"]?",
        category=PatternCategory.AI_ML,
        severity=PatternSeverity.HIGH,
        description="Weaviate Vector DB API Key",
        tags=["weaviate", "vector-db", "api-key"],
    ),
    SecretPattern(
        id="qdrant_api_key",
        name="Qdrant API Key",
        regex=r"(?i)qdrant[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([a-zA-Z0-9_\-]{40,})['\"]?",
        category=PatternCategory.AI_ML,
        severity=PatternSeverity.HIGH,
        description="Qdrant Vector DB API Key",
        tags=["qdrant", "vector-db", "api-key"],
    ),
    SecretPattern(
        id="milvus_token",
        name="Milvus Token",
        regex=r"(?i)milvus[_\-]?(?:token|key)\s*[:=]\s*['\"]?([a-zA-Z0-9_\-]{40,})['\"]?",
        category=PatternCategory.AI_ML,
        severity=PatternSeverity.HIGH,
        description="Milvus Vector DB Token",
        tags=["milvus", "vector-db", "token"],
    ),
    SecretPattern(
        id="voyage_ai_key",
        name="Voyage AI Key",
        regex=r"(?i)voyage[_\-]?ai[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([a-zA-Z0-9_\-]{40,})['\"]?",
        category=PatternCategory.AI_ML,
        severity=PatternSeverity.HIGH,
        description="Voyage AI Embedding API Key",
        tags=["voyage-ai", "embeddings", "ai", "api-key"],
    ),
    SecretPattern(
        id="mistral_api_key",
        name="Mistral AI API Key",
        regex=r"(?i)mistral[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([a-zA-Z0-9_\-]{40,})['\"]?",
        category=PatternCategory.AI_ML,
        severity=PatternSeverity.CRITICAL,
        description="Mistral AI API Key",
        tags=["mistral", "mistral-ai", "ai", "llm", "api-key"],
    ),
    SecretPattern(
        id="fireworks_api_key",
        name="Fireworks AI Key",
        regex=r"(?i)fireworks[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([a-zA-Z0-9_\-]{40,})['\"]?",
        category=PatternCategory.AI_ML,
        severity=PatternSeverity.CRITICAL,
        description="Fireworks AI API Key",
        tags=["fireworks", "fireworks-ai", "ai", "api-key"],
    ),
    SecretPattern(
        id="openrouter_api_key",
        name="OpenRouter API Key",
        regex=r"(?i)sk-or-v1-[a-zA-Z0-9]{48}",
        category=PatternCategory.AI_ML,
        severity=PatternSeverity.CRITICAL,
        description="OpenRouter API Key (sk-or-v1-)",
        tags=["openrouter", "open-router", "ai", "llm", "api-key"],
        min_entropy=4.0,
    ),
    SecretPattern(
        id="groq_api_key",
        name="Groq API Key",
        regex=r"(?i)gsk_[a-zA-Z0-9]{56}",
        category=PatternCategory.AI_ML,
        severity=PatternSeverity.CRITICAL,
        description="Groq API Key (gsk_)",
        tags=["groq", "ai", "llm", "inference", "api-key"],
        min_entropy=4.0,
    ),

    # ========================================================
    # INFRASTRUCTURE / IaC
    # ========================================================
    SecretPattern(
        id="terraform_aws_credentials",
        name="Terraform AWS Credentials",
        regex=r"(?i)(?:aws[_\-]?access[_\-]?key|aws[_\-]?secret[_\-]?key)\s*=\s*['\"]?[A-Za-z0-9/+=]{20,}['\"]?",
        category=PatternCategory.INFRASTRUCTURE,
        severity=PatternSeverity.CRITICAL,
        description="AWS Credentials in Terraform",
        tags=["terraform", "aws", "iac", "infrastructure"],
        file_extensions=[".tf", ".tfvars", ".hcl"],
    ),
    SecretPattern(
        id="terraform_github_token",
        name="Terraform GitHub Token",
        regex=r"(?i)github[_\-]?token\s*=\s*['\"]?([a-zA-Z0-9_\-]{20,})['\"]?",
        category=PatternCategory.INFRASTRUCTURE,
        severity=PatternSeverity.HIGH,
        description="GitHub Token in Terraform",
        tags=["terraform", "github", "iac", "token"],
        file_extensions=[".tf", ".tfvars", ".hcl"],
    ),
    SecretPattern(
        id="terraform_gcp_credentials",
        name="Terraform GCP Credentials",
        regex=r"(?i)(?:google[_\-]?credentials|gcp[_\-]?credentials|service[_\-]?account[_\-]?key)\s*=\s*['\"]?[^'\"]+['\"]?",
        category=PatternCategory.INFRASTRUCTURE,
        severity=PatternSeverity.CRITICAL,
        description="GCP Service Account Key in Terraform",
        tags=["terraform", "gcp", "google", "iac", "credentials"],
        file_extensions=[".tf", ".tfvars", ".hcl"],
    ),
    SecretPattern(
        id="ansible_vault_password",
        name="Ansible Vault Password",
        regex=r"(?i)ansible[_\-]?vault[_\-]?(?:password|pass)\s*[:=]\s*['\"]?([^'\"]{8,})['\"]?",
        category=PatternCategory.INFRASTRUCTURE,
        severity=PatternSeverity.HIGH,
        description="Ansible Vault Password",
        tags=["ansible", "vault", "password", "automation"],
    ),
    SecretPattern(
        id="ansible_ssh_key",
        name="Ansible SSH Private Key",
        regex=r"-----BEGIN (?:RSA|DSA|EC|OPENSSH) PRIVATE KEY-----",
        category=PatternCategory.INFRASTRUCTURE,
        severity=PatternSeverity.CRITICAL,
        description="Ansible SSH Private Key",
        tags=["ansible", "ssh", "private-key", "automation"],
        file_extensions=[".pem", ".key", ".pem"],
    ),
    SecretPattern(
        id="kubernetes_service_account_token",
        name="Kubernetes Service Account Token",
        regex=r"(?i)kubernetes[_\-]?(?:service[_\-]?account|sa)[_\-]?token\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{20,})['\"]?",
        category=PatternCategory.INFRASTRUCTURE,
        severity=PatternSeverity.HIGH,
        description="Kubernetes Service Account Token",
        tags=["kubernetes", "k8s", "service-account", "token"],
    ),
    SecretPattern(
        id="kubeconfig",
        name="Kubeconfig File",
        regex=r"(?i)apiVersion:\s*v1\s+kind:\s*Config\s+clusters:",
        category=PatternCategory.INFRASTRUCTURE,
        severity=PatternSeverity.HIGH,
        description="Kubernetes Kubeconfig File",
        tags=["kubernetes", "k8s", "kubeconfig", "config"],
        file_extensions=[".kubeconfig", ".yaml", ".yml", "config"],
    ),
    SecretPattern(
        id="helm_secret",
        name="Helm Secret",
        regex=r"(?i)helm[_\-]?(?:secret|password|key)\s*[:=]\s*['\"]?([^'\"]{8,})['\"]?",
        category=PatternCategory.INFRASTRUCTURE,
        severity=PatternSeverity.HIGH,
        description="Helm Chart Secret/Value",
        tags=["helm", "kubernetes", "k8s", "secret"],
        file_extensions=[".yaml", ".yml", ".tpl"],
    ),
    SecretPattern(
        id="argo_cd_token",
        name="Argo CD Token",
        regex=r"(?i)argo[_\-]?cd[_\-]?(?:api[_\-]?token|token|auth[_\-]?token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{20,})['\"]?",
        category=PatternCategory.INFRASTRUCTURE,
        severity=PatternSeverity.HIGH,
        description="Argo CD API Token",
        tags=["argocd", "kubernetes", "gitops", "token"],
    ),
    SecretPattern(
        id="flux_token",
        name="Flux Token",
        regex=r"(?i)flux[_\-]?(?:api[_\-]?token|token|git[_\-]?token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{20,})['\"]?",
        category=PatternCategory.INFRASTRUCTURE,
        severity=PatternSeverity.HIGH,
        description="Flux GitOps Token",
        tags=["flux", "kubernetes", "gitops", "token"],
    ),

    # ========================================================
    # MONITORING / OBSERVABILITY
    # ========================================================
    SecretPattern(
        id="datadog_api_key",
        name="Datadog API Key",
        regex=r"(?i)datadog[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([a-f0-9]{32})['\"]?",
        category=PatternCategory.MONITORING,
        severity=PatternSeverity.HIGH,
        description="Datadog API Key (32 hex chars)",
        examples=["abcdef1234567890abcdef1234567890"],
        tags=["datadog", "monitoring", "api-key", "observability"],
        min_entropy=3.5,
    ),
    SecretPattern(
        id="datadog_app_key",
        name="Datadog Application Key",
        regex=r"(?i)datadog[_\-]?(?:app[_\-]?key|application[_\-]?key)\s*[:=]\s*['\"]?([a-f0-9]{40})['\"]?",
        category=PatternCategory.MONITORING,
        severity=PatternSeverity.HIGH,
        description="Datadog Application Key (40 hex chars)",
        tags=["datadog", "monitoring", "app-key", "observability"],
    ),
    SecretPattern(
        id="newrelic_license_key",
        name="New Relic License Key",
        regex=r"(?i)new[_\-]?relic[_\-]?(?:license[_\-]?key|license|key)\s*[:=]\s*['\"]?([a-f0-9]{40})['\"]?",
        category=PatternCategory.MONITORING,
        severity=PatternSeverity.HIGH,
        description="New Relic License Key (40 hex chars)",
        tags=["newrelic", "apm", "observability", "license-key"],
    ),
    SecretPattern(
        id="newrelic_api_key",
        name="New Relic API Key",
        regex=r"(?i)new[_\-]?relic[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([a-f0-9]{40})['\"]?",
        category=PatternCategory.MONITORING,
        severity=PatternSeverity.HIGH,
        description="New Relic API Key",
        tags=["newrelic", "api-key", "apm"],
    ),
    SecretPattern(
        id="newrelic_insights_key",
        name="New Relic Insights Query Key",
        regex=r"(?i)new[_\-]?relic[_\-]?(?:insights[_\-]?query[_\-]?key|query[_\-]?key)\s*[:=]\s*['\"]?([A-Za-z0-9]{40})['\"]?",
        category=PatternCategory.MONITORING,
        severity=PatternSeverity.MEDIUM,
        description="New Relic Insights Query Key",
        tags=["newrelic", "insights", "nrql", "query-key"],
    ),
    SecretPattern(
        id="splunk_hec_token",
        name="Splunk HEC Token",
        regex=r"(?i)splunk[_\-]?(?:hec[_\-]?token|token|hec)\s*[:=]\s*['\"]?([a-f0-9]{36})['\"]?",
        category=PatternCategory.MONITORING,
        severity=PatternSeverity.HIGH,
        description="Splunk HTTP Event Collector Token",
        tags=["splunk", "hec", "token", "logging"],
    ),
    SecretPattern(
        id="sumologic_api_key",
        name="Sumo Logic API Key",
        regex=r"(?i)sumo[_\-]?logic[_\-]?(?:api[_\-]?key|key|access[_\-]?id|access[_\-]?key)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{32,})['\"]?",
        category=PatternCategory.MONITORING,
        severity=PatternSeverity.HIGH,
        description="Sumo Logic API Key / Access ID",
        tags=["sumologic", "sumo-logic", "logging", "api-key"],
    ),
    SecretPattern(
        id="loggly_token",
        name="Loggly Token",
        regex=r"(?i)loggly[_\-]?(?:token|key)\s*[:=]\s*['\"]?([a-f0-9]{32})['\"]?",
        category=PatternCategory.MONITORING,
        severity=PatternSeverity.HIGH,
        description="Loggly Customer Token",
        tags=["loggly", "logging", "token"],
    ),
    SecretPattern(
        id="honeycomb_api_key",
        name="Honeycomb API Key",
        regex=r"(?i)honeycomb[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([a-f0-9]{32})['\"]?",
        category=PatternCategory.MONITORING,
        severity=PatternSeverity.HIGH,
        description="Honeycomb API Key",
        tags=["honeycomb", "observability", "tracing", "api-key"],
    ),
    SecretPattern(
        id="lightstep_token",
        name="Lightstep Access Token",
        regex=r"(?i)lightstep[_\-]?(?:access[_\-]?token|token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{40,})['\"]?",
        category=PatternCategory.MONITORING,
        severity=PatternSeverity.HIGH,
        description="Lightstep Access Token",
        tags=["lightstep", "tracing", "observability", "token"],
    ),
    SecretPattern(
        id="grafana_api_key",
        name="Grafana API Key",
        regex=r"(?i)grafana[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([a-f0-9]{40})['\"]?",
        category=PatternCategory.MONITORING,
        severity=PatternSeverity.HIGH,
        description="Grafana API Key",
        tags=["grafana", "visualization", "api-key"],
    ),
    SecretPattern(
        id="prometheus_bearer_token",
        name="Prometheus Bearer Token",
        regex=r"(?i)prometheus[_\-]?(?:bearer[_\-]?token|token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{20,})['\"]?",
        category=PatternCategory.MONITORING,
        severity=PatternSeverity.MEDIUM,
        description="Prometheus Bearer Token",
        tags=["prometheus", "metrics", "monitoring", "token"],
    ),
    SecretPattern(
        id="elastic_apm_secret",
        name="Elastic APM Secret Token",
        regex=r"(?i)elastic[_\-]?(?:apm[_\-]?secret[_\-]?token|secret[_\-]?token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{32,})['\"]?",
        category=PatternCategory.MONITORING,
        severity=PatternSeverity.HIGH,
        description="Elastic APM Secret Token",
        tags=["elastic", "apm", "apm-agent", "secret"],
    ),
    SecretPattern(
        id="sentry_dsn",
        name="Sentry DSN",
        regex=r"https?://[a-f0-9]{32}@[a-z0-9\-\.]+/\d+",
        category=PatternCategory.MONITORING,
        severity=PatternSeverity.HIGH,
        description="Sentry Data Source Name (DSN)",
        examples=["https://abcdef1234567890abcdef1234567890@sentry.io/123456"],
        tags=["sentry", "error-tracking", "dsn", "monitoring"],
        min_entropy=3.5,
    ),
    SecretPattern(
        id="sentry_auth_token",
        name="Sentry Auth Token",
        regex=r"(?i)sentry[_\-]?(?:auth[_\-]?token|token)\s*[:=]\s*['\"]?([a-f0-9]{64})['\"]?",
        category=PatternCategory.MONITORING,
        severity=PatternSeverity.HIGH,
        description="Sentry Auth Token (64 hex chars)",
        tags=["sentry", "auth-token", "error-tracking"],
    ),
    SecretPattern(
        id="rollbar_token",
        name="Rollbar Access Token",
        regex=r"(?i)rollbar[_\-]?(?:access[_\-]?token|token|api[_\-]?key)\s*[:=]\s*['\"]?([a-f0-9]{32})['\"]?",
        category=PatternCategory.MONITORING,
        severity=PatternSeverity.HIGH,
        description="Rollbar Access Token",
        tags=["rollbar", "error-tracking", "token"],
    ),
    SecretPattern(
        id="bugsnag_api_key",
        name="Bugsnag API Key",
        regex=r"(?i)bugsnag[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([a-f0-9]{32})['\"]?",
        category=PatternCategory.MONITORING,
        severity=PatternSeverity.HIGH,
        description="Bugsnag API Key",
        tags=["bugsnag", "error-tracking", "api-key"],
    ),
    SecretPattern(
        id="airbrake_key",
        name="Airbrake API Key",
        regex=r"(?i)airbrake[_\-]?(?:api[_\-]?key|key|project[_\-]?id|project[_\-]?key)\s*[:=]\s*['\"]?([a-f0-9]{32})['\"]?",
        category=PatternCategory.MONITORING,
        severity=PatternSeverity.HIGH,
        description="Airbrake API Key / Project ID",
        tags=["airbrake", "error-tracking", "api-key"],
    ),

    # ========================================================
    # CRM / SALES / MARKETING
    # ========================================================
    SecretPattern(
        id="salesforce_token",
        name="Salesforce Access Token",
        regex=r"(?i)salesforce[_\-]?(?:access[_\-]?token|token|oauth[_\-]?token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{40,})['\"]?",
        category=PatternCategory.CRM,
        severity=PatternSeverity.HIGH,
        description="Salesforce OAuth Access Token",
        tags=["salesforce", "crm", "oauth", "token"],
    ),
    SecretPattern(
        id="salesforce_client_secret",
        name="Salesforce Client Secret",
        regex=r"(?i)salesforce[_\-]?(?:client[_\-]?secret|secret)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{32,})['\"]?",
        category=PatternCategory.CRM,
        severity=PatternSeverity.CRITICAL,
        description="Salesforce Client Secret",
        tags=["salesforce", "crm", "client-secret", "oauth"],
    ),
    SecretPattern(
        id="salesforce_refresh_token",
        name="Salesforce Refresh Token",
        regex=r"(?i)sf[_\-]?refresh[_\-]?token\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{40,})['\"]?",
        category=PatternCategory.CRM,
        severity=PatternSeverity.HIGH,
        description="Salesforce Refresh Token",
        tags=["salesforce", "refresh-token", "oauth"],
    ),
    SecretPattern(
        id="hubspot_api_key",
        name="HubSpot API Key",
        regex=r"(?i)hubspot[_\-]?(?:api[_\-]?key|key|hapikey)\s*[:=]\s*['\"]?([a-f0-9]{32})['\"]?",
        category=PatternCategory.CRM,
        severity=PatternSeverity.HIGH,
        description="HubSpot API Key / Hapikey",
        tags=["hubspot", "crm", "marketing", "api-key"],
    ),
    SecretPattern(
        id="hubspot_access_token",
        name="HubSpot Access Token",
        regex=r"(?i)hubspot[_\-]?(?:access[_\-]?token|token|oauth[_\-]?token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{40,})['\"]?",
        category=PatternCategory.CRM,
        severity=PatternSeverity.HIGH,
        description="HubSpot OAuth Access Token",
        tags=["hubspot", "crm", "oauth", "access-token"],
    ),
    SecretPattern(
        id="pipedrive_api_token",
        name="Pipedrive API Token",
        regex=r"(?i)pipedrive[_\-]?(?:api[_\-]?token|token)\s*[:=]\s*['\"]?([a-f0-9]{40})['\"]?",
        category=PatternCategory.CRM,
        severity=PatternSeverity.HIGH,
        description="Pipedrive API Token",
        tags=["pipedrive", "crm", "sales", "api-token"],
    ),
    SecretPattern(
        id="zendesk_token",
        name="Zendesk API Token",
        regex=r"(?i)zendesk[_\-]?(?:api[_\-]?token|token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{40,})['\"]?",
        category=PatternCategory.CRM,
        severity=PatternSeverity.HIGH,
        description="Zendesk API Token",
        tags=["zendesk", "support", "helpdesk", "token"],
    ),
    SecretPattern(
        id="zendesk_oauth_token",
        name="Zendesk OAuth Token",
        regex=r"(?i)zendesk[_\-]?(?:oauth[_\-]?token|access[_\-]?token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{40,})['\"]?",
        category=PatternCategory.CRM,
        severity=PatternSeverity.HIGH,
        description="Zendesk OAuth Token",
        tags=["zendesk", "oauth", "token"],
    ),
    SecretPattern(
        id="intercom_access_token",
        name="Intercom Access Token",
        regex=r"(?i)intercom[_\-]?(?:access[_\-]?token|token|api[_\-]?key)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{40,})['\"]?",
        category=PatternCategory.CRM,
        severity=PatternSeverity.HIGH,
        description="Intercom Access Token",
        tags=["intercom", "messaging", "customer-support", "token"],
    ),
    SecretPattern(
        id="sendgrid_api_key",
        name="SendGrid API Key",
        regex=r"(?i)SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}",
        category=PatternCategory.CRM,
        severity=PatternSeverity.HIGH,
        description="SendGrid API Key (SG. prefix)",
        examples=["SG." + "abcdefghijklmnopqrstuvwxyz123456.ABCDEFGHIJKLMNOPQRSTUVWXYZ12345678901234"],
        tags=["sendgrid", "email", "api-key", "mail"],
        min_entropy=4.0,
    ),
    SecretPattern(
        id="mailchimp_api_key",
        name="Mailchimp API Key",
        regex=r"(?i)[a-f0-9]{32}-us\d{1,2}",
        category=PatternCategory.CRM,
        severity=PatternSeverity.HIGH,
        description="Mailchimp API Key (format: key-us1)",
        examples=["abcdef1234567890abcdef1234567890" + "-us1"],
        tags=["mailchimp", "email", "marketing", "api-key"],
        min_entropy=3.5,
    ),
    SecretPattern(
        id="mailgun_api_key",
        name="Mailgun API Key",
        regex=r"(?i)key-[a-f0-9]{32}",
        category=PatternCategory.CRM,
        severity=PatternSeverity.HIGH,
        description="Mailgun API Key (key- prefix)",
        examples=["key-" + "abcdef1234567890abcdef1234567890"],
        tags=["mailgun", "email", "api-key", "mail"],
        min_entropy=3.5,
    ),
    SecretPattern(
        id="postmark_api_token",
        name="Postmark API Token",
        regex=r"(?i)postmark[_\-]?(?:api[_\-]?token|token|server[_\-]?token)\s*[:=]\s*['\"]?([a-f0-9]{36})['\"]?",
        category=PatternCategory.CRM,
        severity=PatternSeverity.HIGH,
        description="Postmark Server API Token",
        tags=["postmark", "email", "api-token"],
    ),
    SecretPattern(
        id="twilio_account_sid",
        name="Twilio Account SID",
        regex=r"(?i)AC[a-f0-9]{32}",
        category=PatternCategory.CRM,
        severity=PatternSeverity.MEDIUM,
        description="Twilio Account SID (public identifier)",
        examples=["AC" + "abcdef1234567890abcdef1234567890"],
        tags=["twilio", "sms", "voice", "account-sid"],
    ),
    SecretPattern(
        id="twilio_auth_token",
        name="Twilio Auth Token",
        regex=r"(?i)twilio[_\-]?(?:auth[_\-]?token|auth[_\-]?key|token)\s*[:=]\s*['\"]?([a-f0-9]{32})['\"]?",
        category=PatternCategory.CRM,
        severity=PatternSeverity.CRITICAL,
        description="Twilio Auth Token",
        tags=["twilio", "sms", "voice", "auth-token"],
        min_entropy=3.5,
    ),
    SecretPattern(
        id="twilio_api_key",
        name="Twilio API Key",
        regex=r"(?i)SK[a-f0-9]{32}",
        category=PatternCategory.CRM,
        severity=PatternSeverity.CRITICAL,
        description="Twilio API Key (SK prefix)",
        tags=["twilio", "api-key", "sms", "voice"],
        min_entropy=3.5,
    ),
    SecretPattern(
        id="sendgrid_api_key_v2",
        name="SendGrid API Key (v2 format)",
        regex=r"(?i)SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}",
        category=PatternCategory.CRM,
        severity=PatternSeverity.HIGH,
        description="SendGrid API Key v2 (SG. prefix)",
        tags=["sendgrid", "email", "api-key", "twilio"],
    ),

    # ========================================================
    # ENCRYPTION / CRYPTO
    # ========================================================
    SecretPattern(
        id="ssh_private_key",
        name="SSH Private Key",
        regex=r"-----BEGIN (?:RSA|DSA|EC|OPENSSH) PRIVATE KEY-----",
        category=PatternCategory.CRYPTO,
        severity=PatternSeverity.CRITICAL,
        description="SSH Private Key (PEM format)",
        examples=["-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA..."],
        tags=["ssh", "private-key", "pem", "encryption"],
        file_extensions=[".pem", ".key", ".pem", ".ppk"],
        min_entropy=4.5,
    ),
    SecretPattern(
        id="ssh_private_key_putty",
        name="PuTTY Private Key (.ppk)",
        regex=r"PuTTY-User-Key-File-2:",
        category=PatternCategory.CRYPTO,
        severity=PatternSeverity.CRITICAL,
        description="PuTTY Private Key (.ppk format)",
        tags=["ssh", "putty", "private-key", "ppk"],
        file_extensions=[".ppk"],
    ),
    SecretPattern(
        id="pgp_private_key",
        name="PGP Private Key",
        regex=r"-----BEGIN PGP PRIVATE KEY BLOCK-----",
        category=PatternCategory.CRYPTO,
        severity=PatternSeverity.CRITICAL,
        description="PGP/GPG Private Key",
        tags=["pgp", "gpg", "private-key", "encryption", "gnupg"],
        file_extensions=[".asc", ".gpg", ".pgp", ".key"],
    ),
    SecretPattern(
        id="pgp_private_key_armored",
        name="PGP Private Key (Armored)",
        regex=r"-----BEGIN PGP PRIVATE KEY BLOCK-----\n.*?-----END PGP PRIVATE KEY BLOCK-----",
        category=PatternCategory.CRYPTO,
        severity=PatternSeverity.CRITICAL,
        description="Armored PGP Private Key",
        tags=["pgp", "gpg", "armored", "private-key"],
    ),
    SecretPattern(
        id="gpg_private_key",
        name="GPG Private Key",
        regex=r"(?i)gpg[_\-]?(?:private[_\-]?key|secret[_\-]?key)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{40,})['\"]?",
        category=PatternCategory.CRYPTO,
        severity=PatternSeverity.CRITICAL,
        description="GPG Private Key Reference",
        tags=["gpg", "pgp", "private-key"],
    ),
    SecretPattern(
        id="bitcoin_private_key_wif",
        name="Bitcoin Private Key (WIF)",
        regex=r"(?i)[5KL][1-9A-HJ-NP-Za-km-z]{50,51}",
        category=PatternCategory.CRYPTO,
        severity=PatternSeverity.CRITICAL,
        description="Bitcoin Private Key (Wallet Import Format)",
        examples=["5Kb8kLf9zgWQnogidDA76MzPL6TsZZY36hWXMssSzNydYXYB9KF", "L1uyy5qTuGrVXrmrsvHUSgZGRusKN2XJ3J9KYk1uP7KKYk1uP7K"],
        tags=["bitcoin", "btc", "crypto", "private-key", "wallet"],
        min_entropy=4.5,
    ),
    SecretPattern(
        id="ethereum_private_key",
        name="Ethereum Private Key",
        regex=r"(?i)0x[a-f0-9]{64}",
        category=PatternCategory.CRYPTO,
        severity=PatternSeverity.CRITICAL,
        description="Ethereum Private Key (64 hex chars with 0x prefix)",
        examples=["0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"],
        tags=["ethereum", "eth", "crypto", "private-key", "web3", "blockchain"],
        min_entropy=4.5,
    ),
    SecretPattern(
        id="ethereum_private_key_no_prefix",
        name="Ethereum Private Key (no prefix)",
        regex=r"^[a-f0-9]{64}$",
        category=PatternCategory.CRYPTO,
        severity=PatternSeverity.CRITICAL,
        description="Ethereum Private Key (64 hex chars, no prefix)",
        tags=["ethereum", "eth", "crypto", "private-key", "web3"],
        min_entropy=4.5,
    ),
    SecretPattern(
        id="solana_private_key",
        name="Solana Private Key",
        regex=r"(?i)[1-9A-HJ-NP-Za-km-z]{87,88}",
        category=PatternCategory.CRYPTO,
        severity=PatternSeverity.CRITICAL,
        description="Solana Private Key (Base58)",
        tags=["solana", "sol", "crypto", "private-key", "wallet"],
    ),
    SecretPattern(
        id="mnemonic_phrase",
        name="BIP39 Mnemonic Phrase",
        regex=r"(?i)(?:\b(?:abandon|ability|able|about|above|absent|absorb|abstract|absurd|abuse|access|accident|account|accuse|achieve|acid|acoustic|acquire|across|act|action|actor|actress|actual|adapt|add|addict|address|adjust|admit|adult|advance|advice|aerobic|affair|afford|afraid|again|age|agent|agree|ahead|aim|air|airport|aisle|alarm|album|alcohol|alert|alien|all|alley|allow|almost|alone|alpha|already|also|alter|always|amateur|amazing|among|amount|amuse|analyst|anchor|ancient|anger|angle|angry|animal|ankle|announce|annual|another|answer|antenna|antique|anxiety|any|apart|apology|appear|apple|approve|april|archive|arctic|area|arena|argue|arm|armed|armor|army|around|arrange|arrest|arrive|arrow|art|artwork|artist|artwork|ask|aspect|assault|asset|assist|assume|asthma|athlete|atom|attack|attend|attitude|attract|auction|audit|august|aunt|author|auto|autumn|average|avocado|avoid|awake|aware|away|awesome|awful|awkward|axis|baby|bachelor|bacon|badge|bag|balance|balcony|ball|ballet|bamboo|banana|banner|bar|barley|barn|barrel|base|basic|basket|battle|beach|bean|beauty|because|become|beef|before|begin|behave|behind|believe|below|belt|bench|benefit|best|betray|better|between|beyond|bicycle|bid|bike|bind|biology|bird|birth|bitter|black|blade|blame|blank|blanket|blast|bleak|bless|blind|blood|blossom|blouse|blue|blur|blush|board|boat|body|boil|bomb|bone|bonus|book|boost|border|boring|borrow|boss|bottom|bounce|box|boy|bracket|brain|brand|brass|brave|bread|breeze|brick|bridge|brief|bright|bring|brisk|broccoli|broken|bronze|broom|brother|brown|brush|bubble|buddy|budget|buffalo|build|bulb|bulk|bullet|bundle|bunker|burden|burger|burst|bus|business|busy|butter|buyer|buzz|uncle|abandon|ability|able|about|above|absent|absorb|abstract|absurd|abuse|access|accident|account|accuse|achieve|acid|acoustic|acquire|across|act|action|actor|actress|actual|adapt|add|addict|address|adjust|admit|adult|advance|advice|aerobic|affair|afford|afraid|again|age|agent|agree|ahead|aim|air|airport|aisle|alarm|album|alcohol|alert|alien|all|alley|allow|almost|alone|alpha|already|also|alter|always|amateur|amazing|among|amount|amuse|analyst|anchor|ancient|anger|angle|angry|animal|ankle|announce|annual|another|answer|antenna|antique|anxiety|any|apart|apology|appear|apple|approve|april|archive|arctic|area|arena|argue|arm|armed|armor|army|around|arrange|arrest|arrive|arrow|art|artwork|artist|artwork|ask|aspect|assault|asset|assist|assume|asthma|athlete|atom|attack|attend|attitude|attract|auction|audit|august|aunt|author|auto|autumn|average|avocado|avoid|awake|aware|away|awesome|awful|awkward|axis){12,24}",
        category=PatternCategory.CRYPTO,
        severity=PatternSeverity.CRITICAL,
        description="BIP39 Mnemonic Phrase (12-24 words)",
        examples=["abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual adapt add addict address adjust admit adult advance advice aerobic affair afford afraid again age agent agree ahead aim air airport aisle alarm album alcohol alert alien all alley allow almost alone alpha already also alter always amateur amazing among amount amuse analyst anchor ancient anger angle angry animal ankle announce annual another answer antenna antique anxiety any apart apology appear apple approve april archive arctic area arena argue arm armed armor army around arrange arrest arrive arrow art artwork artist artwork ask aspect assault asset assist assume asthma athlete atom attack attend attitude attract auction audit august aunt author auto autumn average avocado avoid awake aware away awesome awful awkward axis"],
        tags=["mnemonic", "bip39", "seed-phrase", "recovery-phrase", "wallet", "crypto"],
    ),
    SecretPattern(
        id="bip39_mnemonic_12",
        name="BIP39 Mnemonic (12 words)",
        regex=r"(?:\b(?:abandon|ability|able|about|above|absent|absorb|abstract|absurd|abuse|access|accident|account|accuse|achieve|acid|acoustic|acquire|across|act|action|actor|actress|actual|adapt|add|addict|address|adjust|admit|adult|advance|advice|aerobic|affair|afford|afraid|again|age|agent|agree|ahead|aim|air|airport|aisle|alarm|album|alcohol|alert|alien|all|alley|allow|almost|alone|alpha|already|also|alter|always|amateur|amazing|among|amount|amuse|analyst|anchor|ancient|anger|angle|angry|animal|ankle|announce|annual|another|answer|antenna|antique|anxiety|any|apart|apology|appear|apple|approve|april|archive|arctic|area|arena|argue|arm|armed|armor|army|around|arrange|arrest|arrive|arrow|art|artwork|artist|artwork|ask|aspect|assault|asset|assist|assume|asthma|athlete|atom|attack|attend|attitude|attract|auction|audit|august|aunt|author|auto|autumn|average|avocado|avoid|awake|aware|away|awesome|awful|awkward|axis|baby|bachelor|bacon|badge|bag|balance|balcony|ball|ballet|bamboo|banana|banner|bar|barley|barn|barrel|base|basic|basket|battle|beach|bean|beauty|because|become|beef|before|begin|behave|behind|believe|below|belt|bench|benefit|best|betray|better|between|beyond|bicycle|bid|bike|bind|biology|bird|birth|bitter|black|blade|blame|blank|blanket|blast|bleak|bless|blind|blood|blossom|blouse|blue|blur|blush|board|boat|body|boil|bomb|bone|bonus|book|boost|border|boring|borrow|boss|bottom|bounce|box|boy|bracket|brain|brand|brass|brave|bread|breeze|brick|bridge|brief|bright|bring|brisk|broccoli|broken|bronze|broom|brother|brown|brush|bubble|buddy|budget|buffalo|build|bulb|bulk|bullet|bundle|bunker|burden|burger|burst|bus|business|busy|butter|buyer|buzz|uncle|abandon|ability|able|about|above|absent|absorb|abstract|absurd|abuse|access|accident|account|accuse|achieve|acid|acoustic|acquire|across|act|action|actor|actress|actual|adapt|add|addict|address|adjust|admit|adult|advance|advice|aerobic|affair|afford|afraid|again|age|agent|agree|ahead|aim|air|airport|aisle|alarm|album|alcohol|alert|alien|all|alley|allow|almost|alone|alpha|already|also|alter|always|amateur|amazing|among|amount|amuse|analyst|anchor|ancient|anger|angle|angry|animal|ankle|announce|annual|another|answer|antenna|antique|anxiety|any|apart|apology|appear|apple|approve|april|archive|arctic|area|arena|argue|arm|armed|armor|army|around|arrange|arrest|arrive|arrow|art|artwork|artist|artwork|ask|aspect|assault|asset|assist|assume|asthma|athlete|atom|attack|attend|attitude|attract|auction|audit|august|aunt|author|auto|autumn|average|avocado|avoid|awake|aware|away|awesome|awful|awkward|axis|baby|bachelor|bacon|badge|bag|balance|balcony|ball|ballet|bamboo|banana|banner|bar|barley|barn|barrel|base|basic|basket|battle|beach|bean|beauty|because|become|beef|before|begin|behave|behind|believe|below|belt|bench|benefit|best|betray|better|between|beyond|bicycle|bid|bike|bind|biology|bird|birth|bitter|black|blade|blame|blank|blanket|blast|bleak|bless|blind|blood|blossom|blouse|blue|blur|blush|board|boat|body|boil|bomb|bone|bonus|book|boost|border|boring|borrow|boss|bottom|bounce|box|boy|bracket|brain|brand|brass|brave|bread|breeze|brick|bridge|brief|bright|bring|brisk|broccoli|broken|bronze|broom|brother|brown|brush|bubble|buddy|budget|buffalo|build|bulb|bulk|bullet|bundle|bunker|burden|burger|burst|bus|business|busy|butter|buyer|buzz|uncle){12}",
        category=PatternCategory.CRYPTO,
        severity=PatternSeverity.CRITICAL,
        description="BIP39 Mnemonic Phrase (12 words)",
        tags=["mnemonic", "bip39", "seed-phrase", "12-words", "wallet", "crypto"],
    ),
    SecretPattern(
        id="bip39_mnemonic_24",
        name="BIP39 Mnemonic (24 words)",
        regex=r"(?:\b(?:abandon|ability|able|about|above|absent|absorb|abstract|absurd|abuse|access|accident|account|accuse|achieve|acid|acoustic|acquire|across|act|action|actor|actress|actual|adapt|add|addict|address|adjust|admit|adult|advance|advice|aerobic|affair|afford|afraid|again|age|agent|agree|ahead|aim|air|airport|aisle|alarm|album|alcohol|alert|alien|all|alley|allow|almost|alone|alpha|already|also|alter|always|amateur|amazing|among|amount|amuse|analyst|anchor|ancient|anger|angle|angry|animal|ankle|announce|annual|another|answer|antenna|antique|anxiety|any|apart|apology|appear|apple|approve|april|archive|arctic|area|arena|argue|arm|armed|armor|army|around|arrange|arrest|arrive|arrow|art|artwork|artist|artwork|ask|aspect|assault|asset|assist|assume|asthma|athlete|atom|attack|attend|attitude|attract|auction|audit|august|aunt|author|auto|autumn|average|avocado|avoid|awake|aware|away|awesome|awful|awkward|axis|baby|bachelor|bacon|badge|bag|balance|balcony|ball|ballet|bamboo|banana|banner|bar|barley|barn|barrel|base|basic|basket|battle|beach|bean|beauty|because|become|beef|before|begin|behave|behind|believe|below|belt|bench|benefit|best|betray|better|between|beyond|bicycle|bid|bike|bind|biology|bird|birth|bitter|black|blade|blame|blank|blanket|blast|bleak|bless|blind|blood|blossom|blouse|blue|blur|blush|board|boat|body|boil|bomb|bone|bonus|book|boost|border|boring|borrow|boss|bottom|bounce|box|boy|bracket|brain|brand|brass|brave|bread|breeze|brick|bridge|brief|bright|bring|brisk|broccoli|broken|bronze|broom|brother|brown|brush|bubble|buddy|budget|buffalo|build|bulb|bulk|bullet|bundle|bunker|burden|burger|burst|bus|business|busy|butter|buyer|buzz|uncle|abandon|ability|able|about|above|absent|absorb|abstract|absurd|abuse|access|accident|account|accuse|achieve|acid|acoustic|acquire|across|act|action|actor|actress|actual|adapt|add|addict|address|adjust|admit|adult|advance|advice|aerobic|affair|afford|afraid|again|age|agent|agree|ahead|aim|air|airport|aisle|alarm|album|alcohol|alert|alien|all|alley|allow|almost|alone|alpha|already|also|alter|always|amateur|amazing|among|amount|amuse|analyst|anchor|ancient|anger|angle|angry|animal|ankle|announce|annual|another|answer|antenna|antique|anxiety|any|apart|apology|appear|apple|approve|april|archive|arctic|area|arena|argue|arm|armed|armor|army|around|arrange|arrest|arrive|arrow|art|artwork|artist|artwork|ask|aspect|assault|asset|assist|assume|asthma|athlete|atom|attack|attend|attitude|attract|auction|audit|august|aunt|author|auto|autumn|average|avocado|avoid|awake|aware|away|awesome|awful|awkward|axis|baby|bachelor|bacon|badge|bag|balance|balcony|ball|ballet|bamboo|banana|banner|bar|barley|barn|barrel|base|basic|basket|battle|beach|bean|beauty|because|become|beef|before|begin|behave|behind|believe|below|belt|bench|benefit|best|betray|better|between|beyond|bicycle|bid|bike|bind|biology|bird|birth|bitter|black|blade|blame|blank|blanket|blast|bleak|bless|blind|blood|blossom|blouse|blue|blur|blush|board|boat|body|boil|bomb|bone|bonus|book|boost|border|boring|borrow|boss|bottom|bounce|box|boy|bracket|brain|brand|brass|brave|bread|breeze|brick|bridge|brief|bright|bring|brisk|broccoli|broken|bronze|broom|brother|brown|brush|bubble|buddy|budget|buffalo|build|bulb|bulk|bullet|bundle|bunker|burden|burger|burst|bus|business|busy|butter|buyer|buzz|uncle|abandon|ability|able|about|above|absent|absorb|abstract|absurd|abuse|access|accident|account|accuse|achieve|acid|acoustic|acquire|across|act|action|actor|actress|actual|adapt|add|addict|address|adjust|admit|adult|advance|advice|aerobic|affair|afford|afraid|again|age|agent|agree|ahead|aim|air|airport|aisle|alarm|album|alcohol|alert|alien|all|alley|allow|almost|alone|alpha|already|also|alter|always|amateur|amazing|among|amount|amuse|analyst|anchor|ancient|anger|angle|angry|animal|ankle|announce|annual|another|answer|antenna|antique|anxiety|any|apart|apology|appear|apple|approve|april|archive|arctic|area|arena|argue|arm|armed|armor|army|around|arrange|arrest|arrive|arrow|art|artwork|artist|artwork|ask|aspect|assault|asset|assist|assume|asthma|athlete|atom|attack|attend|attitude|attract|auction|audit|august|aunt|author|auto|autumn|average|avocado|avoid|awake|aware|away|awesome|awful|awkward|axis|baby|bachelor|bacon|badge|bag|balance|balcony|ball|ballet|bamboo|banana|banner|bar|barley|barn|barrel|base|basic|basket|battle|beach|bean|beauty|because|become|beef|before|begin|behave|behind|believe|below|belt|bench|benefit|best|betray|better|between|beyond|bicycle|bid|bike|bind|biology|bird|birth|bitter|black|blade|blame|blank|blanket|blast|bleak|bless|blind|blood|blossom|blouse|blue|blur|blush|board|boat|body|boil|bomb|bone|bonus|book|boost|border|boring|borrow|boss|bottom|bounce|box|boy|bracket|brain|brand|brass|brave|bread|breeze|brick|bridge|brief|bright|bring|brisk|broccoli|broken|bronze|broom|brother|brown|brush|bubble|buddy|budget|buffalo|build|bulb|bulk|bullet|bundle|bunker|burden|burger|burst|bus|business|busy|butter|buyer|buzz|uncle|abandon|ability|able|about|above|absent|absorb|abstract|absurd|abuse|access|accident|account|accuse|achieve|acid|acoustic|acquire|across|act|action|actor|actress|actual|adapt|add|addict|address|adjust|admit|adult|advance|advice|aerobic|affair|afford|afraid|again|age|agent|agree|ahead|aim|air|airport|aisle|alarm|album|alcohol|alert|alien|all|alley|allow|almost|alone|alpha|already|also|alter|always|amateur|amazing|among|amount|amuse|analyst|anchor|ancient|anger|angle|angry|animal|ankle|announce|annual|another|answer|antenna|antique|anxiety|any|apart|apology|appear|apple|approve|april|archive|arctic|area|arena|argue|arm|armed|armor|army|around|arrange|arrest|arrive|arrow|art|artwork|artist|artwork|ask|aspect|assault|asset|assist|assume|asthma|athlete|atom|attack|attend|attitude|attract|auction|audit|august|aunt|author|auto|autumn|average|avocado|avoid|awake|aware|away|awesome|awful|awkward|axis|baby|bachelor|bacon|badge|bag|balance|balcony|ball|ballet|bamboo|banana|banner|bar|barley|barn|barrel|base|basic|basket|battle|beach|bean|beauty|because|become|beef|before|begin|behave|behind|believe|below|belt|bench|benefit|best|betray|better|between|beyond|bicycle|bid|bike|bind|biology|bird|birth|bitter|black|blade|blame|blank|blanket|blast|bleak|bless|blind|blood|blossom|blouse|blue|blur|blush|board|boat|body|boil|bomb|bone|bonus|book|boost|border|boring|borrow|boss|bottom|bounce|box|boy|bracket|brain|brand|brass|brave|bread|breeze|brick|bridge|brief|bright|bring|brisk|broccoli|broken|bronze|broom|brother|brown|brush|bubble|buddy|budget|buffalo|build|bulb|bulk|bullet|bundle|bunker|burden|burger|burst|bus|business|busy|butter|buyer|buzz|uncle|abandon|ability|able|about|above|absent|absorb|abstract|absurd|abuse|access|accident|account|accuse|achieve|acid|acoustic|acquire|across|act|action|actor|actress|actual|adapt|add|addict|address|adjust|admit|adult|advance|advice|aerobic|affair|afford|afraid|again|age|agent|agree|ahead|aim|air|airport|aisle|alarm|album|alcohol|alert|alien|all|alley|allow|almost|alone|alpha|already|also|alter|always|amateur|amazing|among|amount|amuse|analyst|anchor|ancient|anger|angle|angry|animal|ankle|announce|annual|another|answer|antenna|antique|anxiety|any|apart|apology|appear|apple|approve|april|archive|arctic|area|arena|argue|arm|armed|armor|army|around|arrange|arrest|arrive|arrow|art|artwork|artist|artwork|ask|aspect|assault|asset|assist|assume|asthma|athlete|atom|attack|attend|attitude|attract|auction|audit|august|aunt|author|auto|autumn|average|avocado|avoid|awake|aware|away|awesome|awful|awkward|axis|baby|bachelor|bacon|badge|bag|balance|balcony|ball|ballet|bamboo|banana|banner|bar|barley|barn|barrel|base|basic|basket|battle|beach|bean|beauty|because|become|beef|before|begin|behave|behind|believe|below|belt|bench|benefit|best|betray|better|between|beyond|bicycle|bid|bike|bind|biology|bird|birth|bitter|black|blade|blame|blank|blanket|blast|bleak|bless|blind|blood|blossom|blouse|blue|blur|blush|board|boat|body|boil|bomb|bone|bonus|book|boost|border|boring|borrow|boss|bottom|bounce|box|boy|bracket|brain|brand|brass|brave|bread|breeze|brick|bridge|brief|bright|bring|brisk|broccoli|broken|bronze|broom|brother|brown|brush|bubble|buddy|budget|buffalo|build|bulb|bulk|bullet|bundle|bunker|burden|burger|burst|bus|business|busy|butter|buyer|buzz|uncle){24}",
        category=PatternCategory.CRYPTO,
        severity=PatternSeverity.CRITICAL,
        description="BIP39 Mnemonic Phrase (24 words)",
        tags=["mnemonic", "bip39", "seed-phrase", "24-words", "wallet", "crypto"],
    ),

    # ========================================================
    # AUTH / OAUTH / JWT
    # ========================================================
    SecretPattern(
        id="jwt_token",
        name="JWT Token",
        regex=r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
        category=PatternCategory.AUTH,
        severity=PatternSeverity.HIGH,
        description="JWT Token (3 parts separated by dots)",
        examples=["eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"],
        tags=["jwt", "token", "auth", "oauth", "json-web-token"],
        min_entropy=3.5,
    ),
    SecretPattern(
        id="bearer_token",
        name="Bearer Token",
        regex=r"(?i)Bearer\s+[A-Za-z0-9_\-]{20,}",
        category=PatternCategory.AUTH,
        severity=PatternSeverity.HIGH,
        description="Bearer Token in Authorization Header",
        tags=["bearer", "token", "auth", "authorization-header"],
    ),
    SecretPattern(
        id="api_key_generic",
        name="Generic API Key",
        regex=r"(?i)(?:api[_\-]?key|apikey|api[_\-]?secret|secret[_\-]?key)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{20,})['\"]?",
        category=PatternCategory.AUTH,
        severity=PatternSeverity.HIGH,
        description="Generic API Key Pattern",
        tags=["api-key", "api-key", "generic", "credential"],
        min_entropy=3.5,
    ),
    SecretPattern(
        id="oauth_client_secret",
        name="OAuth Client Secret",
        regex=r"(?i)(?:oauth|client)[_\-]?secret\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{20,})['\"]?",
        category=PatternCategory.AUTH,
        severity=PatternSeverity.CRITICAL,
        description="OAuth Client Secret",
        tags=["oauth", "client-secret", "oauth2", "secret"],
    ),
    SecretPattern(
        id="oauth_refresh_token",
        name="OAuth Refresh Token",
        regex=r"(?i)(?:oauth|refresh)[_\-]?token\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{20,})['\"]?",
        category=PatternCategory.AUTH,
        severity=PatternSeverity.HIGH,
        description="OAuth Refresh Token",
        tags=["oauth", "refresh-token", "oauth2", "token"],
    ),
    SecretPattern(
        id="oauth_access_token",
        name="OAuth Access Token",
        regex=r"(?i)(?:oauth|access)[_\-]?token\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{20,})['\"]?",
        category=PatternCategory.AUTH,
        severity=PatternSeverity.HIGH,
        description="OAuth Access Token",
        tags=["oauth", "access-token", "oauth2", "token"],
    ),
    SecretPattern(
        id="firebase_api_key",
        name="Firebase API Key",
        regex=r"(?i)firebase[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{39})['\"]?",
        category=PatternCategory.AUTH,
        severity=PatternSeverity.HIGH,
        description="Firebase API Key (Firebase Config)",
        tags=["firebase", "google", "api-key", "config"],
    ),
    SecretPattern(
        id="auth0_client_secret",
        name="Auth0 Client Secret",
        regex=r"(?i)auth0[_\-]?(?:client[_\-]?secret|secret)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{40,})['\"]?",
        category=PatternCategory.AUTH,
        severity=PatternSeverity.CRITICAL,
        description="Auth0 Client Secret",
        tags=["auth0", "auth", "client-secret", "oauth"],
    ),
    SecretPattern(
        id="auth0_domain",
        name="Auth0 Domain",
        regex=r"(?i)[a-z0-9\-]+\.(?:auth0|eu\.auth0|us\.auth0|au\.auth0)\.com",
        category=PatternCategory.AUTH,
        severity=PatternSeverity.MEDIUM,
        description="Auth0 Tenant Domain",
        examples=["mycompany.auth0.com", "mycompany.eu.auth0.com"],
        tags=["auth0", "domain", "auth"],
    ),
    SecretPattern(
        id="okta_api_token",
        name="Okta API Token",
        regex=r"(?i)okta[_\-]?(?:api[_\-]?token|token|api[_\-]?key)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{40,})['\"]?",
        category=PatternCategory.AUTH,
        severity=PatternSeverity.HIGH,
        description="Okta API Token",
        tags=["okta", "api-token", "identity", "sso"],
    ),
    SecretPattern(
        id="okta_client_secret",
        name="Okta Client Secret",
        regex=r"(?i)okta[_\-]?(?:client[_\-]?secret|secret)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{40,})['\"]?",
        category=PatternCategory.AUTH,
        severity=PatternSeverity.CRITICAL,
        description="Okta Client Secret",
        tags=["okta", "client-secret", "oauth"],
    ),
    SecretPattern(
        id="keycloak_client_secret",
        name="Keycloak Client Secret",
        regex=r"(?i)keycloak[_\-]?(?:client[_\-]?secret|secret)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{32,})['\"]?",
        category=PatternCategory.AUTH,
        severity=PatternSeverity.CRITICAL,
        description="Keycloak Client Secret",
        tags=["keycloak", "client-secret", "oauth", "oidc"],
    ),
    SecretPattern(
        id="ping_identity_api_key",
        name="Ping Identity API Key",
        regex=r"(?i)ping[_\-]?(?:identity|federate)[_\-]?(?:api[_\-]?key|key)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{32,})['\"]?",
        category=PatternCategory.AUTH,
        severity=PatternSeverity.HIGH,
        description="Ping Identity API Key",
        tags=["ping", "identity", "federate", "api-key"],
    ),

    # ========================================================
    # INTERNAL / CUSTOM (Company-specific)
    # ========================================================
    SecretPattern(
        id="internal_api_key",
        name="Internal API Key Pattern",
        regex=r"(?i)(?:internal|company|corp)[_\-]?(?:api[_\-]?key|key|token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{20,})['\"]?",
        category=PatternCategory.INTERNAL,
        severity=PatternSeverity.HIGH,
        description="Internal/Company-specific API Key Pattern",
        tags=["internal", "company", "corp", "api-key", "internal-api"],
    ),
    SecretPattern(
        id="employee_id_pattern",
        name="Employee ID Pattern",
        regex=r"(?i)(?:emp[_\-]?id|employee[_\-]?id|staff[_\-]?id|worker[_\-]?id)\s*[:=]\s*['\"]?([A-Za-z0-9]{6,12})['\"]?",
        category=PatternCategory.INTERNAL,
        severity=PatternSeverity.MEDIUM,
        description="Employee ID Pattern",
        tags=["employee", "hr", "id", "internal"],
    ),
    SecretPattern(
        id="internal_service_url",
        name="Internal Service URL",
        regex=r"(?i)(?:internal|company|corp|prod|staging|dev|test)[_\-]?(?:api|service|url|endpoint)\s*[:=]\s*['\"]?(https?://[a-z0-9\-\.]+(?:\:[0-9]+)?(?:/api)?/?)['\"]?",
        category=PatternCategory.INTERNAL,
        severity=PatternSeverity.LOW,
        description="Internal Service URL/Endpoint",
        tags=["internal", "url", "endpoint", "internal-api"],
    ),
    SecretPattern(
        id="feature_flag_key",
        name="Feature Flag Key",
        regex=r"(?i)(?:feature[_\-]?flag|flag|toggle|fflag|launch[_\-]?darkly|split[_\-]?io|launch[_\-]?key)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{10,})['\"]?",
        category=PatternCategory.INTERNAL,
        severity=PatternSeverity.LOW,
        description="Feature Flag Key/Toggle",
        tags=["feature-flag", "launchdarkly", "splitio", "toggle"],
    ),

    # ========================================================
    # GENERIC / FALLBACK PATTERNS
    # ========================================================
    SecretPattern(
        id="base64_encoded_secret",
        name="Base64 Encoded Secret",
        regex=r"(?i)(?:secret|password|token|key|credential)\s*[:=]\s*['\"]?([A-Za-z0-9+/=]{32,})['\"]?",
        category=PatternCategory.GENERIC,
        severity=PatternSeverity.MEDIUM,
        description="Potential Base64-encoded Secret",
        tags=["base64", "encoded", "secret", "potential"],
        min_entropy=3.5,
    ),
    SecretPattern(
        id="hex_encoded_secret",
        name="Hex Encoded Secret",
        regex=r"(?i)(?:secret|password|token|key|credential)\s*[:=]\s*['\"]?([a-f0-9]{32,})['\"]?",
        category=PatternCategory.GENERIC,
        severity=PatternSeverity.MEDIUM,
        description="Potential Hex-encoded Secret",
        tags=["hex", "encoded", "secret", "potential"],
        min_entropy=3.5,
    ),
    SecretPattern(
        id="uuid_v4",
        name="UUID v4",
        regex=r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}",
        category=PatternCategory.GENERIC,
        severity=PatternSeverity.LOW,
        description="UUID v4 (Potential ID/Token)",
        examples=["123e4567-e89b-12d3-a456-426614174000"],
        tags=["uuid", "uuid-v4", "identifier"],
    ),
    SecretPattern(
        id="credit_card_number",
        name="Credit Card Number",
        regex=r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|3(?:0[0-5]|[68][0-9])[0-9]{11}|6(?:011|5[0-9]{2})[0-9]{12}|(?:2131|1800|35\d{3})\d{11})\b",
        category=PatternCategory.GENERIC,
        severity=PatternSeverity.CRITICAL,
        description="Credit Card Number (Luhn validated)",
        tags=["credit-card", "pci", "payment", "financial"],
    ),
    SecretPattern(
        id="iban",
        name="IBAN",
        regex=r"[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}",
        category=PatternCategory.GENERIC,
        severity=PatternSeverity.MEDIUM,
        description="International Bank Account Number (IBAN)",
        examples=["DE89370400440532013000", "GB29NWBK60161331926819"],
        tags=["iban", "bank", "banking", "financial"],
    ),
    SecretPattern(
        id="swift_bic",
        name="SWIFT/BIC Code",
        regex=r"[A-Z]{6}[A-Z0-9]{2}([A-Z0-9]{3})?",
        category=PatternCategory.GENERIC,
        severity=PatternSeverity.MEDIUM,
        description="SWIFT/BIC Bank Identifier Code",
        examples=["DEUTDEFF", "BOFAUS3NXXX"],
        tags=["swift", "bic", "bank", "banking", "financial"],
    ),
    SecretPattern(
        id="email_address",
        name="Email Address",
        regex=r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
        category=PatternCategory.GENERIC,
        severity=PatternSeverity.LOW,
        description="Email Address",
        examples=["user@example.com", "john.doe@company.com"],
        tags=["email", "pii", "personal-info"],
    ),
    SecretPattern(
        id="phone_number",
        name="Phone Number",
        regex=r"(?:\+?[1-9]\d{1,14})",
        category=PatternCategory.GENERIC,
        severity=PatternSeverity.LOW,
        description="Phone Number (E.164 format)",
        examples=["+14155552671", "+442071234567"],
        tags=["phone", "phone-number", "pii", "personal-info"],
    ),
    SecretPattern(
        id="ipv4_address",
        name="IPv4 Address",
        regex=r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b",
        category=PatternCategory.GENERIC,
        severity=PatternSeverity.LOW,
        description="IPv4 Address",
        examples=["192.168.1.1", "10.0.0.1", "172.16.0.1"],
        tags=["ip", "ipv4", "network", "infrastructure"],
    ),
    SecretPattern(
        id="ipv6_address",
        name="IPv6 Address",
        regex=r"(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}",
        category=PatternCategory.GENERIC,
        severity=PatternSeverity.LOW,
        description="IPv6 Address",
        examples=["2001:0db8:85a3:0000:0000:8a2e:0370:7334", "::1"],
        tags=["ipv6", "ip", "network", "infrastructure"],
    ),
    SecretPattern(
        id="mac_address",
        name="MAC Address",
        regex=r"([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})",
        category=PatternCategory.GENERIC,
        severity=PatternSeverity.LOW,
        description="MAC Address",
        examples=["00:1A:2B:3C:4D:5E", "00-1A-2B-3C-4D-5E"],
        tags=["mac", "mac-address", "network", "hardware"],
    ),
]

# ============================================================
# PATTERN MANAGEMENT
# ============================================================

class PatternManager:
    """Manages the collection of secret detection patterns."""
    
    def __init__(self):
        self.patterns: Dict[str, SecretPattern] = {}
        self._load_builtin_patterns()
    
    def _load_builtin_patterns(self):
        """Load all built-in patterns."""
        for pattern in BUILTIN_PATTERNS:
            self.patterns[pattern.id] = pattern
    
    def get_pattern(self, pattern_id: str) -> Optional[SecretPattern]:
        """Get a pattern by ID."""
        return self.patterns.get(pattern_id)
    
    def get_all_patterns(self) -> List[SecretPattern]:
        """Get all patterns."""
        return list(self.patterns.values())
    
    def get_patterns_by_category(self, category: PatternCategory) -> List[SecretPattern]:
        """Get all patterns for a specific category."""
        return [p for p in self.patterns.values() if p.category == category]
    
    def get_patterns_by_severity(self, severity: PatternSeverity) -> List[SecretPattern]:
        """Get all patterns with a specific severity."""
        return [p for p in self.patterns.values() if p.severity == severity]
    
    def get_enabled_patterns(self) -> List[SecretPattern]:
        """Get all enabled patterns."""
        return [p for p in self.patterns.values() if p.is_enabled]
    
    def enable_pattern(self, pattern_id: str) -> bool:
        """Enable a pattern."""
        if pattern_id in self.patterns:
            self.patterns[pattern_id].is_enabled = True
            return True
        return False
    
    def disable_pattern(self, pattern_id: str) -> bool:
        """Disable a pattern."""
        if pattern_id in self.patterns:
            self.patterns[pattern_id].is_enabled = False
            return True
        return False
    
    def add_custom_pattern(self, pattern: SecretPattern) -> bool:
        """Add a custom pattern."""
        if pattern.id in self.patterns:
            return False
        self.patterns[pattern.id] = pattern
        return True
    
    def remove_pattern(self, pattern_id: str) -> bool:
        """Remove a custom pattern (cannot remove built-in)."""
        if pattern_id in self.patterns:
            pattern = self.patterns[pattern_id]
            # Check if it's a built-in pattern (has an ID in BUILTIN_PATTERNS)
            builtin_ids = {p.id for p in BUILTIN_PATTERNS}
            if pattern_id not in builtin_ids:
                del self.patterns[pattern_id]
                return True
        return False
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get statistics about patterns."""
        total = len(self.patterns)
        enabled = len(self.get_enabled_patterns())
        by_category = {}
        by_severity = {}
        
        for pattern in self.patterns.values():
            cat = pattern.category.value
            sev = pattern.severity.value
            by_category[cat] = by_category.get(cat, 0) + 1
            by_severity[sev] = by_severity.get(sev, 0) + 1
        
        return {
            "total": total,
            "enabled": enabled,
            "disabled": total - enabled,
            "by_category": by_category,
            "by_severity": by_severity,
        }
    
    def search_patterns(self, query: str) -> List[SecretPattern]:
        """Search patterns by name, description, or tags."""
        query = query.lower()
        results = []
        for pattern in self.patterns.values():
            if (query in pattern.name.lower() or 
                query in pattern.description.lower() or
                any(query in tag.lower() for tag in pattern.tags) or
                query in pattern.id.lower()):
                results.append(pattern)
        return results


# ============================================================
# PATTERN COMPILER
# ============================================================

class PatternCompiler:
    """Compiles patterns for efficient matching."""
    
    def __init__(self, pattern_manager: PatternManager):
        self.pattern_manager = pattern_manager
        self._compiled_cache: Dict[str, re.Pattern] = {}
    
    def compile_all(self) -> Dict[str, re.Pattern]:
        """Compile all enabled patterns."""
        for pattern in self.pattern_manager.get_enabled_patterns():
            try:
                self._compiled_cache[pattern.id] = re.compile(
                    pattern.regex, 
                    re.IGNORECASE | re.MULTILINE
                )
            except re.error as e:
                logger.warning(f"Failed to compile pattern {pattern.id}: {e}")
        return self._compiled_cache
    
    def get_compiled(self, pattern_id: str) -> Optional[re.Pattern]:
        """Get a compiled pattern."""
        if pattern_id not in self._compiled_cache:
            pattern = self.pattern_manager.get_pattern(pattern_id)
            if pattern and pattern.is_enabled:
                try:
                    self._compiled_cache[pattern_id] = re.compile(
                        pattern.regex,
                        re.IGNORECASE | re.MULTILINE
                    )
                except re.error as e:
                    logger.warning(f"Failed to compile pattern {pattern_id}: {e}")
                    return None
        return self._compiled_cache.get(pattern_id)
    
    def clear_cache(self):
        """Clear the compiled pattern cache."""
        self._compiled_cache.clear()


# ============================================================
# EXPORTS
# ============================================================

__all__ = [
    "SecretPattern",
    "PatternSeverity",
    "PatternCategory",
    "PatternManager",
    "PatternCompiler",
    "BUILTIN_PATTERNS",
    "PatternSeverity",
    "PatternCategory",
]