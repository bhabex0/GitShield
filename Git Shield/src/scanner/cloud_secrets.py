"""
Cloud Secret Scanning - GitShield Enterprise
Scans AWS Secrets Manager, GCP Secret Manager, Azure Key Vault for exposed secrets.
"""
import os
import re
import json
import logging
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime, timezone
from abc import ABC, abstractmethod

try:
    import boto3
    from botocore.exceptions import NoCredentialsError, PartialCredentialsError
except ImportError:
    boto3 = None

try:
    from google.cloud import secretmanager
    from google.oauth2 import service_account
except ImportError:
    secretmanager = None
    service_account = None

try:
    from azure.keyvault.secrets import SecretClient
    from azure.identity import DefaultAzureCredential, ClientSecretCredential
except ImportError:
    SecretClient = None
    DefaultAzureCredential = None
    ClientSecretCredential = None

logger = logging.getLogger(__name__)


@dataclass
class CloudSecret:
    """Represents a secret found in cloud provider."""
    provider: str  # aws, gcp, azure
    secret_name: str
    secret_value: str
    region: Optional[str] = None
    project_id: Optional[str] = None
    subscription_id: Optional[str] = None
    resource_group: Optional[str] = None
    secret_type: str = "generic"  # api_key, password, certificate, etc.
    risk_level: str = "medium"
    metadata: Dict[str, Any] = field(default_factory=dict)
    discovered_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class CloudProviderScanner(ABC):
    """Abstract base class for cloud provider secret scanning."""

    @abstractmethod
    def scan_secrets(self) -> List[CloudSecret]:
        """Scan for secrets in the cloud provider."""
        pass

    @abstractmethod
    def authenticate(self) -> bool:
        """Authenticate with the cloud provider."""
        pass

    @abstractmethod
    def list_secrets(self) -> List[Dict[str, Any]]:
        """List all secrets in the cloud provider."""
        pass

    @abstractmethod
    def get_secret_value(self, secret_name: str) -> Optional[str]:
        """Get the value of a specific secret."""
        pass


class AWSSecretsScanner(CloudProviderScanner):
    """AWS Secrets Manager and Parameter Store scanner."""

    def __init__(self, region: str = "us-east-1", profile: Optional[str] = None):
        self.region = region
        self.profile = profile
        self.session = None
        self.secrets_client = None
        self.ssm_client = None

    def authenticate(self) -> bool:
        """Authenticate with AWS using boto3."""
        try:
            import boto3
            from botocore.exceptions import NoCredentialsError, PartialCredentialsError

            if self.profile:
                self.session = boto3.Session(profile_name=self.profile, region_name=self.region)
            else:
                self.session = boto3.Session(region_name=self.region)

            self.secrets_client = self.session.client('secretsmanager')
            self.ssm_client = self.session.client('ssm')

            # Test credentials
            self.secrets_client.list_secrets(MaxResults=1)
            self.ssm_client.describe_parameters(MaxResults=1)

            logger.info(f"AWS authentication successful (region: {self.region})")
            return True

        except (NoCredentialsError, PartialCredentialsError) as e:
            logger.error(f"AWS credentials error: {e}")
            return False
        except Exception as e:
            logger.error(f"AWS authentication failed: {e}")
            return False

    def list_secrets(self) -> List[Dict[str, Any]]:
        """List all secrets in AWS Secrets Manager and Parameter Store."""
        secrets = []

        try:
            # Secrets Manager
            paginator = self.secrets_client.get_paginator('list_secrets')
            for page in paginator.paginate():
                for secret in page.get('SecretList', []):
                    secrets.append({
                        'name': secret['Name'],
                        'arn': secret['ARN'],
                        'type': 'secretsmanager',
                        'description': secret.get('Description', ''),
                        'last_changed': secret.get('LastChangedDate'),
                        'tags': secret.get('Tags', []),
                        'kms_key_id': secret.get('KmsKeyId'),
                    })

            # Parameter Store (SecureString parameters)
            paginator = self.ssm_client.get_paginator('describe_parameters')
            for page in paginator.paginate(
                ParameterFilters=[{'Key': 'Type', 'Values': ['SecureString']}]
            ):
                for param in page.get('Parameters', []):
                    secrets.append({
                        'name': param['Name'],
                        'type': 'parameter_store',
                        'description': param.get('Description', ''),
                        'last_modified': param.get('LastModifiedDate'),
                        'tier': param.get('Tier'),
                        'key_id': param.get('KeyId'),
                    })

        except Exception as e:
            logger.error(f"Error listing AWS secrets: {e}")

        return secrets

    def get_secret_value(self, secret_name: str, source: str = 'secretsmanager') -> Optional[str]:
        """Get the value of a secret from AWS."""
        try:
            if source == 'secretsmanager':
                response = self.secrets_client.get_secret_value(SecretId=secret_name)
                if 'SecretString' in response:
                    return response['SecretString']
                else:
                    return response['SecretBinary'].decode('utf-8')
            else:
                response = self.ssm_client.get_parameter(
                    Name=secret_name, WithDecryption=True
                )
                return response['Parameter']['Value']
        except Exception as e:
            logger.error(f"Error getting secret value for {secret_name}: {e}")
            return None

    def scan_secrets(self) -> List[CloudSecret]:
        """Scan AWS secrets for exposed credentials."""
        findings = []

        if not self.authenticate():
            return findings

        secrets = self.list_secrets()

        for secret in secrets:
            try:
                secret_value = self.get_secret_value(
                    secret['name'],
                    secret.get('type', 'secretsmanager')
                )

                if not secret_value:
                    continue

                # Use the main detector to find secrets in the secret value
                from ..detector import detect_text
                from ..rules import builtin_rules
                from ..main import load_config

                config = load_config("src/config.example.yaml")
                rules = config.get("detection", {}).get("rules", [])
                rules = builtin_rules("src/config.example.yaml") + rules

                detections = detect_text(secret_value, secret['name'], rules, [])

                for det in detections:
                    findings.append(CloudSecret(
                        provider="aws",
                        secret_name=secret['name'],
                        secret_value=secret_value,
                        secret_type=det['category'],
                        severity=det['severity'],
                        rule_id=det['rule_id'],
                        rule_name=det['rule_name'],
                        evidence=det['evidence_redacted'],
                        region=self.region,
                        metadata={
                            'source': secret.get('type', 'secretsmanager'),
                            'arn': secret.get('arn'),
                            'description': secret.get('description', ''),
                            'tags': secret.get('tags', []),
                        }
                    ))

            except Exception as e:
                logger.error(f"Error scanning AWS secret {secret['name']}: {e}")

        return findings


class GCPSecretsScanner(CloudProviderScanner):
    """GCP Secret Manager scanner."""

    def __init__(self, project_id: str, credentials_path: Optional[str] = None):
        self.project_id = project_id
        self.credentials_path = credentials_path
        self.client = None

    def authenticate(self) -> bool:
        """Authenticate with GCP."""
        try:
            from google.cloud import secretmanager
            from google.oauth2 import service_account

            if self.credentials_path:
                credentials = service_account.Credentials.from_service_account_file(
                    self.credentials_path
                )
                self.client = secretmanager.SecretManagerServiceClient(credentials=credentials)
            else:
                self.client = secretmanager.SecretManagerServiceClient()

            # Test authentication
            parent = f"projects/{self.project_id}"
            list(self.client.list_secrets(request={"parent": parent, "page_size": 1}))

            logger.info(f"GCP authentication successful (project: {self.project_id})")
            return True

        except Exception as e:
            logger.error(f"GCP authentication failed: {e}")
            return False

    def list_secrets(self) -> List[Dict[str, Any]]:
        """List all secrets in GCP Secret Manager."""
        secrets = []
        try:
            parent = f"projects/{self.project_id}"
            for secret in self.client.list_secrets(request={"parent": parent}):
                secrets.append({
                    'name': secret.name.split('/')[-1],
                    'full_name': secret.name,
                    'replication': secret.replication,
                    'create_time': secret.create_time,
                    'labels': dict(secret.labels) if secret.labels else {},
                })
        except Exception as e:
            logger.error(f"Error listing GCP secrets: {e}")
        return secrets

    def get_secret_value(self, secret_name: str, version: str = "latest") -> Optional[str]:
        """Get secret value from GCP Secret Manager."""
        try:
            name = f"projects/{self.project_id}/secrets/{secret_name}/versions/{version}"
            response = self.client.access_secret_version(request={"name": name})
            return response.payload.data.decode('utf-8')
        except Exception as e:
            logger.error(f"Error getting GCP secret value: {e}")
            return None

    def scan_secrets(self) -> List[CloudSecret]:
        """Scan GCP secrets for exposed credentials."""
        findings = []

        if not self.authenticate():
            return findings

        secrets = self.list_secrets()

        for secret in secrets:
            try:
                secret_value = self.get_secret_value(secret['name'])
                if not secret_value:
                    continue

                from ..detector import detect_text
                from ..rules import builtin_rules
                from ..main import load_config

                config = load_config("src/config.example.yaml")
                rules = config.get("detection", {}).get("rules", [])
                rules = builtin_rules("src/config.example.yaml") + rules

                detections = detect_text(secret_value, secret['name'], rules, [])

                for det in detections:
                    findings.append(CloudSecret(
                        provider="gcp",
                        secret_name=secret['name'],
                        secret_value=secret_value,
                        secret_type=det['category'],
                        severity=det['severity'],
                        rule_id=det['rule_id'],
                        rule_name=det['rule_name'],
                        evidence=det['evidence_redacted'],
                        project_id=self.project_id,
                        metadata={
                            'labels': secret.get('labels', {}),
                            'replication': secret.get('replication'),
                        }
                    ))

            except Exception as e:
                logger.error(f"Error scanning GCP secret {secret['name']}: {e}")

        return findings


class AzureKeyVaultScanner(CloudProviderScanner):
    """Azure Key Vault scanner."""

    def __init__(self, vault_url: str, credential=None):
        self.vault_url = vault_url.rstrip('/')
        self.credential = credential
        self.client = None

    def authenticate(self) -> bool:
        """Authenticate with Azure Key Vault."""
        try:
            from azure.keyvault.secrets import SecretClient
            from azure.identity import DefaultAzureCredential, ClientSecretCredential

            if self.credential:
                self.client = SecretClient(vault_url=self.vault_url, credential=self.credential)
            else:
                self.client = SecretClient(vault_url=self.vault_url, credential=DefaultAzureCredential())

            # Test authentication
            list(self.client.list_properties_of_secrets(max_page_size=1))

            logger.info(f"Azure Key Vault authentication successful")
            return True

        except Exception as e:
            logger.error(f"Azure Key Vault authentication failed: {e}")
            return False

    def list_secrets(self) -> List[Dict[str, Any]]:
        """List all secrets in Azure Key Vault."""
        secrets = []
        try:
            for secret_prop in self.client.list_properties_of_secrets():
                secrets.append({
                    'name': secret_prop.name,
                    'vault_url': self.vault_url,
                    'version': secret_prop.version,
                    'enabled': secret_prop.enabled,
                    'created_on': secret_prop.created_on,
                    'tags': secret_prop.tags,
                })
        except Exception as e:
            logger.error(f"Error listing Azure Key Vault secrets: {e}")
        return secrets

    def get_secret_value(self, secret_name: str, version: str = "") -> Optional[str]:
        """Get secret value from Azure Key Vault."""
        try:
            secret = self.client.get_secret(secret_name, version=version)
            return secret.value
        except Exception as e:
            logger.error(f"Error getting Azure secret value: {e}")
            return None

    def scan_secrets(self) -> List[CloudSecret]:
        """Scan Azure Key Vault secrets for exposed credentials."""
        findings = []

        if not self.authenticate():
            return findings

        secrets = self.list_secrets()

        for secret in secrets:
            try:
                secret_value = self.get_secret_value(secret['name'])
                if not secret_value:
                    continue

                from ..detector import detect_text
                from ..rules import builtin_rules
                from ..main import load_config

                config = load_config("src/config.example.yaml")
                rules = config.get("detection", {}).get("rules", [])
                rules = builtin_rules("src/config.example.yaml") + rules

                detections = detect_text(secret_value, secret['name'], rules, [])

                for det in detections:
                    findings.append(CloudSecret(
                        provider="azure",
                        secret_name=secret['name'],
                        secret_value=secret_value,
                        secret_type=det['category'],
                        severity=det['severity'],
                        rule_id=det['rule_id'],
                        rule_name=det['rule_name'],
                        evidence=det['evidence_redacted'],
                        metadata={
                            'vault_url': self.vault_url,
                            'version': secret.get('version'),
                            'tags': secret.get('tags'),
                        }
                    ))

            except Exception as e:
                logger.error(f"Error scanning Azure secret {secret['name']}: {e}")

        return findings


class CloudSecretsOrchestrator:
    """Orchestrates scanning across all cloud providers."""

    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.scanners = []
        self._init_scanners()

    def _init_scanners(self):
        """Initialize cloud provider scanners based on config."""
        cloud_config = self.config.get("cloud_scanning", {})

        # AWS
        if cloud_config.get("aws", {}).get("enabled", False):
            aws_config = cloud_config["aws"]
            self.scanners.append(AWSSecretsScanner(
                region=aws_config.get("region", "us-east-1"),
                profile=aws_config.get("profile")
            ))

        # GCP
        if cloud_config.get("gcp", {}).get("enabled", False):
            gcp_config = cloud_config["gcp"]
            self.scanners.append(GCPSecretsScanner(
                project_id=gcp_config.get("project_id"),
                credentials_path=gcp_config.get("credentials_path")
            ))

        # Azure
        if cloud_config.get("azure", {}).get("enabled", False):
            azure_config = cloud_config["azure"]
            from azure.identity import DefaultAzureCredential, ClientSecretCredential

            if azure_config.get("client_id") and azure_config.get("client_secret"):
                from azure.identity import ClientSecretCredential
                credential = ClientSecretCredential(
                    tenant_id=azure_config["tenant_id"],
                    client_id=azure_config["client_id"],
                    client_secret=azure_config["client_secret"]
                )
            else:
                from azure.identity import DefaultAzureCredential
                credential = DefaultAzureCredential()

            self.scanners.append(AzureKeyVaultScanner(
                vault_url=azure_config["vault_url"],
                credential=credential
            ))

    def scan_all(self) -> List[CloudSecret]:
        """Scan all configured cloud providers."""
        all_findings = []

        for scanner in self.scanners:
            logger.info(f"Scanning {scanner.__class__.__name__}...")
            try:
                findings = scanner.scan_secrets()
                logger.info(f"Found {len(findings)} potential secrets in {scanner.__class__.__name__}")
                all_findings.extend(findings)
            except Exception as e:
                logger.error(f"Error scanning with {scanner.__class__.__name__}: {e}")

        return all_findings

    def scan_provider(self, provider: str) -> List[CloudSecret]:
        """Scan a specific cloud provider."""
        for scanner in self.scanners:
            if scanner.__class__.__name__.lower().startswith(provider.lower()):
                return scanner.scan_secrets()
        return []


def create_cloud_orchestrator(config_path: str = "src/config.example.yaml") -> CloudSecretsOrchestrator:
    """Factory function to create cloud orchestrator."""
    from ..main import load_config
    config = load_config(config_path)
    return CloudSecretsOrchestrator(config)
