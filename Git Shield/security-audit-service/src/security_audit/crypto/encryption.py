"""
Encryption utilities for Security Audit Service.

Provides:
- Field-level encryption (AES-256-GCM)
- Key derivation and management
- TLS configuration
- Key rotation support
"""

from __future__ import annotations

import base64
import logging
import os
import secrets
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import serialization as crypto_serialization

from security_audit.core.config import Config

logger = logging.getLogger(__name__)


@dataclass
class EncryptedData:
    """Container for encrypted data with metadata."""
    ciphertext: bytes
    nonce: bytes
    tag: bytes
    algorithm: str = "AES-256-GCM"
    key_id: Optional[str] = None


class FieldEncryption:
    """
    Field-level encryption using AES-256-GCM.
    
    Provides authenticated encryption for sensitive fields
    like IP hashes, user agents, and sensitive metadata.
    """
    
    def __init__(self, config: Config):
        self.config = config
        self.enabled = config.encryption.field_encryption.get("enabled", True)
        self.algorithm = config.encryption.field_encryption.get("algorithm", "AES-256-GCM")
        self.key_derivation = config.encryption.field_encryption.get("key_derivation", "PBKDF2")
        self.iterations = config.encryption.field_encryption.get("iterations", 100000)
        
        # Encrypted fields that should be encrypted at rest
        self.encrypted_fields = set(
            config.encryption.field_encryption.get("encrypted_fields", [
                "request_body", "response_body", "headers",
                "ip_hash", "user_agent_hash",
            ])
        )
        
        # Master key (in production, fetch from KMS/HSM)
        self._master_key: Optional[bytes] = None
        self._key_id: Optional[str] = None
    
    def initialize(self, master_key: Optional[bytes] = None, key_id: Optional[str] = None):
        """Initialize encryption with master key."""
        if master_key:
            self._master_key = master_key
        else:
            # In production, fetch from KMS/HSM
            # For development, derive from environment
            self._master_key = self._derive_master_key()
        
        self._key_id = key_id or "default"
        logger.info("Field encryption initialized")
    
    def _derive_master_key(self) -> bytes:
        """Derive master key from environment."""
        import hashlib
        master_secret = os.environ.get(
            "FIELD_ENCRYPTION_MASTER_KEY",
            "dev-master-key-change-in-production"
        )
        salt = b"security-audit-service-salt"
        
        return hashlib.pbkdf2_hmac(
            'sha256',
            master_secret.encode(),
            salt,
            100000,
            dklen=32
        )
    
    def _get_aesgcm(self) -> AESGCM:
        """Get AES-GCM cipher instance."""
        if not self._master_key:
            raise RuntimeError("Encryption not initialized")
        return AESGCM(self._master_key)
    
    def encrypt(self, plaintext: str, associated_data: Optional[bytes] = None) -> EncryptedData:
        """
        Encrypt a string value.
        
        Args:
            plaintext: String to encrypt
            associated_data: Additional authenticated data (not encrypted)
            
        Returns:
            EncryptedData container
        """
        if not self.enabled:
            # Return plaintext with marker
            return EncryptedData(
                ciphertext=plaintext.encode(),
                nonce=b"",
                tag=b"",
                algorithm="plaintext",
            )
        
        aesgcm = self._get_aesgcm()
        nonce = secrets.token_bytes(12)  # 96-bit nonce for GCM
        
        # Encrypt
        ciphertext = aesgcm.encrypt(
            nonce,
            plaintext.encode('utf-8'),
            associated_data,
        )
        
        # AESGCM returns ciphertext + tag combined
        ciphertext_with_tag = ciphertext
        tag = ciphertext[-16:]
        ciphertext_only = ciphertext[:-16]
        
        return EncryptedData(
            ciphertext=ciphertext_only,
            nonce=nonce,
            tag=tag,
            algorithm="AES-256-GCM",
            key_id=self._key_id,
        )
    
    def decrypt(self, encrypted_data: EncryptedData, associated_data: Optional[bytes] = None) -> str:
        """
        Decrypt encrypted data.
        
        Args:
            encrypted_data: EncryptedData container
            associated_data: Additional authenticated data
            
        Returns:
            Decrypted plaintext string
        """
        if not self.enabled:
            if encrypted_data.algorithm == "plaintext":
                return encrypted_data.ciphertext.decode()
            raise ValueError("Encryption disabled but data is encrypted")
        
        if encrypted_data.algorithm == "plaintext":
            return encrypted_data.ciphertext.decode()
        
        if encrypted_data.algorithm != "AES-256-GCM":
            raise ValueError(f"Unsupported algorithm: {encrypted_data.algorithm}")
        
        aesgcm = self._get_aesgcm()
        
        # Reconstruct ciphertext with tag
        ciphertext = encrypted_data.ciphertext + encrypted_data.tag
        
        plaintext = aesgcm.decrypt(
            encrypted_data.nonce,
            ciphertext,
            associated_data,
        )
        
        return plaintext.decode('utf-8')
    
    def encrypt_field(self, field_name: str, value: str) -> str:
        """
        Encrypt a field value if it's in the encrypted fields list.
        
        Args:
            field_name: Name of the field
            value: Value to encrypt
            
        Returns:
            Encrypted value (base64 encoded) or original if not in encrypted fields
        """
        if field_name not in self.encrypted_fields:
            return value
        
        encrypted = self.encrypt(value)
        # Return as base64 encoded JSON
        import json
        data = {
            "ciphertext": encrypted.ciphertext.hex(),
            "nonce": encrypted.nonce.hex(),
            "tag": encrypted.tag.hex(),
            "algorithm": encrypted.algorithm,
            "key_id": encrypted.key_id,
        }
        return json.dumps(data)
    
    def decrypt_field(self, field_name: str, value: str) -> str:
        """
        Decrypt a field value if it's encrypted.
        
        Args:
            field_name: Name of the field
            value: Encrypted value (JSON string) or plaintext
            
        Returns:
            Decrypted value
        """
        if field_name not in self.encrypted_fields:
            return value
        
        try:
            import json
            data = json.loads(value)
            encrypted = EncryptedData(
                ciphertext=bytes.fromhex(data["ciphertext"]),
                nonce=bytes.fromhex(data["nonce"]),
                tag=bytes.fromhex(data["tag"]),
                algorithm=data.get("algorithm", "AES-256-GCM"),
                key_id=data.get("key_id"),
            )
            return self.decrypt(encrypted)
        except (json.JSONDecodeError, KeyError, ValueError):
            # Not encrypted, return as-is
            return value
    
    def rotate_key(self, new_master_key: bytes) -> None:
        """Rotate encryption key."""
        old_key = self._master_key
        self._master_key = new_master_key
        
        # In production, re-encrypt all encrypted fields with new key
        logger.info("Encryption key rotated")
    
    def get_key_info(self) -> Dict:
        """Get key information for monitoring."""
        return {
            "key_id": self._key_id,
            "algorithm": self.algorithm,
            "enabled": self.enabled,
            "encrypted_fields": list(self.encrypted_fields),
        }


# ============================================================================
# TLS Configuration
# ============================================================================

@dataclass
class TLSConfig:
    """TLS configuration for secure connections."""
    min_version: str = "1.3"
    cipher_suites: List[str] = field(default_factory=lambda: [
        "ECDHE-RSA-AES256-GCM-SHA384",
        "ECDHE-RSA-AES128-GCM-SHA256",
        "ECDHE-RSA-CHACHA20-POLY1305",
    ])
    cert_file: str = ""
    key_file: str = ""
    ca_file: str = ""
    verify_mode: str = "required"  # required, optional, none
    
    def create_ssl_context(self) -> ssl.SSLContext:
        """Create SSL context with configured settings."""
        import ssl
        
        context = ssl.create_default_context()
        
        if self.cert_file and self.key_file:
            context.load_cert_chain(self.cert_file, self.key_file)
        
        if self.ca_file:
            context.load_verify_locations(self.ca_file)
        
        # Set minimum TLS version
        if self.min_version == "1.3":
            context.minimum_version = ssl.TLSVersion.TLSv1_3
        elif self.min_version == "1.2":
            context.minimum_version = ssl.TLSVersion.TLSv1_2
        
        # Set cipher suites
        context.set_ciphers(":".join(self.cipher_suites))
        
        # Set verify mode
        if self.verify_mode == "required":
            context.verify_mode = ssl.CERT_REQUIRED
        elif self.verify_mode == "optional":
            context.verify_mode = ssl.CERT_OPTIONAL
        else:
            context.verify_mode = ssl.CERT_NONE
        
        return context
    
    @classmethod
    def from_config(cls, config: Config) -> "TLSConfig":
        """Create TLSConfig from application config."""
        tls_config = config.encryption.tls
        return cls(
            min_version=tls_config.get("min_version", "1.3"),
            cipher_suites=tls_config.get("cipher_suites", [
                "TLS_AES_256_GCM_SHA384",
                "TLS_CHACHA20_POLY1305_SHA256",
                "TLS_AES_128_GCM_SHA256",
            ]),
            cert_file=tls_config.get("cert_file", ""),
            key_file=tls_config.get("key_file", ""),
            verify_mode=tls_config.get("verify_mode", "required"),
        )


# ============================================================================
# Key Management
# ============================================================================

class KeyManager:
    """
    Manages encryption keys with rotation support.
    
    In production, integrate with:
    - HashiCorp Vault
    - AWS KMS
    - Azure Key Vault
    - GCP Cloud KMS
    - HashiCorp Vault
    """
    
    def __init__(self, config: Config):
        self.config = config
        self._keys: Dict[str, bytes] = {}
        self._current_key_id: Optional[str] = None
    
    async def initialize(self):
        """Initialize key manager."""
        # In production, load keys from KMS/HSM
        # For development, generate keys
        master_key = os.environ.get("MASTER_ENCRYPTION_KEY")
        if master_key:
            self._keys["master"] = base64.b64decode(master_key)
        else:
            self._keys["master"] = secrets.token_bytes(32)
            logger.warning("Using generated master key - not for production!")
        
        self._current_key_id = "master"
        logger.info("Key manager initialized")
    
    def get_key(self, key_id: Optional[str] = None) -> bytes:
        """Get encryption key by ID."""
        key_id = key_id or self._current_key_id
        if key_id not in self._keys:
            raise ValueError(f"Key not found: {key_id}")
        return self._keys[key_id]
    
    def rotate_key(self, key_id: str = "master") -> bytes:
        """Rotate a key."""
        new_key = secrets.token_bytes(32)
        old_key = self._keys.get(key_id)
        
        self._keys[key_id] = new_key
        
        # In production, re-encrypt all data encrypted with old key
        logger.info(f"Rotated key: {key_id}")
        
        return new_key
    
    def add_key(self, key_id: str, key: bytes) -> None:
        """Add a new key."""
        if key_id in self._keys:
            raise ValueError(f"Key already exists: {key_id}")
        self._keys[key_id] = key
        logger.info(f"Added key: {key_id}")
    
    def revoke_key(self, key_id: str) -> bool:
        """Revoke a key."""
        if key_id not in self._keys:
            raise ValueError(f"Key not found: {key_id}")
        
        if key_id == self._current_key_id:
            raise ValueError("Cannot revoke current active key")
        
        del self._keys[key_id]
        logger.info(f"Revoked key: {key_id}")
        return True
    
    def list_keys(self) -> List[str]:
        """List all key IDs."""
        return list(self._keys.keys())
    
    def get_key_info(self, key_id: str) -> Optional[Dict]:
        """Get key metadata."""
        if key_id not in self._keys:
            return None
        
        return {
            "key_id": key_id,
            "is_current": key_id == self._current_key_id,
            "created": "unknown",  # Would track creation time in production
        }


# ============================================================================
# Certificate Management
# ============================================================================

def generate_self_signed_cert(
    common_name: str,
    organization: str = "",
    country: str = "US",
    state: str = "",
    locality: str = "",
    validity_days: int = 365,
) -> Tuple[str, str]:
    """
    Generate a self-signed TLS certificate.
    
    Returns:
        Tuple of (certificate_pem, private_key_pem)
    """
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    
    # Generate private key
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    
    # Create certificate
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, country),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, state),
        x509.NameAttribute(NameOID.LOCALITY_NAME, locality),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    
    cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        private_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.now(timezone.utc)
    ).not_valid_after(
        datetime.now(timezone.utc) + timedelta(days=validity_days)
    ).add_extension(
        x509.SubjectAlternativeName([
            x509.DNSName(common_name),
        ]),
        critical=False,
    ).sign(private_key, hashes.SHA256())
    
    # Serialize
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    
    return cert_pem, key_pem


def load_cert_and_key(cert_path: str, key_path: str) -> Tuple[str, str]:
    """Load certificate and private key from files."""
    with open(cert_path, 'r') as f:
        cert = f.read()
    with open(key_path, 'r') as f:
        key = f.read()
    return cert, key


# ============================================================================
# Password Hashing
# ============================================================================

def hash_password(password: str, salt: Optional[bytes] = None) -> Tuple[str, str]:
    """
    Hash a password using Argon2id.
    
    Returns:
        Tuple of (hash, salt) both as hex strings
    """
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    
    if salt is None:
        salt = secrets.token_bytes(16)
    
    kdf = Argon2id(
        salt=salt,
        length=32,
        iterations=3,
        lanes=4,
        memory_cost=65536,
    )
    
    hash_bytes = kdf.derive(password.encode())
    return hash_bytes.hex(), salt.hex()


def verify_password(password: str, hash_hex: str, salt_hex: str) -> bool:
    """Verify a password against a hash."""
    try:
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
        salt = bytes.fromhex(salt_hex)
        kdf = Argon2id(
            salt=salt,
            length=32,
            iterations=3,
            lanes=4,
            memory_cost=65536,
        )
        expected_hash = kdf.derive(password.encode())
        return secrets.compare_digest(expected_hash.hex(), hash_hex)
    except Exception:
        return False


# ============================================================================
# Token Generation
# ============================================================================

def generate_api_key(prefix: str = "sk", length: int = 32) -> str:
    """Generate a secure API key."""
    token = secrets.token_urlsafe(length)
    return f"{prefix}_{token}"


def generate_webhook_secret(length: int = 32) -> str:
    """Generate a webhook secret."""
    return secrets.token_hex(length)


def generate_jwt_secret(length: int = 64) -> str:
    """Generate a JWT signing secret."""
    return secrets.token_hex(length)