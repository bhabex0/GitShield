"""
Tests for crypto module.
"""

import pytest
import secrets
import ssl
from datetime import datetime, timezone

from security_audit.crypto.encryption import (
    FieldEncryption, TLSConfig, KeyManager,
    generate_self_signed_cert, load_cert_and_key,
    hash_password, verify_password,
    generate_api_key, generate_webhook_secret, generate_jwt_secret
)
from security_audit.core.config import Config


class MockConfig(Config):
    """Mock configuration for testing."""
    
    def __init__(self):
        super().__init__()
        self.encryption.field_encryption = {
            "enabled": True,
            "algorithm": "AES-256-GCM",
            "key_derivation": "PBKDF2",
            "iterations": 100000,
            "encrypted_fields": [
                "request_body", "response_body", "headers",
                "ip_hash", "user_agent_hash",
            ]
        }
        self.encryption.tls = {
            "min_version": "1.3",
            "cipher_suites": [
                "TLS_AES_256_GCM_SHA384",
                "TLS_CHACHA20_POLY1305_SHA256",
                "TLS_AES_128_GCM_SHA256",
            ],
            "cert_file": "",
            "key_file": "",
        }


class MockConfigDisabled(Config):
    """Mock configuration with encryption disabled."""
    
    def __init__(self):
        super().__init__()
        self.encryption.field_encryption = {
            "enabled": False,
            "algorithm": "AES-256-GCM",
            "key_derivation": "PBKDF2",
            "iterations": 100000,
            "encrypted_fields": [],
        }


@pytest.fixture
def config():
    return MockConfig()


@pytest.fixture
def disabled_config():
    return MockConfigDisabled()


@pytest.fixture
def field_encryption(config):
    fe = FieldEncryption(config)
    fe.initialize()
    return fe


@pytest.fixture
def disabled_field_encryption(disabled_config):
    fe = FieldEncryption(disabled_config)
    fe.initialize()
    return fe


class TestFieldEncryption:
    """Tests for FieldEncryption class."""

    def test_initialize(self, field_encryption):
        """Test initialization."""
        assert field_encryption.enabled is True
        assert field_encryption.algorithm == "AES-256-GCM"
        assert field_encryption._master_key is not None
        assert len(field_encryption._master_key) == 32

    def test_encrypt_decrypt(self, field_encryption):
        """Test encryption and decryption."""
        plaintext = "sensitive-data-12345"
        
        encrypted = field_encryption.encrypt(plaintext)
        assert encrypted.algorithm == "AES-256-GCM"
        assert len(encrypted.nonce) == 12
        assert len(encrypted.ciphertext) > 0
        assert len(encrypted.tag) == 16
        
        decrypted = field_encryption.decrypt(encrypted)
        assert decrypted == plaintext

    def test_encrypt_with_associated_data(self, field_encryption):
        """Test encryption with associated data."""
        plaintext = "sensitive-data"
        associated_data = b"additional-context"
        
        encrypted = field_encryption.encrypt("test", associated_data)
        decrypted = field_encryption.decrypt(encrypted, associated_data)
        
        assert decrypted == "test"
        
        # Wrong associated data should fail
        try:
            field_encryption.decrypt(encrypted, b"wrong-context")
            assert False, "Should have failed"
        except Exception:
            pass  # Expected to fail

    def test_encrypt_field(self, field_encryption):
        """Test field-level encryption."""
        # Field in encrypted_fields list
        encrypted = field_encryption.encrypt_field("ip_hash", "192.168.1.100")
        assert isinstance(encrypted, str)
        assert encrypted != "192.168.1.100"
        
        # Should be valid JSON
        import json
        data = json.loads(encrypted)
        assert "ciphertext" in data
        assert "nonce" in data
        assert "tag" in data
        assert data["algorithm"] == "AES-256-GCM"

    def test_decrypt_field(self, field_encryption):
        """Test field decryption."""
        original = "192.168.1.100"
        encrypted = field_encryption.encrypt_field("ip_hash", original)
        decrypted = field_encryption.decrypt_field("ip_hash", encrypted)
        assert decrypted == original

    def test_field_not_in_encrypted_list(self, field_encryption):
        """Test field not in encrypted list returns as-is."""
        value = "not-encrypted-field"
        result = field_encryption.encrypt_field("normal_field", "test-value")
        assert result == "test-value"
        
        decrypted = field_encryption.decrypt_field("normal_field", "plaintext")
        assert decrypted == "plaintext"

    def test_encrypt_decrypt_disabled(self, disabled_field_encryption):
        """Test encryption when disabled."""
        plaintext = "test-data"
        
        encrypted = disabled_field_encryption.encrypt(plaintext)
        assert encrypted.algorithm == "plaintext"
        assert encrypted.ciphertext == b"test-data"
        
        decrypted = disabled_field_encryption.decrypt(encrypted)
        assert decrypted == plaintext

    def test_rotate_key(self, field_encryption):
        """Test key rotation."""
        original_key = field_encryption._master_key
        field_encryption.rotate_key(secrets.token_bytes(32))
        
        assert field_encryption._master_key != original_key
        assert len(field_encryption._master_key) == 32

    def test_get_key_info(self, field_encryption):
        """Test getting key info."""
        info = field_encryption.get_key_info()
        
        assert info["algorithm"] == "AES-256-GCM"
        assert info["enabled"] is True
        assert "ip_hash" in info["encrypted_fields"]
        assert "user_agent_hash" in info["encrypted_fields"]


class TestTLSConfig:
    """Tests for TLSConfig class."""

    def test_create_ssl_context(self):
        """Test creating SSL context."""
        config = TLSConfig(
            min_version="1.2",
            cipher_suites=[
                "AES256-GCM-SHA384",
                "AES128-GCM-SHA256",
            ],
            verify_mode="required",
        )
        
        context = config.create_ssl_context()
        
        assert context is not None
        assert context.minimum_version == ssl.TLSVersion.TLSv1_2
        assert context.verify_mode == ssl.CERT_REQUIRED

    def test_from_config(self, config):
        """Test creating TLSConfig from app config."""
        tls_config = TLSConfig.from_config(config)
        
        assert tls_config.min_version == "1.3"
        assert "TLS_AES_256_GCM_SHA384" in tls_config.cipher_suites


class TestKeyManager:
    """Tests for KeyManager class."""

    @pytest.mark.asyncio
    async def test_initialize(self):
        """Test key manager initialization."""
        config = MockConfig()
        km = KeyManager(config)
        await km.initialize()
        
        assert "master" in km._keys
        assert km._current_key_id == "master"
        assert len(km._keys["master"]) == 32

    def test_get_key(self):
        """Test getting a key."""
        config = MockConfig()
        km = KeyManager(config)
        km._keys["test"] = b"test-key-32-bytes-long!!"
        km._current_key_id = "test"
        
        key = km.get_key("test")
        assert key == b"test-key-32-bytes-long!!"
        
        # Default key
        km._current_key_id = "master"
        km._keys["master"] = b"master-key-32-bytes-long!!!!"
        key = km.get_key()
        assert key == b"master-key-32-bytes-long!!!!"

    def test_rotate_key(self):
        """Test key rotation."""
        config = MockConfig()
        km = KeyManager(config)
        km._keys["test"] = b"old-key-32-bytes-long!!!!!!!!"
        km._current_key_id = "test"
        
        new_key = km.rotate_key("test")
        
        assert len(new_key) == 32
        assert km._keys["test"] == new_key
        assert km._keys["test"] != b"old-key-32-bytes-long!!!!!!!!"

    def test_add_key(self):
        """Test adding a key."""
        config = MockConfig()
        km = KeyManager(config)
        
        km.add_key("new-key", b"new-key-32-bytes-long!!!!!!!!")
        assert "new-key" in km._keys
        
        # Adding duplicate should fail
        with pytest.raises(ValueError):
            km.add_key("new-key", b"another-key")

    def test_revoke_key(self):
        """Test key revocation."""
        config = MockConfig()
        km = KeyManager(config)
        km._keys["revocable"] = b"revocable-key-32-bytes-long!!"
        km._current_key_id = "master"
        km._keys["master"] = b"master-key-32-bytes-long!!!!!!"
        
        assert km.revoke_key("revocable") is True
        assert "revocable" not in km._keys
        
        # Cannot revoke current key
        with pytest.raises(ValueError):
            km.revoke_key("master")

    def test_list_keys(self):
        """Test listing keys."""
        config = MockConfig()
        km = KeyManager(config)
        km._keys["key1"] = b"key1"
        km._keys["key2"] = b"key2"
        km._keys["master"] = b"master-key"
        
        keys = km.list_keys()
        assert "key1" in keys
        assert "key2" in keys
        assert "master" in keys

    def test_get_key_info(self):
        """Test getting key info."""
        config = MockConfig()
        km = KeyManager(config)
        km._keys["test"] = b"test-key"
        km._current_key_id = "test"
        
        info = km.get_key_info("test")
        assert info["key_id"] == "test"
        assert info["is_current"] is True
        
        # Non-existent key
        assert km.get_key_info("nonexistent") is None


class TestCertificateGeneration:
    """Tests for certificate generation."""

    def test_generate_self_signed_cert(self):
        """Test generating self-signed certificate."""
        cert_pem, key_pem = generate_self_signed_cert(
            common_name="test.example.com",
            organization="Test Org",
            country="US",
            validity_days=365,
        )
        
        assert "-----BEGIN CERTIFICATE-----" in cert_pem
        assert "-----END CERTIFICATE-----" in cert_pem
        assert "-----BEGIN PRIVATE KEY-----" in key_pem
        assert "-----END PRIVATE KEY-----" in key_pem
        
        # Verify certificate content by parsing it
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        
        cert = x509.load_pem_x509_certificate(cert_pem.encode())
        assert cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value == "test.example.com"
        assert cert.subject.get_attributes_for_oid(x509.oid.NameOID.ORGANIZATION_NAME)[0].value == "Test Org"
        assert cert.subject.get_attributes_for_oid(x509.oid.NameOID.COUNTRY_NAME)[0].value == "US"


class TestPasswordHashing:
    """Tests for password hashing."""

    def test_hash_password(self):
        """Test password hashing."""
        password = "secure-password-123"
        hash_hex, salt_hex = hash_password(password)
        
        assert len(hash_hex) == 64  # 32 bytes hex
        assert len(salt_hex) == 32  # 16 bytes hex

    def test_verify_password(self):
        """Test password verification."""
        password = "secure-password-123"
        hash_hex, salt_hex = hash_password(password)
        
        assert verify_password(password, hash_hex, salt_hex) is True
        assert verify_password("wrong-password", hash_hex, salt_hex) is False

    def test_verify_password_wrong_salt(self):
        """Test verification with wrong salt."""
        password = "secure-password-123"
        hash_hex, salt_hex = hash_password(password)
        
        # Wrong salt should fail
        wrong_salt = "00" * 16
        assert verify_password(password, hash_hex, wrong_salt) is False


class TestTokenGeneration:
    """Tests for token generation."""

    def test_generate_api_key(self):
        """Test API key generation."""
        key = generate_api_key("sk", 32)
        assert key.startswith("sk_")
        assert len(key) > 32

    def test_generate_webhook_secret(self):
        """Test webhook secret generation."""
        secret = generate_webhook_secret(32)
        assert len(secret) == 64  # 32 bytes hex

    def test_generate_jwt_secret(self):
        """Test JWT secret generation."""
        secret = generate_jwt_secret(64)
        assert len(secret) == 128  # 64 bytes hex


if __name__ == "__main__":
    pytest.main([__file__, "-v"])