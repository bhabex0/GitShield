"""Non-Human Identity (NHI) governance.

2026 best practice: Track machine credentials (API keys, OAuth tokens, service
accounts, session cookies) separately from human users. NHI governance includes:
- Discovery of NHI in code and secrets
- Ownership attribution (which service/application owns the key)
- Rotation tracking
- Revocation capability
"""
from dataclasses import dataclass, field
from typing import Any


@dataclass
class NHICredential:
    nhi_id: str
    name: str
    type: str  # api_key, oauth_token, service_account, session_cookie, database_password
    owner_service: str
    owner_team: str
    secret_value_hash: str  # SHA-256 of the secret value (never store plaintext)
    last_verified: str | None = None
    is_live: bool = False
    rotation_due: str | None = None
    revoked: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)


def hash_secret(value: str) -> str:
    import hashlib
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def classify_nhi_type(detector_name: str) -> str:
    name = detector_name.lower()
    if "aws" in name:
        return "api_key"
    if "github" in name or "token" in name:
        return "oauth_token"
    if "password" in name or "passwd" in name:
        return "database_password"
    if "private" in name or "key" in name:
        return "service_account"
    return "api_key"
