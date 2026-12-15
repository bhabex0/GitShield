"""GitHub App authentication (JWT-based) - modern alternative to PATs.

2026 best practice: Use GitHub Apps with fine-grained permissions and JWT
bearer tokens instead of classic personal access tokens. GitHub Apps provide:
- Independent rate limits per installation
- Fine-grained repository permissions
- Expiring installation tokens (1 hour)
- No personal account association
"""
import time
from typing import Any

import jwt
import requests


class GitHubAppClient:
    def __init__(self, app_id: str | int, private_key_pem: str,
                 installation_id: str | int | None = None):
        self.app_id = int(app_id)
        self.private_key_pem = private_key_pem
        self.installation_id = int(installation_id) if installation_id is not None else None
        self._token: str | None = None
        self._token_expires_at: float = 0.0

    def _generate_jwt(self) -> str:
        now = int(time.time())
        payload = {
            "iat": now,
            "exp": now + 600,  # 10 minutes max for GitHub App JWT
            "iss": self.app_id,
        }
        return jwt.encode(payload, self.private_key_pem, algorithm="RS256")

    def get_installation_token(self, installation_id: str | int | None = None) -> str:
        """Get or cache an installation access token."""
        inst_id = installation_id or self.installation_id
        if inst_id is None:
            raise ValueError("installation_id is required")

        now = time.time()
        if self._token and now < self._token_expires_at - 60:
            return self._token

        jwt_token = self._generate_jwt()
        resp = requests.post(
            f"https://api.github.com/app/installations/{inst_id}/access_tokens",
            headers={
                "Authorization": f"Bearer {jwt_token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "gitshield",
            },
            timeout=30,
        )
        if resp.status_code >= 400:
            raise RuntimeError(f"GitHub App token failed {resp.status_code}: {resp.text[:300]}")

        data = resp.json()
        self._token = data["token"]
        # GitHub returns expires_at as ISO 8601
        from datetime import datetime

        exp = datetime.fromisoformat(data["expires_at"].replace("Z", "+00:00"))
        self._token_expires_at = exp.timestamp()
        return self._token

    def _headers(self, token: str) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "gitshield",
        }

    def list_installations(self) -> list[dict[str, Any]]:
        token = self.get_installation_token()
        resp = requests.get(
            "https://api.github.com/app/installations",
            headers=self._headers(token),
            timeout=30,
        )
        if resp.status_code >= 400:
            raise RuntimeError(f"List installations failed {resp.status_code}: {resp.text[:300]}")
        return resp.json()


def load_private_key(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read()
