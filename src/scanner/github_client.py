import base64
import time
from typing import Any

import requests


class GitHubClient:
    def __init__(self, token: str | None = None, timeout: int = 30, max_retries: int = 3):
        self.session = requests.Session()
        self.session.headers.update({
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "gitshield-mvp",
        })
        if token:
            self.session.headers["Authorization"] = f"Bearer {token}"
        self.timeout = timeout
        self.max_retries = max_retries

    def _get(self, url: str, params: dict[str, Any] | None = None) -> Any:
        last_error: Exception | None = None
        for attempt in range(self.max_retries):
            try:
                resp = self.session.get(url, params=params, timeout=self.timeout)
            except requests.RequestException as e:
                last_error = e
                time.sleep(min(2 ** attempt, 30))
                continue

            # Primary/secondary rate limit handling
            remaining = resp.headers.get("X-RateLimit-Remaining")
            reset = resp.headers.get("X-RateLimit-Reset")
            retry_after = resp.headers.get("Retry-After")
            body_lower = (resp.text or "").lower()
            is_rate_limited = (
                resp.status_code == 429
                or (resp.status_code == 403 and ("rate limit" in body_lower or "secondary rate limit" in body_lower or "abuse" in body_lower))
                or remaining == "0"
            )
            if is_rate_limited:
                sleep_for = 0
                if retry_after and str(retry_after).isdigit():
                    sleep_for = int(retry_after)
                elif reset and str(reset).isdigit():
                    sleep_for = max(int(reset) - int(time.time()), 0) + 1
                else:
                    sleep_for = min(2 ** attempt * 15, 120)
                time.sleep(max(sleep_for, 1))
                last_error = RuntimeError(f"GitHub API rate limited ({resp.status_code}) for {url}")
                continue

            if resp.status_code >= 500:
                last_error = RuntimeError(f"GitHub API {resp.status_code} for {url}: {resp.text[:300]}")
                time.sleep(min(2 ** attempt, 30))
                continue

            if resp.status_code >= 400:
                raise RuntimeError(f"GitHub API {resp.status_code} for {url}: {resp.text[:300]}")

            # Preemptive pause when quota is exhausted on a successful response.
            if remaining == "0" and reset and str(reset).isdigit():
                sleep_for = max(int(reset) - int(time.time()), 0) + 1
                time.sleep(min(sleep_for, 120))

            return resp.json()

        raise RuntimeError(f"GitHub API request failed after {self.max_retries} retries for {url}: {last_error}")

    def get_user_profile(self, username: str) -> dict[str, Any]:
        data = self._get(f"https://api.github.com/users/{username}")
        return {
            "login": data.get("login"),
            "id": data.get("id"),
            "name": data.get("name"),
            "type": data.get("type"),
            "html_url": data.get("html_url"),
            "avatar_url": data.get("avatar_url"),
            "public_repos": data.get("public_repos"),
            "followers": data.get("followers"),
            "company": data.get("company"),
            "blog": data.get("blog"),
        }

    def list_public_repos(self, username: str) -> list[dict[str, Any]]:
        repos = []
        page = 1
        while True:
            batch = self._get(
                f"https://api.github.com/users/{username}/repos",
                params={"type": "public", "per_page": 100, "page": page, "sort": "updated"},
            )
            if not batch:
                break
            for r in batch:
                repos.append({
                    "full_name": r["full_name"],
                    "html_url": r["html_url"],
                    "default_branch": r.get("default_branch"),
                })
            if len(batch) < 100:
                break
            page += 1
        return repos

    def get_default_branch_sha(self, full_name: str, branch: str) -> str | None:
        data = self._get(f"https://api.github.com/repos/{full_name}/branches/{branch}")
        return data.get("commit", {}).get("sha")

    def list_tree(self, full_name: str, branch_sha: str) -> list[dict[str, Any]]:
        data = self._get(f"https://api.github.com/repos/{full_name}/git/trees/{branch_sha}", params={"recursive": "1"})
        return data.get("tree", [])

    def get_blob_text(self, full_name: str, blob_sha: str) -> str | None:
        data = self._get(f"https://api.github.com/repos/{full_name}/git/blobs/{blob_sha}")
        if data.get("encoding") != "base64":
            return None
        content = data.get("content", "")
        try:
            raw = base64.b64decode(content)
        except Exception:
            return None
        if b"\x00" in raw[:4096]:
            return None
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            try:
                return raw.decode("latin-1")
            except Exception:
                return None