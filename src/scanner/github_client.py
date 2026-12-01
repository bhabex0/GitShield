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
                time.sleep(2 ** attempt)
                continue

            # Rate limit handling
            if resp.status_code == 403 and "rate limit" in resp.text.lower():
                retry_after = int(resp.headers.get("X-RateLimit-Reset", str(int(time.time()) + 60)))
                sleep_for = max(retry_after - int(time.time()), 1) + 1
                time.sleep(sleep_for)
                continue

            if resp.status_code >= 400:
                raise RuntimeError(f"GitHub API {resp.status_code} for {url}: {resp.text[:300]}")

            return resp.json()

        raise RuntimeError(f"GitHub API request failed after {self.max_retries} retries for {url}: {last_error}")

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