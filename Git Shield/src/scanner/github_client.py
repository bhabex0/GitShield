import base64
import logging
import time
from typing import Any

_logger = logging.getLogger("gitshield.scanner.github_client")

import requests


def _repo_from_commit_url(html_url: str | None) -> str | None:
    """Derive ``owner/repo`` from a commit HTML URL
    (``https://github.com/owner/repo/commit/<sha>``). Commit-search items do
    not always carry a ``repository`` object, so we fall back to the URL."""
    if not html_url or "/commit/" not in html_url:
        return None
    try:
        tail = html_url.split("/commit/", 1)[0]  # https://github.com/owner/repo
        parts = [p for p in tail.split("/") if p]
        if len(parts) >= 2:
            return f"{parts[-2]}/{parts[-1]}"
    except Exception:
        return None
    return None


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
            is_rate_limited = (resp.status_code == 429 or (resp.status_code == 403 and (
                "rate limit" in body_lower or "secondary rate limit" in body_lower or "abuse" in body_lower)) or remaining == "0")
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
                last_error = RuntimeError(
                    f"GitHub API {resp.status_code} for {url}: {resp.text[:300]}")
                time.sleep(min(2 ** attempt, 30))
                continue

            if resp.status_code >= 400:
                raise RuntimeError(f"GitHub API {resp.status_code} for {url}: {resp.text[:300]}")

            # Preemptive pause when quota is exhausted on a successful response.
            if remaining == "0" and reset and str(reset).isdigit():
                sleep_for = max(int(reset) - int(time.time()), 0) + 1
                time.sleep(min(sleep_for, 120))

            return resp.json()

        raise RuntimeError(
            f"GitHub API request failed after {self.max_retries} retries for {url}: {last_error}")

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
            "following": data.get("following"),
            "company": data.get("company"),
            "blog": data.get("blog"),
            "location": data.get("location"),
            "bio": data.get("bio"),
            "twitter_username": data.get("twitter_username"),
            "email": data.get("email"),
            "created_at": data.get("created_at"),
            "updated_at": data.get("updated_at"),
        }

    def list_public_events(self, username: str, limit: int = 100) -> list[dict[str, Any]]:
        events = []
        page = 1
        per_page = 100
        while len(events) < limit:
            batch = self._get(
                f"https://api.github.com/users/{username}/events/public",
                params={"per_page": per_page, "page": page},
            )
            if not batch:
                break
            events.extend(batch)
            if len(batch) < per_page:
                break
            page += 1
            if page > 10:
                break
        return events[:limit]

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
                    "size": r.get("size") or 0,
                })
            if len(batch) < 100:
                break
            page += 1
        return repos

    def get_traffic(self, full_name: str, kind: str = "clones",
                    per_page: int = 14) -> Any:
        """GitHub Traffic API (aggregate, anonymous usage; 14-day window).

        kind: clones | views | popular/referrers | popular/paths.
        Requires a token with repo access. Raises on HTTP errors so callers
        can record an honest per-repo status - nothing is ever simulated.
        """
        return self._get(
            f"https://api.github.com/repos/{full_name}/traffic/{kind}",
            params={"per_page": per_page},
        )

    def get_default_branch_sha(self, full_name: str, branch: str) -> str | None:
        data = self._get(f"https://api.github.com/repos/{full_name}/branches/{branch}")
        return data.get("commit", {}).get("sha")

    def list_tree(self, full_name: str, branch_sha: str) -> list[dict[str, Any]]:
        data = self._get(
            f"https://api.github.com/repos/{full_name}/git/trees/{branch_sha}",
            params={
                "recursive": "1"})
        # H26: GitHub truncates recursive trees past 100k entries / 7 MB and
        # sets "truncated": true. Returning the partial tree silently caused
        # false negatives on big repos - surface it in the scan log.
        if data.get("truncated"):
            _logger.warning(
                "Git tree for %s@%s is TRUNCATED by GitHub (>100k entries); "
                "scan coverage for this repository is incomplete",
                full_name, branch_sha)
        return data.get("tree", [])

    def list_tree_full(self, full_name: str, branch_sha: str) -> tuple[list[dict[str, Any]], bool]:
        """Like list_tree but ALSO returns GitHub's truncation flag, so
        callers can report partial coverage honestly (profile audit path,
        2026-12-31). A truncated tree (>100k entries) means the audit
        coverage for that repo is incomplete - never silently presented as
        complete."""
        data = self._get(
            f"https://api.github.com/repos/{full_name}/git/trees/{branch_sha}",
            params={"recursive": "1"})
        truncated = bool(data.get("truncated"))
        if truncated:
            _logger.warning(
                "Git tree for %s@%s is TRUNCATED by GitHub (>100k entries); "
                "coverage for this operation is incomplete",
                full_name, branch_sha)
        return data.get("tree", []), truncated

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

    # --------------------------------------------------------------- history

    def list_commits(self, full_name: str, branch: str | None = None, limit: int = 100,
                     until: str | None = None, since: str | None = None) -> list[dict[str, Any]]:
        """List commits for a repository branch (public history traversal).

        ``until``/``since`` are ISO-8601 timestamps used to walk back through
        years of history in windows.
        """
        commits: list[dict[str, Any]] = []
        page = 1
        per_page = 100
        while len(commits) < limit:
            params: dict[str, Any] = {"per_page": per_page, "page": page}
            if branch:
                params["sha"] = branch
            if until:
                params["until"] = until
            if since:
                params["since"] = since
            batch = self._get(f"https://api.github.com/repos/{full_name}/commits", params=params)
            if not batch:
                break
            for item in batch:
                commit = item.get("commit", {}) or {}
                author = commit.get("author", {}) or {}
                commits.append({
                    "sha": item.get("sha"),
                    "message": (commit.get("message") or "")[:500],
                    "author_name": author.get("name"),
                    "author_email": author.get("email"),
                    "authored_at": author.get("date"),
                    "committed_at": (commit.get("committer", {}) or {}).get("date"),
                    "html_url": item.get("html_url"),
                    "author_login": (item.get("author") or {}).get("login"),
                })
            if len(batch) < per_page:
                break
            page += 1
            if page > 20:
                break
        return commits[:limit]

    def get_commit_files(self, full_name: str, commit_sha: str) -> list[dict[str, Any]]:
        """Return the files changed by a commit (additions/modifications/deletions)."""
        data = self._get(f"https://api.github.com/repos/{full_name}/commits/{commit_sha}")
        raw_files = data.get("files", []) or []
        # H26: the commits API caps `files` at 300 entries. When the commit
        # reports more changes than returned files, the list is truncated -
        # say so instead of silently under-reporting (review item H26).
        try:
            total_changes = int(data.get("changes") or 0)
            total_files = int(data.get("total_files") or 0) or len(raw_files)
        except (TypeError, ValueError):
            total_changes, total_files = 0, len(raw_files)
        if len(raw_files) >= 300 and (total_files > len(raw_files) or total_changes > 0):
            _logger.warning(
                "Commit %s@%s file list is capped by GitHub at %d entries "
                "(commit reports %s files / %s changes); per-file analysis "
                "for this commit is incomplete",
                full_name, commit_sha, len(raw_files), total_files, total_changes)
        files = []
        for f in raw_files:
            files.append({
                "filename": f.get("filename"),
                "status": f.get("status"),  # added / modified / removed / renamed
                "additions": f.get("additions"),
                "deletions": f.get("deletions"),
                "changes": f.get("changes"),
                "sha": f.get("sha"),
                "patch": (f.get("patch") or "")[:20000],
                "previous_filename": f.get("previous_filename"),
            })
        return files

    def get_file_at_ref(self, full_name: str, path: str, ref: str,
                        max_bytes: int | None = None) -> str | None:
        """Fetch text at an exact ref, optionally rejecting oversized content.

        GitHub's reported size is checked before base64 decoding and the actual
        decoded size is checked again before returning to the scanner.
        """
        try:
            data = self._get(
                f"https://api.github.com/repos/{full_name}/contents/{path}",
                params={"ref": ref},
            )
        except Exception:
            return None
        if isinstance(data, list):
            return None
        if data.get("encoding") != "base64":
            return None
        if max_bytes is not None:
            try:
                if int(data.get("size") or 0) > max_bytes:
                    return None
            except (TypeError, ValueError):
                return None
        try:
            raw = base64.b64decode(data.get("content", ""))
        except Exception:
            return None
        if max_bytes is not None and len(raw) > max_bytes:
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

    def list_branches(self, full_name: str, limit: int = 100) -> list[dict[str, Any]]:
        """List repository branches (public repos only)."""
        branches: list[dict[str, Any]] = []
        page = 1
        while len(branches) < limit:
            batch = self._get(
                f"https://api.github.com/repos/{full_name}/branches",
                params={"per_page": 100, "page": page},
            )
            if not batch:
                break
            for b in batch:
                branches.append({
                    "name": b.get("name"),
                    "sha": (b.get("commit") or {}).get("sha"),
                    "protected": b.get("protected"),
                })
            if len(batch) < 100:
                break
            page += 1
        return branches[:limit]

    # ----------------------------------------------------------- code search

    def search_code(self, query: str, per_page: int = 100,
                    max_pages: int = 3) -> list[dict[str, Any]]:
        """Search public GitHub code.

        Used for organization-wide leak hunting (``org:acme`` style queries)
        and for finding copies of a leaked secret across public repositories.
        Only public, indexed results are returned by the GitHub API.
        """
        results: list[dict[str, Any]] = []
        page = 1
        while page <= max_pages:
            data = self._get(
                "https://api.github.com/search/code",
                params={"q": query, "per_page": min(per_page, 100), "page": page},
            )
            items = data.get("items", []) or []
            for item in items:
                repo = item.get("repository", {}) or {}
                results.append({
                    "name": item.get("name"),
                    "path": item.get("path"),
                    "sha": item.get("sha"),
                    "html_url": item.get("html_url"),
                    "repo_full_name": repo.get("full_name"),
                    "repo_html_url": repo.get("html_url"),
                    "repo_owner": (repo.get("owner") or {}).get("login"),
                })
            if len(items) < min(per_page, 100):
                break
            page += 1
        return results

    def search_commits(self, query: str, per_page: int = 50,
                       max_pages: int = 2) -> list[dict[str, Any]]:
        """Search public GitHub commit history (public metadata only).

        Supports GitHub commit-search qualifiers, most importantly
        ``author-email:<addr>`` - the backbone of email-based leak discovery
        for client monitoring profiles. Only indexed public commits are
        returned; the response is parsed defensively because the repository
        object is not always present on commit-search items.
        """
        results: list[dict[str, Any]] = []
        page = 1
        while page <= max_pages:
            data = self._get(
                "https://api.github.com/search/commits",
                params={"q": query, "per_page": min(per_page, 100), "page": page},
            )
            items = data.get("items", []) or []
            for item in items:
                commit = item.get("commit", {}) or {}
                author = commit.get("author", {}) or {}
                repo = item.get("repository", {}) or {}
                repo_full = repo.get("full_name") or _repo_from_commit_url(
                    item.get("html_url"))
                results.append({
                    "sha": item.get("sha"),
                    "html_url": item.get("html_url"),
                    "repo_full_name": repo_full,
                    "author_name": author.get("name"),
                    "author_email": author.get("email"),
                    "author_login": (item.get("author") or {}).get("login"),
                    "message": (commit.get("message") or "")[:300],
                    "date": author.get("date"),
                })
            if len(items) < min(per_page, 100):
                break
            page += 1
        return results

    def search_repos(self, query: str, per_page: int = 30,
                     max_pages: int = 1) -> list[dict[str, Any]]:
        """Search public GitHub repositories by name / description / README."""
        results: list[dict[str, Any]] = []
        page = 1
        while page <= max_pages:
            data = self._get(
                "https://api.github.com/search/repositories",
                params={"q": query, "per_page": min(per_page, 100), "page": page},
            )
            items = data.get("items", []) or []
            for item in items:
                results.append({
                    "full_name": item.get("full_name"),
                    "html_url": item.get("html_url"),
                    "description": (item.get("description") or "")[:200],
                    "default_branch": item.get("default_branch"),
                })
            if len(items) < min(per_page, 100):
                break
            page += 1
        return results

    def search_users_and_orgs(self, query: str, limit: int = 30) -> list[dict[str, Any]]:
        """Search GitHub users/organisations (public)."""
        data = self._get("https://api.github.com/search/users",
                         params={"q": query, "per_page": limit})
        out = []
        for item in (data.get("items") or []):
            out.append({
                "login": item.get("login"),
                "type": item.get("type"),
                "html_url": item.get("html_url"),
                "public_repos": item.get("public_repos"),
            })
        return out

    def list_org_repos(self, org: str, limit: int = 200) -> list[dict[str, Any]]:
        """List public repositories for an organisation."""
        repos: list[dict[str, Any]] = []
        page = 1
        while len(repos) < limit:
            batch = self._get(
                f"https://api.github.com/orgs/{org}/repos",
                params={"type": "public", "per_page": 100, "page": page, "sort": "updated"},
            )
            if not batch:
                break
            for r in batch:
                repos.append({
                    "full_name": r["full_name"],
                    "html_url": r["html_url"],
                    "default_branch": r.get("default_branch"),
                    "size": r.get("size") or 0,
                })
            if len(batch) < 100:
                break
            page += 1
        return repos[:limit]

    def list_repo_contributors(self, full_name: str, limit: int = 100) -> list[dict[str, Any]]:
        """List contributors of a public repository (public commit metadata)."""
        contributors: list[dict[str, Any]] = []
        page = 1
        while len(contributors) < limit:
            batch = self._get(
                f"https://api.github.com/repos/{full_name}/contributors",
                params={"per_page": 100, "page": page, "anon": "0"},
            )
            if not batch:
                break
            for c in batch:
                contributors.append({
                    "login": c.get("login"),
                    "html_url": c.get("html_url"),
                    "contributions": c.get("contributions"),
                    "type": c.get("type"),
                })
            if len(batch) < 100:
                break
            page += 1
        return contributors[:limit]

    def get_repo_details(self, full_name: str) -> dict[str, Any]:
        """Detailed public repository metadata (visibility, size, topics, dates)."""
        r = self._get(f"https://api.github.com/repos/{full_name}")
        return {
            "full_name": r.get("full_name"),
            "html_url": r.get("html_url"),
            "description": r.get("description"),
            "default_branch": r.get("default_branch"),
            "visibility": r.get("visibility"),
            "private": r.get("private"),
            "fork": r.get("fork"),
            "size_kb": r.get("size"),
            "language": r.get("language"),
            "topics": r.get("topics") or [],
            "created_at": r.get("created_at"),
            "updated_at": r.get("updated_at"),
            "pushed_at": r.get("pushed_at"),
            "open_issues_count": r.get("open_issues_count"),
            "stargazers_count": r.get("stargazers_count"),
            "forks_count": r.get("forks_count"),
            "archived": r.get("archived"),
            "license": (r.get("license") or {}).get("spdx_id"),
        }
