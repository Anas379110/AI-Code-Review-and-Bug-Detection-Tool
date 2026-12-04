"""Minimal GitHub REST client for public pull requests (stdlib only).

Reads the file list of a public PR and downloads each changed file's content
at the PR head so the engine can review it. An optional GITHUB_TOKEN
environment variable raises the anonymous rate limit; it is never required.
"""
from __future__ import annotations

import base64
import json
import os
import re
import urllib.error
import urllib.request
from typing import List, Optional

_API = "https://api.github.com"
_PR_URL = re.compile(
    r"^https?://github\.com/(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)/pull/(?P<number>\d+)/?$"
)

MAX_FILES = 30
MAX_FILE_BYTES = 200_000


class GitHubError(Exception):
    pass


def parse_pr_url(url: str) -> Optional[tuple]:
    """Return (owner, repo, number) for a valid github.com PR URL, else None."""
    match = _PR_URL.match(url.strip())
    if not match:
        return None
    return match.group("owner"), match.group("repo"), int(match.group("number"))


def _request(path: str, token: Optional[str] = None) -> bytes:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "ai-code-review-tool",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = token if token is not None else os.environ.get("GITHUB_TOKEN", "")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(_API + path, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.read()
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise GitHubError("Pull request not found (private or wrong URL).")
        if exc.code == 403:
            raise GitHubError("GitHub API rate limit reached; try again later or set GITHUB_TOKEN.")
        raise GitHubError(f"GitHub API error: HTTP {exc.code}.")
    except urllib.error.URLError as exc:
        raise GitHubError(f"Could not reach GitHub: {exc.reason}.")


def fetch_pr_files(owner: str, repo: str, number: int,
                   token: Optional[str] = None) -> List[dict]:
    """Return [{filename, language-hint, content}] for up to MAX_FILES files."""
    payload = _request(f"/repos/{owner}/{repo}/pulls/{number}/files?per_page=100", token)
    try:
        files = json.loads(payload)
    except json.JSONDecodeError:
        raise GitHubError("Unexpected response from the GitHub API.")

    results: List[dict] = []
    for item in files[:MAX_FILES]:
        if item.get("status") == "removed":
            continue
        filename = item.get("filename", "")
        raw_url = item.get("raw_url")
        content = ""
        if raw_url:
            req = urllib.request.Request(raw_url, headers={"User-Agent": "ai-code-review-tool"})
            try:
                with urllib.request.urlopen(req, timeout=20) as resp:
                    raw = resp.read(MAX_FILE_BYTES + 1)
                if len(raw) <= MAX_FILE_BYTES:
                    content = raw.decode("utf-8", errors="replace")
            except (urllib.error.URLError, ValueError):
                content = ""
        if not content and item.get("patch"):
            # fall back to the added lines of the diff when raw content fails
            added = [l[1:] for l in item["patch"].splitlines()
                     if l.startswith("+") and not l.startswith("+++")]
            content = "\n".join(added)
        if content:
            results.append({"filename": filename, "content": content})
    if not results:
        raise GitHubError("No reviewable file content found in this pull request.")
    return results
