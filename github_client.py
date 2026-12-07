"""GitHub HTTP client. No redirects are followed so a token can't leak to another host."""

import json
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener


class GitHubError(Exception):
    def __init__(self, status):
        self.status = status
        super().__init__("GitHub request failed")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # Never forward an access token to a redirected host.


def github_json(url, token=None, data=None):
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "context-aware-pr-events"}
    if token:
        headers.update({"Authorization": f"Bearer {token}", "X-GitHub-Api-Version": "2026-03-10"})
    body = None
    if data is not None:
        headers["Accept"] = "application/json"
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        body = urlencode(data).encode("utf-8")
    try:
        with build_opener(NoRedirect()).open(Request(url, data=body, headers=headers), timeout=5) as response:
            result = json.load(response)
    except HTTPError as error:
        status = error.code
        error.close()
        raise GitHubError(status) from None
    except (URLError, OSError, ValueError):
        raise GitHubError(502) from None
    if not isinstance(result, dict) or result.get("error"):
        raise GitHubError(502)
    return result


def accessible(full_name, repo_id, token):
    """True if the token can read this repo AND the live repo id matches (rename/spoof guard).

    Treats 403/404/301/302 as "no access". Re-raises other GitHubErrors (e.g. 401/5xx)
    so the caller can fail closed.
    """
    try:
        result = github_json("https://api.github.com/repos/" + full_name, token=token)
    except GitHubError as error:
        if error.status in (403, 404, 301, 302):
            return False
        raise
    return result.get("id") == repo_id
