"""GitHub webhook verification and dispatch. Pure logic — returns (status, http_code).

Handles: pull_request.opened (store event), github_app_authorization.revoked
(drop user sessions), installation / installation_repositories (track or remove
connected repos). Removing a repo cascades its events in the database.
"""

import hashlib
import hmac
import json
import re

import storage

FULL_NAME = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+")


def verify_signature(secret, raw, signature):
    expected = "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
    return hmac.compare_digest((signature or "").encode(), expected.encode())


def _valid_repo(repo):
    """Validate a repository object from any webhook; return (repo_id, full_name) or None."""
    if not isinstance(repo, dict) or type(repo.get("id")) is not int or repo["id"] <= 0:
        return None
    name = repo.get("full_name")
    if (not isinstance(name, str) or not FULL_NAME.fullmatch(name)
            or name.split("/")[1] in (".", "..")):
        return None
    return repo["id"], name


def _installation(payload):
    """Extract (installation_id, account_login) or (None, '')."""
    inst = payload.get("installation")
    if not isinstance(inst, dict) or type(inst.get("id")) is not int:
        return None, ""
    account = inst.get("account")
    login = account.get("login") if isinstance(account, dict) else ""
    return inst["id"], login if isinstance(login, str) else ""


def _track(dsn, installation_id, account_login, repos):
    for repo in repos if isinstance(repos, list) else []:
        valid = _valid_repo(repo)
        if valid:
            storage.upsert_repository(dsn, valid[0], installation_id, valid[1], account_login)


def _untrack(dsn, installation_id, repos):
    ids = [v[0] for v in (_valid_repo(r) for r in (repos if isinstance(repos, list) else [])) if v]
    if ids:
        storage.delete_installation(dsn, installation_id, ids)


def handle_webhook(dsn, secret, raw, event, signature, json_body, delivery=""):
    """Returns (status_string, http_code). json_body is the already-parsed dict or None."""
    if not verify_signature(secret, raw, signature):
        return "invalid signature", 401
    if not isinstance(json_body, dict):
        return "bad request", 400
    payload = json_body
    action = payload.get("action")

    if event == "github_app_authorization" and action == "revoked":
        sender = payload.get("sender")
        if isinstance(sender, dict) and isinstance(sender.get("id"), int):
            storage.forget_user(dsn, sender["id"])
        return "authorization revoked", 200

    if event == "installation":
        installation_id, login = _installation(payload)
        if installation_id is None:
            return "ignored", 200
        if action == "deleted":
            storage.delete_installation(dsn, installation_id)
        elif action in ("created", "new_permissions_accepted", "unsuspend"):
            _track(dsn, installation_id, login, payload.get("repositories"))
        return "installation processed", 200

    if event == "installation_repositories":
        installation_id, login = _installation(payload)
        if installation_id is None:
            return "ignored", 200
        _untrack(dsn, installation_id, payload.get("repositories_removed"))
        _track(dsn, installation_id, login, payload.get("repositories_added"))
        return "installation repositories processed", 200

    if event != "pull_request" or action != "opened":
        return "ignored", 200

    installation_id, login = _installation(payload)
    repo = _valid_repo(payload.get("repository"))
    pr = payload.get("pull_request")
    if (installation_id is None or repo is None or not isinstance(pr, dict)
            or not delivery or len(delivery) > 128
            or type(pr.get("number")) is not int or pr["number"] <= 0
            or not isinstance(pr.get("title"), str)):
        return "bad request", 400
    repo_id, full_name = repo
    # A PR event on a repo we haven't tracked yet (webhook ordering / missed install):
    # record the repo so the event has an owner, then store the event.
    storage.upsert_repository(dsn, repo_id, installation_id, full_name, login)
    inserted = storage.insert_event(dsn, delivery, repo_id, pr["number"], "opened", payload)
    return ("received", 202) if inserted else ("duplicate", 200)
