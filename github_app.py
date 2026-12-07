"""GitHub App: OAuth sign-in, a connected-repos dashboard, per-repo PR events.

Composition root. Data access lives in storage.py, GitHub HTTP in github_client.py,
webhook dispatch in webhooks.py. Access tokens live only in the sessions table and
are re-checked live against GitHub on every view — never stored as durable permissions.
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode, urlsplit

from flask import Flask, abort, jsonify, redirect, render_template, request, session, url_for

import storage
import webhooks
from github_client import GitHubError, accessible, github_json


def create_app(config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SESSION_SECRET", ""),
        GITHUB_CLIENT_ID=os.environ.get("GITHUB_CLIENT_ID", ""),
        GITHUB_CLIENT_SECRET=os.environ.get("GITHUB_CLIENT_SECRET", ""),
        GITHUB_APP_SLUG=os.environ.get("GITHUB_APP_SLUG", ""),
        GITHUB_WEBHOOK_SECRET=os.environ.get("GITHUB_WEBHOOK_SECRET", ""),
        PUBLIC_BASE_URL=os.environ.get("PUBLIC_BASE_URL") or os.environ.get("BASE_URL", "http://localhost:8000"),
        DATABASE_URL=os.environ.get("DATABASE_URL_POOLED") or os.environ.get("DATABASE_URL", ""),
        MAX_CONTENT_LENGTH=2 * 1024 * 1024,
        SESSION_COOKIE_NAME="github_reviewer_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    if config:
        app.config.update(config)
    for name in ("SECRET_KEY", "GITHUB_WEBHOOK_SECRET"):
        if len(app.config[name]) < 32:
            raise ValueError(f"{name} must contain at least 32 characters")
    if not app.config["DATABASE_URL"]:
        raise ValueError("DATABASE_URL is required")
    base_url = app.config["PUBLIC_BASE_URL"].rstrip("/")
    parsed = urlsplit(base_url)
    local = parsed.hostname in ("localhost", "127.0.0.1", "::1")
    if (not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment
            or parsed.path or not (parsed.scheme == "https" or (parsed.scheme == "http" and local))):
        raise ValueError("PUBLIC_BASE_URL must be an HTTPS origin (HTTP is allowed on loopback)")
    app.config["SESSION_COOKIE_SECURE"] = parsed.scheme == "https"
    app.config["TRUSTED_HOSTS"] = [parsed.hostname]
    callback_url = base_url + "/auth/github/callback"
    slug = app.config["GITHUB_APP_SLUG"]
    # GitHub's native install/configure screen; None hides the button when unset.
    install_url = f"https://github.com/apps/{slug}/installations/new" if slug else None
    dsn = app.config["DATABASE_URL"]
    storage.init_schema(dsn)

    def current_account():
        """The logged-in session dict if still valid, else None (clearing stale cookie)."""
        account = storage.session_get(dsn, session.get("login_id"))
        if not account or account["expires"] <= time.time():
            logout_session()
            return None
        return account

    def logout_session():
        storage.forget(dsn, [session.get("login_id"), session.get("oauth_id")])
        session.clear()

    @app.after_request
    def secure_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self' 'unsafe-inline'; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
        )
        if parsed.scheme == "https":
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    @app.get("/healthz")
    def health():
        return jsonify(status="ok")

    @app.get("/auth/github")
    def login():
        if not app.config["GITHUB_CLIENT_ID"] or not app.config["GITHUB_CLIENT_SECRET"]:
            abort(503, "Configure GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET to enable sign-in.")
        storage.session_pop(dsn, session.pop("oauth_id", None))
        verifier, state = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        try:
            session["oauth_id"] = storage.remember(
                dsn, "oauth", {"state": state, "verifier": verifier, "expires": time.time() + 600})
        except storage.CapacityError:
            abort(503, "Too many active sign-ins. Please try again later.")
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        query = urlencode({"client_id": app.config["GITHUB_CLIENT_ID"], "redirect_uri": callback_url,
                           "state": state, "code_challenge": challenge, "code_challenge_method": "S256"})
        return redirect("https://github.com/login/oauth/authorize?" + query)

    @app.get("/auth/github/callback")
    def callback():
        pending = storage.session_pop(dsn, session.pop("oauth_id", None))
        state = request.args.get("state", "")
        if (not pending or pending["expires"] <= time.time() or not state
                or not hmac.compare_digest(state.encode(), pending["state"].encode())):
            abort(400, "Invalid or expired OAuth state. Start sign-in again.")
        if request.args.get("error") or not request.args.get("code"):
            abort(400, "GitHub authorization was denied or no code was returned.")
        try:
            result = github_json("https://github.com/login/oauth/access_token", data={
                "client_id": app.config["GITHUB_CLIENT_ID"], "client_secret": app.config["GITHUB_CLIENT_SECRET"],
                "code": request.args["code"], "redirect_uri": callback_url, "code_verifier": pending["verifier"],
            })
            token = result.get("access_token")
            lifetime = min(3600, int(result.get("expires_in", 3600)))
            if not isinstance(token, str) or not token or lifetime <= 0:
                raise GitHubError(502)
            user = github_json("https://api.github.com/user", token=token)
            if type(user.get("id")) is not int or user["id"] <= 0 or not isinstance(user.get("login"), str):
                raise GitHubError(502)
        except (GitHubError, ValueError, TypeError):
            abort(502, "GitHub sign-in failed. Please start sign-in again.")
        logout_session()
        try:
            session["login_id"] = storage.remember(
                dsn, "login",
                {"token": token, "user": {"id": user["id"], "login": user["login"]},
                 "csrf": secrets.token_urlsafe(32), "expires": time.time() + lifetime},
                user_id=user["id"])
        except storage.CapacityError:
            abort(503, "Too many active sign-ins. Please try again later.")
        return redirect(url_for("dashboard"))

    @app.post("/logout")
    def logout():
        account = storage.session_get(dsn, session.get("login_id"))
        csrf = request.form.get("csrf", "")
        if not account or not hmac.compare_digest(csrf.encode(), account["csrf"].encode()):
            abort(400, "Invalid logout request.")
        logout_session()
        return redirect(url_for("dashboard"))

    def visible_repositories(account):
        """Repos the app is connected to AND this user can read live. Fails closed on 401."""
        repos = storage.list_repositories(dsn)

        def check(repo):
            return repo, accessible(repo["full_name"], repo["repo_id"], account["token"])

        try:
            with ThreadPoolExecutor(max_workers=8) as executor:
                return [repo for repo, ok in executor.map(check, repos) if ok]
        except GitHubError as error:
            if error.status == 401:
                logout_session()
                return None
            abort(502, "Could not verify repository access with GitHub.")

    @app.get("/")
    def dashboard():
        account = current_account()
        if not account:
            return render_template("github_dashboard.html", account=None, install_url=install_url)
        repos = visible_repositories(account)
        if repos is None:
            return redirect(url_for("login"))
        return render_template("github_dashboard.html", account=account, repos=repos, install_url=install_url)

    @app.get("/repos/<int:repo_id>")
    def repo_detail(repo_id):
        account = current_account()
        if not account:
            return redirect(url_for("login"))
        repo = storage.get_repository(dsn, repo_id)
        if not repo:
            abort(404)
        try:
            if not accessible(repo["full_name"], repo["repo_id"], account["token"]):
                abort(404)  # don't reveal existence of a repo the user can't see
        except GitHubError as error:
            if error.status == 401:
                logout_session()
                return redirect(url_for("login"))
            abort(502, "Could not verify repository access with GitHub.")
        events = []
        for row in storage.list_events(dsn, repo_id):
            row["pr_url"] = f"https://github.com/{repo['full_name']}/pull/{row['pr_number']}"
            row["formatted_payload"] = json.dumps(row["payload"], indent=2, ensure_ascii=True)
            events.append(row)
        return render_template("repo_detail.html", account=account, repo=repo, events=events)

    @app.post("/repos/remove")
    def remove_repo():
        account = current_account()
        if not account:
            abort(403)
        csrf = request.form.get("csrf", "")
        if not hmac.compare_digest(csrf.encode(), account["csrf"].encode()):
            abort(400, "Invalid request.")
        repo_id = request.form.get("repo_id", "")
        if not repo_id.isdigit():
            abort(400, "Invalid repository.")
        repo = storage.get_repository(dsn, int(repo_id))
        # Only let a user remove a repo they can actually see.
        if repo and accessible(repo["full_name"], repo["repo_id"], account["token"]):
            storage.delete_repository(dsn, int(repo_id))
        return redirect(url_for("dashboard"))

    # --- JSON API (consumed by the React SPA) --------------------------------

    def _csrf_from_header():
        return request.headers.get("X-CSRF-Token", "")

    @app.get("/api/me")
    def api_me():
        account = current_account()
        if not account:
            return jsonify(error="unauthenticated"), 401
        return jsonify(user=account["user"], csrf=account["csrf"], install_url=install_url)

    @app.get("/api/repos")
    def api_repos():
        account = current_account()
        if not account:
            return jsonify(error="unauthenticated"), 401
        repos = visible_repositories(account)
        if repos is None:
            return jsonify(error="unauthenticated"), 401
        return jsonify(repos=[dict(r) for r in repos])

    @app.get("/api/repos/<int:repo_id>/events")
    def api_repo_events(repo_id):
        account = current_account()
        if not account:
            return jsonify(error="unauthenticated"), 401
        repo = storage.get_repository(dsn, repo_id)
        if not repo:
            return jsonify(error="not found"), 404
        try:
            if not accessible(repo["full_name"], repo["repo_id"], account["token"]):
                return jsonify(error="not found"), 404
        except GitHubError as error:
            if error.status == 401:
                logout_session()
                return jsonify(error="unauthenticated"), 401
            return jsonify(error="github error"), 502
        events = []
        for row in storage.list_events(dsn, repo_id):
            e = dict(row)
            e["pr_url"] = f"https://github.com/{repo['full_name']}/pull/{row['pr_number']}"
            e["received_at"] = row["received_at"].isoformat() if row["received_at"] else None
            events.append(e)
        return jsonify(repo=dict(repo), events=events)

    @app.delete("/api/repos/<int:repo_id>")
    def api_remove_repo(repo_id):
        account = current_account()
        if not account:
            return jsonify(error="unauthenticated"), 401
        csrf = _csrf_from_header()
        if not hmac.compare_digest(csrf.encode(), account["csrf"].encode()):
            return jsonify(error="invalid csrf"), 403
        repo = storage.get_repository(dsn, int(repo_id))
        if repo and accessible(repo["full_name"], repo["repo_id"], account["token"]):
            storage.delete_repository(dsn, int(repo_id))
        return "", 204

    @app.post("/api/logout")
    def api_logout():
        account = storage.session_get(dsn, session.get("login_id"))
        csrf = _csrf_from_header()
        if not account or not hmac.compare_digest(csrf.encode(), account["csrf"].encode()):
            return jsonify(error="invalid csrf"), 403
        logout_session()
        return "", 204

    @app.post("/webhooks/github")
    def webhook():
        raw = request.get_data()
        status, code = webhooks.handle_webhook(
            dsn, app.config["GITHUB_WEBHOOK_SECRET"], raw,
            request.headers.get("X-GitHub-Event"),
            request.headers.get("X-Hub-Signature-256", ""),
            request.get_json(silent=True) if request.is_json else None,
            delivery=request.headers.get("X-GitHub-Delivery", ""),
        )
        if code == 401:
            abort(401, "Invalid webhook signature.")
        if code == 400 and not request.is_json:
            abort(415, "Expected a JSON webhook.")
        return jsonify(status=status), code

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=8000, debug=False)
