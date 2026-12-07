"""GitHub App OAuth sign-in and a read-only PR-opened event dashboard."""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

import psycopg2
import psycopg2.extras
from flask import Flask, abort, jsonify, redirect, render_template, request, session, url_for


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


@contextmanager
def database(dsn):
    conn = psycopg2.connect(dsn, cursor_factory=psycopg2.extras.RealDictCursor)
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def create_app(config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SESSION_SECRET", ""),
        GITHUB_CLIENT_ID=os.environ.get("GITHUB_CLIENT_ID", ""),
        GITHUB_CLIENT_SECRET=os.environ.get("GITHUB_CLIENT_SECRET", ""),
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

    dsn = app.config["DATABASE_URL"]
    with database(dsn) as conn:
        with conn.cursor() as cur:
            cur.execute("""CREATE TABLE IF NOT EXISTS github_events (
                id SERIAL PRIMARY KEY, delivery TEXT NOT NULL UNIQUE, received TEXT NOT NULL,
                repo_id BIGINT NOT NULL, full_name TEXT NOT NULL, pr_number INTEGER NOT NULL,
                payload TEXT NOT NULL)""")
            cur.execute("""CREATE TABLE IF NOT EXISTS sessions (
                key TEXT PRIMARY KEY, value TEXT NOT NULL, expires DOUBLE PRECISION NOT NULL)""")

    def remember(value):
        # Evict expired rows, enforce capacity, insert new session.
        key = secrets.token_urlsafe(32)
        with database(dsn) as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM sessions WHERE expires <= %s", (time.time(),))
                cur.execute("SELECT COUNT(*) AS n FROM sessions")
                row = cur.fetchone()
                if row["n"] >= 1000:
                    abort(503, "Too many active sign-ins. Please try again later.")
                cur.execute(
                    "INSERT INTO sessions (key, value, expires) VALUES (%s, %s, %s)",
                    (key, json.dumps(value), value["expires"]),
                )
        return key

    def forget():
        ids = [session.get("login_id"), session.get("oauth_id")]
        ids = [i for i in ids if i]
        if ids:
            with database(dsn) as conn:
                with conn.cursor() as cur:
                    cur.execute("DELETE FROM sessions WHERE key = ANY(%s)", (ids,))
        session.clear()

    def session_get(key):
        if not key:
            return None
        with database(dsn) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT value FROM sessions WHERE key = %s AND expires > %s",
                            (key, time.time()))
                row = cur.fetchone()
        return json.loads(row["value"]) if row else None

    def session_pop(key):
        if not key:
            return None
        with database(dsn) as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM sessions WHERE key = %s AND expires > %s RETURNING value",
                            (key, time.time()))
                row = cur.fetchone()
        return json.loads(row["value"]) if row else None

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
        session_pop(session.pop("oauth_id", None))
        verifier, state = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        session["oauth_id"] = remember({"state": state, "verifier": verifier, "expires": time.time() + 600})
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        query = urlencode({"client_id": app.config["GITHUB_CLIENT_ID"], "redirect_uri": callback_url,
                           "state": state, "code_challenge": challenge, "code_challenge_method": "S256"})
        return redirect("https://github.com/login/oauth/authorize?" + query)

    @app.get("/auth/github/callback")
    def callback():
        pending = session_pop(session.pop("oauth_id", None))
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
        forget()
        session["login_id"] = remember({"token": token, "user": {"id": user["id"], "login": user["login"]},
                                        "csrf": secrets.token_urlsafe(32), "expires": time.time() + lifetime})
        return redirect(url_for("dashboard"))

    @app.post("/logout")
    def logout():
        account = session_get(session.get("login_id"))
        csrf = request.form.get("csrf", "")
        if not account or not hmac.compare_digest(csrf.encode(), account["csrf"].encode()):
            abort(400, "Invalid logout request.")
        forget()
        return redirect(url_for("dashboard"))

    @app.get("/")
    def dashboard():
        account = session_get(session.get("login_id"))
        if not account or account["expires"] <= time.time():
            forget()
            return render_template("github_dashboard.html", account=None)
        with database(dsn) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM github_events ORDER BY id DESC LIMIT 50")
                rows = [dict(row) for row in cur.fetchall()]
        repositories = {(row["repo_id"], row["full_name"]) for row in rows}

        def accessible(repository):
            repo_id, full_name = repository
            try:
                result = github_json("https://api.github.com/repos/" + full_name, token=account["token"])
            except GitHubError as error:
                if error.status in (403, 404, 301, 302):
                    return repository, False
                raise
            return repository, result.get("id") == repo_id

        try:
            with ThreadPoolExecutor(max_workers=8) as executor:
                permissions = dict(executor.map(accessible, repositories))
        except GitHubError as error:
            if error.status == 401:
                forget()
                return redirect(url_for("login"))
            abort(502, "Could not verify repository access with GitHub. No events were displayed.")
        events = []
        for row in rows:
            if permissions.get((row["repo_id"], row["full_name"])):
                row["data"] = json.loads(row["payload"])
                row["formatted_payload"] = json.dumps(row["data"], indent=2, ensure_ascii=True)
                row["pr_url"] = f"https://github.com/{row['full_name']}/pull/{row['pr_number']}"
                events.append(row)
        return render_template("github_dashboard.html", account=account, events=events)

    @app.post("/webhooks/github")
    def webhook():
        raw = request.get_data()
        expected = "sha256=" + hmac.new(app.config["GITHUB_WEBHOOK_SECRET"].encode(), raw, hashlib.sha256).hexdigest()
        signature = request.headers.get("X-Hub-Signature-256", "")
        if not hmac.compare_digest(signature.encode(), expected.encode()):
            abort(401, "Invalid webhook signature.")
        if not request.is_json:
            abort(415, "Expected a JSON webhook.")
        payload = request.get_json()
        if not isinstance(payload, dict):
            abort(400, "Expected a JSON object.")
        event = request.headers.get("X-GitHub-Event")
        if event == "github_app_authorization" and payload.get("action") == "revoked":
            sender = payload.get("sender")
            if isinstance(sender, dict) and isinstance(sender.get("id"), int):
                with database(dsn) as conn:
                    with conn.cursor() as cur:
                        cur.execute("DELETE FROM sessions WHERE value::jsonb->'user'->>'id' = %s",
                                    (str(sender["id"]),))
            return jsonify(status="authorization revoked")
        if event != "pull_request" or payload.get("action") != "opened":
            return jsonify(status="ignored")
        repo, pr = payload.get("repository"), payload.get("pull_request")
        delivery = request.headers.get("X-GitHub-Delivery", "")
        if (not isinstance(repo, dict) or not isinstance(pr, dict) or not delivery or len(delivery) > 128
                or type(repo.get("id")) is not int or repo["id"] <= 0
                or not isinstance(repo.get("full_name"), str)
                or not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", repo["full_name"])
                or repo["full_name"].split("/")[1] in (".", "..")
                or type(pr.get("number")) is not int or pr["number"] <= 0
                or not isinstance(pr.get("title"), str)):
            abort(400, "Missing or invalid PR event fields.")
        with database(dsn) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO github_events (delivery, received, repo_id, full_name, pr_number, payload) "
                    "VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT(delivery) DO NOTHING",
                    (delivery, datetime.now(timezone.utc).isoformat(), repo["id"], repo["full_name"],
                     pr["number"], json.dumps(payload, ensure_ascii=True)),
                )
                inserted = cur.rowcount
                cur.execute("DELETE FROM github_events WHERE id NOT IN "
                            "(SELECT id FROM github_events ORDER BY id DESC LIMIT 100)")
        return jsonify(status="received" if inserted else "duplicate"), 202 if inserted else 200

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=8000, debug=False)
