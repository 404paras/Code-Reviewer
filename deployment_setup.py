"""Read-only deployment instructions; no sessions, tokens, or event storage."""

import os
from urllib.parse import urlsplit

from flask import Flask, jsonify, render_template


def https_origin(value):
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except (TypeError, ValueError):
        return None
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment
            or port == 0 or any(character.isspace() for character in value)):
        return None
    return value.rstrip("/")


def create_setup_app(reason, environment=None):
    environment = dict(os.environ if environment is None else environment)
    if not environment.get("PUBLIC_BASE_URL") and environment.get("BASE_URL"):
        environment["PUBLIC_BASE_URL"] = environment["BASE_URL"]
    app = Flask(__name__)
    # Only configured/platform origins are used, never an untrusted request Host.
    origin, origin_source = None, None
    for name in ("PUBLIC_BASE_URL", "VERCEL_PROJECT_PRODUCTION_URL", "VERCEL_BRANCH_URL", "VERCEL_URL"):
        value = environment.get(name, "")
        candidate = https_origin(value if name == "PUBLIC_BASE_URL" else "https://" + value) if value else None
        if candidate:
            origin, origin_source = candidate, name
            break
    settings = []
    for name in ("PUBLIC_BASE_URL", "SESSION_SECRET", "GITHUB_WEBHOOK_SECRET", "GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET", "DATABASE_URL"):
        value = environment.get(name, "")
        status = "Set (not verified)" if value else "Missing"
        if name in ("SESSION_SECRET", "GITHUB_WEBHOOK_SECRET") and value and len(value) < 32:
            status = "Too short: at least 32 characters required"
        if name == "PUBLIC_BASE_URL" and value and not https_origin(value):
            status = "Invalid for deployment: use an HTTPS origin without a path or credentials"
        settings.append({"name": name, "status": status})
    urls = None if not origin else {
        "Homepage URL": origin,
        "Redirect URI / Callback URL": origin + "/auth/github/callback",
        "Webhook URL (keep inactive)": origin + "/webhooks/github",
        "Sign-in URL (disabled)": origin + "/auth/github",
        "Health URL": origin + "/healthz",
    }

    @app.after_request
    def secure_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self' 'unsafe-inline'; "
            "form-action 'none'; frame-ancestors 'none'; base-uri 'none'"
        )
        return response

    @app.get("/")
    def setup():
        return render_template("deployment_setup.html", reason=reason, settings=settings,
                               origin=origin, origin_source=origin_source, urls=urls)

    @app.get("/healthz")
    def health():
        return jsonify(status="setup_required", auth_enabled=False, events_enabled=False), 503

    @app.get("/auth/github")
    @app.get("/auth/github/callback")
    @app.post("/webhooks/github")
    @app.post("/logout")
    def unavailable():
        return jsonify(error="deployment_not_configured", message=(
            "Authentication and PR event storage are disabled in this setup-only build. "
            "Shared storage is required on Vercel. See the homepage for setup instructions."
        )), 503

    return app
