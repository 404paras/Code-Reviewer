import os
import runpy
import unittest
from pathlib import Path
from unittest.mock import patch

from deployment_setup import create_setup_app, https_origin


class DeploymentSetupTests(unittest.TestCase):
    def entrypoint(self, environment):
        path = Path(__file__).resolve().parents[1] / "app.py"
        with patch.dict(os.environ, environment, clear=True):
            return runpy.run_path(str(path))["app"]

    def test_vercel_startup_needs_no_secrets_and_never_initializes_sqlite(self):
        with patch("github_app.create_app") as factory:
            app = self.entrypoint({"VERCEL": "1", "VERCEL_PROJECT_PRODUCTION_URL": "example.vercel.app"})
            factory.assert_not_called()
        response = app.test_client().get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"The setup page is running", response.data)
        self.assertIn(b"Authentication and PR events are disabled", response.data)
        self.assertNotIn("Set-Cookie", response.headers)

    def test_vercel_stays_setup_only_when_all_credentials_are_configured(self):
        environment = {"VERCEL": "1", "PUBLIC_BASE_URL": "https://example.vercel.app",
                       "SESSION_SECRET": "signing-secret-" * 4, "GITHUB_WEBHOOK_SECRET": "webhook-secret-" * 4,
                       "GITHUB_CLIENT_ID": "client-id-value", "GITHUB_CLIENT_SECRET": "client-secret-value",
                       "GITHUB_EVENTS_DB": "/var/task/read-only.sqlite3"}
        with patch("github_app.create_app") as factory:
            app = self.entrypoint(environment)
            factory.assert_not_called()
        response = app.test_client().get("/")
        self.assertEqual(response.status_code, 200)
        for name in ("SESSION_SECRET", "GITHUB_WEBHOOK_SECRET", "GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET"):
            self.assertIn(name.encode(), response.data)
            self.assertNotIn(environment[name].encode(), response.data)

    def test_missing_configuration_and_read_only_disk_return_setup_not_startup_errors(self):
        app = self.entrypoint({"VERCEL": "0"})
        self.assertEqual(app.test_client().get("/").status_code, 200)
        self.assertIn(b"configuration is missing or invalid", app.test_client().get("/").data)
        for error in (ValueError("sensitive exception text"), OSError("sensitive filesystem path")):
            with patch("github_app.create_app", side_effect=error):
                app = self.entrypoint({"VERCEL": "0"})
            response = app.test_client().get("/")
            self.assertEqual(response.status_code, 200)
            self.assertNotIn(b"sensitive", response.data)

    def test_disabled_routes_fail_closed_without_accepting_events(self):
        client = create_setup_app("Setup only", {}).test_client()
        for path in ("/auth/github", "/auth/github/callback?code=secret&state=state"):
            response = client.get(path)
            self.assertEqual(response.status_code, 503)
            self.assertEqual(response.json["error"], "deployment_not_configured")
            self.assertNotIn(b"secret", response.data)
        for path in ("/webhooks/github", "/logout"):
            self.assertEqual(client.post(path, json={"action": "opened"}).status_code, 503)
        health = client.get("/healthz")
        self.assertEqual(health.status_code, 503)
        self.assertEqual(health.json, {"status": "setup_required", "auth_enabled": False, "events_enabled": False})

    def test_production_origin_generates_all_urls_without_trusting_request_host(self):
        environment = {"VERCEL_PROJECT_PRODUCTION_URL": "stable.example.com",
                       "VERCEL_URL": "per-deployment.example.com"}
        client = create_setup_app("Setup only", environment).test_client()
        page = client.get("/", base_url="https://attacker.example.com").data
        for suffix in ("", "/auth/github/callback", "/webhooks/github", "/auth/github", "/healthz"):
            self.assertIn(("https://stable.example.com" + suffix).encode(), page)
        self.assertNotIn(b"attacker.example.com", page)
        self.assertNotIn(b"per-deployment.example.com", page)

    def test_custom_origin_precedence_and_deployment_fallback_warning(self):
        environment = {"PUBLIC_BASE_URL": "https://custom.example.com/",
                       "VERCEL_PROJECT_PRODUCTION_URL": "stable.example.com"}
        page = create_setup_app("Setup only", environment).test_client().get("/").data
        self.assertIn(b"https://custom.example.com/auth/github/callback", page)
        self.assertNotIn(b"stable.example.com", page)
        page = create_setup_app("Setup only", {"VERCEL_URL": "per-build.vercel.app"}).test_client().get("/").data
        self.assertIn(b"not a verified public production URL", page)

    def test_invalid_origins_are_not_echoed_and_configuration_problems_are_visible(self):
        environment = {"PUBLIC_BASE_URL": "https://user:private-password@example.com",
                       "VERCEL_PROJECT_PRODUCTION_URL": "stable.example.com", "SESSION_SECRET": "short-secret"}
        page = create_setup_app("Setup only", environment).test_client().get("/").data
        self.assertIn(b"https://stable.example.com", page)
        self.assertIn(b"Invalid for deployment", page)
        self.assertIn(b"Too short", page)
        self.assertNotIn(b"private-password", page)
        self.assertNotIn(b"short-secret", page)

    def test_setup_page_escapes_text_and_sets_security_headers(self):
        response = create_setup_app("<script>alert(1)</script>", {}).test_client().get("/")
        self.assertNotIn(b"<script>", response.data)
        self.assertIn(b"&lt;script&gt;", response.data)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
        self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])

    def test_origin_validation(self):
        self.assertEqual(https_origin("https://example.com/"), "https://example.com")
        for value in ("http://localhost:8000", "https://example.com/path", "https://example.com?x=y",
                      "https://example.com#fragment", "https://user:pass@example.com", "https://example.com:bad",
                      "https://example.com:0", "https://exa mple.com", "https://", "https://[invalid"):
            self.assertIsNone(https_origin(value))


if __name__ == "__main__":
    unittest.main()
