import base64
import copy
import hashlib
import hmac
import json
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit
from unittest.mock import MagicMock, patch

from github_app import GitHubError, create_app, github_json


class GitHubAppTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "events.sqlite3"
        self.config = {
            "TESTING": True, "SECRET_KEY": "s" * 32, "GITHUB_WEBHOOK_SECRET": "w" * 32,
            "PUBLIC_BASE_URL": "http://localhost:8000", "GITHUB_EVENTS_DB": str(self.path),
            "GITHUB_CLIENT_ID": "client-id", "GITHUB_CLIENT_SECRET": "client-secret",
        }
        self.app = create_app(self.config)
        self.client = self.app.test_client()
        self.payload = {
            "action": "opened", "number": 7, "installation": {"id": 99},
            "repository": {"id": 123, "full_name": "owner/private-repo", "private": True},
            "pull_request": {"id": 456, "number": 7, "title": "Private PR title", "body": "Secret PR body",
                             "user": {"login": "contributor"}, "draft": False,
                             "head": {"ref": "feature", "sha": "a" * 40}, "base": {"ref": "main"}},
        }

    def begin_login(self, client=None):
        response = (client or self.client).get("/auth/github")
        self.assertEqual(response.status_code, 302)
        return parse_qs(urlsplit(response.location).query)

    def sign_in(self, client=None, login="alice", lifetime=3600):
        client = client or self.client
        query = self.begin_login(client)
        with patch("github_app.github_json", side_effect=[
            {"access_token": "private-access-token-" + login, "expires_in": lifetime, "refresh_token": "private-refresh-token"},
            {"id": 1 if login == "alice" else 2, "login": login},
        ]) as api:
            response = client.get("/auth/github/callback", query_string={"state": query["state"][0], "code": "oauth-code"})
        self.assertEqual(response.status_code, 302)
        return query, api

    def deliver(self, payload=None, delivery="delivery-1", event="pull_request", raw=None, signature=None, content_type="application/json"):
        body = raw if raw is not None else json.dumps(payload or self.payload).encode()
        signature = signature if signature is not None else "sha256=" + hmac.new(b"w" * 32, body, hashlib.sha256).hexdigest()
        return self.client.post("/webhooks/github", data=body, content_type=content_type, headers={
            "X-Hub-Signature-256": signature, "X-GitHub-Event": event, "X-GitHub-Delivery": delivery,
        })

    def event_count(self):
        with closing(sqlite3.connect(self.path)) as connection:
            return connection.execute("SELECT count(*) FROM github_events").fetchone()[0]

    def test_anonymous_page_does_not_expose_events(self):
        self.deliver()
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Sign in with GitHub", response.data)
        self.assertNotIn(b"Private PR title", response.data)
        self.assertNotIn(b"private-repo", response.data)
        self.assertEqual(self.client.get("/healthz").json, {"status": "ok"})

    def test_oauth_redirect_pkce_and_server_side_tokens(self):
        query, api = self.sign_in()
        self.assertEqual(query["redirect_uri"], ["http://localhost:8000/auth/github/callback"])
        self.assertEqual(query["code_challenge_method"], ["S256"])
        exchange = api.call_args_list[0].kwargs["data"]
        challenge = base64.urlsafe_b64encode(hashlib.sha256(exchange["code_verifier"].encode()).digest()).decode().rstrip("=")
        self.assertEqual(challenge, query["code_challenge"][0])
        self.assertEqual(exchange["redirect_uri"], query["redirect_uri"][0])
        with self.client.session_transaction() as cookie:
            self.assertEqual(set(cookie), {"login_id"})
            self.assertNotIn("private-access-token", str(dict(cookie)))
        self.assertEqual(self.client.get("/").status_code, 200)

    def test_missing_wrong_expired_and_replayed_oauth_state(self):
        self.assertEqual(self.client.get("/auth/github/callback?code=x").status_code, 400)
        query = self.begin_login()
        with patch("github_app.github_json") as api:
            response = self.client.get("/auth/github/callback", query_string={"state": "wrong", "code": "x"})
            self.assertEqual(response.status_code, 400)
            self.assertEqual(self.client.get("/auth/github/callback", query_string={"state": query["state"][0], "code": "x"}).status_code, 400)
            api.assert_not_called()
        query = self.begin_login()
        with patch("github_app.time.time", return_value=time.time() + 601), patch("github_app.github_json") as api:
            self.assertEqual(self.client.get("/auth/github/callback", query_string={"state": query["state"][0], "code": "x"}).status_code, 400)
            api.assert_not_called()
        query, _ = self.sign_in()
        self.assertEqual(self.client.get("/auth/github/callback", query_string={"state": query["state"][0], "code": "x"}).status_code, 400)

    def test_oauth_denial_and_provider_errors(self):
        query = self.begin_login()
        self.assertEqual(self.client.get("/auth/github/callback", query_string={"state": query["state"][0], "error": "access_denied"}).status_code, 400)
        for result in ({"access_token": ""}, {"access_token": "secret", "expires_in": "invalid"}, GitHubError(502)):
            query = self.begin_login()
            with patch("github_app.github_json", side_effect=result if isinstance(result, Exception) else None,
                       return_value=result):
                response = self.client.get("/auth/github/callback", query_string={"state": query["state"][0], "code": "x"})
            self.assertEqual(response.status_code, 502)
            self.assertNotIn(b"access_token", response.data)

    def test_new_login_does_not_log_out_existing_account(self):
        self.sign_in()
        self.begin_login()
        self.assertIn(b"Signed in as", self.client.get("/").data)

    def test_logout_requires_csrf_and_removes_session(self):
        self.sign_in()
        self.assertEqual(self.client.get("/logout").status_code, 405)
        self.assertEqual(self.client.post("/logout").status_code, 400)
        page = self.client.get("/").data.decode()
        csrf = page.split('name="csrf" value="')[1].split('"')[0]
        self.assertEqual(self.client.post("/logout", data={"csrf": csrf}).status_code, 302)
        self.assertIn(b"Sign in with GitHub", self.client.get("/").data)

    def test_webhook_signature_and_body_validation(self):
        self.assertEqual(self.deliver(signature="").status_code, 401)
        self.assertEqual(self.deliver(signature="sha256=" + "0" * 64).status_code, 401)
        body = json.dumps(self.payload).encode()
        signature = "sha256=" + hmac.new(b"w" * 32, body, hashlib.sha256).hexdigest()
        self.assertEqual(self.deliver(raw=body + b" ", signature=signature).status_code, 401)
        self.assertEqual(self.deliver(raw=b"not-json").status_code, 400)
        self.assertEqual(self.deliver(raw=b"[]").status_code, 400)
        self.assertEqual(self.deliver(content_type="text/plain").status_code, 415)
        self.assertEqual(self.deliver(raw=b"x" * (2 * 1024 * 1024 + 1)).status_code, 413)
        self.assertEqual(self.event_count(), 0)

    def test_only_opened_prs_are_saved_and_duplicates_are_ignored(self):
        for action in ("synchronize", "closed", "reopened", "ready_for_review"):
            payload = copy.deepcopy(self.payload)
            payload["action"] = action
            self.assertEqual(self.deliver(payload).json, {"status": "ignored"})
        self.assertEqual(self.deliver(event="ping").json, {"status": "ignored"})
        self.assertEqual(self.deliver().status_code, 202)
        self.assertEqual(self.deliver().json, {"status": "duplicate"})
        self.assertEqual(self.event_count(), 1)

    def test_malformed_prs_and_unsafe_repository_paths_are_rejected(self):
        for name in ("owner/../user", "owner/..", "owner/repo?x=y", "owner/repo#fragment", "owner/repo%2Fother"):
            payload = copy.deepcopy(self.payload)
            payload["repository"]["full_name"] = name
            self.assertEqual(self.deliver(payload).status_code, 400)
        for field in ("repository", "pull_request"):
            payload = copy.deepcopy(self.payload)
            payload[field] = None
            self.assertEqual(self.deliver(payload).status_code, 400)
        self.assertEqual(self.deliver(delivery="").status_code, 400)
        self.assertEqual(self.event_count(), 0)

    def test_multi_user_visibility_and_access_revocation(self):
        self.deliver()
        bob = self.app.test_client()
        self.sign_in(login="alice")
        self.sign_in(bob, login="bob")

        def permissions(url, token=None):
            if token == "private-access-token-alice":
                return {"id": 123}
            raise GitHubError(404)

        with patch("github_app.github_json", side_effect=permissions):
            self.assertIn(b"Private PR title", self.client.get("/").data)
            self.assertNotIn(b"Private PR title", bob.get("/").data)
            self.assertNotIn(b"Secret PR body", bob.get("/").data)
            self.assertNotIn(b"private-repo", bob.get("/").data)
        with patch("github_app.github_json", side_effect=GitHubError(404)):
            self.assertNotIn(b"Secret PR body", self.client.get("/").data)

    def test_access_checks_are_deduplicated_and_verify_repository_id(self):
        self.deliver()
        self.deliver(delivery="delivery-2")
        self.sign_in()
        with patch("github_app.github_json", return_value={"id": 123}) as api:
            self.assertIn(b"Secret PR body", self.client.get("/").data)
            api.assert_called_once()
        with patch("github_app.github_json", return_value={"id": 999}):
            self.assertNotIn(b"Secret PR body", self.client.get("/").data)

    def test_provider_errors_fail_closed_and_expired_tokens_sign_out(self):
        self.deliver()
        self.sign_in()
        for status in (403, 404, 301):
            with patch("github_app.github_json", side_effect=GitHubError(status)):
                self.assertNotIn(b"Private PR title", self.client.get("/").data)
        with patch("github_app.github_json", side_effect=GitHubError(500)):
            response = self.client.get("/")
            self.assertEqual(response.status_code, 502)
            self.assertNotIn(b"Private PR title", response.data)
        with patch("github_app.github_json", side_effect=GitHubError(401)):
            self.assertEqual(self.client.get("/").location, "/auth/github")
        self.sign_in(lifetime=1)
        with patch("github_app.time.time", return_value=time.time() + 2):
            self.assertIn(b"Sign in with GitHub", self.client.get("/").data)

    def test_authorization_revoked_removes_matching_user_sessions(self):
        self.sign_in()
        bob = self.app.test_client()
        self.sign_in(bob, login="bob")
        self.assertEqual(self.deliver({"action": "revoked", "sender": {"id": 1}}, event="github_app_authorization").status_code, 200)
        self.assertIn(b"Sign in with GitHub", self.client.get("/").data)
        self.assertIn(b"Signed in as", bob.get("/").data)

    def test_payload_is_escaped_and_untrusted_links_are_not_used(self):
        payload = copy.deepcopy(self.payload)
        payload["pull_request"]["title"] = '<script>alert("x")</script>'
        payload["pull_request"]["html_url"] = "javascript:alert(1)"
        self.deliver(payload)
        self.sign_in()
        with patch("github_app.github_json", return_value={"id": 123}):
            response = self.client.get("/")
        self.assertNotIn(b"<script>", response.data)
        self.assertNotIn(b'href="javascript:', response.data)
        self.assertIn(b"https://github.com/owner/private-repo/pull/7", response.data)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])

    def test_persistence_retention_and_restart_requires_sign_in(self):
        for index in range(105):
            self.deliver(delivery=f"delivery-{index}")
        self.assertEqual(self.event_count(), 100)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.sign_in()
        with self.client.session_transaction() as cookie:
            old_cookie = dict(cookie)
        restarted = create_app(self.config).test_client()
        with restarted.session_transaction() as cookie:
            cookie.update(old_cookie)
        self.assertIn(b"Sign in with GitHub", restarted.get("/").data)
        self.sign_in(restarted)
        with patch("github_app.github_json", return_value={"id": 123}):
            self.assertEqual(restarted.get("/").data.count(b"Secret PR body"), 100)  # description + JSON, 50 events

    def test_production_urls_cookies_and_host_validation(self):
        for base in ("http://example.com", "https://example.com/path", "https://user:pass@example.com", "https://example.com?x=y"):
            with self.assertRaises(ValueError):
                create_app(dict(self.config, PUBLIC_BASE_URL=base))
        for field in ("SECRET_KEY", "GITHUB_WEBHOOK_SECRET"):
            with self.assertRaises(ValueError):
                create_app(dict(self.config, **{field: ""}))
        production = create_app(dict(self.config, PUBLIC_BASE_URL="https://events.example.com"))
        response = production.test_client().get("/auth/github", base_url="https://events.example.com")
        self.assertIn("Secure", response.headers["Set-Cookie"])
        self.assertIn("HttpOnly", response.headers["Set-Cookie"])
        self.assertIn("SameSite=Lax", response.headers["Set-Cookie"])
        self.assertIn("https%3A%2F%2Fevents.example.com%2Fauth%2Fgithub%2Fcallback", response.location)
        self.assertIn("Strict-Transport-Security", response.headers)
        self.assertEqual(production.test_client().get("/healthz", base_url="https://attacker.example.com").status_code, 400)

    def test_missing_oauth_credentials_do_not_disable_webhooks(self):
        client = create_app(dict(self.config, GITHUB_CLIENT_ID="", GITHUB_CLIENT_SECRET="")).test_client()
        self.assertEqual(client.get("/").status_code, 200)
        self.assertEqual(client.get("/auth/github").status_code, 503)
        self.assertEqual(self.deliver().status_code, 202)


class GitHubHTTPTests(unittest.TestCase):
    def test_token_exchange_and_api_headers(self):
        response = MagicMock()
        response.__enter__.return_value.read.return_value = b'{"access_token":"secret"}'
        with patch("github_app.build_opener") as opener:
            opener.return_value.open.return_value = response
            self.assertEqual(github_json("https://github.com/login/oauth/access_token", data={"code": "code"}), {"access_token": "secret"})
            req = opener.return_value.open.call_args.args[0]
            self.assertEqual(req.get_method(), "POST")
            self.assertEqual(req.get_header("Accept"), "application/json")
            self.assertEqual(req.data, b"code=code")
            github_json("https://api.github.com/user", token="user-token")
            req = opener.return_value.open.call_args.args[0]
            self.assertEqual(req.get_header("Authorization"), "Bearer user-token")
            self.assertEqual(req.get_header("X-github-api-version"), "2026-03-10")

    def test_http_errors_and_invalid_json_are_safe(self):
        for error in (HTTPError("https://api.github.com/user", 401, "secret-token", {}, None), URLError("secret-token")):
            with patch("github_app.build_opener") as opener:
                opener.return_value.open.side_effect = error
                with self.assertRaises(GitHubError) as caught:
                    github_json("https://api.github.com/user")
                self.assertNotIn("secret-token", str(caught.exception))
        for body in (b"bad-json", b"[]", b'{"error":"incorrect_client_credentials"}'):
            response = MagicMock()
            response.__enter__.return_value.read.return_value = body
            with patch("github_app.build_opener") as opener:
                opener.return_value.open.return_value = response
                with self.assertRaises(GitHubError):
                    github_json("https://github.com/login/oauth/access_token")


if __name__ == "__main__":
    unittest.main()
