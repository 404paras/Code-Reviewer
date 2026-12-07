import base64
import copy
import hashlib
import hmac
import json
import os
import time
import unittest
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

import storage
from github_app import create_app
from github_client import GitHubError

TEST_DSN = os.environ.get("TEST_DATABASE_URL", "postgresql:///code_reviewer_test")


class GitHubAppTests(unittest.TestCase):
    def setUp(self):
        storage.init_schema(TEST_DSN)
        with storage.database(TEST_DSN) as conn, conn.cursor() as cur:
            cur.execute("TRUNCATE pr_events, sessions, repositories RESTART IDENTITY CASCADE")
        self.config = {
            "TESTING": True, "SECRET_KEY": "s" * 32, "GITHUB_WEBHOOK_SECRET": "w" * 32,
            "PUBLIC_BASE_URL": "http://localhost:8000", "DATABASE_URL": TEST_DSN,
            "GITHUB_CLIENT_ID": "client-id", "GITHUB_CLIENT_SECRET": "client-secret",
        }
        self.app = create_app(self.config)
        self.client = self.app.test_client()
        self.payload = {
            "action": "opened", "number": 7, "installation": {"id": 99, "account": {"login": "owner"}},
            "repository": {"id": 123, "full_name": "owner/private-repo", "private": True},
            "pull_request": {"id": 456, "number": 7, "title": "Private PR title", "body": "Secret PR body",
                             "user": {"login": "contributor"}, "draft": False,
                             "head": {"ref": "feature", "sha": "a" * 40}, "base": {"ref": "main"}},
        }

    # --- helpers ----------------------------------------------------------
    def begin_login(self, client=None):
        response = (client or self.client).get("/auth/github")
        self.assertEqual(response.status_code, 302)
        return parse_qs(urlsplit(response.location).query)

    def sign_in(self, client=None, login="alice", lifetime=3600):
        client = client or self.client
        query = self.begin_login(client)
        with patch("github_app.github_json", side_effect=[
            {"access_token": "private-access-token-" + login, "expires_in": lifetime, "refresh_token": "r"},
            {"id": 1 if login == "alice" else 2, "login": login},
        ]) as api:
            response = client.get("/auth/github/callback", query_string={"state": query["state"][0], "code": "oauth-code"})
        self.assertEqual(response.status_code, 302)
        return query, api

    def deliver(self, payload=None, delivery="delivery-1", event="pull_request", raw=None,
                signature=None, content_type="application/json"):
        body = raw if raw is not None else json.dumps(payload or self.payload).encode()
        signature = signature if signature is not None else "sha256=" + hmac.new(b"w" * 32, body, hashlib.sha256).hexdigest()
        return self.client.post("/webhooks/github", data=body, content_type=content_type, headers={
            "X-Hub-Signature-256": signature, "X-GitHub-Event": event, "X-GitHub-Delivery": delivery,
        })

    def event_count(self):
        with storage.database(TEST_DSN) as conn, conn.cursor() as cur:
            cur.execute("SELECT count(*) AS n FROM pr_events")
            return cur.fetchone()["n"]

    def repo_count(self):
        with storage.database(TEST_DSN) as conn, conn.cursor() as cur:
            cur.execute("SELECT count(*) AS n FROM repositories")
            return cur.fetchone()["n"]

    def csrf_token(self):
        page = self.client.get("/").data.decode()
        return page.split('name="csrf" value="')[1].split('"')[0]

    # --- auth / sessions --------------------------------------------------
    def test_anonymous_page_does_not_expose_repos(self):
        self.deliver()
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Sign in with GitHub", response.data)
        self.assertNotIn(b"private-repo", response.data)
        self.assertEqual(self.client.get("/healthz").json, {"status": "ok"})

    def test_oauth_redirect_pkce_and_server_side_tokens(self):
        query, api = self.sign_in()
        self.assertEqual(query["redirect_uri"], ["http://localhost:8000/auth/github/callback"])
        self.assertEqual(query["code_challenge_method"], ["S256"])
        exchange = api.call_args_list[0].kwargs["data"]
        challenge = base64.urlsafe_b64encode(hashlib.sha256(exchange["code_verifier"].encode()).digest()).decode().rstrip("=")
        self.assertEqual(challenge, query["code_challenge"][0])
        with self.client.session_transaction() as cookie:
            self.assertEqual(set(cookie), {"login_id"})
            self.assertNotIn("private-access-token", str(dict(cookie)))

    def test_missing_wrong_expired_and_replayed_oauth_state(self):
        self.assertEqual(self.client.get("/auth/github/callback?code=x").status_code, 400)
        query = self.begin_login()
        with patch("github_app.github_json") as api:
            self.assertEqual(self.client.get("/auth/github/callback", query_string={"state": "wrong", "code": "x"}).status_code, 400)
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
        for result in ({"access_token": ""}, {"access_token": "secret", "expires_in": "bad"}, GitHubError(502)):
            query = self.begin_login()
            with patch("github_app.github_json", side_effect=result if isinstance(result, Exception) else None, return_value=result):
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
        self.assertEqual(self.client.post("/logout", data={"csrf": self.csrf_token()}).status_code, 302)
        self.assertIn(b"Sign in with GitHub", self.client.get("/").data)

    def test_expired_tokens_sign_out(self):
        self.sign_in(lifetime=1)
        with patch("github_app.time.time", return_value=time.time() + 2):
            self.assertIn(b"Sign in with GitHub", self.client.get("/").data)

    # --- webhooks ---------------------------------------------------------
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

    def test_pull_request_event_registers_its_repository(self):
        self.assertEqual(self.deliver().status_code, 202)
        self.assertEqual(self.repo_count(), 1)
        repo = storage.list_repositories(TEST_DSN)[0]
        self.assertEqual((repo["repo_id"], repo["full_name"], repo["sync_status"]), (123, "owner/private-repo", "pending"))

    def test_per_repo_retention(self):
        for index in range(storage.EVENTS_PER_REPO + 5):
            payload = copy.deepcopy(self.payload)
            payload["pull_request"]["number"] = index + 1
            self.deliver(payload, delivery=f"delivery-{index}")
        self.assertEqual(self.event_count(), storage.EVENTS_PER_REPO)

    def test_authorization_revoked_removes_matching_user_sessions(self):
        self.sign_in()
        bob = self.app.test_client()
        self.sign_in(bob, login="bob")
        self.assertEqual(self.deliver({"action": "revoked", "sender": {"id": 1}}, event="github_app_authorization").status_code, 200)
        self.assertIn(b"Sign in with GitHub", self.client.get("/").data)
        self.assertIn(b"Signed in as", bob.get("/").data)

    def test_installation_events_track_and_remove_repositories(self):
        created = {"action": "created", "installation": {"id": 99, "account": {"login": "owner"}},
                   "repositories": [{"id": 123, "full_name": "owner/a"}, {"id": 124, "full_name": "owner/b"}]}
        self.assertEqual(self.deliver(created, event="installation").status_code, 200)
        self.assertEqual(self.repo_count(), 2)
        # an event on one of them, then remove that repo via webhook -> cascade
        self.deliver()  # repo 123 gets an event
        self.assertEqual(self.event_count(), 1)
        removed = {"action": "removed", "installation": {"id": 99, "account": {"login": "owner"}},
                   "repositories_removed": [{"id": 123, "full_name": "owner/a"}]}
        self.assertEqual(self.deliver(removed, event="installation_repositories").status_code, 200)
        self.assertEqual(self.repo_count(), 1)
        self.assertEqual(self.event_count(), 0)  # cascaded
        # full uninstall clears the rest
        self.assertEqual(self.deliver({"action": "deleted", "installation": {"id": 99}}, event="installation").status_code, 200)
        self.assertEqual(self.repo_count(), 0)

    # --- dashboard / repo detail / remove ---------------------------------
    def test_dashboard_lists_only_accessible_repositories(self):
        self.deliver()  # repo 123
        other = copy.deepcopy(self.payload)
        other["repository"] = {"id": 124, "full_name": "owner/other", "private": True}
        other["pull_request"]["number"] = 8
        self.deliver(other, delivery="delivery-2")
        self.sign_in()
        with patch("github_client.github_json", side_effect=lambda url, token=None, data=None:
                   {"id": 123} if url.endswith("owner/private-repo") else (_ for _ in ()).throw(GitHubError(404))):
            page = self.client.get("/").data
        self.assertIn(b"owner/private-repo", page)
        self.assertNotIn(b"owner/other", page)

    def test_repo_detail_requires_access_and_shows_events(self):
        self.deliver()
        self.sign_in()
        with patch("github_client.github_json", return_value={"id": 123}):
            response = self.client.get("/repos/123")
            self.assertEqual(response.status_code, 200)
            self.assertIn(b"Private PR title", response.data)
            self.assertIn(b"https://github.com/owner/private-repo/pull/7", response.data)
        with patch("github_client.github_json", side_effect=GitHubError(404)):
            self.assertEqual(self.client.get("/repos/123").status_code, 404)
        with patch("github_client.github_json", return_value={"id": 123}):
            self.assertEqual(self.client.get("/repos/999").status_code, 404)

    def test_repo_detail_escapes_payload_and_blocks_untrusted_links(self):
        payload = copy.deepcopy(self.payload)
        payload["pull_request"]["title"] = '<script>alert("x")</script>'
        payload["pull_request"]["html_url"] = "javascript:alert(1)"
        self.deliver(payload)
        self.sign_in()
        with patch("github_client.github_json", return_value={"id": 123}):
            response = self.client.get("/repos/123")
        self.assertNotIn(b"<script>", response.data)
        self.assertNotIn(b'href="javascript:', response.data)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])

    def test_remove_repo_requires_csrf_and_cascades_events(self):
        self.deliver()  # repo 123 + event
        self.sign_in()
        self.assertEqual(self.event_count(), 1)
        with patch("github_client.github_json", return_value={"id": 123}):
            csrf = self.csrf_token()
            # wrong csrf -> 400, nothing removed
            self.assertEqual(self.client.post("/repos/remove", data={"csrf": "bad", "repo_id": "123"}).status_code, 400)
            self.assertEqual(self.repo_count(), 1)
            # valid csrf -> repo and its events gone
            self.assertEqual(self.client.post("/repos/remove", data={"csrf": csrf, "repo_id": "123"}).status_code, 302)
        self.assertEqual(self.repo_count(), 0)
        self.assertEqual(self.event_count(), 0)

    def test_remove_repo_only_for_accessible_repositories(self):
        self.deliver()
        self.sign_in()
        with patch("github_client.github_json", return_value={"id": 123}):
            csrf = self.csrf_token()
        with patch("github_client.github_json", side_effect=GitHubError(404)):
            self.assertEqual(self.client.post("/repos/remove", data={"csrf": csrf, "repo_id": "123"}).status_code, 302)
        self.assertEqual(self.repo_count(), 1)  # not removed: user can't see it

    def test_remove_repo_requires_sign_in(self):
        self.assertEqual(self.client.post("/repos/remove", data={"repo_id": "123"}).status_code, 403)

    def test_connect_repository_link_shown_when_app_slug_configured(self):
        app = create_app(dict(self.config, GITHUB_APP_SLUG="context-code-reviewer"))
        slugged = app.test_client()
        query = self.begin_login(slugged)
        with patch("github_app.github_json", side_effect=[
            {"access_token": "t", "expires_in": 3600},
            {"id": 1, "login": "alice"},
        ]):
            slugged.get("/auth/github/callback", query_string={"state": query["state"][0], "code": "c"})
        with patch("github_client.github_json", return_value={"id": 1}):
            page = slugged.get("/").data  # signed in, empty repo list -> empty-state card
        self.assertIn(b"https://github.com/apps/context-code-reviewer/installations/new", page)
        # Unset slug: no link, no crash (reuse the default signed-in client).
        self.sign_in()
        with patch("github_client.github_json", return_value={"id": 1}):
            self.assertNotIn(b"installations/new", self.client.get("/").data)

    # --- config / host validation -----------------------------------------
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
        self.assertIn("https%3A%2F%2Fevents.example.com%2Fauth%2Fgithub%2Fcallback", response.location)
        self.assertEqual(production.test_client().get("/healthz", base_url="https://attacker.example.com").status_code, 400)

    def test_missing_oauth_credentials_do_not_disable_webhooks(self):
        client = create_app(dict(self.config, GITHUB_CLIENT_ID="", GITHUB_CLIENT_SECRET="")).test_client()
        self.assertEqual(client.get("/").status_code, 200)
        self.assertEqual(client.get("/auth/github").status_code, 503)
        self.assertEqual(self.deliver().status_code, 202)


if __name__ == "__main__":
    unittest.main()
