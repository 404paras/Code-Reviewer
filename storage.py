"""Postgres data layer: schema, sessions, repositories, PR events.

Pure storage — no Flask, no HTTP. Callers pass a DSN; every function opens and
closes its own short-lived connection (serverless-friendly). Tokens live only in
the sessions table and expire; nothing durable identifies a user.
"""

import json
import secrets
import time
from contextlib import contextmanager
from datetime import datetime, timezone

import psycopg2
import psycopg2.extras

SESSION_CAP = 1000          # ponytail: global sign-in cap; per-account only if abused
EVENTS_PER_REPO = 100       # retained PR events per repo


@contextmanager
def database(dsn):
    conn = psycopg2.connect(dsn, cursor_factory=psycopg2.extras.RealDictCursor)
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def init_schema(dsn):
    """Create tables and indexes if absent. Safe to call on every startup."""
    with database(dsn) as conn, conn.cursor() as cur:
        # Some Neon databases ship without a `public` schema, leaving the role's
        # default search_path ("$user", public) pointing at nothing, so an
        # unqualified CREATE TABLE fails with "no schema has been selected".
        cur.execute("CREATE SCHEMA IF NOT EXISTS public")
        cur.execute("""
            CREATE TABLE IF NOT EXISTS repositories (
                repo_id          BIGINT      PRIMARY KEY,
                installation_id  BIGINT      NOT NULL,
                full_name        TEXT        NOT NULL,
                account_login    TEXT        NOT NULL,
                sync_status      TEXT        NOT NULL DEFAULT 'pending',
                sync_detail      TEXT,
                synced_at        TIMESTAMPTZ,
                added_at         TIMESTAMPTZ NOT NULL DEFAULT now()
            )""")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_repositories_installation "
                    "ON repositories (installation_id)")
        cur.execute("""
            CREATE TABLE IF NOT EXISTS pr_events (
                id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                delivery    TEXT        NOT NULL UNIQUE,
                repo_id     BIGINT      NOT NULL REFERENCES repositories (repo_id) ON DELETE CASCADE,
                pr_number   INTEGER     NOT NULL,
                action      TEXT        NOT NULL,
                payload     JSONB       NOT NULL,
                received_at TIMESTAMPTZ NOT NULL DEFAULT now()
            )""")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_pr_events_repo "
                    "ON pr_events (repo_id, id DESC)")
        cur.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                key        TEXT        PRIMARY KEY,
                kind       TEXT        NOT NULL,
                user_id    BIGINT,
                data       JSONB       NOT NULL,
                expires_at TIMESTAMPTZ NOT NULL
            )""")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions (expires_at)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id)")


# --- sessions -------------------------------------------------------------
# data holds the ephemeral secrets (token/csrf for 'login', state/verifier for
# 'oauth') plus "expires" (unix seconds) the caller compares against time.time().

def remember(dsn, kind, data, user_id=None):
    """Insert a session, evicting expired rows and enforcing the cap. Returns the key."""
    key = secrets.token_urlsafe(32)
    expires_at = datetime.fromtimestamp(data["expires"], timezone.utc)
    with database(dsn) as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM sessions WHERE expires_at <= now()")
        cur.execute("SELECT count(*) AS n FROM sessions")
        if cur.fetchone()["n"] >= SESSION_CAP:
            raise CapacityError()
        cur.execute(
            "INSERT INTO sessions (key, kind, user_id, data, expires_at) "
            "VALUES (%s, %s, %s, %s, %s)",
            (key, kind, user_id, json.dumps(data), expires_at),
        )
    return key


def forget(dsn, keys):
    keys = [k for k in keys if k]
    if keys:
        with database(dsn) as conn, conn.cursor() as cur:
            cur.execute("DELETE FROM sessions WHERE key = ANY(%s)", (keys,))


def forget_user(dsn, user_id):
    """Drop every session for a user (GitHub authorization revoked)."""
    with database(dsn) as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM sessions WHERE user_id = %s", (user_id,))


def session_get(dsn, key):
    if not key:
        return None
    with database(dsn) as conn, conn.cursor() as cur:
        cur.execute("SELECT data FROM sessions WHERE key = %s AND expires_at > now()", (key,))
        row = cur.fetchone()
    return row["data"] if row else None


def session_pop(dsn, key):
    if not key:
        return None
    with database(dsn) as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM sessions WHERE key = %s AND expires_at > now() RETURNING data", (key,))
        row = cur.fetchone()
    return row["data"] if row else None


# --- repositories ---------------------------------------------------------

def upsert_repository(dsn, repo_id, installation_id, full_name, account_login):
    """Record (or refresh) a connected repo. sync_status defaults to 'pending'."""
    with database(dsn) as conn, conn.cursor() as cur:
        cur.execute(
            "INSERT INTO repositories (repo_id, installation_id, full_name, account_login) "
            "VALUES (%s, %s, %s, %s) "
            "ON CONFLICT (repo_id) DO UPDATE SET "
            "installation_id = EXCLUDED.installation_id, full_name = EXCLUDED.full_name, "
            "account_login = EXCLUDED.account_login",
            (repo_id, installation_id, full_name, account_login),
        )


def list_repositories(dsn):
    with database(dsn) as conn, conn.cursor() as cur:
        cur.execute("SELECT repo_id, full_name, account_login, sync_status, sync_detail, "
                    "synced_at, added_at FROM repositories ORDER BY full_name")
        return cur.fetchall()


def get_repository(dsn, repo_id):
    with database(dsn) as conn, conn.cursor() as cur:
        cur.execute("SELECT repo_id, full_name, account_login, sync_status, sync_detail, "
                    "synced_at, added_at FROM repositories WHERE repo_id = %s", (repo_id,))
        return cur.fetchone()


def delete_repository(dsn, repo_id):
    """Remove a repo; pr_events (and future snapshot/reviews) cascade."""
    with database(dsn) as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM repositories WHERE repo_id = %s", (repo_id,))
        return cur.rowcount


def delete_installation(dsn, installation_id, repo_ids=None):
    """Remove repos for an installation (all, or a given subset). Events cascade."""
    with database(dsn) as conn, conn.cursor() as cur:
        if repo_ids is None:
            cur.execute("DELETE FROM repositories WHERE installation_id = %s", (installation_id,))
        else:
            cur.execute("DELETE FROM repositories WHERE installation_id = %s AND repo_id = ANY(%s)",
                        (installation_id, list(repo_ids)))
        return cur.rowcount


# --- PR events ------------------------------------------------------------

def insert_event(dsn, delivery, repo_id, pr_number, action, payload):
    """Store a PR event, dedup on delivery, retain latest EVENTS_PER_REPO for the repo.

    Returns True if a new row was inserted, False if it was a duplicate delivery.
    The repo row must already exist (webhook ensures it). Returns None if it does not.
    """
    with database(dsn) as conn, conn.cursor() as cur:
        cur.execute("SELECT 1 FROM repositories WHERE repo_id = %s", (repo_id,))
        if cur.fetchone() is None:
            return None
        cur.execute(
            "INSERT INTO pr_events (delivery, repo_id, pr_number, action, payload) "
            "VALUES (%s, %s, %s, %s, %s) ON CONFLICT (delivery) DO NOTHING",
            (delivery, repo_id, pr_number, action, json.dumps(payload)),
        )
        inserted = cur.rowcount == 1
        if inserted:
            cur.execute(
                "DELETE FROM pr_events WHERE repo_id = %s AND id NOT IN "
                "(SELECT id FROM pr_events WHERE repo_id = %s ORDER BY id DESC LIMIT %s)",
                (repo_id, repo_id, EVENTS_PER_REPO),
            )
    return inserted


def list_events(dsn, repo_id, limit=50):
    with database(dsn) as conn, conn.cursor() as cur:
        cur.execute("SELECT id, delivery, repo_id, pr_number, action, payload, received_at "
                    "FROM pr_events WHERE repo_id = %s ORDER BY id DESC LIMIT %s", (repo_id, limit))
        return cur.fetchall()


class CapacityError(Exception):
    """Raised when the session table is at capacity."""
