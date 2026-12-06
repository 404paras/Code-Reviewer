# GitHub App: sign-in and PR events

This first version only authenticates users and displays verified **PR opened** events. It does not fetch source code, call a model, post comments, approve PRs, or merge anything.

## Local setup

Install `requirements.txt` using the README setup commands. If your virtual environment is managed by `uv` and has no pip, use:

```sh
uv pip install --python .venv/bin/python -r requirements.txt
```

Copy `.env.example` to a new `.env` file, then fill in the values. `.env` is ignored by Git; the app reads environment variables, not the file directly.

| Variable | Meaning |
| --- | --- |
| `PUBLIC_BASE_URL` | Browser-facing origin, initially `http://localhost:8000`; use `https://YOUR_DOMAIN` after deployment. No path, query string, or credentials. |
| `SESSION_SECRET` | Random signing secret, at least 32 characters. |
| `GITHUB_WEBHOOK_SECRET` | Separate random secret, at least 32 characters; configure the exact same value in GitHub. |
| `GITHUB_CLIENT_ID` | GitHub App **Client ID**, not App ID. |
| `GITHUB_CLIENT_SECRET` | Client secret generated on the GitHub App settings page. |
| `GITHUB_EVENTS_DB` | SQLite event file, default `.reviewer-state/github-events.sqlite3`. Relative paths use the server's working directory. |

Generate a separate value for each secret:

```sh
.venv/bin/python -c 'import secrets; print(secrets.token_hex(32))'
```

Load your `.env` into the shell and start the local server:

```sh
set -a
source .env
set +a
.venv/bin/python github_app.py
```

Open `http://localhost:8000`. Signing and webhook secrets are required at startup. The server can start before OAuth credentials are supplied, but sign-in returns 503 until both are configured. Real authentication requires valid GitHub credentials.

## GitHub App settings

| Setting | Value |
| --- | --- |
| Homepage URL | Your `PUBLIC_BASE_URL`, or your GitHub profile/repository URL until deployed. |
| Redirect URI / Callback URL | `PUBLIC_BASE_URL` + `/auth/github/callback`; e.g. `https://YOUR_DOMAIN/auth/github/callback`. Register the exact URL. |
| Allow wildcard matching | Off. |
| Expire user authorization tokens | On. |
| Request OAuth during installation | **Off for this version.** Users must start sign-in using the dashboard button, which creates state and PKCE protection. Installation-initiated callbacks without this state are rejected. |
| Device Flow | Off. |
| Setup URL / Redirect on update | Leave blank / off. |
| Webhook Active | Off until the HTTPS endpoint is deployed; then on. |
| Webhook URL | `https://YOUR_DOMAIN/webhooks/github`. |
| Webhook Secret | The value of `GITHUB_WEBHOOK_SECRET`. |
| SSL verification | Enabled. |
| Repository: Pull requests | **Read-only**. Write access is not needed yet. |
| Repository: Metadata | Read-only, automatically required by GitHub. |
| All other permissions | No access, including Contents, Issues, organization, account, and enterprise permissions. |
| Subscribe to events | **Pull request**. Only the `opened` action is saved/displayed; draft PR openings are included. |
| Installation availability | Any account if other users/organizations should install it; otherwise only your account. |

Install the app on **selected repositories**. Authentication alone does not install the app or enable event delivery. No App private key, installation token, personal access token, or model API key is needed for this version.

If testing actual webhook delivery locally, use an HTTPS tunnel and set `PUBLIC_BASE_URL`, the registered callback URL, and the webhook URL to its public origin. GitHub cannot deliver events to localhost directly.

## Routes and behavior

- `GET /`: sign-in page or authorized event dashboard. Use **Refresh events** to load new deliveries.
- `GET /auth/github`: starts GitHub authorization with single-use state and PKCE.
- `GET /auth/github/callback`: exchanges the authorization code, fetches the user's identity, then redirects to `/`.
- `POST /logout`: signs out using a CSRF-protected form.
- `POST /webhooks/github`: verifies the raw-body SHA-256 signature and saves `pull_request.opened` events. Invalid signatures return 401. Other signed events are ignored, except authorization revocation, which clears that user's sessions.
- `GET /healthz`: returns `{"status":"ok"}` without event data or secrets.

Each refresh checks repository access with the signed-in user's GitHub App token, separately for each repository, and verifies the repository ID to prevent a renamed/replaced repository from exposing another repository's events. Inaccessible events are hidden. GitHub failures do not grant access. Repository renames hide old-name events until new events arrive under the current name.

The page shows the PR title, author, description, branches, head SHA, draft status, delivery ID, receipt time, and expandable full webhook JSON. Text is escaped, not rendered as HTML. Existing PRs are not imported. No event data is accessible anonymously.

The database retains the **latest 100 received PR events** globally, with delivery-ID deduplication within that retained history. The dashboard filters the **latest 50** by the user's current access. Requests over **2 MiB** are rejected. This is a small event inspector, not an unbounded audit log.

## Deployment constraints

- Use HTTPS and a production WSGI server, not the development server. For example, after separately installing Gunicorn: `gunicorn --workers 1 --threads 4 --bind 0.0.0.0:8000 'github_app:create_app()'`.
- Run **one worker process / one replica**. Access tokens, pending OAuth state, and login sessions stay in memory, never in browser cookies or the event database. Restarts sign users out. Multiple users and concurrent requests are supported within that one process.
- Sessions last at most one hour, or less if GitHub's token expires earlier. Refresh tokens are discarded; users sign in again instead of silently refreshing.
- Mount a private persistent volume for `GITHUB_EVENTS_DB`. The SQLite file is owner-readable/writable only, but contains private repository webhook payloads in plaintext. Secure its volume and backups; use encrypted storage where available.
- Inject secrets through your hosting provider. Keep debug mode off, and avoid logging callback query strings, access tokens, or webhook bodies.
- Preserve the public `Host` header through your reverse proxy. Requests with an unexpected hostname are rejected. Callback URLs come from configured `PUBLIC_BASE_URL`, not request headers.
- GitHub rate limits can hide events or prevent access checks. Request timeouts are bounded; this viewer is not intended for large-scale use yet. Redeliver failed webhooks from GitHub's delivery page if needed.

### Vercel: setup-only deployment

The root `app.py` exports the Flask instance as `app`, matching Vercel's entrypoint detection. When `VERCEL=1`, it serves a **read-only setup page** instead of initializing SQLite or OAuth sessions. This avoids the known filesystem/configuration startup crashes without pretending that the event viewer works on serverless instances. The entrypoint also falls back to this page for configuration or local-storage initialization errors outside Vercel. The original `github_app.py` CLI startup still requires valid local configuration.

In **Vercel → Project Settings → Environment Variables**, enable **access to System Environment Variables** so `VERCEL=1` and the production domain are available. If system variables are disabled, explicitly set `VERCEL=1`. Set `SESSION_SECRET` and `GITHUB_WEBHOOK_SECRET` (each at least 32 characters), your `PUBLIC_BASE_URL`, and OAuth credentials to prepare for a future functional viewer. Your local `.env` is not committed or uploaded. Redeploy after changing environment variables.

The setup page displays environment variable names/statuses, never secret values. It generates all GitHub URLs from a valid `PUBLIC_BASE_URL`, otherwise Vercel's `VERCEL_PROJECT_PRODUCTION_URL`, with branch/deployment URL fallbacks clearly marked. Request headers are never used to construct these URLs. Prefer the stable production domain under **Settings → Domains**, not a generated URL that changes with each deployment.

On this Vercel build, `/` returns **200** with setup instructions. `/auth/github`, `/auth/github/callback`, `/webhooks/github`, and `/logout` return **503** because those features are disabled. `/healthz` also returns **503** with `status: setup_required`; the deployment is not ready to process real events. Keep **Webhook Active off**. Adding credentials alone does not enable the viewer.

Vercel's deployment filesystem is read-only at runtime, and temporary files or process memory are neither durable nor shared between instances. Using a temporary SQLite path is not a reliable fix. A functional Vercel deployment requires shared external storage for events and sessions; that change is intentionally not included in this setup-only fix. Alternatively, run the existing viewer on a single-process host with a persistent disk.

**Deployment Protection:** a URL that redirects to Vercel login is not suitable for GitHub webhooks or multi-user login. Use an unprotected production domain. Standard Deployment Protection normally protects generated/preview URLs but leaves production domains public. Confirm your project's protection settings before enabling webhooks.

## Tests

```sh
.venv/bin/python -m unittest discover -s tests -v
```

OAuth and GitHub permission checks are mocked in tests; no real credentials or network requests are required. After deployment, sign in as two users with different repository access, open a new PR on an installed repository, refresh both dashboards, and verify that only the authorized user sees its data.
