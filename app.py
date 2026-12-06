"""Flask/WSGI entrypoint recognized by Vercel."""

from github_app import create_app

app = create_app()
