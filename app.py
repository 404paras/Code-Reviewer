"""Flask/WSGI entrypoint recognized by Vercel."""

import os
import sqlite3

from deployment_setup import create_setup_app
from github_app import create_app


def create_entrypoint():
    if os.environ.get("VERCEL") == "1":
        return create_setup_app(
            "This build is setup-only on Vercel. The event viewer needs shared storage "
            "for PR events and OAuth sessions before it can run on serverless instances."
        )
    try:
        return create_app()
    except ValueError:
        return create_setup_app("Application configuration is missing or invalid. Check the variables below.")
    except (OSError, sqlite3.Error):
        return create_setup_app(
            "Local event storage could not be initialized. Use a writable persistent disk "
            "on a single-process host, or add shared storage for a serverless deployment."
        )


app = create_entrypoint()
