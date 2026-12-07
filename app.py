"""Flask/WSGI entrypoint recognized by Vercel."""

from deployment_setup import create_setup_app
from github_app import create_app


def create_entrypoint():
    try:
        return create_app()
    except ValueError:
        return create_setup_app("Application configuration is missing or invalid. Check the variables below.")
    except Exception:
        # Any other startup failure (e.g. the database is unreachable at cold
        # start) must degrade to the setup page, not crash the serverless
        # function with FUNCTION_INVOCATION_FAILED.
        return create_setup_app("Application failed to start. Check configuration and connectivity.")


app = create_entrypoint()
