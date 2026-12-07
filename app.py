"""Flask/WSGI entrypoint recognized by Vercel."""

from deployment_setup import create_setup_app
from github_app import create_app


def create_entrypoint():
    try:
        return create_app()
    except ValueError:
        return create_setup_app("Application configuration is missing or invalid. Check the variables below.")
    except OSError:
        return create_setup_app("Application failed to start. Check configuration and connectivity.")


app = create_entrypoint()
