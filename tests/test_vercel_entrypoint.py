import os
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from flask import Flask


class VercelEntrypointTests(unittest.TestCase):
    def test_app_py_exports_flask_without_starting_a_server(self):
        entrypoint = Path(__file__).resolve().parents[1] / "app.py"
        with tempfile.TemporaryDirectory() as directory:
            environment = {
                "SESSION_SECRET": "s" * 32,
                "GITHUB_WEBHOOK_SECRET": "w" * 32,
                "GITHUB_CLIENT_ID": "",
                "GITHUB_CLIENT_SECRET": "",
                "PUBLIC_BASE_URL": "http://localhost:8000",
                "GITHUB_EVENTS_DB": str(Path(directory) / "events.sqlite3"),
                "VERCEL": "0",
            }
            with patch.dict(os.environ, environment), patch.object(Flask, "run") as run:
                exported = runpy.run_path(str(entrypoint))
                self.assertIsInstance(exported["app"], Flask)
                self.assertEqual(exported["app"].test_client().get("/healthz").json, {"status": "ok"})
                run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
