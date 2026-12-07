import os
import runpy
import unittest
from pathlib import Path
from unittest.mock import patch

from flask import Flask


class VercelEntrypointTests(unittest.TestCase):
    def test_app_py_exports_flask_without_starting_a_server(self):
        entrypoint = Path(__file__).resolve().parents[1] / "app.py"
        fake_app = Flask(__name__)

        @fake_app.get("/healthz")
        def health():
            from flask import jsonify
            return jsonify(status="ok")

        with patch("github_app.create_app", return_value=fake_app) as factory, \
             patch.object(Flask, "run") as run:
            exported = runpy.run_path(str(entrypoint))
            self.assertIsInstance(exported["app"], Flask)
            self.assertEqual(exported["app"].test_client().get("/healthz").json, {"status": "ok"})
            run.assert_not_called()
            factory.assert_called_once()


if __name__ == "__main__":
    unittest.main()
