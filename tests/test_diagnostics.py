"""Private startup values and operator-facing diagnostics. No external I/O."""
import os
import secrets
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


class DiagnosticTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        env = patch.dict(os.environ, DATA_DIR=tmp.name, ENABLE_CLOUDFLARED="false",
                         RELAY_UI_PASSWORD=secrets.token_urlsafe(24),
                         SESSION_SECRET=secrets.token_urlsafe(32))
        env.start()
        self.addCleanup(env.stop)
        import app
        self.app = app

    def assert_private(self, records, marker):
        for record in records:
            self.assertNotIn(marker, record.getMessage())
            self.assertNotIn(marker, repr(vars(record)))
            self.assertIsNone(record.exc_info)
            self.assertRegex(record.getMessage(), r"ref=[0-9a-f]{12}$")

    def test_temporary_password_rotates_without_disclosure(self):
        path = self.directory / "ui-password"
        os.environ.pop("RELAY_UI_PASSWORD")
        with self.assertLogs(self.app.logger, level="INFO") as logs:
            first = self.app._operator_password(path)
            self.assertTrue(first and path.read_text() == first)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            second = self.app._operator_password(path)
            self.assertTrue(second != first and path.read_text() == second)
        self.assert_private(logs.records, first)
        self.assert_private(logs.records, second)
        configured = secrets.token_urlsafe(24)
        os.environ["RELAY_UI_PASSWORD"] = configured
        with self.assertNoLogs(self.app.logger):
            self.assertTrue(self.app._operator_password(path) == configured)
        self.assertFalse(path.exists())

    def test_storage_errors_log_fixed_fields(self):
        marker = secrets.token_urlsafe(18)
        path = self.directory / "state.json"
        path.touch()
        with patch.object(self.app, "STATE_FILE", path), \
                patch.object(Path, "read_text", side_effect=OSError(marker)), \
                self.assertLogs(self.app.logger, level="ERROR") as logs:
            self.app.RelayState().load()
        self.assert_private(logs.records, marker)
        self.assertIn("operation=load_state outcome=failed", logs.output[0])
