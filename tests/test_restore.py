"""In-container integration checks. Isolate state, keys and listener I/O."""
import os
import secrets
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

import profiles


class RestoreTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = patch.dict(os.environ, DATA_DIR=tmp.name, ENABLE_CLOUDFLARED="false",
                         RELAY_UI_PASSWORD=secrets.token_urlsafe(24),
                         SESSION_SECRET=secrets.token_urlsafe(32))
        env.start()
        self.addCleanup(env.stop)
        import app
        self.app = app
        settings = patch.multiple(
            app, STATE=app.RelayState(), STATE_FILE=app.Path(tmp.name) / "state.json",
            _sync_authorized_keys=lambda: None, _start_forward_server=AsyncMock(),
            _generate_ed25519=lambda _: ("fresh-private", "fresh-public"),
        )
        settings.start()
        self.addCleanup(settings.stop)
        self.password = secrets.token_urlsafe(24)
        self.profile = profiles.Profile(
            slots=[profiles.Slot(id="0123abcd", label="Test")],
            forwards=[profiles.Forward(id="ff0044aa", slot_id="0123abcd", label="Example",
                        target_host="test.invalid", target_port=443, proto="https",
                        username="test", password=self.password)],
        )

    async def test_restore_restart_unlock(self):
        app = self.app
        await app._apply_profile(self.profile, "new")
        self.assertNotIn(self.password, app.STATE_FILE.read_text())
        self.assertEqual(self.profile, app._profile_snapshot())
        self.assertNotIn("fresh-private", app._profile_snapshot().model_dump_json())
        app.STATE = app.RelayState()
        app.STATE.load()
        self.assertFalse(next(iter(app.STATE.fwd_rt.values())).password)
        self.assertEqual(app._restore_mode(self.profile), "unlock")
        await app._apply_profile(self.profile, "unlock")
        self.assertEqual(self.profile, app._profile_snapshot())
        next(iter(app.STATE.forwards.values()))["target_host"] = "changed.invalid"
        self.assertEqual(app._restore_mode(self.profile), "conflict")
        with self.assertRaises(app.HTTPException):
            await app._apply_profile(self.profile, "unlock")

    async def test_rollback(self):
        app = self.app
        app._start_forward_server.side_effect = OSError("port busy")
        with self.assertRaises(OSError):
            await app._apply_profile(self.profile, "new")
        self.assertFalse(app.STATE.slots or app.STATE.forwards or app.STATE.fwd_rt)
        self.assertFalse(app.STATE_FILE.exists())
