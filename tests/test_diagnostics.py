"""Private startup values and operator-facing diagnostics. No external I/O."""
import asyncio
import json
import os
import secrets
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx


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

    async def test_login_respects_existing_operator_pause(self):
        origin = "http://127.0.0.1:8090"
        budget = self.app.OperatorLimits(client_limit=1)
        with self.assertRaises(self.app.HTTPException):
            budget.verify("127.0.0.1", lambda: False)
        transport = httpx.ASGITransport(app=self.app.app)
        with patch.object(self.app, "OPERATOR_LIMITS", budget):
            async with httpx.AsyncClient(transport=transport, base_url=origin) as client:
                result = await client.post("/api/login", json={"password": self.app.RAW_UI_PASSWORD},
                                           headers={"origin": origin})
                self.assertEqual(result.status_code, 429)
                self.assertIn("retry-after", result.headers)
                self.assertNotIn("set-cookie", result.headers)
                self.assertFalse((await client.get("/api/me")).json()["authenticated"])

    async def test_dashboard_budget_runs_before_model_parsing(self):
        transport = httpx.ASGITransport(app=self.app.app)
        origin = "http://127.0.0.1:8090"
        async with httpx.AsyncClient(transport=transport, base_url=origin, headers={"origin": origin}) as client:
            with patch("request_limits.API_BYTES", 4):
                over = await client.post("/api/login", content=b"12345")
                self.assertEqual(over.status_code, 413)
                self.assertEqual(over.json()["detail"], "request_too_large")
                small = await client.post("/api/login", json={})
                self.assertEqual(small.status_code, 422)
                self.assertEqual((await client.get("/api/health")).status_code, 200)

    async def test_unexpected_error_has_one_matching_reference(self):
        marker = secrets.token_urlsafe(18)
        transport = httpx.ASGITransport(app=self.app.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8090",
                                     headers={"origin": "http://127.0.0.1:8090"}) as client:
            with patch.object(self.app, "_is_authenticated", side_effect=ValueError(marker)), \
                    self.assertLogs(self.app.logger, level="ERROR") as logs:
                response = await client.get("/api/me")
            self.assertEqual(response.status_code, 500)
            detail = response.json()["detail"]
            self.assertEqual(set(detail), {"code", "reference"})
            self.assertEqual(detail["code"], "operation_failed")
            self.assertRegex(detail["reference"], r"^[0-9a-f]{12}$")
            self.assertIn(detail["reference"], logs.output[0])
            self.assertNotIn(marker, response.text)
            self.assert_private(logs.records, marker)
            invalid = await client.post("/api/login", json={"password": [marker]})
            self.assertEqual(invalid.status_code, 422)
            self.assertEqual(invalid.json(), {"detail": "invalid_request"})
            rejected = await client.post("/api/login", json={"password": marker})
            self.assertEqual(rejected.status_code, 401)

    async def test_tunnel_error_returns_only_a_reference(self):
        marker = secrets.token_urlsafe(18)
        state = self.app.RelayState()
        with patch.object(self.app, "STATE", state), \
                patch.object(asyncio, "create_subprocess_exec", side_effect=OSError(marker)), \
                patch.object(asyncio, "sleep", side_effect=asyncio.CancelledError), \
                self.assertLogs(self.app.logger, level="ERROR") as logs:
            with self.assertRaises(asyncio.CancelledError):
                await self.app._run_cloudflared_loop()
            with patch.object(self.app, "_require_auth"), patch.object(self.app, "_get_listening_ports", return_value=set()), \
                    patch.object(self.app, "_public_base_url", return_value=""):
                data = await self.app.api_status(None)
        ref = data["cloudflared_error"]
        self.assertRegex(ref, r"^[0-9a-f]{12}$")
        self.assertIn(ref, logs.output[0])
        self.assertNotIn(marker, repr(data))
        self.assert_private(logs.records, marker)

    async def test_export_and_signin_share_one_pause(self):
        origin = "http://127.0.0.1:8090"
        transport = httpx.ASGITransport(app=self.app.app)
        now = 0
        limits = self.app.OperatorLimits(client_limit=2, clock=lambda: now)
        with patch.object(self.app, "OPERATOR_LIMITS", limits), \
                patch.object(self.app, "_profile_snapshot", return_value=None), \
                patch.object(self.app.profiles, "seal", return_value="fixture") as seal:
            async with httpx.AsyncClient(transport=transport, base_url=origin,
                                         headers={"origin": origin, "x-relay-profile": "1"}) as client:
                operator = self.app.RAW_UI_PASSWORD
                approval = {"passphrase": secrets.token_urlsafe(24), "operator": operator}
                sign_in = await client.post("/api/login", json={"password": operator})
                self.assertEqual(sign_in.status_code, 200)
                with patch.object(self.app, "RAW_UI_PASSWORD", secrets.token_urlsafe(24)):
                    rejected = await client.post("/api/profiles/seal", json=approval)
                    self.assertEqual(rejected.status_code, 403)
                    paused = await client.post("/api/login", json={"password": operator})
                    self.assertEqual(paused.status_code, 429)
                blocked = await client.post("/api/profiles/seal", json=approval)
                self.assertEqual(blocked.status_code, 429)
                self.assertEqual(blocked.headers["retry-after"], "2")
                seal.assert_not_called()
                now += 2
                approved = await client.post("/api/profiles/seal", json=approval)
                self.assertEqual(approved.status_code, 200)
                self.assertEqual(approved.json(), {"archive": "fixture"})
                seal.assert_called_once()

    async def test_preview_and_restore_each_check_operator_before_unlocking(self):
        origin = "http://127.0.0.1:8090"
        transport = httpx.ASGITransport(app=self.app.app)
        secret = secrets.token_urlsafe(24)
        payload = {"passphrase": secret, "archive": "fixture", "mode": "unlock"}
        operator = self.app.RAW_UI_PASSWORD
        with patch.object(self.app, "OPERATOR_LIMITS", self.app.OperatorLimits()), \
                patch.object(self.app.profiles, "unseal") as unseal, \
                patch.object(self.app, "_restore_mode", return_value="unlock"), \
                patch.object(self.app, "_apply_profile") as apply:
            unseal.return_value.summary.return_value = {"slots": []}
            async with httpx.AsyncClient(transport=transport, base_url=origin,
                                         headers={"origin": origin, "x-relay-profile": "1"}) as client:
                signed = await client.post("/api/login", json={"password": operator})
                self.assertEqual(signed.status_code, 200)
                for operation in ("preview", "restore"):
                    path = "/api/profiles/" + operation
                    for missing in ({}, {"operator": secrets.token_urlsafe(24)}):
                        unseal.reset_mock()
                        denied = await client.post(path, json={**payload, **missing})
                        self.assertEqual(denied.status_code, 403)
                        self.assertEqual(denied.json(), {"detail": "profile_operator"})
                        unseal.assert_not_called()
                        apply.assert_not_awaited()
                    allowed = await client.post(path, json={**payload, "operator": operator})
                    self.assertEqual(allowed.status_code, 200)
                    self.assertFalse(operator in allowed.text or secret in allowed.text)
                    unseal.assert_called_once()
                apply.assert_awaited_once()
                apply.side_effect = self.app.HTTPException(409, "profile_conflict")
                conflict = await client.post("/api/profiles/restore", json={**payload, "operator": operator})
                self.assertEqual(conflict.status_code, 409)
                self.assertEqual(conflict.json()["detail"], "profile_conflict")

    async def test_unexpected_restore_error_keeps_conflict_status(self):
        marker = secrets.token_urlsafe(18)
        transport = httpx.ASGITransport(app=self.app.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8090",
                                     headers={"origin": "http://127.0.0.1:8090"}) as client:
            with patch.object(self.app, "_require_auth"), \
                    patch.object(self.app.profiles, "unseal", return_value=None), \
                    patch.object(self.app, "_apply_profile", side_effect=OSError(marker)), \
                    self.assertLogs(self.app.logger, level="ERROR") as logs:
                response = await client.post("/api/profiles/restore", headers={"x-relay-profile": "1"},
                                             json={"mode": "new", "passphrase": marker,
                                                   "operator": self.app.RAW_UI_PASSWORD})
            self.assertEqual(response.status_code, 409)
            detail = response.json()["detail"]
            self.assertEqual(detail["code"], "profile_failed")
            self.assertIn(detail["reference"], logs.output[0])
            self.assertNotIn(marker, response.text)
            self.assert_private(logs.records, marker)

    def test_terminal_errors_use_the_selected_language(self):
        for english, label in ((True, "Reference"), (False, "Numer zgłoszenia")):
            with self.assertLogs(self.app.logger, level="WARNING") as logs:
                error = json.loads(self.app._terminal_error("ssh", english))
            self.assertIn(label, error["data"])
            self.assertIn(logs.records[0].args[-1], error["data"])
