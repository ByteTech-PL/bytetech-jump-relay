"""State and profile regressions. No listeners, external hosts or real credentials."""
import asyncio
import json
import os
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
from starlette.requests import Request
from pydantic import ValidationError

import profiles


class EditTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = patch.dict(os.environ, DATA_DIR=tmp.name, ENABLE_CLOUDFLARED="false",
                         RELAY_UI_PASSWORD=secrets.token_urlsafe(24), SESSION_SECRET=secrets.token_urlsafe(32))
        env.start()
        self.addCleanup(env.stop)
        import app
        self.app = app
        context = patch.multiple(app, STATE=app.RelayState(),
                                 STATE_FILE=Path(tmp.name) / "state.json", _require_auth=lambda _: None)
        context.start()
        self.addCleanup(context.stop)
        self.slot = "0011aabb"
        self.fid = "0123cafe"
        self.runtime = app.ForwardRuntime(password=secrets.token_urlsafe(16), bytes_in=1024)
        self.fwd = dict(id=self.fid, label="Demo", target_host="test.invalid", target_port=2222,
                        proto="ssh", slot_id=self.slot, local_port=14032, username="demo")
        app.STATE.slots[self.slot] = dict(id=self.slot, label="Work", status="waiting", slot_index=0)
        app.STATE.forwards[self.fid] = self.fwd
        app.STATE.fwd_rt[self.fid] = self.runtime

    async def update(self, **args):
        async def receive():
            return {"type": "http.request", "body": json.dumps(args).encode()}
        req = Request({"type": "http", "headers": [(b"content-type", b"application/json")]}, receive)
        return await self.app.api_edit_forward(self.fid, req)

    async def test_password_lifecycle_and_port(self):
        new = secrets.token_urlsafe(18)
        self.runtime.active_conns = 1
        result = await self.update(revision=0, password=new)
        self.assertEqual(self.runtime.password, new)
        self.assertNotIn(new, self.app.STATE_FILE.read_text())
        self.assertNotIn("password", result)
        await self.update(revision=1, password="", label="Renamed")
        self.assertEqual(self.runtime.password, new)
        await self.update(revision=2, clear_password=True)
        self.assertFalse(self.runtime.password)
        self.assertEqual((self.fwd["local_port"], self.runtime.bytes_in), (14032, 1024))

    async def test_service_switch_and_profile(self):
        services = profiles.services_for(self.fwd).model_dump()
        self.assertEqual([s["port"] for s in services["services"]], [3389, 5985, 2222])
        services["services"][1]["port"] = 5986
        services["services"].append({"name": "Custom", "proto": "tcp", "port": 65432})
        services["active"] = 3
        self.runtime.record("test", error="failed")
        await self.update(revision=0, service_list=services)
        self.assertEqual((self.fwd["proto"], self.fwd["target_port"]), ("tcp", 65432))
        self.assertIsNone(self.runtime.last_error)
        await self.update(revision=1, active=1)
        self.assertEqual(self.fwd["target_port"], 5986)
        self.assertEqual(self.fwd["local_port"], 14032)
        snapshot = self.app._profile_snapshot()
        key = secrets.token_urlsafe(24)
        self.assertEqual(profiles.unseal(profiles.seal(snapshot, key), key), snapshot)
        self.assertNotIn(self.runtime.password, json.dumps(snapshot.summary()))

    async def test_reject_unsafe_and_conflicting_updates(self):
        old = self.fwd.copy()
        for change in (dict(revision=1), dict(active=10), dict(target_host="other.invalid"),
                       dict(username="other"), dict(clear_password=True, password=secrets.token_hex(8)),
                       dict(service_list={}), dict(port=22), dict(target_host="invalid target")):
            with self.assertRaises(HTTPException):
                await self.update(**{"revision": 0, **change})
        self.runtime.active_conns = 1
        with self.assertRaises(HTTPException):
            await self.update(revision=0, active=1)
        self.assertEqual(old, self.fwd)

    async def test_switch_while_initial_measurement_pending(self):
        app = self.app
        app.STATE.slots[self.slot]["ports"] = {"socks": 14000}
        started, resume = asyncio.Event(), asyncio.Event()

        async def pending(*args):
            started.set()
            await resume.wait()
            raise ConnectionRefusedError("stale result")

        body = app.CreateForwardBody(slot_id=self.slot, target_host="test.invalid",
                                     target_port=3389, proto="rdp", label="Concurrent")
        with patch.object(app, "_start_forward_server", AsyncMock()), \
                patch.object(app, "_socks5_connect", pending):
            creation = asyncio.create_task(app.api_create_forward(body, None))
            await asyncio.wait_for(started.wait(), 2)
            self.fid = next(k for k in app.STATE.forwards if k != self.fid)
            await self.update(revision=0, active=2)
            resume.set()
            result = (await creation)["forward"]
        self.assertEqual((result["proto"], result["target_port"]), ("ssh", 22))
        self.assertIsNone(result["last_error"])
        self.assertIsNone(result["probe_ok"])

    async def test_failed_write_preserves_settings(self):
        old = self.fwd.copy()
        credential = self.runtime.password
        with patch.object(self.app.STATE, "save", side_effect=OSError):
            with self.assertRaises(HTTPException):
                await self.update(revision=0, clear_password=True, label="changed")
        self.assertEqual(self.fwd, old)
        self.assertEqual(self.runtime.password, credential)

    def test_only_latest_observation_controls_status(self):
        self.runtime.record("test", error="Connection refused")
        self.runtime.record("connection", ms=107)
        self.assertTrue(self.runtime.probe_ok)
        self.assertEqual(self.runtime.probe_ms, 107)
        self.assertIsNone(self.runtime.last_error)
        self.assertEqual(self.runtime.last_failure, "Connection refused")
        self.runtime.record("connection", error="timeout")
        self.assertFalse(self.runtime.probe_ok)
        self.assertIsNone(self.runtime.probe_ms)

    def test_invalid_services(self):
        items = profiles.services_for(self.fwd).model_dump()["services"]
        for invalid in [items[:2], items + [items[1]], items + [{"name":"x","port":0,"proto":"tcp"}]]:
            with self.assertRaises(ValidationError):
                profiles.ServiceList(services=invalid, active=0)
