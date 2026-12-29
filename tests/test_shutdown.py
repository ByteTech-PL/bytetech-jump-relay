"""Isolated lifecycle checks. No system processes, credentials or external connections."""
import asyncio
import os
from pathlib import Path
import secrets
import tempfile
import threading
import unittest
from unittest.mock import AsyncMock, Mock, patch


class ShutdownTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = patch.dict(os.environ, DATA_DIR=tmp.name, ENABLE_CLOUDFLARED="false",
                         RELAY_UI_PASSWORD=secrets.token_urlsafe(24), SESSION_SECRET=secrets.token_urlsafe(32))
        env.start()
        self.addCleanup(env.stop)
        import app
        self.app = app
        self.state = app.RelayState()
        self.process_cleanup = Mock(return_value=[])
        settings = patch.multiple(app, STATE=self.state, STATE_FILE=Path(tmp.name) / "state.json",
                                  _require_auth=lambda _: None, _sync_authorized_keys=lambda: None,
                                  _kill_sshd_for_ports=self.process_cleanup, ENABLE_CLOUDFLARED=False)
        settings.start()
        self.addCleanup(settings.stop)
        self.slot = {"id": "test", "status": "online", "slot_index": 0, "ports": {"socks": 1}}
        self.forward = dict(id="item", slot_id="test", local_port=2, target_host="test.invalid", target_port=3)
        self.state.slots["test"] = self.slot
        self.state.slot_rt["test"] = app.SlotRuntime()
        self.state.forwards["item"] = self.forward
        self.rt = self.state.fwd_rt["item"] = app.ForwardRuntime()

    async def accept_callback(self):
        server = Mock(wait_closed=AsyncMock())
        with patch.object(asyncio, "start_server", return_value=server) as listen:
            await self.app._start_forward_server(self.forward)
        return listen.call_args.args[0], server

    async def test_delete_closes_both_sides_and_rejects_late_accept(self):
        accept, server = await self.accept_callback()
        client = Mock(wait_closed=AsyncMock())
        upstream = Mock(wait_closed=AsyncMock())
        entered = asyncio.Event()

        async def hold(_size):
            entered.set()
            await asyncio.Event().wait()

        reader = Mock(read=hold)
        with patch.object(self.app, "_socks5_connect", return_value=(reader, upstream)):
            handler = asyncio.create_task(accept(reader, client))
            await asyncio.wait_for(entered.wait(), 2)
            self.assertEqual(self.rt.active_conns, 1)
            await asyncio.wait_for(self.app.api_delete_forward("item", None), 2)
        server.close.assert_called_once()
        self.assertTrue(client.close.called and upstream.close.called)
        self.assertTrue(handler.done())
        self.assertFalse(self.rt.handlers or self.rt.writers or self.rt.active_conns)
        late = Mock()
        await accept(reader, late)
        late.close.assert_called_once()
        restored = self.app.RelayState()
        restored.load()
        self.assertFalse(restored.forwards)

    async def test_revocation_is_durable_before_draining_without_the_lock(self):
        closing = asyncio.Event()
        release = asyncio.Event()

        async def delayed():
            closing.set()
            await release.wait()

        self.rt.server = Mock(wait_closed=delayed)
        pending = asyncio.create_task(self.app.api_kill_slot("test", None))
        try:
            await asyncio.wait_for(closing.wait(), 2)
            self.assertFalse(pending.done())
            async with asyncio.timeout(0.5):
                async with self.state.lock:
                    restored = self.app.RelayState()
                    restored.load()
                    self.assertEqual(restored.slots["test"]["status"], "revoked")
        finally:
            release.set()
            await pending
        with patch.object(self.app, "STATE", restored), patch.object(self.app, "_start_forward_server") as start:
            async with self.app.lifespan(self.app.app):
                start.assert_not_called()
        await self.app.api_delete_slot("test", None)
        self.process_cleanup.assert_called_once()

    async def test_bounded_wait_covers_idle_clients_and_socket_shutdown(self):
        server = Mock(wait_closed=asyncio.Event().wait)
        async def never(**kwargs):
            await asyncio.Event().wait()

        socket = Mock(close=AsyncMock(side_effect=never))
        self.state.slot_rt["test"].websockets.append(socket)
        writer = Mock()
        self.rt.writers.add(writer)
        self.rt.server = server
        with patch.object(self.app, "_CLOSE_SECONDS", 0.05):
            result = await asyncio.wait_for(self.app.api_kill_all(None), 2)
        self.assertTrue(result["ok"])
        self.assertEqual(result["killed"][0]["closed_ws"], 1)
        self.assertFalse(self.state.lock.locked())
        self.assertIsNone(self.rt.server)
        server.close.assert_called_once()
        writer.close.assert_called_once()
        writer.transport.abort.assert_called_once()

    async def test_process_cleanup_cannot_block_other_work_or_reuse_a_slot(self):
        started = asyncio.Event()
        release = threading.Event()
        loop = asyncio.get_running_loop()
        main_thread = threading.get_ident()
        observations = []

        def hold(_ports):
            observations.append((threading.get_ident() != main_thread, self.state.lock.locked()))
            loop.call_soon_threadsafe(started.set)
            release.wait(timeout=2)
            return []

        self.process_cleanup.side_effect = hold
        with patch.object(self.app, "_CLOSE_SECONDS", 0.1):
            task = asyncio.create_task(self.app.api_kill_slot("test", None))
            try:
                await asyncio.wait_for(started.wait(), 1)
                async with asyncio.timeout(1):
                    async with self.state.lock:
                        self.assertEqual(self.app._allocate_slot_index(), 1)
                result = await asyncio.wait_for(task, 1)
                self.assertEqual(observations, [(True, False)])
                self.assertTrue(result["cleanup_pending"])
                self.assertEqual(self.app._allocate_slot_index(), 1)
                self.assertEqual(self.app._restore_mode(Mock(slots=[None], forwards=[])), "conflict")
            finally:
                release.set()
        async with asyncio.timeout(2):
            while self.state.retiring:
                await asyncio.sleep(0.01)
        self.assertEqual(self.app._allocate_slot_index(), 0)

    async def test_failed_delete_keeps_the_saved_revocation(self):
        save = self.state.save
        calls = 0

        def fail_final_write():
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError()
            save()

        with patch.object(self.state, "save", side_effect=fail_final_write):
            with self.assertRaises(OSError):
                await self.app.api_delete_slot("test", None)
        restored = self.app.RelayState()
        restored.load()
        self.assertEqual(self.state.slots, restored.slots)
        self.assertEqual(self.state.forwards, restored.forwards)
        self.assertEqual(self.state.slots["test"]["status"], "revoked")
        self.assertIn("item", self.state.fwd_rt)
        self.assertIn("test", self.state.slot_rt)

    async def test_failed_save_does_not_report_completion_or_remove_a_listener(self):
        _, server = await self.accept_callback()
        with patch.object(self.state, "save", side_effect=OSError):
            with self.assertRaises(OSError):
                await self.app.api_kill_slot("test", None)
            self.assertEqual(self.slot["status"], "online")
            with self.assertRaises(OSError):
                await self.app.api_delete_forward("item", None)
        self.assertIn("item", self.state.forwards)
        server.close.assert_not_called()
