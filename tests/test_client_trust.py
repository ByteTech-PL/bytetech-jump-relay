"""Client policy tests. Generate only synthetic data and never execute a client."""
import ast
import asyncio
import os
import secrets
import subprocess
import tempfile
import time
import unittest
from unittest.mock import AsyncMock, patch

import httpx
from starlette.datastructures import Headers, URL


class ClientTrustTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.origin = "https://relay.example.invalid"
        env = patch.dict(os.environ, DATA_DIR=tmp.name, ENABLE_CLOUDFLARED="false",
                         RELAY_PUBLIC_URL=self.origin, RELAY_UI_PASSWORD=secrets.token_urlsafe(24),
                         SESSION_SECRET=secrets.token_urlsafe(32))
        env.start()
        self.addCleanup(env.stop)
        import app
        self.app = app
        state = patch.multiple(app, STATE=app.RelayState(),
                               _relay_host_key=lambda: "bt-jump-relay fixture",
                               _generate_ed25519=lambda _: ("synthetic", "public"))
        state.start()
        self.addCleanup(state.stop)
        self.slot = app._new_slot("Synthetic operator label", 0)
        app.STATE.slots[self.slot["id"]] = self.slot
        self.transport = httpx.ASGITransport(app=app.app)

    async def test_native_slot_checks_reject_invalid_input_without_state_changes(self):
        before = self.slot.copy()
        for value in (None, "", "ż", "x" * 257):
            ws = AsyncMock()
            ws.headers = Headers()
            ws.url = URL("wss://relay.example.invalid")
            ws.query_params = {} if value is None else {"token": value}
            with patch.object(self.app.hmac, "compare_digest") as compare:
                result = await self.app.api_slot_alive(value)
                self.assertEqual(result.status_code, 401)
                await self.app.ws_bridge(ws, self.slot["id"])
                ws.close.assert_awaited_once_with(code=4001, reason="Unauthorized or revoked")
                ws.accept.assert_not_awaited()
                compare.assert_not_called()
        self.assertEqual(self.slot, before)
        self.assertEqual(self.app.STATE.slot_rt, {})
        valid = await self.app.api_slot_alive(self.slot["token"])
        self.assertEqual(valid.status_code, 200)

    async def test_valid_slot_reaches_connection_acceptance(self):
        ws = AsyncMock()
        ws.headers = Headers()
        ws.url = URL("wss://relay.example.invalid")
        ws.query_params = {"token": self.slot["token"]}
        ws.accept.side_effect = asyncio.CancelledError()
        with patch.object(self.app, "_kill_sshd_for_ports", return_value=[]), \
                self.assertRaises(asyncio.CancelledError):
            await self.app.ws_bridge(ws, self.slot["id"])
        ws.accept.assert_awaited_once()
        ws.close.assert_not_awaited()

    def test_slot_token_comparison_requires_two_valid_values(self):
        current = self.slot["token"]
        self.assertTrue(self.app._slot_token_matches(self.slot, current))
        self.assertFalse(self.app._slot_token_matches(self.slot, current + "a"))
        for stored in (None, "", "ż"):
            self.assertFalse(self.app._slot_token_matches({"token": stored}, current))

    def test_require_https_with_a_fixed_origin(self):
        for origin in ("", "http://example.invalid", "https://example.invalid/path",
                       "https://relay.example.invalid:99999"):
            with patch.dict(os.environ, RELAY_PUBLIC_URL=origin):
                item = self.app._serialize_slot(self.slot, {})
                for field in ("ps_command", "sh_command", "script_url", "sh_script_url"):
                    self.assertFalse(item[field])
        with patch.dict(os.environ, RELAY_PUBLIC_URL=""):
            self.app.STATE.cloudflared_url = self.origin
            self.assertEqual(self.app._client_origin(), self.origin)

    async def test_default_https_port_matches_browser_origin(self):
        with patch.dict(os.environ, RELAY_PUBLIC_URL=self.origin + ":443"):
            self.assertEqual(self.app._client_origin(), self.origin)
            async with httpx.AsyncClient(transport=self.transport) as client:
                result = await client.post(self.origin + "/api/login", headers={"origin": self.origin},
                                           json={"password": self.app.RAW_UI_PASSWORD})
                self.assertEqual(result.status_code, 200)
                item = self.app._serialize_slot(self.slot, {})
                self.assertEqual((await client.get(item["script_url"])).status_code, 200)

    async def test_only_dashboard_grants_allow_download(self):
        item = self.app._serialize_slot(self.slot, {})
        async with httpx.AsyncClient(transport=self.transport) as client:
            response = await client.get(self.origin + "/s/" + self.slot["token"])
            self.assertEqual(response.status_code, 401)
            with patch("time.time", return_value=time.time() + 301):
                expired = await client.get(item["sh_script_url"])
                self.assertEqual(expired.status_code, 401)
            self.slot["status"] = "revoked"
            self.assertEqual((await client.get(item["script_url"])).status_code, 401)
            self.assertFalse(self.app._serialize_slot(self.slot, {})["script_url"])

    async def test_unix_private_settings_are_local_and_removed(self):
        item = self.app._serialize_slot(self.slot, {})
        async with httpx.AsyncClient(transport=self.transport) as client:
            response = await client.get(item["sh_script_url"])
        self.assertEqual(response.status_code, 200)
        script = response.text
        lines = [row for row in script.splitlines() if self.slot["token"] in row]
        self.assertEqual(len(lines), 2)
        self.assertTrue(any(row.startswith("wss://") for row in lines))
        self.assertTrue(any(row.startswith('url = "https://') for row in lines))
        self.assertIn('--config "$WORKDIR/status.conf"', script)
        self.assertIn('open(private_file, encoding="ascii")', script)
        self.assertFalse(any(key in script for key in ("$WS_URL", "$ALIVE_URL", "sys.argv[1]")))

        # Only the file setup section runs. No connection code or external URLs.
        setup = script.split("umask 077", 1)[1].split("\nslot_alive() {", 1)[0]
        self.assertNotIn("ssh -N", setup)
        checks = """
mode() { stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"; }
[ "$(mode "$WORKDIR")" = 700 ] || exit 3
for f in session.url status.conf known_hosts id_ed25519 ws_proxy.py; do
  [ -s "$WORKDIR/$f" ] || exit 4
  [ "$(mode "$WORKDIR/$f")" = 600 ] || exit 5
done
"""
        cases = [
            ("", "exit 0", 0, False),
            ("", "exit 19", 19, False),
            ("", 'kill -TERM "$$"', 143, False),
            ("cat() { return 1; }", "exit 0", 1, False),
            ("rm() { return 1; }", "exit 0", 1, True),
        ]
        for stub, end, status, retained in cases:
            with self.subTest(end=end, stub=stub), tempfile.TemporaryDirectory() as parent:
                data = f"set -u\nSLOT_ID=fixture\n{stub}\numask 077" + setup + checks + end + "\n"
                result = await asyncio.to_thread(
                    subprocess.run, ["/bin/bash", "-s"], input=data, text=True,
                    env={"TMPDIR": parent, "PATH": "/usr/bin:/bin"}, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, status)
                self.assertFalse(self.slot["token"] in result.stderr + result.stdout)
                self.assertEqual(bool(os.listdir(parent)), retained)
                if retained:
                    self.assertIn("cleanup failed", result.stderr)
                    self.assertNotIn("[OK]", result.stdout)
                    self.assertNotIn(parent, result.stderr)

    async def test_both_platforms_require_server_identity(self):
        item = self.app._serialize_slot(self.slot, {})
        for command in (item["ps_command"], item["sh_command"]):
            self.assertTrue("--proto" in command and "=https" in command and "--tlsv1.2" in command)
            self.assertFalse(self.slot["token"] in command)
        async with httpx.AsyncClient(transport=self.transport) as client:
            windows = await client.get(item["script_url"])
            unix = await client.get(item["sh_script_url"])
        for response in (windows, unix):
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.headers["cache-control"], "no-store")
            self.assertTrue("StrictHostKeyChecking=yes" in response.text)
            self.assertTrue("HostKeyAlias=bt-jump-relay" in response.text)
            self.assertTrue("bt-jump-relay fixture" in response.text)
            self.assertTrue("wss://relay.example.invalid" in response.text)
            self.assertFalse(self.slot["label"] in response.text)
        for output in windows.text.splitlines():
            if "Write-Host" in output or "Console.WriteLine" in output:
                self.assertFalse(any(value in output for value in ("$WsUrl", "$AliveUrl", ".Message")))
        for output in unix.text.splitlines():
            if output.strip().startswith("printf"):
                self.assertNotIn("$WS_URL", output)
        self.assertIn(self.app.WINDOWS_STATUS, windows.text)
        self.assertNotIn("curl.exe", windows.text)
        self.assertEqual(windows.text.count("Test-BtSlotAlive -Url $AliveUrl -Client $StatusClient"), 2)
        self.assertIn("$StatusClient.Dispose()", windows.text)
        self.assertIn("$handler.AllowAutoRedirect = $false", windows.text)
        self.assertTrue("if ($Proxy.TrustFailed)" in windows.text)
        self.assertTrue("$PROXY_PY.tls-failed" in unix.text)
        self.assertFalse("ServerCertificateValidationCallback =" in windows.text)
        self.assertFalse("unverified_context" in unix.text)
        self.assertTrue("ssl.create_default_context()" in unix.text)
        self.assertTrue("server_hostname=host" in unix.text)
        self.assertTrue(self.app.CLIENT_TLS in unix.text)
        code = unix.text.split('> "$PROXY_PY" || exit 1\n', 1)[1].split("\n__BT_PROXY_EOF__", 1)[0]
        ast.parse(code)
        for script in (unix.text, item["sh_command"]):
            result = await asyncio.to_thread(subprocess.run, ["/bin/bash", "-n"], input=script,
                                             text=True, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0)
