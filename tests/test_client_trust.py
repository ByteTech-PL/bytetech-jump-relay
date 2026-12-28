"""Client policy tests. Generate only synthetic data and never execute a client."""
import ast
import asyncio
import os
import secrets
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import httpx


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
        self.assertTrue("if ($Proxy.TrustFailed)" in windows.text)
        self.assertTrue("$PROXY_PY.tls-failed" in unix.text)
        self.assertFalse("ServerCertificateValidationCallback =" in windows.text)
        self.assertFalse("unverified_context" in unix.text)
        self.assertTrue("ssl.create_default_context()" in unix.text)
        self.assertTrue("server_hostname=host" in unix.text)
        self.assertTrue(self.app.CLIENT_TLS in unix.text)
        code = unix.text.split('> "$PROXY_PY"\n', 1)[1].split("\n__BT_PROXY_EOF__", 1)[0]
        ast.parse(code)
        for script in (unix.text, item["sh_command"]):
            result = await asyncio.to_thread(subprocess.run, ["/bin/bash", "-n"], input=script,
                                             text=True, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0)
