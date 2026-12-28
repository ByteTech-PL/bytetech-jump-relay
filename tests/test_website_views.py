"""Separate browser origins and revocable, time-bounded website sessions."""
import os
import secrets
import tempfile
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

import httpx
from fastapi.responses import PlainTextResponse


class WebsiteTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = patch.dict(os.environ, DATA_DIR=tmp.name, ENABLE_CLOUDFLARED="false",
                         RELAY_UI_PASSWORD=secrets.token_urlsafe(24), SESSION_SECRET=secrets.token_urlsafe(32),
                         RELAY_PUBLIC_URL="https://dashboard.example.invalid", RELAY_WEB_DOMAIN="")
        env.start()
        self.addCleanup(env.stop)
        import app
        self.app = app
        settings = patch.multiple(app, STATE=app.RelayState(), WEB_VIEWS=app.websites.Views())
        settings.start()
        self.addCleanup(settings.stop)
        app.STATE.slots["slot"] = {"status": "online"}
        for n in ("one", "two"):
            app.STATE.forwards[n] = dict(id=n, slot_id="slot", proto="http", revision=1)
            app.STATE.fwd_rt[n] = app.ForwardRuntime()

        async def sample(site, forward, password, request, raw_path):
            self.assertNotIn(app.SESSION_COOKIE, request.cookies)
            return PlainTextResponse(forward["id"] + raw_path.decode("ascii"))

        mock_site = patch.object(app.websites.Website, "fetch", sample)
        mock_site.start()
        self.addCleanup(mock_site.stop)
        self.origin = "http://127.0.0.1:8090"
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app), base_url=self.origin)
        self.addAsyncCleanup(self.client.aclose)
        await self.login(self.origin)

    async def login(self, origin):
        result = await self.client.post(origin + "/api/login", headers={"origin": origin},
                                        json={"password": self.app.RAW_UI_PASSWORD})
        self.assertEqual(result.status_code, 200)

    async def start(self, path):
        response = await self.client.get(path)
        self.assertEqual(response.status_code, 303)
        return response.headers["location"]

    async def test_origins_are_separate_and_tickets_are_single_use(self):
        origins = []
        for name in ("one", "two"):
            link = await self.start("/proxy/" + name + "/index?q=1")
            parts = urlsplit(link)
            self.assertTrue(parts.hostname.endswith(".localhost"))
            base = parts.scheme + "://" + parts.netloc
            self.assertNotIn(base, origins)
            origins.append(base)
            opened = await self.client.get(link, follow_redirects=True)
            self.assertEqual(opened.text, name + "/index?q=1")
            self.assertNotIn(".open", str(opened.url))
            self.assertEqual((await self.client.get(link)).status_code, 403)
            cookie = opened.history[0].headers["set-cookie"].lower()
            self.assertTrue("httponly" in cookie and "domain=" not in cookie)
            self.assertEqual((await self.client.get(base + "/api/me")).text, name + "/api/me")
        self.assertTrue((await self.client.get("/api/me")).json()["authenticated"])
        self.app.STATE.forwards["one"]["revision"] += 1
        self.assertEqual((await self.client.get(origins[0])).status_code, 410)
        self.assertEqual((await self.client.get(origins[1])).status_code, 200)
        result = await self.client.post("/api/logout", headers={"origin": self.origin})
        self.assertEqual(result.status_code, 200)
        self.assertEqual((await self.client.get(origins[1])).status_code, 410)

    async def test_remote_ui_requires_a_separate_configured_domain(self):
        public = os.environ["RELAY_PUBLIC_URL"]
        await self.login(public)
        path = public + "/proxy/one/"
        self.assertEqual((await self.client.get(path)).status_code, 409)
        os.environ["RELAY_WEB_DOMAIN"] = "sites.example.invalid"
        link = await self.start(path)
        self.assertTrue(urlsplit(link).hostname.endswith(".sites.example.invalid"))
        response = await self.client.get(link)
        self.assertIn("secure", response.headers["set-cookie"].lower())

    async def test_only_the_operator_origin_can_change_state(self):
        for origin in ("", "null", "http://127.0.0.1:8091", "https://127.0.0.1:8090",
                       "http://localhost:8090"):
            headers = {"origin": origin} if origin else {}
            for path in ("/api/logout", "/api/kill-all", "/api/slots"):
                result = await self.client.post(path, headers=headers)
                self.assertEqual(result.status_code, 403)
                self.assertNotIn("set-cookie", result.headers)
                self.assertEqual(self.app.STATE.slots["slot"]["status"], "online")
            self.assertTrue((await self.client.get("/api/me")).json()["authenticated"])
        rejected = await self.client.post("/api/logout",
                                          headers={"origin": self.origin, "sec-fetch-site": "cross-site"})
        self.assertEqual(rejected.status_code, 403)
        self.assertTrue((await self.client.get("/api/me")).json()["authenticated"])
        allowed = await self.client.post("/api/logout", headers={"origin": self.origin})
        self.assertEqual(allowed.status_code, 200)
        self.assertFalse((await self.client.get("/api/me")).json()["authenticated"])

    def test_terminal_requires_matching_origin_and_session(self):
        from starlette.websockets import WebSocket
        session = self.client.cookies.get(self.app.SESSION_COOKIE)
        cookie = (self.app.SESSION_COOKIE + "=" + session).encode("ascii")
        for scheme, host, origin, allowed in (
                ("ws", "127.0.0.1:8090", self.origin, True),
                ("ws", "127.0.0.1:8090", "", False),
                ("ws", "127.0.0.1:8090", "http://127.0.0.1:8081", False),
                ("wss", "dashboard.example.invalid", "https://dashboard.example.invalid", True),
                ("wss", "other.invalid", "https://other.invalid", False)):
            headers = [(b"host", host.encode()), (b"cookie", cookie)]
            if origin:
                headers.append((b"origin", origin.encode()))
            scope = {"type": "websocket", "scheme": scheme, "path": "/", "headers": headers}
            ws = WebSocket(scope, None, None)
            self.assertEqual(self.app._is_ws_authenticated(ws), allowed)
            scope["headers"] = [h for h in headers if h[0] != b"cookie"]
            self.assertFalse(self.app._is_ws_authenticated(WebSocket(scope, None, None)))

    async def test_expired_ticket_cannot_open_a_site(self):
        link = await self.start("/proxy/one/")
        with patch.object(self.app.websites, "time") as clock:
            clock.monotonic.return_value = time.monotonic() + 31
            self.assertEqual((await self.client.get(link)).status_code, 410)
