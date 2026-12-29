"""State and profile regressions. No listeners, external hosts or real credentials."""
import asyncio
import gzip
import json
import os
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import httpx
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

    async def test_account_names_are_consistent_across_inputs_and_outputs(self):
        for name in ("", "user", r"DOMAIN\user", r".\operator", "team+ops@example.org", "Jan Żółty"):
            fields = dict(slot_id=self.slot, target_host="test.invalid", target_port=22, username=name)
            self.assertEqual(self.app.CreateForwardBody(**fields).username, name)
            self.assertEqual(self.app.ForwardPatch(revision=0, username=name).username, name)
            stored = profiles.Forward(id=self.fid, label="Demo", password="", proto="ssh", **fields)
            self.assertEqual(stored.username, name)
        for bad in ("-name", "a:b", "a\tb", "a\nb", "a\rb", "a'b", "a;b", "a\u2028b", " "):
            fields["username"] = bad
            with self.assertRaises(ValidationError):
                self.app.CreateForwardBody(**fields)
            with self.assertRaises(ValidationError):
                profiles.Forward(id=self.fid, label="Demo", password="", proto="ssh", **fields)
            with self.assertRaises(HTTPException):
                await self.update(revision=0, username=bad, clear_password=True)
            self.assertEqual(self.fwd["username"], "demo")

        valid = r"TEAM\Help Desk"
        await self.update(revision=0, username=valid, clear_password=True)
        for protocol in ("ssh", "winrm"):
            self.assertIn("'" + valid + "'", self.app._build_client_cmd(protocol, 1, "", valid))
        doc = await self.app.api_download_rdp(self.fid, None)
        self.assertIn("username:s:" + valid, doc.body.decode().splitlines())
        preview = self.app._profile_snapshot().summary()
        self.assertEqual(preview["slots"][0]["forwards"][0]["username"], valid)

    async def test_invalid_account_is_identified_without_echoing_input(self):
        origin = "http://127.0.0.1:8090"
        transport = httpx.ASGITransport(app=self.app.app)
        name = "fixture:account"
        form = dict(slot_id=self.slot, target_host="test.invalid", target_port=22, username=name)
        profile = self.app._profile_snapshot().model_dump()
        profile["forwards"][0]["username"] = name
        with self.assertRaises(ValidationError) as bad_profile:
            profiles.Profile.model_validate(profile)
        async with httpx.AsyncClient(transport=transport, base_url=origin,
                                     headers={"origin": origin, "x-relay-profile": "1"}) as client:
            create = await client.post("/api/forwards", json=form)
            edit = await client.patch("/api/forwards/" + self.fid, json={"revision": 0, "username": name})
            data = {"operator": self.app.RAW_UI_PASSWORD, "passphrase": secrets.token_urlsafe(24)}
            with patch.object(profiles, "unseal", side_effect=bad_profile.exception):
                preview = await client.post("/api/profiles/preview", json=data)
            with patch.object(profiles, "unseal", side_effect=ValueError()):
                wrong = await client.post("/api/profiles/preview", json=data)
        self.assertEqual(wrong.json(), {"detail": "profile_invalid"})
        for result, status in ((create, 422), (edit, 400), (preview, 400)):
            self.assertEqual(result.status_code, status)
            self.assertEqual(result.json(), {"detail": "invalid_account"})
            self.assertNotIn(name, result.text)

    async def test_legacy_invalid_account_requires_correction_before_output(self):
        self.fwd["username"] = "old\nname"
        self.assertFalse(self.app._build_client_cmd("ssh", 1, "", self.fwd["username"]))
        for emit in (self.app.api_download_rdp, self.app.api_forward_quick_cmd):
            with self.assertRaises(HTTPException) as exc:
                await emit(self.fid, None)
            self.assertEqual(exc.exception.detail, "invalid_account")
        with self.assertRaises(HTTPException):
            self.app._profile_snapshot()
        await self.update(revision=0, username="valid", clear_password=True)
        self.assertEqual(self.fwd["username"], "valid")

    async def test_copied_winrm_command_never_embeds_saved_credentials(self):
        await self.update(revision=0, active=1)
        result = await self.app.api_forward_quick_cmd(self.fid, None)
        self.assertNotIn(self.runtime.password, result["cmd"])
        self.assertIn("-UseSSL", result["cmd"])
        self.fwd["username"] = ""
        blank = await self.app.api_forward_quick_cmd(self.fid, None)
        self.assertEqual(blank["cmd"], "Enter-PSSession -ComputerName 127.0.0.1 -Port 14032 "
                         "-UseSSL -Credential (Get-Credential)")
        self.assertNotIn(self.runtime.password, blank["cmd"])

    async def test_winrm_uses_one_encrypted_method_even_on_failure(self):
        await self.update(revision=0, active=1)
        for failed in (True, False):
            ws = AsyncMock()
            ws.query_params = {"lang": "en"}
            ws.receive_text.side_effect = ["{}", self.app.WebSocketDisconnect()]
            with patch.object(self.app, "_is_ws_authenticated", return_value=True), \
                    patch.object(self.app.winrm_trust, "open_session") as factory:
                session = factory.return_value
                if failed:
                    session.run_cmd.side_effect = OSError("private fixture")
                else:
                    session.run_cmd.return_value = Mock(status_code=0, std_out=b"sample")
                await self.app.ws_terminal(ws, self.fid)
                self.assertEqual(factory.call_count, 1)
                self.assertEqual(factory.call_args.args[:3], ("test.invalid", 5986, 14032))
                session.protocol.transport.close_session.assert_called_once()
                events = [json.loads(c.args[0])["data"] for c in ws.send_text.call_args_list]
                self.assertTrue(any("NTLM" in event for event in events))
                self.assertFalse(any("private fixture" in event for event in events))
                self.assertEqual(any("Reference" in event for event in events), failed)

    async def test_host_trust_stays_local_to_one_destination(self):
        pin = "SHA256:" + "A" * 43
        replacement = "SHA256:" + "B" * 42 + "E"
        for invalid in ("not-a-pin", "SHA256:" + "A" * 42 + "B"):
            with self.assertRaises(HTTPException):
                await self.update(revision=0, ssh_fingerprint=invalid)
        await self.update(revision=0, ssh_fingerprint=pin)
        trust = self.app.host_trust
        self.assertEqual(trust.current(self.fwd), pin)
        self.assertNotIn(pin, self.app._profile_snapshot().model_dump_json())
        reloaded = self.app.RelayState()
        reloaded.load()
        self.assertEqual(trust.current(reloaded.forwards[self.fid]), pin)
        await self.update(revision=1, active=1)
        self.assertEqual(trust.current(self.fwd), "")
        await self.update(revision=2, active=2)
        self.assertEqual(trust.current(self.fwd), pin)
        await self.update(revision=3, ssh_fingerprint=replacement)
        self.assertEqual(trust.current(self.fwd), replacement)
        with self.assertRaises(HTTPException):
            await self.update(revision=4, target_host="other.invalid", clear_password=True,
                              ssh_fingerprint=pin)
        await self.update(revision=4, target_host="other.invalid", clear_password=True)
        self.assertEqual(trust.current(self.fwd), "")
        await self.update(revision=5, ssh_fingerprint=pin)
        await self.update(revision=6, ssh_fingerprint="")
        self.assertEqual(trust.current(self.fwd), "")

    async def test_ssh_trust_does_not_move_with_port_or_slot(self):
        pin = "SHA256:" + "A" * 43
        await self.update(revision=0, ssh_fingerprint=pin)
        services = profiles.services_for(self.fwd).model_dump()
        services["services"][2]["port"] = 2223
        await self.update(revision=1, service_list=services)
        self.assertEqual(self.fwd["ssh_pins"], {})
        await self.update(revision=2, ssh_fingerprint=pin)
        other = "0022bbcc"
        self.app.STATE.slots[other] = dict(id=other, label="Other", status="waiting", slot_index=1)
        await self.update(revision=3, slot_id=other, clear_password=True)
        self.assertEqual(self.fwd["ssh_pins"], {})

    async def test_ssh_verification_precedes_authentication(self):
        pin = "SHA256:" + "A" * 43
        async def open_console(offered):
            ws = AsyncMock()
            ws.query_params = {"lang": "en"}
            ws.receive_text.return_value = "{}"
            with patch.object(self.app, "_is_ws_authenticated", return_value=True), \
                    patch.object(self.app.paramiko, "SSHClient") as factory:
                client = factory.return_value
                authenticated = Mock()

                def connect(**options):
                    policy = client.set_missing_host_key_policy.call_args.args[0]
                    policy.missing_host_key(client, "local.invalid", Mock(fingerprint=offered))
                    authenticated()
                    raise OSError("fixture stopped after host verification")

                client.connect.side_effect = connect
                await self.app.ws_terminal(ws, self.fid)
                if factory.called:
                    client.close.assert_called_once()
                return factory.called, authenticated.called

        self.assertEqual(await open_console(pin), (False, False))
        await self.update(revision=0, ssh_fingerprint=pin)
        self.assertEqual(await open_console("SHA256:" + "B" * 42 + "E"), (True, False))
        self.assertEqual(await open_console(pin), (True, True))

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
        self.assertEqual([s["port"] for s in services["services"]], [3389, 5986, 2222, 80, 443])
        services["services"][1]["port"] = 5999
        services["services"].append({"name": "Custom", "proto": "tcp", "port": 65432})
        services["active"] = 5
        self.runtime.record("test", error="failed")
        await self.update(revision=0, service_list=services)
        self.assertEqual((self.fwd["proto"], self.fwd["target_port"]), ("tcp", 65432))
        self.assertIsNone(self.runtime.last_error)
        await self.update(revision=1, active=1)
        self.assertEqual(self.fwd["target_port"], 5999)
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

    async def test_legacy_web_presets_keep_ports_and_selection(self):
        old = profiles.services_for(self.fwd).model_dump()["services"][:3]
        old[1]["port"] = 5985  # Existing profiles keep their original listener ports.
        old.extend([dict(name="https", proto="https", port=8443),
                    dict(name="HTTP", proto="tcp", port=9000),
                    dict(name="HTTP (1)", proto="tcp", port=9001)])
        self.fwd.update(service_list=dict(services=old, active=4), proto="tcp", target_port=9000)
        snapshot = self.app._profile_snapshot()
        services = snapshot.forwards[0].service_list
        self.assertEqual(services.services[services.active].name, "HTTP (2)")
        self.assertEqual([s.port for s in services.services], [3389, 5985, 2222, 80, 8443, 9000, 9001])
        self.assertEqual(self.app._restore_mode(snapshot), "unlock")
        for revision, index, proto, port in [(0, 3, "http", 80), (1, 4, "https", 8443)]:
            await self.update(revision=revision, active=index)
            self.assertEqual((self.fwd["proto"], self.fwd["target_port"]), (proto, port))
            self.assertEqual(self.fwd["local_port"], 14032)

    async def test_five_custom_services_still_fit_old_and_new_profiles(self):
        items = profiles.services_for(self.fwd).model_dump()["services"]
        custom = [dict(name=f"Web {i}", proto="https", port=8440+i) for i in range(5)]
        await self.update(revision=0, service_list=dict(services=items[:3]+custom, active=7))
        self.assertEqual(self.fwd["service_list"]["active"], 9)
        self.assertEqual(self.fwd["target_port"], 8444)
        await self.update(revision=1, active=0)
        await self.update(revision=2, active=9)
        self.assertEqual(self.fwd["target_port"], 8444)
        with self.assertRaises(ValidationError):
            profiles.ServiceList(services=items[:3]+custom+[dict(name="extra", proto="tcp", port=1)], active=0)

    async def test_proxy_web_link(self):
        await self.update(revision=0, active=4)
        req = Request({"type": "http", "method": "GET", "path": "/", "query_string": b"x=1",
                       "headers": [(b"cookie", b"bt_relay_session=private; site=unrelated"),
                                   (b"authorization", b"unrelated"), (b"x-private", b"unrelated"),
                                   (b"referer", b"https://panel.invalid/")]},
                      AsyncMock(return_value={"type": "http.request", "body": b""}))
        first = self.app.websites.Website()
        second = self.app.websites.Website()
        received = []

        def website(request):
            self.assertEqual(str(request.url), "https://127.0.0.1:14032/?x=1")
            self.assertEqual(request.headers["host"], "test.invalid")
            self.assertEqual(request.extensions["sni_hostname"], "test.invalid")
            for name in ("authorization", "x-private", "referer"):
                self.assertNotIn(name, request.headers)
            received.append(request.headers.get("cookie"))
            return httpx.Response(200, stream=httpx.ByteStream(gzip.compress(b"hello")),
                                  headers={"content-encoding": "gzip", "set-cookie": "site=one; Path=/",
                                           "access-control-allow-origin": "*", "x-private": "not-shared"})

        client = httpx.AsyncClient
        with patch.object(httpx, "AsyncClient", lambda **kw: client(transport=httpx.MockTransport(website), **kw)):
            for view in (first, first, second):
                response = await view.fetch(self.fwd, "", req, b"/?x=1")
                self.assertEqual(response.body, b"hello")
                for name in ("content-encoding", "set-cookie", "access-control-allow-origin", "x-private"):
                    self.assertNotIn(name, response.headers)
        self.assertEqual(received, [None, "site=one", None])

    async def test_web_auth_is_scoped_to_https_and_redirects_stay_on_target(self):
        site = self.app.websites.Website()
        req = Request({"type": "http", "method": "GET", "headers": []},
                      AsyncMock(return_value={"type": "http.request", "body": b""}))
        seen = []

        def website(request):
            seen.append("authorization" in request.headers)
            if len(seen) == 3:
                return httpx.Response(304, headers={"etag": "same-version"})
            location = "/local?p=1" if len(seen) == 1 else "https://elsewhere.invalid/"
            return httpx.Response(302, headers={"location": location})

        client = httpx.AsyncClient
        with patch.object(httpx, "AsyncClient", lambda **kw: client(transport=httpx.MockTransport(website), **kw)):
            await self.update(revision=0, active=3)
            one = await site.fetch(self.fwd, self.runtime.password, req, b"/")
            self.assertEqual(one.headers["location"], "/local?p=1")
            await self.update(revision=1, active=4)
            two = await self.app.websites.Website().fetch(self.fwd, self.runtime.password, req, b"/")
            self.assertEqual(two.status_code, 502)
            self.assertNotIn("location", two.headers)
            unchanged = await self.app.websites.Website().fetch(self.fwd, "", req, b"/")
            self.assertEqual(unchanged.status_code, 304)
            self.assertEqual(unchanged.headers["etag"], "same-version")
        self.assertEqual(seen, [False, True, False])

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
