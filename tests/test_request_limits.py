"""Exercise upload budgets using small in-memory messages only."""
import asyncio
import unittest
from unittest.mock import patch

from starlette.responses import Response
import request_limits as limits


def request(path="/api/login", *, site=False, length=None):
    host = b"view-one.localhost:8090" if site else b"127.0.0.1:8090"
    headers = [(b"host", host)]
    if length is not None:
        headers.append((b"content-length", str(length).encode()))
    return dict(type="http", scheme="http", method="POST", path=path, headers=headers)


def chunks(*parts):
    data = list(parts)

    async def receive():
        chunk = data.pop(0)
        return {"type": "http.request", "body": chunk, "more_body": bool(data)}

    return receive


class RequestBudgetTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.seen = []

        async def service(scope, receive, send):
            event = await receive()
            self.assertFalse(event.get("more_body", False))
            self.seen.append(event["body"])
            await Response(status_code=204)(scope, receive, send)

        self.app = limits.RequestLimits(service, api_capacity=1, site_capacity=1)

    async def invoke(self, scope, receive):
        results = []

        async def send(event):
            if event["type"] == "http.response.start":
                results.append(event["status"])
                self.headers = dict(event["headers"])

        await self.app(scope, receive, send)
        return results

    async def test_declared_size_checked_before_reading(self):
        async def unexpected():
            self.fail("An over-budget body should not be read")

        for options, size in (({}, limits.API_BYTES), ({"path": "/api/profiles/preview"}, limits.profiles.MAX_REQUEST),
                              ({"site": True}, limits.WEBSITE_BYTES)):
            self.assertEqual(await self.invoke(request(**options, length=size + 1), unexpected), [413])
        self.assertEqual(self.seen, [])

    async def test_stream_is_bounded_and_replayed_once(self):
        with patch.object(limits, "API_BYTES", 4), patch.object(limits, "WEBSITE_BYTES", 3):
            self.assertEqual(await self.invoke(request(), chunks(b"ab", b"cd")), [204])
            self.assertEqual(await self.invoke(request(), chunks(b"a", b"bcde")), [413])
            self.assertEqual(await self.invoke(request(site=True), chunks(b"ab", b"cd")), [413])
            self.assertEqual(await self.invoke(request("/api/profiles/restore"), chunks(b"abcdef")), [204])
        self.assertEqual(self.seen, [b"abcd", b"abcdef"])

    async def test_capacity_is_separate_and_released_after_disconnect(self):
        entered = asyncio.Event()
        unblock = asyncio.Event()

        async def pending():
            entered.set()
            await unblock.wait()
            return {"type": "http.disconnect"}

        waiting = asyncio.create_task(self.invoke(request(site=True), pending))
        try:
            await asyncio.wait_for(entered.wait(), 2)
            self.assertEqual(await self.invoke(request(site=True), chunks(b"a")), [503])
            self.assertEqual(self.headers[b"retry-after"], b"1")
            for method in ("GET", "HEAD"):
                read = dict(request(site=True), method=method)
                self.assertEqual(await self.invoke(read, chunks(b"")), [204])
                self.assertEqual(await self.invoke(read, chunks(b"d")), [413])
            self.assertEqual(await self.invoke(request(), chunks(b"b")), [204])
        finally:
            unblock.set()
            self.assertEqual(await waiting, [])
        self.assertEqual(await self.invoke(request(site=True), chunks(b"c")), [204])

    async def test_timeout_does_not_consume_a_slot(self):
        async def stalled():
            await asyncio.Event().wait()

        with patch.object(limits, "READ_TIMEOUT", 0):
            self.assertEqual(await self.invoke(request(), stalled), [408])
        self.assertEqual(await self.invoke(request(), chunks(b"")), [204])
