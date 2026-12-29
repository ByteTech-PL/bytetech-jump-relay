"""Check stream limits with small synthetic inputs and no network."""
import asyncio
import gzip
import unittest
import zlib
from unittest.mock import AsyncMock, patch

import httpx
from starlette.requests import Request

import websites


class Stream(httpx.AsyncByteStream):
    def __init__(self, chunks, *, wait=False):
        self.chunks = chunks
        self.wait = wait
        self.started = asyncio.Event()
        self.closed = False

    async def __aiter__(self):
        self.started.set()
        for part in self.chunks:
            yield part
        if self.wait:
            await asyncio.Event().wait()

    async def aclose(self):
        self.closed = True


class WebsiteBudgetTests(unittest.IsolatedAsyncioTestCase):
    async def fetch(self, stream, headers=None, *, method="GET"):
        req = Request({"type": "http", "method": method, "path": "/", "headers": []},
                      AsyncMock(return_value={"type": "http.request", "body": b""}))
        destination = dict(proto="https", target_host="test.invalid", target_port=443, local_port=14032)

        def reply(_request):
            return httpx.Response(200, stream=stream, headers=headers)

        client = httpx.AsyncClient
        with patch.object(httpx, "AsyncClient", lambda **kw: client(transport=httpx.MockTransport(reply), **kw)):
            return await websites.Website().fetch(destination, "", req, b"/")

    async def test_declared_and_streamed_sizes_are_checked(self):
        with patch.object(websites, "_MAX_WIRE", 4):
            stream = Stream([b"body"])
            result = await self.fetch(stream, {"content-length": "5"})
            self.assertEqual(result.status_code, 502)
            self.assertFalse(stream.started.is_set())
            self.assertTrue(stream.closed)
            exact = await self.fetch(Stream([b"ab", b"cd"]))
            self.assertEqual(exact.body, b"abcd")
            over = Stream([b"ab", b"cde"])
            result = await self.fetch(over)
            self.assertEqual((result.status_code, result.body), (502, b""))
            self.assertTrue(over.closed)
            head = await self.fetch(Stream([]), {"content-length": "5"}, method="HEAD")
            self.assertEqual(head.status_code, 200)

    async def test_decoded_output_and_completion(self):
        with patch.object(websites, "_MAX_BODY", 5):
            for name, compress in (("gzip", gzip.compress), ("deflate", zlib.compress)):
                data = compress(b"hello")
                headers = {"content-encoding": name}
                exact = await self.fetch(Stream([data[:5], data[5:]]), headers)
                self.assertEqual(exact.body, b"hello")
                self.assertNotIn("content-encoding", exact.headers)
                for bad in (compress(b"longer"), data[:-1], data + data):
                    stream = Stream([bad])
                    result = await self.fetch(stream, headers)
                    self.assertEqual(result.status_code, 502)
                    self.assertTrue(stream.closed)
            result = await self.fetch(Stream([b"data"]), {"content-encoding": "unknown"})
            self.assertEqual(result.status_code, 502)

    async def test_gzip_spans_multiple_decode_blocks(self):
        data = bytes(range(256)) * 600
        compressed = gzip.compress(data)
        with patch.object(websites, "_MAX_BODY", len(data)):
            stream = Stream([compressed])
            response = await self.fetch(stream, {"content-encoding": "gzip"})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.body, data)
            self.assertTrue(stream.closed)

    async def test_timeout_and_cancellation_free_the_slot(self):
        pool = asyncio.Semaphore(1)
        with patch.object(websites, "_TRANSFERS", pool):
            slow = Stream([b"partial"], wait=True)
            with patch.object(websites, "_RESPONSE_SECONDS", 0.1):
                result = await asyncio.wait_for(self.fetch(slow), timeout=3)
                self.assertEqual(result.status_code, 504)
                self.assertTrue(slow.closed)
                self.assertFalse(pool.locked())
                async with pool:
                    queued = Stream([])
                    busy = await asyncio.wait_for(self.fetch(queued), timeout=3)
                    self.assertEqual(busy.status_code, 504)
                    self.assertFalse(queued.started.is_set())
            paused = Stream([b"partial"], wait=True)
            pending = asyncio.create_task(self.fetch(paused))
            await asyncio.wait_for(paused.started.wait(), timeout=3)
            pending.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await pending
            self.assertTrue(paused.closed)
            self.assertFalse(pool.locked())
            self.assertEqual((await self.fetch(Stream([b"ok"]))).body, b"ok")
