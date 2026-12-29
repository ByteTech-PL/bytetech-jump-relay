"""Bound memory and time spent receiving requests before framework parsing."""
import asyncio

from starlette.datastructures import Headers, URL
from starlette.responses import JSONResponse

import profiles
import websites

API_BYTES = 16 * 1024
WEBSITE_BYTES = 8 * 1024 * 1024
READ_TIMEOUT = 30


class TooLarge(Exception):
    pass


async def _read_limited(receive, limit):
    body = bytearray()
    while True:
        event = await receive()
        if event["type"] == "http.disconnect":
            return None
        chunk = event.get("body", b"")
        if len(chunk) > limit - len(body):
            raise TooLarge()
        body.extend(chunk)
        if not event.get("more_body", False):
            return bytes(body)


def _declared_too_large(scope, limit):
    lengths = Headers(scope=scope).getlist("content-length")
    if not lengths:
        return False
    value = lengths[0].strip()
    if len(lengths) != 1 or not (value.isascii() and value.isdigit()):
        return True
    value = value.lstrip("0") or "0"
    return len(value) > len(str(limit)) or int(value) > limit


class RequestLimits:
    """Keep independent capacity for the dashboard while websites are busy."""

    def __init__(self, app, *, api_capacity=24, site_capacity=8):
        self.app = app
        self.api = asyncio.Semaphore(api_capacity)
        self.sites = asyncio.Semaphore(site_capacity)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        site = websites.is_site(URL(scope=scope).hostname or "")
        if scope["method"] in {"GET", "HEAD", "OPTIONS"}:
            if not site:
                return await self.app(scope, receive, send)
            # Browsing a site must not consume its upload slots. Enforce an
            # empty body even for streams without a declared size.
            if scope["method"] in {"GET", "HEAD"}:
                return await self._receive_and_replay(scope, receive, send, 0)
        limit = WEBSITE_BYTES if site else API_BYTES
        if not site and scope["path"].startswith("/api/profiles/"):
            limit = profiles.MAX_REQUEST
        capacity = self.sites if site else self.api
        if capacity.locked():
            busy = JSONResponse({"detail": "busy"}, 503, headers={"Retry-After": "1"})
            return await busy(scope, receive, send)
        async with capacity:
            return await self._receive_and_replay(scope, receive, send, limit)

    async def _receive_and_replay(self, scope, receive, send, limit):
        try:
            if _declared_too_large(scope, limit):
                raise TooLarge()
            async with asyncio.timeout(READ_TIMEOUT):
                body = await _read_limited(receive, limit)
        except TooLarge:
            return await JSONResponse({"detail": "request_too_large"}, 413)(scope, receive, send)
        except TimeoutError:
            return await JSONResponse({"detail": "request_timeout"}, 408)(scope, receive, send)
        if body is None:
            return

        async def replay():
            nonlocal body
            if body is None:
                return await receive()
            chunk, body = body, None
            return {"type": "http.request", "body": chunk, "more_body": False}

        return await self.app(scope, replay, send)
