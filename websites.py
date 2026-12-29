"""Narrow HTTP boundary for one operator's view of one web service."""
import asyncio
import hmac
import os
import re
import secrets
import ssl
import time
import zlib
from dataclasses import dataclass, field
from urllib.parse import quote

import httpx
from fastapi import Request
from fastapi.responses import RedirectResponse, Response


_REQUEST = frozenset({
    "accept", "accept-language", "content-type", "if-modified-since", "if-none-match", "range",
})
_RESPONSE = frozenset({
    "content-type", "content-language", "content-disposition", "accept-ranges", "content-range",
    "etag", "last-modified", "retry-after", "content-security-policy", "x-content-type-options",
})
_TLS = ssl.create_default_context()
_MAX_WIRE = 8 * 1024 * 1024
_MAX_BODY = 16 * 1024 * 1024
_RESPONSE_SECONDS = 20
_TRANSFERS = asyncio.Semaphore(8)


class _InvalidBody(ValueError):
    pass


def _decoder(encoding):
    if encoding in ("", "identity"):
        return None
    if encoding == "gzip":
        return zlib.decompressobj(zlib.MAX_WBITS + 16)
    if encoding == "deflate":
        return zlib.decompressobj(zlib.MAX_WBITS)
    raise _InvalidBody()


async def _append(body, chunk, decoder):
    if decoder is None:
        if len(chunk) > _MAX_BODY - len(body):
            raise _InvalidBody()
        body.extend(chunk)
        return
    while chunk:
        remaining = _MAX_BODY - len(body)
        decoded = decoder.decompress(chunk, min(65536, remaining + 1))
        if len(decoded) > remaining or decoder.unused_data:
            raise _InvalidBody()
        body.extend(decoded)
        chunk = decoder.unconsumed_tail
        if chunk:
            await asyncio.sleep(0)


async def _read_response(response: httpx.Response) -> bytes:
    if (response.request.method == "HEAD" or response.status_code in {204, 304}
            or response.has_redirect_location):
        return b""
    length = response.headers.get("content-length")
    if length is not None and (not length.isdigit() or len(length) > 12 or int(length) > _MAX_WIRE):
        raise _InvalidBody()
    decoder = _decoder(response.headers.get("content-encoding", "identity").lower().strip())
    received = 0
    body = bytearray()
    async for chunk in response.aiter_raw():
        received += len(chunk)
        if received > _MAX_WIRE:
            raise _InvalidBody()
        await _append(body, chunk, decoder)
        await asyncio.sleep(0)
    if decoder is not None and not decoder.eof:
        raise _InvalidBody()
    return bytes(body)


class Website:
    def __init__(self):
        # Never populate this jar from browser cookies or expose its values to the dashboard.
        self._cookies = httpx.Cookies()

    async def fetch(self, forward: dict, password: str, request: Request,
                    raw_path: bytes) -> Response:
        try:
            async with asyncio.timeout(_RESPONSE_SECONDS), _TRANSFERS:
                return await self._fetch(forward, password, request, raw_path)
        except (TimeoutError, httpx.TimeoutException):
            return Response(status_code=504, headers={"cache-control": "no-store"})
        except (_InvalidBody, zlib.error):
            return Response(status_code=502, headers={"cache-control": "no-store"})

    async def _fetch(self, forward: dict, password: str, request: Request,
                     raw_path: bytes) -> Response:
        scheme, host = forward["proto"], forward["target_host"]
        if scheme not in {"http", "https"} or not raw_path.startswith(b"/"):
            raise ValueError("Invalid web destination")
        target = httpx.URL(scheme=scheme, host=host, port=forward["target_port"], raw_path=raw_path)
        local = target.copy_with(host="127.0.0.1", port=forward["local_port"])
        headers = {key: value for key, value in request.headers.items() if key.lower() in _REQUEST}
        headers["host"] = target.netloc.decode("ascii")
        headers["accept-encoding"] = "gzip, deflate, identity"
        scoped = httpx.Request(request.method, target)
        self._cookies.set_cookie_header(scoped)
        if "cookie" in scoped.headers:
            headers["cookie"] = scoped.headers["cookie"]

        # Credentials belong only to the configured HTTPS host, never to a redirect.
        user = forward.get("username", "").strip()
        auth = httpx.BasicAuth(user, password) if scheme == "https" and user and password else None
        # The outer request middleware has already bounded the upload.
        async with httpx.AsyncClient(verify=_TLS, trust_env=False,
                                     follow_redirects=False, timeout=_RESPONSE_SECONDS) as client:
            async with client.stream(request.method, local, headers=headers, auth=auth,
                                     content=await request.body(),
                                     extensions={"sni_hostname": host}) as response:
                body = await _read_response(response)

        if "set-cookie" in response.headers:
            self._cookies.extract_cookies(httpx.Response(response.status_code, request=scoped,
                                                        headers=response.headers))
            if len(self._cookies) > 64:
                self._cookies.clear()

        return _browser_response(response, target, body)


def _browser_response(response: httpx.Response, target: httpx.URL, body: bytes) -> Response:
    # The body has been decoded under an explicit size limit.
    outgoing = {k: v for k, v in response.headers.items() if k.lower() in _RESPONSE}
    outgoing.update({"cache-control": "no-store", "referrer-policy": "no-referrer",
                     "x-content-type-options": "nosniff", "cross-origin-opener-policy": "same-origin"})
    if response.has_redirect_location:
        dest = target.join(response.headers["location"])
        if ((dest.scheme, dest.netloc) != (target.scheme, target.netloc)
                or dest.raw_path.startswith(b"//") or b"\\" in dest.raw_path):
            return Response(status_code=502, headers={"cache-control": "no-store"})
        outgoing["location"] = dest.raw_path.decode("ascii")
    return Response(content=body, status_code=response.status_code, headers=outgoing)


# A web view is independent of the dashboard and every other view. The browser
# gets a short-lived handoff followed by an HttpOnly, host-only session cookie.
_HANDOFF_SECONDS = 30
_VIEW_SECONDS = 900
_MAX_VIEWS = 64
_COOKIE = "bt_website"


def _zone() -> str:
    name = os.environ.get("RELAY_WEB_DOMAIN", "").strip().lower()
    if not re.fullmatch(r"(?:[a-z0-9][a-z0-9-]*\.)+[a-z][a-z0-9-]*", name):
        return ""
    return name


def is_site(host: str) -> bool:
    zone = _zone()
    return host.endswith(".localhost") or bool(zone and (host == zone or host.endswith("." + zone)))


def _origin(request: Request) -> str:
    return str(request.base_url).rstrip("/").lower()


def site_suffix(request: Request, public: str) -> str:
    if request.url.scheme == "http" and request.url.hostname in {"127.0.0.1", "localhost", "::1"}:
        port = request.url.port
        return ".localhost" + (f":{port}" if port and port != 80 else "")
    zone = _zone()
    if zone and public and _origin(request) == public and not is_site(request.url.hostname or ""):
        return "." + zone
    return ""


@dataclass
class View:
    forward_id: str
    revision: int
    owner: str
    home: str
    deadline: float
    ticket: str = field(default_factory=lambda: secrets.token_urlsafe(24), repr=False)
    cookie: str = field(default="", repr=False)
    website: Website = field(default_factory=Website)

    def authorize(self, request: Request) -> Response | None:
        if self.ticket:
            if request.method != "GET" or request.url.path != "/.open/" + self.ticket:
                return Response(status_code=403)
            self.ticket = ""
            self.cookie = secrets.token_urlsafe(24)
            self.deadline = time.monotonic() + _VIEW_SECONDS
            response = _redirect(self.home)
            response.set_cookie(_COOKIE, self.cookie, httponly=True, secure=request.url.scheme == "https",
                                samesite="lax", path="/", max_age=_VIEW_SECONDS)
            return response
        supplied = request.cookies.get(_COOKIE, "")
        if not supplied.isascii() or not hmac.compare_digest(self.cookie, supplied):
            return Response(status_code=403)
        if request.url.path.startswith("/.open/") or request.headers.get("service-worker"):
            return Response(status_code=403)
        if request.method not in {"GET", "HEAD"} and request.headers.get("origin") != _origin(request):
            return Response(status_code=403)
        return None


def _redirect(location: str) -> Response:
    return RedirectResponse(location, status_code=303, headers={
        "referrer-policy": "no-referrer", "cache-control": "no-store",
        "cross-origin-opener-policy": "same-origin",
    })


class Views:
    def __init__(self):
        self._active: dict[str, View] = {}

    def close(self, owner: str):
        self._active = {k: v for k, v in self._active.items() if v.owner != owner}

    def _expire(self):
        now = time.monotonic()
        self._active = {k: v for k, v in self._active.items() if v.deadline > now}

    def start(self, request: Request, forward: dict, public: str, owner: str, path: str) -> Response:
        suffix = site_suffix(request, public)
        if not suffix:
            return Response("Separate website origin required", status_code=409)
        if (request.headers.get("sec-fetch-site", "none") not in {"none", "same-origin"}
                or path.startswith(("/", "\\")) or not owner):
            return Response(status_code=403)
        self._expire()
        if len(self._active) >= _MAX_VIEWS:
            return Response(status_code=429)
        origin = request.url.scheme + "://view-" + secrets.token_hex(12) + suffix
        home = "/" + quote(path)
        if request.url.query:
            home += "?" + request.url.query
        view = View(forward["id"], forward.get("revision", 0), owner, home,
                    time.monotonic() + _HANDOFF_SECONDS)
        self._active[origin] = view
        return _redirect(origin + "/.open/" + view.ticket)

    def get(self, request: Request) -> View | None:
        self._expire()
        return self._active.get(_origin(request))
