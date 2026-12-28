"""Narrow HTTP boundary for one operator's view of one web service."""
import ssl

import httpx
from fastapi import Request
from fastapi.responses import Response


_REQUEST = frozenset({
    "accept", "accept-language", "content-type", "if-modified-since", "if-none-match", "range",
})
_RESPONSE = frozenset({
    "content-type", "content-language", "content-disposition", "accept-ranges", "content-range",
    "etag", "last-modified", "retry-after", "content-security-policy", "x-content-type-options",
})
_TLS = ssl.create_default_context()


class Website:
    def __init__(self):
        # Never populate this jar from browser cookies or expose its values to the dashboard.
        self._cookies = httpx.Cookies()

    async def fetch(self, forward: dict, password: str, request: Request,
                    raw_path: bytes, *, prefix: str = "") -> Response:
        scheme, host = forward["proto"], forward["target_host"]
        if scheme not in {"http", "https"} or not raw_path.startswith(b"/"):
            raise ValueError("Invalid web destination")
        target = httpx.URL(scheme=scheme, host=host, port=forward["target_port"], raw_path=raw_path)
        local = target.copy_with(host="127.0.0.1", port=forward["local_port"])
        headers = {key: value for key, value in request.headers.items() if key.lower() in _REQUEST}
        headers["host"] = target.netloc.decode("ascii")
        scoped = httpx.Request(request.method, target)
        self._cookies.set_cookie_header(scoped)
        if "cookie" in scoped.headers:
            headers["cookie"] = scoped.headers["cookie"]

        # Credentials belong only to the configured HTTPS host, never to a redirect.
        user = forward.get("username", "").strip()
        auth = httpx.BasicAuth(user, password) if scheme == "https" and user and password else None
        async with httpx.AsyncClient(verify=_TLS, trust_env=False,
                                     follow_redirects=False, timeout=20) as client:
            response = await client.request(request.method, local, headers=headers, auth=auth,
                                            content=await request.body(),
                                            extensions={"sni_hostname": host})

        if "set-cookie" in response.headers:
            self._cookies.extract_cookies(httpx.Response(response.status_code, request=scoped,
                                                        headers=response.headers))
            if len(self._cookies) > 64:
                self._cookies.clear()

        return _browser_response(response, target, prefix)


def _browser_response(response: httpx.Response, target: httpx.URL, prefix: str) -> Response:
    # The body returned by HTTPX is already decoded.
    outgoing = {k: v for k, v in response.headers.items() if k.lower() in _RESPONSE}
    outgoing.update({"cache-control": "no-store", "referrer-policy": "no-referrer",
                     "x-content-type-options": "nosniff", "cross-origin-opener-policy": "same-origin"})
    if response.is_redirect:
        dest = target.join(response.headers["location"])
        if ((dest.scheme, dest.netloc) != (target.scheme, target.netloc)
                or dest.raw_path.startswith(b"//") or b"\\" in dest.raw_path):
            return Response(status_code=502, headers={"cache-control": "no-store"})
        outgoing["location"] = prefix + dest.raw_path.decode("ascii")
    return Response(content=response.content, status_code=response.status_code, headers=outgoing)
