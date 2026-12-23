#!/usr/bin/env python3
import asyncio
import base64
import hashlib
import os
import socket
import struct
import sys

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 8080
SSH_HOST = "127.0.0.1"
SSH_PORT = 2222
PUBLIC_URL_FILE = "/run/relay/public_url"
WWW_DIR = "/srv/www"

SLOTS = {
    "/ps1": (
        "1",
        "-R 0.0.0.0:1080 -R 0.0.0.0:13389:127.0.0.1:3389 -R 0.0.0.0:15985:127.0.0.1:5985 -R 0.0.0.0:12222:127.0.0.1:22",
    ),
    "/ps2": (
        "2",
        "-R 0.0.0.0:2080 -R 0.0.0.0:23389:127.0.0.1:3389 -R 0.0.0.0:25985:127.0.0.1:5985 -R 0.0.0.0:22222:127.0.0.1:22",
    ),
    "/ps3": (
        "3",
        "-R 0.0.0.0:3080 -R 0.0.0.0:33389:127.0.0.1:3389 -R 0.0.0.0:35985:127.0.0.1:5985 -R 0.0.0.0:32222:127.0.0.1:22",
    ),
}


def get_public_url(headers):
    if os.path.isfile(PUBLIC_URL_FILE):
        try:
            with open(PUBLIC_URL_FILE, "r", encoding="utf-8") as f:
                val = f.read().strip().rstrip("/")
                if val.startswith("http"):
                    return val
        except OSError:
            pass
    host = headers.get("host", f"{LISTEN_HOST}:{LISTEN_PORT}").strip()
    proto = headers.get("x-forwarded-proto", "https").strip()
    return f"{proto}://{host}".rstrip("/")


def build_ws_frame(opcode, payload):
    length = len(payload)
    header = bytearray([0x80 | (opcode & 0x0F)])
    if length < 126:
        header.append(length)
    elif length < 65536:
        header.append(126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", length))
    return bytes(header) + payload


async def send_ws_frame(writer, lock, opcode, payload):
    frame = build_ws_frame(opcode, payload)
    async with lock:
        writer.write(frame)
        await writer.drain()


async def read_ws_frame(reader):
    head = await reader.readexactly(2)
    b0, b1 = head[0], head[1]
    opcode = b0 & 0x0F
    masked = (b1 & 0x80) != 0
    length = b1 & 0x7F
    if length == 126:
        length = struct.unpack("!H", await reader.readexactly(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", await reader.readexactly(8))[0]
    if length > 16 * 1024 * 1024:
        raise ValueError("WebSocket frame too large")
    mask_key = await reader.readexactly(4) if masked else None
    payload = await reader.readexactly(length) if length > 0 else b""
    if masked and mask_key:
        payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
    return opcode, payload


def set_nodelay(writer):
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass


async def handle_ws(reader, writer, headers):
    ws_key = headers.get("sec-websocket-key", "").strip()
    if not ws_key:
        writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        await writer.drain()
        return

    accept_raw = hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()
    accept = base64.b64encode(accept_raw).decode("ascii")
    resp = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept}\r\n"
        "\r\n"
    ).encode("ascii")
    writer.write(resp)
    await writer.drain()
    set_nodelay(writer)

    try:
        tcp_reader, tcp_writer = await asyncio.open_connection(SSH_HOST, SSH_PORT)
    except OSError as exc:
        print(f"[ws_bridge] failed to connect sshd: {exc}", flush=True)
        try:
            writer.write(build_ws_frame(0x8, b""))
            await writer.drain()
        except OSError:
            pass
        return
    set_nodelay(tcp_writer)

    ws_lock = asyncio.Lock()

    async def ws_to_tcp():
        try:
            while True:
                opcode, payload = await read_ws_frame(reader)
                if opcode in (0x0, 0x1, 0x2):
                    if payload:
                        tcp_writer.write(payload)
                        await tcp_writer.drain()
                elif opcode == 0x8:
                    try:
                        await send_ws_frame(writer, ws_lock, 0x8, b"")
                    except OSError:
                        pass
                    break
                elif opcode == 0x9:
                    await send_ws_frame(writer, ws_lock, 0xA, payload)
                elif opcode == 0xA:
                    continue
        except (asyncio.IncompleteReadError, ConnectionError, OSError, ValueError):
            pass

    async def tcp_to_ws():
        try:
            while True:
                chunk = await tcp_reader.read(16384)
                if not chunk:
                    try:
                        await send_ws_frame(writer, ws_lock, 0x8, b"")
                    except OSError:
                        pass
                    break
                await send_ws_frame(writer, ws_lock, 0x2, chunk)
        except (ConnectionError, OSError):
            pass

    t1 = asyncio.create_task(ws_to_tcp())
    t2 = asyncio.create_task(tcp_to_ws())
    done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
    for task in pending:
        task.cancel()
    await asyncio.gather(*pending, return_exceptions=True)

    try:
        tcp_writer.close()
        await tcp_writer.wait_closed()
    except OSError:
        pass


async def send_http(writer, status, content_type, body_bytes):
    hdr = (
        f"HTTP/1.1 {status}\r\n"
        f"Content-Type: {content_type}\r\n"
        f"Content-Length: {len(body_bytes)}\r\n"
        "Cache-Control: no-store\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")
    writer.write(hdr + body_bytes)
    await writer.drain()


async def handle_client(reader, writer):
    try:
        raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=15)
        if len(raw) > 16384:
            await send_http(writer, "431 Request Header Fields Too Large", "text/plain", b"Too large")
            return
        lines = raw.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) < 2:
            await send_http(writer, "400 Bad Request", "text/plain", b"Bad request")
            return
        method = parts[0].upper()
        path = parts[1].split("?", 1)[0]
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        if path == "/ws":
            await handle_ws(reader, writer, headers)
            return

        if method != "GET":
            await send_http(writer, "405 Method Not Allowed", "text/plain", b"GET only")
            return

        public_url = get_public_url(headers)
        if path in ("/", "/index.html"):
            with open(os.path.join(WWW_DIR, "index.html"), "r", encoding="utf-8") as f:
                body = f.read().replace("{{PUBLIC_URL}}", public_url).encode("utf-8")
            await send_http(writer, "200 OK", "text/html; charset=utf-8", body)
            return

        if path in SLOTS:
            slot, fwd_args = SLOTS[path]
            ws_url = public_url.replace("https://", "wss://", 1).replace("http://", "ws://", 1) + "/ws"
            with open(os.path.join(WWW_DIR, "ps_template.ps1"), "r", encoding="utf-8") as f:
                body = (
                    f.read()
                    .replace("{{WS_URL}}", ws_url)
                    .replace("{{SLOT}}", slot)
                    .replace("{{FWD_ARGS}}", fwd_args)
                    .encode("utf-8")
                )
            await send_http(writer, "200 OK", "text/plain; charset=utf-8", body)
            return

        await send_http(writer, "404 Not Found", "text/plain; charset=utf-8", b"Not found\n")
    except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError, OSError):
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except OSError:
            pass


async def main():
    server = await asyncio.start_server(handle_client, LISTEN_HOST, LISTEN_PORT, limit=65536)
    print(f"[ws_bridge] listening on http://{LISTEN_HOST}:{LISTEN_PORT} -> {SSH_HOST}:{SSH_PORT}", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
