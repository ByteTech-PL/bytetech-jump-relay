import asyncio
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import signal
import subprocess
import tempfile
import time
import hmac
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlparse

import host_trust
import profiles
import websites
from operator_limits import OperatorLimits
from request_limits import RequestLimits
from cryptography.exceptions import InvalidTag
import paramiko
import winrm
import winrm_trust
from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, FileResponse, Response
from fastapi.exceptions import RequestValidationError
from fastapi.staticfiles import StaticFiles
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from pydantic import BaseModel, Field, ValidationError

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("bt-jump-relay")
# HTTP request logs can include private paths and query parameters.
logging.getLogger("httpx").setLevel(logging.WARNING)


def _event(operation: str, outcome: str, level: int = logging.INFO) -> str:
    """Only call with fixed event names. No request values or exception text."""
    reference = secrets.token_hex(6)
    logger.log(level, "operation=%s outcome=%s ref=%s", operation, outcome, reference)
    return reference


def _operator_password(path: Path) -> str:
    configured = os.environ.get("RELAY_UI_PASSWORD")
    if configured:
        if path.exists():
            path.unlink(missing_ok=True)
        return configured

    # mkstemp creates a private file before any secret is written. Rotate on restart.
    generated = secrets.token_urlsafe(24)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".ui-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(generated)
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)
    _event("dashboard_setup", "temporary_password_ready")
    return generated


BASE_DIR = Path("/app")
STATIC_DIR = BASE_DIR / "static"
DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
STATE_FILE = DATA_DIR / "state.json"
SECRET_FILE = DATA_DIR / ".session_secret"
AUTH_KEYS_FILE = Path("/home/relay/.ssh/authorized_keys")
SSHD_PID_FILE = Path("/run/sshd/sshd.pid")

SLOT_PORT_START = 14000
SLOT_COUNT = 8  # 14000..14031 (8 * 4)
FWD_PORT_START = 14032
FWD_PORT_END = 14049  # inclusive (18 ports)

SESSION_COOKIE = "bt_relay_session"
SESSION_MAX_AGE = 7 * 24 * 3600

ENABLE_CLOUDFLARED = os.environ.get("ENABLE_CLOUDFLARED", "true").strip().lower() in (
    "1",
    "true",
    "yes",
    "on",
)
RAW_UI_PASSWORD = _operator_password(Path("/run/relay/ui-password"))
OPERATOR_LIMITS = OperatorLimits()


def _verify_operator(request: Request, supplied: str) -> bool:
    # Uvicorn resolves the client address using only the configured proxy peers.
    source = request.client.host if request.client else "unknown"
    return OPERATOR_LIMITS.verify(
        source, lambda: hmac.compare_digest(supplied.encode(), RAW_UI_PASSWORD.encode())
    )

DATA_DIR.mkdir(parents=True, exist_ok=True)


def _load_or_create_secret() -> str:
    env_secret = os.environ.get("SESSION_SECRET", "").strip()
    if env_secret:
        return env_secret
    if SECRET_FILE.exists():
        val = SECRET_FILE.read_text(encoding="utf-8").strip()
        if val:
            return val
    val = secrets.token_hex(32)
    SECRET_FILE.write_text(val, encoding="utf-8")
    try:
        os.chmod(SECRET_FILE, 0o600)
    except OSError:
        pass
    return val


SERIALIZER = URLSafeTimedSerializer(_load_or_create_secret(), salt="bt-jump-relay-auth")
TRYCF_RE = re.compile(
    r"https://[a-z0-9-]+(?:\.[a-z0-9-]+)*\.trycloudflare\.com", re.IGNORECASE
)
SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9.\-_:]+$")
VALID_PROTOS = {"tcp", "ssh", "rdp", "winrm", "http", "https"}


@dataclass
class SlotRuntime:
    websockets: List[WebSocket] = field(default_factory=list)
    bytes_in: int = 0
    bytes_out: int = 0
    connected_since: Optional[float] = None
    last_seen: Optional[float] = None
    client_ip: Optional[str] = None


@dataclass
class ForwardRuntime:
    server: Optional[asyncio.AbstractServer] = None
    generation: int = 0
    handlers: set[asyncio.Task] = field(default_factory=set, repr=False)
    writers: set[asyncio.StreamWriter] = field(default_factory=set, repr=False)
    active_conns: int = 0
    bytes_in: int = 0
    bytes_out: int = 0
    last_error: Optional[str] = None
    password: str = ""  # RAM only, except for explicit encrypted profile exports
    probe_ok: Optional[bool] = None
    probe_ms: Optional[int] = None
    probe_banner: Optional[str] = None
    probe_checked_at: Optional[float] = None
    last_failure: Optional[str] = None
    last_failure_at: Optional[float] = None
    last_source: Optional[str] = None

    def record(self, source: str, *, ms: Optional[int] = None, error: str = "") -> None:
        """One coherent last observation for both manual tests and real connections."""
        self.probe_checked_at = time.time()
        self.last_source = source
        self.probe_ok = ms is not None
        self.probe_ms = ms
        self.last_error = None if self.probe_ok else (error or "Connection failed")[:180]
        self.probe_banner = None
        if self.last_error:
            self.last_failure = self.last_error
            self.last_failure_at = self.probe_checked_at

    def reset_observation(self) -> None:
        self.probe_ok = self.probe_ms = self.probe_checked_at = None
        self.last_error = self.last_failure = self.last_failure_at = None
        self.last_source = self.probe_banner = None


class RelayState:
    def __init__(self) -> None:
        self.slots: Dict[str, Dict[str, Any]] = {}
        self.forwards: Dict[str, Dict[str, Any]] = {}
        self.slot_rt: Dict[str, SlotRuntime] = {}
        self.fwd_rt: Dict[str, ForwardRuntime] = {}
        self.cloudflared_url: Optional[str] = None
        self.cloudflared_status: str = "disabled" if not ENABLE_CLOUDFLARED else "starting"
        self.cloudflared_error: Optional[str] = None
        self.cloudflared_proc: Optional[asyncio.subprocess.Process] = None
        self.cloudflared_task: Optional[asyncio.Task] = None
        self.started_at: float = time.time()
        self.lock = asyncio.Lock()
        self.retiring: set[int] = set()

    def load(self) -> None:
        if not STATE_FILE.exists():
            return
        try:
            data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            self.slots = data.get("slots", {})
            self.forwards = data.get("forwards", {})
            for sid in self.slots:
                self.slot_rt.setdefault(sid, SlotRuntime())
            for fid in self.forwards:
                self.fwd_rt.setdefault(fid, ForwardRuntime())
        except Exception:
            _event("load_state", "failed", logging.ERROR)

    def save(self) -> None:
        payload = {
            "slots": self.slots,
            "forwards": self.forwards,
        }
        tmp = STATE_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        tmp.replace(STATE_FILE)


STATE = RelayState()


def _sync_authorized_keys() -> None:
    lines: List[str] = []
    for slot in STATE.slots.values():
        if slot.get("status") == "revoked":
            continue
        pub = (slot.get("public_key") or "").strip()
        if not pub:
            continue
        parts = pub.split()
        if len(parts) < 2:
            continue
        key_body = f"{parts[0]} {parts[1]}"
        ports = slot["ports"]
        opts = ",".join(
            [
                "no-pty",
                "no-agent-forwarding",
                "no-X11-forwarding",
                "no-user-rc",
                f'permitlisten="0.0.0.0:{ports["socks"]}"',
                f'permitlisten="0.0.0.0:{ports["rdp"]}"',
                f'permitlisten="0.0.0.0:{ports["winrm"]}"',
                f'permitlisten="0.0.0.0:{ports["ssh"]}"',
            ]
        )
        sid = slot["id"]
        lines.append(f"{opts} {key_body} bt-relay-slot={sid}")

    content = ("\n".join(lines) + "\n") if lines else ""
    AUTH_KEYS_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = AUTH_KEYS_FILE.with_suffix(".tmp")
    tmp.write_text(content, encoding="utf-8")
    os.chmod(tmp, 0o600)
    shutil.chown(tmp, user="relay", group="relay")
    tmp.replace(AUTH_KEYS_FILE)


def _generate_ed25519(slot_id: str) -> Tuple[str, str]:
    with tempfile.TemporaryDirectory(prefix="bt-relay-key-") as td:
        key_path = Path(td) / "id_ed25519"
        cmd = [
            "ssh-keygen",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            f"bt-relay-slot-{slot_id}",
            "-f",
            str(key_path),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise RuntimeError(f"ssh-keygen failed: {res.stderr.strip()}")
        priv = key_path.read_text(encoding="utf-8").replace("\r\n", "\n")
        pub = key_path.with_suffix(".pub").read_text(encoding="utf-8").strip()
        return priv, pub


def _get_listening_ports() -> Dict[int, List[int]]:
    """Return mapping of listening TCP port -> list of PIDs holding it."""
    result: Dict[int, List[int]] = {}
    try:
        out = subprocess.check_output(
            ["ss", "-tlnpH"], stderr=subprocess.DEVNULL, text=True, timeout=3
        )
    except Exception:
        return result

    for line in out.splitlines():
        cols = line.split()
        if len(cols) < 4:
            continue
        local_addr = cols[3]
        if ":" not in local_addr:
            continue
        port_str = local_addr.rsplit(":", 1)[-1]
        if not port_str.isdigit():
            continue
        port = int(port_str)
        pids = [int(m) for m in re.findall(r"pid=(\d+)", line)]
        existing = result.setdefault(port, [])
        for pid in pids:
            if pid not in existing:
                existing.append(pid)
    return result


def _read_sshd_master_pid() -> Optional[int]:
    if not SSHD_PID_FILE.exists():
        return None
    try:
        return int(SSHD_PID_FILE.read_text(encoding="utf-8").strip())
    except Exception:
        return None


def _kill_sshd_for_ports(ports: List[int]) -> List[int]:
    master_pid = _read_sshd_master_pid()
    my_pid = os.getpid()
    port_map = _get_listening_ports()
    targets: set[int] = set()
    for p in ports:
        for pid in port_map.get(p, []):
            if pid in (1, my_pid) or (master_pid and pid == master_pid):
                continue
            targets.add(pid)

    killed: List[int] = []
    for pid in targets:
        try:
            cmdline = Path(f"/proc/{pid}/cmdline").read_text(encoding="utf-8", errors="ignore")
            if "sshd" not in cmdline:
                continue
            os.kill(pid, signal.SIGTERM)
            killed.append(pid)
        except ProcessLookupError:
            continue
        except Exception:
            _event("stop_listener", "failed", logging.WARNING)

    if killed:
        time.sleep(0.15)
        for pid in killed:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except Exception:
                pass
    return killed


def _allocate_slot_index() -> int:
    used = {
        int(s["slot_index"])
        for s in STATE.slots.values()
        if s.get("status") != "revoked"
    }
    for idx in range(SLOT_COUNT):
        if idx not in used and idx not in STATE.retiring:
            return idx
    raise HTTPException(
        status_code=409,
        detail=f"Brak wolnych slotow (limit: {SLOT_COUNT}). Usun lub zakoncz nieuzywany slot.",
    )


def _allocate_forward_port() -> int:
    used = {int(f["local_port"]) for f in STATE.forwards.values()}
    for port in range(FWD_PORT_START, FWD_PORT_END + 1):
        if port not in used:
            return port
    raise HTTPException(
        status_code=409,
        detail=f"Brak wolnych portow forwardera ({FWD_PORT_START}-{FWD_PORT_END}).",
    )


def _is_authenticated(request: Request) -> bool:
    cookie = request.cookies.get(SESSION_COOKIE)
    if not cookie:
        return False
    try:
        data = SERIALIZER.loads(cookie, max_age=SESSION_MAX_AGE)
        return data.get("auth") is True
    except (BadSignature, SignatureExpired):
        return False


def _operator_origin(connection: Request | WebSocket) -> bool:
    # Validate the browser's complete origin against the actual URL as seen
    # after trusted proxy handling. Do not derive trust from forwarded host names.
    scheme = {"ws": "http", "wss": "https"}.get(connection.url.scheme, connection.url.scheme)
    expected = f"{scheme}://{connection.url.netloc}".lower()
    if connection.headers.getlist("origin") != [expected]:
        return False
    if connection.headers.get("sec-fetch-site", "same-origin") != "same-origin":
        return False
    if connection.url.hostname in {"localhost", "127.0.0.1", "::1"}:
        return True
    return expected == _client_origin() and not websites.is_site(connection.url.hostname or "")


def _is_ws_authenticated(ws: WebSocket) -> bool:
    if not _operator_origin(ws):
        return False
    cookie = ws.cookies.get(SESSION_COOKIE)
    if not cookie:
        return False
    try:
        data = SERIALIZER.loads(cookie, max_age=SESSION_MAX_AGE)
        return data.get("auth") is True
    except (BadSignature, SignatureExpired):
        return False


def _require_auth(request: Request) -> None:
    if not _is_authenticated(request):
        raise HTTPException(status_code=401, detail="Wymagane logowanie.")


def _client_origin() -> str:
    """Only operator configuration or the supervised tunnel can name a download host."""
    value = (os.environ.get("RELAY_PUBLIC_URL") or STATE.cloudflared_url or "").rstrip("/")
    if not re.fullmatch(r"https://[A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]{1,5})?", value):
        return ""
    try:
        if urlparse(value).port == 0:
            return ""
    except ValueError:
        return ""
    return value.lower().removesuffix(":443")


def _download_slot(grant: str, request: Request) -> dict:
    origin = _client_origin()
    if not origin or request.url.scheme != "https" or str(request.base_url).rstrip("/").lower() != origin:
        raise HTTPException(403, "verified_https_required")
    try:
        slot_id = SERIALIZER.loads(grant, salt="bt-slot-download", max_age=300)
    except BadSignature:
        raise HTTPException(401, "download_expired") from None
    slot = STATE.slots.get(slot_id)
    if not slot or slot.get("status") == "revoked":
        raise HTTPException(401, "slot_inactive")
    return slot


def _relay_host_key() -> str:
    # The container entrypoint creates the server host keys before starting the API.
    parts = Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text(encoding="ascii").split()
    if len(parts) < 2 or parts[0] != "ssh-ed25519" or not re.fullmatch(r"[a-zA-Z0-9+/=]+", parts[1]):
        raise HTTPException(503, "relay_identity_unavailable")
    return "bt-jump-relay " + " ".join(parts[:2])


def _public_base_url(request: Request) -> str:
    return _client_origin() or str(request.base_url).rstrip("/")


def _client_ip_from_ws(ws: WebSocket) -> str:
    cf_ip = ws.headers.get("cf-connecting-ip")
    if cf_ip:
        return cf_ip.strip()
    xff = ws.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    if ws.client:
        return ws.client.host
    return "unknown"


def _output_username(forward: dict) -> str:
    user = forward.get("username", "")
    if not profiles.valid_account(user):
        raise HTTPException(409, "invalid_account")
    return user


def _build_client_cmd(proto: str, port: int, label: str, username: str = "") -> str:
    if not profiles.valid_account(username):
        return ""
    if proto == "ssh":
        user = _ps_quote(username or "user")
        return f"ssh -p {port} -l {user} 127.0.0.1"
    if proto == "rdp":
        return f"mstsc /v:127.0.0.1:{port}"
    if proto == "winrm":
        if username:
            return f"Enter-PSSession -ComputerName 127.0.0.1 -Port {port} -UseSSL -Credential {_ps_quote(username)}"
        return f"Enter-PSSession -ComputerName 127.0.0.1 -Port {port} -UseSSL -Credential (Get-Credential)"
    if proto == "https":
        return f"https://127.0.0.1:{port}"
    if proto == "http":
        return f"http://127.0.0.1:{port}"
    return f"127.0.0.1:{port}"


async def _probe_forward(fid: str) -> Dict[str, Any]:
    fwd = STATE.forwards.get(fid)
    if not fwd:
        return {"probe_ok": False, "probe_ms": None, "probe_banner": None, "last_error": "Nie znaleziono forwardu"}
    rt = STATE.fwd_rt.setdefault(fid, ForwardRuntime())
    slot = STATE.slots.get(fwd.get("slot_id", ""))
    if not slot or slot.get("status") == "revoked":
        rt.record("test", error="Slot nieaktywny")
        return {
            "probe_ok": False,
            "probe_ms": None,
            "probe_banner": None,
            "last_error": rt.last_error,
        }

    socks_port = int(slot["ports"]["socks"])
    target_host = fwd["target_host"]
    target_port = int(fwd["target_port"])
    revision = fwd.get("revision", 0)
    t0 = time.monotonic()
    writer: Optional[asyncio.StreamWriter] = None
    try:
        reader, writer = await asyncio.wait_for(
            _socks5_connect(socks_port, target_host, target_port), timeout=4.5
        )
        if revision != fwd.get("revision", 0):
            raise HTTPException(409, "edit_stale")
        rt.record("test", ms=max(1, int((time.monotonic() - t0) * 1000)))
        observed = rt.probe_checked_at
        banner: Optional[str] = None
        if fwd.get("proto") == "ssh":
            try:
                raw = await asyncio.wait_for(reader.read(128), timeout=1.5)
                if raw:
                    line = raw.decode("utf-8", errors="ignore").splitlines()[0].strip()
                    banner = line[:96] if line else None
            except Exception:
                banner = None
        if observed == rt.probe_checked_at:
            rt.probe_banner = banner
    except HTTPException:
        raise
    except Exception as exc:
        if revision != fwd.get("revision", 0):
            raise HTTPException(409, "edit_stale") from None
        if isinstance(exc, TimeoutError):
            error = "Timeout — brak odpowiedzi"
        elif isinstance(exc, ConnectionRefusedError):
            error = "Connection refused"
        else:
            error = "Connection failed [" + _event("probe", "failed", logging.WARNING) + "]"
        rt.record("test", error=error)
    finally:
        if writer is not None:
            writer.close()
            await _finish_writer(writer)
    return {
        "probe_ok": rt.probe_ok,
        "probe_ms": rt.probe_ms,
        "probe_banner": rt.probe_banner,
        "last_error": rt.last_error,
    }


def _build_ps_command(base_url: str, token: str) -> str:
    return f'& {{ $client = curl.exe -q -fsS --proto "=https" --tlsv1.2 "{base_url}/s/{token}"; if ($LASTEXITCODE -eq 0) {{ $client -join "`n" | iex }} else {{ throw "Download failed. Check TLS and request a new link." }} }}'


def _build_sh_command(base_url: str, token: str) -> str:
    return f'(client=$(curl -q -fsS --proto "=https" --tlsv1.2 "{base_url}/sh/{token}") && printf "%s" "$client" | bash)'


def _serialize_slot(slot: Dict[str, Any], listening_map: Dict[int, List[int]]) -> Dict[str, Any]:
    sid = slot["id"]
    rt = STATE.slot_rt.setdefault(sid, SlotRuntime())
    ports = slot["ports"]
    listening = {
        name: (port in listening_map) for name, port in ports.items()
    }
    ws_count = len(rt.websockets)
    any_port_up = any(listening.values())
    if slot.get("status") == "revoked":
        status = "revoked"
    elif ws_count > 0 or any_port_up:
        status = "online"
    else:
        status = "waiting"

    now = time.time()
    uptime_sec = None
    if status == "online" and rt.connected_since:
        uptime_sec = max(0, int(now - rt.connected_since))

    origin = _client_origin()
    if origin and status != "revoked":
        # A dashboard-issued, short-lived download grant is distinct from a running slot.
        grant = SERIALIZER.dumps(sid, salt="bt-slot-download")
        script_url = f"{origin}/s/{grant}"
        ps_cmd = _build_ps_command(origin, grant)
        sh_script_url = f"{origin}/sh/{grant}"
        sh_cmd = _build_sh_command(origin, grant)
    else:
        script_url = ps_cmd = sh_script_url = sh_cmd = ""

    return {
        "id": sid,
        "slot_index": slot["slot_index"],
        "label": slot.get("label") or f"Slot {slot['slot_index'] + 1}",
        "status": status,
        "ports": ports,
        "listening": listening,
        "ws_count": ws_count,
        "bytes_in": rt.bytes_in,
        "bytes_out": rt.bytes_out,
        "client_ip": rt.client_ip,
        "connected_since": rt.connected_since,
        "last_seen": rt.last_seen,
        "uptime_sec": uptime_sec,
        "created_at": slot.get("created_at"),
        "revoked_at": slot.get("revoked_at"),
        "script_url": script_url,
        "ps_command": ps_cmd,
        "sh_script_url": sh_script_url,
        "sh_command": sh_cmd,
    }


async def _socks5_connect(
    socks_port: int, target_host: str, target_port: int
) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection("127.0.0.1", socks_port), timeout=8
    )
    try:
        # Greeting: VER=5, NMETHODS=1, NO_AUTH=0
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        choice = await asyncio.wait_for(reader.readexactly(2), timeout=8)
        if choice != b"\x05\x00":
            raise RuntimeError(f"SOCKS5 auth rejected: {choice!r}")

        try:
            ip_obj = ipaddress.ip_address(target_host)
            if ip_obj.version == 4:
                addr_bytes = b"\x01" + ip_obj.packed
            else:
                addr_bytes = b"\x04" + ip_obj.packed
        except ValueError:
            host_b = target_host.encode("idna")
            if len(host_b) > 255:
                raise RuntimeError("Target hostname too long for SOCKS5")
            addr_bytes = b"\x03" + bytes([len(host_b)]) + host_b

        req = b"\x05\x01\x00" + addr_bytes + target_port.to_bytes(2, "big")
        writer.write(req)
        await writer.drain()

        hdr = await asyncio.wait_for(reader.readexactly(4), timeout=12)
        if hdr[0] != 0x05 or hdr[1] != 0x00:
            raise RuntimeError(f"SOCKS5 CONNECT failed (rep=0x{hdr[1]:02x})")
        atyp = hdr[3]
        if atyp == 0x01:
            await reader.readexactly(6)  # 4 IPv4 + 2 port
        elif atyp == 0x04:
            await reader.readexactly(18)  # 16 IPv6 + 2 port
        elif atyp == 0x03:
            ln = (await reader.readexactly(1))[0]
            await reader.readexactly(ln + 2)
        else:
            raise RuntimeError(f"SOCKS5 invalid ATYP=0x{atyp:02x}")
        return reader, writer
    except (Exception, asyncio.CancelledError):
        writer.close()
        await _finish_writer(writer)
        raise


_CLOSE_SECONDS = 1.0


def _consume_close(task: asyncio.Task) -> None:
    if not task.cancelled() and task.exception() is not None:
        _event("connection_cleanup", "failed", logging.WARNING)


class _Shutdown:
    """Detach resources synchronously, then drain them after releasing STATE.lock."""

    def __init__(self):
        self.tasks = set()
        self.writers = set()
        self.jobs = []

    async def __aenter__(self):
        return self

    def stop(self, rt: Optional[ForwardRuntime]) -> None:
        if rt is None or rt.server is None:
            return
        server, rt.server = rt.server, None
        rt.generation += 1
        server.close()
        self.tasks.add(asyncio.create_task(server.wait_closed()))
        self.writers.update(rt.writers)
        for writer in tuple(rt.writers):
            writer.close()
        for task in tuple(rt.handlers):
            task.cancel()
            self.tasks.add(task)

    def close_websockets(self, sockets):
        for ws in sockets:
            self.tasks.add(asyncio.create_task(ws.close(code=4001, reason="revoked")))

    def reserve_cleanup(self, slot, result):
        index = slot["slot_index"]
        STATE.retiring.add(index)
        self.jobs.append((STATE, index, list(slot["ports"].values()), result))

    def _start_jobs(self):
        # The state lock has been released. A slow OS task keeps the index
        # reserved until it actually finishes, even after the response deadline.
        workers = {}
        for state, index, ports, result in self.jobs:
            running = asyncio.get_running_loop().run_in_executor(None, _kill_sshd_for_ports, ports)
            running.add_done_callback(lambda _, s=state, i=index: s.retiring.discard(i))
            workers[running] = result
            self.tasks.add(running)
        return workers

    async def __aexit__(self, *_):
        workers = self._start_jobs()
        if not self.tasks:
            return
        for task in self.tasks:
            task.add_done_callback(_consume_close)
        pending = self.tasks
        try:
            done, pending = await asyncio.wait(self.tasks, timeout=_CLOSE_SECONDS)
            for task in done.intersection(workers):
                if not task.cancelled() and task.exception() is None:
                    workers[task].update(killed_pids=task.result(), cleanup_pending=False)
        finally:
            if pending:
                for task in pending.difference(workers):
                    task.cancel()
                for writer in self.writers:
                    writer.transport.abort()
                _event("connection_cleanup", "timeout", logging.WARNING)


async def _finish_writer(writer: asyncio.StreamWriter) -> None:
    try:
        async with asyncio.timeout(_CLOSE_SECONDS):
            await writer.wait_closed()
    except Exception:
        writer.transport.abort()


async def _start_forward_server(fwd: Dict[str, Any], runtime: Optional[ForwardRuntime] = None) -> None:
    fid = fwd["id"]
    local_port = int(fwd["local_port"])
    rt = runtime if runtime is not None else STATE.fwd_rt.setdefault(fid, ForwardRuntime())
    if rt.server is not None:
        async with _Shutdown() as closing:
            closing.stop(rt)
    generation = rt.generation

    async def handle_client(
        c_reader: asyncio.StreamReader, c_writer: asyncio.StreamWriter
    ) -> None:
        # Resolve the current route at accept time, without rebinding the local port.
        slot = STATE.slots.get(fwd["slot_id"])
        target_host = fwd["target_host"]
        target_port = fwd["target_port"]
        if generation != rt.generation or not slot or slot.get("status") == "revoked":
            c_writer.close()
            return
        handler = asyncio.current_task()
        rt.handlers.add(handler)
        rt.writers.add(c_writer)
        socks_port = int(slot["ports"]["socks"])
        rt.active_conns += 1
        u_writer: Optional[asyncio.StreamWriter] = None
        try:
            started = time.monotonic()
            u_reader, u_writer = await _socks5_connect(socks_port, target_host, target_port)
            rt.writers.add(u_writer)
            rt.record("connection", ms=max(1, int((time.monotonic() - started) * 1000)))

            async def pump(
                src: asyncio.StreamReader, dst: asyncio.StreamWriter, is_in: bool
            ) -> None:
                while True:
                    chunk = await src.read(65536)
                    if not chunk:
                        break
                    dst.write(chunk)
                    await dst.drain()
                    if is_in:
                        rt.bytes_in += len(chunk)
                    else:
                        rt.bytes_out += len(chunk)
                try:
                    dst.write_eof()
                except Exception:
                    pass

            t1 = asyncio.create_task(pump(c_reader, u_writer, True))
            t2 = asyncio.create_task(pump(u_reader, c_writer, False))
            await asyncio.gather(t1, t2, return_exceptions=True)
        except Exception:
            ref = _event("forward", "failed", logging.WARNING)
            rt.record("connection", error=f"Connection failed [{ref}]")
        finally:
            rt.active_conns = max(0, rt.active_conns - 1)
            writers = [w for w in (c_writer, u_writer) if w is not None]
            try:
                for writer in writers:
                    writer.close()
                await asyncio.gather(*(_finish_writer(w) for w in writers))
            finally:
                rt.handlers.discard(handler)
                rt.writers.difference_update(writers)

    server = await asyncio.start_server(handle_client, "0.0.0.0", local_port)
    rt.server = server
    _event("forward", "started")


def _revoke_locked(slot_id: str, closing: _Shutdown) -> Dict[str, Any]:
    slot = STATE.slots.get(slot_id)
    if not slot:
        raise HTTPException(status_code=404, detail="Nie znaleziono slotu.")

    active = slot["status"] != "revoked"
    if active:
        previous = slot.copy()
        slot.update(status="revoked", revoked_at=time.time())
        try:
            STATE.save()
        except OSError:
            slot.clear()
            slot.update(previous)
            raise

    rt = STATE.slot_rt.setdefault(slot_id, SlotRuntime())
    ws_list = list(rt.websockets)
    rt.websockets.clear()
    closing.close_websockets(ws_list)
    stopped_fwds = [fid for fid, fwd in STATE.forwards.items() if fwd.get("slot_id") == slot_id]
    for fid in stopped_fwds:
        closing.stop(STATE.fwd_rt.get(fid))

    result = {
        "slot_id": slot_id, "status": "revoked", "closed_ws": len(ws_list),
        "killed_pids": [], "stopped_forwards": stopped_fwds, "cleanup_pending": active,
    }
    if active:
        closing.reserve_cleanup(slot, result)
    _sync_authorized_keys()
    return result


async def _run_cloudflared_loop() -> None:
    backoff = 2
    while True:
        STATE.cloudflared_status = "starting"
        STATE.cloudflared_url = None
        STATE.cloudflared_error = None
        proc: Optional[asyncio.subprocess.Process] = None
        try:
            proc = await asyncio.create_subprocess_exec(
                "/usr/local/bin/cloudflared",
                "tunnel",
                "--no-autoupdate",
                "--url",
                "http://127.0.0.1:8080",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            STATE.cloudflared_proc = proc

            async def watch_stream(stream: Optional[asyncio.StreamReader]) -> None:
                if stream is None:
                    return
                while True:
                    line = await stream.readline()
                    if not line:
                        break
                    text = line.decode("utf-8", errors="ignore").strip()
                    match = TRYCF_RE.search(text)
                    if match:
                        url = match.group(0).rstrip("/")
                        if url.lower() == "https://api.trycloudflare.com":
                            continue
                        if STATE.cloudflared_url != url:
                            STATE.cloudflared_url = url
                            STATE.cloudflared_status = "online"
                            STATE.cloudflared_error = None
                            _event("tunnel", "online")
                    elif "ERR" in text or "error" in text.lower():
                        if STATE.cloudflared_status != "online" and not STATE.cloudflared_error:
                            STATE.cloudflared_error = _event("tunnel", "retrying", logging.WARNING)

            await asyncio.gather(
                watch_stream(proc.stdout),
                watch_stream(proc.stderr),
            )
            await proc.wait()
            STATE.cloudflared_proc = None
            STATE.cloudflared_status = "reconnecting"
            STATE.cloudflared_url = None
            STATE.cloudflared_error = _event("tunnel", "exited", logging.WARNING)
        except asyncio.CancelledError:
            if proc is not None and proc.returncode is None:
                proc.terminate()
                try:
                    await asyncio.wait_for(proc.wait(), timeout=4)
                except asyncio.TimeoutError:
                    proc.kill()
            STATE.cloudflared_proc = None
            STATE.cloudflared_status = "stopped"
            raise
        except Exception:
            STATE.cloudflared_status = "error"
            STATE.cloudflared_error = _event("tunnel", "failed", logging.ERROR)

        await asyncio.sleep(backoff)
        backoff = min(backoff * 2, 30)


@asynccontextmanager
async def lifespan(_: FastAPI):
    STATE.load()
    _sync_authorized_keys()
    # Restart persisted forwards for non-revoked slots
    for fid, fwd in list(STATE.forwards.items()):
        slot = STATE.slots.get(fwd.get("slot_id", ""))
        if slot and slot.get("status") != "revoked":
            try:
                await _start_forward_server(fwd)
            except Exception:
                _event("restore_forward", "failed", logging.ERROR)

    if ENABLE_CLOUDFLARED:
        STATE.cloudflared_task = asyncio.create_task(_run_cloudflared_loop())
    logger.info("ByteTech Jump Relay ready on :8080 (slots 14000-14031, forwards 14032-14049)")
    try:
        yield
    finally:
        if STATE.cloudflared_task:
            STATE.cloudflared_task.cancel()
            try:
                await STATE.cloudflared_task
            except asyncio.CancelledError:
                pass
        async with _Shutdown() as closing:
            for runtime in STATE.fwd_rt.values():
                closing.stop(runtime)


app = FastAPI(title="ByteTech Jump Relay", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


def _error_detail(operation: str) -> dict:
    return {"code": "operation_failed", "reference": _event(operation, "failed", logging.ERROR)}


WEB_VIEWS = websites.Views()


@app.middleware("http")
async def operator_errors(request: Request, call_next):
    try:
        if websites.is_site(request.url.hostname or ""):
            return await _serve_website(request)
        if request.method not in {"GET", "HEAD", "OPTIONS"} and not _operator_origin(request):
            return JSONResponse({"detail": "invalid_origin"}, status_code=403)
        return await call_next(request)
    except Exception:
        return JSONResponse({"detail": _error_detail("request")}, status_code=500)


# Read bounded bodies before FastAPI builds form models.
app.add_middleware(RequestLimits)


def _validation_code(exc: RequestValidationError | ValidationError, fallback: str) -> str:
    errors = exc.errors(include_input=False) if isinstance(exc, ValidationError) else exc.errors()
    if any(item.get("loc") and item["loc"][-1] == "username" for item in errors):
        return "invalid_account"
    return fallback


@app.exception_handler(RequestValidationError)
async def validation_error(_request: Request, _exc: RequestValidationError):
    # Keep the status and form guidance without returning submitted values.
    return JSONResponse({"detail": _validation_code(_exc, "invalid_request")}, status_code=422)


def _terminal_error(operation: str, english: bool) -> str:
    reference = _event(operation, "failed", logging.WARNING)
    label = "Operation failed. Reference" if english else "Błąd operacji. Numer zgłoszenia"
    return json.dumps({"type": "out", "data": f"\r\n{label} {reference}\r\n"})


class LoginBody(BaseModel):
    password: str


class CreateSlotBody(BaseModel):
    label: str = Field(default="", max_length=64)


class CreateForwardBody(BaseModel):
    slot_id: str
    label: str = Field(default="", max_length=64)
    target_host: str = Field(min_length=1, max_length=255)
    target_port: int = Field(ge=1, le=65535)
    proto: str = Field(default="tcp")
    username: profiles.AccountName = ""
    password: str = Field(default="", max_length=256)


@app.get("/", response_class=HTMLResponse)
async def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/favicon.ico")
async def favicon() -> FileResponse:
    return FileResponse(STATIC_DIR / "brand" / "favicon.ico")


@app.get("/api/health")
async def api_health() -> Dict[str, Any]:
    return {
        "ok": True,
        "service": "bt-jump-relay",
        "uptime_sec": int(time.time() - STATE.started_at),
        "cloudflared_enabled": ENABLE_CLOUDFLARED,
        "cloudflared_status": STATE.cloudflared_status,
        "cloudflared_url": STATE.cloudflared_url,
    }


@app.post("/api/login")
async def api_login(body: LoginBody, request: Request) -> JSONResponse:
    if not _verify_operator(request, body.password):
        raise HTTPException(status_code=401, detail="Nieprawidlowe haslo.")
    token = SERIALIZER.dumps({"auth": True, "ts": time.time()})
    resp = JSONResponse({"ok": True})
    is_https = request.url.scheme == "https"
    resp.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        httponly=True,
        samesite="strict",
        secure=is_https,
        max_age=SESSION_MAX_AGE,
        path="/",
    )
    return resp


@app.post("/api/logout")
async def api_logout(request: Request) -> JSONResponse:
    _require_auth(request)
    WEB_VIEWS.close(_view_owner(request))
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(key=SESSION_COOKIE, path="/")
    return resp


@app.get("/api/me")
async def api_me(request: Request) -> Dict[str, Any]:
    return {"authenticated": _is_authenticated(request)}


@app.get("/api/status")
async def api_status(request: Request) -> Dict[str, Any]:
    _require_auth(request)
    listening_map = _get_listening_ports()
    active_slots = [s for s in STATE.slots.values() if s.get("status") != "revoked"]
    online_slots = sum(
        1
        for s in active_slots
        if len(STATE.slot_rt.setdefault(s["id"], SlotRuntime()).websockets) > 0
        or any(p in listening_map for p in s["ports"].values())
    )
    running_fwds = sum(
        1
        for rt in STATE.fwd_rt.values()
        if rt.server is not None and rt.server.is_serving()
    )
    return {
        "ok": True,
        "uptime_sec": int(time.time() - STATE.started_at),
        "cloudflared_enabled": ENABLE_CLOUDFLARED,
        "cloudflared_status": STATE.cloudflared_status,
        "cloudflared_url": STATE.cloudflared_url,
        "configured_origin": _client_origin() if os.environ.get("RELAY_PUBLIC_URL") else "",
        "cloudflared_error": STATE.cloudflared_error,
        "public_url": _public_base_url(request),
        "slot_count": len(active_slots),
        "slot_limit": SLOT_COUNT,
        "slots_online": online_slots,
        "forward_count": len(STATE.forwards),
        "forwards_running": running_fwds,
        "slot_port_range": f"{SLOT_PORT_START}-{SLOT_PORT_START + SLOT_COUNT * 4 - 1}",
        "forward_port_range": f"{FWD_PORT_START}-{FWD_PORT_END}",
    }


@app.get("/api/slots")
async def api_list_slots(request: Request) -> Dict[str, Any]:
    _require_auth(request)
    listening_map = _get_listening_ports()
    base_url = _public_base_url(request)
    items = [
        _serialize_slot(s, listening_map)
        for s in sorted(STATE.slots.values(), key=lambda x: x["slot_index"])
    ]
    return {"slots": items, "public_url": base_url}


def _new_slot(label: str, idx: int) -> Dict[str, Any]:
    slot_id = secrets.token_hex(4)
    token = secrets.token_urlsafe(18)
    base_port = SLOT_PORT_START + idx * 4
    ports = {
        "socks": base_port,
        "rdp": base_port + 1,
        "winrm": base_port + 2,
        "ssh": base_port + 3,
    }
    priv, pub = _generate_ed25519(slot_id)
    label = label.strip() or f"Slot {idx + 1}"
    slot = {
        "id": slot_id,
        "slot_index": idx,
        "label": label,
        "token": token,
        "ports": ports,
        "private_key": priv,
        "public_key": pub,
        "status": "waiting",
        "created_at": time.time(),
        "revoked_at": None,
    }
    return slot


def _profile_snapshot() -> profiles.Profile:
    active = {sid: s for sid, s in STATE.slots.items() if s["status"] != "revoked"}
    if not active:
        raise HTTPException(409, "profile_empty")
    # Portable references stay stable across imports. They grant no access.
    refs = {sid: s.get("profile_ref", sid) for sid, s in active.items()}
    return profiles.Profile(
        slots=[profiles.Slot(id=refs[s["id"]], label=s["label"])
               for s in sorted(active.values(), key=lambda s: s["slot_index"])],
        forwards=[
            profiles.Forward(
                id=f.get("profile_ref", f["id"]), slot_id=refs[f["slot_id"]], label=f["label"],
                target_host=f["target_host"], target_port=f["target_port"],
                proto=f["proto"], username=_output_username(f),
                password=STATE.fwd_rt[f["id"]].password, service_list=f.get("service_list"),
            )
            for f in sorted(STATE.forwards.values(), key=lambda f: f["local_port"])
            if f["slot_id"] in active
        ],
    )


def _restore_mode(profile: profiles.Profile) -> str:
    if not any(s["status"] != "revoked" for s in STATE.slots.values()):
        if STATE.retiring.intersection(range(len(profile.slots))):
            return "conflict"
        if len(STATE.forwards) + len(profile.forwards) > FWD_PORT_END - FWD_PORT_START + 1:
            return "conflict"
        return "new"
    # Restore missing RAM-only credentials after a process restart only when
    # every ID and destination matches. Never rebind by a display name.
    current = _profile_snapshot()
    if (set((s.id, s.label) for s in current.slots) != set((s.id, s.label) for s in profile.slots)
            or len(current.forwards) != len(profile.forwards)):
        return "conflict"
    current_by_id = {f.id: f for f in current.forwards}
    for new in profile.forwards:
        old = current_by_id.get(new.id)
        if old is None:
            return "conflict"
        if old.model_dump(exclude={"password"}) != new.model_dump(exclude={"password"}):
            return "conflict"
        if old.password and old.password != new.password:
            return "conflict"
    return "unlock"


async def _apply_profile(profile: profiles.Profile, expected_mode: str) -> None:
    async with STATE.lock:
        mode = _restore_mode(profile)
        if mode == "conflict" or mode != expected_mode:
            raise HTTPException(409, "profile_conflict")
        if mode == "unlock":
            by_ref = {f.get("profile_ref", fid): fid for fid, f in STATE.forwards.items()
                      if STATE.slots.get(f["slot_id"], {}).get("status") not in {None, "revoked"}}
            for f in profile.forwards:
                STATE.fwd_rt[by_ref[f.id]].password = f.password
            return

        slots = {}
        forwards = {}
        runtimes = {}
        ports = {f["local_port"] for f in STATE.forwards.values()}
        try:
            for index, src in enumerate(profile.slots):
                slot = _new_slot(src.label, index)
                if slot["id"] in STATE.slots or any(s["id"] == slot["id"] for s in slots.values()):
                    raise ValueError("ID collision")
                slot["profile_ref"] = src.id
                slots[src.id] = slot
            for src in profile.forwards:
                fid = secrets.token_hex(4)
                if fid in STATE.forwards or fid in forwards:
                    raise ValueError("ID collision")
                port = next(p for p in range(FWD_PORT_START, FWD_PORT_END + 1) if p not in ports)
                ports.add(port)
                fwd = src.model_dump(exclude={"password", "id", "slot_id"})
                fwd.update(id=fid, profile_ref=src.id, slot_id=slots[src.slot_id]["id"], local_port=port,
                           created_at=time.time())
                forwards[fid] = fwd
                runtimes[fid] = ForwardRuntime(password=src.password)
                await _start_forward_server(fwd, runtime=runtimes[fid])

            # No await between publishing the prepared configuration and saving it.
            for slot in slots.values():
                STATE.slots[slot["id"]] = slot
                STATE.slot_rt[slot["id"]] = SlotRuntime()
            STATE.forwards.update(forwards)
            STATE.fwd_rt.update(runtimes)
            _sync_authorized_keys()
            STATE.save()
        except BaseException:
            for rt in runtimes.values():
                if rt.server is not None:
                    rt.server.close()
            for fid in forwards:
                STATE.forwards.pop(fid, None)
                STATE.fwd_rt.pop(fid, None)
            for slot in slots.values():
                STATE.slots.pop(slot["id"], None)
                STATE.slot_rt.pop(slot["id"], None)
            _sync_authorized_keys()
            raise


_PROFILE_JOBS = asyncio.Semaphore(2)


@app.post("/api/profiles/{operation}")
async def profile_operation(operation: str, request: Request) -> JSONResponse:
    _require_auth(request)
    if operation not in {"seal", "preview", "restore"}:
        raise HTTPException(404)
    if (request.headers.get("x-relay-profile") != "1" or
            request.headers.get("content-type", "").split(";")[0] != "application/json" or
            request.headers.get("sec-fetch-site", "same-origin") != "same-origin"):
        raise HTTPException(403, "profile_origin")
    # Do not let standard request validation reflect submitted secrets in errors.
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > profiles.MAX_REQUEST:
            raise HTTPException(413, "profile_size")
        raw.extend(chunk)
    try:
        body = profiles.RequestData.model_validate_json(raw)
    except ValueError:
        raise HTTPException(400, "profile_input") from None
    if len(body.passphrase.strip()) < 12:
        raise HTTPException(400, "profile_input")
    if not body.operator or not _verify_operator(request, body.operator):
        raise HTTPException(403, "profile_operator")
    async with _PROFILE_JOBS:
        if operation == "seal":
            if body.operator == body.passphrase:
                raise HTTPException(400, "profile_separate")
            async with STATE.lock:
                profile = _profile_snapshot()
            try:
                archive = await asyncio.to_thread(profiles.seal, profile, body.passphrase)
            except ValueError:
                raise HTTPException(413, "profile_size") from None
            result = {"archive": archive}
        else:
            try:
                profile = await asyncio.to_thread(profiles.unseal, body.archive, body.passphrase)
            except ValidationError as exc:
                raise HTTPException(400, _validation_code(exc, "profile_invalid")) from None
            except (ValueError, InvalidTag):
                raise HTTPException(400, "profile_invalid") from None
            if operation == "preview":
                async with STATE.lock:
                    result = {**profile.summary(), "mode": _restore_mode(profile)}
            else:
                try:
                    await _apply_profile(profile, body.mode)
                except HTTPException:
                    raise
                except Exception:
                    ref = _event("restore_profile", "failed", logging.ERROR)
                    raise HTTPException(409, {"code": "profile_failed", "reference": ref}) from None
                result = {"ok": True}
    return JSONResponse(result, headers={"Cache-Control": "no-store"})


@app.post("/api/slots")
async def api_create_slot(body: CreateSlotBody, request: Request) -> Dict[str, Any]:
    _require_auth(request)
    async with STATE.lock:
        idx = _allocate_slot_index()
        slot = _new_slot(body.label, idx)
        slot_id = slot["id"]
        STATE.slots[slot_id] = slot
        STATE.slot_rt[slot_id] = SlotRuntime()
        _sync_authorized_keys()
        STATE.save()

    listening_map = _get_listening_ports()
    return {
        "slot": _serialize_slot(slot, listening_map)
    }


@app.post("/api/slots/{slot_id}/kill")
async def api_kill_slot(slot_id: str, request: Request) -> Dict[str, Any]:
    _require_auth(request)
    async with _Shutdown() as closing, STATE.lock:
        res = _revoke_locked(slot_id, closing)
    return {"ok": True, **res}


@app.post("/api/kill-all")
async def api_kill_all(request: Request) -> Dict[str, Any]:
    _require_auth(request)
    results: List[Dict[str, Any]] = []
    async with _Shutdown() as closing, STATE.lock:
        for sid, slot in list(STATE.slots.items()):
            if slot.get("status") != "revoked":
                results.append(_revoke_locked(sid, closing))
        for runtime in STATE.fwd_rt.values():
            closing.stop(runtime)
    return {"ok": True, "killed": results}


@app.delete("/api/slots/{slot_id}")
async def api_delete_slot(slot_id: str, request: Request) -> Dict[str, Any]:
    _require_auth(request)
    async with _Shutdown() as closing, STATE.lock:
        result = _revoke_locked(slot_id, closing)
        removed = {fid: STATE.forwards.pop(fid) for fid in result["stopped_forwards"]}
        revoked = STATE.slots.pop(slot_id)
        try:
            STATE.save()
        except OSError:
            # The first save already revoked access. Preserve that snapshot.
            STATE.slots[slot_id] = revoked
            STATE.forwards.update(removed)
            raise
        for fid in removed:
            STATE.fwd_rt.pop(fid, None)
        STATE.slot_rt.pop(slot_id, None)
    return {"ok": True, "deleted": slot_id}


@app.get("/api/forwards")
async def api_list_forwards(request: Request) -> Dict[str, Any]:
    _require_auth(request)
    items: List[Dict[str, Any]] = []
    for fid, fwd in sorted(STATE.forwards.items(), key=lambda kv: kv[1]["local_port"]):
        rt = STATE.fwd_rt.setdefault(fid, ForwardRuntime())
        slot = STATE.slots.get(fwd["slot_id"])
        running = rt.server is not None and rt.server.is_serving()
        username = fwd.get("username", "")
        items.append(
            {
                "id": fid,
                "slot_id": fwd["slot_id"],
                "slot_label": slot.get("label", fwd["slot_id"]) if slot else "(usuniety)",
                "service_list": profiles.services_for(fwd).model_dump(),
                "revision": fwd.get("revision", 0),
                "last_failure": rt.last_failure,
                "last_failure_at": rt.last_failure_at,
                "last_source": rt.last_source,
                "checked_at": rt.probe_checked_at,
                "slot_status": slot.get("status", "revoked") if slot else "revoked",
                "label": fwd.get("label") or f"{fwd['target_host']}:{fwd['target_port']}",
                "target_host": fwd["target_host"],
                "target_port": fwd["target_port"],
                "local_port": fwd["local_port"],
                "proto": fwd["proto"],
                "ssh_fingerprint": host_trust.current(fwd),
                "website_available": bool(websites.site_suffix(request, _client_origin())),
                "username": username,
                "has_password": bool(rt.password),
                "running": running,
                "active_conns": rt.active_conns,
                "bytes_in": rt.bytes_in,
                "bytes_out": rt.bytes_out,
                "last_error": rt.last_error,
                "probe_ok": rt.probe_ok,
                "probe_ms": rt.probe_ms,
                "probe_banner": rt.probe_banner,
                "client_cmd": _build_client_cmd(fwd["proto"], fwd["local_port"], fwd.get("label", ""), username),
            }
        )
    return {"forwards": items}


@app.post("/api/forwards")
async def api_create_forward(body: CreateForwardBody, request: Request) -> Dict[str, Any]:
    _require_auth(request)
    target_host = body.target_host.strip()
    if not SAFE_HOST_RE.match(target_host):
        raise HTTPException(status_code=400, detail="Nieprawidlowy adres docelowy.")
    proto = body.proto.strip().lower()
    if proto not in VALID_PROTOS:
        raise HTTPException(status_code=400, detail="Nieobslugiwany protokol.")

    username = body.username.strip()
    password = body.password

    async with STATE.lock:
        slot = STATE.slots.get(body.slot_id)
        if not slot or slot.get("status") == "revoked":
            raise HTTPException(status_code=400, detail="Wybrany slot nie istnieje lub zostal zakonczony (KILL).")
        local_port = _allocate_forward_port()
        fid = secrets.token_hex(4)
        fwd = {
            "id": fid,
            "slot_id": body.slot_id,
            "label": body.label.strip() or f"{target_host}:{body.target_port}",
            "target_host": target_host,
            "target_port": int(body.target_port),
            "local_port": local_port,
            "proto": proto,
            "username": username,
            "created_at": time.time(),
        }
        rt = ForwardRuntime(password=password)
        STATE.forwards[fid] = fwd
        STATE.fwd_rt[fid] = rt
        try:
            await _start_forward_server(fwd)
        except Exception:
            STATE.forwards.pop(fid, None)
            STATE.fwd_rt.pop(fid, None)
            raise HTTPException(500, _error_detail("start_forward")) from None
        STATE.save()

    # A poll can expose the row before its initial test completes. An edit
    # invalidates that measurement, not the already committed creation.
    try:
        await _probe_forward(fid)
    except HTTPException as exc:
        if exc.status_code != 409 or exc.detail != "edit_stale":
            raise
    current_slot = STATE.slots.get(fwd["slot_id"], {})
    return {
        "forward": {
            **fwd,
            "slot_label": current_slot.get("label", fwd["slot_id"]),
            "service_list": profiles.services_for(fwd).model_dump(),
            "revision": fwd.get("revision", 0),
            "has_password": bool(rt.password),
            "running": rt.server is not None and rt.server.is_serving(),
            "active_conns": rt.active_conns,
            "bytes_in": rt.bytes_in,
            "bytes_out": rt.bytes_out,
            "last_error": rt.last_error,
            "probe_ok": rt.probe_ok,
            "probe_ms": rt.probe_ms,
            "probe_banner": rt.probe_banner,
            "client_cmd": _build_client_cmd(fwd["proto"], local_port, fwd["label"], fwd["username"]),
        }
    }


class ForwardPatch(profiles.Checked):
    revision: int = Field(ge=0)
    label: Optional[str] = Field(default=None, max_length=261)
    slot_id: Optional[profiles.Identifier] = None
    target_host: Optional[str] = Field(default=None, min_length=1, max_length=255)
    username: Optional[profiles.AccountName] = None
    password: Optional[str] = Field(default=None, max_length=256, repr=False)
    clear_password: bool = False
    ssh_fingerprint: Optional[str] = Field(default=None, max_length=50)
    service_list: Optional[profiles.ServiceList] = None
    active: Optional[int] = Field(default=None, ge=0, lt=profiles.MAX_SERVICES)


@app.patch("/api/forwards/{fwd_id}")
async def api_edit_forward(fwd_id: str, request: Request) -> Dict[str, Any]:
    _require_auth(request)
    # Reject unexpected inputs without reflecting a password in validation errors.
    if (request.headers.get("content-type", "").split(";")[0] != "application/json"
            or request.headers.get("sec-fetch-site", "same-origin") != "same-origin"):
        raise HTTPException(403, "edit_origin")
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > 16384:
            raise HTTPException(413, "edit_input")
        raw.extend(chunk)
    try:
        body = ForwardPatch.model_validate_json(raw)
    except ValidationError as exc:
        raise HTTPException(400, _validation_code(exc, "edit_input")) from None

    async with STATE.lock:
        fwd = STATE.forwards.get(fwd_id)
        if not fwd:
            raise HTTPException(404, "edit_missing")
        if fwd.get("revision", 0) != body.revision:
            raise HTTPException(409, "edit_stale")
        rt = STATE.fwd_rt[fwd_id]
        selected = body.service_list or profiles.services_for(fwd)
        if body.active is not None:
            if body.service_list is not None or body.active >= len(selected.services):
                raise HTTPException(400, "edit_input")
            selected.active = body.active
        service = selected.services[selected.active]
        sid = body.slot_id or fwd["slot_id"]
        if any(STATE.slots.get(s, {}).get("status") in (None, "revoked")
               for s in (sid, fwd["slot_id"])):
            raise HTTPException(409, "edit_slot")
        host = body.target_host.strip() if body.target_host is not None else fwd["target_host"]
        if not SAFE_HOST_RE.fullmatch(host) or (body.clear_password and body.password):
            raise HTTPException(400, "edit_input")
        user = body.username if body.username is not None else fwd.get("username", "")
        if not profiles.valid_account(user):
            raise HTTPException(400, "invalid_account")
        label = fwd["label"] if body.label is None else body.label.strip() or host
        new_password = "" if body.clear_password else body.password or rt.password
        identity_changed = (sid, host, user) != (fwd["slot_id"], fwd["target_host"], fwd.get("username", ""))
        if identity_changed and rt.password and not (body.clear_password or body.password):
            raise HTTPException(409, "edit_password")
        route_changed = (sid, host, service.proto, service.port) != (
            fwd["slot_id"], fwd["target_host"], fwd["proto"], fwd["target_port"])
        if (route_changed or body.ssh_fingerprint is not None) and rt.active_conns:
            raise HTTPException(409, "edit_busy")
        try:
            pins = host_trust.updated(fwd, sid, host, selected, body.ssh_fingerprint)
        except ValueError:
            raise HTTPException(400, "edit_ssh_pin") from None
        previous = fwd.copy()
        fwd.update(slot_id=sid, target_host=host, label=label, username=user,
                   proto=service.proto, target_port=service.port, ssh_pins=pins,
                   service_list=selected.model_dump(), revision=body.revision + 1)
        try:
            STATE.save()
        except OSError:
            fwd.update(previous)
            for key in set(fwd) - set(previous):
                del fwd[key]
            raise HTTPException(500, _error_detail("save_forward")) from None
        rt.password = new_password
        if route_changed:
            rt.reset_observation()
        return {"ok": True, "revision": fwd["revision"], "has_password": bool(rt.password)}


@app.post("/api/forwards/{fwd_id}/probe")
async def api_probe_forward(fwd_id: str, request: Request) -> Dict[str, Any]:
    _require_auth(request)
    if fwd_id not in STATE.forwards:
        raise HTTPException(status_code=404, detail="Nie znaleziono forwardu.")
    res = await _probe_forward(fwd_id)
    return {"ok": True, **res}


@app.get("/api/forwards/{fwd_id}/rdp")
async def api_download_rdp(fwd_id: str, request: Request) -> Response:
    _require_auth(request)
    fwd = STATE.forwards.get(fwd_id)
    if not fwd:
        raise HTTPException(status_code=404, detail="Nie znaleziono forwardu.")
    local_port = int(fwd["local_port"])
    username = _output_username(fwd)
    lines = [
        f"full address:s:127.0.0.1:{local_port}",
        "screen mode id:i:2",
        "use multimon:i:0",
        "administrative session:i:1",
        "smart sizing:i:1",
        "redirectclipboard:i:1",
        "prompt for credentials:i:0",
        "authentication level:i:2",
        "enablecredsspsupport:i:1",
    ]
    if username:
        lines.append(f"username:s:{username}")
    raw_label = fwd.get("label") or f"rdp-{local_port}"
    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", raw_label).strip("_") or f"rdp-{local_port}"
    content = "\r\n".join(lines) + "\r\n"
    return Response(
        content=content,
        media_type="application/x-rdp",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}.rdp"'},
    )


def _ps_quote(val: str) -> str:
    return "'" + val.replace("'", "''") + "'"


@app.get("/api/forwards/{fwd_id}/quick-cmd")
async def api_forward_quick_cmd(fwd_id: str, request: Request) -> Dict[str, Any]:
    _require_auth(request)
    fwd = STATE.forwards.get(fwd_id)
    if not fwd:
        raise HTTPException(status_code=404, detail="Nie znaleziono forwardu.")
    rt = STATE.fwd_rt.setdefault(fwd_id, ForwardRuntime())
    proto = fwd.get("proto", "tcp")
    port = int(fwd["local_port"])
    username = _output_username(fwd)
    password = rt.password or ""

    if proto == "rdp":
        if username and password:
            u_ps = _ps_quote(username)
            p_ps = _ps_quote(password)
            cmd = f"cmdkey /generic:TERMSRV/127.0.0.1 /user:{u_ps} /pass:{p_ps}; mstsc /v:127.0.0.1:{port}"
            note = "Zapisuje poświadczenia i uruchamia RDP (PowerShell)."
        else:
            cmd = f"mstsc /v:127.0.0.1:{port}"
            note = "Uruchamia klienta RDP."
    elif proto == "winrm":
        cmd = _build_client_cmd(proto, port, fwd.get("label", ""), username)
        note = "WinRM HTTPS. Użyj konsoli w panelu, aby zweryfikować nazwę hosta."
    elif proto == "ssh":
        cmd = _build_client_cmd(proto, port, fwd.get("label", ""), username)
        note = "Konsola w przeglądarce loguje automatycznie zapisanym hasłem."
    elif proto in ("http", "https"):
        cmd = f"{proto}://127.0.0.1:{port}"
        note = "Użyj przycisku Otwórz, aby przejść przez proxy."
    else:
        cmd = f"127.0.0.1:{port}"
        note = "Lokalny port forwardera."
    return {"cmd": cmd, "note": note}


@app.delete("/api/forwards/{fwd_id}")
async def api_delete_forward(fwd_id: str, request: Request) -> Dict[str, Any]:
    _require_auth(request)
    async with _Shutdown() as closing, STATE.lock:
        if fwd_id not in STATE.forwards:
            raise HTTPException(status_code=404, detail="Nie znaleziono forwardu.")
        forward = STATE.forwards.pop(fwd_id)
        try:
            STATE.save()
        except OSError:
            STATE.forwards[fwd_id] = forward
            raise
        closing.stop(STATE.fwd_rt.pop(fwd_id, None))
    return {"ok": True, "deleted": fwd_id}


def _slot_token_matches(slot: dict, token: str) -> bool:
    expected = slot.get("token")
    if not isinstance(expected, str) or not expected or not expected.isascii():
        return False
    if not isinstance(token, str) or not token.isascii() or not 1 <= len(token) <= 256:
        return False
    return hmac.compare_digest(expected, token)


def _find_slot_by_token(token: str) -> Optional[Dict[str, Any]]:
    for slot in STATE.slots.values():
        if _slot_token_matches(slot, token):
            return slot
    return None


@app.get("/api/slot-alive/{token}")
async def api_slot_alive(token: str) -> JSONResponse:
    slot = _find_slot_by_token(token)
    if not slot or slot.get("status") == "revoked":
        return JSONResponse({"ok": False, "reason": "revoked_or_invalid"}, status_code=401)
    return JSONResponse(
        {
            "ok": True,
            "slot_id": slot["id"],
            "label": slot.get("label"),
            "status": slot.get("status"),
        },
        status_code=200,
    )


WINDOWS_STATUS = Path(__file__).with_name("windows_status.ps1").read_text(encoding="utf-8")


@app.get("/s/{token}", response_class=PlainTextResponse)
async def api_slot_script(token: str, request: Request) -> PlainTextResponse:
    slot = _download_slot(token, request)
    base_url = _client_origin()
    parsed = urlparse(base_url)
    ws_scheme = "wss"
    relay_identity = _relay_host_key()
    ws_url = f"{ws_scheme}://{parsed.netloc}/ws/{slot['id']}?token={slot['token']}"
    alive_url = f"{base_url}/api/slot-alive/{slot['token']}"
    ports = slot["ports"]
    sid = slot["id"]
    priv_key = slot["private_key"].replace("\r\n", "\n").strip() + "\n"

    # Build classic C# 5 code compatible with both Windows PowerShell 5.1 and PowerShell 7+
    ps_script = f"""# ByteTech Jump Relay
# Zero-.exe PowerShell + built-in ssh.exe over WSS (TLS 1.2+)
$ErrorActionPreference = 'Stop'
if ([System.Net.ServicePointManager]::ServerCertificateValidationCallback -or ('BtWssTcpProxy' -as [type])) {{
    throw 'Start a fresh PowerShell process using the system certificate policy.'
}}

# Force TLS 1.2+ (fixes older Windows Server PS 5.1 default TLS 1.0)
try {{
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
    try {{
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]12288
    }} catch {{}}
}} catch {{}}

$SlotId    = '{sid}'
$WsUrl     = '{ws_url}'
$AliveUrl  = '{alive_url}'
$PortSocks = {ports['socks']}
$PortRdp   = {ports['rdp']}
$PortWinrm = {ports['winrm']}
$PortSsh   = {ports['ssh']}

Write-Host "=== ByteTech Jump Relay ===" -ForegroundColor Cyan

# Check OpenSSH client availability
$SshCmd = Get-Command ssh.exe -ErrorAction SilentlyContinue
if (-not $SshCmd) {{
    Write-Host "[!] Brak ssh.exe w systemie. Zainstaluj: Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0" -ForegroundColor Red
    exit 1
}}

# Auto-enable WinRM + LocalAccountTokenFilterPolicy when elevated
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($IsAdmin) {{
    try {{
        $winrmSvc = Get-Service WinRM -ErrorAction SilentlyContinue
        if ($null -ne $winrmSvc -and $winrmSvc.Status -ne 'Running') {{
            Write-Host "[*] Uruchamiam usluge WinRM..." -ForegroundColor Yellow
            Set-Service -Name WinRM -StartupType Automatic -ErrorAction SilentlyContinue
            Start-Service -Name WinRM -ErrorAction SilentlyContinue
            Enable-PSRemoting -Force -SkipNetworkProfileCheck -ErrorAction SilentlyContinue | Out-Null
        }}
        $polPath = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'
        $curPol = (Get-ItemProperty -Path $polPath -Name 'LocalAccountTokenFilterPolicy' -ErrorAction SilentlyContinue).LocalAccountTokenFilterPolicy
        if ($curPol -ne 1) {{
            New-ItemProperty -Path $polPath -Name 'LocalAccountTokenFilterPolicy' -PropertyType DWord -Value 1 -Force | Out-Null
            Write-Host "[OK] Ustawiono LocalAccountTokenFilterPolicy=1 (WinRM)" -ForegroundColor Green
        }} else {{
            Write-Host "[OK] WinRM / LocalAccountTokenFilterPolicy gotowe" -ForegroundColor Green
        }}
    }} catch {{
        Write-Host "[!] WinRM setup did not complete." -ForegroundColor Yellow
    }}
}} else {{
    Write-Host "[i] Brak uprawnien administratora - pomijam konfiguracje WinRM." -ForegroundColor DarkGray
}}

{WINDOWS_STATUS}

# Compile classic C# 5 WebSocket <-> TCP loopback proxy (PS 5.1 & PS 7 compatible)
if (-not ('BtWssTcpProxy' -as [type])) {{
    $csCode = @'
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;

public class BtWssTcpProxy : IDisposable
{{
    private readonly string _wsUrl;
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _cts = new CancellationTokenSource();
    public int LocalPort {{ get; private set; }}
    public volatile bool TrustFailed;

    private static bool _tlsConfigured = false;
    private static readonly object _tlsLock = new object();

    public BtWssTcpProxy(string wsUrl)
    {{
        _wsUrl = wsUrl;
        ConfigureTls();
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        LocalPort = ((IPEndPoint)_listener.LocalEndpoint).Port;
        Task.Run(() => AcceptLoop());
    }}

    private static void ConfigureTls()
    {{
        lock (_tlsLock)
        {{
            if (_tlsConfigured) return;
            try
            {{
                ServicePointManager.SecurityProtocol = ServicePointManager.SecurityProtocol | SecurityProtocolType.Tls12;
                try
                {{
                    ServicePointManager.SecurityProtocol = ServicePointManager.SecurityProtocol | (SecurityProtocolType)12288;
                }}
                catch {{ }}
            }}
            catch {{ }}
            _tlsConfigured = true;
        }}
    }}

    private async Task AcceptLoop()
    {{
        while (!_cts.IsCancellationRequested)
        {{
            TcpClient client = null;
            try
            {{
                client = await _listener.AcceptTcpClientAsync();
                var unused = HandleClientAsync(client);
            }}
            catch (ObjectDisposedException)
            {{
                break;
            }}
            catch (Exception)
            {{
                if (!_cts.IsCancellationRequested)
                {{
                    Console.WriteLine("[BtWssTcpProxy] Could not accept connection.");
                }}
                if (client != null) {{ try {{ client.Close(); }} catch {{ }} }}
            }}
        }}
    }}

    private async Task HandleClientAsync(TcpClient tcp)
    {{
        ClientWebSocket ws = new ClientWebSocket();
        CancellationTokenSource linkCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
        try
        {{
            ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(15);
            await ws.ConnectAsync(new Uri(_wsUrl), linkCts.Token);
            using (NetworkStream ns = tcp.GetStream())
            {{
                Task t1 = PumpTcpToWs(ns, ws, linkCts.Token);
                Task t2 = PumpWsToTcp(ws, ns, linkCts.Token);
                await Task.WhenAny(t1, t2);
                linkCts.Cancel();
                try {{ await Task.WhenAll(t1, t2); }} catch {{ }}
            }}
            try
            {{
                if (ws.State == WebSocketState.Open || ws.State == WebSocketState.CloseReceived)
                {{
                    await ws.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "bye", CancellationToken.None);
                }}
            }}
            catch {{ }}
        }}
        catch (Exception ex)
        {{
            for (Exception cause = ex; cause != null; cause = cause.InnerException)
            {{
                WebException web = cause as WebException;
                if (cause is AuthenticationException || (web != null &&
                    (web.Status == WebExceptionStatus.TrustFailure || web.Status == WebExceptionStatus.SecureChannelFailure)))
                {{
                    TrustFailed = true;
                    break;
                }}
            }}
            if (!_cts.IsCancellationRequested)
                Console.WriteLine("[BtWssTcpProxy] Connection failed.");
        }}
        finally
        {{
            try {{ linkCts.Cancel(); }} catch {{ }}
            try {{ linkCts.Dispose(); }} catch {{ }}
            try {{ ws.Dispose(); }} catch {{ }}
            try {{ tcp.Close(); }} catch {{ }}
        }}
    }}

    private static async Task PumpTcpToWs(NetworkStream ns, ClientWebSocket ws, CancellationToken ct)
    {{
        byte[] buf = new byte[32768];
        while (!ct.IsCancellationRequested && ws.State == WebSocketState.Open)
        {{
            int n = await ns.ReadAsync(buf, 0, buf.Length, ct);
            if (n <= 0) break;
            await ws.SendAsync(new ArraySegment<byte>(buf, 0, n), WebSocketMessageType.Binary, true, ct);
        }}
    }}

    private static async Task PumpWsToTcp(ClientWebSocket ws, NetworkStream ns, CancellationToken ct)
    {{
        byte[] buf = new byte[32768];
        while (!ct.IsCancellationRequested && ws.State == WebSocketState.Open)
        {{
            WebSocketReceiveResult res = await ws.ReceiveAsync(new ArraySegment<byte>(buf), ct);
            if (res.MessageType == WebSocketMessageType.Close) break;
            if (res.Count > 0)
            {{
                await ns.WriteAsync(buf, 0, res.Count, ct);
                await ns.FlushAsync(ct);
            }}
        }}
    }}

    public void Dispose()
    {{
        try {{ _cts.Cancel(); }} catch {{ }}
        try {{ _listener.Stop(); }} catch {{ }}
        try {{ _cts.Dispose(); }} catch {{ }}
    }}
}}
'@
    Add-Type -TypeDefinition $csCode -Language CSharp
}}

$KeyPath = Join-Path $env:TEMP ("bt_relay_" + $SlotId + ".key")
$KhPath  = Join-Path $env:TEMP ("bt_relay_kh_" + $SlotId)
$KeyMaterial = @'
{priv_key.rstrip()}
'@
$KeyMaterial = ($KeyMaterial -replace "`r`n", "`n") + "`n"

$StatusClient = $null
$Proxy = $null
try {{
    $StatusClient = New-BtStatusClient
    # Write key as ASCII without BOM with LF line endings
    [System.IO.File]::WriteAllText($KeyPath, $KeyMaterial, (New-Object System.Text.ASCIIEncoding))
    [System.IO.File]::WriteAllText($KhPath, '{relay_identity}', (New-Object System.Text.ASCIIEncoding))
    $Me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    & icacls.exe $KeyPath /inheritance:r /grant:r "${{Me}}:(R)" | Out-Null

    $Proxy = New-Object BtWssTcpProxy($WsUrl)
    Write-Host "[OK] Lokalny proxy WSS -> 127.0.0.1:$($Proxy.LocalPort)" -ForegroundColor Cyan
    Write-Host "[i] Slot porty na relay: SOCKS=$PortSocks | RDP=$PortRdp | WinRM=$PortWinrm | SSH=$PortSsh" -ForegroundColor DarkGray
    Write-Host "[i] Ctrl+C aby rozlaczyc lokalnie (albo przycisk KILL w panelu ByteTech)." -ForegroundColor DarkGray

    $Backoff = 3
    while ($true) {{
        if (-not (Test-BtSlotAlive -Url $AliveUrl -Client $StatusClient)) {{
            Write-Host "[X] Slot zostal zakonczony (KILL) przez operatora. Konczenie." -ForegroundColor Red
            break
        }}

        $Ts = Get-Date -Format 'HH:mm:ss'
        Write-Host "[$Ts] Connecting to relay..." -ForegroundColor Cyan
        $StartTick = Get-Date

        & $SshCmd.Source -N -i $KeyPath `
            -o BatchMode=yes `
            -o ExitOnForwardFailure=yes `
            -o StrictHostKeyChecking=yes -o HostKeyAlias=bt-jump-relay -o HostKeyAlgorithms=ssh-ed25519 `
            -o "UserKnownHostsFile=$KhPath" `
            -o ServerAliveInterval=10 `
            -o ServerAliveCountMax=2 `
            -R "0.0.0.0:${{PortSocks}}" `
            -R "0.0.0.0:${{PortRdp}}:127.0.0.1:3389" `
            -R "0.0.0.0:${{PortWinrm}}:127.0.0.1:5985" `
            -R "0.0.0.0:${{PortSsh}}:127.0.0.1:22" `
            -p $Proxy.LocalPort `
            relay@127.0.0.1

        if ($Proxy.TrustFailed) {{
            throw 'WSS certificate verification failed. Confirm hostname and trust before reconnecting.'
        }}
        $Elapsed = ((Get-Date) - $StartTick).TotalSeconds
        if (-not (Test-BtSlotAlive -Url $AliveUrl -Client $StatusClient)) {{
            Write-Host "[X] Slot zostal zakonczony (KILL) przez operatora. Konczenie." -ForegroundColor Red
            break
        }}

        if ($Elapsed -gt 20) {{
            $Backoff = 3
        }} else {{
            $Backoff = [Math]::Min($Backoff + 3, 15)
        }}
        $Ts = Get-Date -Format 'HH:mm:ss'
        Write-Host "[$Ts] Rozlaczono (po $([Math]::Round($Elapsed,1))s). Ponawiam za ${{Backoff}}s..." -ForegroundColor Yellow
        Start-Sleep -Seconds $Backoff
    }}
}}
finally {{
    if ($null -ne $StatusClient) {{ $StatusClient.Dispose() }}
    if ($null -ne $Proxy) {{
        try {{ $Proxy.Dispose() }} catch {{ }}
    }}
    if (Test-Path $KeyPath) {{ Remove-Item -Force $KeyPath -ErrorAction SilentlyContinue }}
    if (Test-Path $KhPath)  {{ Remove-Item -Force $KhPath -ErrorAction SilentlyContinue }}
    Write-Host "[OK] Wyczyszczono klucz tymczasowy." -ForegroundColor DarkGray
}}
"""
    return PlainTextResponse(ps_script, headers={"Cache-Control": "no-store"}, media_type="text/plain; charset=utf-8")


CLIENT_TLS = Path(__file__).with_name("client_tls.py").read_text(encoding="utf-8")
SH_CLIENT_TEMPLATE = r"""#!/usr/bin/env bash
# ByteTech Jump Relay
# Zero-dependency Linux / macOS client (ssh + curl + python3 stdlib RFC 6455 WSS proxy)
set -u

SLOT_ID='__SLOT_ID__'
PORT_SOCKS='__PORT_SOCKS__'
PORT_RDP='__PORT_RDP__'
PORT_WINRM='__PORT_WINRM__'
PORT_SSH='__PORT_SSH__'

printf '\033[36m=== ByteTech Jump Relay ===\033[0m\n'

for bin in ssh curl python3; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    printf '\033[31m[!] Missing required tool: %s\033[0m\n' "$bin" >&2
    exit 1
  fi
done

OS_NAME="$(uname -s 2>/dev/null || echo Linux)"
if [ "$OS_NAME" = "Darwin" ]; then
  GUI_LABEL="VNC/ScreenSharing"
  GUI_TARGET="127.0.0.1:5900"
else
  GUI_LABEL="RDP"
  GUI_TARGET="127.0.0.1:3389"
fi

umask 077
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/bt_relay_${SLOT_ID}.XXXXXX")" || exit 1
KEY_PATH="$WORKDIR/id_ed25519"
KH_PATH="$WORKDIR/known_hosts"
PROXY_PY="$WORKDIR/ws_proxy.py"

cleanup() {
  trap - EXIT
  if ! rm -rf -- "$WORKDIR" >/dev/null 2>&1 || [ -e "$WORKDIR" ]; then
    printf '%s\n' 'Temporary session cleanup failed. Check the private working directory.' >&2
    exit 1
  fi
  printf '\033[90m[OK] Cleaned up temporary key and proxy.\033[0m\n'
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
chmod 700 "$WORKDIR" || exit 1

# Only the two private settings files contain the session addresses.
cat > "$WORKDIR/session.url" <<'__BT_ADDRESS_EOF__' || exit 1
__WS_URL__
__BT_ADDRESS_EOF__
cat > "$WORKDIR/status.conf" <<'__BT_STATUS_EOF__' || exit 1
url = "__ALIVE_URL__"
__BT_STATUS_EOF__

cat <<'__BT_KEY_EOF__' > "$KEY_PATH" || exit 1
__PRIV_KEY__
__BT_KEY_EOF__
chmod 600 "$KEY_PATH" || exit 1
printf '%s\n' '__RELAY_IDENTITY__' > "$KH_PATH" || exit 1

cat <<'__BT_PROXY_EOF__' > "$PROXY_PY" || exit 1
import base64
import os
import select
import socket
import ssl
import struct
import sys
from urllib.parse import urlparse


def _recv_exact(sock, buf, n):
    while len(buf) < n:
        chunk = sock.recv(65536)
        if not chunk:
            return None, buf
        buf.extend(chunk)
    out = bytes(buf[:n])
    del buf[:n]
    return out, buf


def _send_frame(sock, opcode, payload):
    mask = os.urandom(4)
    header = bytearray([0x80 | (opcode & 0x0F)])
    length = len(payload)
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", length))
    header.extend(mask)
    masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    sock.sendall(bytes(header) + masked)


__TLS_POLICY__


def _open_ws(ws_url):
    parsed = urlparse(ws_url)
    if parsed.scheme.lower() != "wss":
        raise ValueError("Verified WSS required")
    host = parsed.hostname
    port = parsed.port or 443
    path = parsed.path or "/"
    if parsed.query:
        path = path + "?" + parsed.query

    raw = socket.create_connection((host, port), timeout=15)
    sock = verified_tls(raw, host)

    sock.settimeout(15)
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    host_hdr = parsed.netloc
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host_hdr}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n"
        f"\r\n"
    ).encode("ascii")
    sock.sendall(req)

    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            sock.close()
            raise RuntimeError("WebSocket handshake closed prematurely")
        buf.extend(chunk)
        if len(buf) > 65536:
            sock.close()
            raise RuntimeError("WebSocket handshake headers too large")

    idx = buf.index(b"\r\n\r\n")
    hdr_bytes = bytes(buf[:idx])
    del buf[: idx + 4]
    status_line = hdr_bytes.split(b"\r\n", 1)[0].decode("latin1", errors="replace")
    if " 101 " not in status_line and not status_line.endswith(" 101"):
        sock.close()
        raise RuntimeError(f"WebSocket upgrade rejected: {status_line}")

    sock.settimeout(None)
    return sock, buf


def _drain_frames(sock, buf):
    while True:
        if len(buf) < 2:
            break
        b1, b2 = buf[0], buf[1]
        opcode = b1 & 0x0F
        masked = (b2 & 0x80) != 0
        length = b2 & 0x7F
        pos = 2
        if length == 126:
            if len(buf) < pos + 2:
                break
            length = struct.unpack("!H", buf[pos : pos + 2])[0]
            pos += 2
        elif length == 127:
            if len(buf) < pos + 8:
                break
            length = struct.unpack("!Q", buf[pos : pos + 8])[0]
            pos += 8
        mask_bytes = None
        if masked:
            if len(buf) < pos + 4:
                break
            mask_bytes = bytes(buf[pos : pos + 4])
            pos += 4
        if len(buf) < pos + length:
            break
        payload = bytes(buf[pos : pos + length])
        del buf[: pos + length]
        if mask_bytes is not None:
            payload = bytes(b ^ mask_bytes[i & 3] for i, b in enumerate(payload))

        if opcode in (0x01, 0x02, 0x00):
            if payload:
                view = memoryview(payload)
                written = 0
                while written < len(view):
                    written += os.write(1, view[written:])
        elif opcode == 0x09:  # Ping
            _send_frame(sock, 0x0A, payload)
        elif opcode == 0x0A:  # Pong
            continue
        elif opcode == 0x08:  # Close
            return False
    return True


def main():
    try:
        private_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "session.url")
        with open(private_file, encoding="ascii") as settings:
            ws_url = settings.read().strip()
        sock, buf = _open_ws(ws_url)
    except ssl.SSLError:
        with open(__file__ + ".tls-failed", "w", encoding="ascii"):
            pass
        sys.stderr.write("[ws_proxy] TLS verification failed. Check certificate and hostname.\n")
        sys.exit(1)
    except Exception:
        sys.stderr.write("[ws_proxy] connection failed.\n")
        sys.exit(1)

    try:
        if buf and not _drain_frames(sock, buf):
            return
        stdin_fd = 0
        while True:
            rlist, _, _ = select.select([stdin_fd, sock], [], [])
            if stdin_fd in rlist:
                data = os.read(stdin_fd, 32768)
                if not data:
                    try:
                        _send_frame(sock, 0x08, b"\x03\xe8")
                    except Exception:
                        pass
                    break
                _send_frame(sock, 0x02, data)
            if sock in rlist:
                while True:
                    chunk = sock.recv(65536)
                    if not chunk:
                        return
                    buf.extend(chunk)
                    if not _drain_frames(sock, buf):
                        return
                    if not (isinstance(sock, ssl.SSLSocket) and sock.pending() > 0):
                        break
    except (BrokenPipeError, ConnectionError, OSError):
        pass
    finally:
        try:
            sock.close()
        except Exception:
            pass


if __name__ == "__main__":
    main()
__BT_PROXY_EOF__

slot_alive() {
  local code status=0
  code="$(curl -q -s --proto '=https' --tlsv1.2 -o /dev/null -w '%{http_code}' --max-time 8 --config "$WORKDIR/status.conf" 2>/dev/null)" || status=$?
  case "$status" in
    51|58|60|77|82|83|90|91)
      printf '%s\n' 'TLS verification failed. Check hostname and certificate authority.' >&2
      exit 1 ;;
  esac
  if [ "$code" = "401" ]; then
    return 1
  fi
  return 0
}

printf '\033[90m[i] OS: %s | Relay ports: SOCKS=%s | %s=%s | WinRM=%s | SSH=%s\033[0m\n' \
  "$OS_NAME" "$PORT_SOCKS" "$GUI_LABEL" "$PORT_RDP" "$PORT_WINRM" "$PORT_SSH"
printf '\033[90m[i] Ctrl+C to disconnect locally (or click KILL in the Web UI).\033[0m\n'

BACKOFF=3
while true; do
  if ! slot_alive; then
    printf '\033[31m[X] Slot revoked (KILL) by operator. Exiting.\033[0m\n'
    break
  fi

  TS="$(date '+%H:%M:%S')"
  printf '\033[36m[%s] Connecting to relay...\033[0m\n' "$TS"
  START_TS="$(date +%s)"

  ssh -N -i "$KEY_PATH" \
    -o BatchMode=yes \
    -o ExitOnForwardFailure=yes \
    -o StrictHostKeyChecking=yes -o HostKeyAlias=bt-jump-relay -o HostKeyAlgorithms=ssh-ed25519 \
    -o "UserKnownHostsFile=$KH_PATH" \
    -o ServerAliveInterval=10 \
    -o ServerAliveCountMax=2 \
    -o "ProxyCommand=python3 '$PROXY_PY'" \
    -R "0.0.0.0:${PORT_SOCKS}" \
    -R "0.0.0.0:${PORT_RDP}:${GUI_TARGET}" \
    -R "0.0.0.0:${PORT_WINRM}:127.0.0.1:5985" \
    -R "0.0.0.0:${PORT_SSH}:127.0.0.1:22" \
    relay@127.0.0.1

  if [ -f "$PROXY_PY.tls-failed" ]; then
    printf '%s\n' 'WSS trust check failed. Stopping.' >&2
    exit 1
  fi
  END_TS="$(date +%s)"
  ELAPSED="$((END_TS - START_TS))"

  if ! slot_alive; then
    printf '\033[31m[X] Slot revoked (KILL) by operator. Exiting.\033[0m\n'
    break
  fi

  if [ "$ELAPSED" -gt 20 ]; then
    BACKOFF=3
  else
    BACKOFF="$((BACKOFF + 3))"
    [ "$BACKOFF" -gt 15 ] && BACKOFF=15
  fi
  TS="$(date '+%H:%M:%S')"
  printf '\033[33m[%s] Disconnected (after %ss). Retrying in %ss...\033[0m\n' "$TS" "$ELAPSED" "$BACKOFF"
  sleep "$BACKOFF"
done
"""


@app.get("/sh/{token}", response_class=PlainTextResponse)
async def api_slot_sh_script(token: str, request: Request) -> PlainTextResponse:
    slot = _download_slot(token, request)
    base_url = _client_origin()
    parsed = urlparse(base_url)
    ws_scheme = "wss"
    relay_identity = _relay_host_key()
    ws_url = f"{ws_scheme}://{parsed.netloc}/ws/{slot['id']}?token={slot['token']}"
    alive_url = f"{base_url}/api/slot-alive/{slot['token']}"
    ports = slot["ports"]
    sid = slot["id"]
    priv_key = slot["private_key"].replace("\r\n", "\n").rstrip()

    script = (
        SH_CLIENT_TEMPLATE.replace("__SLOT_ID__", sid)
        .replace("__TLS_POLICY__", CLIENT_TLS)
        .replace("__WS_URL__", ws_url)
        .replace("__ALIVE_URL__", alive_url)
        .replace("__PORT_SOCKS__", str(ports["socks"]))
        .replace("__PORT_RDP__", str(ports["rdp"]))
        .replace("__PORT_WINRM__", str(ports["winrm"]))
        .replace("__PORT_SSH__", str(ports["ssh"]))
        .replace("__RELAY_IDENTITY__", relay_identity)
        .replace("__PRIV_KEY__", priv_key)
    )
    return PlainTextResponse(script, headers={"Cache-Control": "no-store"}, media_type="text/plain; charset=utf-8")


@app.websocket("/ws/{slot_id}")
async def ws_bridge(websocket: WebSocket, slot_id: str) -> None:
    # A native slot uses its own token. It is not a browser session.
    if websocket.headers.getlist("origin") or websites.is_site(websocket.url.hostname or ""):
        await websocket.close(code=4403, reason="Native connection required")
        return
    token = websocket.query_params.get("token", "")
    slot = STATE.slots.get(slot_id)
    if (
        not slot
        or slot.get("status") == "revoked"
        or not _slot_token_matches(slot, token)
    ):
        await websocket.close(code=4001, reason="Unauthorized or revoked")
        return

    rt = STATE.slot_rt.setdefault(slot_id, SlotRuntime())
    # Drop any stale WS session and kill old sshd holding this slot's ports before accepting reconnect
    old_ws = list(rt.websockets)
    rt.websockets.clear()
    for ws in old_ws:
        try:
            await ws.close(code=4002, reason="replaced")
        except Exception:
            pass
    if STATE.slots.get(slot_id) is not slot or slot.get("status") == "revoked":
        await websocket.close(code=4001, reason="Revoked")
        return
    _kill_sshd_for_ports(list(slot["ports"].values()))

    await websocket.accept()
    if STATE.slots.get(slot_id) is not slot or slot.get("status") == "revoked":
        await websocket.close(code=4001, reason="Revoked")
        return
    rt.websockets.append(websocket)
    rt.client_ip = _client_ip_from_ws(websocket)
    rt.connected_since = time.time()
    rt.last_seen = rt.connected_since
    _event("bridge", "opened")

    s_reader: Optional[asyncio.StreamReader] = None
    s_writer: Optional[asyncio.StreamWriter] = None
    try:
        s_reader, s_writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", 2222), timeout=5
        )

        async def ws_to_ssh() -> None:
            assert s_writer is not None
            while True:
                msg = await websocket.receive()
                if msg.get("type") == "websocket.disconnect":
                    break
                data = msg.get("bytes")
                if data:
                    s_writer.write(data)
                    await s_writer.drain()
                    rt.bytes_in += len(data)
                    rt.last_seen = time.time()

        async def ssh_to_ws() -> None:
            assert s_reader is not None
            while True:
                chunk = await s_reader.read(32768)
                if not chunk:
                    break
                await websocket.send_bytes(chunk)
                rt.bytes_out += len(chunk)
                rt.last_seen = time.time()

        t1 = asyncio.create_task(ws_to_ssh())
        t2 = asyncio.create_task(ssh_to_ws())
        done, pending = await asyncio.wait(
            {t1, t2}, return_when=asyncio.FIRST_COMPLETED
        )
        for p in pending:
            p.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
    except WebSocketDisconnect:
        pass
    except Exception:
        _event("bridge", "failed", logging.WARNING)
    finally:
        if websocket in rt.websockets:
            rt.websockets.remove(websocket)
        if not rt.websockets:
            rt.connected_since = None
        rt.last_seen = time.time()
        if s_writer is not None:
            s_writer.close()
            try:
                await s_writer.wait_closed()
            except Exception:
                pass
        try:
            await websocket.close()
        except Exception:
            pass
        _event("bridge", "closed")


@app.websocket("/ws/terminal/{fwd_id}")
async def ws_terminal(websocket: WebSocket, fwd_id: str) -> None:
    if not _is_ws_authenticated(websocket):
        await websocket.close(code=4401, reason="Unauthorized")
        return

    fwd = STATE.forwards.get(fwd_id)
    if not fwd:
        await websocket.close(code=4404, reason="Forward not found")
        return
    rt = STATE.fwd_rt.setdefault(fwd_id, ForwardRuntime())
    proto = fwd.get("proto", "ssh")
    local_port = int(fwd["local_port"])
    target_host = fwd.get("target_host", "host")
    revision = fwd.get("revision", 0)

    english = websocket.query_params.get("lang") == "en"
    await websocket.accept()
    try:
        raw_init = await asyncio.wait_for(websocket.receive_text(), timeout=10)
        init = json.loads(raw_init) if raw_init else {}
    except Exception:
        await websocket.close(code=4000, reason="Invalid handshake")
        return

    if STATE.forwards.get(fwd_id) is not fwd or revision != fwd.get("revision", 0):
        await websocket.close(code=4409, reason="Destination changed")
        return
    cols = max(20, min(300, int(init.get("cols") or 120)))
    rows = max(10, min(120, int(init.get("rows") or 32)))
    username = (init.get("username") or fwd.get("username") or "").strip()
    password = init.get("password") if init.get("password") not in (None, "") else rt.password

    if not username:
        await websocket.send_text(json.dumps({"type": "out", "data": ("\r\n[ERROR] Username required.\r\n" if english else "\r\n[BŁĄD] Brak loginu.\r\n")}))
        await websocket.close()
        return

    if proto == "ssh":
        pin = host_trust.current(fwd)

        def _connect_ssh() -> Tuple[paramiko.SSHClient, paramiko.Channel]:
            policy = host_trust.PinnedHost(pin)
            client = paramiko.SSHClient()
            try:
                client.set_missing_host_key_policy(policy)
                client.connect(
                    hostname="127.0.0.1",
                    port=local_port,
                    username=username,
                    password=password,
                    look_for_keys=False,
                    allow_agent=False,
                    timeout=10,
                    banner_timeout=10,
                    auth_timeout=10,
                )
                chan = client.invoke_shell(term="xterm-256color", width=cols, height=rows)
                chan.settimeout(0.05)
                return client, chan
            except Exception:
                client.close()
                raise

        ssh_client: Optional[paramiko.SSHClient] = None
        ssh_chan: Optional[paramiko.Channel] = None
        try:
            await websocket.send_text(
                json.dumps({"type": "status", "data": f"Łączenie SSH z {target_host}..."})
            )
            ssh_client, ssh_chan = await asyncio.to_thread(_connect_ssh)
            await websocket.send_text(json.dumps({"type": "status", "data": "Połączono"}))

            stop_evt = asyncio.Event()

            async def pump_ssh_to_ws() -> None:
                assert ssh_chan is not None
                while not stop_evt.is_set():
                    try:
                        if ssh_chan.recv_ready():
                            chunk = ssh_chan.recv(4096)
                            if not chunk:
                                break
                            text = chunk.decode("utf-8", errors="replace")
                            await websocket.send_text(json.dumps({"type": "out", "data": text}))
                            continue
                        if ssh_chan.closed or ssh_chan.exit_status_ready():
                            break
                        await asyncio.sleep(0.02)
                    except Exception:
                        break
                stop_evt.set()

            async def pump_ws_to_ssh() -> None:
                assert ssh_chan is not None
                while not stop_evt.is_set():
                    try:
                        msg_text = await websocket.receive_text()
                        payload = json.loads(msg_text)
                        mtype = payload.get("type")
                        if mtype == "in":
                            data = payload.get("data", "")
                            if data:
                                await asyncio.to_thread(ssh_chan.send, data)
                        elif mtype == "resize":
                            nc = max(20, min(300, int(payload.get("cols") or cols)))
                            nr = max(10, min(120, int(payload.get("rows") or rows)))
                            await asyncio.to_thread(ssh_chan.resize_pty, nc, nr)
                    except WebSocketDisconnect:
                        break
                    except Exception:
                        break
                stop_evt.set()

            await asyncio.gather(pump_ssh_to_ws(), pump_ws_to_ssh(), return_exceptions=True)
        except host_trust.UntrustedHost:
            message = ("SSH host key missing or changed. Verify the fingerprint in Edit."
                       if english else "Brak klucza SSH lub klucz uległ zmianie. Sprawdź odcisk w edycji hosta.")
            await websocket.send_text(json.dumps({"type": "out", "data": message + "\r\n"}))
        except Exception:
            try:
                await websocket.send_text(json.dumps({"type": "status", "data": "Error" if english else "Błąd"}))
                await websocket.send_text(_terminal_error("ssh", english))
            except Exception:
                pass
        finally:
            if ssh_chan is not None:
                try:
                    ssh_chan.close()
                except Exception:
                    pass
            if ssh_client is not None:
                try:
                    ssh_client.close()
                except Exception:
                    pass
            try:
                await websocket.close()
            except Exception:
                pass
        return

    if proto == "winrm":
        destination_port = fwd["target_port"]
        session: Optional[winrm.Session] = None

        def _connect_winrm() -> Tuple[winrm.Session, str]:
            client = winrm_trust.open_session(target_host, destination_port, local_port,
                                              username, password)
            try:
                result = client.run_cmd("hostname")
                if result.status_code != 0:
                    raise RuntimeError("WinRM session setup failed")
                name = result.std_out.decode("utf-8", errors="replace").strip()
                return client, name or target_host
            except Exception:
                client.protocol.transport.close_session()
                raise

        try:
            await websocket.send_text(
                json.dumps({"type": "status", "data": f"Łączenie WinRM z {target_host}..."})
            )
            session, host_out = await asyncio.to_thread(_connect_winrm)
            used_transport = "ntlm"
            await websocket.send_text(json.dumps({"type": "status", "data": "Połączono (NTLM)"}))
            prompt = f"\r\nPS {host_out}> "
            await websocket.send_text(
                json.dumps(
                    {
                        "type": "out",
                        "data": (f"Connected to {host_out} (WinRM / {used_transport.upper()})\r\nEnter a PowerShell command and press Enter.\r\nPS {host_out}> " if english else f"Połączono z {host_out} (WinRM / {used_transport.upper()})\r\nWpisz polecenie PowerShell i naciśnij Enter.\r\nPS {host_out}> "),
                    }
                )
            )
            while True:
                msg_text = await websocket.receive_text()
                payload = json.loads(msg_text)
                if payload.get("type") != "line":
                    continue
                cmd = (payload.get("data") or "").strip()
                if cmd:
                    try:
                        res = await asyncio.to_thread(session.run_ps, cmd)
                        out = res.std_out.decode("utf-8", errors="replace").replace("\n", "\r\n")
                        err = res.std_err.decode("utf-8", errors="replace").replace("\n", "\r\n")
                        chunk = ""
                        if out:
                            chunk += out
                        if err:
                            chunk += f"\x1b[31m{err}\x1b[0m"
                        if chunk and not chunk.endswith("\r\n"):
                            chunk += "\r\n"
                        if chunk:
                            await websocket.send_text(json.dumps({"type": "out", "data": chunk}))
                    except Exception:
                        await websocket.send_text(_terminal_error("winrm_command", english))
                await websocket.send_text(json.dumps({"type": "out", "data": f"PS {host_out}> "}))
        except WebSocketDisconnect:
            pass
        except Exception:
            try:
                await websocket.send_text(json.dumps({"type": "status", "data": "Error" if english else "Błąd"}))
                note = ("WinRM requires HTTPS with a trusted host certificate and encrypted NTLM."
                        if english else "WinRM wymaga HTTPS z zaufanym certyfikatem hosta i szyfrowanego NTLM.")
                await websocket.send_text(json.dumps({"type": "out", "data": note + "\r\n"}))
                await websocket.send_text(_terminal_error("winrm", english))
            except Exception:
                pass
        finally:
            if session is not None:
                await asyncio.to_thread(session.protocol.transport.close_session)
            try:
                await websocket.close()
            except Exception:
                pass
        return

    await websocket.send_text(
        json.dumps({"type": "out", "data": (f"\r\n[INFO] No browser console for {proto.upper()}.\r\n" if english else f"\r\n[INFO] Protokół {proto.upper()} nie obsługuje konsoli webowej.\r\n")})
    )
    await websocket.close()


def _view_owner(request: Request) -> str:
    # Only called after session authentication. Keep the signed cookie out of the web view.
    session = SERIALIZER.loads(request.cookies[SESSION_COOKIE], max_age=SESSION_MAX_AGE)
    return str(session["ts"])


def _web_target(forward: Optional[dict]) -> bool:
    return bool(forward and forward["proto"] in {"http", "https"} and
                STATE.slots.get(forward["slot_id"], {}).get("status") not in {None, "revoked"})


async def _serve_website(request: Request) -> Response:
    view = WEB_VIEWS.get(request)
    if view is None:
        return Response("Open this site again from the dashboard.", status_code=410)
    forward = STATE.forwards.get(view.forward_id)
    if not _web_target(forward) or forward.get("revision", 0) != view.revision:
        return Response(status_code=410)
    reply = view.authorize(request)
    if reply is not None:
        return reply
    if request.method not in {"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"}:
        return Response(status_code=405)
    raw = request.scope.get("raw_path") or quote(request.url.path).encode("ascii")
    query = request.scope.get("query_string", b"")
    path = raw + (b"?" + query if query else b"")
    try:
        runtime = STATE.fwd_rt[view.forward_id]
        return await view.website.fetch(forward.copy(), runtime.password, request, path)
    except Exception:
        return JSONResponse({"detail": _error_detail("open_website")}, status_code=502)


@app.get("/proxy/{fwd_id}")
@app.get("/proxy/{fwd_id}/{path:path}")
async def open_website(fwd_id: str, request: Request, path: str = "") -> Response:
    _require_auth(request)
    forward = STATE.forwards.get(fwd_id)
    if not _web_target(forward):
        raise HTTPException(404, "website_unavailable")
    return WEB_VIEWS.start(request, forward, _client_origin(), _view_owner(request), path)
