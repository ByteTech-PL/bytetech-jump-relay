# ByteTech Jump Relay

> Polski: [README.pl.md](README.pl.md)

A self-contained, **multi-arch (`linux/amd64` & `linux/arm64`)** Docker container for fast, resilient **reverse SSH tunneling** from remote **Windows, Linux, and macOS** hosts behind NAT, nested RDP, or strict firewalls — **no Cloudflare account, no API keys, and zero third-party binaries on the target machine**.

Version **2.5.1** includes an authenticated Web UI with a **Windows / Linux & macOS** command switcher, dynamic tunnel slots with per-slot **Ed25519** keys, automatic reconnect, a real remote **`KILL`** switch (token & key revocation that stops remote reconnect loops), a built-in **SOCKS5 → local TCP port forwarder**, and native **Apple Silicon (M1–M4) / ARM64** Docker support.

- [Published Docker Hub tags](https://hub.docker.com/r/szqub/bytetech-jump-relay/tags) for `linux/amd64` and `linux/arm64`
- **Web UI:** `http://127.0.0.1:8090` and ephemeral HTTPS `https://<random>.trycloudflare.com`
- **Repository:** `ByteTech-PL/bytetech-jump-relay`

---

## Upgrading to 2.5.1

Export your profile **before** ending slots or recreating the container. A new export includes only slots that have not been revoked and their forwards. Forward passwords live in memory until you save them in an encrypted profile. Keep the profile passphrase separate from the dashboard password.

Existing `.btjr` files retain their format. Confirm the operator password for both preview and restore. The browser WinRM console now requires a trusted HTTPS listener. Check the destination name and port on existing entries.

## Session profiles

- Select **PL** or **EN** at sign-in or in the dashboard header. The browser remembers the selection.
- Open **Profiles → Save and export**. Confirm the operator password and choose a different, long profile passphrase (at least 12 characters). **Save locally** stores an encrypted copy in this browser at the current panel address. **Export .btjr** downloads a portable file. Saved copies can be downloaded or deleted later.
- A snapshot includes non-revoked slots and their forwards, protocols, destination hosts and ports, usernames and forwarding passwords currently held in memory. It excludes the panel password, login sessions, SSH keys, tokens and live connections.
- Select **Profiles → Open and import**. Choose a saved copy or a file, enter the profile passphrase and confirm your operator password. Check the destinations in the preview. Enter the operator password again and select **Restore**. Import only trusted files.
- Fresh slots get new credentials. Local ports may change. Run the new client commands for fresh slots. If the exact configuration is still present after a restart, restore only fills missing passwords in memory. Conflicting configurations are rejected.
- Export before switching computers, Quick Tunnel addresses or ports, or recreating a container. Local copies are scoped to one browser and origin. Clearing site data removes them. Use HTTPS or loopback. Changing the operator password does not change existing file passphrases.
- The Relay server encrypts and decrypts profiles in memory. BTJR1 uses AES-256-GCM with a fresh random 96-bit nonce, PBKDF2-HMAC-SHA256 with 600,000 iterations and a random 128-bit salt. Files are limited to 128 KiB. There is no passphrase recovery. Copies can restore configurations even after a session is ended. Protect them and delete obsolete ones.
- Windows, Linux, Apple and GitHub icons are from [Font Awesome Free 6.7.2](https://fontawesome.com/license/free). See [license and attribution](static/brand/Font-Awesome-LICENSE.txt).

## 1. How It Works (Architecture)

All transport runs over **WebSocket over TLS (`wss://`)** through a free ephemeral Cloudflare Quick Tunnel — so it works even on networks where outbound TCP `22` is blocked and only HTTPS (`443`) is allowed.

```text
Remote Host (zero external binaries)
  ├─ Windows: PowerShell 5.1 / 7+ -> C# BtWssTcpProxy (ClientWebSocket, TLS 1.2+) + ssh.exe
  └─ Linux / macOS: Bash -> python3 stdlib RFC 6455 WSS ProxyCommand + ssh
        │
        │  wss://<random>.trycloudflare.com/ws/<slot_id>?token=<token>
        ▼
Cloudflare Edge (Quick Tunnel, no account required)
        │
        ▼
Docker Container: bytetech-jump-relay
  ├─ cloudflared (creates tunnel -> http://127.0.0.1:8080)
  ├─ FastAPI app.py (:8080)
  │    ├─ Authenticated Web UI (signed HttpOnly, SameSite=Strict cookie)
  │    ├─ Client script generator /s/<grant> + liveness endpoint /api/slot-alive/<token>
  │    ├─ Binary WebSocket <-> TCP 127.0.0.1:2222 bridge
  │    ├─ Slot manager (Ed25519 keys, dynamic authorized_keys, remote KILL)
  │    └─ Built-in SOCKS5 forwarder (127.0.0.1:14032–14049)
  └─ OpenSSH sshd (127.0.0.1:2222, user relay, ForceCommand /sbin/nologin)
        │
        ▼
Local Ports on Your Host (127.0.0.1 only)
  ├─ 127.0.0.1:8090          -> Web UI
  ├─ 127.0.0.1:11080         -> Slot 1 SOCKS5 alias (14000)
  ├─ 127.0.0.1:14000–14031   -> 8 slots × 4 ports (SOCKS5, RDP, WinRM, SSH)
  └─ 127.0.0.1:14032–14049   -> Built-in SOCKS5 -> local TCP port forwarder
```

### What Happens on the Remote Linux / macOS Host (`/sh/<grant>`)
1. Checks built-in `ssh`, `curl`, and `python3` (zero `pip` packages, zero external downloads).
2. Creates a private temporary directory (0700). The key, host verification file, session settings and helper have mode 0600. The client reads its session addresses from these files and removes the directory on exit, interruption or termination.
3. Writes an embedded pure-stdlib **RFC 6455 WebSocket-over-TLS** `ProxyCommand` (`ws_proxy.py`, TLS 1.2+ with certificate and hostname verification, handles `Ping`/`Pong` and `ssl.SSLSocket.pending()`).
4. Detects OS (`uname -s`): on **macOS (`Darwin`)**, forwards **Screen Sharing / VNC (`127.0.0.1:5900`)** on the slot's `rdp` port; on **Linux**, forwards `127.0.0.1:3389`. Dynamic `SOCKS5`, `WinRM`, and `SSH` (`22`) are forwarded identically.
5. Loops with auto-reconnect (3–15s backoff), checking `GET /api/slot-alive/<token>` — exits cleanly on `401` after remote **`KILL`**.

### What Happens on the Remote Windows Host (`/s/<grant>`)
1. Forces **TLS 1.2+** (works around older Windows Server / PowerShell 5.1 defaulting to TLS 1.0).
2. When running elevated (Administrator), checks/starts the **WinRM** service and sets `LocalAccountTokenFilterPolicy = 1` (enables WinRM for local administrator accounts).
3. Compiles an in-memory **C# 5** `BtWssTcpProxy` class (compatible with both Windows PowerShell 5.1 and PowerShell 7+), bridging a local loopback port to `wss://<host>/ws/<slot_id>?token=<token>` via `ClientWebSocket`.
4. Writes the slot's ephemeral **Ed25519** private key to `%TEMP%\bt_relay_<id>.key` with a restricted ACL (`icacls`) readable only by the current user.
5. Launches built-in `ssh.exe` with `ExitOnForwardFailure=yes`, `ServerAliveInterval=10`, `ServerAliveCountMax=2`, and four reverse forwards (`SOCKS5`, `RDP`, `WinRM`, `SSH`).
6. The PowerShell process checks the slot over HTTPS before reconnecting. It uses the system trust policy, does not follow redirects and keeps the status address in memory.
   - `200 OK` → retries with backoff (3–15s); the server automatically clears stale `sshd` sessions holding that slot's ports;
   - `401 Unauthorized` (operator clicked **`KILL`**) → exits the loop, stops the proxy, and deletes the temporary key in `finally`.

---

## 2. Quick Start

### Option A — `docker compose` (recommended)

Run from the repository root. Export your profile before upgrading.

```powershell
docker compose up -d --build
docker compose ps
```

If the image tag in Compose is published, you can use `docker compose pull` and `docker compose up -d --no-build` to skip the build.

### Option B — `docker run`

Use a published 2.5.1 image or build it locally with `docker compose build`. To use your own settings, include `--env-file .env` in `docker run`.

```powershell
docker network create --driver bridge --opt com.docker.network.bridge.enable_icc=false --opt com.docker.network.bridge.host_binding_ipv4=127.0.0.1 jump-relay-only
docker run -d --name bytetech-jump-relay `
  --network jump-relay-only `
  --restart unless-stopped `
  -p 127.0.0.1:8090:8080 `
  -p 127.0.0.1:11080:14000 `
  -p 127.0.0.1:14000-14049:14000-14049 `
  szqub/bytetech-jump-relay:2.5.1

docker ps --filter name=bytetech-jump-relay
```

Create the standalone bridge once. Compose creates a dedicated bridge automatically. Use a Docker installation that enforces bridge isolation and loopback-only publishing (Docker Engine 28 or newer).

| Source | Expected access |
|---|---|
| Operator on the Docker host | Dashboard and published ports through host loopback |
| Authorized remote client | Assigned slot over a verified connection |
| Other container | No direct access across the bridge |
| Other LAN computer | No access to the host's local ports |

Keep the relay off shared and host networks. Local processes and Docker administrators are privileged. Export an encrypted profile and keep the previous image and Compose file before upgrading. Recreating the container interrupts sessions. Check the dashboard and port bindings after recreation, then reconnect clients. If rollback is needed, restore the previous image while retaining network isolation.

### Configuration (`.env`, optional)
Copy `.env.example` to `.env` to override defaults:

| Variable | Default | Description |
|---|---|---|
| `RELAY_UI_PASSWORD` | random, stored in `/run/relay/ui-password` | Operator password for the Web UI |
| `ENABLE_CLOUDFLARED` | `true` | Automatically start an ephemeral `*.trycloudflare.com` tunnel |
| `RELAY_PUBLIC_URL` | Quick Tunnel address | Custom HTTPS origin without a path. Set with `ENABLE_CLOUDFLARED=false`. |
| `RELAY_WEB_DOMAIN` | empty | Separate domain for remote website tabs. Requires wildcard DNS and TLS. |
| `SESSION_SECRET` | random (`/data/.session_secret`) | Secret used to sign session cookies |

Set `RELAY_UI_PASSWORD` before starting the container. If left empty, each start creates a new password in `/run/relay/ui-password`, readable only by the container administrator (0600). Read it privately or set a persistent value in the local `.env` and recreate the container. Keep this file out of diagnostics. Allow time for DNS propagation when the Quick Tunnel address changes.

Use a unique, randomly generated operator password. Sign-in, profile export, preview and restore share one retry budget. Repeated failed confirmations trigger a temporary pause per client and across the relay process. Check the wait time on the dashboard or the HTTP 429 Retry-After header. Successful verification clears the client's failures. Limits reset when the service restarts.

---

## 3. Operator Workflow

1. Open **`http://127.0.0.1:8090`** and sign in. The dashboard shows the current Quick Tunnel address.
2. In **Sloty tuneli**, enter an optional label (e.g. `Client-DC01`) and click **`+ Nowy slot`**.
3. Choose the OS on the slot card. Copy the command from the signed-in dashboard. The download grant expires after five minutes. Copy a fresh command if it expires. Use a fresh PowerShell session on Windows. Linux and macOS require `ssh`, `curl` and `python3`.
   Downloads and connections require HTTPS and WSS with a trusted certificate for the configured hostname. For a private CA, install the approved certificate in the trust stores used by the OS, curl and Python. Check the hostname and certificate chain on errors. The local HTTP dashboard alone cannot issue a client download.
4. Within seconds the slot turns **`ONLINE`**, displaying client IP, uptime, `RX / TX` bytes, and live local ports (click any chip to copy `127.0.0.1:<port>`).
5. To immediately revoke access (even if a terminal was left open on the remote host), click **`KILL`** on the slot (or **`Kill All`** in the top bar):
   - invalidates the slot token,
   - removes its public key from `authorized_keys`,
   - closes active WebSockets and kills any `sshd` child process holding its ports,
   - records the revocation before draining network connections and closes attached forwards within a shared cleanup deadline,
   - causes the remote script to receive `401` from `/api/slot-alive/<token>`, terminate cleanly, and delete its temporary key.

---

## 4. Port Map (Bound to `127.0.0.1` Only)

| Port / Range | Purpose |
|---|---|
| `127.0.0.1:8090` | Web UI & REST/WS API (`FastAPI`) |
| `127.0.0.1:11080` | Convenience SOCKS5 alias → Slot 1 (`14000`) |
| `127.0.0.1:14000–14003` | Slot 1: `SOCKS5` (`14000`), `RDP` (`14001`), `WinRM` (`14002`), `SSH` (`14003`) |
| `127.0.0.1:14004–14007` | Slot 2: `SOCKS5` (`14004`), `RDP` (`14005`), `WinRM` (`14006`), `SSH` (`14007`) |
| `…` | Up to 8 concurrent slots (`14000 + i×4` for `i = 0..7`) |
| `127.0.0.1:14028–14031` | Slot 8: `SOCKS5` (`14028`), `RDP` (`14029`), `WinRM` (`14030`), `SSH` (`14031`) |
| `127.0.0.1:14032–14049` | Built-in SOCKS5 → local TCP port forwarder (18 ports) |

### Direct Connections to the Slot 1 Host
- **RDP:** `mstsc /v:127.0.0.1:14001`
- **WinRM:** `Enter-PSSession -ComputerName 127.0.0.1 -Port 14002 -Credential (Get-Credential)`
- **SSH:** `ssh -p 14003 user@127.0.0.1`

---

## 5. Reaching the Entire Remote Network via SOCKS5

The Slot 1 SOCKS5 port (`127.0.0.1:14000` and alias `127.0.0.1:11080`) forwards TCP traffic to **any host reachable from the remote machine** (no auth, loopback-only on your host).

- **Browser (web consoles, BMC/IPMI/IMM, NAS, firewalls):**
  - FoxyProxy / ZeroOmega: `SOCKS5`, host `127.0.0.1`, port `11080` (or `14000`),
  - or launch an isolated Edge window without touching your main profile:
    ```powershell
    Start-Process msedge "--proxy-server=socks5://127.0.0.1:11080 --user-data-dir=$env:TEMP\edge-proxy"
    ```
- **SSH clients (e.g. Electerm):** set Proxy to `socks5://127.0.0.1:11080` (or `14000`).
- **Quick `curl.exe` test (remote DNS resolution):**
  ```powershell
  curl.exe --fail --socks5-hostname 127.0.0.1:11080 https://service.example.invalid
  ```

### Non-SOCKS5 Clients (RDP / WinRM / SSH to Other Hosts)
Under **Service forwarding**, select the slot and enter a remote address. The label, username and password are optional.

1. Choose **+ Add host**. Each row has one local port and one active service. The initial setting is RDP (3389). Switch to WinRM HTTPS (5986), SSH (22), HTTP (80) or HTTPS (443) in the Service column. For web services, **WWW** opens the site in a new tab with its own address.
2. Select the pencil to change ports or add up to five named services. Close active connections before changing destinations. For simultaneous services, use separate entries.
   Saved custom services appear under **From other hosts** in other rows, including new ones. Selecting one copies only its name, protocol and port. Local names take precedence. Each copy can be edited independently and remains available while at least one active host has it.
3. Leave the password blank to keep it or select the removal option. Changes to the host, slot or user require re-entering the password or removing it. Existing encrypted copies remain unchanged. Export a fresh profile after editing.
   Account names may contain letters, numbers, internal spaces and the characters `._+@\-`. Local names, `DOMAIN\user` and `user@example.org` are supported. Do not start a name with a hyphen. Review the account next to each destination before restoring a profile. Edit invalid saved names before using a connection file.
4. Hover or focus an icon for its description. Copying a client command is separate from copying a command containing credentials. The last column reports connection status and latency, not login success. Focus the dot for details of the last measurement and previous error. Clicking an address copies its port too.

A standalone PowerShell/.NET alternative is also included in [`proxy-fwd.ps1`](proxy-fwd.ps1):
```powershell
.\proxy-fwd.ps1 192.168.10.20 3389 23390 -ProxyPort 11080
# in another window: mstsc /v:127.0.0.1:23390
```

> **ICMP (`ping`):** SOCKS5 carries TCP only. To ping internal hosts, run `ping` inside a WinRM session on the slot host (`127.0.0.1:14002`).

### Opening websites

The local HTTP dashboard opens each tab under a distinct `*.localhost` name. Use a browser that resolves these names locally. The one-time link expires after 30 seconds. Each tab has its own 15-minute session. Reopen it from the dashboard after an edit, slot closure or sign-out.

For a remote dashboard, configure `RELAY_PUBLIC_URL` and a separate `RELAY_WEB_DOMAIN` such as `sites.example.net`. Route `*.sites.example.net` through your trusted HTTPS reverse proxy to the same service, preserving Host and forwarding the HTTPS scheme. Keep the website domain separate from the dashboard and its parent. A single Quick Tunnel hostname cannot serve separate origins. Without this configuration the remote WWW control is unavailable.

The relay keeps each site's cookies in memory for that session. Saved web credentials are used only over HTTPS with a verified certificate for the destination. Sites that require JavaScript access to cookies, external sign-in or redirects across hosts may require separate access.

---

## 6. Troubleshooting

### WinRM in the browser

The browser console requires WinRM over HTTPS, a trusted certificate matching the destination hostname or IP address, NTLM and message encryption. Enter a name on the certificate. For a private CA, mount an approved CA bundle read-only and set `SSL_CERT_FILE` to its path inside the container. New WinRM entries use port 5986. Existing profiles keep their saved ports. If an entry used HTTP, select the port of an active HTTPS listener. Changing the port alone does not configure a certificate on the destination.

Copied WinRM commands omit the saved password. The native client validates the certificate against the address it receives. Use the browser console to verify the destination name through a local forward. Keep certificate verification enabled.

### Remote Windows is missing `ssh.exe`
On the remote host (as Administrator):
```powershell
Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0
```

---

## 7. Security Model

**Browser SSH console.** Select SSH, save the destination, then open Edit. Obtain the OpenSSH `SHA256:` fingerprint of the server host key from its administrator through an independent channel. Paste it for the displayed host and port. The console checks it before login. An unknown or changed key stops the connection. For rotation, verify the replacement independently before editing it. Empty the field to remove trust. Each forward keeps its own trusted ports. Moving to a different host or slot clears them. Existing entries and newly imported profiles need registration.

- **No shell access for the tunnel user:** `relay` is locked with `ForceCommand /sbin/nologin`, `PermitTTY no`, `PasswordAuthentication no`, and `PermitOpen none` — reverse forwarding only (`AllowTcpForwarding remote`).
- **Unlocked `/etc/shadow` field (`*`):** required by OpenSSH 10.x with `UsePAM no` so public-key authentication works properly (password login remains disabled).
- **Per-slot isolation with `permitlisten`:** every slot gets its own **Ed25519** keypair and `no-pty,no-agent-forwarding,no-X11-forwarding,no-user-rc,permitlisten="0.0.0.0:<port>"` scoped strictly to its 4 assigned ports.
- **Loopback-only host exposure:** all published container ports bind exclusively to `127.0.0.1`.
- **OpenSSH resilience:** `PerSourcePenalties no` prevents banning `127.0.0.1` after internet scanner noise hits the tunnel; `ClientAliveInterval 10` / `ClientAliveCountMax 2` and explicit stale-`sshd` cleanup prevent `port already in use` errors on reconnect.
- **Authenticated management UI:** management endpoints require a signed cookie (`HttpOnly`, `SameSite=Strict`, `Secure` over HTTPS); passwords and tokens are compared using `hmac.compare_digest`.
- **Minimal remote footprint:** private keys are written only to a user-scoped temp file (`icacls`) and deleted in `finally` on exit or remote `KILL`.

---

## 8. API Overview

The dashboard accepts up to 16 KiB per form, 160,000 bytes for a profile request and 8 MiB per website upload. The server allows 30 seconds to receive a body. Use a smaller request after HTTP 413, retry after HTTP 408 or wait for the period specified by the Retry-After header when the service returns HTTP 503.

Website responses have an 8 MiB transfer limit and a 16 MiB decoded limit. The relay accepts uncompressed, gzip and deflate responses. An unsupported or oversized response returns HTTP 502. A transfer that exceeds 20 seconds, including the wait for a transfer slot, returns HTTP 504.

The profile API requires the current dashboard password in the `operator` field on save, preview and restore. Existing `.btjr` files retain their format.

For dashboard requests that change state, including sign-in and sign-out, send an `Origin` matching the dashboard scheme, host and port. The browser does this automatically. Interactive browser sessions use the same check. Native slot connections use their own token. Behind a reverse proxy, preserve `Host` and set `FORWARDED_ALLOW_IPS` to the IP addresses of trusted proxies only.

- `GET /api/health` — container & `cloudflared_url` status (public)
- `POST /api/login` / `POST /api/logout` / `GET /api/me` — operator session
- `GET /api/status` — relay, slots, and tunnel telemetry (auth required)
- `GET /api/slots` / `POST /api/slots` / `DELETE /api/slots/{id}` — slot lifecycle
- `POST /api/slots/{id}/kill` / `POST /api/kill-all` — instant remote revocation
- `GET /api/forwards` / `POST /api/forwards` / `PATCH /api/forwards/{id}` / `DELETE /api/forwards/{id}` — SOCKS5 port forwarder
- `GET /s/{grant}` / `GET /sh/{grant}` — Windows PowerShell & Linux/macOS Bash client scripts
- `GET /api/slot-alive/{token}` — token liveness check (`200` / `401`)
- `WS /ws/{slot_id}?token=...` — binary WebSocket ↔ `sshd` (`127.0.0.1:2222`) bridge

---

## 9. Shutdown

```powershell
docker compose down
# or with docker run:
docker rm -f bytetech-jump-relay
```
Stopping the container terminates `cloudflared` and immediately closes the ephemeral public URL.

## License

[MIT](LICENSE)
