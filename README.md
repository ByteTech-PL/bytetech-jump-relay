# Reverse SSH Relay (Cloudflare Quick Tunnel)

Samodzielny kontener Docker do szybkiego zestawiania **reverse SSH** (RDP + WinRM + SOCKS5 + SSH) ze zdalnego Windowsa stojącego za NAT-em, zagnieżdżonym RDP lub firewallem — **bez konta Cloudflare, bez kluczy API, bez Tailscale i bez instalowania plików na zdalnej maszynie**.

- **Docker Hub:** `szqub/reverse-ssh-relay-cf:latest`
- **Architektura:** `PowerShell (.NET ClientWebSocket + ssh.exe)` → `wss://<losowy>.trycloudflare.com/ws` → `cloudflared` → `ws_bridge.py` (`127.0.0.1:8080`) → `sshd` (`127.0.0.1:2222`) → porty `127.0.0.1` na Twoim komputerze.

## 1. Szybki start (jedna komenda)

### Opcja A — `docker run` (Slot 1)
```powershell
docker run -d --name reverse-ssh-relay-cf `
  -p 127.0.0.1:11080:1080 `
  -p 127.0.0.1:13389:13389 `
  -p 127.0.0.1:15985:15985 `
  -p 127.0.0.1:12222:12222 `
  szqub/reverse-ssh-relay-cf:latest

docker logs reverse-ssh-relay-cf
```

### Opcja B — `docker compose` (Sloty 1, 2 i 3 równolegle)
```powershell
docker compose pull
docker compose up -d
docker logs reverse-ssh-relay-cf
```
*(Aby zbudować lokalnie ze źródeł: `docker compose up -d --build`. Aby ustawić stałe hasło zamiast losowego, skopiuj `.env.example` do `.env` i uzupełnij `RELAY_PASS=...`.)*

W logach pojawią się:
- tymczasowy adres strony z gotowcami: `https://<losowy>.trycloudflare.com`,
- gotowe polecenia dla **Slotów 1 / 2 / 3**,
- login i hasło użytkownika **`relay`**.

> **Uwaga:** po pierwszym uruchomieniu propagacja DNS dla nowej subdomeny `*.trycloudflare.com` w Cloudflare może czasem zająć kilkadziesiąt sekund.

## 2. Na zdalnym Windowsie (za RDP / NAT / firewallem)

Otwórz PowerShell (najlepiej jako Administrator — wtedy skrypt sam włączy też WinRM i ustawi `LocalAccountTokenFilterPolicy = 1` dla kont lokalnych) i wklej polecenie ze strony `https://<losowy>.trycloudflare.com`:

```powershell
irm https://<losowy>.trycloudflare.com/ps1 | iex
```

**Wariant awaryjny** (starszy Windows Server / problemy z TLS lub certyfikatem CA):
```powershell
(curl.exe -sk https://<losowy>.trycloudflare.com/ps1) -join "`n" | iex
```

Wpisz hasło użytkownika `relay` z logów kontenera i zostaw okno otwarte. Dla 2. i 3. maszyny równolegle użyj `/ps2` lub `/ps3`.

## 3. Połączenie u Ciebie (`127.0.0.1`)

| Usługa | Slot 1 (`/ps1`) | Slot 2 (`/ps2`) | Slot 3 (`/ps3`) |
|---|---|---|---|
| **RDP** | `mstsc /v:127.0.0.1:13389` | `127.0.0.1:23389` | `127.0.0.1:33389` |
| **WinRM** | `127.0.0.1:15985` | `127.0.0.1:25985` | `127.0.0.1:35985` |
| **SOCKS5** | `127.0.0.1:11080` | `127.0.0.1:21080` | `127.0.0.1:31080` |
| **SSH** | `127.0.0.1:12222` | `127.0.0.1:22222` | `127.0.0.1:32222` |

Przykład sesji WinRM na hoście ze Slotu 1:
```powershell
Enter-PSSession -ComputerName 127.0.0.1 -Port 15985 -Credential (Get-Credential)
```

## 4. Proxy SOCKS5 — dostęp do całej sieci za zdalnym hostem

Każdy slot wystawia dynamiczne proxy SOCKS5 (`127.0.0.1:11080` / `21080` / `31080`, bez loginu/hasła):

- **Osobne okno Edge przez proxy (nie dotyka głównego profilu):**
  ```powershell
  Start-Process msedge "--proxy-server=socks5://127.0.0.1:11080 --user-data-dir=$env:TEMP\edge-proxy"
  ```
- **FoxyProxy / ZeroOmega / Electerm:** typ `SOCKS5`, host `127.0.0.1`, port `11080`.
- **Szybki test `curl.exe` (DNS rozwiązywany po stronie zdalnego hosta):**
  ```powershell
  curl.exe -k --socks5-hostname 127.0.0.1:11080 https://192.168.x.y
  ```

### RDP / WinRM / SSH do *innych* hostów w tamtej sieci (`proxy-fwd.ps1`)

`mstsc` i `Enter-PSSession` nie obsługują SOCKS5 natywnie. Użyj dołączonego skryptu `proxy-fwd.ps1` (czysty PowerShell/.NET, zero zależności):

```powershell
# RDP do innego hosta za Slotem 1
.\proxy-fwd.ps1 192.168.100.50 3389 23390
# w drugim oknie:
mstsc /v:127.0.0.1:23390

# WinRM do innego hosta za Slotem 1
.\proxy-fwd.ps1 192.168.100.50 5985 25990
# w drugim oknie:
Enter-PSSession -ComputerName 127.0.0.1 -Port 25990 -Credential (Get-Credential)

# SSH do innego hosta za Slotem 1
.\proxy-fwd.ps1 192.168.100.50 22 22220
# w drugim oknie:
ssh -p 22220 user@127.0.0.1
```
*(Jeśli pominiesz 3. argument, skrypt sam dobierze wolny lokalny port. Dla Slotu 2/3 dodaj `-ProxyPort 21080` lub `-ProxyPort 31080`.)*

> **ICMP (`ping`):** protokół SOCKS5 nie przenosi ICMP — działają usługi TCP (RDP, WinRM, SSH, HTTPS, SMB, SQL). Do pingowania hostów w tamtej sieci użyj sesji WinRM na hoście ze Slotu 1 (`127.0.0.1:15985`).

## 5. Rozwiązywanie problemów z WinRM (`TrustedHosts`)

Jeśli `Enter-PSSession` na Twoim Windowsie zwróci błąd `TrustedHosts` dla `127.0.0.1`, uruchom raz w PowerShellu jako Administrator:
```powershell
Set-Item WSMan:\localhost\Client\TrustedHosts -Value "127.0.0.1" -Concatenate -Force
```
Jeśli lokalny provider `WSMan:` nie odpowiada, dopisz `127.0.0.1` bezpośrednio do wartości `trusted_hosts` w kluczu rejestru `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Client`.

## 6. Bezpieczeństwo

- Konto `relay` w kontenerze ma `ForceCommand /sbin/nologin` i `PermitOpen none` — służy wyłącznie do reverse port forwarding (`AllowTcpForwarding remote`).
- Wszystkie przekierowane porty na hoście są bindowane wyłącznie na **`127.0.0.1`**.
- `PerSourcePenalties no` zapobiega blokowaniu `127.0.0.1` przez OpenSSH 9.9 po skanach trafiających z internetu przez tunel.
- `ClientAliveInterval 15` / `ClientAliveCountMax 2` zwalnia porty po zerwanej sesji po ~30 s.
- Strona główna nie zawiera haseł.

## 7. Wyłączenie

```powershell
docker compose down
# lub przy docker run:
docker rm -f reverse-ssh-relay-cf
```
Zatrzymanie kontenera automatycznie kończy proces `cloudflared` i zamyka tymczasowy adres w internecie.

## Licencja

[MIT](LICENSE)
