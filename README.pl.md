# ByteTech Jump Relay

> English: [README.md](README.md)

Samodzielny, **wieloarchitekturowy (`linux/amd64` i `linux/arm64`)** kontener Docker do szybkiego i stabilnego zestawiania **tuneli wstecznych (reverse SSH)** ze zdalnych hostów **Windows, Linux i macOS** stojących za NAT-em, zagnieżdżonym RDP lub firewallem — **bez konta Cloudflare, bez kluczy API i bez pobierania binarek na maszynie docelowej**.

Wersja **2.5.1** zawiera panel WWW chroniony logowaniem z przełącznikiem **`Windows (PS)` / `Linux / macOS`**, dynamiczne sloty z osobnymi kluczami **Ed25519**, auto-reconnect, zdalny **`KILL`** (cofający token i klucz po stronie serwera), wbudowany forwarder **SOCKS5 → lokalne porty TCP** oraz natywną obsługę **Apple Silicon (M1–M4) / ARM64**.

- [Wydania w Docker Hub](https://hub.docker.com/r/szqub/bytetech-jump-relay/tags) dla `linux/amd64` i `linux/arm64`
- **Panel WWW:** `http://127.0.0.1:8090` oraz tymczasowy HTTPS `https://<losowy>.trycloudflare.com`
- **Repozytorium:** `ByteTech-PL/bytetech-jump-relay`

---

## Aktualizacja do 2.5.1

Wyeksportuj profil **przed** zakończeniem slotów lub odtworzeniem kontenera. Nowy eksport obejmuje tylko sloty, którym nie cofnięto dostępu, i ich przekierowania. Hasła przekierowań są przechowywane w pamięci. Zapisz je w zaszyfrowanym profilu i użyj dla niego innego hasła niż do panelu.

Istniejące pliki `.btjr` zachowują format. Potwierdź hasło operatora przy podglądzie i ponownie przy przywracaniu profilu. Konsola WinRM w przeglądarce wymaga teraz HTTPS z zaufanym certyfikatem. Sprawdź nazwę i port hosta w istniejących wpisach.

## Profile sesji

- Wybierz **PL** lub **EN** na ekranie logowania lub w nagłówku panelu. Wybrany język zostaje w tej przeglądarce.
- Wybierz **Profile → Zapis i eksport**. Potwierdź hasło operatora i podaj inne, długie hasło profilu (minimum 12 znaków). **Zapisz lokalnie** umieszcza zaszyfrowaną kopię w przeglądarce pod obecnym adresem panelu. **Eksportuj .btjr** pobiera przenośny plik. Kopię z listy można później pobrać lub usunąć.
- Zapis obejmuje niezakończone sloty i ich przekierowania, protokoły, hosty, porty docelowe, loginy oraz hasła dostępne w pamięci forwardera w momencie zapisu. Nie przenosi hasła panelu, sesji logowania, kluczy SSH, tokenów ani aktywnych połączeń.
- Wybierz **Profile → Otwórz i importuj**. Wskaż kopię lub plik, wpisz hasło profilu i potwierdź hasło operatora. Sprawdź podgląd hostów. Wpisz ponownie hasło operatora i wybierz **Przywróć**. Otwieraj wyłącznie zaufane kopie.
- Nowe sloty dostają świeże dane dostępowe. Lokalne porty mogą się zmienić. Ponownie uruchom polecenia klienta dla nowych slotów. Przy identycznej konfiguracji po restarcie można uzupełnić brakujące hasła w pamięci. Przy konflikcie panel odmawia nadpisania konfiguracji.
- Przed zmianą komputera, adresu Quick Tunnel, portu albo odtworzeniem kontenera wyeksportuj plik. Kopia lokalna jest przypisana do przeglądarki i adresu, a wyczyszczenie danych witryny ją usuwa. Profil wymaga HTTPS lub adresu pętli zwrotnej. Zmiana hasła operatora nie zmienia hasła już zapisanego pliku.
- Serwer Relay szyfruje i odszyfrowuje profile w pamięci. Format BTJR1 używa AES-256-GCM z unikatowym losowym nonce 96 bitów, PBKDF2-HMAC-SHA256 z 600 000 iteracji oraz losowej soli 128 bitów. Limit pliku to 128 KiB. Hasła profilu nie można odzyskać. Kopia może odtworzyć konfigurację nawet po zakończeniu sesji. Zadbaj o jej ochronę i usuń niepotrzebne kopie.
- Ikony Windows, Linux, Apple i GitHub pochodzą z [Font Awesome Free 6.7.2](https://fontawesome.com/license/free). [Licencja i autorstwo](static/brand/Font-Awesome-LICENSE.txt).

## 1. Jak to działa (architektura)

Cały ruch idzie jako **WebSocket over TLS (`wss://`)** przez darmowy, tymczasowy Cloudflare Quick Tunnel — działa więc także w sieciach, gdzie wychodzący port TCP `22` jest zablokowany, a jedyną otwartą drogą jest HTTPS (`443`).

```text
Zdalny host (bez zewnętrznych binarek)
  ├─ Windows: PowerShell 5.1 / 7+ -> C# BtWssTcpProxy (ClientWebSocket, TLS 1.2+) + ssh.exe
  └─ Linux / macOS: Bash -> python3 stdlib RFC 6455 WSS ProxyCommand + ssh
        │
        │  wss://<losowy>.trycloudflare.com/ws/<slot_id>?token=<token>
        ▼
Cloudflare Edge (Quick Tunnel, bez konta)
        │
        ▼
Kontener Docker: bytetech-jump-relay
  ├─ cloudflared (tworzy tunel -> http://127.0.0.1:8080)
  ├─ FastAPI app.py (:8080)
  │    ├─ Panel WWW z logowaniem (podpisane cookie HttpOnly, SameSite=Strict)
  │    ├─ Generator skryptu klienta /s/<grant> + kontrola /api/slot-alive/<token>
  │    ├─ Mostek binarny WebSocket <-> TCP 127.0.0.1:2222
  │    ├─ Manager slotów (klucze Ed25519, dynamiczny authorized_keys, zdalny KILL)
  │    └─ Wbudowany forwarder SOCKS5 (127.0.0.1:14032–14049)
  └─ OpenSSH sshd (127.0.0.1:2222, użytkownik relay, ForceCommand /sbin/nologin)
        │
        ▼
Porty na Twoim hoście (wyłącznie 127.0.0.1)
  ├─ 127.0.0.1:8090          -> Panel WWW
  ├─ 127.0.0.1:11080         -> Alias SOCKS5 dla Slotu 1 (14000)
  ├─ 127.0.0.1:14000–14031   -> 8 slotów × 4 porty (SOCKS5, RDP, WinRM, SSH)
  └─ 127.0.0.1:14032–14049   -> Forwarder SOCKS5 -> wybrane IP:port za tunelem
```

### Co dzieje się na zdalnym hoście Linux / macOS (`/sh/<grant>`)
1. Sprawdza obecność wbudowanych narzędzi `ssh`, `curl` i `python3` (zero pakietów `pip`, zero zewnętrznych binarek).
2. Tworzy prywatny katalog tymczasowy (0700). Klucz, wpis zaufanego hosta, ustawienia sesji i skrypt pomocniczy mają uprawnienia 0600. Klient odczytuje adresy sesji z prywatnych plików i usuwa katalog po zakończeniu pracy lub przerwaniu procesu.
3. Generuje w nim czyste stdlib proxy **RFC 6455 WebSocket over TLS** (`ws_proxy.py`, TLS 1.2+ z weryfikacją certyfikatu i nazwy hosta, obsługa `Ping`/`Pong` oraz `ssl.SSLSocket.pending()`).
4. Wykrywa system (`uname -s`): na **macOS (`Darwin`)** na porcie `rdp` slotu przekierowuje **Screen Sharing / VNC (`127.0.0.1:5900`)**; na **Linuxie** `127.0.0.1:3389`. Dynamiczny `SOCKS5`, `WinRM` i `SSH` (`22`) działają tak samo.
5. Działa w pętli auto-reconnect (backoff 3–15 s), sprawdzając `GET /api/slot-alive/<token>` — po zdalnym **`KILL`** (`401`) sam kończy pracę i sprząta pliki tymczasowe.

### Co dzieje się po uruchomieniu 1-linera na Windowsie klienta (`/s/<grant>`)
1. Skrypt wymusza **TLS 1.2+** (omija domyślny TLS 1.0 w starszych Windows Server / PowerShell 5.1).
2. Jeśli działa z uprawnieniami Administratora, sprawdza/uruchamia usługę **WinRM** i ustawia `LocalAccountTokenFilterPolicy = 1` (umożliwia zdalny WinRM dla kont lokalnych).
3. Kompiluje w pamięci klasę C# 5 **`BtWssTcpProxy`** (zgodną z PowerShell 5.1 i PowerShell 7+), która wystawia lokalny socket loopback i tuneluje strumień TCP przez `ClientWebSocket` do `wss://<host>/ws/<slot_id>?token=<token>`.
4. Zapisuje tymczasowy klucz prywatny **Ed25519** tego slotu do `%TEMP%\bt_relay_<id>.key` z restrykcyjnym ACL (`icacls`), wyłącznie dla bieżącego użytkownika.
5. Uruchamia wbudowanego klienta `ssh.exe` z opcją `ExitOnForwardFailure=yes`, `ServerAliveInterval=10`, `ServerAliveCountMax=2` i czterema przekierowaniami wstecznymi (`SOCKS5`, `RDP`, `WinRM`, `SSH`).
6. Przed ponownym połączeniem PowerShell sprawdza stan slotu przez HTTPS. Korzysta z systemowej weryfikacji certyfikatów, odrzuca przekierowania i przechowuje adres kontroli w pamięci.
   - `200 OK` → ponawia połączenie z backoffem (3–15 s), a serwer automatycznie zwalnia poprzednią sesję trzymającą porty slotu;
   - `401 Unauthorized` (operator kliknął **`KILL`**) → kończy pętlę, zatrzymuje proxy i usuwa klucz tymczasowy w bloku `finally`.

---

## 2. Szybki start

### Opcja A — `docker compose` (zalecana)

Uruchom w katalogu repozytorium. Przed aktualizacją wyeksportuj profil.

```powershell
docker compose up -d --build
docker compose ps
```

Jeśli tag obrazu z pliku Compose jest już opublikowany, możesz zamiast budowania użyć `docker compose pull` i `docker compose up -d --no-build`.

### Opcja B — `docker run`

Użyj obrazu 2.5.1 z rejestru lub przygotuj go lokalnie przez `docker compose build`. Dla własnych ustawień dodaj do `docker run` opcję `--env-file .env`.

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

Sieć dla wariantu z `docker run` utwórz raz. Compose tworzy własną sieć. Użyj Dockera obsługującego izolację sieci mostkowej i porty publikowane wyłącznie na adresie lokalnym (Docker Engine 28 lub nowszy).

| Źródło | Oczekiwany dostęp |
|---|---|
| Operator na hoście Dockera | Panel i opublikowane porty przez lokalny adres hosta |
| Zatwierdzony klient zdalny | Tylko przydzielony slot przez zweryfikowany kanał |
| Inny kontener | Bez bezpośredniego dostępu przez most sieciowy |
| Inny komputer w LAN | Bez dostępu do lokalnych portów hosta |

Nie dołączaj usługi do współdzielonej sieci i nie korzystaj z trybu sieci hosta. Dostęp administratora Dockera i procesów lokalnych jest uprzywilejowany. Przed aktualizacją wyeksportuj zaszyfrowany profil i zachowaj poprzedni obraz oraz plik Compose. Odtworzenie kontenera przerywa sesje. Po odtworzeniu sprawdź stan panelu i powiązania portów, a następnie ponownie połącz klientów. W razie potrzeby przywróć poprzedni obraz, zachowując izolację sieci.

### Konfiguracja (`.env`, opcjonalna)
Skopiuj `.env.example` do `.env`, jeśli chcesz ustawić własne parametry:

| Zmienna | Domyślnie | Opis |
|---|---|---|
| `RELAY_UI_PASSWORD` | losowe, w pliku `/run/relay/ui-password` | Hasło operatora do panelu WWW |
| `ENABLE_CLOUDFLARED` | `true` | Automatyczny start tymczasowego tunelu `*.trycloudflare.com` |
| `RELAY_PUBLIC_URL` | adres Quick Tunnel | Własny adres HTTPS bez ścieżki dla klientów. Ustaw z `ENABLE_CLOUDFLARED=false`. |
| `RELAY_WEB_DOMAIN` | puste | Osobna domena dla przekierowanych stron oglądanych zdalnie. Wymaga DNS i certyfikatu dla subdomen. |
| `SESSION_SECRET` | losowy w `/data/.session_secret` | Sekret do podpisywania sesyjnych cookies |

Ustaw `RELAY_UI_PASSWORD` przed uruchomieniem kontenera. Jeśli zostawisz je puste, przy każdym starcie aplikacja zapisze nowe hasło w pliku `/run/relay/ui-password` dostępnym tylko dla administratora kontenera (0600). Odczytaj je prywatnie lub ustaw stałą wartość w lokalnym `.env` i odtwórz kontener. Nie dołączaj pliku do diagnostyki. Po zmianie adresu Quick Tunnel poczekaj na propagację DNS.

Użyj unikalnego, losowo wygenerowanego hasła operatora. Logowanie, eksport, podgląd i przywracanie profilu korzystają ze wspólnego limitu prób. Kolejne błędne potwierdzenia hasła powodują czasową przerwę dla danego klienta i dla całego procesu. Czas oczekiwania podaje panel oraz nagłówek Retry-After odpowiedzi HTTP 429. Poprawne potwierdzenie zeruje licznik klienta. Restart usługi zeruje limity.

---

## 3. Praca z panelem operatora

1. Otwórz **`http://127.0.0.1:8090`** i zaloguj się hasłem operatora. Bieżący adres Quick Tunnel znajdziesz w panelu.
2. W sekcji **Sloty tuneli** wpisz opcjonalną etykietę (np. `Klient-DC01`) i kliknij **`+ Nowy slot`**.
3. Wybierz system na karcie slotu. Skopiuj polecenie z zalogowanego panelu. Uprawnienie do pobrania jest ważne 5 minut. Po upływie tego czasu skopiuj nowe polecenie. Na Windowsie użyj nowej sesji PowerShell. Na Linuxie i macOS są wymagane `ssh`, `curl` oraz `python3`.
   Pobieranie i połączenie wymagają HTTPS oraz WSS z zaufanym certyfikatem dla właściwej nazwy. W sieci z prywatnym urzędem certyfikacji dodaj zatwierdzony certyfikat CA do magazynów zaufania systemu, curl i Pythona. Po błędzie sprawdź nazwę i łańcuch certyfikatów. Lokalny panel HTTP sam nie wystarcza do pobrania klienta.
4. Po kilku sekundach slot zmieni status na **`ONLINE`**, pokazując IP źródłowe, uptime, transfer `RX / TX` i aktywne porty lokalne (kliknięcie kopiuje `127.0.0.1:<port>`).
5. Aby natychmiast odciąć zdalnego klienta (również jeśli zostawiłeś okno otwarte na hoście klienta), kliknij **`KILL`** przy slocie (lub **`Kill All`** w górnym pasku):
   - unieważnia token slotu,
   - usuwa klucz publiczny z `authorized_keys`,
   - zamyka aktywny WebSocket i proces potomny `sshd` trzymający porty,
   - zapisuje cofnięcie dostępu przed oczekiwaniem na zamknięcie połączeń i stosuje wspólny limit czasu dla zatrzymywanych przekierowań,
   - zdalny skrypt po otrzymaniu `401` z `/api/slot-alive/<token>` sam kończy działanie i kasuje klucz tymczasowy.

---

## 4. Mapa portów (wszystko na `127.0.0.1`)

| Zakres / port | Przeznaczenie |
|---|---|
| `127.0.0.1:8090` | Panel WWW i API (`FastAPI`) |
| `127.0.0.1:11080` | Stały alias SOCKS5 → Slot 1 (`14000`, wygodny dla gotowych profili proxy) |
| `127.0.0.1:14000–14003` | Slot 1: `SOCKS5` (`14000`), `RDP` (`14001`), `WinRM` (`14002`), `SSH` (`14003`) |
| `127.0.0.1:14004–14007` | Slot 2: `SOCKS5` (`14004`), `RDP` (`14005`), `WinRM` (`14006`), `SSH` (`14007`) |
| `…` | Do 8 równoległych slotów (`14000 + i×4` dla `i = 0..7`) |
| `127.0.0.1:14028–14031` | Slot 8: `SOCKS5` (`14028`), `RDP` (`14029`), `WinRM` (`14030`), `SSH` (`14031`) |
| `127.0.0.1:14032–14049` | Wbudowany forwarder SOCKS5 → lokalne porty TCP (18 slotów) |

### Bezpośrednie połączenie z hostem w Slocie 1
- **RDP:** `mstsc /v:127.0.0.1:14001`
- **WinRM:** `Enter-PSSession -ComputerName 127.0.0.1 -Port 14002 -Credential (Get-Credential)`
- **SSH:** `ssh -p 14003 user@127.0.0.1`

---

## 5. Dostęp do całej sieci klienta przez SOCKS5

Port SOCKS5 Slotu 1 (`127.0.0.1:14000` oraz alias `127.0.0.1:11080`) przekazuje ruch TCP do **całej sieci osiągalnej z hosta klienta** (bez loginu i hasła, lokalnie na Twojej maszynie).

- **Przeglądarka (panele WWW, iDRAC/IMM, NAS, firewalle):**
  - FoxyProxy / ZeroOmega: `SOCKS5`, host `127.0.0.1`, port `11080` (lub `14000`),
  - albo osobny profil Edge bez ruszania głównej sesji:
    ```powershell
    Start-Process msedge "--proxy-server=socks5://127.0.0.1:11080 --user-data-dir=$env:TEMP\edge-proxy"
    ```
- **Klient SSH / terminal (np. Electerm):** w ustawieniach Proxy wpisz `socks5://127.0.0.1:11080` (lub `14000`).
- **Test `curl.exe` (DNS rozwiązywany po stronie zdalnego hosta):**
  ```powershell
  curl.exe --fail --socks5-hostname 127.0.0.1:11080 https://service.example.invalid
  ```

### Inne hosty w sieci klienta bez obsługi SOCKS5 (RDP / WinRM / SSH)
W sekcji **Forwarder usług** wybierz slot i podaj zdalny adres. Etykieta, login i hasło są opcjonalne.

1. Kliknij **+ Dodaj host**. Wiersz ma jeden port lokalny i jedną aktywną usługę. Początkowa usługa to RDP na porcie 3389. Na liście możesz wybrać WinRM HTTPS (5986), SSH (22), HTTP (80) lub HTTPS (443). Dla usług WWW link **WWW** otwiera stronę w nowej karcie pod osobnym adresem.
2. Wybierz ikonę ołówka. Możesz zmienić każdy port lub dodać do pięciu własnych usług. Zmiana celu wymaga zamknięcia aktywnych połączeń. Dla równoległych usług użyj osobnych wpisów.
   Zapisane usługi pojawią się w grupie **Z innych hostów** w pozostałych wierszach, także nowych. Wybór kopiuje tylko nazwę, protokół i port. Lokalne nazwy mają pierwszeństwo. Każdą kopię możesz edytować niezależnie. Usługa jest dostępna, dopóki ma ją przynajmniej jeden aktywny host.
3. Puste pole hasła zachowuje wartość. Aby ją usunąć, zaznacz odpowiednią opcję. Zmiana hosta, slotu lub użytkownika wymaga ponownego podania hasła albo jego usunięcia. Poprzednie zaszyfrowane kopie pozostają bez zmian, więc po edycji wyeksportuj nowy profil.
   Nazwy kont mogą zawierać litery, cyfry, spacje między wyrazami oraz znaki `._+@\-`. Obsługiwane są nazwy lokalne, `DOMENA\użytkownik` i `użytkownik@example.org`. Nie zaczynaj nazwy łącznikiem. Przed przywróceniem profilu sprawdź nazwę widoczną obok celu. Jeśli stary wpis wymaga poprawy, wybierz edycję i wprowadź prawidłowy login.
4. Najedź na ikonę lub przejdź do niej tabulatorem. Komenda klienta i polecenie z hasłem to osobne akcje. Stan jest wynikiem ostatniej próby połączenia, nie potwierdzeniem logowania. Kropka udostępnia szczegóły pomiaru i poprzedniego błędu. Kliknięcie adresu kopiuje go razem z portem.

Alternatywnie w repozytorium pozostawiony jest samodzielny skrypt [`proxy-fwd.ps1`](proxy-fwd.ps1) (czysty PowerShell/.NET):
```powershell
.\proxy-fwd.ps1 192.168.10.20 3389 23390 -ProxyPort 11080
# w drugim oknie: mstsc /v:127.0.0.1:23390
```

> **ICMP (`ping`):** protokół SOCKS5 przenosi wyłącznie ruch TCP — do sprawdzania osiągalności ICMP użyj sesji WinRM bezpośrednio na hoście slotu (`127.0.0.1:14002`).

### Otwieranie stron WWW

Lokalny panel HTTP otwiera każdą kartę pod osobną nazwą w `*.localhost`. Użyj przeglądarki obsługującej te nazwy. Link przejściowy jest jednorazowy i wygasa po 30 sekundach. Karta ma własną sesję na 15 minut. Po edycji celu, zamknięciu slotu lub wylogowaniu otwórz stronę ponownie z panelu.

Dla zdalnego panelu ustaw `RELAY_PUBLIC_URL` oraz oddzielną domenę `RELAY_WEB_DOMAIN`, np. `sites.example.net`. Skieruj `*.sites.example.net` przez zatwierdzony serwer HTTPS do tej samej usługi, zachowując nagłówek Host i przekazując schemat HTTPS. Nie używaj domeny nadrzędnej panelu. Pojedynczy adres Quick Tunnel nie obsługuje osobnych domen. Bez konfiguracji domeny przycisk WWW w zdalnym panelu jest niedostępny.

Relay przechowuje ciasteczka każdej strony w pamięci na czas jej sesji. Zapisane dane logowania WWW są używane tylko przez HTTPS ze zweryfikowanym certyfikatem celu. Strony wymagające ciasteczek odczytywanych z JavaScript, zewnętrznego logowania lub przekierowania na inny host mogą wymagać osobnego dostępu.

---

## 6. Rozwiązywanie problemów

### WinRM w przeglądarce

Konsola WinRM wymaga HTTPS z certyfikatem zgodnym z nazwą lub adresem IP hosta docelowego, NTLM i szyfrowania wiadomości. Wpisz nazwę z certyfikatu. Dla wewnętrznego urzędu certyfikacji zamontuj zatwierdzony pakiet CA tylko do odczytu i podaj w `SSL_CERT_FILE` ścieżkę w kontenerze. Nowy wpis WinRM używa portu 5986. Istniejące profile zachowują zapisane porty. Jeżeli poprzedni wpis używał HTTP, ustaw port działającej usługi HTTPS. Samo przestawienie portu nie konfiguruje certyfikatu na hoście.

Skopiowana komenda WinRM nie zawiera zapisanego hasła. Natywny klient sprawdza certyfikat względem podanego mu adresu. Do weryfikacji nazwy hosta za pośrednictwem przekierowania użyj konsoli w przeglądarce. Nie wyłączaj weryfikacji certyfikatu.

### Zdalny Windows nie ma `ssh.exe`
Na zdalnej maszynie (jako Administrator):
```powershell
Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0
```

---

## 7. Bezpieczeństwo

**Konsola SSH w przeglądarce.** Wybierz SSH, zapisz cel i otwórz edycję. Poproś administratora hosta o odcisk klucza serwera w formacie OpenSSH `SHA256:` niezależnym kanałem. Wklej go dla wskazanego hosta i portu. Konsola sprawdza odcisk przed logowaniem. Brak lub zmiana klucza zatrzyma połączenie. Po rotacji potwierdź nowy odcisk niezależnie i zastąp stary. Puste pole usuwa zaufanie. Każde przekierowanie ma własne wpisy dla portów. Zmiana hosta lub slotu je usuwa. Dotychczasowe wpisy i nowo zaimportowane profile wymagają rejestracji.

- **Brak powłoki dla konta tunelu:** użytkownik `relay` w kontenerze ma `ForceCommand /sbin/nologin`, `PermitTTY no`, `PasswordAuthentication no`, `PermitOpen none` — służy wyłącznie do przekierowań wstecznych (`AllowTcpForwarding remote`).
- **Odblokowany rekord `/etc/shadow` (`*`):** wymagany przez OpenSSH 10.x z `UsePAM no`, aby uwierzytelnianie kluczem publicznym działało poprawnie (hasło nadal jest całkowicie wyłączone).
- **Izolacja slotów przez `permitlisten`:** każdy slot dostaje osobną parę kluczy **Ed25519** oraz ograniczenie `no-pty,no-agent-forwarding,no-X11-forwarding,no-user-rc,permitlisten="0.0.0.0:<port>"` wyłącznie na własne 4 porty — klucz jednego slotu nie może zająć portów innego.
- **Bindowanie wyłącznie na `127.0.0.1`:** panel i wszystkie porty tuneli wystawiane są na loopback hosta.
- **Stabilność OpenSSH:** `PerSourcePenalties no` (zapobiega banowaniu `127.0.0.1` po skanach z internetu trafiających przez proxy), `ClientAliveInterval 10` / `ClientAliveCountMax 2`, automatyczne czyszczenie wiszących sesji `sshd` dla danego slotu przy reconnectcie i `KILL`.
- **Ochrona panelu:** wszystkie endpointy zarządzające wymagają podpisanego cookie (`HttpOnly`, `SameSite=Strict`, flaga `Secure` przez HTTPS). Porównywanie haseł i tokenów używa `hmac.compare_digest`.
- **Bezpieczeństwo kluczy na hoście klienta:** klucz prywatny slotu trafia wyłącznie do pliku tymczasowego z ACL dla bieżącego użytkownika i jest kasowany w `finally` po zamknięciu lub zdalnym `KILL`.

---

## 8. API (skrót)

Limit formularza panelu to 16 KiB, żądania profilu 160 000 bajtów, a danych wysyłanych do strony 8 MiB. Serwer czeka na dane do 30 sekund. Po HTTP 413 zmniejsz żądanie. Po HTTP 408 ponów próbę. Przy HTTP 503 odczekaj czas podany w Retry-After.

Limit odpowiedzi witryny wynosi 8 MiB podczas pobierania i 16 MiB po rozpakowaniu. Obsługiwane są dane bez kompresji oraz gzip i deflate. Przekroczony limit lub nieobsługiwany format powoduje HTTP 502. Po 20 sekundach łącznie z oczekiwaniem na wolne miejsce serwer zwraca HTTP 504.

Przy zapisie, podglądzie i odtworzeniu profilu API wymaga pola `operator` z aktualnym hasłem panelu. Dotychczasowe pliki `.btjr` zachowują swój format.

Dla żądań zmieniających stan, w tym logowania i wylogowania, podaj `Origin` zgodny ze schematem, hostem i portem panelu. Przeglądarka robi to automatycznie. Taka sama kontrola obowiązuje w konsoli przeglądarkowej. Natywne połączenie slotu ma własny token. Za serwerem pośredniczącym zachowaj `Host` i ustaw `FORWARDED_ALLOW_IPS` wyłącznie na adresy zaufanych serwerów pośredniczących.

- `GET /api/health` — status kontenera i `cloudflared_url` (publiczny)
- `POST /api/login` / `POST /api/logout` / `GET /api/me` — sesja operatora
- `GET /api/status` — telemetria relay, slotów i tunelu (wymaga sesji)
- `GET /api/slots` / `POST /api/slots` / `DELETE /api/slots/{id}` — zarządzanie slotami
- `POST /api/slots/{id}/kill` / `POST /api/kill-all` — natychmiastowe unieważnienie slotu/slotów
- `GET /api/forwards` / `POST /api/forwards` / `PATCH /api/forwards/{id}` / `DELETE /api/forwards/{id}` — forwarder SOCKS5
- `GET /s/{grant}` / `GET /sh/{grant}` — skrypty klienta dla Windows (PowerShell) oraz Linux/macOS (Bash)
- `GET /api/slot-alive/{token}` — kontrola ważności tokenu (`200` / `401`)
- `WS /ws/{slot_id}?token=...` — binarny mostek WebSocket ↔ `sshd` (`127.0.0.1:2222`)

---

## 9. Wyłączenie

```powershell
docker compose down
# lub przy docker run:
docker rm -f bytetech-jump-relay
```
Zatrzymanie kontenera automatycznie kończy proces `cloudflared` i zamyka tymczasowy adres w internecie.

## Licencja

[MIT](LICENSE)
