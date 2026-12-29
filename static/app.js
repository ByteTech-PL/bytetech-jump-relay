(() => {
  "use strict";
  const { t } = window.relayLanguage;

  const el = (id) => document.getElementById(id);

  const loginView = el("login-view");
  const appView = el("app-view");
  const loginForm = el("login-form");
  const loginPassword = el("login-password");
  const loginError = el("login-error");

  const cfDot = el("cf-dot");
  const cfStatusText = el("cf-status-text");
  const cfUrlEl = el("cf-url");
  const btnCopyCf = el("btn-copy-cf");
  const btnHelp = el("btn-help");
  const btnKillAll = el("btn-kill-all");
  const btnLogout = el("btn-logout");

  const helpModal = el("help-modal");
  const helpBackdrop = el("help-backdrop");
  const helpClose = el("help-close");

  const kpiSlots = el("kpi-slots");
  const kpiSlotPorts = el("kpi-slot-ports");
  const kpiOnline = el("kpi-online");
  const kpiForwards = el("kpi-forwards");
  const kpiFwdPorts = el("kpi-fwd-ports");
  const kpiUptime = el("kpi-uptime");
  const kpiCfState = el("kpi-cf-state");

  const createSlotForm = el("create-slot-form");
  const slotLabelInput = el("slot-label-input");
  const slotsList = el("slots-list");

  const createFwdForm = el("create-fwd-form");
  const fwdSlotSelect = el("fwd-slot");
  const fwdLabelInput = el("fwd-label");
  const fwdHostInput = el("fwd-host");
  const fwdUserInput = el("fwd-user");
  const fwdPassInput = el("fwd-pass");
  const fwdTbody = el("fwd-tbody");

  const termModal = el("term-modal");
  const termBackdrop = el("term-backdrop");
  const termTitle = el("term-title");
  const termStatus = el("term-status");
  const termClose = el("term-close");
  const termCredBar = el("term-cred-bar");
  const termUserInput = el("term-user");
  const termPassInput = el("term-pass");
  const termContainer = el("term-container");

  const toastEl = el("toast");


  let lastStatus = null;
  let pollTimer = null;
  let toastTimer = null;
  let currentCfUrl = "";
  let cachedSlots = [];
  let cachedForwards = [];
  let selectedOs = "win"; // "win" | "unix"

  let activeTerm = null;
  let activeFit = null;
  let activeWs = null;
  let activeFwd = null;
  let winrmLineBuf = "";
  let termResizeObs = null;

  function showToast(msg, isError = false) {
    toastEl.textContent = msg;
    toastEl.style.borderColor = isError ? "var(--bt-red)" : "var(--bt-accent)";
    toastEl.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      toastEl.hidden = true;
    }, 2600);
  }

  async function copyText(text, label = t("Skopiowano do schowka", "Copied to clipboard")) {
    try {
      await navigator.clipboard.writeText(text);
      showToast(label);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
        showToast(label);
      } catch {
        showToast(t("Nie udało się skopiować", "Could not copy"), true);
      }
      document.body.removeChild(ta);
    }
  }

  function formatDuration(sec) {
    if (sec == null || sec < 0) return "—";
    const s = Math.floor(sec);
    if (s < 60) return `${s}s`;
    const m = Math.floor(s / 60);
    if (m < 60) return `${m}m ${s % 60}s`;
    const h = Math.floor(m / 60);
    if (h < 24) return `${h}h ${m % 60}m`;
    const d = Math.floor(h / 24);
    return `${d}d ${h % 24}h`;
  }

  function formatBytes(bytes) {
    const b = Number(bytes || 0);
    if (b < 1024) return `${b} B`;
    if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
    if (b < 1024 * 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(2)} MB`;
    return `${(b / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  function escHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  const reveal = el("reveal");
  function showPassword(visible) {
    loginPassword.type = visible ? "text" : "password";
    reveal.setAttribute("aria-pressed", String(visible));
  }
  reveal.addEventListener("click", () => {
    showPassword(loginPassword.type === "password");
    loginPassword.focus();
  });

  // Polling replaces the list. Keep keyboard focus on the same row and action.
  function rememberAction(list) {
    const current = document.activeElement;
    if (!list.contains(current)) return () => {};
    const row = current.closest("[data-row]");
    if (!row) return () => {};
    const selector = current.matches("a") ? "a" : "button";
    const action = Object.keys(current.dataset)[0];
    return () => {
      const match = Array.from(list.querySelectorAll("[data-row]"))
        .find(item => item.dataset.row === row.dataset.row);
      if (!match) return;
      const next = Array.from(match.querySelectorAll(selector))
        .find(item => action ? item.dataset[action] === current.dataset[action] : item.href === current.href);
      next?.focus({ preventScroll: true });
    };
  }

  function showLogin() {
    showPassword(false);
    el("profiles").close();
    forwardUI.close();
    if (!helpModal.hidden) closeHelp();
    if (!termModal.hidden) closeTerminal();
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    appView.hidden = true;
    loginView.hidden = false;
    loginPassword.focus();
  }

  function showApp() {
    showPassword(false);
    loginView.hidden = true;
    appView.hidden = false;
    refreshAll();
    if (!pollTimer) {
      pollTimer = setInterval(refreshAll, 3000);
    }
  }

  async function apiFetch(url, options = {}) {
    const resp = await fetch(url, {
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        ...(options.headers || {}),
      },
      ...options,
    });
    if (resp.status === 401 && url !== "/api/login") {
      showLogin();
      throw new Error("Unauthorized");
    }
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      const reference = data.detail?.reference;
      if (/^[0-9a-f]{12}$/.test(reference)) {
        const label = data.detail.code === "profile_failed"
          ? t("Nie udało się przywrócić profilu. Sprawdź porty. Numer ", "Could not restore the profile. Check ports. Reference ")
          : t("Błąd operacji. Numer zgłoszenia ", "Operation failed. Reference ");
        const error = new Error(label + reference);
        error.reference = reference;
        throw error;
      }
      const detail = typeof data.detail === "string" ? data.detail : "";
      if (resp.status === 429 && detail === "try_later") {
        const seconds = Number(resp.headers.get("Retry-After"));
        const wait = Number.isInteger(seconds) && seconds > 0 ? seconds : 1;
        const error = new Error(t(`Spróbuj ponownie za ${wait} s.`, `Try again in ${wait} s.`));
        error.operatorMessage = true;
        throw error;
      }
      const notice = {
        invalid_account: t("Sprawdź nazwę użytkownika i użyte w niej znaki.", "Check the account name and its characters."),
        request_too_large: t("Za dużo danych. Zmniejsz rozmiar żądania.", "Too much data. Reduce the request size."),
        request_timeout: t("Upłynął czas wysyłania. Spróbuj ponownie.", "Upload timed out. Please try again."),
        busy: t("Serwer zajęty. Spróbuj za sekundę.", "Server busy. Try again in a second."),
      };
      if (Object.hasOwn(notice, detail)) {
        const error = new Error(notice[detail]);
        error.operatorMessage = true;
        throw error;
      }
      if (url.startsWith("/api/profiles/") || options.method === "PATCH") throw new Error(detail);
      if (resp.status === 401) throw new Error(t("Nieprawidłowe hasło.", "Incorrect password."));
      if (resp.status === 422) throw new Error(t("Sprawdź dane formularza.", "Check the form fields."));
      let reason = "Request failed";
      if (detail.startsWith("Brak wolnych slotow")) reason = "No free slots";
      else if (detail.startsWith("Brak wolnych portow")) reason = "No free ports";
      else if (detail.includes("adres docelowy")) reason = "Invalid destination address";
      else if (detail.includes("slot")) reason = "Slot unavailable";
      else if (detail.includes("forward")) reason = "Forward unavailable";
      else if (detail.includes("listenera")) reason = "Could not start listener";
      throw new Error(t(detail || "Błąd żądania", reason) + " (HTTP " + resp.status + ")");
    }
    return data;
  }

  function renderStatus(st) {
    el("kpi-poll-state").textContent = t("Odświeżanie co 3 s", "Refreshes every 3 s");
    lastStatus = st;
    kpiSlots.textContent = `${st.slot_count} / ${st.slot_limit}`;
    kpiSlotPorts.textContent = st.slot_port_range;
    kpiOnline.textContent = String(st.slots_online);
    kpiForwards.textContent = String(st.forward_count);
    kpiFwdPorts.textContent = st.forward_port_range;
    kpiUptime.textContent = formatDuration(st.uptime_sec);

    currentCfUrl = st.configured_origin || st.cloudflared_url || "";
    cfDot.className = "dot";
    if (st.configured_origin) {
      cfStatusText.textContent = t("Własny adres HTTPS", "Custom HTTPS address");
      cfUrlEl.textContent = st.configured_origin;
      btnCopyCf.disabled = false;
      kpiCfState.textContent = t("Ustawiono adres HTTPS", "HTTPS address configured");
    } else if (!st.cloudflared_enabled) {
      cfStatusText.textContent = t("Tylko lokalnie", "Local only");
      cfUrlEl.textContent = st.public_url || "—";
      btnCopyCf.disabled = !st.public_url;
      kpiCfState.textContent = t("Cloudflare wyłączony", "Cloudflare disabled");
    } else if (st.cloudflared_url) {
      cfDot.classList.add("dot--online");
      cfStatusText.textContent = "Quick Tunnel";
      cfUrlEl.textContent = st.cloudflared_url;
      btnCopyCf.disabled = false;
      kpiCfState.textContent = "CF Tunnel ONLINE";
    } else {
      cfDot.classList.add("dot--waiting");
      cfStatusText.textContent = `CF: ${st.cloudflared_status}`;
      cfUrlEl.textContent = t("Inicjalizacja…", "Initializing…");
      btnCopyCf.disabled = true;
      kpiCfState.textContent = st.cloudflared_error
        ? t("Ponawianie. Numer ", "Retrying. Reference ") + st.cloudflared_error
        : t("CF startuje…", "CF starting…");
    }
  }

  function syncSlotSelect(slots) {
    const prev = fwdSlotSelect.value;
    const usable = slots.filter((s) => s.status !== "revoked");
    createFwdForm.querySelector('button[type="submit"]').disabled = usable.length === 0 || createFwdForm.hasAttribute("aria-busy");
    if (usable.length === 0) {
      fwdSlotSelect.innerHTML = `<option value="">${t("Brak aktywnych slotów", "No active slots")}</option>`;
      fwdSlotSelect.disabled = true;
      return;
    }
    fwdSlotSelect.disabled = false;
    fwdSlotSelect.innerHTML = usable
      .map(
        (s) =>
          `<option value="${escHtml(s.id)}">${escHtml(s.label)}</option>`
      )
      .join("");
    if (prev && usable.some((s) => s.id === prev)) {
      fwdSlotSelect.value = prev;
    }
  }

  function renderSlots(slots) {
    const restoreFocus = rememberAction(slotsList);
    cachedSlots = slots;
    syncSlotSelect(slots);

    if (slots.length === 0) {
      slotsList.innerHTML = `
        <div class="empty-state">
          <strong>${t("Brak utworzonych slotów", "No session slots yet")}</strong>
          ${t("Dodaj pierwszy slot powyżej, aby wygenerować polecenie dostępowe.", "Create your first slot above to generate a connection command.")}
        </div>`;
      return;
    }

    const statusLabel = {
      online: "ONLINE",
      waiting: t("OCZEKUJE", "WAITING"),
      revoked: t("ZAKOŃCZONY", "ENDED"),
    };

    slotsList.innerHTML = slots
      .map((s) => {
        const cardCls = `slot-card slot-card--${s.status}`;
        const pillCls = `status-pill status-pill--${s.status}`;
        const dotCls = `dot dot--${s.status}`;
        const portsOrder = [
          ["socks", "SOCKS5"],
          ["rdp", "RDP"],
          ["winrm", "WinRM"],
          ["ssh", "SSH"],
        ];

        const chipsHtml = portsOrder
          .map(([key, title]) => {
            const p = s.ports[key];
            const up = Boolean(s.listening && s.listening[key]);
            const addr = `127.0.0.1:${p}`;
            return `
              <button type="button" class="port-chip ${up ? "port-chip--up" : ""}" data-copy="${addr}" title="${t("Kliknij aby skopiować", "Click to copy")} ${addr}">
                <span class="port-chip-left">
                  <span class="dot ${up ? "dot--online" : ""}"></span>
                  <span class="port-chip-name">${title}</span>
                </span>
                <span class="port-chip-addr">${addr}</span>
              </button>`;
          })
          .join("");

        const activeCmd = selectedOs === "unix" ? s.sh_command : s.ps_command;
        const copyLabel = selectedOs === "unix" ? t("Kopiuj Bash", "Copy Bash") : t("Kopiuj PS", "Copy PS");
        const cmdHtml =
          s.status === "revoked"
            ? `<div class="cmd-box"><code class="muted">${t("Slot unieważniony (KILL) — klucz i token zostały cofnięte.", "Slot ended. The key and token have been revoked.")}</code></div>`
            : !activeCmd
              ? `<div class="cmd-box"><code class="muted">${t("Pobranie klienta wymaga adresu HTTPS. Sprawdź tunel lub konfigurację.", "Client downloads require HTTPS. Check your tunnel or configuration.")}</code></div>`
              : `<div class="cmd-wrap">
                 <div class="os-tabs" role="group" aria-label="System operacyjny klienta">
                   <button type="button" class="os-tab ${selectedOs === "win" ? "os-tab--active" : ""}" data-os="win" aria-pressed="${selectedOs === "win"}">Windows (PS)</button>
                   <button type="button" class="os-tab ${selectedOs === "unix" ? "os-tab--active" : ""}" data-os="unix" aria-pressed="${selectedOs === "unix"}">Linux / macOS</button>
                 </div>
                 <div class="cmd-box">
                   <code>${escHtml(activeCmd)}</code>
                   <button type="button" class="btn btn-primary btn-xs" data-copy-cmd="${escHtml(s.id)}" title="${t("Ważne przez 5 minut", "Valid for 5 minutes")}">${copyLabel}</button>
                 </div>
               </div>`;

        const metaParts = [
          `<span class="mono">ID: ${escHtml(s.id)}</span>`,
          s.client_ip ? `<span class="mono">IP: ${escHtml(s.client_ip)}</span>` : null,
          s.uptime_sec != null ? `<span class="mono">${t("Czas pracy: ", "Uptime: ")}${formatDuration(s.uptime_sec)}</span>` : null,
          `<span class="mono">RX ${formatBytes(s.bytes_in)} / TX ${formatBytes(s.bytes_out)}</span>`,
        ]
          .filter(Boolean)
          .join("");

        const killBtn =
          s.status === "revoked"
            ? ""
            : `<button type="button" class="btn btn-danger btn-sm" data-kill="${escHtml(s.id)}" data-label="${escHtml(s.label)}">KILL</button>`;

        return `
          <article class="${cardCls}" data-row="${escHtml(s.id)}">
            <div class="slot-top">
              <div class="slot-title-group">
                <span class="${pillCls}"><span class="${dotCls}"></span>${statusLabel[s.status] || s.status}</span>
                <span class="slot-label">${escHtml(s.label)}</span>
              </div>
              <div class="slot-actions">
                ${killBtn}
                <button type="button" class="btn btn-ghost btn-sm" data-del-slot="${escHtml(s.id)}" data-label="${escHtml(s.label)}">${t("Usuń", "Delete")}</button>
              </div>
            </div>
            <div class="slot-meta">${metaParts}</div>
            <div class="port-chips">${chipsHtml}</div>
            ${cmdHtml}
          </article>`;
      })
      .join("");
    restoreFocus();
  }

  function forwardError(text) {
    if (text === "Slot nieaktywny") return t(text, "Inactive slot");
    if (text === "Timeout — brak odpowiedzi") return t(text, "Timeout — no response");
    if (/^Connection failed \[[0-9a-f]{12}\]$/.test(text)) return t("Błąd połączenia ", "Connection failed ") + text.slice(-14);
    return text;
  }

  const forwardUI = window.initForwards({
    apiFetch, copyText, escHtml, formatBytes, forwardError, getSlots:() => cachedSlots,
    getForwards:() => cachedForwards, refreshAll, rememberAction, showToast,
  });

  function renderForwards(forwards) {
    cachedForwards = forwards;
    forwardUI.render(forwards);
  }

  function setTermStatus(label, kind = "waiting") {
    termStatus.textContent = label;
    termStatus.className = `status-pill status-pill--${kind}`;
  }

  function closeTerminal() {
    if (termResizeObs) {
      termResizeObs.disconnect();
      termResizeObs = null;
    }
    if (activeWs) {
      try {
        activeWs.close();
      } catch {}
      activeWs = null;
    }
    if (activeTerm) {
      try {
        activeTerm.dispose();
      } catch {}
      activeTerm = null;
    }
    activeFit = null;
    activeFwd = null;
    winrmLineBuf = "";
    termContainer.innerHTML = "";
    termModal.hidden = true;
    appView.inert = false;
    restoreTerminalFocus();
    restoreTerminalFocus = () => {};
  }

  function connectTerminal(fwd, username, password) {
    if (!window.Terminal || !window.FitAddon) {
      showToast(t("Brak biblioteki terminala xterm.js", "Terminal library unavailable"), true);
      return;
    }
    if (activeWs) {
      try {
        activeWs.close();
      } catch {}
      activeWs = null;
    }
    if (activeTerm) {
      try {
        activeTerm.dispose();
      } catch {}
      activeTerm = null;
    }
    termContainer.innerHTML = "";
    winrmLineBuf = "";

    const term = new window.Terminal({
      cursorBlink: true,
      fontFamily: '"JetBrains Mono", Consolas, monospace',
      fontSize: 13,
      theme: {
        background: "#050811",
        foreground: "#F2F6FC",
        cursor: "#00DDFB",
        selectionBackground: "rgba(0, 221, 251, 0.28)",
      },
    });
    const fitAddon = new window.FitAddon.FitAddon();
    term.loadAddon(fitAddon);
    term.open(termContainer);
    fitAddon.fit();
    term.focus();

    activeTerm = term;
    activeFit = fitAddon;

    const protoWs = location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${protoWs}//${location.host}/ws/terminal/${encodeURIComponent(fwd.id)}?lang=${document.documentElement.lang}`;
    setTermStatus(t("Łączenie…", "Connecting…"), "waiting");
    const ws = new WebSocket(wsUrl);
    activeWs = ws;

    ws.addEventListener("open", () => {
      ws.send(
        JSON.stringify({
          cols: term.cols || 120,
          rows: term.rows || 32,
          username,
          password,
        })
      );
    });

    ws.addEventListener("message", (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === "out" && msg.data != null) {
          term.write(msg.data);
        } else if (msg.type === "status") {
          const text = String(msg.data || "");
          const low = text.toLowerCase();
          const kind = low.includes("połączono")
            ? "online"
            : low.includes("błąd")
              ? "error"
              : "waiting";
          setTermStatus(t(text, text.replace("Łączenie SSH z", "Connecting via SSH to").replace("Łączenie WinRM z", "Connecting via WinRM to").replace("Połączono", "Connected").replace("Błąd", "Error")), kind);
        }
      } catch {
        term.write(String(ev.data || ""));
      }
    });

    ws.addEventListener("close", () => {
      if (termStatus.textContent !== t("Błąd", "Error")) {
        setTermStatus(t("Rozłączono", "Disconnected"), "revoked");
      }
      term.write("\r\n\x1b[90m[" + t("Połączenie zamknięte", "Connection closed") + "]\x1b[0m\r\n");
    });

    ws.addEventListener("error", () => {
      setTermStatus(t("Błąd", "Error"), "error");
    });

    term.onData((data) => {
      if (!activeWs || activeWs.readyState !== WebSocket.OPEN) return;
      if (fwd.proto === "ssh") {
        activeWs.send(JSON.stringify({ type: "in", data }));
        return;
      }
      // WinRM simple line editor
      for (const ch of data) {
        if (ch === "\r" || ch === "\n") {
          term.write("\r\n");
          activeWs.send(JSON.stringify({ type: "line", data: winrmLineBuf }));
          winrmLineBuf = "";
        } else if (ch === "\x7f" || ch === "\b") {
          if (winrmLineBuf.length > 0) {
            winrmLineBuf = winrmLineBuf.slice(0, -1);
            term.write("\b \b");
          }
        } else if (ch === "\x03") {
          winrmLineBuf = "";
          term.write("^C\r\n");
        } else if (ch >= " ") {
          winrmLineBuf += ch;
          term.write(ch);
        }
      }
    });

    if (termResizeObs) termResizeObs.disconnect();
    termResizeObs = new ResizeObserver(() => {
      if (!activeFit || !activeTerm) return;
      try {
        activeFit.fit();
        if (fwd.proto === "ssh" && activeWs && activeWs.readyState === WebSocket.OPEN) {
          activeWs.send(
            JSON.stringify({ type: "resize", cols: activeTerm.cols, rows: activeTerm.rows })
          );
        }
      } catch {}
    });
    termResizeObs.observe(termContainer);
  }

  let restoreTerminalFocus = () => {};
  function openTerminalModal(fwd) {
    restoreTerminalFocus = rememberAction(fwdTbody);
    activeFwd = fwd;
    termTitle.textContent = `${fwd.label} (${fwd.proto.toUpperCase()} · ${fwd.target_host}:${fwd.target_port})`;
    termModal.hidden = false;
    appView.inert = true;
    termClose.focus();
    termUserInput.value = fwd.username || "";
    termPassInput.value = "";
    if (fwd.username && fwd.has_password) {
      termCredBar.hidden = true;
      connectTerminal(fwd, fwd.username, "");
    } else {
      termCredBar.hidden = false;
      setTermStatus(t("Podaj dane logowania", "Enter credentials"), "waiting");
      if (!fwd.username) {
        termUserInput.focus();
      } else {
        termPassInput.focus();
      }
    }
  }

  let refreshRevision = 0;
  async function refreshAll() {
    const revision = ++refreshRevision;
    try {
      const [st, sl, fw] = await Promise.all([
        apiFetch("/api/status"),
        apiFetch("/api/slots"),
        apiFetch("/api/forwards"),
      ]);
      if (appView.hidden || revision !== refreshRevision) return;
      renderStatus(st);
      renderSlots(sl.slots || []);
      renderForwards(fw.forwards || []);
    } catch (err) {
      if (revision === refreshRevision && err.message !== "Unauthorized") {
        el("kpi-poll-state").textContent = t("Dane nieaktualne", "Data out of date") +
          (err.reference ? " · " + err.reference : "");
      }
    }
  }

  // Events
  loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    loginError.hidden = true;
    try {
      await apiFetch("/api/login", {
        method: "POST",
        body: JSON.stringify({ password: loginPassword.value }),
      });
      loginPassword.value = "";
      showApp();
    } catch (err) {
      loginError.textContent = err.message || t("Błąd logowania.", "Sign-in failed.");
      loginError.hidden = false;
    }
  });

  btnLogout.addEventListener("click", async () => {
    try {
      await apiFetch("/api/logout", { method: "POST" });
      showLogin();
    } catch (error) {
      if (error.message !== "Unauthorized") {
        const message = t("Wylogowanie nie powiodło się.", "Sign-out failed.") +
          (error.reference ? " " + error.reference : "");
        showToast(error.operatorMessage ? error.message : message, true);
      }
    }
  });

  btnCopyCf.addEventListener("click", () => {
    const val = currentCfUrl || cfUrlEl.textContent.trim();
    if (val && val !== "—" && !val.startsWith("Inicjalizacja")) {
      copyText(val, t("Skopiowano URL tunelu", "Tunnel URL copied"));
    }
  });

  btnKillAll.addEventListener("click", async () => {
    if (!confirm(t("Zakończyć (KILL) wszystkie aktywne sloty, unieważnić ich tokeny i zatrzymać forwardy?", "End all slots, revoke their tokens and stop all forwards?"))) {
      return;
    }
    try {
      await apiFetch("/api/kill-all", { method: "POST" });
      showToast(t("Wszystkie sloty zostały zakończone (KILL)", "All slots ended"));
      refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  createSlotForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const label = slotLabelInput.value.trim();
      const res = await apiFetch("/api/slots", {
        method: "POST",
        body: JSON.stringify({ label }),
      });
      slotLabelInput.value = "";
      showToast(`${t("Utworzono slot: ", "Slot created: ")}${res.slot.label}`);
      refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  slotsList.addEventListener("click", async (e) => {
    const copyBtn = e.target.closest("[data-copy]");
    if (copyBtn) {
      copyText(copyBtn.dataset.copy, `${t("Skopiowano ", "Copied ")}${copyBtn.dataset.copy}`);
      return;
    }
    const osBtn = e.target.closest("[data-os]");
    if (osBtn) {
      selectedOs = osBtn.dataset.os === "unix" ? "unix" : "win";
      renderSlots(cachedSlots);
      return;
    }
    const copyCmdBtn = e.target.closest("[data-copy-cmd]");
    if (copyCmdBtn) {
      const slot = cachedSlots.find((s) => s.id === copyCmdBtn.dataset.copyCmd);
      if (slot) {
        const text = selectedOs === "unix" ? slot.sh_command : slot.ps_command;
        const msg =
          selectedOs === "unix"
            ? t("Skopiowano polecenie Linux / macOS", "Linux / macOS command copied")
            : t("Skopiowano polecenie PowerShell", "PowerShell command copied");
        copyText(text, msg);
      }
      return;
    }
    const killBtn = e.target.closest("[data-kill]");
    if (killBtn) {
      const id = killBtn.dataset.kill;
      const label = killBtn.dataset.label;
      if (!confirm(t(`Zakończyć slot "${label}" i unieważnić klucz oraz token?`, `End slot "${label}" and revoke its key and token?`))) {
        return;
      }
      try {
        await apiFetch(`/api/slots/${id}/kill`, { method: "POST" });
        showToast(t(`Slot "${label}" zakończony (KILL)`, `Slot "${label}" ended`));
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
      return;
    }
    const delBtn = e.target.closest("[data-del-slot]");
    if (delBtn) {
      const id = delBtn.dataset.delSlot;
      const label = delBtn.dataset.label;
      if (!confirm(t(`Usunąć slot "${label}" oraz przypisane forwardy?`, `Delete slot "${label}" and its forwards?`))) {
        return;
      }
      try {
        await apiFetch(`/api/slots/${id}`, { method: "DELETE" });
        showToast(`${t("Usunięto slot ", "Deleted slot ")}"${label}"`);
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    }
  });

  createFwdForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!fwdSlotSelect.value) {
      showToast(t("Najpierw utwórz aktywny slot", "Create a slot first"), true);
      return;
    }
    if (createFwdForm.hasAttribute("aria-busy")) return;
    createFwdForm.setAttribute("aria-busy", "true");
    const submit = createFwdForm.querySelector('button[type="submit"]');
    submit.disabled = true;
    try {
      await apiFetch("/api/forwards", {
        method: "POST",
        body: JSON.stringify({
          slot_id: fwdSlotSelect.value,
          label: fwdLabelInput.value.trim() || fwdHostInput.value.trim().slice(0, 64),
          target_host: fwdHostInput.value.trim(),
          target_port: 3389,
          proto: "rdp",
          username: fwdUserInput.value.trim(),
          password: fwdPassInput.value,
        }),
      });
      fwdLabelInput.value = "";
      fwdHostInput.value = "";
      fwdUserInput.value = "";
      fwdPassInput.value = "";
      showToast(t("Dodano host. Wybierz usługę w tabeli.", "Host added. Choose a service in the table."));
      refreshAll();
    } catch (err) {
      showToast(err.message, true);
    } finally {
      createFwdForm.removeAttribute("aria-busy");
      submit.disabled = fwdSlotSelect.disabled;
    }
  });

  fwdTbody.addEventListener("click", async (e) => {
    const copyBtn = e.target.closest("[data-copy]");
    if (copyBtn) {
      copyText(copyBtn.dataset.copy, t("Skopiowano do schowka", "Copied to clipboard"));
      return;
    }
    const probeBtn = e.target.closest("[data-probe-fwd]");
    if (probeBtn) {
      const id = probeBtn.dataset.probeFwd;
      probeBtn.disabled = true;
      try {
        const res = await apiFetch(`/api/forwards/${id}/probe`, { method: "POST" });
        if (res.probe_ok) {
          showToast(`${t("Połączenie OK (", "Connection OK (")}${res.probe_ms} ms)`);
        } else {
          showToast(`${t("Brak połączenia: ", "Connection failed: ")}${forwardError(res.last_error) || "timeout"}`, true);
        }
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      } finally {
        probeBtn.disabled = false;
      }
      return;
    }
    const termBtn = e.target.closest("[data-open-term]");
    if (termBtn) {
      const fwd = cachedForwards.find((f) => f.id === termBtn.dataset.openTerm);
      if (fwd) openTerminalModal(fwd);
      return;
    }
    const quickBtn = e.target.closest("[data-quick-cmd]");
    if (quickBtn) {
      try {
        const res = await apiFetch(`/api/forwards/${quickBtn.dataset.quickCmd}/quick-cmd`);
        await copyText(res.cmd, t(res.note || "Skopiowano polecenie", "Command copied"));
      } catch (err) {
        showToast(err.message, true);
      }
      return;
    }
    const delBtn = e.target.closest("[data-del-fwd]");
    if (delBtn) {
      const entry = cachedForwards.find(f => f.id === delBtn.dataset.delFwd);
      if (!entry || !confirm(t(`Usunąć host „${entry.label}” i jego usługi?`, `Delete host “${entry.label}” and its services?`))) return;
      try {
        await apiFetch(`/api/forwards/${delBtn.dataset.delFwd}`, { method: "DELETE" });
        showToast(t("Usunięto forward", "Forward removed"));
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    }
  });

  termCredBar.addEventListener("submit", (e) => {
    e.preventDefault();
    if (!activeFwd) return;
    const u = termUserInput.value.trim();
    const p = termPassInput.value;
    if (!u) return;
    termCredBar.hidden = true;
    connectTerminal(activeFwd, u, p);
  });

  btnHelp.addEventListener("click", () => {
    helpModal.hidden = false;
    appView.inert = true;
    helpClose.focus();
  });

  const closeHelp = () => {
    helpModal.hidden = true;
    appView.inert = false;
    btnHelp.focus();
  };
  helpClose.addEventListener("click", closeHelp);
  helpBackdrop.addEventListener("click", closeHelp);

  termClose.addEventListener("click", closeTerminal);
  termBackdrop.addEventListener("click", closeTerminal);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if (!helpModal.hidden) closeHelp();
      if (!termModal.hidden) closeTerminal();
    }
  });

  window.initRelayProfiles({
    apiFetch, refreshAll, showToast,
    counts: () => [
      cachedSlots.filter(s => s.status !== "revoked").length,
      cachedForwards.filter(f => f.slot_status !== "revoked").length,
    ],
  });
  document.addEventListener("relay:language", () => {
    loginError.hidden = true;
    toastEl.hidden = true;
    if (!appView.hidden) {
      if (lastStatus) renderStatus(lastStatus);
      renderSlots(cachedSlots);
      renderForwards(cachedForwards);
    }
  });

  // Boot
  (async () => {
    try {
      const me = await apiFetch("/api/me");
      if (me && me.authenticated) {
        showApp();
      } else {
        showLogin();
      }
    } catch (error) {
      showLogin();
      if (error.reference) {
        loginError.textContent = error.message;
        loginError.hidden = false;
      }
    }
  })();
})();
