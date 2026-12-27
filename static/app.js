(() => {
  "use strict";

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
  const btnKillAll = el("btn-kill-all");
  const btnLogout = el("btn-logout");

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
  const fwdPortInput = el("fwd-port");
  const fwdProtoSelect = el("fwd-proto");
  const fwdTbody = el("fwd-tbody");

  const toastEl = el("toast");

  const PROTO_DEFAULT_PORTS = {
    ssh: 22,
    rdp: 3389,
    winrm: 5985,
    https: 443,
    http: 80,
    tcp: 443,
  };

  let pollTimer = null;
  let toastTimer = null;
  let currentCfUrl = "";
  let cachedSlots = [];
  let selectedOs = "win"; // "win" | "unix"

  function showToast(msg, isError = false) {
    toastEl.textContent = msg;
    toastEl.style.borderColor = isError ? "var(--bt-red)" : "var(--bt-accent)";
    toastEl.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      toastEl.hidden = true;
    }, 2600);
  }

  async function copyText(text, label = "Skopiowano do schowka") {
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
        showToast("Nie udało się skopiować", true);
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

  function showLogin() {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    appView.hidden = true;
    loginView.hidden = false;
    loginPassword.focus();
  }

  function showApp() {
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
      throw new Error(data.detail || `HTTP ${resp.status}`);
    }
    return data;
  }

  function renderStatus(st) {
    kpiSlots.textContent = `${st.slot_count} / ${st.slot_limit}`;
    kpiSlotPorts.textContent = st.slot_port_range;
    kpiOnline.textContent = String(st.slots_online);
    kpiForwards.textContent = String(st.forward_count);
    kpiFwdPorts.textContent = st.forward_port_range;
    kpiUptime.textContent = formatDuration(st.uptime_sec);

    currentCfUrl = st.cloudflared_url || "";
    cfDot.className = "dot";
    if (!st.cloudflared_enabled) {
      cfStatusText.textContent = "Tylko lokalnie";
      cfUrlEl.textContent = st.public_url || "—";
      btnCopyCf.disabled = !st.public_url;
      kpiCfState.textContent = "Cloudflare wyłączony";
    } else if (st.cloudflared_url) {
      cfDot.classList.add("dot--online");
      cfStatusText.textContent = "Quick Tunnel";
      cfUrlEl.textContent = st.cloudflared_url;
      btnCopyCf.disabled = false;
      kpiCfState.textContent = "CF Tunnel ONLINE";
    } else {
      cfDot.classList.add("dot--waiting");
      cfStatusText.textContent = `CF: ${st.cloudflared_status}`;
      cfUrlEl.textContent = "Inicjalizacja…";
      btnCopyCf.disabled = true;
      kpiCfState.textContent = st.cloudflared_error ? "CF ponawia…" : "CF startuje…";
    }
  }

  function syncSlotSelect(slots) {
    const prev = fwdSlotSelect.value;
    const usable = slots.filter((s) => s.status !== "revoked");
    if (usable.length === 0) {
      fwdSlotSelect.innerHTML = `<option value="">Brak aktywnych slotów</option>`;
      fwdSlotSelect.disabled = true;
      return;
    }
    fwdSlotSelect.disabled = false;
    fwdSlotSelect.innerHTML = usable
      .map(
        (s) =>
          `<option value="${escHtml(s.id)}">${escHtml(s.label)} (${s.status.toUpperCase()} · :${s.ports.socks})</option>`
      )
      .join("");
    if (prev && usable.some((s) => s.id === prev)) {
      fwdSlotSelect.value = prev;
    }
  }

  function renderSlots(slots) {
    cachedSlots = slots;
    syncSlotSelect(slots);

    if (slots.length === 0) {
      slotsList.innerHTML = `
        <div class="empty-state">
          <strong>Brak utworzonych slotów</strong>
          Dodaj pierwszy slot powyżej, aby wygenerować klucz Ed25519 i gotowe polecenie PowerShell.
        </div>`;
      return;
    }

    const statusLabel = {
      online: "ONLINE",
      waiting: "OCZEKUJE",
      revoked: "ZAKOŃCZONY",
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
              <button type="button" class="port-chip ${up ? "port-chip--up" : ""}" data-copy="${addr}" title="Kliknij aby skopiować ${addr}">
                <span class="port-chip-left">
                  <span class="dot ${up ? "dot--online" : ""}"></span>
                  <span class="port-chip-name">${title}</span>
                </span>
                <span class="port-chip-addr">${addr}</span>
              </button>`;
          })
          .join("");

        const activeCmd = selectedOs === "unix" ? s.sh_command : s.ps_command;
        const copyLabel = selectedOs === "unix" ? "Kopiuj Bash" : "Kopiuj PS";
        const cmdHtml =
          s.status === "revoked"
            ? `<div class="cmd-box"><code class="muted">Slot unieważniony (KILL) — klucz i token zostały cofnięte.</code></div>`
            : `<div class="cmd-wrap">
                 <div class="os-tabs" role="tablist" aria-label="System operacyjny klienta">
                   <button type="button" class="os-tab ${selectedOs === "win" ? "os-tab--active" : ""}" data-os="win">Windows (PS)</button>
                   <button type="button" class="os-tab ${selectedOs === "unix" ? "os-tab--active" : ""}" data-os="unix">Linux / macOS</button>
                 </div>
                 <div class="cmd-box">
                   <code>${escHtml(activeCmd)}</code>
                   <button type="button" class="btn btn-primary btn-xs" data-copy-cmd="${escHtml(s.id)}">${copyLabel}</button>
                 </div>
               </div>`;

        const metaParts = [
          `<span class="mono">ID: ${escHtml(s.id)}</span>`,
          s.client_ip ? `<span class="mono">IP: ${escHtml(s.client_ip)}</span>` : null,
          s.uptime_sec != null ? `<span class="mono">Uptime: ${formatDuration(s.uptime_sec)}</span>` : null,
          `<span class="mono">RX ${formatBytes(s.bytes_in)} / TX ${formatBytes(s.bytes_out)}</span>`,
        ]
          .filter(Boolean)
          .join("");

        const killBtn =
          s.status === "revoked"
            ? ""
            : `<button type="button" class="btn btn-danger btn-sm" data-kill="${escHtml(s.id)}" data-label="${escHtml(s.label)}">KILL</button>`;

        return `
          <article class="${cardCls}">
            <div class="slot-top">
              <div class="slot-title-group">
                <span class="${pillCls}"><span class="${dotCls}"></span>${statusLabel[s.status] || s.status}</span>
                <span class="slot-label">${escHtml(s.label)}</span>
              </div>
              <div class="slot-actions">
                ${killBtn}
                <button type="button" class="btn btn-ghost btn-sm" data-del-slot="${escHtml(s.id)}" data-label="${escHtml(s.label)}">Usuń</button>
              </div>
            </div>
            <div class="slot-meta">${metaParts}</div>
            <div class="port-chips">${chipsHtml}</div>
            ${cmdHtml}
          </article>`;
      })
      .join("");
  }

  function renderForwards(forwards) {
    if (forwards.length === 0) {
      fwdTbody.innerHTML = `
        <tr>
          <td colspan="7" class="muted" style="text-align:center; padding: 24px;">
            Brak aktywnych forwardów SOCKS5. Dodaj wpis powyżej, aby udostępnić host klienta na lokalnym porcie.
          </td>
        </tr>`;
      return;
    }

    fwdTbody.innerHTML = forwards
      .map((f) => {
        const up = Boolean(f.running && f.slot_status !== "revoked");
        const localAddr = `127.0.0.1:${f.local_port}`;
        const errHtml = f.last_error
          ? `<span class="fwd-err mono">${escHtml(f.last_error)}</span>`
          : "";
        return `
          <tr>
            <td><span class="dot ${up ? "dot--online" : "dot--revoked"}" title="${up ? "Aktywny" : "Zatrzymany"}"></span></td>
            <td>
              <strong>${escHtml(f.label)}</strong>
              <div class="muted mono" style="font-size:11px;">${escHtml(f.slot_label)} · ${escHtml(f.proto.toUpperCase())}</div>
            </td>
            <td class="mono">${escHtml(f.target_host)}:${f.target_port}${errHtml}</td>
            <td>
              <button type="button" class="inline-code-btn" data-copy="${localAddr}" title="Kopiuj adres lokalny">${localAddr}</button>
            </td>
            <td class="mono" style="font-size:12px;">
              ${f.active_conns} akt. · ${formatBytes(f.bytes_in)} / ${formatBytes(f.bytes_out)}
            </td>
            <td>
              <button type="button" class="inline-code-btn" data-copy="${escHtml(f.client_cmd)}" title="Kopiuj komendę klienta">${escHtml(f.client_cmd)}</button>
            </td>
            <td class="col-actions">
              <button type="button" class="btn btn-ghost btn-xs" data-del-fwd="${escHtml(f.id)}">Usuń</button>
            </td>
          </tr>`;
      })
      .join("");
  }

  async function refreshAll() {
    try {
      const [st, sl, fw] = await Promise.all([
        apiFetch("/api/status"),
        apiFetch("/api/slots"),
        apiFetch("/api/forwards"),
      ]);
      renderStatus(st);
      renderSlots(sl.slots || []);
      renderForwards(fw.forwards || []);
    } catch (err) {
      if (err.message !== "Unauthorized") {
        console.warn("Refresh error:", err.message);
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
      loginError.textContent = err.message || "Błąd logowania.";
      loginError.hidden = false;
    }
  });

  btnLogout.addEventListener("click", async () => {
    try {
      await apiFetch("/api/logout", { method: "POST" });
    } catch {}
    showLogin();
  });

  btnCopyCf.addEventListener("click", () => {
    const val = currentCfUrl || cfUrlEl.textContent.trim();
    if (val && val !== "—" && !val.startsWith("Inicjalizacja")) {
      copyText(val, "Skopiowano URL tunelu");
    }
  });

  btnKillAll.addEventListener("click", async () => {
    if (!confirm("Zakończyć (KILL) wszystkie aktywne sloty, unieważnić ich tokeny i zatrzymać forwardy?")) {
      return;
    }
    try {
      await apiFetch("/api/kill-all", { method: "POST" });
      showToast("Wszystkie sloty zostały zakończone (KILL)");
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
      showToast(`Utworzono slot: ${res.slot.label}`);
      refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  slotsList.addEventListener("click", async (e) => {
    const copyBtn = e.target.closest("[data-copy]");
    if (copyBtn) {
      copyText(copyBtn.dataset.copy, `Skopiowano ${copyBtn.dataset.copy}`);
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
            ? "Skopiowano polecenie Linux / macOS"
            : "Skopiowano polecenie PowerShell";
        copyText(text, msg);
      }
      return;
    }
    const killBtn = e.target.closest("[data-kill]");
    if (killBtn) {
      const id = killBtn.dataset.kill;
      const label = killBtn.dataset.label;
      if (!confirm(`Uruchomić zdalny KILL dla slotu "${label}"?\nToken i klucz zostaną cofnięte, a zdalny klient zakończy pracę.`)) {
        return;
      }
      try {
        await apiFetch(`/api/slots/${id}/kill`, { method: "POST" });
        showToast(`Slot "${label}" zakończony (KILL)`);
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
      if (!confirm(`Usunąć slot "${label}" oraz przypisane forwardy?`)) {
        return;
      }
      try {
        await apiFetch(`/api/slots/${id}`, { method: "DELETE" });
        showToast(`Usunięto slot "${label}"`);
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    }
  });

  fwdProtoSelect.addEventListener("change", () => {
    const defPort = PROTO_DEFAULT_PORTS[fwdProtoSelect.value];
    if (defPort) fwdPortInput.value = String(defPort);
  });

  createFwdForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!fwdSlotSelect.value) {
      showToast("Najpierw utwórz aktywny slot", true);
      return;
    }
    try {
      const res = await apiFetch("/api/forwards", {
        method: "POST",
        body: JSON.stringify({
          slot_id: fwdSlotSelect.value,
          label: fwdLabelInput.value.trim(),
          target_host: fwdHostInput.value.trim(),
          target_port: Number(fwdPortInput.value),
          proto: fwdProtoSelect.value,
        }),
      });
      fwdLabelInput.value = "";
      fwdHostInput.value = "";
      showToast(`Dodano forward na 127.0.0.1:${res.forward.local_port}`);
      refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  fwdTbody.addEventListener("click", async (e) => {
    const copyBtn = e.target.closest("[data-copy]");
    if (copyBtn) {
      copyText(copyBtn.dataset.copy, "Skopiowano do schowka");
      return;
    }
    const delBtn = e.target.closest("[data-del-fwd]");
    if (delBtn) {
      try {
        await apiFetch(`/api/forwards/${delBtn.dataset.delFwd}`, { method: "DELETE" });
        showToast("Usunięto forward");
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    }
  });

  // Boot
  (async () => {
    try {
      const me = await fetch("/api/me", { credentials: "same-origin" }).then((r) => r.json());
      if (me && me.authenticated) {
        showApp();
      } else {
        showLogin();
      }
    } catch {
      showLogin();
    }
  })();
})();
