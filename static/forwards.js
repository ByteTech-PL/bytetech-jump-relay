/* Service dashboard. No commands or secrets in tooltip text. */
window.initForwards = ({ apiFetch, copyText, escHtml, formatBytes, forwardError, getSlots,
                         getForwards, refreshAll, rememberAction, showToast }) => {
  const { t } = window.relayLanguage;
  const defaultCount = 5;
  const maxServices = defaultCount + 5;
  const byId = id => document.getElementById(id);
  const tbody = byId("fwd-tbody");
  const modal = byId("edit-forward");
  const form = byId("edit-form");
  const fields = name => byId("edit-" + name);
  const tip = byId("action-tip");
  const icons = {
    command:"M9 5H5v16h14V5h-4M9 3h6v4H9zM8 11l3 3-3 3m5 0h3",
    probe:"M2 12h5l3-9 4 18 3-9h5",
    console:"M3 4h18v16H3zM7 9l3 3-3 3m6 0h4",
    open:"M14 4h6v6m0-6L10 14m0-9H4v15h15v-6",
    download:"M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5",
    copy:"M6 4h16l-4 16H2ZM9 8l4 4-6 4m6 0h3",
    edit:"M4 16 16 4a2.8 2.8 0 0 1 4 4L8 20l-5 1ZM14 6l4 4",
    remove:"M3 6h18M9 6V3h6v3m-10 0 1 15h12l1-15M10 10v7m4-7v7",
  };
  const icon = key => `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="${icons[key]}"/></svg>`;
  const hints = text => `data-hint="${escHtml(text)}" aria-label="${escHtml(text)}"`;
  let anchor;
  function hideHint() {
    tip.hidden = true;
    anchor = null;
  }
  function showHint(target) {
    if (!target) return;
    anchor = target;
    tip.textContent = target.dataset.hint;
    tip.hidden = false;
    const rect = target.getBoundingClientRect();
    const x = rect.left + rect.width / 2 - tip.offsetWidth / 2;
    tip.style.left = Math.max(12, Math.min(innerWidth - tip.offsetWidth - 12, x)) + "px";
    const above = rect.top - tip.offsetHeight - 8;
    tip.style.top = (above > 8 ? above : rect.bottom + 8) + "px";
  }
  for (const type of ["pointerover", "focusin"]) {
    tbody.addEventListener(type, ev => showHint(ev.target.closest("[data-hint]")));
  }
  for (const type of ["pointerout", "focusout"]) {
    tbody.addEventListener(type, ev => {
      if (anchor?.contains(ev.target) && !anchor.contains(ev.relatedTarget)) hideHint();
    });
  }
  document.addEventListener("keydown", e => { if (e.key === "Escape") hideHint(); });
  window.addEventListener("resize", hideHint);
  window.addEventListener("scroll", () => {
    if (!anchor) return;
    const rect = anchor.getBoundingClientRect();
    if (rect.bottom <= 0 || rect.top >= innerHeight) return hideHint();
    if (anchor.matches(":hover, :focus")) showHint(anchor);
    else hideHint();
  }, true);

  const stamp = seconds => seconds
    ? new Date(seconds * 1000).toLocaleString(t("pl-PL", "en-GB")) : "";
  function diagnostic(message) {
    if (/connection refused|errno 111/i.test(message)) {
      return t("Odmowa połączenia. Sprawdź dostępność slotu i port usługi.",
               "Connection refused. Check the slot and service port.") + (/111/.test(message) ? " (111)" : "");
    }
    return forwardError(message);
  }
  function indicator(f) {
    const stopped = !f.running || f.slot_status === "revoked";
    const state = stopped ? "off" : f.last_error || f.probe_ok === false ? "error"
      : f.probe_ok === true ? "online" : "pending";
    const label = {
      off:t("Wyłączone","Stopped"), error:t("Brak połączenia","Connection failed"),
      online:t("Połączono","Connected"), pending:t("Brak pomiaru","Not tested"),
    }[state];
    const value = state === "online" && f.probe_ms != null ? f.probe_ms + " ms"
      : state === "error" ? "!" : state === "off" ? "×" : "—";
    const lines = [label + (state === "online" ? " · " + value : "")];
    if (f.checked_at) lines.push((f.last_source === "test" ? t("Test", "Test") :
      t("Połączenie", "Connection")) + " · " + stamp(f.checked_at));
    if (state === "error" && f.last_error) lines.push(diagnostic(f.last_error));
    else if (f.last_failure) lines.push(t("Poprzedni błąd", "Previous error") + " · " +
      stamp(f.last_failure_at) + "\n" + diagnostic(f.last_failure));
    if (f.probe_banner) lines.push(f.probe_banner);
    return `<button type="button" class="bt-indicator" data-state="${state}" ${hints(lines.join("\n"))}>${value}</button>`;
  }

  function tools(f) {
    const id = escHtml(f.id);
    const button = (kind, attr, title, mod="") =>
      `<button type="button" class="bt-tool ${mod}" data-${attr}="${id}" ${hints(title)}>${icon(kind)}</button>`;
    const link = (kind, href, title) =>
      `<a class="bt-tool bt-tool--primary" href="${href}" target="_blank" rel="noopener noreferrer" ${hints(title)}>${icon(kind)}</a>`;
    const actions = [];
    if (f.slot_status !== "revoked" && !f.client_cmd) {
      actions.push(button("edit","edit-fwd",t("Popraw nazwę użytkownika", "Correct the account name")));
    } else if (f.slot_status !== "revoked") {
      actions.push(button("command","client",t("Kopiuj komendę klienta","Copy client command")));
      actions.push(button("probe","probe-fwd",t("Test połączenia","Test connection")));
      if (f.proto === "ssh" && !f.ssh_fingerprint) {
        actions.push(button("console","trust-ssh",t("Ustaw odcisk klucza SSH","Register SSH fingerprint"),"bt-tool--primary"));
      } else if (["ssh","winrm"].includes(f.proto)) {
        const label = f.proto === "ssh" ? t("Konsola SSH · zapisany odcisk", "SSH console · fingerprint saved") : t("Konsola","Console");
        actions.push(button("console","open-term",label,"bt-tool--primary"));
      } else if (f.proto === "rdp") {
        actions.push(link("download","/api/forwards/" + id + "/rdp",t("Pobierz plik RDP","Download RDP file")));
      } else if (["http","https"].includes(f.proto)) {
        const title = t("Otwórz osobną stronę", "Open isolated website") + " · " + f.target_host + ":" + f.target_port;
        if (f.website_available) {
          actions.push(`<a class="bt-tool bt-tool--primary web-link" href="/proxy/${id}/"
            target="_blank" rel="noopener noreferrer" ${hints(title)}>${icon("open")}WWW</a>`);
        } else {
          const note = t("Strona wymaga lokalnego panelu lub osobnej domeny HTTPS.", "Use the local dashboard or configure a separate HTTPS domain.");
          actions.push(`<span class="bt-tool web-link" tabindex="0" aria-disabled="true" ${hints(note)}>WWW</span>`);
        }
      }
      if (f.has_password && ["winrm","rdp"].includes(f.proto)) {
        actions.push(button("copy","quick-cmd", f.proto === "winrm"
          ? t("Kopiuj PS z hasłem","Copy PowerShell with password")
          : t("Kopiuj logowanie RDP z hasłem","Copy RDP login with password")));
      }
      actions.push(button("edit","edit-fwd",t("Edytuj host i usługi","Edit host and services")));
    }
    actions.push(button("remove","del-fwd",t("Usuń host","Delete host"),"bt-tool--danger"));
    return actions.join("");
  }

  function endpoint(host,port) {
    const name = host.includes(":") ? "[" + host + "]" : host;
    const addr = name + ":" + port;
    return `<button type="button" class="bt-endpoint" data-copy="${escHtml(addr)}"
      ${hints(t("Kopiuj ", "Copy ") + addr)}><span>${escHtml(name)}</span><span>:${Number(port)}</span></button>`;
  }

  function identity(value, label) {
    const name = value || "—";
    const tag = label ? "strong" : "span";
    return `<${tag} class="${label ? "entry-name" : "entry-meta"}">${escHtml(name)}</${tag}>`;
  }

  // bytes_in flows into Relay from the local client. Display both directions
  // from that client's perspective, not the listener's perspective.
  function traffic(f) {
    const size = value => {
      const n = Number(value || 0);
      if (n < 1024 ** 3) return formatBytes(n);
      const power = Math.min(5, Math.floor(Math.log(n) / Math.log(1024)));
      return (n / (1024 ** power)).toFixed(1) + " " + ["GB", "TB", "PB"][power - 3];
    };
    const download = size(f.bytes_out);
    const upload = size(f.bytes_in);
    const description = t("Pobieranie", "Download") + " " + download + " · " +
      t("Wysyłanie", "Upload") + " " + upload;
    return `<div class="bt-traffic" role="group" ${hints(description)}>
      <span><b>↓RX</b>${download}</span><span><b>↑TX</b>${upload}</span>
    </div>`;
  }

  // Only service definitions are reusable. Hosts keep independent copies.
  const serviceName = name => name.trim().toLowerCase();
  function sharedServices(forwards) {
    const choices = new Map();
    for (const f of forwards) {
      if (f.slot_status === "revoked") continue;
      for (const {name, proto, port} of f.service_list.services.slice(defaultCount)) {
        const key = JSON.stringify([serviceName(name), proto, port]);
        if (!choices.has(key)) choices.set(key, {name, proto, port});
      }
    }
    return [...choices.values()];
  }

  function cells(f, shared) {
    const list = f.service_list;
    let options = list.services.map((s,i) =>
      `<option value="${i}" ${i === list.active ? "selected" : ""}>${escHtml(s.name)}</option>`
    ).join("");
    const local = new Set(list.services.map(s => serviceName(s.name)));
    const available = shared.filter(s => !local.has(serviceName(s.name)));
    if (available.length) {
      const full = list.services.length >= maxServices;
      const group = full ? t("Limit 5 usług własnych", "Custom service limit reached")
        : t("Z innych hostów", "From other hosts");
      options += `<optgroup label="${group}" ${full ? "disabled" : ""}>` + available.map(s =>
        `<option value="${escHtml(JSON.stringify(s))}">${escHtml(s.name)} · ${s.proto.toUpperCase()} ${s.port}</option>`
      ).join("") + "</optgroup>";
    }
    return [
      identity(f.label, true), identity(f.slot_label),
      identity((f.username || "—") + (f.has_password ? " ✓" : "")),
      endpoint("127.0.0.1",f.local_port),
      endpoint(f.target_host,f.target_port),
      `<select class="bt-control service-choice" data-service="${escHtml(f.id)}"
        aria-label="${escHtml(t("Usługa", "Service") + " · " + f.label)}"
        ${f.slot_status === "revoked" ? "disabled" : ""}>${options}</select>`,
      String(Number(f.active_conns)),
      traffic(f),
      `<div class="bt-tools">${tools(f)}</div>`, indicator(f),
    ];
  }

  // Patch individual cells. Polling must not close an open selector or steal focus.
  const markup = new WeakMap();
  const identityObserver = new ResizeObserver(entries => {
    for (const {target} of entries) {
      if (target.scrollWidth > target.clientWidth) {
        target.dataset.hint = target.textContent;
        target.tabIndex = 0;
      } else {
        delete target.dataset.hint;
        target.removeAttribute("tabindex");
      }
    }
  });

  function render(forwards) {
    const restore = rememberAction(tbody);
    const headers = tbody.closest("table").tHead.rows[0].cells;
    const old = new Map(Array.from(tbody.rows, row => [row.dataset.row,row]));
    if (!forwards.length) {
      identityObserver.disconnect();
      tbody.innerHTML = `<tr><td colspan="${headers.length}" class="muted">${t("Brak aktywnych przekierowań.", "No active forwards.")}</td></tr>`;
      hideHint();
      return;
    }
    const shared = sharedServices(forwards);
    for (const [i,f] of forwards.entries()) {
      const row = old.get(f.id) || document.createElement("tr");
      row.dataset.row = f.id;
      old.delete(f.id);
      if (tbody.rows[i] !== row) tbody.insertBefore(row,tbody.rows[i] || null);
      cells(f, shared).forEach((value,k) => {
        const cell = row.cells[k] || row.insertCell();
        cell.dataset.title = headers[k].textContent;
        cell.dataset.col = headers[k].dataset.col;
        if (markup.get(cell) !== value) {
          if (cell.contains(anchor)) hideHint();
          const previous = cell.querySelector(".entry-name, .entry-meta");
          if (previous) identityObserver.unobserve(previous);
          cell.innerHTML = value;
          const identity = cell.querySelector(".entry-name, .entry-meta");
          if (identity) identityObserver.observe(identity);
          markup.set(cell,value);
        }
      });
    }
    old.forEach(row=>{
      row.querySelectorAll(".entry-name,.entry-meta").forEach(el => identityObserver.unobserve(el));
      row.remove();
    });
    if (anchor && !anchor.isConnected) hideHint();
    restore();
  }

  let editing, restoreFocus = () => {};
  const rows = fields("services");
  function addService(item, active = false) {
    const row = document.createElement("div");
    row.className = "service-row";
    const custom = rows.children.length >= defaultCount;
    const label = t("Port usługi", "Service port");
    const types = ["tcp","https","http","ssh","rdp","winrm"];
    row.innerHTML = `
      <input type="radio" name="active" aria-label="${t("Ustaw jako aktywną","Set active")}">
      <input class="bt-input name" aria-label="${t("Nazwa usługi","Service name")}" maxlength="32" required
        placeholder="${t("Nazwa","Name")}" ${custom ? "" : "readonly"}>
      <select class="bt-control protocol" aria-label="${t("Protokół","Protocol")}" ${custom ? "" : "hidden"}>
        ${types.map(v=>`<option value="${v}">${v === "winrm" ? "WinRM" : v.toUpperCase()}</option>`).join("")}
      </select>
      <input class="bt-input port" aria-label="${label}" type="number" min="1" max="65535" required placeholder="Port">
      ${custom ? `<button type="button" class="bt-tool bt-tool--danger" aria-label="${t("Usuń usługę","Remove service")}">${icon("remove")}</button>` : ""}`;
    row.querySelector(".name").value = item.name;
    row.querySelector(".port").setAttribute("aria-label", label + " " + item.name);
    row.querySelector(".protocol").value = item.proto;
    row.querySelector(".port").value = item.port;
    row.querySelector("[type=radio]").checked = active;
    if (custom) row.querySelector("button").onclick = () => {
      if (row.querySelector("[type=radio]").checked) rows.querySelector("[type=radio]").checked = true;
      row.remove();
      byId("add-service").disabled = false;
    };
    rows.append(row);
    byId("add-service").disabled = rows.children.length >= maxServices;
    return row;
  }

  byId("add-service").onclick = () => {
    const row = addService({name:"", proto:"tcp", port:""},true);
    row.querySelector(".name").focus();
  };
  function edit(f) {
    hideHint();
    restoreFocus = rememberAction(tbody);
    editing = f;
    form.reset();
    fields("error").hidden = true;
    const slots = getSlots().filter(s=>s.status !== "revoked");
    fields("slot").replaceChildren(...slots.map(s=>new Option(s.label,s.id)));
    fields("slot").value = f.slot_id;
    fields("label").value = f.label;
    fields("user").value = f.username || "";
    fields("host").value = f.target_host;
    fields("trust").hidden = f.proto !== "ssh";
    fields("fingerprint").value = f.ssh_fingerprint || "";
    const host = f.target_host.includes(":") ? "[" + f.target_host + "]" : f.target_host;
    fields("key-target").textContent = "SSH · " + host + ":" + f.target_port;
    fields("key-hint").textContent = t(
      "Wklej odcisk SHA256 od administratora hosta. Puste pole wyłącza konsolę SSH. Zmianę celu zapisz osobno.",
      "Paste the SHA256 fingerprint from the host administrator. Leave blank to disable the SSH console. Save destination changes separately."
    );
    fields("clear").disabled = !f.has_password;
    fields("password").disabled = false;
    fields("password").placeholder = f.has_password
      ? t("Puste zachowuje hasło","Leave blank to keep") : t("Opcjonalne","Optional");
    rows.replaceChildren();
    f.service_list.services.forEach((s,i)=>addService(s, i===f.service_list.active));
    modal.showModal();
  }
  fields("clear").onchange = e => {
    fields("password").disabled = e.target.checked;
    if (e.target.checked) fields("password").value = "";
  };
  fields("close").onclick = fields("cancel").onclick = () => modal.close();
  modal.onclose = () => {
    form.reset();
    editing = null;
    restoreFocus();
    restoreFocus = () => {};
  };
  const errorText = code => {
    const messages = {
      edit_slot:["Slot nie jest aktywny.", "Slot not active."],
      edit_input:["Sprawdź host, login, porty i unikalne nazwy usług.", "Check the host, account name, ports and unique service names."],
      edit_password:["Zmieniasz host, slot lub login. Podaj nowe hasło lub zaznacz usunięcie dotychczasowego.", "Host, slot or user changed. Enter a new password or remove the saved one."],
      edit_ssh_pin:["Sprawdź odcisk SHA256. Zmianę celu zapisz osobno.", "Check the SHA256 fingerprint. Save destination changes separately."],
      edit_stale:["Wpis został zmieniony. Otwórz edytor ponownie.", "This entry changed. Reopen the editor."],
      edit_busy:["Zamknij aktywne połączenia przed zmianą celu.", "Close active connections before changing destinations."],
      edit_missing:["Wpis już nie istnieje.", "This entry no longer exists."],
    };
    return t(...(messages[code] || ["Nie udało się zapisać zmian.", "Could not save changes."]));
  };
  async function patch(f,changes) {
    await apiFetch("/api/forwards/" + encodeURIComponent(f.id), {
      method:"PATCH", body:JSON.stringify({revision:f.revision,...changes}),
    });
    await refreshAll();
  }

  form.onsubmit = async ev => {
    ev.preventDefault();
    const f = editing;
    const submit = ev.submitter || form.querySelector('[type="submit"]');
    if (!f || submit.disabled) return;
    const entries = Array.from(rows.children);
    const services = entries.map(row=>({
      name:row.querySelector(".name").value.trim(),
      proto:row.querySelector(".protocol").value,
      port:row.querySelector(".port").valueAsNumber,
    }));
    const active = entries.findIndex(row=>row.querySelector("[type=radio]").checked);
    submit.disabled = true;
    fields("error").hidden = true;
    try {
      const pin = fields("fingerprint").value.trim();
      await patch(f,{
        ...(f.proto === "ssh" && pin !== (f.ssh_fingerprint || "") ? {ssh_fingerprint:pin} : {}),
        slot_id:fields("slot").value, label:fields("label").value.trim(),
        target_host:fields("host").value.trim(), username:fields("user").value.trim(),
        password:fields("password").value, clear_password:fields("clear").checked,
        service_list:{services,active},
      });
      if (editing === f) modal.close();
      showToast(t("Zapisano zmiany hosta.", "Host updated."));
    } catch (error) {
      if (editing === f) {
        fields("error").textContent = (error.reference || error.operatorMessage) ? error.message : errorText(error.message);
        fields("error").hidden = false;
      }
    } finally { submit.disabled = false; }
  };

  tbody.addEventListener("change", async e => {
    const select = e.target.closest("[data-service]");
    if (!select) return;
    const f = getForwards().find(v=>v.id === select.dataset.service);
    if (!f) return;
    select.disabled = true;
    try {
      const choice = JSON.parse(select.value);
      if (typeof choice === "number") {
        await patch(f,{active:choice});
      } else {
        const services = [...f.service_list.services, choice];
        await patch(f,{service_list:{services,active:services.length - 1}});
      }
      showToast(t("Zmieniono usługę.", "Service changed."));
    } catch (error) {
      select.value = String(f.service_list.active);
      showToast((error.reference || error.operatorMessage) ? error.message : errorText(error.message),true);
      await refreshAll();
    } finally { select.disabled = false; }
  });
  tbody.addEventListener("click", e => {
    const button = e.target.closest("[data-edit-fwd],[data-trust-ssh]");
    const id = button?.dataset.editFwd || button?.dataset.trustSsh;
    const f = getForwards().find(v=>v.id === id);
    if (f) {
      edit(f);
      if (button.dataset.trustSsh) fields("fingerprint").focus();
    }
    const copy = e.target.closest("[data-client]");
    const entry = getForwards().find(v=>v.id === copy?.dataset.client);
    if (entry?.client_cmd) copyText(entry.client_cmd,t("Skopiowano komendę klienta","Client command copied"));
    const status = e.target.closest(".bt-indicator");
    if (status) showHint(status);
  });
  document.addEventListener("pointerdown", e => {
    if (!e.target.closest("[data-hint]")) hideHint();
  });
  return { render, close:() => { hideHint(); if (modal.open) modal.close(); } };
};
