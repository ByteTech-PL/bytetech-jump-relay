/* Encrypted copies only. Never persist form values or the unlocked preview. */
window.initRelayProfiles = ({ apiFetch, refreshAll, showToast, counts }) => {
  const { t } = window.relayLanguage;
  const get = id => document.getElementById("profile-" + id);
  const dialog = document.getElementById("profiles");
  const save = get("save"), load = get("load"), list = get("list"), file = get("file");
  const tabs = dialog.querySelectorAll("[data-profile-tab]");
  const prefix = "btjr.v1.";
  const maxBytes = 131072;
  let reviewed = null;
  let busy = false;
  let generation = 0;

  function message(text = "", failed = false) {
    get("message").hidden = !text;
    get("message").classList.toggle("error", failed);
    get("message").textContent = text;
  }

  function failure(error) {
    if (error.reference || error.operatorMessage) return message(error.message, true);
    const texts = {
      profile_empty: ["Brak otwartych slotów.", "No open slots."],
      profile_input: ["Użyj hasła profilu o długości od 12 do 256 znaków.", "Use a passphrase of 12 to 256 characters."],
      profile_separate: ["Użyj innego hasła niż hasło operatora.", "Choose a passphrase different from your operator password."],
      profile_repeat: ["Hasła profilu nie są identyczne.", "The passphrases do not match."],
      profile_operator: ["Nieprawidłowe hasło operatora.", "Incorrect operator password."],
      profile_size: ["Limit pliku to 128 KiB.", "The file limit is 128 KiB."],
      profile_invalid: ["Błędne hasło albo nieprawidłowy plik.", "Wrong passphrase or invalid file."],
      profile_select: ["Wybierz kopię z listy albo plik .btjr.", "Select a saved copy or a .btjr file."],
      profile_conflict: ["Konfiguracja różni się od bieżącej. Nie nadpisano żadnych sesji.", "Configuration conflict. No sessions were overwritten."],
      profile_failed: ["Nie udało się przywrócić profilu. Sprawdź dostępne porty.", "Could not restore the profile. Check port availability."],
      profile_storage: ["Zapis w przeglądarce niedostępny. Wyeksportuj plik.", "Browser storage is unavailable. Export a file instead."],
      profile_context: ["Użyj HTTPS lub adresu lokalnego.", "Use HTTPS or a loopback address."],
    };
    message(t(...(texts[error.message] || ["Operacja nie powiodła się.", "Operation failed."])), true);
  }

  function clearPreview() {
    if (reviewed) load.elements.operator.value = "";
    reviewed = null;
    get("review").hidden = true;
    get("operator-label").hidden = false;
    load.elements.operator.disabled = false;
    get("summary").replaceChildren();
    get("impact").textContent = "";
    get("preview").hidden = false;
    message();
  }

  function syncSource() {
    load.elements.operator.value = "";
    clearPreview();
    get("export").disabled = get("delete").disabled = !list.value;
  }

  function updateList(selected = "") {
    list.replaceChildren(new Option(t("Wybierz kopię…", "Choose a copy…"), ""));
    try {
      const keys = Object.keys(localStorage).filter(k => /^btjr\.v1\.\d{13}$/.test(k)).sort().reverse();
      for (const key of keys) {
        const stamp = new Date(Number(key.slice(prefix.length)));
        list.add(new Option(stamp.toLocaleString(t("pl-PL", "en-GB")), key));
      }
      list.value = selected;
    } catch { list.disabled = true; }
    syncSource();
  }

  function store(data) {
    const id = prefix + Date.now();
    try { localStorage.setItem(id, data); }
    catch { throw new Error("profile_storage"); }
    return id;
  }

  function download(data) {
    if (!data || !data.startsWith("BTJR1.")) throw new Error("profile_invalid");
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([data], {type:"application/octet-stream"}));
    a.download = "Jump-Relay-" + new Date().toISOString().replace(/[:.]/g, "-") + ".btjr";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 15000);
  }

  function switchTab(tab, selected) {
    save.reset();
    load.reset();
    save.hidden = tab !== "save";
    load.hidden = !save.hidden;
    tabs.forEach(b => b.setAttribute("aria-pressed", String(b.dataset.profileTab === tab)));
    updateList(selected);
    const [slots, services] = counts();
    get("count").textContent = t("Sloty: ", "Slots: ") + slots + t(" · Przekierowania: ", " · Forwards: ") + services;
    save.querySelectorAll("button").forEach(b => { b.disabled = !slots; });
  }

  function request(operation, data) {
    if (!window.isSecureContext) throw new Error("profile_context");
    return apiFetch("/api/profiles/" + operation, {
      method: "POST", cache: "no-store",
      headers: {"Content-Type":"application/json", "X-Relay-Profile":"1"},
      body: JSON.stringify(data),
    });
  }

  async function run(action) {
    if (busy) return;
    busy = true;
    const token = generation;
    const body = dialog.querySelector(".profile-body");
    body.inert = true;
    message(t("Przetwarzanie…", "Working…"));
    try { await action(() => dialog.open && generation === token); }
    catch (error) { if (dialog.open && token === generation) failure(error); }
    finally { body.inert = false; busy = false; }
  }

  document.getElementById("open-profiles").onclick = () => {
    switchTab(counts()[0] ? "save" : "load");
    dialog.showModal();
  };
  get("close").onclick = () => dialog.close();
  dialog.addEventListener("close", () => {
    generation++;
    save.reset();
    load.reset();
    clearPreview();
  });
  tabs.forEach(button => { button.onclick = () => switchTab(button.dataset.profileTab); });
  file.onchange = () => { list.value = ""; syncSource(); };
  list.onchange = () => { file.value = ""; syncSource(); };
  load.elements.passphrase.oninput = clearPreview;
  get("export").onclick = () => {
    try { download(localStorage.getItem(list.value)); } catch (error) { failure(error); }
  };
  get("delete").onclick = () => {
    if (!list.value || !confirm(t("Usunąć zaszyfrowaną kopię z tej przeglądarki?", "Delete this encrypted copy from this browser?"))) return;
    try { localStorage.removeItem(list.value); updateList(); } catch { failure(new Error("profile_storage")); }
  };

  save.onsubmit = event => {
    event.preventDefault();
    const exportFile = event.submitter?.value === "export";
    run(async current => {
      const fields = save.elements;
      const passphrase = fields.passphrase.value;
      if (passphrase !== fields.repeat.value) throw new Error("profile_repeat");
      const operator = fields.operator.value;
      fields.operator.value = "";
      const result = await request("seal", {passphrase, operator});
      if (!current()) return;
      if (exportFile) {
        download(result.archive);
        save.reset();
        message(t("Zaszyfrowany plik jest gotowy.", "Encrypted file prepared."));
      } else {
        const id = store(result.archive);
        switchTab("load", id);
        message(t("Zapisano w tej przeglądarce.", "Saved in this browser."));
      }
    });
  };

  load.onsubmit = event => {
    event.preventDefault();
    if (reviewed) {
      if (reviewed.mode !== "conflict") get("apply").focus();
      return;
    }
    run(async current => {
      const operator = load.elements.operator.value;
      load.elements.operator.value = "";
      const input = file.files[0];
      if (input && input.size > maxBytes) throw new Error("profile_size");
      const archive = input ? await input.text() : list.value && localStorage.getItem(list.value);
      if (!current()) return;
      if (!archive) throw new Error("profile_select");
      if (!archive.startsWith("BTJR1.") || archive.length > maxBytes) throw new Error("profile_invalid");
      const summary = await request("preview", {archive, operator, passphrase:load.elements.passphrase.value});
      if (!current()) return;
      clearPreview();
      const box = get("summary");
      for (const slot of summary.slots) {
        const title = document.createElement("strong");
        title.textContent = slot.label;
        const ul = document.createElement("ul");
        for (const f of slot.forwards) {
          const item = document.createElement("li");
          item.textContent = f.label + " · " + f.proto.toUpperCase() + " · " + f.host + ":" + f.port +
            (f.username ? t(" · login ", " · account ") + f.username : "") +
            (f.has_password ? t(" · z hasłem", " · password included") : "");
          if (f.services) {
            item.textContent += " · " + f.services.map(s => s.name + " " + s.port).join(", ");
          }
          ul.append(item);
        }
        box.append(title, ul);
      }
      const mode = summary.mode;
      reviewed = {archive, mode};
      get("preview").hidden = true;
      get("review").hidden = false;
      get("store").hidden = !input;
      get("apply").hidden = mode === "conflict";
      get("approval-note").hidden = mode === "conflict";
      get("operator-label").hidden = mode === "conflict";
      load.elements.operator.disabled = mode === "conflict";
      get("impact").textContent = mode === "new"
        ? t("Powstaną nowe sloty i przekierowania. Porty mogą się zmienić. Uruchom nowe polecenia na hostach.", "New slots and forwards will be created. Ports may change. Run the new commands on the hosts.")
        : mode === "unlock"
          ? t("Konfiguracja pasuje. Uzupełnimy tylko brakujące hasła w pamięci.", "Configuration matches. Only missing in-memory passwords will be restored.")
          : t("Konflikt z bieżącą konfiguracją. Aktywne sesje pozostają bez zmian.", "Configuration conflict. Your current sessions will remain unchanged.");
      get("review").scrollIntoView({block:"nearest"});
    });
  };

  get("store").onclick = () => {
    if (!reviewed) return;
    try {
      const id = store(reviewed.archive);
      switchTab("load", id);
      message(t("Zapisano zaszyfrowaną kopię.", "Encrypted copy saved."));
    } catch (error) { failure(error); }
  };
  get("apply").onclick = () => {
    if (!reviewed || reviewed.mode === "conflict" || !load.reportValidity()) return;
    run(async current => {
      const operator = load.elements.operator.value;
      load.elements.operator.value = "";
      await request("restore", {...reviewed, operator, passphrase:load.elements.passphrase.value});
      if (current()) {
        dialog.close();
        showToast(t("Przywrócono profil.", "Profile restored."));
      }
      await refreshAll();
    });
  };
};
