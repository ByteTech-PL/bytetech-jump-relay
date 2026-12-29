/* Translate the original static copy only. Never translate user data or commands. */
window.relayLanguage = (() => {
  const en = {
    "Zaloguj się do panelu operatora.": "Sign in to the operator panel.",
    "Hasło operatora": "Operator password",
    "Wprowadź hasło": "Enter your password",
    "Pokaż hasło": "Show password",
    "Zaloguj się": "Sign in",
    "Przejdź do treści": "Skip to content",
    "Panel operatora": "Operator panel",
    "Sesje": "Sessions",
    "Usługi": "Services",
    "Profile": "Profiles",
    "Instrukcja": "Help",
    "Wyloguj": "Sign out",
    "Tunel…": "Tunnel…",
    "Kopiuj URL": "Copy URL",
    "Podsumowanie stanu": "Status summary",
    "Aktywne sloty": "Active slots",
    "Sesje online": "Online sessions",
    "Odświeżanie co 3 s": "Refreshes every 3 s",
    "Forwardy usług": "Service forwards",
    "Czas pracy": "Uptime",
    "Sloty sesji": "Session slots",
    "Etykieta, np. Biuro-01": "Label, e.g. Office-01",
    "Etykieta nowego slotu": "New slot label",
    "+ Nowy slot": "+ New slot",
    "Zakończ wszystkie aktywne sesje i forwardy": "End all active sessions and forwards",
    "Zakończ wszystkie": "End all",
    "Forwarder usług": "Service forwarding",
    "Etykieta": "Label",
    "Protokół": "Protocol",
    "Login (opc.)": "Username (optional)",
    "np. admin": "e.g. admin",
    "Hasło (opc.)": "Password (optional)",
    "w pamięci sesji": "In session memory",
    "Zdalny adres": "Remote address",
    "Usługa": "Service",
    "Połączenia": "Connections",
    "Ruch": "Traffic",
    "np. Biuro": "e.g. Office",
    "Host lub IP": "Host or IP",
    "+ Dodaj host": "+ Add host",
    "Edytuj host": "Edit host",
    "Nowe hasło": "New password",
    "Puste zachowuje hasło": "Leave blank to keep",
    "Usuń zapisane hasło": "Remove saved password",
    "Usługi i porty": "Services and ports",
    "+ Własna usługa": "+ Custom service",
    "Wybierz aktywną usługę. Lokalny port pozostanie ten sam. Po zmianie hasła zapisz nową kopię profilu.": "Select the active service. The local port stays the same. Save a new profile copy after changing a password.",
    "Anuluj": "Cancel",
    "Zapisz zmiany": "Save changes",
    "Wstrzymaj animacje": "Pause animations",
    "Stan": "Status",
    "Wróć na górę": "Back to top",
    "Lokalny adres": "Local address",
    "Akcje": "Actions",
    "Instrukcja obsługi": "User guide",
    "Zamknij": "Close",
    "Konsola": "Console",
    "Gotowy": "Ready",
    "Login": "Username",
    "Hasło": "Password",
    "Połącz": "Connect",
    "Profile sesji": "Session profiles",
    "Operacja na profilu": "Profile action",
    "Zapis i eksport": "Save and export",
    "Otwórz i importuj": "Open and import",
    "Profil zawiera niezakończone sloty oraz ich przekierowania z loginami i hasłami. Klucze SSH, tokeny i hasło operatora pozostają poza plikiem.": "Profiles include open slots and their forwards with usernames and passwords. The file excludes SSH keys, tokens and your operator password.",
    "Potwierdź hasło operatora": "Confirm operator password",
    "Przed przywróceniem wpisz ponownie hasło operatora.": "Enter the operator password again before restoring.",
    "Osobne hasło profilu": "Separate profile passphrase",
    "Minimum 12 znaków": "At least 12 characters",
    "Powtórz hasło profilu": "Repeat profile passphrase",
    "Hasła profilu nie można odzyskać. Kopia lokalna jest dostępna tylko w tej przeglądarce pod tym samym adresem panelu. Przed zmianą adresu wyeksportuj plik.": "The passphrase cannot be recovered. Local copies are available only in this browser at the same panel address. Export the file before switching addresses.",
    "Zapisz lokalnie": "Save locally",
    "Eksportuj .btjr": "Export .btjr",
    "Zapisane w przeglądarce": "Saved in this browser",
    "Pobierz kopię": "Download copy",
    "Usuń kopię": "Delete copy",
    "Importuj zaszyfrowany plik": "Import encrypted file",
    "Hasło profilu": "Profile passphrase",
    "Odszyfruj i pokaż": "Decrypt and preview",
    "Zawartość profilu": "Profile contents",
    "Zapisz kopię": "Save copy",
    "Przywróć": "Restore",
    "Systemy operacyjne": "Operating systems",
    "Zmień język": "Change language"
  };
  const pref = "btjr.language";
  let language = "pl";
  try { if (localStorage.getItem(pref) === "en") language = "en"; } catch {}
  const t = (pl, english) => language === "en" ? english : pl;
  const bindings = [];
  const nodes = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (nodes.nextNode()) {
    const node = nodes.currentNode;
    const value = node.textContent;
    const key = value.trim();
    if (Object.hasOwn(en, key) && !node.parentElement.closest("[data-help]")) {
      bindings.push(() => { node.textContent = t(value, value.replace(key, en[key])); });
    }
  }
  for (const el of document.querySelectorAll("[placeholder],[title],[aria-label]")) {
    for (const attr of ["placeholder", "title", "aria-label"]) {
      const key = el.getAttribute(attr);
      if (key && Object.hasOwn(en, key)) bindings.push(() => el.setAttribute(attr, t(key, en[key])));
    }
  }
  function apply() {
    document.documentElement.lang = language;
    for (const set of bindings) set();
    document.querySelectorAll("[data-help]").forEach(el => { el.hidden = el.dataset.help !== language; });
    document.querySelectorAll("[data-language]").forEach(el => {
      el.setAttribute("aria-pressed", String(el.dataset.language === language));
    });
  }
  for (const button of document.querySelectorAll("[data-language]")) {
    button.addEventListener("click", () => {
      language = button.dataset.language;
      try { localStorage.setItem(pref, language); } catch {}
      apply();
      document.dispatchEvent(new Event("relay:language"));
    });
  }
  apply();
  return { t };
})();
