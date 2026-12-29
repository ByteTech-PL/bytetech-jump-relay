// Run with playwright-core against an empty, disposable relay with cloudflared disabled.
const assert = require("node:assert/strict");
const { chromium } = require("playwright-core");

async function check(browser) {
  const url = new URL(process.env.TEST_RELAY_URL);
  assert.equal(url.hostname, "127.0.0.1");
  const page = await browser.newPage({baseURL: url.origin, locale: "pl-PL"});
  page.setDefaultTimeout(6000);
  const api = async (path, data) => {
    const response = await page.request.fetch("/api/" + path, {
      method: data ? "POST" : "GET", data, headers: data ? {origin: url.origin} : {},
    });
    assert.ok(response.ok(), path + " " + response.status());
    return response.json();
  };
  await page.route("**/api/login", route => route.fulfill({
    status:429, headers:{"Retry-After":"7"}, json:{detail:"try_later"}
  }));
  await page.goto("/");
  for (const language of ["en", "pl"]) {
    await page.locator(`#login-view [data-language="${language}"]`).click();
    await page.fill("#login-password", "fixture");
    await page.locator("#login-form").evaluate(form => form.requestSubmit());
    const notice = language === "en" ? "Try again in 7 s." : "Spróbuj ponownie za 7 s.";
    await page.locator("#login-error").filter({hasText:notice}).waitFor();
  }
  await page.unroute("**/api/login");
  await api("login", {password: process.env.RELAY_UI_PASSWORD});
  const status = await api("status");
  assert.ok(!status.cloudflared_enabled && !status.slot_count && !status.forward_count);
  const {slot} = await api("slots", {label: "Test"});
  const add = label => api("forwards", {slot_id: slot.id, label, target_host: label + ".invalid",
    proto: "rdp", target_port: 3389, username: label});
  await add("source");
  const {forward} = await add("second");
  await page.goto("/");
  const rows = page.locator("tr[data-row]");
  const target = rows.nth(1);
  const select = target.locator("[data-service]");
  await select.waitFor();
  assert.deepEqual(await select.locator("option").allTextContents(), ["RDP","WinRM","SSH","HTTP","HTTPS"]);
  await rows.first().locator("[data-edit-fwd]").click();
  await page.click("#add-service");
  const custom = page.locator(".service-row").last();
  const name = 'Panel "A" & B';
  await custom.locator(".name").fill(name);
  await custom.locator(".protocol").selectOption("https");
  await custom.locator(".port").fill("8443");
  await page.click('#edit-form [type="submit"]');
  const option = select.locator("optgroup option");
  assert.equal(await option.textContent(), name + " · HTTPS 8443");
  await select.selectOption(await option.getAttribute("value"));
  const link = target.locator(".web-link");
  assert.equal(await link.getAttribute("href"), "/proxy/" + forward.id + "/");
  assert.equal(await link.getAttribute("target"), "_blank");
  const copy = (await api("forwards")).forwards[1];
  assert.deepEqual([copy.target_port, copy.proto, copy.username, copy.target_host, copy.local_port],
    [8443, "https", "second", "second.invalid", forward.local_port]);
  await add("third");
  await page.reload();
  await rows.nth(2).locator("optgroup option").first().waitFor({state:"attached"});
  assert.equal(await rows.nth(2).locator("optgroup option").count(), 1);
  assert.equal(await select.locator("option:checked").textContent(), name);
  for (const [label, port] of [["HTTP", 80], ["HTTPS", 443], ["SSH", 22]]) {
    const saved = page.waitForResponse(r => r.request().method() === "PATCH");
    await select.selectOption({label});
    assert.ok((await saved).ok());
    assert.equal((await api("forwards")).forwards[1].target_port, port);
    await link.waitFor({state: port === 22 ? "detached" : "visible"});
    if (port === 80 && process.env.TEST_RELAY_WEBSITE) {
      const hosts = new Set();
      for (const open of [link, rows.first().locator(".web-link")]) {
        const tab = page.context().waitForEvent("page", {timeout:6000});
        await open.click();
        const site = await tab;
        site.setDefaultTimeout(6000);
        await site.waitForURL(u => u.hostname.endsWith(".localhost") && u.pathname === "/");
        assert.equal(await site.locator("body").innerText(), process.env.TEST_RELAY_WEBSITE);
        const origin = new URL(site.url()).origin;
        assert.notEqual(origin, url.origin);
        assert.ok(!hosts.has(origin));
        hosts.add(origin);
        const names = (await page.context().cookies(site.url())).map(c => c.name);
        assert.ok(!names.includes("bt_relay_session"));
        assert.ok(names.includes("bt_website"));
        assert.equal(await site.evaluate(() => window.opener === null), true);
        await site.close();
      }
      assert.equal((await api("me")).authenticated, true);
    }
  }
  await target.locator("[data-trust-ssh]").click();
  assert.ok(await page.locator("#edit-fingerprint").evaluate(e => document.activeElement === e));
  assert.equal(await page.locator("#edit-key-target").textContent(), "SSH · second.invalid:22");
  const fingerprint = "SHA256:" + "A".repeat(43);
  await page.fill("#edit-fingerprint", fingerprint);
  await page.click('#edit-form [type="submit"]');
  await target.locator("[data-open-term]").waitFor();
  assert.equal((await api("forwards")).forwards[1].ssh_fingerprint, fingerprint);
  await page.reload();
  await target.locator("[data-open-term]").waitFor();
  const profileSecret = require("node:crypto").randomBytes(18).toString("hex");
  const approve = page.locator("#profile-load [name=operator]");
  for (const language of ["en", "pl"]) {
    await page.locator(`#app-view [data-language="${language}"]`).click();
    await target.locator("[data-edit-fwd]").click();
    await page.fill("#edit-user", "fixture:account");
    await page.click('#edit-form [type="submit"]');
    const invalidAccount = language === "en" ? "Check the account name" : "Sprawdź nazwę użytkownika";
    await page.locator("#edit-error").filter({hasText:invalidAccount}).waitFor();
    assert.ok(!(await page.locator("#edit-error").textContent()).includes("fixture:account"));
    await page.click("#edit-cancel");
    await page.click("#open-profiles");
    await page.fill("#profile-save [name=operator]", process.env.RELAY_UI_PASSWORD);
    await page.fill("#profile-save [name=passphrase]", profileSecret);
    await page.fill("#profile-save [name=repeat]", profileSecret);
    await page.click("#profile-save [value=save]");
    await page.locator("#profile-load").waitFor();
    await page.fill("#profile-load [name=passphrase]", profileSecret);
    await approve.fill(process.env.RELAY_UI_PASSWORD);
    await page.click("#profile-preview");
    await page.locator("#profile-review").waitFor();
    const accountLabel = language === "en" ? "account second" : "login second";
    assert.ok((await page.locator("#profile-summary").innerText()).includes(accountLabel));
    assert.ok((await approve.inputValue()) === "");
    assert.ok(!(await approve.evaluate(el => el.validity.valid)));
    const note = language === "en" ? "operator password again" : "ponownie hasło operatora";
    assert.ok((await page.locator("#profile-approval-note").innerText()).includes(note));
    await approve.fill(process.env.RELAY_UI_PASSWORD);
    if (language === "en") {
      await page.click("#profile-close");
    } else {
      const completed = page.waitForResponse(r=>r.url().endsWith("/api/profiles/restore"));
      await page.click("#profile-apply");
      assert.equal((await completed).status(), 200);
    }
    await page.locator("#profiles").waitFor({state:"hidden"});
    await page.waitForFunction(()=>document.querySelector("#profile-load [name=operator]").value === "");
  }
  let outcome = 500;
  await page.route("**/api/slots", route => {
    if (route.request().method() !== "POST") return route.continue();
    if (outcome === 503) return route.fulfill({status:503, json:{detail:"busy"}});
    if (outcome === 422) return route.fulfill({status:422, json:{detail:"invalid_request"}});
    return route.fulfill({status:500, json:{detail:{code:"operation_failed", reference:"123456abcdef"}}});
  });
  for (const lang of ["en", "pl"]) {
    await page.locator(`[data-language="${lang}"]:visible`).first().click();
    outcome = 500;
    await page.click('#create-slot-form [type="submit"]');
    const label = lang === "en" ? "Operation failed. Reference " : "Błąd operacji. Numer zgłoszenia ";
    await page.locator("#toast").filter({hasText:label + "123456abcdef"}).waitFor();
    outcome = 422;
    await page.click('#create-slot-form [type="submit"]');
    const invalid = lang === "en" ? "Check the form fields." : "Sprawdź dane formularza.";
    await page.locator("#toast").filter({hasText:invalid}).waitFor();
    outcome = 503;
    await page.click('#create-slot-form [type="submit"]');
    const busy = lang === "en" ? "Server busy." : "Serwer zajęty.";
    await page.locator("#toast").filter({hasText:busy}).waitFor();
    for (const width of [320,390,768,1260,1440,1920]) {
      await page.setViewportSize({width, height:900});
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), lang + width);
      assert.ok(await rows.first().locator(".web-link").isVisible());
    }
  }
  await page.route("**/api/logout", route => route.fulfill({
    status:500, json:{detail:{code:"operation_failed", reference:"aabbccddeeff"}}
  }));
  await page.click("#btn-logout");
  await page.locator("#toast").filter({hasText:"aabbccddeeff"}).waitFor();
  assert.ok(await page.locator("#btn-logout").isVisible());
  await page.unroute("**/api/logout");
  await page.route("**/api/me", route => route.fulfill({
    status:500, json:{detail:{code:"operation_failed", reference:"123456abcdef"}}
  }));
  await page.reload();
  await page.locator("#login-error").filter({hasText:"123456abcdef"}).waitFor();
  console.log("Shared services, host trust, web links, reload, error references and PL/EN layouts OK");
}

(async () => {
  const browser = await chromium.launch({executablePath:process.env.CHROME_PATH, headless:true});
  try { await check(browser); } finally { await browser.close(); }
})().catch(error => { console.error(error.message); process.exitCode = 1; });
