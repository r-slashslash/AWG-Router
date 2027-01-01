// Вкладка «Система»: общие настройки, домен и сертификат панели, иконка на телефоне, обновление панели.
"use strict";

/* ================================================================ система */
/** путь к файлу — перенос только после «/» */
const pathHtml = (s) => esc(s).replace(/\//g, "/<wbr>");
/** сервер протокола в «Подключении к серверам» (Р43): контейнер или служба, интерфейс, конфиг; состояние — только когда не работает */
function srvLine(p) {
  const st = (S.servers || {})[p] || "on", x = (S.servers_at || {})[p];
  const at = !x ? esc(t("sy.not_found")) : [`<bdi>${esc(x.at)}</bdi>`, ...(x.iface ? [`<bdi>${esc(x.iface)}</bdi>`] : []),
    ...(x.conf ? [`<bdi dir="ltr">${pathHtml(x.conf)}</bdi>`] : [])].join(" · ");
  return `<div><span>${esc(PROTO_TITLE[p])}${st === "on" ? "" : ` · <span class="warn-text">${esc(t("srv.st_" + st))}</span>`}</span><b>${at}</b></div>`;
}
function viewSystem() {
  const tg = S.target;
  // включён один AmneziaWG — карточка прежняя; иначе — по строке на каждый включённый сервер
  const ons = S.protos_on || ["awg"], only = ons.length === 1 && ons[0] === "awg";
  const P = S.panel || {}, T = P.tls || {};
  const pub = P.access !== "ssh" && (T.mode === "letsencrypt" || T.mode === "selfsigned");
  const tlsLine = P.access === "ssh" ? t("sy.tls_ssh")
    : T.busy ? t("sy.tls_busy")
    : T.active === "letsencrypt" ? t(T.challenge === "cloudflare" ? "sy.tls_le_cf" : "sy.tls_le", { date: fmtTime(T.expires) })
    : T.active === "custom" ? t("sy.tls_custom", { date: fmtTime(T.expires) })
    : T.active === "selfsigned" ? t("sy.tls_self") : t("sy.tls_off");
  const W = T.web;
  const webLine = !W ? "" : W.kind === "manual" ? t("web.manual_set", { server: webLabel(W) })
    : t("sy.tls_web_file", { server: webLabel(W) });
  const fallback = T.error && T.active !== T.source && !T.busy;
  // полоса — при уходе с набранным и не сохранённым (leaveOk): у блоков свои кнопки «Сохранить», общей нет
  return `
  <div class="savebar" id="sy-bar" hidden><span>${esc(t("rt.unsaved"))}</span><span class="actions"><button class="btn sm" id="sy-reset">${esc(t("btn.discard"))}</button></span></div>
  <section class="section">
    <div class="section-head"><h2>${esc(t("sy.access"))}</h2></div>
    <div class="panel panel-pad">
      ${panelAddrFields()}
      <div class="kv">
        <div><span>${esc(t("sy.url"))}</span><b><bdi>${esc(P.url || "—")}</bdi></b></div>
        <div><span>${esc(t("sy.access_mode"))}</span><b>${esc(t(P.access === "ssh" ? "sy.access_ssh" : "sy.access_public"))}</b></div>
        <div><span>${esc(t("sy.cert"))}</span><b>${esc(tlsLine)}</b></div>
        ${pub && W && T.source === "letsencrypt" && T.challenge !== "cloudflare" ? `<div><span>${esc(t("sy.tls_web"))}</span><b style="word-break:normal">${esc(webLine)}</b>${W.file ? `<span class="muted small" dir="ltr" style="display:block;overflow-wrap:anywhere">${esc(W.file)}</span>` : ""}</div>` : ""}
        <div><span>${esc(t("sy.version"))}</span><b>${esc((S.version || {}).current || "—")}</b></div>
      </div>
      ${updateNotice()}
      ${pub && fallback && !T.port80 ? `<p class="err small" style="margin-bottom:0">${esc(t(T.source === "custom" ? "tls.src_custom" : "sy.tls_error"))}: ${esc(tm(T.error))}</p>` : ""}
      ${pub && T.port80 && T.source === "letsencrypt" && !W ? `<p class="warn-text small" style="margin-bottom:0">${esc(t("sy.tls_port80", { server: webLabel(T.port80) }))}</p>` : ""}
      <div class="actions" style="margin-top:12px">
        ${pub ? `<button class="btn sm" id="tls-setup">${esc(t("sy.tls_setup"))}</button>` : ""}
        ${pub && T.port80 && T.source === "letsencrypt" && !W ? `<button class="btn sm primary" id="tls-web">${esc(t("sy.tls_port80_btn"))}</button>` : ""}
        ${pub && W ? `<button class="btn sm ghost" id="tls-web-rm">${esc(t("sy.tls_web_remove"))}</button>` : ""}
        <button class="btn sm" id="upd-check">${esc(t("sy.check_updates"))}</button>
        ${standalone() ? "" : `<button type="button" class="btn sm" id="app-phone">${esc(t("app.btn"))}</button>`}
      </div>
    </div>
  </section>
  <div class="grid2 pair even">
    ${viewSecurity()}
    <section class="section">
      <div class="section-head"><h2>${esc(t("sy.settings"))}</h2></div>
      <div class="panel panel-pad">
        <label class="field"><span>${esc(t("lang"))}</span>${langSelect("lang-sys")}</label>
        <label class="field"><span>${esc(t("sy.panel_name"))}</span><input type="text" id="s-name" maxlength="40" data-field="panel_name" value="${esc(S.settings.panel_name || "")}" placeholder="${esc(S.panel.ip || "")}" dir="auto"></label>
        <div class="field"><span>${esc(t("sy.on_stop"))}</span>
          <div class="seg" id="s-stop"><button type="button" data-v="keep">${esc(t("sy.keep"))}</button><button type="button" data-v="restore">${esc(t("sy.restore"))}</button></div>
          <input type="text" id="s-stop-v" value="${esc(S.settings.on_stop || "keep")}" hidden></div>
        <div class="actions"><button class="btn sm primary" id="s-save">${esc(t("btn.save"))}</button><button class="btn sm ghost" id="logout">${esc(t("sy.logout"))}</button></div>
      </div>
    </section>
  </div>
  ${viewTelegram()}
  <div class="grid2 pair even">
    <section class="section">
      <div class="section-head"><h2>${esc(t(only ? "sy.conn" : "sy.conns"))}</h2></div>
      <div class="panel panel-pad">
        ${only ? "" : ons.length ? `<div class="kv srv-list">${ons.map(srvLine).join("")}</div>` : `<p class="muted" style="margin:0 0 14px">${esc(t("srv.all_off"))}</p>`}
        <div class="kv">
          ${only ? `<div><span>${esc(t("sy.container"))}</span><b><bdi>${esc(tg ? (tg.kind === "host" ? t("srv.kind_host") : tg.container) : t("sy.not_found"))}</bdi></b></div>
          <div><span>${esc(t("sy.iface"))}</span><b>${esc(tg ? tg.iface : "—")}</b></div>
          <div><span>${esc(t("sy.conf"))}</span><b><bdi>${pathHtml(tg ? tg.conf : "—")}</bdi></b></div>` : ""}
          ${only ? engineKv() : ons.includes("awg") ? engineKv(t("eng.title")) : ""}
          <div><span>${esc(t("sy.last_check"))}</span><b>${esc(fmtTime(S.engine.last_reconcile))}</b></div>
          <div><span>${esc(t("sy.applied"))}</span><b>${esc(fmtTime(S.engine.last_apply))}</b></div>
        </div>
        <div class="actions" style="margin-top:14px"><button class="btn sm" id="reapply">${esc(t("sy.reapply"))}</button></div>
      </div>
    </section>
    ${viewBackup()}
  </div>
  <section class="section">
    <div class="section-head"><div><h2>${esc(t("sy.now"))}</h2></div><button class="btn sm" id="load-debug">${esc(t("sy.show"))}</button></div>
    <div id="debug"></div>
  </section>`;
}
// выбор «При остановке панели» — в скрытом поле: он такой же набранный и не сохранённый, как остальные (typedFields)
function stopSeg() { $$("#s-stop button").forEach((b) => b.setAttribute("aria-pressed", b.dataset.v === $("#s-stop-v").value)); }
/** набранное вернули в поля (renderKeep): подсказка «через», «Сохранить» адреса панели и выбор — по нему */
kept.system = () => {
  stopSeg();
  ["#tg-via", "#sy-host", "#sy-own"].forEach((sel) => { const el = $(sel); if (el) el.dispatchEvent(new Event(sel === "#sy-host" ? "input" : "change")); });
};
bind.system = () => {
  bindLang("lang-sys");
  bindUpdate();
  $$("#s-stop button").forEach((b) => b.onclick = () => { $("#s-stop-v").value = b.dataset.v; stopSeg(); });
  stopSeg();
  $("#sy-reset").onclick = () => render();
  $("#s-save").onclick = async () => {
    try {
      await api("PUT", "settings", { on_stop: $("#s-stop-v").value, panel_name: $("#s-name").value.trim() });
      toast(t("toast.settings_saved")); refreshKeep($("#s-save"));
    }
    catch (e) { toast(e.message, true); }
  };
  const ts = $("#tls-setup");
  if (ts) ts.onclick = tlsModal;
  const tw = $("#tls-web");
  if (tw) tw.onclick = async () => {
    tw.disabled = true;
    try { webModal(await api("GET", "tls/web")); } catch (e) { toast(e.message, true); }
    tw.disabled = false;
  };
  const tr = $("#tls-web-rm");
  if (tr) tr.onclick = async () => {
    const W = S.panel.tls.web;
    if (!await ask(t("web.remove_confirm", { file: W.file || webLabel(W), server: webLabel(W) }), { from: tr, danger: true })) return;
    try { await api("POST", "tls/web", { action: "remove" }); toast(t("web.removed")); } catch (e) { toast(e.message, true); }
    refresh();
  };
  bindPanelAddr();
  bindTelegram();
  bindSecurity();
  bindBackup();
  // нет связи или ошибка сервера — сообщение, а не тишина (проверка 1.25.0, П59)
  $("#reapply").onclick = async () => {
    try { await api("POST", "reapply", {}); toast(t("toast.applying")); setTimeout(refresh, 1500); }
    catch (e) { if (!(e instanceof AuthError)) toast(e.message, true); }
  };
  $("#logout").onclick = async () => {
    try { await api("POST", "logout", {}); showLogin(); }
    catch (e) { if (!(e instanceof AuthError)) toast(e.message, true); }
  };
  $("#load-debug").onclick = async () => {
    try {
      const d = await api("GET", "debug");
      $("#debug").innerHTML = `
        ${d.ip_rules ? `<h3 style="margin:0 0 8px">ip rule</h3><pre class="code" dir="ltr">${esc(d.ip_rules)}</pre>` : ""}
        ${d.routes ? `<h3 style="margin:16px 0 8px">${esc(t("sy.exit_tables"))}</h3><pre class="code" dir="ltr">${esc(d.routes)}</pre>` : ""}
        ${d.commands && d.commands.length ? `<h3 style="margin:0 0 8px">${esc(t("sy.commands"))}</h3><pre class="code" dir="ltr">${esc(d.commands.join("\n"))}</pre>` : ""}
        <h3 style="margin:16px 0 8px">nftables</h3><pre class="code" dir="ltr">${esc(d.ruleset || t("sy.not_applied"))}</pre>`;
    } catch (e) { toast(e.message, true); }
  };
};

/* ================================================ домен и сертификат панели */
/** «nginx на этом сервере» / «nginx в контейнере web» — кто держит порт 80. */
function webLabel(w) {
  const name = w.process || "?";
  return w.where === "docker" ? t("web.in_docker", { name, container: w.container || "?" }) : t("web.on_host", { name });
}
function tlsModal() {
  const T = S.panel.tls || {};
  let src = T.source === "custom" ? "custom" : "letsencrypt";
  // как Let's Encrypt проверяет домен (1.24.0): порт 80 (или веб-сервер на нём) либо запись в DNS через API Cloudflare
  let ch = T.challenge === "cloudflare" ? "cloudflare" : "http";
  const certPh = "/etc/letsencrypt/live/example.com/fullchain.pem", keyPh = "/etc/letsencrypt/live/example.com/privkey.pem";
  // адрес панели — поле «Адрес панели» на вкладке (1.25.0); здесь — только откуда сертификат и как подтвердить домен
  const dom = T.domain || "";
  const body = `
    <div class="field"><span>${esc(t("tls.source"))}</span>
      <div class="seg" id="tls-src"><button type="button" data-v="letsencrypt">${esc(t("tls.src_le"))}</button><button type="button" data-v="custom">${esc(t("tls.src_custom"))}</button></div></div>
    <div id="tls-ch-box" hidden>
      <div class="field"><span>${esc(t("tls.ch"))}</span>
        <div class="seg" id="tls-ch"><button type="button" data-v="http">${esc(t("tls.ch_http"))}</button><button type="button" data-v="cloudflare">${esc(t("tls.ch_cf"))}</button></div></div>
      <label class="field" id="tls-cf-box"><span>${esc(t("tls.cf_token"))}</span><input type="password" id="tls-cf" data-field="cf_token" dir="ltr" autocomplete="new-password" spellcheck="false" placeholder="${esc(T.cf_token ? t("tls.cf_saved") : "")}">
        <span class="hint">${esc(t("tls.cf_hint"))}</span></label>
    </div>
    <div id="tls-files">
      <label class="field"><span>${esc(t("tls.cert"))}</span><input type="text" id="tls-cert" dir="ltr" autocomplete="off" spellcheck="false" value="${esc(T.cert || "")}" placeholder="${esc(certPh)}"></label>
      <label class="field"><span>${esc(t("tls.key"))}</span><input type="text" id="tls-key" dir="ltr" autocomplete="off" spellcheck="false" value="${esc(T.key || "")}" placeholder="${esc(keyPh)}"></label>
    </div>`;
  // «Получить сертификат сейчас» — здесь же, под настройками (владелец 2026-11-27): с теми, что сохранены; пока порт 80
  // занят веб-сервером без нашей проверки — нет (сначала «Настроить проверку через веб-сервер»). Не в низу окна: на
  // телефоне три кнопки там не помещаются
  const renew = T.source === "letsencrypt" && !T.port80
    ? `<div class="actions"><button type="button" class="btn sm" id="tls-renew">${esc(t("sy.tls_renew"))}</button></div>` : "";
  openModal(t("tls.title"), body + renew, `<button class="btn ghost" data-close>${esc(t("btn.cancel"))}</button><button class="btn primary" id="tls-apply">${esc(t("tls.apply"))}</button>`);
  const rn = $("#tls-renew");
  if (rn) rn.onclick = async () => {
    rn.disabled = true; toast(t("toast.applying"));
    try { const r = await api("POST", "tls/renew", {}); toast(t(r.ok ? "toast.tls_ok" : "toast.tls_fail"), !r.ok); }
    catch (e) { toast(e.message, true); }
    rn.disabled = false;
    refresh();
  };
  const paths = () => {
    const d = (dom || T.host || "").toLowerCase() || "example.com";
    return { cert: `/etc/letsencrypt/live/${d}/fullchain.pem`, key: `/etc/letsencrypt/live/${d}/privkey.pem` };
  };
  // через Cloudflare подтверждается только домен: IP (с точками или «:») — только порт 80
  const domainOnly = () => !!dom && !/^[\d.]+$/.test(dom) && !dom.includes(":");
  const viaCf = () => src === "letsencrypt" && domainOnly() && ch === "cloudflare";
  const seg = () => {
    $$("#tls-src button").forEach((b) => b.setAttribute("aria-pressed", b.dataset.v === src));
    $$("#tls-ch button").forEach((b) => b.setAttribute("aria-pressed", b.dataset.v === ch));
    $("#tls-files").hidden = src !== "custom";
    $("#tls-ch-box").hidden = !(src === "letsencrypt" && domainOnly());
    $("#tls-cf-box").hidden = !viaCf();
    const p = paths();
    $("#tls-cert").placeholder = p.cert; $("#tls-key").placeholder = p.key;
  };
  $$("#tls-src button").forEach((b) => b.onclick = () => { src = b.dataset.v; seg(); });
  $$("#tls-ch button").forEach((b) => b.onclick = () => { ch = b.dataset.v; seg(); });
  seg();
  const apply = async (force) => {
    const btn = $("#tls-apply"); btn.disabled = true;
    const before = S.panel.url;
    try {
      const r = await api("PUT", "tls", { domain: dom, source: src,
        cert: $("#tls-cert").value.trim(), key: $("#tls-key").value.trim(), force: !!force,
        challenge: viaCf() ? "cloudflare" : "http", cf_token: viaCf() ? $("#tls-cf").value.trim() : "" });
      if (r.confirm) {
        btn.disabled = false;
        if (await ask(tm(r.confirm), { from: btn, ok: t("tls.dns_force"), warn: true })) return apply(true);
        return;
      }
      if (r.warn) toast(tm(r.warn), true);
      else toast(r.url && r.url !== before ? t("tls.moved", { url: r.url }) : t("tls.applying"));
      if (r.web && r.web.kind !== "none") webModal(r.web);
      else closeModal();
      refresh();
    } catch (e) { toast(e.message, true); markField(e, $("#modal")); btn.disabled = false; }
  };
  $("#tls-apply").onclick = () => apply(false);
}
/** Порт 80 занят веб-сервером: добавить наш файл (auto) или показать текст для вставки вручную. */
function webModal(w) {
  if (!w || w.kind === "none") { toast(t("web.free")); closeModal(); refresh(); return; }
  const server = webLabel(w);
  const text = w.auto ? t("web.auto", { file: w.file || "", host: w.host || "" })
    : `${tm(w.reason)}. ${t("web.manual", { dir: "/var/lib/awg-router/acme" })}`;
  const body = `<p>${esc(t("web.busy", { server }))}</p><p>${esc(text)}</p>
    <pre class="code" dir="ltr" id="web-snippet">${esc(w.snippet || "")}</pre>`;
  const foot = `<button class="btn ghost" data-close>${esc(t("btn.cancel"))}</button>
    <button class="btn" id="web-copy">${esc(t("web.copy"))}</button>
    <button class="btn primary" id="web-go">${esc(w.auto ? t("web.add", { server: w.process || "" }) : t("web.check"))}</button>`;
  openModal(t("web.title"), body, foot);
  $("#web-copy").onclick = () => copyText(w.snippet || "");
  $("#web-go").onclick = async () => {
    const b = $("#web-go"); b.disabled = true; toast(t("toast.applying"));
    try {
      await api("POST", "tls/web", { action: w.auto ? "add" : "manual" });
      closeModal(); toast(t("web.added", { server }));
    } catch (e) { toast(e.message, true); b.disabled = false; }
    refresh();
  };
}

/* ============================================ иконка на главный экран телефона */
let installPrompt = null;   // Chrome/Edge: событие, которое показывает системное окно установки
window.addEventListener("beforeinstallprompt", (e) => { e.preventDefault(); installPrompt = e; if (S && tab === "system") renderKeep(); });
window.addEventListener("appinstalled", () => { installPrompt = null; if (S && tab === "system") renderKeep(); });
function standalone() { return matchMedia("(display-mode: standalone)").matches || navigator.standalone === true; }
/** «Установить на телефон»: на телефоне — системное окно установки (Chrome) или как добавить вручную;
 *  на компьютере — QR-код адреса панели, чтобы открыть её на телефоне. */
function installApp() {
  const P = S.panel || {};
  const phone = matchMedia("(pointer: coarse)").matches;
  const ios = /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
  const steps = `<ul class="small" style="margin:0 0 10px;padding-inline-start:20px">
      ${!phone || !ios ? `<li>${esc(t("app.android"))}</li>` : ""}
      ${!phone || ios ? `<li>${esc(t("app.ios"))}</li>` : ""}</ul>`;
  let body;
  if (P.access === "ssh") {
    body = `<p style="margin-top:0">${esc(t("app.ssh"))}</p>`;
  } else if (phone) {
    body = installPrompt ? "" : steps;
  } else {
    body = `<div class="connect">
        <div class="qr-box">${qrImage(P.url || location.href)}</div>
        <div><p class="small" style="margin:0 0 6px">${esc(t("app.scan"))}</p>${steps}</div>
      </div>`;
  }
  if (P.access !== "ssh" && (P.tls || {}).active === "selfsigned") body += `<p class="muted small" style="margin:10px 0 0">${esc(t("app.selfsigned"))}</p>`;
  const go = phone && installPrompt && P.access !== "ssh";
  openModal(t("app.title"), body,
    go ? `<button class="btn" data-close>${esc(t("btn.cancel"))}</button><button class="btn primary" id="app-install">${esc(t("app.install"))}</button>`
       : `<button class="btn primary" data-close>${esc(t("btn.close"))}</button>`);
  if (go) $("#app-install").onclick = async () => {
    closeModal();
    installPrompt.prompt();
    try { await installPrompt.userChoice; } catch { /* окно закрыли */ }
    installPrompt = null; renderKeep();
  };
}

/* ===================================================== обновление панели */
// версия, до которой идёт обновление (переживает перезагрузку страницы и перезапуск панели)
let updatingTo = (() => { try { return sessionStorage.getItem("awgr.updating") || ""; } catch { return ""; } })();
let updLine = "", updLog = [];
function setUpdating(v) {
  updatingTo = v || ""; updLine = "";
  try { if (v) sessionStorage.setItem("awgr.updating", v); else sessionStorage.removeItem("awgr.updating"); } catch { /* нет хранилища */ }
}
function setUpdLine(text) { updLine = text; const el = $("#upd-line"); if (el) el.textContent = text; }
function updState() { return (S && S.version && S.version.update) || { state: "idle" }; }
/** после ответа /api/state: обновление закончилось — перезагрузить страницу (новые скрипты) */
// обновление запущено не из панели (`awg-router update` в консоли): версии, до которой идёт, страница не знает
const CLI_UPDATE = "-";
function followUpdate() {
  const u = updState(), v = S.version || {};
  if (!updatingTo && u.state === "running") setUpdating(u.cli ? CLI_UPDATE : (u.to || v.latest || "…"));   // начато в другом окне или в консоли
  if (!updatingTo) return false;
  const cli = updatingTo === CLI_UPDATE;
  if (cli ? u.state !== "running" : (u.state === "done" || (v.current && v.current === updatingTo))) {
    if (cli) { setUpdating(""); location.reload(); return true; }
    try { sessionStorage.setItem("awgr.updated", v.current || updatingTo); } catch { /* нет хранилища */ }
    setUpdating("");
    location.reload();
    return true;
  }
  if (u.state === "failed") { setUpdating(""); loadUpdateLog(); return false; }
  if (cli) return false;
  api("GET", "update/status").then((r) => {
    const last = (r.log || []).filter((l) => !/^(exit=|Update from the panel)/.test(l)).slice(-1)[0];
    if (last) setUpdLine(last.trim());
  }).catch(() => {});
  return false;
}
async function loadUpdateLog() {
  try { updLog = (await api("GET", "update/status")).log || []; if (tab === "system") renderKeep(); } catch { /* панель недоступна */ }
}
function updateNotice() {
  const v = S.version || {}, u = updState();
  if (updatingTo) return "";
  const news = v.latest ? `<a href="https://github.com/r-slashslash/AWG-Router/releases/tag/v${esc(v.latest)}" target="_blank" rel="noopener noreferrer">${esc(t("sy.whats_new"))}</a>` : "";
  if (u.state === "failed" && v.available) {
    const log = updLog.length ? updLog : [];
    return `<div class="notice warn" style="margin:14px 0 0">
      <p style="margin:0 0 8px">${esc(t("sy.update_failed", { version: u.to || v.latest }))}</p>
      ${log.length ? `<details><summary>${esc(t("sy.update_log"))}</summary><pre class="code" dir="ltr">${esc(log.join("\n"))}</pre></details>` : ""}
      <div class="actions" style="margin-top:10px"><button class="btn sm primary" data-update>${esc(t("sy.update_retry"))}</button>
        <span class="small muted">${th("sy.update_cli", { cmd: `<bdi class="mono">awg-router update</bdi>` })}</span></div></div>`;
  }
  if (!v.available) return "";
  return `<div class="notice" style="margin:14px 0 0">
    <p style="margin:0 0 10px">${th("sy.update_available", { version: `<b>${esc(v.latest)}</b>` })} ${news}</p>
    <div class="actions"><button class="btn sm primary" data-update>${esc(t("sy.update_btn"))}</button>
      <span class="small muted">${th("sy.update_cli", { cmd: `<bdi class="mono">awg-router update</bdi>` })}</span></div></div>`;
}
function bindUpdate() {
  const ph = $("#app-phone");
  if (ph) ph.onclick = installApp;
  if (updState().state === "failed" && !updLog.length && (S.version || {}).available) loadUpdateLog();
  $("#upd-check").onclick = async () => {
    const b = $("#upd-check"); b.disabled = true;
    try {
      const r = await api("POST", "update/check", {});
      S.version = { ...S.version, ...r };
      if (r.error) toast(t("sy.check_failed", { error: tm(r.error) }), true);
      else if (!r.available) toast(t("sy.up_to_date"));
      renderKeep();
    } catch (e) { if (!(e instanceof AuthError)) toast(e.message, true); b.disabled = false; }
  };
  $$("[data-update]").forEach((b) => b.onclick = async () => {
    const v = S.version || {};
    // «Вернуть всё напрямую» с «DNS на сервере»: трафик идёт, а имён без панели нет — сказать до обновления
    const stop = (S.settings.on_stop || "keep") !== "restore" ? "sy.update_confirm_keep"
      : S.settings.panel_dns ? "sy.update_confirm_restore_dns" : "sy.update_confirm_restore";
    // и те, кому интернет закрыт: «Вернуть всё напрямую» о «Блокировать» не помнит (Я1б.08) — сказать, только когда такие есть
    const open = S.settings.on_stop === "restore" && S.clients.some((c) => c.enabled && c.effective === "block");
    const text = t(stop, { version: v.latest || "?", setting: t("sy.on_stop") }) + (open ? " " + t("sy.update_confirm_block") : "");
    if (!await ask(text, { from: b, warn: true })) return;
    b.disabled = true;
    try {
      const r = await api("POST", "update/run", {});
      updLog = [];
      setUpdating(r.to || v.latest || "…");
      renderKeep();
    } catch (e) { if (!(e instanceof AuthError)) toast(e.message, true); b.disabled = false; }
  });
}
