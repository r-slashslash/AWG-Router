// Вкладка «Сервер»: маскировка I1–I5, параметры AWG, движок (модуль ядра), ограничение скорости, адреса.
"use strict";

/* ===================================================== сигнатурные пакеты I1–I5 */
const CPS_KEYS = ["I1", "I2", "I3", "I4", "I5"];
const CPS_SHORT = { icloud: "DNS icloud", stun: "STUN", quic: "QUIC", dns: "DNS", sip: "SIP" };
/** размер пакета в байтах (как app/cps.py) или null, если теги неверные */
function cpsSize(v) {
  v = (v || "").trim();
  if (!v) return 0;
  let n = 0;
  for (const tok of v.match(/<[^<>]*>|[^<>\s]+|[<>]/g) || []) {
    if (!(tok.startsWith("<") && tok.endsWith(">") && tok.length > 2)) return null;
    const [name, ...rest] = tok.slice(1, -1).trim().split(/\s+/);
    const arg = rest.join(" "), nm = name.toLowerCase();
    if (nm === "b") { const m = /^0x((?:[0-9a-fA-F]{2})+)$/.exec(arg); if (!m) return null; n += m[1].length / 2; }
    else if (nm === "t") { if (arg) return null; n += 4; }
    else if (["r", "rc", "rd"].includes(nm)) { if (!/^\d+$/.test(arg) || +arg < 1 || +arg > 1400) return null; n += +arg; }
    else return null;
  }
  return n;
}
function cpsSizeHtml(v) {
  const n = cpsSize(v);
  if (n === null) return `<span class="err">${esc(t("cps.bad"))}</span>`;
  if (!n) return "";
  return n > 1200 ? `<span class="warn-text">${esc(t("cps.big", { n }))}</span>` : esc(t("cps.bytes", { n }));
}
function cpsNorm(v) { return (v || "").split(/\s+/).filter(Boolean).join(" "); }
/** какой шаблон совпадает со значениями I1–I5 (или null — свои) */
function cpsMatch(presets, values) {
  const p = (presets || []).find((x) => CPS_KEYS.every((k) => cpsNorm(x.values[k]) === cpsNorm(values[k])));
  return p ? p.id : null;
}
function cpsName(id) { return id ? t("cps." + id) : t("cps.custom"); }
function cpsTag(cps) { return cps ? (CPS_SHORT[cps.preset] || t("cps.s_" + cps.preset)) : ""; }
/** поля I1–I5 с размером под каждым (для своих значений клиента) */
function cpsFields(prefix, values) {
  return `<div class="pgrid" style="--cols:1">${CPS_KEYS.map((k) => `
    <label class="field param param-wide"><span><span class="pname">${k}</span></span>
      <textarea id="${prefix}-${k}" data-cps="${k}" dir="ltr" rows="2" spellcheck="false" placeholder="<b 0x…> <r 16>">${esc(values[k] || "")}</textarea>
      <span class="hint" id="${prefix}-${k}-size">${cpsSizeHtml(values[k])}</span></label>`).join("")}</div>`;
}
function bindCpsSizes(prefix) {
  CPS_KEYS.forEach((k) => { const el = $(`#${prefix}-${k}`); if (el) el.addEventListener("input", () => { $(`#${prefix}-${k}-size`).innerHTML = cpsSizeHtml(el.value); }); });
}

/* ================================================================ сервер */
const PARAM_GROUPS = [
  ["srv.g_junk", ["Jc", "Jmin", "Jmax"]],
  ["srv.g_sizes", ["S1", "S2", "S3", "S4"]],
  ["srv.g_headers", ["H1", "H2", "H3", "H4"]],
  ["srv.g_hp", ["HeaderProtectionKey"]],
  ["srv.g_awg3", ["ContentPaddingAddition", "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime",
    "KeepaliveTimeout", "MaxHandshakeAttempts", "RandomTrailers", "DisableCookies"]],
  ["srv.g_sig", ["I1", "I2", "I3", "I4", "I5"]],
];
let SRV = null;          // /api/server
let srvDraft = null;     // редактируемые параметры

// поля по смыслу (владелец 2026-11-19): слева «Сервер AmneziaWG» — адреса, порт, подсеть, MTU; справа «DNS»
function viewServer() {
  if (!S.target) return `<div class="panel empty"><p>${esc(t("status.no_target"))}</p></div>`;
  if (!SRV) { loadServer(); return `<p class="muted">${esc(t("probe.checking"))}</p>`; }
  if (!SRV.exists) {
    // панель не ответила — это не «сервера нет»
    if (SRV.error) return `<div class="panel empty"><p>${esc(SRV.error)}</p><button class="btn" id="s-retry">${esc(t("btn.retry"))}</button></div>`;
    if (!SRV.can_init) return `<div class="panel empty"><p>${esc(t("srv.missing"))}</p></div>`;
    return `
    <section class="section">
      <div class="section-head"><div><h2>${esc(t("srv.create_title"))}</h2><p class="muted small">${esc(t("srv.create_sub"))}</p></div></div>
      <div class="panel panel-pad" style="max-width:560px">
        <label class="field"><span>${esc(t("srv.port"))}</span><input type="number" id="i-port" min="1" max="65535" value="${20000 + Math.floor(Math.random() * 40000)}" style="max-width:160px"></label>
        <label class="field"><span>${esc(t("srv.subnet"))}</span><input type="text" id="i-subnet" dir="ltr" value="10.8.1.0/24" style="max-width:200px"></label>
        <button class="btn primary" id="i-create">${esc(t("srv.create_btn"))}</button>
      </div>
    </section>`;
  }
  const d = srvDraft || (srvDraft = { ...SRV.params });
  const kindLabel = SRV.kind === "host" ? t("srv.kind_host") : SRV.kind === "demo" ? "demo" : t("srv.kind_container");
  const param = (k) => {
    const meta = SRV.param_meta[k] || {};
    const side = `<span class="side side-${meta.side}" title="${esc(t("srv.side_" + meta.side + "_hint"))}">${esc(t("srv.side_" + meta.side))}</span>`;
    let input;
    if (meta.type === "bool") {
      input = `<select data-p="${k}" data-field="params.${k}">${["", "on", "off"].map((v) => `<option value="${v}" ${d[k] === v ? "selected" : ""}>${v ? esc(t("srv.bool_" + v)) : "—"}</option>`).join("")}</select>`;
    } else if (meta.type === "text") {
      input = `<textarea data-p="${k}" data-field="params.${k}" dir="ltr" rows="2" spellcheck="false" placeholder="<b 0x…> <r 16>">${esc(d[k] || "")}</textarea>`;
    } else {
      input = `<input type="text" data-p="${k}" data-field="params.${k}" dir="ltr" value="${esc(d[k] || "")}" ${meta.type === "key" ? 'class="mono"' : ""}>`;
    }
    const size = meta.type === "text" ? `<span class="hint" id="sz-${k}">${cpsSizeHtml(d[k])}</span>` : "";
    const hint = t("p." + k) ? `<span class="hint">${esc(t("p." + k))}</span>` : "";
    return `<label class="field param ${meta.type === "text" || meta.type === "key" ? "param-wide" : ""}"><span><span class="pname" title="${esc(k)}">${esc(k)}</span>${side}</span>${input}${hint}${size}</label>`;
  };
  return `
  <div class="savebar" id="s-bar" ${srvDirty() ? "" : "hidden"}><div class="ask-text"><span id="s-bar-text">${esc(t("srv.save_hint"))}</span><div id="s-bar-warn" class="warn-line"></div></div>
    <span class="actions"><button class="btn sm" id="s-reset">${esc(t("btn.discard"))}</button><button class="btn sm primary" id="s-save">${esc(t("btn.save"))}</button></span></div>
  <div class="grid2 pair">
    <section class="section">
      <div class="section-head"><h2>${esc(t("srv.title"))}</h2><button class="btn" id="s-restart">${esc(t("srv.restart"))}</button></div>
      <div class="panel panel-pad">
        <div class="kv" style="margin-bottom:14px">
          <div><span>${esc(t("srv.kind"))}</span><b>${esc(kindLabel)}</b></div>
          <div><span>${esc(t("sy.iface"))}</span><b>${esc(SRV.iface)}</b></div>
          <div><span>${esc(t("srv.version"))}</span><b>${esc(SRV.version ? "AWG " + SRV.version : "WireGuard")}</b></div>
        </div>
        ${srvAddrFields()}
        <div class="row2">
          <label class="field"><span>${esc(t("srv.port"))}</span><input type="number" data-field="port" id="s-port" min="1" max="65535" value="${SRV.port}">${needConfigs("w-port")}</label>
          <label class="field"><span>${esc(t("srv.subnet"))}</span><input type="text" data-field="address" id="s-addr" dir="ltr" value="${esc(SRV.address)}" ${SRV.subnet_locked ? "disabled" : ""}>${needConfigs("w-addr")}<span class="hint">${esc(t(SRV.subnet_lock === "container" ? "srv.subnet_container_hint" : SRV.subnet_locked ? "srv.subnet_locked_hint" : "srv.subnet_hint"))}</span></label>
        </div>
        <div class="row2">
          <label class="field"><span>MTU</span><input type="number" data-field="client_mtu" id="s-mtu" min="1100" max="1500" value="${SRV.client_mtu}">${needConfigs("w-mtu")}<span class="hint">${esc(t("srv.mtu_hint"))}</span></label>
          <label class="field"><span>PersistentKeepalive</span><input type="text" data-field="client_keepalive" id="s-ka" dir="ltr" value="${esc(SRV.client_keepalive)}" placeholder="${esc(t("srv.auto", { v: SRV.keepalive_auto }))}">${needConfigs("w-ka")}<span class="hint">${esc(t("srv.ka_hint"))}</span></label>
        </div>
        <div class="field">
          <label class="check"><input type="checkbox" data-field="docker_visible" id="s-dock" ${SRV.docker_visible ? "checked" : ""}><span>${esc(t("srv.docker_visible"))}</span></label>
          <span class="hint">${esc(t("srv.docker_visible_hint"))}</span>
        </div>
      </div>
    </section>
    <section class="section">
      <div class="section-head"><h2>${esc(t("srv.clients_title"))}</h2></div>
      <div class="panel panel-pad">
        <label class="field"><span>${esc(t("srv.dns_servers"))}</span><input type="text" data-field="client_dns" id="s-dns" dir="ltr" value="${esc((SRV.client_dns || []).join(", "))}">${needConfigs("w-dns")}<span class="hint">${esc(t("srv.dns_hint"))}</span></label>
        <div class="field">
          <label class="check"><input type="checkbox" id="s-pdns" ${SRV.panel_dns ? "checked" : ""}><span>${esc(t("srv.panel_dns"))}</span></label>
          ${needConfigs("w-pdns")}
          <span class="hint">${esc(t("srv.panel_dns_hint", { addr: SRV.panel_dns_addr || "—" }))}</span>
          ${panelDnsStatus()}
        </div>
        <label class="field"><span>${esc(t("srv.pdns_enc"))}</span><select data-field="panel_dns_enc" id="s-pdns-enc">${["doh", "dot", "plain"].map((m) =>
          `<option value="${m}" ${(SRV.panel_dns_enc || "doh") === m ? "selected" : ""}>${esc(t("srv.pdns_enc_" + m))}</option>`).join("")}</select><span class="hint">${esc(t("srv.pdns_enc_hint"))}</span></label>
        ${fallbackDnsField()}
        <div class="field">
          <label class="check"><input type="checkbox" id="s-domf" ${SRV.dom_filter ? "checked" : ""}><span>${esc(t("srv.dom_filter"))}</span></label>
          <span class="hint">${esc(t("srv.dom_filter_hint"))}</span>
          ${SRV.dom_filter && !SRV.panel_dns ? `<div class="small warn-text">${esc(t("srv.dom_filter_needs_dns"))}</div>` : ""}
        </div>
        <div class="field">
          <details class="small"><summary>${esc(t("srv.panel_dns_more"))}</summary>${["srv.panel_dns_why", "srv.panel_dns_cascade", "srv.panel_dns_best"].map((k) => `<p class="small">${esc(t(k))}</p>`).join("")}</details>
        </div>
      </div>
    </section>
  </div>
  <section class="section">
    <div class="section-head">
      <div><h2>${esc(t("srv.obf_title"))}</h2>${needConfigs("w-params")}<p class="muted small">${esc(t("srv.obf_sub"))}</p></div>
      <button class="btn" id="s-gen">${esc(t("srv.generate"))}</button>
    </div>
    <div class="panel panel-pad">
      ${PARAM_GROUPS.map(([g, keys]) => `<fieldset class="pgroup"><legend>${esc(t(g))}</legend>${g === "srv.g_sig" ? sigTemplate(d) : ""}<div class="pgrid" style="--cols:${Math.min(keys.length, 4)}">${keys.map(param).join("")}</div></fieldset>`).join("")}
    </div>
  </section>
  ${shapingSection()}
  ${engineSection()}`;
}
const KERNEL_CMD = "sudo awg-router install-kernel";
/** движок AmneziaWG: чем работают сервер и туннели к выходам, выбор для выходов, установка модуля ядра */
function engineSection() {
  const E = S.awg_engine;
  if (!E) return "";
  const m = E.module || {};
  // после смены движка или перезапуска сервер ещё поднимается — «запускается», а не «не запущен»
  const srv = E.server === "kernel" ? t("eng.kernel") : E.server === "go" ? "amneziawg-go"
    : t(S.phase === "engine" || S.phase === "server_restart" ? "eng.starting" : "eng.unknown");
  // версия — слева направо и без переноса: в fa «3.1.20260812» иначе рвалась на «.3» и «1.20260812»
  const ver = `<bdi dir="ltr" class="nowrap">${esc(m.version || "?")}</bdi>`;
  const mod = !m.loaded ? esc(t("eng.mod_none")) : m.ok ? th("eng.mod_ok", { version: ver })
    : th("eng.mod_old", { version: ver, min: esc(E.min) });
  return `
  <section class="section" id="engine">
    <div class="section-head"><div><h2>${esc(t("eng.title"))}</h2><p class="muted small">${esc(t("eng.sub"))}</p></div></div>
    <div class="panel panel-pad">
      ${E.old ? `<div class="banner bad">${esc(t("eng.old_warn", { version: E.old, min: E.min }))}</div>` : ""}
      ${E.fallback ? `<div class="banner bad">${esc(E.fallback.conf
        ? t("eng.fallback_conf", { iface: E.fallback.iface || "", error: tm(E.fallback.error) })
        : t("eng.fallback", { error: tm(E.fallback.error) }))}</div>` : ""}
      <div class="kv" style="margin-bottom:14px">
        <div><span>${esc(t("eng.server"))}</span><b><bdi>${esc(srv)}</bdi></b></div>
        <div><span>${esc(t("eng.module"))}</span><b>${mod}</b></div>
        <div><span>${esc(t("eng.exits"))}</span><b><bdi>${esc(E.exits_now === "kernel" ? t("eng.kernel") : "amneziawg-go")}</bdi></b></div>
      </div>
      ${engineChooser(E, m)}
      ${E.forced ? `<p class="small muted">${esc(t("eng.forced", { value: E.forced }))}</p>` : ""}
      <p class="small muted">${esc(t("eng.server_auto"))}</p>
      ${E.disabled ? `<div class="banner bad">${esc(t(E.disabled.error ? "eng.n_disabled_reboot" : "eng.n_disabled"))}</div>` : ""}
      ${engInstallBlock(E, m)}
    </div>
  </section>`;
}

/** «Движок» в «Подключении к Amnezia»: на чём работает сервер (у модуля — с версией). Туннели к выходам идут за
 *  сервером, поэтому отдельной строкой — только если движки разошлись (модуль не запустил туннель, EXIT_ENGINE). */
function engineKv() {
  const E = S.awg_engine;
  if (!E) return "";
  const m = E.module || {};
  const name = (e) => e === "kernel" ? t("sy.kernel") : e === "go" ? "amneziawg-go" : t("eng.unknown");
  const srv = E.server === "kernel" && m.version ? `${esc(t("sy.kernel"))} <bdi dir="ltr" class="nowrap">${esc(m.version)}</bdi>`
    : `<bdi>${esc(name(E.server))}</bdi>`;
  let h = `<div><span>${esc(t("sy.engine"))}</span><b>${srv}</b></div>`;
  if (E.server && E.exits_now !== E.server) h += `<div><span>${esc(t("sy.tunnels"))}</span><b><bdi>${esc(name(E.exits_now))}</bdi></b></div>`;
  return h;
}

/* ---------------------------------------- модуль ядра: оповещение сверху и установка кнопкой */
let engJob = null;          // последний ответ GET engine/install (журнал установки)
let engTimer = null;
let engWatching = false;    // установку запустили или застали в этой вкладке: по окончании — спросить о перезапуске

function engKind() {
  const n = (S.awg_engine || {}).notice;
  return n ? n.split(":")[0] : null;
}

/** Оповещение про модуль ядра (вид — engine_offer в app/api/server.py); «Скрыть» запоминает вид на сервере. */
function engineBanner() {
  const E = S.awg_engine || {}, kind = engKind();
  if (!kind) return "";
  const btn = (act, key, cls = "") => `<button class="btn sm ${cls}" data-eng="${act}">${esc(t(key))}</button>`;
  const text = kind === "disabled" && E.disabled && E.disabled.error ? t("eng.n_disabled_reboot")
    : t("eng.n_" + kind, { version: (E.module || {}).version || "?" });
  let acts = "";
  if (["offer", "old", "lost"].includes(kind)) acts = btn("install", "eng.btn_install");
  else if (kind === "disabled") acts = btn("install", "eng.btn_retry");
  else if (kind === "restart") acts = btn("restart", "srv.restart");
  if (kind === "installing") acts = btn("open", "eng.btn_details");
  else acts += " " + btn("hide", "eng.btn_hide", "ghost");
  return `<div class="banner ${["disabled", "old"].includes(kind) ? "bad" : "info"}"><b>${esc(text)}</b> ${acts}</div>`;
}

/** Ручной выбор движка — один на весь сервер (выходы идут следом). Модуль недоступен (сервер не подходит, модуля
 *  нет) — кнопка модуля неактивна; пока ставится модуль — обе. */
function engineChooser(E, m) {
  const cur = E.server || (E.choice === "go" ? "go" : null);
  const busy = ((engJob || E.install || {}).state) === "running";
  const kernelOk = E.fit || (m.loaded && m.ok);
  const b = (v, key, ok) => `<button type="button" data-eng-choose="${v}" aria-pressed="${cur === v}"${ok && !busy ? "" : " disabled"}>${esc(t(key))}</button>`;
  return `<div class="field" style="margin:4px 0 12px"><span>${esc(t("eng.choose"))}</span>
    <div class="seg">${b("kernel", "eng.opt_kernel", kernelOk)}${b("go", "eng.opt_go", true)}</div></div>`;
}

let engChoosing = false;   // выбор движка отправлен и ещё идёт (сервер перезапускается): drawEngine ждёт

async function engChoose(v, from) {
  const E = S.awg_engine || {};
  if (v === E.server) return;
  if (srvKeepTyped()) return;
  if (!await ask(t(v === "go" ? "eng.to_go_confirm" : "eng.to_kernel_confirm"), { from, ok: t("btn.continue") })) return;
  $$("[data-eng-choose]").forEach((x) => x.disabled = true);
  engChoosing = true;
  try {
    const r = await api("POST", "engine/choose", { engine: v });
    if (r.action === "install") { engWatching = true; engWatch(); }
    else toast(t(r.reboot ? "eng.go_reboot" : "srv.restarting"));
  } catch (e) { toast(e.message, true); }
  engChoosing = false;
  await refresh();
  if (tab === "server") render();
}

/** Блок «Движок AmneziaWG» заново, если он изменился. Вкладку «Сервер» опрос не перерисовывает (поля формы), а после
 *  смены движка сервер перезапускается и определяется заново: без этого блок до перезагрузки страницы показывал
 *  прежний движок и не подсвечивал выбранный (владелец, 2026-11-20). Пока ставится модуль, блок ведёт engWatch. */
function drawEngine() {
  const el = $("#engine");
  if (!el || engChoosing || ((engJob || (S.awg_engine || {}).install || {}).state) === "running") return;
  const tpl = document.createElement("template");
  tpl.innerHTML = engineSection().trim();
  const fresh = tpl.content.firstElementChild;
  if (!fresh || fresh.outerHTML === el.outerHTML) return;
  el.replaceWith(fresh);
  bindEngine(fresh);
}
function bindEngine(root) {
  $$("[data-eng-choose]", root).forEach((b) => b.onclick = () => engChoose(b.dataset.engChoose, b));
  $$("[data-eng]", root).forEach((b) => b.onclick = () => engAction(b.dataset.eng, b));
  const ec = $("#eng-copy", root);
  if (ec) ec.onclick = () => copyText(KERNEL_CMD);
}

/** «Установка модуля ядра»: модуль уже работает — блока нет; сервер не подходит — только почему; иначе кнопка,
 *  журнал и та же команда для SSH. Требования не перечисляются: панель проверила сервер сама (kernelmod.fit). */
function engInstallBlock(E, m) {
  const job = engJob || E.install || {};
  if (m.loaded && m.ok && job.state !== "running" && !(engJob && engJob.state === "failed")) return "";
  if (E.choice === "go" && job.state !== "running") return "";     // выбран amneziawg-go: вернуться — переключателем
  if (!E.fit) return `<div class="field" style="margin-top:14px"><span>${esc(t("eng.install"))}</span>
    <p class="small">${esc(t("eng.no_fit"))} <bdi>${esc(tm(E.fit_why))}</bdi></p></div>`;
  return `<div class="field" style="margin-top:14px"><span>${esc(t("eng.install"))}</span>
    ${engInstallHtml(E, m)}
    <span class="hint">${esc(t("eng.or_ssh"))}</span>
    <pre class="code" dir="ltr">${esc(KERNEL_CMD)}</pre>
    <div><button class="btn sm" id="eng-copy">${esc(t("web.copy"))}</button></div></div>`;
}

/** Кнопка установки и журнал в разделе «Движок AmneziaWG». */
function engInstallHtml(E, m) {
  const job = engJob || E.install || {};
  const ready = m.loaded && m.ok;
  let h = "";
  if (job.state === "running") h += `<p class="small"><b>${esc(t("eng.inst_progress"))}</b></p>`;
  else if (job.state === "failed") h += `<p class="small bad">${esc(t("eng.inst_failed"))}</p>`;
  else if (job.state === "done" && ready) h += `<p class="small">${esc(t("eng.inst_done"))}</p>`;
  if (!ready && job.state !== "running")
    h += `<div><button class="btn sm primary" data-eng="install">${esc(t(E.disabled ? "eng.btn_retry" : "eng.btn_install"))}</button></div>`;
  if (engJob && engJob.log && engJob.log.length)
    h += `<pre class="code" dir="ltr" id="eng-log" style="margin-top:8px;max-height:220px">${esc(engJob.log.join("\n"))}</pre>`;
  return h;
}

async function engAction(act, b) {
  if (act === "open") { goTab("server"); setTimeout(() => { const el = $("#engine"); if (el) el.scrollIntoView(); }, 50); return; }
  if ((act === "hide" || act === "restart") && srvKeepTyped()) return;
  if (act === "hide") {
    try { await api("PUT", "engine", { hidden: S.awg_engine.notice }); await refresh(); } catch (e) { toast(e.message, true); }
    return;
  }
  if (act === "restart") {
    if (!await ask(t("srv.restart_confirm"), { from: b, ok: t("srv.restart") })) return;
    try { await api("POST", "server/restart", {}); toast(t("srv.restarting")); } catch (e) { toast(e.message, true); }
    refresh();
    return;
  }
  if (act === "install") {
    if (!await ask(t("eng.inst_confirm"), { from: b })) return;
    if (b) b.disabled = true;
    try {
      await api("POST", "engine/install", {});
      engWatching = true;
      engWatch();
      goTab("server");
      setTimeout(() => { const el = $("#engine"); if (el) el.scrollIntoView(); }, 50);
    } catch (e) { toast(e.message, true); if (b) b.disabled = false; }
  }
}

/** Пока модуль ставится — журнал раз в 2 с; по окончании — предложить перезапуск сервера. */
function engWatch() {
  clearTimeout(engTimer);
  const tick = async () => {
    try { engJob = await api("GET", "engine/install"); } catch { engTimer = setTimeout(tick, 4000); return; }
    const log = $("#eng-log");
    if (log) { log.textContent = (engJob.log || []).join("\n"); log.scrollTop = log.scrollHeight; }
    else if (tab === "server") render();
    if (engJob.state === "running") { engTimer = setTimeout(tick, 2000); return; }
    await refresh();
    if (tab === "server") render();
    if (!engWatching) return;
    engWatching = false;
    if (engJob.state === "done") {
      if (await ask(t("eng.inst_restart"), { ok: t("srv.restart") })) {
        try { await api("POST", "server/restart", {}); toast(t("srv.restarting")); } catch (e) { toast(e.message, true); }
        refresh();
      }
    } else toast(t("eng.inst_failed"), true);
  };
  tick();
}
/** общее ограничение скорости клиентов (своё сохранение, без перезапуска интерфейса) */
function shapingSection() {
  const sh = S.settings.shaping || {};
  return `
  <section class="section">
    <div class="section-head"><div><h2>${esc(t("sh.title"))}</h2><p class="muted small">${esc(t("sh.sub"))}</p></div></div>
    <div class="panel panel-pad">
      ${shapingNotice()}
      <div class="row2">
        <label class="field"><span>${esc(t("sh.down"))}</span><input type="text" id="sh-down" inputmode="decimal" autocomplete="off" placeholder="${esc(t("cl.no_limit"))}" value="${sh.down || ""}"></label>
        <label class="field"><span>${esc(t("sh.up"))}</span><input type="text" id="sh-up" inputmode="decimal" autocomplete="off" placeholder="${esc(t("cl.no_limit"))}" value="${sh.up || ""}"></label>
      </div>
      <p class="small muted" style="margin-top:-6px">${esc(t("sh.hint"))}</p>
      <button class="btn primary" id="sh-save">${esc(t("btn.save"))}</button>
    </div>
  </section>`;
}
function sigTemplate(d) {
  const presets = SRV.cps_presets || [];
  const cur = cpsMatch(presets, d);
  return `<label class="field" style="max-width:420px"><span>${esc(t("srv.cps_template"))}</span>
    <select id="s-cps">${presets.map((p) => `<option value="${p.id}" ${p.id === cur ? "selected" : ""}>${esc(cpsName(p.id))}</option>`).join("")}
      <option value="" ${cur ? "" : "selected"} disabled>${esc(t("cps.custom"))}</option></select>
    <span class="hint">${esc(t("srv.cps_template_hint"))}</span></label>`;
}
/* подсказка под «Входящим адресом сервера» (выбор — inOptions в addrs.js) */
function clientHostHint(val) {
  const A = SRV.addrs || {}, v6 = A.v6 || [];
  const host = val || SRV.public_host || "";
  const out = [esc(t("srv.in_host_hint"))];
  if (val && val.includes(":") && !v6.includes(val)) out.push(`<span class="warn-text">${esc(t("srv.client_host_gone"))}</span>`);
  if (host.includes(":") && !A.v6_listen) out.push(`<span class="warn-text">${esc(t("srv.v6_not_listening", { port: SRV.port }))}</span>`);
  if (!v6.length) out.push(esc(t("srv.no_v6")));
  return out.join(" ");
}
/** Оранжевая строка у поля, когда его изменение требует новых конфигов (владелец 2026-11-27); видна, пока
    изменение не сохранено. Ставится сразу за полем или галочкой, до подсказки (1.27.0, Р21) */
function needConfigs(id) {
  return `<span class="field-warn" id="${id}" hidden>${esc(t("srv.need_configs"))}</span>`;
}
let srvAddrAsk = null;   // что сервер сказал о переносе адресов (confirm: false): строки в полосе, «Сохранить» ещё раз — да
let srvEdits = 0;        // правки полей «Сервера»: ответ сервера на вопрос, пока поля правили, не принимается (А7)
/** что меняется в несохранённом: серверные параметры маскировки, порт, подсеть */
function srvChanges() {
  const changed = Object.keys(SRV.params).filter((k) => (srvDraft[k] || "") !== (SRV.params[k] || ""));
  const pt = $("#s-port").value.trim(), addr = $("#s-addr");
  const port = pt === "" || +pt === 0 ? SRV.port : +pt;
  return { changed, port, serverSide: changed.some((k) => SRV.param_meta[k].side === "server"),
    portMoved: port !== SRV.port, subnet: !SRV.subnet_locked && !!addr && addr.value.trim() !== SRV.address };
}
/** строки в полосе «Сохранить»: что будет при сохранении (раньше — окна браузера перед сохранением) */
function srvBarWarn() {
  const c = srvChanges(), out = [];
  if (c.serverSide || c.portMoved || c.subnet) out.push(t(SRV.kind === "container" && c.serverSide ? "srv.confirm_restart_amnezia" : "srv.confirm_restart"));
  // клиенты из приложения AmneziaVPN: их ключ только на устройстве, новый конфиг с новым портом панель не выдаст
  const appMade = c.portMoved ? S.clients.filter((x) => !x.has_config).length : 0;
  if (appMade) out.push(t("srv.confirm_port_app", { n: appMade }));
  return out.concat(srvAddrAsk || []);
}
/** оранжевые строки у полей: порт, подсеть, входящий адрес, DNS в конфигах, «DNS на сервере» (при выключении), MTU,
    PersistentKeepalive (Л7.01: оба пишутся в конфиг каждого клиента), серверные параметры */
function srvFieldWarns() {
  const c = srvChanges(), show = (id, on) => { const el = $("#" + id); if (el) el.hidden = !on; };
  const orig = (sel) => { const el = $(sel); return el && el.dataset.orig !== undefined ? el.dataset.orig : null; };
  const list = (v) => (v || "").split(/[\s,]+/).filter(Boolean);
  const pdns = $("#s-pdns").checked, d0 = list(orig("#s-dns")), d1 = list($("#s-dns").value);
  // новые конфиги нужны, только когда «DNS на сервере» выключен или выключается: включённый перехватывает обычный DNS
  // и прежних конфигов (П5), поэтому ни его включение, ни смена серверов DNS при нём их не требуют (Л10.03)
  const dnsMoved = !pdns && d0.join() !== d1.join();
  show("w-port", c.portMoved);
  show("w-addr", c.subnet);
  show("w-in", orig("#s-in") !== null && $("#s-in").value !== orig("#s-in"));
  show("w-dns", orig("#s-dns") !== null && dnsMoved);
  show("w-pdns", !!SRV.panel_dns && !pdns);
  show("w-mtu", orig("#s-mtu") !== null && $("#s-mtu").value.trim() !== orig("#s-mtu").trim());
  show("w-ka", orig("#s-ka") !== null && $("#s-ka").value.trim() !== orig("#s-ka").trim());
  show("w-params", c.serverSide);
}
function srvDirty() {
  if (!SRV || !srvDraft) return false;
  return Object.keys(SRV.params).some((k) => (srvDraft[k] || "") !== (SRV.params[k] || "")) || srvFieldsDirty();
}
/** набранное в полях адреса, порта, MTU, DNS (не параметры маскировки): перерисовка вкладки его стирает */
function srvFieldsDirty() {
  if (!SRV) return false;
  const pdns = $("#s-pdns");
  return (pdns && pdns.checked !== !!SRV.panel_dns) ||
    ($("#s-domf") && $("#s-domf").checked !== !!SRV.dom_filter) ||
    ($("#s-dock") && $("#s-dock").checked !== !!SRV.docker_visible) ||
    ($("#s-fb") && $("#s-fb").checked !== !!SRV.fallback_dns_on) ||
    ["#s-in", "#s-extra", "#s-out-main", "#s-out", "#s-dns", "#s-pdns-enc", "#s-fb-in", "#s-mtu", "#s-ka", "#s-port", "#s-addr"].some((sel) => {
      const el = $(sel); return el && el.dataset.orig !== undefined && el.value !== el.dataset.orig;
    });
}
/** кнопка, после которой вкладка «Сервер» перерисуется: несохранённое в полях — «Сначала сохраните» (глубокая проверка
    1.23.0: «Сгенерировать новые» и выбор движка молча стирали набранный адрес и DNS) */
function srvKeepTyped(all = true) {
  if (tab !== "server" || !(all ? srvDirty() : srvFieldsDirty())) return false;
  toast(t("srv.save_first"), true);
  flashBar($("#s-bar"));
  return true;
}
async function loadServer() {
  try { SRV = await api("GET", "server"); } catch (e) { SRV = { exists: false, error: e.message }; }
  srvDraft = null;
  if (tab === "server") render();
}
bind.server = () => {
  const retry = $("#s-retry");
  if (retry) retry.onclick = () => { SRV = null; render(); };
  const create = $("#i-create");
  if (create) {
    create.onclick = async () => {
      create.disabled = true;
      try {
        await api("POST", "server/init", { port: +$("#i-port").value, subnet: $("#i-subnet").value.trim() });
        toast(t("toast.server_created")); SRV = null; await refresh();
      } catch (e) { toast(e.message, true); create.disabled = false; }
    };
    return;
  }
  if (!SRV || !SRV.exists) return;
  if ($("#engine")) bindEngine($("#engine"));
  // кнопки ниже перерисовывают вкладку: несохранённые правки выше пропали бы без слова
  const saveFirst = () => {
    if (!srvDirty()) return false;
    toast(t("srv.save_first"), true);
    flashBar($("#s-bar"));
    return true;
  };
  $("#sh-save").onclick = async () => {
    if (saveFirst()) return;
    const b = $("#sh-save"); b.disabled = true;
    try {
      await api("PUT", "settings", { shaping: { down: $("#sh-down").value.trim() || null, up: $("#sh-up").value.trim() || null } });
      toast(t("toast.saved_applying")); await refresh();
    } catch (e) { toast(e.message, true); }
    b.disabled = false;
  };
  const showBar = () => {
    srvAddrAsk = null;                            // поля изменились — сервер спросит о переносах заново
    srvEdits++;
    $("#s-bar").hidden = !srvDirty();
    const txt = $("#s-bar-text");
    txt.textContent = t("srv.save_hint"); txt.classList.remove("ask-warn");
    $("#s-bar-warn").innerHTML = srvBarWarn().map((x) => `<div>${esc(x)}</div>`).join("");
    srvFieldWarns();
  };
  ["#s-in", "#s-extra", "#s-out-main", "#s-out", "#s-dns", "#s-pdns-enc", "#s-fb-in", "#s-mtu", "#s-ka", "#s-port", "#s-addr"].forEach((sel) => {
    const el = $(sel); if (!el) return;
    el.dataset.orig = el.value; el.oninput = showBar; el.onchange = showBar;
  });
  ["#s-pdns", "#s-domf", "#s-dock"].forEach((sel) => { if ($(sel)) $(sel).onchange = showBar; });
  const fb = $("#s-fb");
  if (fb) fb.onchange = () => { $("#s-fb-in").disabled = !fb.checked; if (fb.checked) $("#s-fb-in").focus(); showBar(); };

  const syncTpl = () => {
    const sel = $("#s-cps"); if (!sel) return;
    const m = cpsMatch(SRV.cps_presets, srvDraft);
    sel.value = m || "";
    CPS_KEYS.forEach((k) => { const el = $("#sz-" + k); if (el) el.innerHTML = cpsSizeHtml(srvDraft[k]); });
  };
  $$("[data-p]").forEach((el) => el.oninput = el.onchange = () => { srvDraft[el.dataset.p] = el.value.trim(); showBar(); if (/^I[1-5]$/.test(el.dataset.p)) syncTpl(); });
  const tpl = $("#s-cps");
  if (tpl) tpl.onchange = () => {
    const p = (SRV.cps_presets || []).find((x) => x.id === tpl.value);
    if (!p) return;
    CPS_KEYS.forEach((k) => { srvDraft[k] = p.values[k] || ""; const el = $(`[data-p="${k}"]`); if (el) el.value = srvDraft[k]; });
    syncTpl(); showBar();
  };
  const ch = $("#s-in");
  if (ch) ch.onchange = () => { $("#s-in-hint").innerHTML = clientHostHint(ch.value); showBar(); };
  const om = $("#s-out-main");
  if (om) om.onchange = () => { $("#s-out-sees").innerHTML = outMainSees(om.value); showBar(); };
  showBar();
  $("#s-restart").onclick = async () => {
    if (saveFirst() || !await ask(t("srv.restart_confirm"), { from: $("#s-restart") })) return;
    const b = $("#s-restart");
    b.disabled = true;
    try { await api("POST", "server/restart", {}); toast(t("srv.restarting")); }
    catch (e) { toast(e.message, true); }
    finally { b.disabled = false; refresh(); }
  };
  $("#s-gen").onclick = async () => {
    if (srvKeepTyped(false)) return;              // параметры маскировки в черновике сохранятся, поля — нет
    if (!await ask(t("srv.generate_confirm"), { from: $("#s-gen") })) return;
    let r;
    try { r = await api("POST", "server/generate", {}); }
    catch (e) { if (!(e instanceof AuthError)) toast(e.message, true); return; }
    srvDraft = { ...srvDraft, ...r.params };
    render();
    toast(t("toast.generated"));
  };
  $("#s-reset").onclick = () => { srvDraft = null; render(); };
  $("#s-save").onclick = async () => {
    const changed = {};
    for (const k of srvChanges().changed) changed[k] = srvDraft[k] || "";
    // пустое поле или 0 — порт не меняется; неверный порт — ошибка у поля сразу
    const addr = $("#s-addr").value.trim(), port = srvChanges().port;
    const portErr = !Number.isInteger(port) || port < 1 || port > 65535 ? t("srv.bad_port")
      : port !== SRV.port && port === 53 ? t("srv.port_dns", { port }) : null;      // 53 — DNS на сервере
    if (portErr) { toast(portErr, true); markField({ field: "port" }, $("#main")); return; }
    // перезапуск сервера и клиенты из приложения AmneziaVPN — уже в полосе (srvBarWarn): «Сохранить» и есть «да».
    // Адреса (1.25.0): сначала сервер говорит, что переедет и где стоят убранные адреса (confirm: false) — это
    // встаёт в полосу, и второе «Сохранить» сохраняет
    // только изменённое здесь (Л4.06): сохранение из давно открытой вкладки слало все поля и молча возвращало то, что
    // поменяли на другом устройстве (DNS на сервере, запасной DNS, адреса, порт). Связанные поля — вместе
    const typed = (sel) => { const el = $(sel); return !!el && el.dataset.orig !== undefined && el.value !== el.dataset.orig; };
    const flip = (sel, was) => { const el = $(sel); return !!el && el.checked !== !!was; };
    const body = { confirm: !!srvAddrAsk };
    if (typed("#s-in") || typed("#s-extra")) Object.assign(body, { client_host: $("#s-in").value, extra_hosts: $("#s-extra").value });
    if (typed("#s-out-main") || typed("#s-out")) Object.assign(body, { out_main: $("#s-out-main").value, out_hosts: $("#s-out").value });
    // DNS в конфигах клиентов зависит от «DNS на сервере» (адрес сервера и первый из серверов DNS)
    if (typed("#s-dns") || typed("#s-pdns-enc") || flip("#s-pdns", SRV.panel_dns))
      Object.assign(body, { client_dns: $("#s-dns").value, panel_dns: $("#s-pdns").checked, panel_dns_enc: $("#s-pdns-enc").value });
    if (flip("#s-domf", SRV.dom_filter)) body.dom_filter = $("#s-domf").checked;
    if (flip("#s-dock", SRV.docker_visible)) body.docker_visible = $("#s-dock").checked;
    if (typed("#s-fb-in") || flip("#s-fb", SRV.fallback_dns_on))
      Object.assign(body, { fallback_dns_on: $("#s-fb").checked, fallback_dns: $("#s-fb-in").value });
    if (typed("#s-mtu")) body.client_mtu = +$("#s-mtu").value;
    if (typed("#s-ka")) body.client_keepalive = $("#s-ka").value.trim();
    if (Object.keys(changed).length) body.params = changed;
    if (port !== SRV.port) body.port = port;
    if (!SRV.subnet_locked && typed("#s-addr")) body.address = addr;
    $("#s-save").disabled = true;
    const edits = srvEdits;
    try {
      const r = await api("PUT", "server", body);
      if (r.confirm) {
        // поля правили, пока ждали ответа: он о прежних полях — не принимать (иначе второе «Сохранить» сохранило бы
        // новые адреса без вопроса о них); сохранено ничего не было, «Сохранить» спросит заново
        if (edits !== srvEdits) { $("#s-save").disabled = false; return; }
        srvAddrAsk = addrConfirmText(r.confirm).split("\n\n");
        $("#s-bar-warn").innerHTML = srvBarWarn().map((x) => `<div>${esc(x)}</div>`).join("");
        flashBar($("#s-bar"));
        $("#s-save").disabled = false;
        return;
      }
      toast(t(r.restarted ? "toast.server_restarted" : "toast.settings_saved"));
      reconnectToast(r);
      // новый порт или подсеть — тоже новые конфиги у всех клиентов (Endpoint, Address); MTU и PersistentKeepalive —
      // в конфиге каждого клиента (Л7.01)
      const moved = port !== SRV.port || (!SRV.subnet_locked && addr !== SRV.address) ||
        "client_mtu" in body || "client_keepalive" in body;
      if (r.server_side_changed || r.host_changed || r.dns_changed || moved) toast(t("toast.reimport"));
      SRV = null; srvDraft = null; await refresh(); loadServer();
    } catch (e) { toast(e.message, true); markField(e, $("#main")); $("#s-save").disabled = false; }
  };
};

/** запасной DNS для «Напрямую» (1.25.0): галочка и до двух адресов (IPv4, https://…, tls://…); строка — когда он
    сейчас отвечает вместо серверов DNS или тоже не отвечает (panel_dns_state.fallback) */
function fallbackDnsField() {
  const on = !!SRV.fallback_dns_on, d = SRV.panel_dns ? SRV.panel_dns_state || {} : {};
  const st = on && d.fallback === "down" ? t("srv.pdns_fb_down") : on && d.fallback === "used" ? t("srv.pdns_fb_used") : "";
  return `<div class="field">
          <label class="check"><input type="checkbox" id="s-fb" ${on ? "checked" : ""}><span>${esc(t("srv.pdns_fb"))}</span></label>
          <input type="text" id="s-fb-in" data-field="fallback_dns" dir="ltr" autocomplete="off" spellcheck="false" value="${esc((SRV.fallback_dns || []).join(", "))}" ${on ? "" : "disabled"}>
          <span class="hint">${esc(t("srv.pdns_fb_hint"))}</span>
          ${st ? `<div class="small warn-text">${esc(st)}</div>` : ""}
        </div>`;
}
// состояние DNS панели под переключателем (вкладка «Сервер»)
function panelDnsStatus() {
  const d = SRV.panel_dns_state;
  if (!SRV.panel_dns || !d) return "";
  if (d.state === "error") return `<div class="small warn-text">${esc(tm(d.error))}</div>`;
  const n = d.queries != null ? t("srv.panel_dns_stats", { q: d.queries, c: d.cached || 0 }) : "";
  const mode = t("srv.pdns_mode_" + (d.encrypt || "plain"));
  return `<div class="small muted">${esc(t("srv.panel_dns_on", { addr: d.listen }))} · ${esc(mode)}${n ? " · " + esc(n) : ""}</div>`
    // ошибка сертификата при DoH/DoT — адрес шифрования не умеет: сказать словами, что выбрать (Л2.05)
    + (d.upstream_error ? `<div class="small warn-text">${esc(/certificate/i.test(d.upstream_error) && (d.encrypt === "doh" || d.encrypt === "dot")
      ? t("srv.pdns_cert", { mode: t("srv.pdns_mode_" + d.encrypt) }) : t("srv.panel_dns_upfail", { error: d.upstream_error }))}</div>` : "")
    // серверы DNS не отвечают на пути «Напрямую» (с адреса системы или «Напрямую — адрес»)
    + (d.direct_down ? `<div class="small warn-text">${esc(t("srv.pdns_direct_down"))}</div>` : "");
}
