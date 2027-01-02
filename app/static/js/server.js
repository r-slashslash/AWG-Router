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
    const arg = rest.join(" ");         // имя тега — как вписано: <R 10> не берут ни сервер, ни AmneziaWG (Я6а.11)
    if (name === "b") { const m = /^0x((?:[0-9a-fA-F]{2})+)$/.exec(arg); if (!m) return null; n += m[1].length / 2; }
    else if (name === "t") { if (arg) return null; n += 4; }
    else if (["r", "rc", "rd"].includes(name)) { if (!/^\d+$/.test(arg) || +arg < 1 || +arg > 1400) return null; n += +arg; }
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
      <textarea id="${prefix}-${k}" data-cps="${k}" dir="ltr" rows="2" spellcheck="false">${esc(values[k] || "")}</textarea>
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
let srvDraft = null;     // редактируемые параметры маскировки (AmneziaWG)
// Протокол, чьи настройки на вкладке (Р1; этап 2.3, часть 4): вверху — выбор, под ним всё о выбранном, общего блока нет
// (владелец 2026-12-04: «подраздел AmneziaWG — там все настройки для него, и раздел для WireGuard»). Выбор остаётся при
// перезагрузке данных и уходе с вкладки
let srvProto = "awg";

/** протоколы «Сервера» по порядку (protos.PROTOS в ответе): вход SOCKS5 этапа 2.4 — ещё один, ничего здесь не меняя */
function srvProtos() { return (SRV && SRV.protos) || ["awg"]; }
/** поля протокола из GET /api/server: у AmneziaWG — сам ответ (прежние имена), у других — свой блок (SRV.wg) */
function srvView(p = srvProto) { return p === "awg" ? SRV : (SRV[p] || {}); }
/** имя поля в ошибке сервера и в data-field: у AmneziaWG — как было (port), у других — с блоком (wg.port; api/server.proto_field) */
function srvField(name, p = srvProto) { return p === "awg" ? name : `${p}.${name}`; }
/** включён ли протокол по сохранённому (выключатель, Р3): нет записи — включён */
function srvOn(p = srvProto) { return p === "awg" ? SRV.awg_on !== false : srvView(p).on !== false; }
/** выключены все: этот — по галочке (on), остальные — по сохранённому (Р3: «ни один клиент не подключится») */
function srvAllOff(on) { return !on && srvProtos().every((p) => p === srvProto || !srvOn(p)); }
function protoName(p = srvProto) { return PROTO_TITLE[p] || p; }
/** состояние сервера протокола: off — выключен, hand — контейнер остановлен командой Docker, on — работает, down — нет (у
    SOCKS5 «работает» — только когда вход слушает порт; failed — лежит по словам прохода, как в шапке панели). live_on —
    выключатель на сервере сейчас: с другого устройства его сняли, а здесь набирают — галочка ждёт «Отменить», а «Состояние» —
    «выключен», а не «не работает» (Ш3.07) */
function srvState(p = srvProto) {
  const V = srvView(p);
  if (V.live_on === false || V.live_on === undefined && !srvOn(p)) return "off";
  if (p === "awg" && SRV.hand && !SRV.gone) return "hand";
  return V.running && !V.failed && (p !== "socks" || V.listening) ? "on" : "down";
}

/** «Создать сервер AmneziaWG» — только режим хоста */
function srvCreate() {
  return `
    <section class="section">
      <div class="section-head"><div><h2>${esc(t("srv.create_title"))}</h2></div></div>
      <div class="panel panel-pad" style="max-width:560px">
        <label class="field"><span>${esc(t("srv.port"))}</span><input type="number" id="i-port" data-field="port" min="1" max="65535" value="" placeholder="${esc(t("srv.auto", { v: "1000–9999" }))}" style="max-width:160px"></label>
        <label class="field"><span>${esc(t("srv.subnet"))}</span><input type="text" id="i-subnet" data-field="address" dir="ltr" value="10.8.1.0/24" style="max-width:200px"></label>
        <button class="btn primary" id="i-create">${esc(t("srv.create_btn"))}</button>
      </div>
    </section>`;
}

// поля по смыслу (владелец 2026-11-19): слева «Сервер …» — выключатель, порт, подсеть, MTU; справа — адреса сервера протокола;
// над выбором протокола — общий блок «DNS» (dnsSection)
function viewServer() {
  if (!S.target) return `<div class="panel empty"><p>${esc(t("status.no_target"))}</p></div>`;
  if (!SRV) { loadServer(); return `<p class="muted">${esc(t("probe.checking"))}</p>`; }
  if (!SRV.exists) {
    // панель не ответила — это не «сервера нет»
    if (SRV.error) return `<div class="panel empty"><p>${esc(SRV.error)}</p><button class="btn" id="s-retry">${esc(t("btn.retry"))}</button></div>`;
    if (!SRV.can_init) return `<div class="panel empty"><p>${esc(t("srv.missing"))}</p></div>`;
    return srvCreate();
  }
  if (!srvProtos().includes(srvProto)) srvProto = "awg";
  const d = srvDraft || (srvDraft = { ...SRV.params });
  srvDrawn = srvForm(SRV);
  // у SOCKS5 свой набор полей (Р26; этап 2.4, часть 4б): «Принимать подключения», порт TCP и UDP, подсеть, меняющаяся и при
  // клиентах; ни MTU, ни keepalive, ни «видят друг друга», ни «DNS в конфигах» — у прокси нет ни туннеля, ни конфига
  const P = srvProto, V = srvView(), awg = P === "awg", socks = P === "socks", name = protoName();
  const param = (k) => {
    const meta = SRV.param_meta[k] || {};
    const side = `<span class="side side-${meta.side}"${meta.side === "server" ? ` title="${esc(t("srv.side_server_hint"))}"` : ""}>${esc(t("srv.side_" + meta.side))}</span>`;
    let input;
    if (meta.type === "bool") {
      input = `<select data-p="${k}" data-field="params.${k}">${["", "on", "off"].map((v) => `<option value="${v}" ${d[k] === v ? "selected" : ""}>${v ? esc(t("srv.bool_" + v)) : "—"}</option>`).join("")}</select>`;
    } else if (meta.type === "text") {
      input = `<textarea data-p="${k}" data-field="params.${k}" dir="ltr" rows="2" spellcheck="false">${esc(d[k] || "")}</textarea>`;
    } else {
      input = `<input type="text" data-p="${k}" data-field="params.${k}" dir="ltr" value="${esc(d[k] || "")}" ${meta.type === "key" ? 'class="mono"' : ""}>`;
    }
    const size = meta.type === "text" ? `<span class="hint" id="sz-${k}">${cpsSizeHtml(d[k])}</span>` : "";
    const hint = t("p." + k) ? `<span class="hint">${esc(t("p." + k))}</span>` : "";
    return `<label class="field param ${meta.type === "text" || meta.type === "key" ? "param-wide" : ""}"><span><span class="pname" title="${esc(k)}">${esc(k)}</span>${side}</span>${input}${hint}${size}</label>`;
  };
  // порта и подсети ещё нет (сервер протокола не создан: демо, первый проход) — поля только для показа
  const noConf = V.port == null;
  const lockKind = awg ? SRV.subnet_lock : V.subnet_locked ? "clients" : null;
  // у SOCKS5 подсеть меняется и при клиентах (Р26, С24): соединения оборвутся один раз — об этом полоса «Сохранить»
  const subnetHint = lockKind === "container" ? t("srv.subnet_container_hint") : V.subnet_locked ? t("srv.subnet_locked_hint") : "";
  return `<div id="s-form"${srvSaving ? " inert" : ""}>
  <div class="savebar" id="s-bar" ${srvDirty() ? "" : "hidden"}><div class="ask-text"><span id="s-bar-text">${esc(t("rt.unsaved"))}</span><div id="s-bar-warn" class="warn-line"></div></div>
    <span class="actions"><button class="btn sm" id="s-reset">${esc(t("btn.discard"))}</button><button class="btn sm primary" id="s-save">${esc(t("btn.save"))}</button></span></div>
  ${dnsSection()}
  ${srvProtoPick()}
  ${awg && SRV.can_init ? srvCreate() : ""}
  <div class="grid2 pair">
    <section class="section">
      <div class="section-head"><h2>${esc(t("srv.title_of", { proto: name }))}</h2>${awg ? `<button class="btn" id="s-restart" ${SRV.running ? "" : "hidden"}>${esc(t("srv.restart"))}</button>` : ""}</div>
      <div class="panel panel-pad">
        ${srvSwitch()}
        <div class="kv" id="s-kv" style="margin-bottom:14px">${srvKv()}</div><div id="s-port-hint">${socksPortHint()}</div>
        <div class="row2">
          <label class="field"><span>${esc(t(socks ? "srv.port_tcp_udp" : "srv.port"))}</span><input type="number" data-field="${srvField("port")}" id="s-port" min="1" max="65535" value="${noConf ? "" : V.port}" ${noConf ? "disabled" : ""}></label>
          <label class="field"><span>${esc(t("srv.subnet"))}</span><input type="text" data-field="${srvField("address")}" id="s-addr" dir="ltr" value="${esc(V.address || "")}" ${V.subnet_locked || noConf ? "disabled" : ""}>${subnetHint ? `<span class="hint">${esc(subnetHint)}</span>` : ""}</label>
        </div>
        ${noConf && !(awg && SRV.absent) ? `<p class="small muted" style="margin-top:-6px">${esc(socks ? t("srv.socks_no_conf") : t("srv.no_server_fields", { proto: name }))}</p>` : ""}
        ${socks ? "" : `<div class="row2">
          <label class="field"><span>MTU</span><input type="number" data-field="${srvField("client_mtu")}" id="s-mtu" min="1100" max="1500" value="${V.client_mtu}">${needConfigs("w-mtu")}</label>
          <label class="field"><span>PersistentKeepalive</span><input type="text" data-field="${srvField("client_keepalive")}" id="s-ka" dir="ltr" value="${esc(V.client_keepalive || "")}" placeholder="${esc(t("srv.auto", { v: V.keepalive_auto }))}">${needConfigs("w-ka")}${awg ? `<span class="hint">${esc(t("srv.ka_hint"))}</span>` : ""}</label>
        </div>`}
        <div class="field">
          <label class="check"><input type="checkbox" data-field="${srvField("docker_visible")}" id="s-dock" ${V.docker_visible ? "checked" : ""}><span>${esc(t("srv.docker_visible"))}</span></label>
        </div>
        ${socks ? "" : `<div class="field">
          <label class="check"><input type="checkbox" data-field="${srvField("client_to_client")}" id="s-c2c" ${V.client_to_client ? "checked" : ""}><span>${esc(t("srv.c2c"))}</span></label>
          <span class="hint">${esc(t("srv.c2c_hint"))}</span>
        </div>`}
      </div>
    </section>
    <section class="section">
      <div class="section-head"><h2>${esc(t("srv.addrs_title_of", { proto: name }))}</h2></div>
      <div class="panel panel-pad">
        ${srvAddrFields()}
      </div>
    </section>
  </div>
  ${awg && !SRV.absent ? `<section class="section">
    <div class="section-head">
      <div><h2>${esc(t("srv.obf_title"))}</h2>${needConfigs("w-params")}</div>
      <button class="btn" id="s-gen">${esc(t("srv.generate"))}</button>
    </div>
    <div class="panel panel-pad">
      ${PARAM_GROUPS.map(([g, keys]) => `<fieldset class="pgroup"><legend>${esc(t(g))}</legend>${g === "srv.g_sig" ? sigTemplate(d) : ""}<div class="pgrid" style="--cols:${Math.min(keys.length, 4)}">${keys.map(param).join("")}</div></fieldset>`).join("")}
    </div>
  </section>` : ""}
  ${shapingSection()}
  ${awg ? engineSection() : ""}</div>`;
}
/** «DNS» — один на все протоколы (владелец 2026-12-10 12:29; имя блока — владелец 17:48), блок над выбором протокола (Р30, вариант 1:
    что выше кнопок протоколов — для всех, ниже — для выбранного; при смене протокола блок не меняется). Поля — общие
    (SRV, имена без блока протокола: client_dns, panel_dns, panel_dns_enc), сохраняются вверху тела при любом протоколе */
function dnsSection() {
  const ps = srvProtos(), addrs = SRV.panel_dns_addrs || (SRV.panel_dns_addr ? [SRV.panel_dns_addr] : []);
  return `<section class="section">
    <div class="section-head"><div><h2>${esc(t("srv.dns_title"))}</h2>${ps.length > 1 ? `<p class="muted small">${esc(t("srv.dns_shared", { protos: ps.map((p) => protoName(p)).join(sep("list")) }))}</p>` : ""}</div></div>
    <div class="panel panel-pad"><div class="grid2">
      <div>
        <label class="field"><span>${esc(t("srv.dns_servers"))}</span><textarea class="dns-in" rows="2" spellcheck="false" autocapitalize="off" data-field="client_dns" id="s-dns" dir="ltr">${esc((SRV.client_dns || []).join(", "))}</textarea><span class="field-warn field-bad" id="w-dns-err" hidden></span><span class="field-warn" id="w-dns-ips" hidden></span>${needConfigs("w-dns")}<span class="hint">${esc(t("srv.dns_hint"))}</span></label>
        <div id="s-dns-list" class="dns-sts">${dnsServersHtml()}</div>
        <div class="field">
          <label class="check"><input type="checkbox" data-field="panel_dns" id="s-pdns" ${SRV.panel_dns ? "checked" : ""}><span>${esc(t("srv.panel_dns"))}</span></label>
          ${needConfigs("w-pdns")}${needConfigs("w-pdns-on", "srv.pdns_on_configs")}
          <span class="hint">${esc(t("srv.panel_dns_hint", { addr: addrs.join(", ") || "—" }))}</span>
          <div id="s-dns-state">${panelDnsStatus()}</div>
        </div>
      </div>
      <div>
        <label class="field" id="f-pdns-enc"><span>${esc(t("srv.pdns_enc"))}</span><select data-field="panel_dns_enc" id="s-pdns-enc">${["doh", "dot", "plain"].map((m) =>
          `<option value="${m}" ${(SRV.panel_dns_enc || "doh") === m ? "selected" : ""}>${esc(t("srv.pdns_enc_" + m))}</option>`).join("")}</select><span class="hint" id="h-pdns-enc">${esc(t("srv.pdns_enc_hint"))}</span></label>
      </div>
    </div></div>
  </section>`;
}
/** «Протокол: AmneziaWG / WireGuard» вверху вкладки (Р1): только имена — выключен ли сервер, говорят его галочка и
    «Состояние» под кнопками (владелец 2026-12-09: пометку «· выключен» у кнопки убрать) */
function srvProtoPick() {
  const ps = srvProtos();
  if (ps.length < 2) return "";
  return `<div class="field proto-pick"><span>${esc(t("srv.proto"))}</span><div class="seg" id="s-proto">${ps.map((p) =>
    `<button type="button" data-proto="${p}" aria-pressed="${p === srvProto}">${esc(protoName(p))}</button>`).join("")}</div></div>`;
}
/** Выключатель сервера протокола (Р3) и строки под ним: выключены все — ни один клиент не подключится; у AmneziaWG — правки
    выключенного ждут включения (часть 1г, pending) и контейнер, остановленный командой Docker (hand). Строки «Выключен: порт
    закрыт…» у одного выключенного нет (владелец 2026-12-09: «убрать» — у всех протоколов; выключен — видно по галочке и
    «Состоянию») */
function srvSwitch() {
  const on = srvOn(), all = srvAllOff(on);
  return `<div class="field">
    <label class="check"><input type="checkbox" data-field="${srvField(srvProto === "awg" ? "awg_on" : "on")}" id="s-on" ${on ? "checked" : ""}><span>${esc(t("srv.on_of", { proto: protoName() }))}</span></label>
    <span class="field-warn" id="w-alloff" ${all ? "" : "hidden"}>${esc(t("srv.all_off"))}</span>
    <div id="s-notes">${srvNotes()}</div>
    ${srvProto === "socks" ? `<span class="hint">${esc(t("srv.socks_plain"))}</span>` : ""}
  </div>
  ${srvProto === "socks" ? socksAccept(on) : ""}`;
}
/** строки AmneziaWG под выключателем: правки ждут включения; контейнер остановлен командой Docker, его нет или он не запускается */
function srvNotes() {
  if (srvProto !== "awg") return "";
  return (SRV.pending ? `<span class="field-warn" id="w-pending">${esc(t("srv.pending"))}</span>` : "")
    + (SRV.hand || SRV.absent && !SRV.can_init ? `<span class="field-warn" id="w-hand">${esc(t(SRV.gone ? "srv.awg_gone" : "srv.hand_line"))}</span>` : "")
    + (SRV.down ? `<span class="field-warn" id="w-down">${esc(tm(SRV.down))}</span>` : "");
}
/** «Принимать подключения» сервера SOCKS5 (Р27, С27): две галочки сразу под выключателем, по умолчанию обе; видны, пока он
    отмечен (у выключенного важно одно — порт закрыт). Одна «Из локальной сети» — оранжевая строка: порт закрыт снаружи, адреса
    для своих программ (local_hosts — у сервера всегда, чтобы строка была видна сразу, до сохранения); обе сняты — красная «Отметьте
    хотя бы одно.» (поправка владельца 2026-12-10 12:56), сохранить нельзя — ошибка у поля socks.accept, как у сервера
    (users.check_socks_accept). Строки — до подсказки (Р21) */
function socksAccept(on) {
  const V = srvView(), a = V.accept || { internet: true, local: true };
  const hosts = (V.local_hosts && V.local_hosts.length ? V.local_hosts : ["127.0.0.1"])
    .map((h) => V.port != null ? hostPort(h, V.port) : h).join(sep("list"));
  const box = (id, k) => `<label class="check"><input type="checkbox" data-field="socks.accept" id="${id}" ${a[k] !== false ? "checked" : ""}><span>${esc(t("srv.socks_from_" + k))}</span></label>`;
  return `<div class="field" id="s-accept" ${on ? "" : "hidden"}>
    <span>${esc(t("srv.socks_accept"))}</span>
    ${box("s-acc-net", "internet")}${box("s-acc-local", "local")}
    <span class="field-warn field-bad" id="w-acc-none" hidden>${esc(t("srv.socks_accept_none"))}</span>
    <span class="field-warn" id="w-acc-local" ${a.internet === false ? "" : "hidden"}>${esc(t("srv.socks_local_only", { addrs: hosts }))}</span>
    <span class="field-warn" id="w-acc-vpn" ${a.local === false && a.internet !== false ? "" : "hidden"}>${esc(t("srv.socks_vpn_local"))}</span>
    <span class="hint">${esc(t("srv.socks_local_hint"))}</span>
  </div>`;
}
/** «Принимать подключения» можно сохранить: хоть одна галочка (галочек нет — не SOCKS5) */
function socksAcceptOk() {
  const net = $("#s-acc-net"), loc = $("#s-acc-local");
  return !net || !loc || net.checked || loc.checked;
}
/** адрес и порт строкой: IPv6 — в скобках (правило «готово к IPv6»: как awgserver.url_host) */
function hostPort(h, port) { return (h.includes(":") ? `[${h}]` : h) + ":" + port; }
/** Шапка сервера протокола: где работает, интерфейс, версия AmneziaWG, состояние, что попадает в конфиги как DNS (Р2) */
function srvKv() {
  const awg = srvProto === "awg", V = srvView();
  if (srvProto === "socks") return socksKv();
  const kind = V.kind;
  const where = kind === "host" ? t("srv.kind_host_of", { proto: protoName() }) : kind === "container" ? t("srv.kind_container")
    : kind === "demo" ? "demo" : "—";
  const dns = V.dns_configs || [];
  return `<div><span>${esc(t("srv.kind"))}</span><b>${esc(where)}</b></div>
          <div><span>${esc(t("sy.iface"))}</span><b>${esc(V.iface || "—")}</b></div>
          ${awg && !SRV.absent ? `<div><span>${esc(t("srv.version"))}</span><b>${esc(SRV.version ? "AWG " + SRV.version : "WireGuard")}</b></div>` : ""}
          <div><span>${esc(t("srv.state"))}</span>${srvStateHtml()}</div>
          ${dns.length ? `<div><span>${esc(t("srv.dns_configs"))}</span><b><bdi dir="ltr">${esc(dns.join(", "))}</bdi></b></div>` : ""}`;
}
/** «Состояние»: «не работает» в первые секунды после своего «Сохранить» — ещё «запускается» (Ч2б2.13) */
function srvStateHtml() {
  const st = srvState(), wait = st === "down" && Date.now() < srvWaitTill;
  return `<b${st === "on" || wait ? "" : ' class="warn-text"'}>${esc(t(wait ? "eng.starting" : "srv.st_" + st))}</b>`;
}
/** Шапка сервера SOCKS5 (Р26, Р29): где работает — свой контейнер в обоих режимах (С23; в режиме хоста — без сети Docker, с
    «кабелем» к хосту, но тоже контейнер), состояние — работает (вход запущен и слушает порт) / выключен / не работает; у
    включённого — «Неверный пароль за сутки: N · с M адресов» (С28: счётчик вместо сообщений в Telegram) */
function socksKv() {
  const V = srvView(), on = srvOn();
  // «214 · с 37 адресов» (Р29): в fa точка «·» рядом с цифрой читается как цифра ноль (۰) — разделитель у каждого языка свой
  const fails = V.fails_day ? t("srv.socks_fails_n", { n: V.fails_day, from: t("srv.socks_from_addrs", { n: V.fail_addrs_day || 0 }) })
    : fmtNum(0);
  return `<div><span>${esc(t("srv.kind"))}</span><b>${esc(V.kind ? t("srv.kind_container") : "—")}</b></div>
          <div><span>${esc(t("srv.state"))}</span>${srvStateHtml()}</div>
          ${on && V.available !== false ? `<div><span>${esc(t("srv.socks_fails"))}</span><b>${esc(fails)}</b></div>` : ""}`;
}
/** Строка под «Состоянием» SOCKS5 (решения Ч, Ч3б.04; слова — ответ владельца Г): порт закрывает и то, чего панель не видит, —
    файрвол хостинга, своя таблица nftables сервера, — а «Состояние» — «работает». Только у работающего, открытого «Из интернета»: «не
    работает» файрволом не лечится */
function socksPortHint() {
  const V = srvView();
  if (srvProto !== "socks" || !srvOn() || !V.running || !V.listening || V.port == null || (V.accept || {}).internet === false) return "";
  const udp = V.udp_last > V.port ? `${V.port}–${V.udp_last}` : V.port;        // и запасные порты UDP (Ш2.01)
  return `<p class="small muted" style="margin-top:-6px">${th("srv.socks_port_hint", { port: V.port, udp: `<bdi dir="ltr">${udp}</bdi>` })}</p>`;
}
const KERNEL_CMD = "sudo awg-router install-kernel";
/** Чем работают выходы (HTML): выходы WireGuard — на WireGuard ядра, от движка AmneziaWG не зависят (Р25); где ядро его не умеет — на нём
 *  же. Слова — без bdi: в fa строка «WireGuard …», начатая латиницей, встала бы в нём слева направо */
const exitEngine = (e) => e === "wg" ? esc(t("eng.wg_kernel")) : e === "kernel" ? esc(t("eng.kernel")) : "<bdi>amneziawg-go</bdi>";
/** движок AmneziaWG: чем работают сервер и выходы, выбор движка, установка модуля ядра */
function engineSection() {
  const E = S.awg_engine;
  if (!E) return "";
  const m = E.module || {};
  // после смены движка или перезапуска сервер ещё поднимается — «запускается», а не «не запущен»
  // выключенный сервер ничем не работает: «выключен» (или «остановлен командой Docker»), а не движок, на котором он пошёл бы (Р44)
  const now = (S.servers || {}).awg;
  const srv = S.target && S.target.off ? t("srv.st_" + (now && now !== "on" ? now : "off")) : E.server === "kernel" ? t("eng.kernel") : E.server === "go" ? "amneziawg-go"
    : t(S.phase === "engine" || S.phase === "server_restart" ? "eng.starting" : "eng.unknown");
  // версия — слева направо и без переноса: в fa «3.1.20260812» иначе рвалась на «.3» и «1.20260812»
  const ver = `<bdi dir="ltr" class="nowrap">${esc(m.version || "?")}</bdi>`;
  const mod = !m.loaded ? esc(t("eng.mod_none")) : m.ok ? th("eng.mod_ok", { version: ver })
    : th("eng.mod_old", { version: ver, min: esc(E.min) });
  return `
  <section class="section" id="engine">
    <div class="section-head"><div><h2>${esc(t("eng.title"))}</h2></div></div>
    <div class="panel panel-pad">
      ${E.old ? `<div class="banner bad">${esc(t("eng.old_warn", { version: E.old, min: E.min }))}</div>` : ""}
      ${E.fallback ? `<div class="banner bad">${esc(E.fallback.conf
        ? t("eng.fallback_conf", { iface: E.fallback.iface || "", error: tm(E.fallback.error) })
        : t("eng.fallback", { error: tm(E.fallback.error) }))}</div>` : ""}
      <div class="kv" style="margin-bottom:14px">
        <div><span>${esc(t("eng.server"))}</span><b><bdi>${esc(srv)}</bdi></b></div>
        <div><span>${esc(t("eng.module"))}</span><b>${mod}</b></div>
        <div><span>${esc(t("eng.exits"))}</span><b>${exitEngine(E.exits_now)}</b></div>
        ${E.exits_wg ? `<div><span>${esc(t("eng.exits_wg"))}</span><b>${exitEngine(E.exits_wg)}</b></div>` : ""}
      </div>
      ${engineChooser(E, m)}
      ${E.forced ? `<p class="small muted">${esc(t("eng.forced", { value: E.forced }))}</p>` : ""}
      ${E.disabled ? `<div class="banner bad">${esc(t(E.disabled.error ? "eng.n_disabled_reboot" : "eng.n_disabled"))}</div>` : ""}
      ${engInstallBlock(E, m)}
    </div>
  </section>`;
}

/** «Движок» в «Подключении к серверу» («Системе»): на чём работает сервер (у модуля — с версией). Выходы AmneziaWG идут за
 *  сервером, поэтому отдельной строкой — только если движки разошлись (модуль не запустил туннель, EXIT_ENGINE). */
function engineKv(title = t("sy.engine")) {
  const E = S.awg_engine;
  if (!E) return "";
  const m = E.module || {};
  const name = (e) => e === "kernel" ? t("sy.kernel") : e === "go" ? "amneziawg-go" : t("eng.unknown");
  const srv = E.server === "kernel" && m.version ? `${esc(t("sy.kernel"))} <bdi dir="ltr" class="nowrap">${esc(m.version)}</bdi>`
    : `<bdi>${esc(name(E.server))}</bdi>`;
  let h = `<div><span>${esc(title)}</span><b>${srv}</b></div>`;
  if (E.server && E.exits_now !== E.server) h += `<div><span>${esc(t("eng.exits"))}</span><b><bdi>${esc(name(E.exits_now))}</bdi></b></div>`;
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
    else toast(t(r.reboot ? "eng.go_reboot" : r.action === "saved" ? "toast.settings_saved" : "srv.restarting"));
  } catch (e) { toast(e.message, true); }
  engChoosing = false;
  await refresh(true);
  drawEngine();
}

/** Блок «Движок AmneziaWG» заново, если он изменился. Вкладку «Сервер» опрос не перерисовывает (поля формы), а после
 *  смены движка сервер перезапускается и определяется заново: без этого блок до перезагрузки страницы показывал
 *  прежний движок и не подсвечивал выбранный (владелец, 2026-11-20). Пока ставится модуль — он же (engWatch). */
function drawEngine() {
  const el = $("#engine");
  if (!el || engChoosing) return;
  const tpl = document.createElement("template");
  tpl.innerHTML = engineSection().trim();
  const fresh = tpl.content.firstElementChild;
  if (!fresh || fresh.outerHTML === el.outerHTML) return;
  el.replaceWith(fresh);
  bindEngine(fresh);
  const log = $("#eng-log");
  if (log) log.scrollTop = log.scrollHeight;
}
function bindEngine(root) {
  $$("[data-eng-choose]", root).forEach((b) => b.onclick = () => engChoose(b.dataset.engChoose, b));
  $$("[data-eng]", root).forEach((b) => b.onclick = () => engAction(b.dataset.eng, b));
  const ec = $("#eng-copy", root);
  if (ec) ec.onclick = () => copyText(KERNEL_CMD);
  const wc = $("#eng-why-copy", root);
  if (wc) wc.onclick = engWhyCopy;
}
const ENG_WHY = { reboot: "eng.inst_reboot", old: "eng.inst_old" };
function engWhyCopy() {
  const job = engJob || (S.awg_engine || {}).install || {};
  if (job.cmd) copyText(job.cmd);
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
  else if (job.state === "failed" && ENG_WHY[job.why] && job.cmd)
    // заголовков ядра нет: новое ядро ждёт перезагрузки или ядро устарело — что сделать, и команда (доп. задача 2026-12-21)
    h += `<p class="small bad">${esc(t(ENG_WHY[job.why]))}</p><pre class="code" dir="ltr">${esc(job.cmd)}</pre>
      <div><button class="btn sm" id="eng-why-copy">${esc(t("web.copy"))}</button></div>`;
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
  if (["hide", "restart", "install"].includes(act) && srvKeepTyped()) return;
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

/** Пока модуль ставится — журнал раз в 2 с; по окончании — предложить перезапуск сервера. Меняется только блок «Движок» и
    полоса сверху: вкладка целиком здесь рисовалась раз в 2 с и стирала набранное в её полях (Ч2б2.02) */
function engWatch() {
  clearTimeout(engTimer);
  const tick = async () => {
    try { engJob = await api("GET", "engine/install"); } catch { engTimer = setTimeout(tick, 4000); return; }
    const log = $("#eng-log");
    if (log) { log.textContent = (engJob.log || []).join("\n"); log.scrollTop = log.scrollHeight; }
    else drawEngine();
    if (engJob.state === "running") { engTimer = setTimeout(tick, 2000); return; }
    await refresh(true);
    drawEngine();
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
/** общее ограничение скорости клиентов протокола (Р4: своё у каждого). Сохраняется общей полосой (Ч2б2.01): со своей кнопкой
    «Сохранить» набранное пропадало без слова — полоса сверху писала «Настройки сохранены», а ограничения не было */
function shapingSection() {
  const sh = srvView().shaping || {}, f = srvField("shaping");
  return `
  <section class="section">
    <div class="section-head"><div><h2>${esc(t("sh.title_of", { proto: protoName() }))}</h2></div></div>
    <div class="panel panel-pad">
      ${shapingNotice()}
      <div class="row2">
        <label class="field"><span>${esc(t("sh.down"))}</span><input type="text" id="sh-down" data-field="${f}" inputmode="decimal" autocomplete="off" placeholder="${esc(t("cl.no_limit"))}" value="${sh.down || ""}"></label>
        <label class="field"><span>${esc(t("sh.up"))}</span><input type="text" id="sh-up" data-field="${f}" inputmode="decimal" autocomplete="off" placeholder="${esc(t("cl.no_limit"))}" value="${sh.up || ""}"></label>
      </div>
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
/* подсказка под «Входящим адресом сервера» выбранного протокола (выбор — inOptions в addrs.js): слушает ли его порт IPv6 */
function clientHostHint(val) {
  const A = SRV.addrs || {}, v6 = A.v6 || [], V = srvView();
  const host = val || SRV.public_host || "";
  const listen = srvProto === "awg" ? A.v6_listen : V.v6_listen;
  const out = [];
  if (val && val.includes(":") && !v6.includes(val)) out.push(`<span class="warn-text">${esc(t("srv.client_host_gone"))}</span>`);
  if (host.includes(":") && !listen && V.port != null) out.push(`<span class="warn-text">${esc(t("srv.v6_not_listening", { port: V.port }))}</span>`);
  if (!v6.length) out.push(esc(t("srv.no_v6")));
  return out.join(" ");
}
/** Оранжевая строка у поля, когда его изменение требует новых конфигов (владелец 2026-11-27) и по самому полю этого не видно
    (2026-12-24: маскировка, MTU, PersistentKeepalive, DNS — да; порт, подсеть, адрес — нет); видна, пока изменение не сохранено.
    Ставится сразу за полем или галочкой, до подсказки (1.27.0, Р21) */
function needConfigs(id, key = "srv.need_configs") {
  return `<span class="field-warn" id="${id}" hidden>${esc(t(key))}</span>`;
}
let srvAddrAsk = null;   // что сервер сказал о переносе адресов (confirm: false): строки в полосе, «Сохранить» ещё раз — да
let srvEdits = 0;        // правки полей «Сервера»: ответ сервера на вопрос, пока поля правили, не принимается (А7)
// поля выбранного протокола и общего блока DNS, набранное в которых несохранённое (галочки — SRV_BOXES)
const SRV_INPUTS = ["#s-in", "#s-extra", "#s-out-main", "#s-out", "#s-dns", "#s-pdns-enc", "#s-mtu", "#s-ka", "#s-port", "#s-addr",
  "#sh-down", "#sh-up"];
const SRV_BOXES = ["#s-pdns", "#s-dock", "#s-c2c", "#s-on", "#s-acc-net", "#s-acc-local"];
/** галочка протокола в форме: включена ли (нет её — как сохранено) */
function srvBox(sel, saved) { const el = $(sel); return el ? el.checked : saved; }
/** что меняется в несохранённом: серверные параметры маскировки (только AmneziaWG), порт, подсеть */
function srvChanges() {
  const V = srvView();
  const d = srvDraft || SRV.params;
  const changed = srvProto === "awg" ? Object.keys(SRV.params).filter((k) => (d[k] || "") !== (SRV.params[k] || "")) : [];
  const pe = $("#s-port"), addr = $("#s-addr");
  const pt = pe && !pe.disabled ? pe.value.trim() : "";
  const port = pe && !pe.disabled ? +pt : V.port;      // пустое поле — 0: неверный порт, а не «прежний» (Ч6.33)
  return { changed, port, serverSide: changed.some((k) => SRV.param_meta[k].side === "server"),
    portMoved: port !== V.port && port > 0, subnet: !V.subnet_locked && !!addr && !addr.disabled && addr.value.trim() !== V.address };
}
/** строки в полосе «Сохранить»: что будет при сохранении (раньше — окна браузера перед сохранением) */
function srvBarWarn() {
  const c = srvChanges(), out = [], awg = srvProto === "awg";
  // выключенный не перезапускается (правка — на диск, применит включение: часть 1г); остановленному командой Docker — отказ у поля
  if ((c.serverSide || c.portMoved || c.subnet) && srvBox("#s-on", srvOn())) {
    if (srvProto === "socks") { if (c.subnet) out.push(t("srv.socks_subnet_restart")); }
    else if (!awg) out.push(t("srv.confirm_restart_of", { proto: protoName() }));
    else if (!SRV.hand) out.push(t(SRV.kind === "container" && c.serverSide ? "srv.confirm_restart_amnezia" : "srv.confirm_restart"));
  }
  // клиенты из приложения AmneziaVPN: их ключ только на устройстве, новый конфиг с новым портом панель не выдаст
  const appMade = awg && c.portMoved ? S.clients.filter((x) => !x.has_config && (x.proto || "awg") === "awg").length : 0;
  if (appMade) out.push(t("srv.confirm_port_app", { n: appMade }));
  return out.concat(srvAddrAsk || []);
}
/** оранжевые строки у полей: DNS в конфигах, «DNS на сервере» (при выключении), MTU, PersistentKeepalive (Л7.01: оба пишутся в конфиг
    каждого клиента), серверные параметры; выключатель — выключены все
    (Р3; строки «выключен» у одного нет — владелец 2026-12-09) */
function srvFieldWarns() {
  const c = srvChanges(), V = srvView(), show = (id, on) => { const el = $("#" + id); if (el) el.hidden = !on; };
  const orig = (sel) => { const el = $(sel); return el && el.dataset.orig !== undefined ? el.dataset.orig : null; };
  const list = (v) => (v || "").split(/[\s,]+/).filter(Boolean);
  const pdns = $("#s-pdns").checked, d0 = list(orig("#s-dns")), d1 = list($("#s-dns").value);
  // новые конфиги нужны, только когда «DNS на сервере» выключен или выключается: включённый перехватывает обычный DNS
  // и прежних конфигов (П5), поэтому ни его включение, ни смена серверов DNS при нём их не требуют (Л10.03). Но с ним в
  // конфиге только адрес сервера (этап 2.4, часть 2г): в прежнем конфиге второй адрес — известный Chrome сервер, и Chrome
  // идёт к нему своим DoH мимо DNS на сервере, — при включении своя строка: для Chrome нужны новые
  // записи с именем (#96) — только для «DNS на сервере»: в конфиги идут цифры, а «Шифрование запросов DNS» — о них же
  const ips = d1.filter((x) => !x.includes("://")), named = d1.length - ips.length;
  const dnsMoved = !pdns && d0.filter((x) => !x.includes("://")).join() !== ips.join();
  const only = $("#w-dns-ips");
  if (only) only.textContent = t("srv.dns_ips_only", { ips: ips.join(sep("list")) });
  show("w-dns-ips", !pdns && !!named && !!ips.length);
  show("f-pdns-enc", !named || !!ips.length);
  show("h-pdns-enc", !!named);
  show("w-dns", orig("#s-dns") !== null && dnsMoved);
  show("w-pdns", !!SRV.panel_dns && !pdns);
  show("w-pdns-on", !SRV.panel_dns && pdns);
  show("w-mtu", orig("#s-mtu") !== null && $("#s-mtu").value.trim() !== orig("#s-mtu").trim());
  show("w-ka", orig("#s-ka") !== null && $("#s-ka").value.trim() !== orig("#s-ka").trim());
  show("w-params", c.serverSide);
  show("w-alloff", srvAllOff(srvBox("#s-on", srvOn())));
  const net = $("#s-acc-net"), loc = $("#s-acc-local");
  if (net && loc) {
    const none = !net.checked && !loc.checked;
    show("w-acc-none", none);
    show("w-acc-local", !net.checked && loc.checked);
    show("w-acc-vpn", net.checked && !loc.checked);
    show("s-accept", srvBox("#s-on", srvOn()) || none);      // ни одной — видно и у снятого выключателя: сохранить нельзя
  }
}
function srvDirty() {
  if (!SRV || !srvDraft) return false;
  return Object.keys(SRV.params).some((k) => (srvDraft[k] || "") !== (SRV.params[k] || "")) || srvFieldsDirty();
}
/** набранное в полях адреса, порта, MTU, DNS, скорости и галочки (не параметры маскировки): перерисовка вкладки его стирает */
function srvFieldsDirty() {
  if (!SRV || !SRV.exists) return false;
  const V = srvView(), acc = V.accept || {};
  const saved = { "#s-pdns": SRV.panel_dns, "#s-dock": V.docker_visible, "#s-c2c": V.client_to_client, "#s-on": srvOn(),
    "#s-acc-net": acc.internet !== false, "#s-acc-local": acc.local !== false };
  return SRV_BOXES.some((sel) => $(sel) && $(sel).checked !== !!saved[sel]) ||
    SRV_INPUTS.some((sel) => {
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
/** Другой протокол (Р1): несохранённое — полоса «Сохраните или отмените изменения», как при уходе с вкладки (решение
    2026-11-27), и вкладка остаётся на прежнем */
function srvPick(p) {
  if (p === srvProto) return;
  if (srvDirty()) { barLeave($("#s-bar")); return; }
  srvProto = p;
  srvAddrAsk = null;
  render();
}
async function loadServer() {
  let v;
  try { v = await api("GET", "server"); } catch (e) { v = { exists: false, error: e.message }; }
  srvSet(v);
}
function srvSet(v) {
  SRV = v;
  srvDraft = null;
  srvStale = false;
  srvSeen = JSON.stringify((S && S.servers) || {});
  if (tab === "server") render();
  srvTick();
}

/* ------------------------------------- вкладка после «Сохранить» и при опросе (Ч2б2.13, Ч2б2.16, Ч2б2.04) */
const SRV_WAIT = 20;        // с: столько после «Сохранить» сервер «запускается»; дольше — «не работает»
let srvSaving = false;      // «Сохранить» отправлено, новой формы ещё нет: поля закрыты — набранное в них пропало бы
let srvNext = "";           // вкладка, на которую нажали, пока сохраняется: перейти, когда сохранится (Ш3.06)
let srvWaitTill = 0;        // до этого времени «не работает» — ещё «запускается», и вкладка переспрашивает раз в секунду
let srvTimer = null;
let srvStale = false;       // пока набирали, на сервере поменялись и поля: «Отменить» перечитает вкладку
let srvDrawn = "";          // поля, с которыми вкладка нарисована (srvForm)
let srvSeen = "", srvAsked = 0;      // состояние серверов (S.servers), при котором вкладка перечитана, и когда

/** уход с «Сервера», пока идёт сохранение: не «Сохраните или отмените» — обе кнопки закрыты, — а перейти, когда сохранится */
function srvHold(name) {
  if (tab !== "server" || !srvSaving) return false;
  srvNext = name === "server" ? "" : name;
  return true;
}
/** поля закрыты, пока «Сохранить» не кончится новой формой: набранное после нажатия стиралось без слова (Ч2б2.04) */
function srvLock(on) {
  srvSaving = on;
  if (!on) srvNext = "";                        // не сохранилось или спрашивает — остаётся здесь
  const el = $("#s-form");
  if (el) el.inert = on;
}
/** GET server после «Сохранить»: процесс сервера сменился этим же сохранением — «не найден» и обрыв связи значат «спросить ещё
    раз», а не пустая вкладка (Ч2б2.16) */
async function srvFetch() {
  for (let i = 0; ; i++) {
    try { return await api("GET", "server"); } catch (e) {
      if (i >= SRV_WAIT || !(e.key === "srv.no_server" || e.offline)) return { exists: false, error: e.message };
    }
    await new Promise((ok) => setTimeout(ok, 1000));
  }
}
/** сохранено: вкладка перечитывает сервер и следит, пока он не поднимется */
async function srvReload() {
  srvDraft = null;                              // сохранено — уйти с вкладки можно
  const bar = $("#s-bar");
  if (bar) bar.hidden = true;
  if (srvNext) { const to = srvNext; srvLock(false); goTab(to); refresh(true); return; }
  const v = await srvFetch();
  await refresh(true);
  srvSaving = false;
  if (srvNext) { const to = srvNext; srvNext = ""; goTab(to); return; }
  srvWaitTill = Date.now() + SRV_WAIT * 1000;
  srvSet(v);
}
/** всё включённое работает — переспрашивать нечего (в демо — тоже: ни серверов, ни программы DNS там нет) */
function srvSettled() {
  if (SRV.kind === "demo") return true;
  const st = srvProtos().filter((p) => srvView(p).available !== false).map((p) => srvState(p));
  const dns = SRV.panel_dns_state;
  return !st.includes("down") && (!SRV.panel_dns || !st.includes("on") || !!dns && dns.state !== "error" && !dnsUntimed(dns));
}
/** раз в секунду после «Сохранить», пока сервер не поднимется, не дольше SRV_WAIT: раньше вкладка спрашивала один раз, через доли
    секунды, и «не работает» оставалось на экране у работающего сервера (Ч2б2.13) */
function srvTick() {
  clearTimeout(srvTimer);
  if (!srvWaitTill || tab !== "server" || srvSaving || !SRV || !SRV.exists) return;
  if (srvSettled() || Date.now() >= srvWaitTill) { srvWaitTill = 0; srvDraw(); return; }
  srvTimer = setTimeout(async () => { await srvAsk(); srvTick(); }, 1000);
}
/** перечитать сервер, не трогая набранного */
async function srvAsk() {
  const was = SRV;
  srvAsked = Date.now();
  srvSeen = JSON.stringify(S.servers || {});
  let v;
  try { v = await api("GET", "server"); } catch { return; }      // не ответила — спросит следующий раз
  if (SRV === was && !srvSaving && tab === "server") srvTake(v);
}
/** Опрос: у серверов протоколов что-то изменилось (контейнер остановили командой Docker, сервер упал или поднялся, поменяли с
    другого устройства) — вкладка перечитывает себя; расходится с шапкой панели — тоже, но не чаще раза в 15 с */
function srvFollow() {
  if (!SRV || !SRV.exists || srvSaving || srvWaitTill) return;
  const now = new Map(Object.entries(S.servers || {}));
  const off = srvProtos().some((p) => now.has(p) && srvView(p).available !== false && now.get(p) !== srvState(p));
  // время ответа серверов DNS: программа меряет его, только пока вкладку открыто смотрят (Engine.dns_view), — переспрашивать
  const timed = SRV.panel_dns && ((SRV.panel_dns_state || {}).servers || []).length;
  if (JSON.stringify(S.servers || {}) !== srvSeen || off && Date.now() - srvAsked > 15000 || timed && Date.now() - srvAsked > 9000) srvAsk();
}
// что на вкладке — состояние, а не поле: меняется само, пока в полях набирают
const SRV_LIVE = ["running", "failed", "hand", "gone", "down", "live_on", "pending", "all_off", "kind", "iface", "conf", "version", "dns_configs",
  "panel_dns_state", "panel_dns_addr", "panel_dns_addrs", "addrs", "v6_listen", "listening", "online", "users", "fails_day",
  "fail_addrs_day", "local_hosts"];
/** поля ответа без состояния — одной строкой: с какими нарисована вкладка и какие они теперь */
function srvForm(v) {
  const cut = (o) => Object.fromEntries(Object.entries(o || {}).filter(([k]) => !SRV_LIVE.includes(k)));
  const rest = Object.fromEntries((v.protos || []).filter((p) => p !== "awg").map((p) => [p, cut(new Map(Object.entries(v)).get(p))]));
  return JSON.stringify({ ...cut(v), ...rest });
}
/** новый ответ GET server: поменялись и поля (сервер создан, настройки с другого устройства) и в форме ничего не набирают —
    вкладка заново; иначе — только состояние */
function srvTake(v) {
  if (!v || !v.exists) return;
  const a = document.activeElement, main = $("#main");
  const busy = srvDirty() || typedFields().length || !!a && !!main && main.contains(a) && ["INPUT", "SELECT", "TEXTAREA"].includes(a.tagName);
  if (srvForm(v) !== srvDrawn) {
    if (!busy) { SRV = v; srvDraft = null; srvStale = false; render(); return; }
    srvStale = true;
  }
  for (const p of srvProtos()) {
    const from = new Map(Object.entries(p === "awg" ? v : new Map(Object.entries(v)).get(p) || {}));
    Object.assign(srvView(p), Object.fromEntries(SRV_LIVE.filter((k) => from.has(k)).map((k) => [k, from.get(k)])),
      { live_on: from.get(p === "awg" ? "awg_on" : "on") !== false });
  }
  srvDraw();
}
/** состояние на вкладке — по SRV, поля не трогаются */
function srvDraw() {
  if (tab !== "server" || !SRV || !SRV.exists) return;
  const put = (sel, html) => {
    const el = $(sel);
    if (!el) return;
    const tpl = document.createElement("template");
    tpl.innerHTML = html;
    if (tpl.innerHTML !== el.innerHTML) el.innerHTML = html;
  };
  put("#s-kv", srvKv());
  put("#s-port-hint", socksPortHint());
  put("#s-notes", srvNotes());
  put("#s-dns-state", panelDnsStatus());
  put("#s-dns-list", dnsServersHtml());
  const rs = $("#s-restart"), host = $("#s-in");
  if (rs) rs.hidden = !SRV.running;
  if (host) put("#s-in-hint", clientHostHint(host.value));
}
// полоса и оранжевые строки — по набранному в полях
let srvShowBar = () => {};
kept.server = () => {
  ["#s-in", "#s-out-main"].forEach((sel) => { const el = $(sel); if (el && el.onchange) el.onchange(); });
  srvShowBar();
};
bind.server = () => {
  const retry = $("#s-retry");
  if (retry) retry.onclick = () => { SRV = null; render(); };
  const create = $("#i-create");
  if (create) {
    create.onclick = async () => {
      create.disabled = true;
      try {
        await api("POST", "server/init", { port: +$("#i-port").value, subnet: $("#i-subnet").value.trim() });
        toast(t("toast.server_created")); await srvReload();
      } catch (e) { toast(e.message, true); markField(e, $("#main")); create.disabled = false; }
    };
  }
  if (!SRV || !SRV.exists) return;
  if ($("#engine")) bindEngine($("#engine"));
  $$("[data-proto]").forEach((b) => b.onclick = () => srvPick(b.dataset.proto));
  // кнопки ниже перерисовывают вкладку: несохранённые правки выше пропали бы без слова
  const saveFirst = () => {
    if (!srvDirty()) return false;
    toast(t("srv.save_first"), true);
    flashBar($("#s-bar"));
    return true;
  };
  const showBar = () => {
    if (!SRV || !SRV.exists) return;              // поле убирают со страницы вместе с вкладкой — браузер шлёт его «change»
    srvAddrAsk = null;                            // поля изменились — сервер спросит о переносах заново
    srvEdits++;
    $("#s-bar").hidden = !srvDirty();
    const txt = $("#s-bar-text");
    txt.textContent = t("rt.unsaved"); txt.classList.remove("ask-warn");
    $("#s-bar-warn").innerHTML = srvBarWarn().map((x) => `<div>${esc(x)}</div>`).join("");
    srvFieldWarns();
  };
  srvShowBar = showBar;
  SRV_INPUTS.forEach((sel) => {
    const el = $(sel); if (!el) return;
    el.dataset.orig = el.value; el.oninput = showBar; el.onchange = showBar;
  });
  SRV_BOXES.forEach((sel) => { if ($(sel)) $(sel).onchange = showBar; });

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
  const rs = $("#s-restart");                     // только у работающего AmneziaWG (у WireGuard — его порт и подсеть)
  if (rs) rs.onclick = async () => {
    if (saveFirst() || !await ask(t("srv.restart_confirm"), { from: rs })) return;
    rs.disabled = true;
    try { await api("POST", "server/restart", {}); toast(t("srv.restarting")); }
    catch (e) { toast(e.message, true); }
    finally { rs.disabled = false; refresh(); }
  };
  const gen = $("#s-gen");
  if (gen) gen.onclick = async () => {
    if (srvKeepTyped(false)) return;              // параметры маскировки в черновике сохранятся, поля — нет
    if (!await ask(t("srv.generate_confirm"), { from: gen })) return;
    let r;
    try { r = await api("POST", "server/generate", {}); }
    catch (e) { if (!(e instanceof AuthError)) toast(e.message, true); return; }
    srvDraft = { ...srvDraft, ...r.params };
    render();
    toast(t("toast.generated"));
  };
  $("#s-reset").onclick = () => { srvDraft = null; if (srvStale) SRV = null; render(); };
  $("#s-save").onclick = async () => {
    const P = srvProto, V = srvView(), awg = P === "awg", c = srvChanges();
    const changed = {};
    for (const k of c.changed) changed[k] = srvDraft[k] || "";
    // неверный порт — ошибка у поля сразу; пустые порт и подсеть — тоже (Ч6.33: «Настройки сохранены», а порт прежний)
    const addr = $("#s-addr").value.trim(), port = c.port;
    const portErr = port === V.port ? null : !Number.isInteger(port) || port < 1 || port > 65535 ? t("srv.bad_port")
      : port === 53 ? t("srv.port_dns", { port }) : null;      // 53 — DNS на сервере
    if (portErr) { toast(portErr, true); markField({ field: srvField("port") }, $("#main")); return; }
    if (!addr && !$("#s-addr").disabled) { toast(t("srv.bad_subnet"), true); markField({ field: srvField("address") }, $("#main")); return; }
    if (!socksAcceptOk()) { toast(t("srv.socks_accept_none"), true); markField({ field: "socks.accept" }, $("#main")); return; }
    // перезапуск сервера и клиенты из приложения AmneziaVPN — уже в полосе (srvBarWarn): «Сохранить» и есть «да».
    // Адреса (1.25.0): сначала сервер говорит, что переедет и где стоят убранные адреса (confirm: false) — это
    // встаёт в полосу, и второе «Сохранить» сохраняет
    // только изменённое здесь (Л4.06): сохранение из давно открытой вкладки слало все поля и молча возвращало то, что
    // поменяли на другом устройстве (DNS на сервере, адреса, порт). Связанные поля — вместе. Поля протокола (С10) — у
    // AmneziaWG вверху тела, как были, у других — в своём блоке ({"wg": {…}}): одна проверка на все (_section_patch).
    // DNS — общий (Р30): вверху тела при любом протоколе
    const dns = {};
    const typed = (sel) => { const el = $(sel); return !!el && el.dataset.orig !== undefined && el.value !== el.dataset.orig; };
    const flip = (sel, was) => { const el = $(sel); return !!el && el.checked !== !!was; };
    const f = {};
    if (typed("#s-in") || typed("#s-extra")) Object.assign(f, { client_host: $("#s-in").value, extra_hosts: $("#s-extra").value });
    if (typed("#s-out-main") || typed("#s-out")) Object.assign(f, { out_main: $("#s-out-main").value, out_hosts: $("#s-out").value });
    // каждое поле DNS — само по себе (Ч2б2.03: все три вместе возвращали серверы DNS, которые поменяли с другого устройства);
    // вопросу «не отвечает по DoH» недостающее сервер берёт из сохранённого (_dns_enc_ask)
    if (typed("#s-dns")) dns.client_dns = $("#s-dns").value;
    if (flip("#s-pdns", SRV.panel_dns)) dns.panel_dns = $("#s-pdns").checked;
    if (typed("#s-pdns-enc")) dns.panel_dns_enc = $("#s-pdns-enc").value;
    if (flip("#s-dock", V.docker_visible)) f.docker_visible = $("#s-dock").checked;
    if (flip("#s-c2c", V.client_to_client)) f.client_to_client = $("#s-c2c").checked;
    // «Принимать подключения» (Р27) — обе галочки вместе: одна в запросе значила бы «другая — да» (users.check_socks_accept)
    const acc = V.accept || {};
    if (flip("#s-acc-net", acc.internet !== false) || flip("#s-acc-local", acc.local !== false))
      f.accept = { internet: $("#s-acc-net").checked, local: $("#s-acc-local").checked };
    if (flip("#s-on", srvOn())) f[awg ? "awg_on" : "on"] = $("#s-on").checked;      // выключатель (Р3)
    if (typed("#s-mtu")) f.client_mtu = +$("#s-mtu").value;
    if (typed("#s-ka")) f.client_keepalive = $("#s-ka").value.trim();
    // «Загрузка» и «Отдача» — вместе: без одной из них сервер её снял бы (checks.shaping_limits)
    if (typed("#sh-down") || typed("#sh-up"))
      f.shaping = { down: $("#sh-down").value.trim() || null, up: $("#sh-up").value.trim() || null };
    if (Object.keys(changed).length) f.params = changed;
    if (port !== V.port) f.port = port;
    if (!V.subnet_locked && typed("#s-addr")) f.address = addr;
    const body = awg ? { confirm: !!srvAddrAsk, ...dns, ...f }
      : { confirm: !!srvAddrAsk, ...dns, ...(Object.keys(f).length || !Object.keys(dns).length ? { [P]: f } : {}) };
    srvLock(true);
    const edits = srvEdits;
    try {
      const r = await api("PUT", "server", body);
      if (r.confirm) {
        // поля правили, пока ждали ответа: он о прежних полях — не принимать (иначе второе «Сохранить» сохранило бы
        // новые адреса без вопроса о них); сохранено ничего не было, «Сохранить» спросит заново
        srvLock(false);
        if (edits !== srvEdits) return;
        srvAddrAsk = addrConfirmText(r.confirm).split("\n\n");
        $("#s-bar-warn").innerHTML = srvBarWarn().map((x) => `<div>${esc(x)}</div>`).join("");
        flashBar($("#s-bar"));
        return;
      }
      toast(t(r.restarted ? "toast.server_restarted" : "toast.settings_saved"));
      await srvReload();
    } catch (e) {
      srvLock(false);
      const said = e.field === "client_dns" && $("#w-dns-err");     // запись, которую надо поправить, — строкой у поля, пока её правят
      if (said) {
        said.textContent = e.message; said.hidden = false;
        ["#s-dns", "#s-pdns"].forEach((sel) => $(sel).addEventListener("input", () => { said.hidden = true; }, { once: true }));
      } else toast(e.message, true);
      markField(e, $("#main"));
    }
  };
};

/** у включённого «DNS на сервере» есть серверы, о которых ещё нечего сказать: ни времени, ни «не отвечает» */
function dnsUntimed(d) { return (d.servers || []).some((x) => !x.ms && !x.down); }
/** «Серверы DNS» построчно: отвечает ли каждый и за сколько (#96) — путём, которым идёт больше всего имён */
function dnsServersHtml() {
  const d = SRV.panel_dns_state;
  if (!SRV.panel_dns || !d || d.state === "error") return "";
  return (d.servers || []).map((x) => {
    const said = x.refuses ? t("srv.dns_refuses") : x.down ? t("srv.dns_silent") : x.ms ? t("srv.dns_ms", { ms: x.ms }) : "";
    return `<div class="dns-st"><span class="dot ${x.down ? "bad" : x.ms ? "ok" : ""}"></span><bdi dir="ltr">${esc(x.server)}</bdi>${said ? `<span class="muted small">— ${esc(said)}</span>` : ""}</div>`;
  }).join("");
}
// состояние DNS на сервере под его галочкой (вкладка «Сервер», общий блок: одна программа на все протоколы)
function panelDnsStatus() {
  const d = SRV.panel_dns_state;
  if (!SRV.panel_dns || !d) return "";
  if (d.state === "error") return `<div class="small warn-text">${esc(tm(d.error))}</div>`;
  const n = d.queries != null ? t("srv.panel_dns_stats", { q: d.queries, c: d.cached || 0 }) : "";
  const mode = (d.modes || [d.encrypt || "plain"]).map((m) => t("srv.pdns_mode_" + m)).join(sep("list"));
  // где её спрашивают клиенты: адрес сервера каждого протокола (в режиме контейнера программа слушает адрес маршрутизатора,
  // клиенты пишут адрес своего сервера в VPN — страж входа ведёт их к ней)
  const at = [...new Set(d.addrs ? Object.values(d.addrs) : [d.listen])].filter(Boolean).join(", ") || d.listen;
  return `<div class="small muted">${esc(t("srv.panel_dns_on", { addr: at }))} · ${esc(mode)}${n ? " · " + esc(n) : ""}</div>`
    // ошибка сертификата при DoH/DoT — адрес шифрования не умеет: сказать словами, что выбрать (Л2.05)
    + (d.upstream_error ? `<div class="small warn-text">${esc(/certificate/i.test(d.upstream_error) && !/^\w+:\/\//.test(d.upstream_error) && (d.encrypt === "doh" || d.encrypt === "dot")
      ? t("srv.pdns_cert", { mode: t("srv.pdns_mode_" + d.encrypt) }) : t("srv.panel_dns_upfail", { error: d.upstream_error }))}</div>` : "")
    // адрес одного из протоколов не открылся (занят): его клиентам не отвечает никто, остальным — да (Ч1а.03)
    + (d.closed ? `<div class="small warn-text">${esc(tm(d.closed))}</div>` : "")
    // имена остаются без ответа, хотя серверы DNS на связи (перегрузка, медленный сервер): раньше здесь было «Работает» (Ч1а.09)
    + (d.unanswered ? `<div class="small warn-text">${esc(t("srv.pdns_unanswered", { pct: d.unanswered }))}</div>` : "")
    // серверы DNS не отвечают на пути «Напрямую» (с адреса системы или «Напрямую — адрес»); не отвечает ни один — сказано строками серверов
    + (d.direct_down && !((d.servers || []).length && d.servers.every((x) => x.down)) ? `<div class="small warn-text">${esc(t("srv.pdns_direct_down"))}</div>` : "")
    // сервер DNS, который не ответил имени и своей проверке, спрашивается последним — отвечает следующий (этап 2.3, часть
    // 2д): без строки не видно, что выбранный первым сервер (фильтр рекламы, DNS страны) не работает
    + (d.dns_last || []).map(pdnsLastLine).join("");
}

// путь, которым сервер DNS не отвечает (строка pdnsLastLine): «напрямую», «напрямую с адреса …», «через выход …»
function pdnsVia(p) {
  if (p.via === "addr") return t("srv.pdns_via_addr", { ip: p.ip });
  if (p.via === "exit") return t("srv.pdns_via_exit", { name: p.name });
  return t("srv.pdns_via_direct");
}
// строка «сервер в конце очереди» (dns_last): общий сервер — сам, запись своего DNS — с правилами, где она вписана
function pdnsLastLine(x) {
  const path = (x.paths || []).map(pdnsVia).join(sep("list"));
  if (!x.own) return `<div class="small warn-text">${esc(t(x.refuses ? "srv.pdns_last_no" : "srv.pdns_last", { server: x.server, path }))}</div>`;
  const rules = (x.rules || []).map((r) => {
    const name = ruleOwnName(r) || r.lists.map(listName).join(sep("list"));
    return t("srv.pdns_rule", { name: r.client ? `${r.client}: ${name}` : name });
  });
  return `<div class="small warn-text">${esc(t("srv.pdns_last_own",
    { n: rules.length, rules: rules.join(sep("list")), server: x.server, path }))}</div>`;
}
