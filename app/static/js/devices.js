// Устройства клиента (#88; 1.27.0, этап 3.2): «Новый клиент», «+ Добавить устройство» (новое или «Из клиентов»), окно устройства.
// Список и окно самого клиента — clients.js; кто чей — people() в core.js.
"use strict";

const DEVICES_MAX = 32;
const protoSelect = (id, cur, attrs = "") => `<select id="${id}" ${attrs} aria-label="${esc(t("dv.proto"))}">${PROTO_ALL.map((p) => `<option value="${p}" ${p === cur ? "selected" : ""}>${esc(PROTO_TITLE[p])}</option>`).join("")}</select>`;
/** протокол нового устройства, пока его не выбрали: первый включённый; выключены все (новая установка) — AmneziaWG */
const firstProto = () => shownProtos()[0];
/** под выбором протокола p, который выключен: «Протокол выключен» и «Включить …» — вместе с этим делом (владелец 2026-12-13; отмечена
    сразу — 2026-12-23). skip — Set протоколов, с которых галочку сняли */
const turnBox = (p, skip) => (!protoOff(p) ? "" : `<div class="notice warn proto-off"><div>${esc(t("cl.proto_off"))}</div>
  <label class="check"><input type="checkbox" data-turn="${p}" data-field="turn_on" ${skip.has(p) ? "" : "checked"}><span>${esc(t("cl.turn_on", { proto: PROTO_TITLE[p] }))}</span></label></div>`);
const bindTurn = (root, skip) => $$("[data-turn]", root).forEach((x) => x.onchange = () => { skip[x.checked ? "delete" : "add"](x.dataset.turn); });
/** часть тела запроса: какие из протоколов ps включить вместе с ним */
function turnOn(ps, skip) {
  const on = PROTO_ALL.filter((p) => ps.includes(p) && protoOff(p) && !skip.has(p));
  return on.length ? { turn_on: on } : {};
}
/** включение ждёт сервер (секунды): кнопка btn говорит об этом. → вернуть её слова */
function starting(btn, body) {
  const was = btn.textContent;
  if (body.turn_on) btn.textContent = t("status.starting");
  return () => { btn.textContent = was; };
}
/** «Сервер сам подключается к этому клиенту» (сторона B обратного выхода, PR #71): галочка, под ней — что клиенту нужен белый адрес (видно
    всегда: поставив её клиенту за NAT, связь с ним теряли; Я8б.13), и «Адрес клиента»; id — начало имён полей,
    warn — «Клиенту понадобится новый конфиг» под полем и, когда галочку сняли, под ней (у клиента, который уже есть) */
const dialFields = (id, v, warn = false) => `<label class="check"><input type="checkbox" id="${id}-on" ${v.on ? "checked" : ""}><span>${esc(t("cl.dial"))}<br><span class="small muted">${esc(t("cl.dial_need_hint"))}</span></span></label>
  ${warn ? `<span class="field-warn" id="${id}-back" hidden>${esc(t("cl.need_config"))}</span>` : ""}
  <label class="field" id="${id}-box" ${v.on ? "" : "hidden"}><span>${esc(t("cl.dial_addr"))}</span>
    <input type="text" id="${id}" data-field="dial" dir="ltr" autocomplete="off" autocapitalize="off" spellcheck="false" value="${esc(v.to)}">
    ${warn ? `<span class="field-warn" id="${id}-warn" hidden>${esc(t("cl.need_config"))}</span>` : ""}<span class="hint">${esc(t("cl.dial_hint"))}</span></label>`;
/** v — {on, to}: что набрано; changed() — после каждой правки */
function bindDial(id, v, changed = () => {}) {
  $("#" + id + "-on").onchange = (e) => {
    v.on = e.target.checked;
    $("#" + id + "-box").hidden = !v.on;
    changed();
    if (!v.on) return;
    $("#" + id).focus();
    $("#" + id + "-box").scrollIntoView({ block: "nearest" });      // вместе с тем, что под полем
  };
  $("#" + id).oninput = (e) => { v.to = e.target.value; changed(); };
}
/** галочка есть, а адреса нет: сервер принял бы пустое за «не звонить» */
const dialEmpty = (v) => v.on && !v.to.trim();
const devActivity = (d) => ((!d.enabled && !d.wait) || protoOff(d.proto) ? "" : isOnline(d) ? t("cl.online") : fmtAge(d.live && d.live.handshake ? S.now - d.live.handshake : null));
/** «AmneziaWG · 10.8.1.2 · ключ vbyAS+7FHB…» (HTML); key = false — без ключа, title = false — без протокола. Протокол у клиента с одним
    устройством — когда они у клиентов разные. У пользователя SOCKS5 ключа нет — это его номер в панели */
function devLine(d, key = true, title = !key || clientProtos().length > 1) {
  const parts = [`<bdi>${esc(d.ip || "—")}</bdi>`], proto = d.proto || "awg";
  if (title) parts.unshift(esc(PROTO_TITLE[proto]));
  if (key && proto !== "socks") parts.push(`${esc(t("cl.key"))} <span class="mono">${esc(d.public_key.slice(0, 10))}…</span>`);
  return parts.join(" · ");
}
/** строка устройства в «Управлении»: открывает его окно (у единственного там только протокол) */
function deviceRowHtml(c, d, i) {
  const off = !d.enabled && !d.wait;
  const body = `<span class="dot ${isOnline(d) ? "ok" : ""}"></span>
      <span class="dev-main"><b><bdi>${esc(d.device || c.name || d.ip)}</bdi></b>${off ? `<span class="tag tag-off">${esc(t("cl.disabled_tag"))}</span>` : ""}${srvOffTag([d])}<span class="small muted">${devLine(d, false)}</span></span>
      <span class="dev-side small muted"><span>${esc(devActivity(d))}</span><span>${esc(fmtBytes(monthBytes(d)))}</span></span>`;
  const chev = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true" class="chev"><path d="M9 6l6 6-6 6"/></svg>`;
  return `<button type="button" class="dev-line ${off ? "off" : ""}" data-dv="${i}">${body}${chev}</button>`;
}
/** имя или адрес не вписаны: рамка у поля, фокус, сообщение */
function needText(el, key) {
  el.classList.add("invalid");
  el.addEventListener("input", () => el.classList.remove("invalid"), { once: true });
  el.focus();
  toast(t(key), true);
}

/* ================================================================ новый клиент */
/** Имя и его устройства. Одно устройство — это сам клиент: его название — имя клиента (поле закрыто, пока устройство одно). «+ Добавить
    устройство» — строка: название и протокол; входящий адрес и звонок сервера — пока устройство одно, у нескольких они в «Подключении»
    каждого. Под выключенным протоколом (один раз) — «Включить …» */
function addClient() {
  openModal(t("cl.add_title"), `
    <label class="field"><span>${esc(t("cl.name"))}</span>
      <input type="text" id="n-name" maxlength="60" data-field="name" autofocus>
    </label>
    <div class="field"><span>${esc(t("dv.title"))}</span><div id="n-devs" data-field="devices"></div>
      <button type="button" class="btn sm" id="n-dev-add">+ ${esc(t("dv.add"))}</button></div>
    <div id="n-host-box"></div><div id="n-dial-row"></div>`,
  `<button class="btn" data-close>${esc(t("btn.cancel"))}</button><button class="btn primary" id="n-save">${esc(t("cl.create"))}</button>`);
  const devs = [{ name: "", proto: firstProto(), own: false }];       // own — название вписали сами, имя клиента его не меняет
  const skip = new Set(), dial = { on: false, to: "" };
  const title = () => $("#n-name").value.trim();
  const draw = (focus = -1) => {
    const one = devs.length < 2;
    $("#n-devs").innerHTML = devs.map((x, i) => `<div class="dev-new">
        <input type="text" id="n-d${i}" maxlength="60" data-field="device_name_${i}" aria-label="${esc(t("dv.name"))}" value="${esc(x.name)}" ${one ? "disabled" : ""}>
        ${protoSelect(`n-p${i}`, x.proto, `data-field="device_proto_${i} proto"`)}
        ${one ? "" : `<button type="button" class="icon-btn" data-rm="${i}" title="${esc(t("dv.remove"))}" aria-label="${esc(t("dv.remove"))}">✕</button>`}
      </div><div id="n-u${i}"></div>`).join("");
    devs.forEach((x, i) => {
      $("#n-d" + i).oninput = (e) => { x.name = e.target.value; x.own = !!x.name.trim(); };
      $("#n-d" + i).onkeydown = enter;
      $("#n-p" + i).onchange = (e) => { x.proto = e.target.value; drawProtos(); };
    });
    $$("#n-devs [data-rm]").forEach((b) => b.onclick = () => {
      devs.splice(+b.dataset.rm, 1);
      if (devs.length < 2) Object.assign(devs[0], { name: title(), own: false });
      draw();
    });
    $("#n-dev-add").hidden = devs.length >= DEVICES_MAX;
    drawProtos();
    if (focus >= 0) $("#n-d" + focus).focus();
  };
  /** то, что зависит от выбранных протоколов: подсказка, «Включить …», входящий адрес, звонок сервера */
  const drawProtos = () => {
    const one = devs.length < 2;
    devs.forEach((x, i) => {
      $("#n-u" + i).innerHTML = (one && x.proto === "awg" ? `<p class="hint">${esc(t("cl.awg_hint"))}</p>` : "")
        + (devs.findIndex((y) => y.proto === x.proto) === i ? turnBox(x.proto, skip) : "");
    });
    bindTurn($("#n-devs"), skip);
    const vpn = one && devs[0].proto !== "socks";                 // пользователю прокси звонить некому
    $("#n-dial-row").innerHTML = vpn ? dialFields("n-dial", dial) : "";
    if (vpn) { bindDial("n-dial", dial); $("#n-dial").onkeydown = enter; }
    drawHost();
  };
  const drawHost = () => {
    const was = $("#n-host") ? $("#n-host").value : "";
    $("#n-host-box").innerHTML = devs.length < 2 ? hostSelect("n-host", "", devs[0].proto) : "";
    if ($("#n-host") && [...$("#n-host").options].some((o) => o.value === was)) $("#n-host").value = was;
  };
  $("#n-name").oninput = () => {
    if (devs[0].own) return;
    devs[0].name = title();
    $("#n-d0").value = devs[0].name;
  };
  $("#n-dev-add").onclick = () => {
    devs.push({ name: "", proto: firstProto(), own: true });
    draw(devs.length - 1);
  };
  const go = async () => {
    const name = title();
    if (!name) { needText($("#n-name"), "cl.name_required"); return; }       // поле и так в фокусе: без сообщения нажатие ничего не меняло (П62)
    const bad = devs.findIndex((x) => devs.length > 1 && !x.name.trim());
    if (bad >= 0) { needText($("#n-d" + bad), "dv.name_required"); return; }
    if ($("#n-dial") && dialEmpty(dial)) { needText($("#n-dial"), "cl.bad_dial"); return; }
    if ($("#n-save").disabled) return;          // второй Enter, пока первый запрос идёт, — не второй клиент
    $("#n-save").disabled = true;
    const body = { name, ...turnOn(devs.map((x) => x.proto), skip) }, back = starting($("#n-save"), body);
    try {
      if (devs.length > 1) body.devices = devs.map((x) => ({ name: x.name.trim(), proto: x.proto }));
      else {
        if (devs[0].proto !== "awg") body.proto = devs[0].proto;
        if ($("#n-host") && $("#n-host").value) body.host = $("#n-host").value;
        if ($("#n-dial") && dial.on) body.dial = dial.to.trim();
      }
      const r = await api("POST", "users", body);
      await refresh();
      toast(t("toast.client_added", { name }));
      editClient(r.public_key, "connect", r.public_key);
    } catch (e) { toast(e.message, true); markField(e, $("#modal")); back(); $("#n-save").disabled = false; }
  };
  const enter = (e) => { if (e.key === "Enter") go(); };
  $("#n-save").onclick = go;
  $("#n-name").onkeydown = enter;
  draw();
}

/* ================================================================ «+ Добавить устройство» */
/** Новое устройство клиента c или «Из клиентов»: клиенты с одним устройством становятся его устройствами. done({next}) — окно
    клиента по новому составу */
function addDeviceWindow(c, done) {
  const others = people().filter((x) => !x.group && x.id !== c.id), skip = new Set();
  let from = false;
  openModal2(t("dv.add"), `
    ${others.length ? `<div class="seg seg-wide" id="a-mode"><button type="button" data-v="">${esc(t("dv.new"))}</button><button type="button" data-v="1">${esc(t("dv.from"))}</button></div>` : ""}
    <div id="a-new"><label class="field"><span>${esc(t("dv.name"))}</span><input type="text" id="a-name" maxlength="60" data-field="name"></label>
      <label class="field"><span>${esc(t("dv.proto"))}</span>${protoSelect("a-proto", firstProto(), 'data-field="proto"')}<span class="hint" id="a-hint">${esc(t("cl.awg_hint"))}</span></label>
      <div id="a-turn"></div></div>
    <div id="a-from" hidden><input type="search" id="a-q" placeholder="${esc(t("cl.search"))}" aria-label="${esc(t("cl.search"))}">
      <div class="dev-list dev-pick">${others.map((x) => `<label class="dev-line" data-q="${esc((x.name + " " + x.ip).toLowerCase())}"><input type="checkbox" value="${esc(x.id)}"><span class="dev-main"><bdi>${esc(x.name || x.ip)}</bdi></span><span class="small muted" dir="ltr">${esc(x.ip || "")}</span></label>`).join("")}</div>
      <div class="notice warn" id="a-warn" hidden>${esc(t("dv.move_warn", { name: c.name || c.ip }))}</div></div>`,
  `<button class="btn" data-close>${esc(t("btn.cancel"))}</button><button class="btn primary" id="a-ok"></button>`);
  const m = $("#modal2"), ok = $("#a-ok");
  const picks = () => $$("#a-from input[type=checkbox]", m).filter((x) => x.checked).map((x) => x.value);
  const draw = () => {
    $$("#a-mode button", m).forEach((b) => b.setAttribute("aria-pressed", !!b.dataset.v === from));
    $("#a-new").hidden = from;
    $("#a-from").hidden = !from;
    $("#a-warn").hidden = !picks().length;
    ok.textContent = t(from ? "dv.move" : "btn.add");
    ok.disabled = from && !picks().length;
  };
  $$("#a-mode button", m).forEach((b) => b.onclick = () => { from = !!b.dataset.v; draw(); (from ? $("#a-q") : $("#a-name")).focus(); });
  $$("#a-from input[type=checkbox]", m).forEach((x) => x.onchange = draw);
  $("#a-q").oninput = (e) => {
    const q = e.target.value.trim().toLowerCase();
    $$("#a-from [data-q]", m).forEach((r) => { r.hidden = !!q && !r.dataset.q.includes(q); });
  };
  const drawProto = () => {
    $("#a-hint").hidden = $("#a-proto").value !== "awg";
    $("#a-turn").innerHTML = turnBox($("#a-proto").value, skip);
    bindTurn($("#a-turn"), skip);
  };
  $("#a-proto").onchange = drawProto;
  const add = async () => {
    const name = $("#a-name").value.trim(), proto = $("#a-proto").value;
    if (!name) { needText($("#a-name"), "dv.name_required"); return null; }
    const body = { name, proto, ...turnOn([proto], skip) };
    starting(ok, body);
    const r = await api("POST", "devices/" + encodeURIComponent(c.id), body);
    toast(t("toast.dev_added", { name }));
    return r.public_key;
  };
  const move = async () => {
    let last = null, to = c.id;
    try {
      for (const pk of picks()) {
        const r = await api("POST", "devices/" + encodeURIComponent(to), { from: pk });
        last = pk; to = r.client;                 // после первого у клиента уже свой номер
      }
    } catch (e) { if (!last) throw e; toast(e.message, true); }         // часть перенесена — окно покажет, кто уже здесь
    return last;
  };
  const go = async () => {
    if (ok.disabled) return;
    ok.disabled = true;
    try {
      const next = await (from ? move() : add());
      if (!next) { ok.disabled = false; return; }
      closeModal2();
      await done({ next });
    } catch (e) { if (!(e instanceof AuthError)) toast(e.message, true); markField(e, m); draw(); }
  };
  ok.onclick = go;
  $("#a-name").onkeydown = (e) => { if (e.key === "Enter") go(); };
  draw();
  drawProto();
  $("#a-name").focus();
}

/* ================================================================ окно устройства */
/** Своё у устройства: название, протокол (другой — новый ключ и адрес, то есть новый конфиг), у прокси — логин и новый пароль, трафик,
    отключить отдельно, отделить, удалить. У клиента с одним устройством — только протокол и логин с паролем: остальное у него и есть
    клиент. done({next, gone, relink}) — как у addDeviceWindow; relink — ключ, чья ссылка на прокси стала другой */
function deviceWindow(c, d, done) {
  const pk = d.public_key, proto = d.proto || "awg", name = d.device || c.name || d.ip, tr = d.traffic || {};
  const off = !d.enabled && !d.wait, skip = new Set(), socks = proto === "socks";
  let login0 = null;                     // нынешний логин прокси: в /api/state его нет, приходит с подключением
  const fresh = {};                      // логин или пароль уже сохранены, пусть и не с этого нажатия: ссылка в окне клиента — прежняя
  const row = (title, id, btn) => `<div class="manage-row"><div><b>${esc(title)}</b></div><button type="button" class="btn sm" id="${id}">${esc(btn)}</button></div>`;
  openModal2(name, `
    <p class="muted small" style="margin-top:0">${c.group ? `<bdi>${esc(c.name)}</bdi> · ` : ""}${devLine(d, true, false)}${off ? ` · <span class="err">${esc(t("cl.disabled_tag"))}</span>` : ""}</p>
    ${c.group ? `<label class="field"><span>${esc(t("dv.name"))}</span><input type="text" id="d-name" maxlength="60" data-field="name" value="${esc(name)}"></label>` : ""}
    <label class="field"><span>${esc(t("dv.proto"))}</span>${protoSelect("d-proto", proto, 'data-field="proto"')}
      <span class="hint" id="d-hint">${esc(t("cl.awg_hint"))}</span></label>
    ${socks ? `<div class="row2" id="d-access">
      <label class="field"><span>${esc(t("cl.sx_login"))}</span><input type="text" id="d-login" maxlength="32" data-field="login" dir="ltr" autocomplete="off" autocapitalize="off" spellcheck="false" disabled></label>
      <label class="field"><span>${esc(t("cl.sx_new"))}</span><input type="text" id="d-pass" class="mono" maxlength="64" data-field="password" dir="ltr" autocomplete="off" autocapitalize="off" spellcheck="false" disabled></label></div>` : ""}
    <div id="d-turn"></div>
    <div class="kv" style="margin-bottom:16px"><div><span>${esc(t("cl.this_month"))}</span><b>${arrows(tr)}</b></div>
      <div><span>${esc(t("cl.all_time"))}</span><b>${arrows(tr, "total")}</b></div></div>
    ${c.group ? row(t(off ? "dv.on" : "dv.off"), "d-toggle", t(off ? "cl.enable_btn" : "cl.disable_btn")) + row(t("dv.apart"), "d-apart", t("dv.apart_btn")) : ""}`,
  `${c.group ? `<button class="btn danger left" id="d-delete">${esc(t("btn.delete"))}</button>` : ""}<button class="btn" data-close>${esc(t("btn.close"))}</button><button class="btn primary" id="d-save">${esc(t("btn.save"))}</button>`);
  const m = $("#modal2");
  /** запрос, окно закрыть, окно клиента — по новому составу; кнопка заперта, пока идёт */
  const act = async (btn, fn) => {
    if (btn.disabled) return;
    btn.disabled = true;
    try {
      const res = await fn();
      closeModal2();
      await done({ ...fresh, ...res });
    } catch (e) { if (!(e instanceof AuthError)) toast(e.message, true); markField(e, m); btn.disabled = false; }
  };
  const url = "users/" + encodeURIComponent(pk);
  const drawProto = () => {
    const to = $("#d-proto").value;
    if (socks) $("#d-access").hidden = to !== proto;            // другой протокол — логина и пароля больше нет
    $("#d-hint").hidden = to !== "awg";
    $("#d-turn").innerHTML = to === proto ? "" : turnBox(to, skip);      // нынешний сервер выключен — об этом «Подключение» клиента
    bindTurn($("#d-turn"), skip);
  };
  $("#d-proto").onchange = drawProto;
  drawProto();
  if (socks) {
    api("GET", url + "/config").then((cfg) => {
      if (!$("#d-login")) return;                                // окно уже закрыли
      $("#d-login").value = login0 = cfg.login;
      $("#d-login").disabled = $("#d-pass").disabled = false;
    }).catch((e) => { if (!(e instanceof AuthError)) toast(e.message, true); });
    for (const el of [$("#d-login"), $("#d-pass")]) el.onkeydown = (e) => { if (e.key === "Enter") $("#d-save").click(); };
  }
  /** свои логин и пароль прокси — одним запросом: отказ одному не оставляет другой сменённым. Пустой пароль — прежний */
  const access = async () => {
    if (login0 === null) return;
    const login = $("#d-login").value.trim(), password = $("#d-pass").value.trim();
    if (login === login0 && !password) return;
    await api("PUT", "socks-login/" + encodeURIComponent(pk), { login, ...(password ? { password } : {}) });
    login0 = login; $("#d-pass").value = "";                     // дальше что-то не сохранилось — окно остаётся, а это уже сохранено
    fresh.relink = pk;
  };
  $("#d-save").onclick = () => {
    const next = $("#d-name") ? $("#d-name").value.trim() : name, to = $("#d-proto").value;
    if (!next) { needText($("#d-name"), "dv.name_required"); return; }
    act($("#d-save"), async () => {
      if (to === proto) await access();                          // раньше имени: отказ — у этих полей, и имя тогда прежнее
      if (next !== name) await api("PUT", url, { name: next });
      const body = { proto: to, ...turnOn([to], skip) }, back = to !== proto ? starting($("#d-save"), body) : null;
      const r = back ? await api("PUT", "device-proto/" + encodeURIComponent(pk), body).catch((e) => { back(); throw e; }) : null;
      toast(t("toast.settings_saved"));
      return r ? { next: r.public_key, gone: pk } : {};
    });
  };
  if (!c.group) return;
  $("#d-toggle").onclick = () => act($("#d-toggle"), async () => {
    await api("PUT", url, { enabled: off });
    toast(t(off ? "toast.dev_on" : "toast.dev_off"));
    return {};
  });
  $("#d-apart").onclick = () => act($("#d-apart"), async () => {
    await api("POST", "devices-detach/" + encodeURIComponent(pk));
    toast(t("toast.dev_apart"));
    return { gone: pk };
  });
  $("#d-delete").onclick = async () => {
    if (!await ask(t("dv.delete_confirm", { name }), { from: $("#d-delete"), ok: t("btn.delete"), danger: true })) return;
    act($("#d-delete"), async () => {
      await api("DELETE", url);
      toast(t("toast.dev_deleted"));
      return { gone: pk };
    });
  };
}
