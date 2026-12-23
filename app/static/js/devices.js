// Устройства клиента (#88; 1.27.0, этап 3.2): «Новый клиент», «+ Добавить устройство» (новое или «Из клиентов»), окно устройства.
// Список и окно самого клиента — clients.js; кто чей — people() в core.js.
"use strict";

const DEVICES_MAX = 32;
/** протоколы, на которых можно создать устройство, — включённые */
const newProtos = () => shownProtos();
const protoSelect = (id, cur, attrs = "") => `<select id="${id}" ${attrs} aria-label="${esc(t("dv.proto"))}">${newProtos().map((p) => `<option value="${p}" ${p === cur ? "selected" : ""}>${esc(PROTO_TITLE[p])}</option>`).join("")}</select>`;
const devActivity = (d) => (!d.enabled && !d.wait ? "" : isOnline(d) ? t("cl.online") : fmtAge(d.live && d.live.handshake ? S.now - d.live.handshake : null));
/** «AmneziaWG · 10.8.1.2 · ключ vbyAS+7FHB…» (HTML); key = false — без ключа, title = false — без протокола. Протокол у клиента с одним
    устройством — когда они у клиентов разные. У пользователя SOCKS5 ключа нет — это его номер в панели */
function devLine(d, key = true, title = !key || clientProtos().length > 1) {
  const parts = [`<bdi>${esc(d.ip || "—")}</bdi>`], proto = d.proto || "awg";
  if (title) parts.unshift(esc(PROTO_TITLE[proto]));
  if (key && proto !== "socks") parts.push(`${esc(t("cl.key"))} <span class="mono">${esc(d.public_key.slice(0, 10))}…</span>`);
  return parts.join(" · ");
}
/** строка устройства в «Управлении»: открывает его окно. У единственного устройства там только протокол — открывать нечего, когда
    включён один */
function deviceRowHtml(c, d, i) {
  const go = c.group || newProtos().some((p) => p !== (d.proto || "awg")), off = !d.enabled && !d.wait;
  const body = `<span class="dot ${isOnline(d) ? "ok" : ""}"></span>
      <span class="dev-main"><b><bdi>${esc(d.device || c.name || d.ip)}</bdi></b>${off ? `<span class="tag tag-off">${esc(t("cl.disabled_tag"))}</span>` : ""}<span class="small muted">${devLine(d, false)}</span></span>
      <span class="dev-side small muted"><span>${esc(devActivity(d))}</span><span>${esc(fmtBytes(monthBytes(d)))}</span></span>`;
  const chev = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true" class="chev"><path d="M9 6l6 6-6 6"/></svg>`;
  return go ? `<button type="button" class="dev-line ${off ? "off" : ""}" data-dv="${i}">${body}${chev}</button>` : `<div class="dev-line ${off ? "off" : ""}">${body}</div>`;
}
/** имя не вписано: рамка у поля, фокус, сообщение */
function needName(el, key) {
  el.classList.add("invalid");
  el.addEventListener("input", () => el.classList.remove("invalid"), { once: true });
  el.focus();
  toast(t(key), true);
}

/* ================================================================ новый клиент */
/** Имя и его устройства. Одно устройство — это сам клиент: его название — имя клиента (поле закрыто, пока устройство одно). «+ Добавить
    устройство» — строка: название и протокол; входящий адрес — пока устройство одно, у нескольких он в «Подключении» каждого */
function addClient() {
  openModal(t("cl.add_title"), `
    <label class="field"><span>${esc(t("cl.name"))}</span>
      <input type="text" id="n-name" maxlength="60" data-field="name" autofocus>
    </label>
    <div class="field"><span>${esc(t("dv.title"))}</span><div id="n-devs" data-field="devices"></div>
      <button type="button" class="btn sm" id="n-dev-add">+ ${esc(t("dv.add"))}</button></div>
    <div id="n-host-box"></div>`,
  `<button class="btn" data-close>${esc(t("btn.cancel"))}</button><button class="btn primary" id="n-save">${esc(t("cl.create"))}</button>`);
  const devs = [{ name: "", proto: newProtos()[0], own: false }];       // own — название вписали сами, имя клиента его не меняет
  const title = () => $("#n-name").value.trim();
  const draw = (focus = -1) => {
    const one = devs.length < 2;
    $("#n-devs").innerHTML = devs.map((x, i) => `<div class="dev-new">
        <input type="text" id="n-d${i}" maxlength="60" data-field="device_name_${i}" aria-label="${esc(t("dv.name"))}" value="${esc(x.name)}" ${one ? "disabled" : ""}>
        ${newProtos().length > 1 ? protoSelect(`n-p${i}`, x.proto, `data-field="device_proto_${i} proto"`) : ""}
        ${one ? "" : `<button type="button" class="icon-btn" data-rm="${i}" title="${esc(t("dv.remove"))}" aria-label="${esc(t("dv.remove"))}">✕</button>`}
      </div>`).join("");
    devs.forEach((x, i) => {
      $("#n-d" + i).oninput = (e) => { x.name = e.target.value; x.own = !!x.name.trim(); };
      $("#n-d" + i).onkeydown = enter;
      if ($("#n-p" + i)) $("#n-p" + i).onchange = (e) => { x.proto = e.target.value; drawHost(); };
    });
    $$("#n-devs [data-rm]").forEach((b) => b.onclick = () => {
      devs.splice(+b.dataset.rm, 1);
      if (devs.length < 2) Object.assign(devs[0], { name: title(), own: false });
      draw();
    });
    $("#n-dev-add").hidden = devs.length >= DEVICES_MAX;
    drawHost();
    if (focus >= 0) $("#n-d" + focus).focus();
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
    devs.push({ name: "", proto: newProtos()[0], own: true });
    draw(devs.length - 1);
  };
  const go = async () => {
    const name = title();
    if (!name) { needName($("#n-name"), "cl.name_required"); return; }       // поле и так в фокусе: без сообщения нажатие ничего не меняло (П62)
    const bad = devs.findIndex((x) => devs.length > 1 && !x.name.trim());
    if (bad >= 0) { needName($("#n-d" + bad), "dv.name_required"); return; }
    if ($("#n-save").disabled) return;          // второй Enter, пока первый запрос идёт, — не второй клиент
    $("#n-save").disabled = true;
    try {
      const body = { name };
      if (devs.length > 1) body.devices = devs.map((x) => ({ name: x.name.trim(), proto: x.proto }));
      else {
        if (devs[0].proto !== "awg") body.proto = devs[0].proto;
        if ($("#n-host") && $("#n-host").value) body.host = $("#n-host").value;
      }
      const r = await api("POST", "users", body);
      await refresh();
      toast(t("toast.client_added", { name }));
      editClient(r.public_key, "connect", r.public_key);
    } catch (e) { toast(e.message, true); markField(e, $("#modal")); $("#n-save").disabled = false; }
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
  const others = people().filter((x) => !x.group && x.id !== c.id);
  let from = false;
  openModal2(t("dv.add"), `
    ${others.length ? `<div class="seg seg-wide" id="a-mode"><button type="button" data-v="">${esc(t("dv.new"))}</button><button type="button" data-v="1">${esc(t("dv.from"))}</button></div>` : ""}
    <div id="a-new"><label class="field"><span>${esc(t("dv.name"))}</span><input type="text" id="a-name" maxlength="60" data-field="name"></label>
      ${newProtos().length > 1 ? `<div class="field"><span>${esc(t("dv.proto"))}</span>${protoSelect("a-proto", newProtos()[0], 'data-field="proto"')}</div>` : ""}</div>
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
  const add = async () => {
    const name = $("#a-name").value.trim();
    if (!name) { needName($("#a-name"), "dv.name_required"); return null; }
    const r = await api("POST", "devices/" + encodeURIComponent(c.id), { name, proto: $("#a-proto") ? $("#a-proto").value : newProtos()[0] });
    toast(t("toast.dev_added", { name }));
    return r.public_key;
  };
  const move = async () => {
    let last = null, to = c.id;
    try {
      for (const pk of picks()) {
        const r = await api("POST", "devices/" + encodeURIComponent(to), { from: pk });
        last = pk; to = r.client;                 // после первого у клиента уже свой номер
        reconnectToast(r);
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
    } catch (e) { if (!(e instanceof AuthError)) toast(e.message, true); markField(e, m); ok.disabled = false; }
  };
  ok.onclick = go;
  $("#a-name").onkeydown = (e) => { if (e.key === "Enter") go(); };
  draw();
  $("#a-name").focus();
}

/* ================================================================ окно устройства */
/** Своё у устройства: название, протокол (другой — новый ключ и адрес, то есть новый конфиг), трафик, отключить отдельно, отделить,
    удалить. У клиента с одним устройством — только протокол: остальное у него и есть клиент. done({next, gone}) — как у addDeviceWindow */
function deviceWindow(c, d, done) {
  const pk = d.public_key, proto = d.proto || "awg", name = d.device || c.name || d.ip, tr = d.traffic || {};
  const ps = [...new Set([proto, ...newProtos()])], off = !d.enabled && !d.wait;
  const row = (title, id, btn) => `<div class="manage-row"><div><b>${esc(title)}</b></div><button type="button" class="btn sm" id="${id}">${esc(btn)}</button></div>`;
  openModal2(name, `
    <p class="muted small" style="margin-top:0">${c.group ? `<bdi>${esc(c.name)}</bdi> · ` : ""}${ps.length > 1 ? devLine(d, true, false) : devLine(d)}${off ? ` · <span class="err">${esc(t("cl.disabled_tag"))}</span>` : ""}</p>
    ${c.group ? `<label class="field"><span>${esc(t("dv.name"))}</span><input type="text" id="d-name" maxlength="60" data-field="name" value="${esc(name)}"></label>` : ""}
    ${ps.length > 1 ? `<label class="field"><span>${esc(t("dv.proto"))}</span><select id="d-proto" data-field="proto">${ps.map((p) => `<option value="${p}" ${p === proto ? "selected" : ""}>${esc(PROTO_TITLE[p])}</option>`).join("")}</select>
      <span class="field-warn" id="d-proto-warn" hidden>${esc(t("dv.proto_warn"))}</span></label>` : ""}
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
      await done(res);
    } catch (e) { if (!(e instanceof AuthError)) toast(e.message, true); markField(e, m); btn.disabled = false; }
  };
  const url = "users/" + encodeURIComponent(pk);
  if ($("#d-proto")) $("#d-proto").onchange = (e) => { $("#d-proto-warn").hidden = e.target.value === proto; };
  $("#d-save").onclick = () => {
    const next = $("#d-name") ? $("#d-name").value.trim() : name, to = $("#d-proto") ? $("#d-proto").value : proto;
    if (!next) { needName($("#d-name"), "dv.name_required"); return; }
    act($("#d-save"), async () => {
      if (next !== name) await api("PUT", url, { name: next });
      const r = to !== proto ? await api("PUT", "device-proto/" + encodeURIComponent(pk), { proto: to }) : null;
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
