// Вкладка «Клиенты»: таблица, QR-коды, окно клиента.
"use strict";

/* ================================================================ клиенты */
function serverMissing() {
  return S.target && S.target.exists === false;
}
/* Вкладка «Клиенты» при опросе: если вокруг таблицы ничего не изменилось и порядок строк тот же, меняются
   только изменившиеся строки, а не вся таблица (тысяча строк — четверть секунды на компьютере и секунды
   на телефоне). clientParts — что нарисовал viewClients(): обвязка без строк и строки по ключам. */
let clientParts = null, clientsShown = null;
const ROWS_MARK = "\u0000rows\u0000";
function patchClients(html) {
  const now = clientParts, was = clientsShown;
  const body = $("#cl-rows");
  if (!now || !was || !body || now.order !== was.order) return false;
  const banner = html.slice(0, html.length - now.html.length);
  if (banner + now.shell !== was.banner + was.shell) return false;
  const rows = body.querySelectorAll("tr[data-pk]");
  if (rows.length !== now.rows.length) return false;
  const tpl = document.createElement("tbody");
  now.rows.forEach(([pk, h], i) => {
    if (was.rows[i][1] === h) return;
    tpl.innerHTML = h;
    const tr = tpl.firstElementChild;
    tr.onclick = clientRowClick;
    rows[i].replaceWith(tr);
  });
  now.banner = banner;
  clientsShown = now;
  if ($("#client-search")) filterClients();
  return true;
}
/* Нажатие на строку клиента — одна функция на все строки, не стрелка внутри patchClients: стрелка держала всю
   область patchClients (прежние строки `rows`, прежние `was`/`now`), а строка с ней — следующая замена, и так
   по цепочке. Каждая заменённая строка оставалась в памяти навсегда: на тысяче клиентов страница росла на
   ~20 МБ в минуту, на пятидесяти — ~70 МБ в час (оптимизация 2026-11-21). */
function clientRowClick(e) { editClient(e.currentTarget.dataset.pk); }

function viewClients() {
  clientParts = null;
  const head = `
    <div class="section-head">
      <div><h2>${esc(t("cl.title"))}</h2><p class="muted small">${esc(t("cl.subtitle"))}</p></div>
      <div class="add-row">
        ${S.clients.length ? `<input type="search" id="client-search" placeholder="${esc(t("cl.search"))}" style="max-width:240px">
          <select id="client-sort" aria-label="${esc(t("cl.sort"))}" style="width:auto">${CLIENT_SORTS.map((k) =>
            `<option value="${k}" ${k === clientSort ? "selected" : ""}>${esc(t("cl.sort_" + k))}</option>`).join("")}</select>` : ""}
        <button class="btn primary" id="add-client" ${serverMissing() || !S.target ? "disabled" : ""}>${esc(t("cl.add"))}</button>
      </div>
    </div>`;
  if (serverMissing()) return `<section class="section">${head}<div class="panel empty"><p>${esc(t("srv.missing"))}</p><button class="btn primary" data-goto="server">${esc(t("srv.create_title"))}</button></div></section>`;
  if (!S.clients.length) return `<section class="section">${head}<div class="panel empty"><p>${esc(t("cl.empty"))}</p><p class="small">${esc(t("cl.empty_hint2"))}</p></div></section>`;
  const rowList = sortedClients().map((c) => {
    const live = c.live || {};
    const age = live.handshake ? S.now - live.handshake : null;
    const online = c.enabled && age != null && age < 180;
    const p = c.policy;
    const tags = (!c.enabled ? `<span class="tag tag-off">${esc(t("cl.disabled_tag"))}</span>` : "") +
      (p.rules_mode === "custom" ? `<span class="tag">${esc(t("cl.custom_tag"))}</span>` : "") +
      (p.note ? `<span class="tag"><bdi>${esc(p.note)}</bdi></span>` : "") +
      (c.cps ? `<span class="tag" title="${esc(t("cl.cps"))}">${esc(cpsTag(c.cps))}</span>` : "") + limitTags(c);
    const wanted = p.outbound !== "inherit" ? p.outbound : c.default;
    // скорость сейчас — пустое место в строке, заполняет fillSpeeds: строка не меняется на каждом опросе
    const activity = !c.enabled ? `<span class="muted">—</span>`
      : `<span class="state"><span class="dot ${online ? "ok" : ""}"></span>${esc(online ? t("cl.online") : fmtAge(age))}</span>`
        + (online ? `<span class="cl-speed small muted" data-speed="${esc(c.public_key)}"></span>` : "");
    return [c.public_key, `<tr class="click ${c.enabled ? "" : "row-off"}" ${endingSoon(c) ? 'data-soon="1"' : ""} data-pk="${esc(c.public_key)}" data-q="${esc((c.name + " " + c.ip + " " + p.note).toLowerCase())}">
      <td><span class="client-name"><bdi>${esc(c.name || t("cl.unnamed"))}</bdi></span>${tags}</td>
      <td data-m="sub" class="nowrap"><bdi>${esc(c.ip || "—")}</bdi></td>
      <td data-m="sub">${activity}</td>
      <td data-m="month" class="nowrap muted"><span class="m-label">${esc(t("ex.month"))}: </span>${trafficCell(c)}</td>
      <td data-m="right">${effChip(c.effective, wanted)}${p.outbound !== "inherit" ? `<div class="small muted" style="margin-top:3px">${esc(t("cl.manual"))}</div>`
        : c.balanced ? `<div class="small muted" style="margin-top:3px">⚖️ ${esc(t("cl.balanced"))}</div>` : ""}</td>
    </tr>`];
  });
  const rows = rowList.map((r) => r[1]).join("");
  const nSoon = S.clients.filter(endingSoon).length;
  if (!nSoon) clientSoon = false;
  const soon = nSoon ? `<div class="soon-bar"><button type="button" class="btn sm" id="client-soon" aria-pressed="${clientSoon}">⏳ ${esc(t("cl.soon", { n: nSoon }))}</button></div>` : "";
  const shell = `
  <section class="section">${head}${soon}
    <div class="panel"><table class="table responsive">
      <thead><tr><th>${esc(t("cl.col_name"))}</th><th>${esc(t("cl.col_ip"))}</th><th>${esc(t("cl.col_activity"))}</th><th>${esc(t("cl.col_month"))}</th><th>${esc(t("cl.col_exit"))}</th></tr></thead>
      <tbody id="cl-rows">${ROWS_MARK}</tbody>
    </table></div>
  </section>`;
  const html = shell.replace(ROWS_MARK, () => rows);
  clientParts = { shell, rows: rowList, order: rowList.map((r) => r[0]).join(","), html, banner: "" };
  return html;
}
/* Скорость клиентов сейчас (1.23.0): S.speeds приходит с каждым ответом опроса, и короткий ответ «ничего не
   изменилось» её тоже несёт — обновляются только эти места, не строки таблицы. «↓ к клиенту ↑ от клиента». */
function fillSpeeds() {
  const sp = (S && S.speeds) || {};
  $$("#main [data-speed]").forEach((el) => {
    const v = sp[el.dataset.speed];
    const d = v ? fmtMbps(v[0]) : "0", u = v ? fmtMbps(v[1]) : "0";
    const html = v && (d !== "0" || u !== "0") ? mbpsHtml([`↓ ${d}`, `↑ ${u}`]) : "";
    if (el.innerHTML !== html) el.innerHTML = html;
  });
}
const CLIENT_SORTS = ["ip", "name", "traffic", "activity"];
let clientSort = (() => { try { return localStorage.getItem("awgr.sort") || "ip"; } catch { return "ip"; } })();
function monthBytes(c) { const x = c.traffic || {}; return (x.month_rx || 0) + (x.month_tx || 0); }
function totalBytes(c) { const x = c.traffic || {}; return (x.total_rx || 0) + (x.total_tx || 0); }
function sortedClients() {
  const list = [...S.clients];
  const hs = (c) => (c.enabled && c.live && c.live.handshake) || 0;
  if (clientSort === "name") list.sort((a, b) => (a.name || "").localeCompare(b.name || "", LANG));
  else if (clientSort === "traffic") list.sort((a, b) => monthBytes(b) - monthBytes(a));
  else if (clientSort === "activity") list.sort((a, b) => hs(b) - hs(a));
  return list;
}
function isoDay(ts) {
  const d = new Date(ts * 1000);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}
function fmtDay(ts) { return dateFmt({ day: "numeric", month: "short", year: "numeric" }).format(new Date(ts * 1000)); }
function limitTags(c) {
  const L = c.limits || {};
  let h = "";
  if (L.auto_off === "exp") h += `<span class="tag tag-off">${esc(t("cl.tag_expired"))}</span>`;
  else if ((L.auto_off || "").startsWith("quota:")) h += `<span class="tag tag-off">${esc(t("cl.tag_quota"))}</span>`;
  else if (L.expires && L.expires <= S.now) h += `<span class="tag tag-warn">${esc(t("cl.tag_expired"))}</span>`;
  else if (L.expires) h += `<span class="tag ${L.expires - S.now < 3 * 86400 ? "tag-warn" : ""}">${esc(t("cl.tag_until", { date: fmtDay(L.expires) }))}</span>`;
  if (L.rate_down || L.rate_up) h += `<span class="tag" title="${esc(t("cl.rate"))}">${rateHtml(L.rate_down, L.rate_up)}</span>`;
  return h;
}
function trafficCell(c) {
  const L = c.limits || {};
  const used = L.period === "total" ? totalBytes(c) : monthBytes(c);
  if (!L.quota) return esc(fmtBytes(monthBytes(c)));
  const pct = Math.min(100, Math.round(used / L.quota * 100));
  return `${esc(t("share.of", { used: fmtBytes(used), limit: fmtBytes(L.quota) }))}
    <div class="meter ${pct >= 90 ? "hot" : ""}" title="${esc(t(L.period === "total" ? "cl.quota_total" : "cl.quota_month"))}"><span style="width:${pct}%"></span></div>`;
}
/* трафик по выходам: месячные итоги, квоты выходов */
function acctOn() { return !!(S.acct && S.acct.state === "ok"); }
function arrowsText(x, period = "month") {
  x = x || {};
  return `↓ ${fmtBytes(x[period + "_tx"])} ↑ ${fmtBytes(x[period + "_rx"])}`;
}
function arrows(x, period = "month") {
  x = x || {};
  return `↓ ${esc(fmtBytes(x[period + "_tx"]))} ↑ ${esc(fmtBytes(x[period + "_rx"]))}`;
}
function quotaSwitched(u) { return !!(u.enabled && u.over_quota && u.quota_action !== "notify"); }
// варианты «Когда лимит исчерпан»: уведомить, блокировать, напрямую, другие выходы (не сам)
function quotaOptions(u) {
  const sel = u ? u.quota_action : "notify";
  const opts = [["notify", t("ex.qa_notify")], ["block", t("out.block")], ...directOptions(sel)];   // «Напрямую — адрес»
  for (const x of S.upstreams) if (!u || x.id !== u.id) opts.push(["up:" + x.id, x.name]);
  const cur = opts.some(([v]) => v === sel) ? sel : isDirect(sel) ? "direct" : sel;
  return opts.map(([v, l, off]) => `<option value="${esc(v)}" ${v === cur ? "selected" : ""} ${off ? "disabled" : ""}>${esc(l)}</option>`).join("");
}
function exitQuota(u) {
  const x = u.traffic || {}, used = (x.month_rx || 0) + (x.month_tx || 0);
  const pct = Math.min(100, Math.round(used / u.quota * 100));
  return `${esc(t("share.of", { used: fmtBytes(used), limit: fmtBytes(u.quota) }))}
    <div class="meter ${pct >= 90 ? "hot" : ""}"><span style="width:${pct}%"></span></div>`;
}
/** Трафик клиента в «Управлении»: за месяц и за всё время, а если был трафик через выходы — рядом, своей колонкой,
 *  «За месяц по выходам», выход на строку. Раньше разбивка шла под ними во всю ширину, и с балансировкой (много выходов)
 *  растягивала окно; колонка рядом с двумя суммами занимает место, что там и так пустует (решение владельца 2026-11-20). */
function trafficHtml(c) {
  const tr = c.traffic || {}, bo = tr.by_out || {};
  const sums = `<div><span>${esc(t("cl.this_month"))}</span><b>↓ ${esc(fmtBytes(tr.month_tx))} ↑ ${esc(fmtBytes(tr.month_rx))}</b></div>
        <div><span>${esc(t("cl.all_time"))}</span><b>↓ ${esc(fmtBytes(tr.total_tx))} ↑ ${esc(fmtBytes(tr.total_rx))}</b></div>`;
  const keys = ["direct", ...S.upstreams.map((u) => u.id)].filter((k) => bo[k]);
  if (!keys.length) return `<div class="kv" style="margin-bottom:16px">${sums}</div>`;
  const rows = keys.map((k) => {
    const name = k === "direct" ? esc(t("out.direct")) : `<bdi>${esc(upstreamById(k).name)}</bdi>`;
    return `<div><span>${name}</span><b>↓ ${esc(fmtBytes(bo[k][1]))} ↑ ${esc(fmtBytes(bo[k][0]))}</b></div>`;
  }).join("");
  return `<div class="c-traffic"><div class="kv">${sums}</div>
        <div class="by-exit"><span>${esc(t("cl.by_exit"))}</span>${rows}</div></div>`;
}
function filterClients() {
  const q = ($("#client-search").value || "").toLowerCase().trim();
  $$("tr[data-q]").forEach((tr) => tr.hidden = !!(q && !tr.dataset.q.includes(q)) || (clientSoon && !tr.dataset.soon));
}
/** срок кончается через 3 дня или меньше, или израсходовано 90 % лимита (как предупреждения в Telegram) */
let clientSoon = false;
function endingSoon(c) {
  const L = c.limits || {};
  if (!c.enabled) return false;
  if (L.expires && L.expires > S.now && L.expires - S.now <= 3 * 86400) return true;
  if (!L.quota) return false;
  const used = L.period === "total" ? totalBytes(c) : monthBytes(c);
  return used >= L.quota * 0.9 && used < L.quota;
}
bind.clients = () => {
  fillSpeeds();
  const s = $("#client-search");
  if (s) s.oninput = filterClients;
  const soon = $("#client-soon");
  if (soon) soon.onclick = () => { clientSoon = !clientSoon; soon.setAttribute("aria-pressed", clientSoon); filterClients(); };
  if (clientSoon && s) filterClients();
  const so = $("#client-sort");
  if (so) so.onchange = () => {
    clientSort = so.value;
    try { localStorage.setItem("awgr.sort", clientSort); } catch { /* нет хранилища */ }
    render();
  };
  const add = $("#add-client");
  if (add) add.onclick = addClient;
  $$("[data-goto]").forEach((b) => b.onclick = () => goTab(b.dataset.goto));
  $$("tr[data-pk]").forEach((tr) => tr.onclick = clientRowClick);
};

function goTab(name) {
  if (!leaveOk()) return;
  if (askDone) askDone(false);                  // вопрос в полосе сверху — о кнопке прежней вкладки
  if (tab === "server" && name !== "server") { SRV = null; srvDraft = null; }
  tab = name; history.replaceState(null, "", "#" + tab); render(); window.scrollTo(0, 0);
}
/** Уход с вкладки с несохранёнными правками маршрутизации или сервера: вкладка не меняется, полоса «Сохранить»
    загорается — «Сохраните или отмените изменения» (владелец 2026-11-27: окон браузера нет). */
function leaveOk() {
  const bar = tab === "routing" && routingDirty() ? $("#savebar") : tab === "server" && srvDirty() ? $("#s-bar") : null;
  if (!bar) return true;
  barLeave(bar);
  return false;
}

/** Свой адрес сервера в конфиге клиента (#37): «как у всех» и адреса с вкладки «Сервер».
 *  Выбора нет, пока у сервера один адрес. */
function hostSelect(id, cur, hint = "cl.host_hint") {
  const H = S.hosts || {}, choices = (H.choices || []).filter((h) => h !== H.default);
  if (!choices.length && !cur) return "";
  const opts = [["", t("cl.host_default", { v: H.default || "—" })], ...choices.map((h) => [h, h])];
  if (cur && !opts.some(([v]) => v === cur)) opts.push([cur, cur]);
  return `<label class="field"><span>${esc(t("cl.host"))}</span>
    <select id="${id}" dir="auto">${opts.map(([v, l]) => `<option value="${esc(v)}" ${v === cur ? "selected" : ""}>${esc(l)}</option>`).join("")}</select>
    <span class="hint">${esc(t(hint))}</span>${id === "c-host" ? `<span class="hint warn-text" id="c-host-warn" hidden>${esc(t("cl.need_config"))}</span>` : ""}</label>`;
}

function addClient() {
  openModal(t("cl.add_title"), `
    <label class="field"><span>${esc(t("cl.name"))}</span>
      <input type="text" id="n-name" maxlength="60" placeholder="${esc(t("cl.name_ph"))}" autofocus>
      <span class="hint">${esc(t("cl.add_hint"))}</span>
    </label>${hostSelect("n-host", "", "cl.host_new_hint")}`,
  `<button class="btn" data-close>${esc(t("btn.cancel"))}</button><button class="btn primary" id="n-save">${esc(t("cl.create"))}</button>`);
  const go = async () => {
    const name = $("#n-name").value.trim();
    if (!name) {                                // поле и так в фокусе: без сообщения нажатие ничего не меняло (П62)
      const el = $("#n-name");
      el.classList.add("invalid");
      el.addEventListener("input", () => el.classList.remove("invalid"), { once: true });
      el.focus();
      toast(t("cl.name_required"), true);
      return;
    }
    if ($("#n-save").disabled) return;          // второй Enter, пока первый запрос идёт, — не второй клиент
    $("#n-save").disabled = true;
    try {
      const body = { name };
      if ($("#n-host") && $("#n-host").value) body.host = $("#n-host").value;
      const r = await api("POST", "users", body);
      await refresh();
      toast(t("toast.client_added", { name }));
      editClient(r.public_key, "connect");
    } catch (e) { toast(e.message, true); $("#n-save").disabled = false; }
  };
  $("#n-save").onclick = go;
  $("#n-name").onkeydown = (e) => { if (e.key === "Enter") go(); };
}

/** Растровая картинка, где каждый модуль — целое число физических пикселей (не меньше 3):
 *  SVG с дробным или даже целым размером сканер AmneziaWG на Android читает плохо или не читает.
 *  Размер подбирается после вёрстки по ширине .connect: сначала сам код (до QR_TARGET_CSS_PX),
 *  потом белое поле из оставшегося места — поле никогда не уменьшает код.
 *  На тёмном фоне камера пересвечивает тонкое белое поле, и сканер теряет «тихую зону», поэтому
 *  в тёмной теме тихая зона внутри картинки шире (QR_QUIET_MODULES_DARK, растёт вместе с кодом),
 *  а рамка .qr-box добирает до QR_DARK_PAD_CSS_PX, если хватает места. */
const QR_TARGET_CSS_PX = 300, QR_MIN_MODULE_PX = 3, QR_QUIET_MODULES = 4, QR_QUIET_MODULES_DARK = 6,
  QR_DARK_PAD_CSS_PX = 64;
const qrCodes = new WeakMap();
let qrSeq = 0, qrLayoutWidth = 0;
function qrImage(text) {
  // файл библиотеки не загрузился (связь, блокировщик): окно без QR, но со «Скачать» и «Скопировать» — иначе вместо окна
  // клиента (и «Установить на телефон», и 2FA) была ошибка, и конфиг было не отдать ни одним способом (Л9.12)
  if (typeof qrcode === "undefined") return "";
  qrcode.stringToBytes = qrcode.stringToBytesFuncs["UTF-8"];
  let qr = null;
  for (const lvl of ["M", "L"]) {
    try { qr = qrcode(0, lvl); qr.addData(text, "Byte"); qr.make(); break; } catch { qr = null; }
  }
  if (!qr) return `<p class="muted small">${esc(t("cl.qr_too_big"))}</p>`;
  const id = `qr-${++qrSeq}`;
  requestAnimationFrame(() => {
    const img = document.getElementById(id);
    if (img) { qrCodes.set(img, qr); drawQr(img); }
  });
  return `<img class="qr" id="${id}" alt="QR">`;
}
function drawQr(img) {
  const qr = qrCodes.get(img), box = img.parentElement;
  const dark = themeDark();
  const n = qr.getModuleCount(), m = dark ? QR_QUIET_MODULES_DARK : QR_QUIET_MODULES, size = n + 2 * m;
  const dpr = window.devicePixelRatio || 1;
  box.style.padding = "";
  const style = getComputedStyle(box);
  const pad = parseFloat(style.paddingLeft), border = 2 * parseFloat(style.borderLeftWidth);
  const room = box.parentElement.clientWidth - border;
  const fitPx = Math.floor(Math.min(QR_TARGET_CSS_PX, room - 2 * pad) * dpr / size);
  const modulePx = Math.max(QR_MIN_MODULE_PX, fitPx);
  const cssPx = size * modulePx / dpr;
  if (dark) box.style.padding = `${Math.max(pad, Math.min(QR_DARK_PAD_CSS_PX, Math.floor((room - cssPx) / 2)))}px`;
  const canvas = document.createElement("canvas");
  canvas.width = canvas.height = size * modulePx;
  const ctx = canvas.getContext("2d");
  ctx.fillStyle = "#fff";
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = "#000";
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (qr.isDark(r, c)) ctx.fillRect((c + m) * modulePx, (r + m) * modulePx, modulePx, modulePx);
  img.src = canvas.toDataURL("image/png");
  img.style.width = `${cssPx}px`;
}
function redrawQrs() {
  document.querySelectorAll("img.qr").forEach((img) => { if (qrCodes.has(img)) drawQr(img); });
}
window.addEventListener("resize", () => {
  const w = document.documentElement.clientWidth;
  if (w === qrLayoutWidth) return;
  qrLayoutWidth = w;
  redrawQrs();
});
window.addEventListener("awgr-theme", redrawQrs);     // кнопка «день/ночь» или смена темы системы

// application/octet-stream: с text/plain Chrome на Android дописывает к имени «.txt»,
// и приложение AmneziaVPN не принимает файл «client.conf.txt»
function download(name, text) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type: "application/octet-stream" }));
  a.download = name;
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
async function copyText(text) {
  try { await navigator.clipboard.writeText(text); }
  catch {
    const ta = document.createElement("textarea");
    ta.value = text; document.body.append(ta); ta.select();
    document.execCommand("copy"); ta.remove();
  }
  toast(t("toast.copied"));
}

function editClient(pk, section = null) {
  const c = S.clients.find((x) => x.public_key === pk);
  if (!c) return;
  const draft = { outbound: c.policy.outbound, rules_mode: c.policy.rules_mode, note: c.policy.note,
    rules: c.policy.rules_mode === "custom" ? structuredClone(c.policy.rules) : copyRules(S.routing.rules) };
  let view = section || (c.has_config ? "connect" : "route");
  const L = c.limits || {};
  openModal(c.name || c.ip, `
    <p class="muted small" style="margin-top:0"><bdi>${esc(c.ip || "")}</bdi> · ${esc(t("cl.key"))} <span class="mono">${esc(pk.slice(0, 10))}…</span>${c.enabled ? "" : ` · <span class="err">${esc(t("cl.disabled_tag"))}</span>`}</p>
    <div class="seg seg-wide" id="c-view">
      <button type="button" data-v="connect">${esc(t("cl.v_connect"))}</button>
      <button type="button" data-v="route">${esc(t("cl.v_route"))}</button>
      <button type="button" data-v="manage">${esc(t("cl.v_manage"))}</button>
    </div>
    <div id="c-pane-connect" class="c-pane">${hostSelect("c-host", c.host || "")}<div id="c-cps-box"></div><div id="c-conn"></div>${clientLinks(c)}</div>
    <div id="c-pane-route" class="c-pane">
      <label class="field"><span>${esc(t("cl.default_exit"))}</span>
        <select id="c-out">${outOptions(draft.outbound, { inherit: t("out.inherit_now", { exit: exitName(S.routing.default) }) })}</select>
        <span class="hint">${esc(t("cl.default_exit_hint"))}</span><span class="hint" id="c-out-bind">${bindHintHtml(draft.outbound)}</span>
      </label>
      <div class="field"><span>${esc(t("cl.rules"))}</span>
        <div class="seg" id="c-mode"><button type="button" data-v="inherit">${esc(t("cl.rules_global"))}</button><button type="button" data-v="custom">${esc(t("cl.rules_own"))}</button></div>
      </div>
      <div id="c-rules"></div>
      <label class="field" style="margin-top:14px"><span>${esc(t("cl.note"))}</span><input type="text" id="c-note" maxlength="120" value="${esc(draft.note)}" placeholder="${esc(t("cl.note_ph"))}"></label>
    </div>
    <div id="c-pane-manage" class="c-pane">
      <label class="field"><span>${esc(t("cl.name"))}</span><input type="text" id="c-name" maxlength="60" value="${esc(c.name)}"></label>
      ${trafficHtml(c)}
      <div class="row2">
        <label class="field"><span>${esc(t("cl.expires"))}</span>
          <input type="date" id="c-exp" value="${esc(L.expires ? isoDay(L.expires) : "")}">
          <span class="hint">${esc(t("cl.expires_hint"))}</span></label>
        <div class="field"><span>${esc(t("cl.quota"))}</span>
          <div class="input-btn"><input type="number" data-field="quota_gb" id="c-quota" min="0" step="any" inputmode="decimal" placeholder="${esc(t("cl.no_limit"))}" value="${L.quota ? +(L.quota / 1024 ** 3).toFixed(3) : ""}">
            <select id="c-period" style="width:auto"><option value="month" ${L.period !== "total" ? "selected" : ""}>${esc(t("cl.per_month"))}</option><option value="total" ${L.period === "total" ? "selected" : ""}>${esc(t("cl.in_total"))}</option></select></div>
          <span class="hint">${esc(t("cl.quota_hint", { time: monthResetLocal() }))}</span></div>
      </div>
      <div class="row2">
        <label class="field"><span>${esc(t("cl.rate_down"))}</span>
          <input type="number" id="c-rd" min="0" step="any" inputmode="decimal" placeholder="${esc(t("cl.no_limit"))}" value="${L.rate_down || ""}"></label>
        <label class="field"><span>${esc(t("cl.rate_up"))}</span>
          <input type="number" id="c-ru" min="0" step="any" inputmode="decimal" placeholder="${esc(t("cl.no_limit"))}" value="${L.rate_up || ""}"></label>
      </div>
      <p class="small muted" style="margin:-6px 0 14px">${esc(t("cl.rate_hint"))}</p>
      <div class="manage-row">
        <div><b>${esc(t(c.enabled ? "cl.disable" : "cl.enable"))}</b><div class="small muted">${esc(t(c.enabled ? "cl.disable_hint" : "cl.enable_hint"))}</div></div>
        <button class="btn sm" id="c-toggle">${esc(t(c.enabled ? "cl.disable_btn" : "cl.enable_btn"))}</button>
      </div>
    </div>
  `, // «Удалить клиента» — внизу окна слева, как «Удалить правило» в окне правила (владелец, 2026-11-20); на узком
  // телефоне подпись переносится внутри кнопки, кнопки остаются в одной строке
  `<button class="btn danger left" id="c-delete">${esc(t("cl.delete"))}</button><button class="btn" data-close>${esc(t("btn.close"))}</button><button class="btn primary" id="c-save">${esc(t("btn.save"))}</button>`);

  const hostSel = $("#c-host");
  if (hostSel) hostSel.onchange = async () => {
    hostSel.disabled = true;
    try {
      const r = await api("PUT", "hosts/" + encodeURIComponent(pk), { host: hostSel.value });
      c.host = r.host; toast(t("cl.host_saved")); $("#c-host-warn").hidden = false; loadConnect(); refresh();
    } catch (e) { if (!(e instanceof AuthError)) toast(e.message, true); hostSel.value = c.host || ""; }
    hostSel.disabled = false;
  };
  let cpsChanged = false;           // маскировку меняли в этом окне: строка «понадобится новый конфиг» остаётся
  const loadCps = async () => {
    const box = $("#c-cps-box");
    let info;
    try { info = await api("GET", "cps"); } catch { return; }
    const cur = c.cps ? c.cps.preset : "server";
    // шаблон сервера — это и есть пункт «по умолчанию»: отдельно его не показываем
    // (кроме клиента, за которым он закреплён раньше, чтобы его выбор было видно)
    const srv = info.server_match;
    const srvLabel = srv ? t("cl.cps_server", { name: cpsName(srv) }) : t("cl.cps_server_custom");
    const presets = info.presets.filter((p) => p.id === cur || p.id !== srv);
    box.innerHTML = `
      <label class="field"><span>${esc(t("cl.cps"))}</span>
        <select id="c-cps"><option value="server" ${cur === "server" ? "selected" : ""}>${esc(srvLabel)}</option>
          ${presets.map((p) => `<option value="${p.id}" ${cur === p.id ? "selected" : ""}>${esc(cpsName(p.id))}</option>`).join("")}
          <option value="custom" ${cur === "custom" ? "selected" : ""}>${esc(t("cps.custom"))}</option></select>
        <span class="hint">${esc(t("cl.cps_hint"))}</span>
        <span class="hint warn-text" id="c-cps-warn" ${cpsChanged ? "" : "hidden"}>${esc(t("cl.need_config"))}</span></label>
      <div id="c-cps-custom" hidden></div>`;
    const sel = $("#c-cps"), custom = $("#c-cps-custom");
    const save = async (body) => {
      sel.disabled = true;
      try {
        const r = await api("PUT", "cps/" + encodeURIComponent(pk), body);
        c.cps = r.cps; toast(t("cl.cps_saved")); cpsChanged = true; $("#c-cps-warn").hidden = false; loadConnect(); refresh();
      } catch (e) { if (!(e instanceof AuthError)) toast(e.message, true); }
      sel.disabled = false;
    };
    const showCustom = () => {
      const start = c.cps && c.cps.preset === "custom" ? c.cps.values
        : c.cps ? (info.presets.find((p) => p.id === c.cps.preset) || {}).values || {} : info.server;
      custom.hidden = false;
      custom.innerHTML = cpsFields("cc", start) + `<div class="actions" style="margin:-4px 0 14px"><button class="btn sm primary" id="c-cps-apply">${esc(t("cl.cps_apply"))}</button></div>`;
      bindCpsSizes("cc");
      $("#c-cps-apply").onclick = () => {
        const values = {};
        CPS_KEYS.forEach((k) => { values[k] = $("#cc-" + k).value.trim(); });
        save({ preset: "custom", values });
      };
    };
    if (cur === "custom") showCustom();
    sel.onchange = () => {
      if (sel.value === "custom") { showCustom(); return; }
      custom.hidden = true;
      save({ preset: sel.value });
    };
  };
  const loadConnect = async () => {
    const box = $("#c-conn");
    if (!c.has_config) {
      box.innerHTML = `<div class="notice">${esc(t("cl.no_config"))}</div>`;
      return;
    }
    box.innerHTML = `<p class="muted">${esc(t("probe.checking"))}</p>`;
    try {
      const cfg = await api("GET", `users/${encodeURIComponent(pk)}/config`);
      box.innerHTML = `
        ${cfg.warn_host ? `<div class="notice warn">${esc(t("cl.warn_host"))}</div>` : ""}
        <div class="connect">
          <div class="qr-box">${qrImage(cfg.conf)}</div>
          <div class="connect-actions">
            <p class="small muted" style="margin-top:0">${esc(t("cl.qr_hint"))}</p>
            <button class="btn" id="c-dl">${esc(t("cl.download"))}</button>
            <button class="btn" id="c-link">${esc(t("cl.copy_link"))}</button>
            <button class="btn ghost" id="c-copy">${esc(t("cl.copy_conf"))}</button>
            <details class="small"><summary>${esc(t("cl.show_conf"))}</summary><pre class="code" dir="ltr">${esc(cfg.conf)}</pre></details>
          </div>
        </div>`;
      $("#c-dl").onclick = () => download(cfg.filename, cfg.conf);
      $("#c-link").onclick = () => copyText(cfg.link);
      $("#c-copy").onclick = () => copyText(cfg.conf);
    } catch (e) { box.innerHTML = `<p class="err">${esc(e.message)}</p>`; }
  };
  const showView = () => {
    $$("#c-view button").forEach((b) => b.setAttribute("aria-pressed", b.dataset.v === view));
    $$(".c-pane").forEach((el) => el.hidden = el.id !== "c-pane-" + view);
    $("#c-save").hidden = view === "connect";
    if (view === "connect" && !$("#c-pane-connect").dataset.loaded) {
      $("#c-pane-connect").dataset.loaded = 1;
      if (c.has_config) loadCps();
      loadConnect();
    }
  };
  $$("#c-view button").forEach((b) => b.onclick = () => { view = b.dataset.v; showView(); });

  // свои правила клиента — то же окно правила, что на «Маршрутизации» (1.23.0); «Готово» кладёт правило в черновик,
  // сохраняется всё кнопкой окна клиента. Списки, созданные в окне правила, — сразу на сервере: окно клиента закрыли
  // без сохранения — они удаляются (если не стоят в другом правиле)
  const newLists = [];
  $("#modal").addEventListener("close", () => dropNewLists(newLists.splice(0)), { once: true });
  const setRules = (next) => draft.rules.splice(0, draft.rules.length, ...next);
  const openOwn = (i) => ruleWindow(i === null ? { lists: [], outbound: "block", enabled: true, comment: "" } : draft.rules[i], {
    title: i === null ? t("rw.new") : t("rw.title"), okLabel: t("rw.done"), at: i === null ? draft.rules.length : i, pk,
    ok: (nr, made) => { setRules(withRule(draft.rules, i, nr)); newLists.push(...made); drawMode(); },
    del: i === null ? null : { i, fn: () => { draft.rules.splice(i, 1); drawMode(); } },
  });
  /* трафик клиента по правилам за месяц (1.24.0) — отдельным запросом при открытии окна: в опросе его нет */
  let ruleTr = null, ruleAt = {};
  const fillOwn = () => {
    $$("#modal [data-rbal-c]").forEach((el) => {
      // правило с балансировкой (1.24.0): на каком выходе клиент сейчас
      const u = upstreamById(ruleAt[el.dataset.rbalC]);
      el.textContent = u ? t("rbal.now", { exit: u.name }) : "";
    });
    if (!ruleTr) return;
    $$("#modal [data-rtr-c]").forEach((el) => {
      const html = ruleTrafficHtml(ruleTr[el.dataset.rtrC]);
      if (el.innerHTML !== html) el.innerHTML = html;
    });
  };
  api("GET", "rule-traffic/" + encodeURIComponent(pk)).then((r) => {
    ruleAt = r.assign || {};
    if (r.state === "ok") ruleTr = r.rules || {};
    fillOwn();
  }).catch(() => {});
  const elseLine = `<div class="small muted rule-else"><span aria-hidden="true">∗</span> ${esc(t("rt.else"))} · <span class="rule-tr" data-rtr-c="_d"></span></div>`;
  const drawMode = () => {
    $$("#c-mode button").forEach((b) => b.setAttribute("aria-pressed", b.dataset.v === draft.rules_mode));
    const box = $("#c-rules");
    if (draft.rules_mode === "inherit") {
      box.innerHTML = S.routing.rules.length ? rulesSummary(S.routing.rules, "c") + elseLine
        : `<p class="muted small">${esc(t("cl.no_global"))}</p>`;
      watchRules(box);
    } else {
      box.innerHTML = ruleRowsHtml(draft.rules, "c") + elseLine + `<button class="btn sm" type="button" id="c-rule-add" style="margin-top:8px">${esc(t("rw.add"))}</button>`;
      bindRuleRows(box, draft.rules, (next) => { setRules(next); drawMode(); }, openOwn);
      $("#c-rule-add").onclick = () => openOwn(null);
    }
    fillOwn();
  };
  $$("#c-mode button").forEach((b) => b.onclick = () => { draft.rules_mode = b.dataset.v; drawMode(); });
  drawMode();
  showView();

  $("#c-save").onclick = async () => {
    if (badNumber(["c-quota", "c-rd", "c-ru"])) return;
    const btn = $("#c-save");
    if (btn.disabled) return;                    // до трёх запросов подряд: второе нажатие — второй набор (П62)
    btn.disabled = true;
    try {
      const name = $("#c-name").value.trim();
      if (name && name !== c.name) await api("PUT", "users/" + encodeURIComponent(pk), { name });
      const exp = $("#c-exp").value ? Math.floor(new Date($("#c-exp").value + "T23:59:59").getTime() / 1000) : null;
      const q = $("#c-quota").value.trim();
      const per = $("#c-period").value;
      const oldQ = L.quota ? String(+(L.quota / 1024 ** 3).toFixed(3)) : "";
      const rd = $("#c-rd").value.trim(), ru = $("#c-ru").value.trim();
      if (exp !== (L.expires || null) || q !== oldQ || per !== (L.period || "month")
          || rd !== String(L.rate_down || "") || ru !== String(L.rate_up || "")) {
        const r = await api("PUT", "limits/" + encodeURIComponent(pk), { expires: exp, quota_gb: q === "" ? null : +q, period: per,
          rate_down: rd || null, rate_up: ru || null });
        if (r.enabled) toast(t("toast.client_enabled"));
      }
      const rr = await api("PUT", "clients/" + encodeURIComponent(pk), {
        outbound: $("#c-out").value, rules_mode: draft.rules_mode,
        rules: draft.rules_mode === "custom" ? draft.rules : [], note: $("#c-note").value.trim() });
      newLists.length = 0;                       // сохранены вместе с правилами клиента
      closeModal(); toast(t("toast.saved_applying")); reconnectToast(rr); refresh();
    } catch (e) { toast(e.message, true); markField(e, document.querySelector("dialog[open]")); }
    finally { btn.disabled = false; }
  };
  const cOut = $("#c-out");
  if (cOut) cOut.addEventListener("change", () => { $("#c-out-bind").innerHTML = bindHintHtml(cOut.value); });
  const reopen = async () => { await refresh(); editClient(pk, "connect"); };
  bindClientLinks(c, reopen);
  $("#c-toggle").onclick = async () => {
    try {
      await api("PUT", "users/" + encodeURIComponent(pk), { enabled: !c.enabled });
      closeModal(); toast(t(c.enabled ? "toast.client_disabled" : "toast.client_enabled")); refresh();
    } catch (e) { toast(e.message, true); }
  };
  $("#c-delete").onclick = async () => {
    if (!await ask(t("cl.delete_confirm", { name: c.name || c.ip }), { from: $("#c-delete"), ok: t("btn.delete"), danger: true })) return;
    try {
      await api("DELETE", "users/" + encodeURIComponent(pk));
      closeModal(); toast(t("toast.client_deleted")); refresh();
    } catch (e) { toast(e.message, true); }
  };
}

/* Личная ссылка и приглашение в бота — в «Подключении», под QR и кнопками (1.22.0). Обе — по одному ключу:
   есть с создания клиента, «Обновить» меняет обе сразу (прежние перестают работать); у клиентов до 1.22.0 без
   ссылки — «Создать». */
function clientLinks(c) {
  const ssh = S.panel && S.panel.access === "ssh";
  const has = !!c.share_url;
  const row = (title, hint, url, id) => `<div class="manage-row">
      <div style="min-width:0"><b>${esc(title)}</b><div class="small muted">${esc(hint)}</div>
        ${url ? `<div class="mono small share-url" dir="ltr">${esc(url)}</div>` : ""}</div>
      ${url ? `<div class="actions" style="flex:none"><button class="btn sm" id="${id}">${esc(t("btn.copy"))}</button></div>` : ""}
    </div>`;
  return `<div class="client-links">
    ${row(t("cl.share"), t(ssh ? "cl.share_ssh" : "cl.share_hint"), ssh ? null : c.share_url, "c-share-copy")}
    ${row(t("cl.bot_invite"), t(c.bot_url ? "cl.bot_hint" : "cl.bot_off"), c.bot_url, "c-bot-copy")}
    <div class="actions"><button class="btn sm" id="c-links-renew">${esc(t(has ? "cl.links_renew" : "cl.share_create"))}</button></div>
  </div>`;
}
function bindClientLinks(c, reopen) {
  const pk = c.public_key;
  const share = $("#c-share-copy"), bot = $("#c-bot-copy"), renew = $("#c-links-renew");
  if (share) share.onclick = () => copyText(c.share_url);
  if (bot) bot.onclick = () => copyText(c.bot_url);
  if (!renew) return;
  renew.onclick = async () => {
    if (c.share_url && !await ask(t("cl.links_renew_confirm"), { from: renew })) return;
    renew.disabled = true;
    try {
      await api("POST", (c.share_url ? "shares-renew/" : "shares/") + encodeURIComponent(pk));
      toast(t(c.share_url ? "cl.links_renewed" : "cl.links_created"));
      await reopen();
    } catch (e) { if (!(e instanceof AuthError)) toast(e.message, true); renew.disabled = false; }
  };
}
