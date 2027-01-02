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
function clientRowClick(e) {
  const tr = e.currentTarget, id = tr.dataset.pk;
  if (e.target.closest && e.target.closest("[data-exp]")) {      // стрелка — показать устройства клиента, а не открыть окно
    if (!openClients.delete(id)) openClients.add(id);
    render();
  } else if (tr.dataset.dev) editClient(id, "connect", id);
  else editClient(id);
}
const openClients = new Set();                  // клиенты, чьи устройства показаны строками
let clientProto = "";                           // кнопки над таблицей: протокол, чьи клиенты показаны; "" — все
/** протоколы, что есть у клиентов: кнопки над таблицей и пометки у имени — когда их два и больше (владелец 2026-12-23) */
const clientProtos = () => PROTO_ALL.filter((p) => S.clients.some((c) => (c.proto || "awg") === p));
/** «сервер выключен» у клиента или устройства, чьи серверы выключены все */
const srvOffTag = (devs) => (devs.every((d) => protoOff(d.proto)) ? `<span class="tag tag-warn">${esc(t("cl.srv_off"))}</span>` : "");
const protoTag = (p) => `<span class="tag">${PROTO_SHORT[p] || esc(p)}</span>`;

function viewClients() {
  clientParts = null;
  const head = `
    <div class="section-head">
      <div><h2>${esc(t("cl.title"))}</h2></div>
      <div class="add-row">
        ${S.clients.length ? `<input type="search" id="client-search" placeholder="${esc(t("cl.search"))}" style="max-width:240px">
          <select id="client-sort" aria-label="${esc(t("cl.sort"))}" style="width:auto">${CLIENT_SORTS.map((k) =>
            `<option value="${k}" ${k === clientSort ? "selected" : ""}>${esc(t("cl.sort_" + k))}</option>`).join("")}</select>` : ""}
        <button class="btn primary" id="add-client" ${serverMissing() || !S.target ? "disabled" : ""}>${esc(t("cl.add"))}</button>
      </div>
    </div>`;
  if (serverMissing()) return `<section class="section">${head}<div class="panel empty"><p>${esc(t("srv.missing"))}</p><button class="btn primary" data-goto="server">${esc(t("srv.create_title"))}</button></div></section>`;
  if (!S.clients.length) return `<section class="section">${head}<div class="panel empty"><p>${esc(t("cl.empty"))}</p></div></section>`;
  const protos = clientProtos(), many = protos.length > 1;
  if (!many || !protos.includes(clientProto)) clientProto = "";
  const rowList = sortedClients().flatMap((c) => clientRows(c, many));
  const rows = rowList.map((r) => r[1]).join("");
  const nSoon = people().filter(endingSoon).length;
  if (!nSoon) clientSoon = false;
  const soon = nSoon ? `<div class="soon-bar"><button type="button" class="btn sm" id="client-soon" aria-pressed="${clientSoon}">⏳ ${esc(t("cl.soon", { n: nSoon }))}</button></div>` : "";
  const filter = many ? protoSeg("cl-protos", "data-pick-proto", protos, clientProto, (p) => people().filter((c) => !p || c.ps.includes(p)).length) : "";
  const shell = `
  <section class="section">${head}${soon}${filter}
    <div class="panel"><table class="table responsive">
      <thead><tr><th>${esc(t("cl.col_name"))}</th><th>${esc(t("cl.col_ip"))}</th><th>${esc(t("cl.col_activity"))}</th><th>${esc(t("cl.col_month"))}</th><th>${esc(t("cl.col_exit"))}</th></tr></thead>
      <tbody id="cl-rows">${ROWS_MARK}</tbody>
    </table></div>
  </section>`;
  const html = shell.replace(ROWS_MARK, () => rows);
  clientParts = { shell, rows: rowList, order: rowList.map((r) => r[0]).join(","), html, banner: "" };
  return html;
}
/** Строки клиента в списке: [[ключ, html], …]. С одним устройством — одна, как была; из нескольких — его строка (сколько устройств,
    сколько в сети, трафик вместе) и, когда открыта стрелкой, строки устройств. many — у клиентов протоколов больше одного: пометки */
function clientRows(c, many) {
  const p = c.policy, d0 = c.devs[0], open = c.group && openClients.has(c.id);
  const exits = [...new Set(c.devs.map((d) => exitCell(d, p)))];       // выход один на все устройства; разный — у «По умолчанию» разных протоколов
  const tags = (c.group ? `<span class="tag">${esc(t("n.devices", { n: c.n }))}</span>` : many ? protoTag(d0.proto || "awg") : "")
    + (!c.enabled ? `<span class="tag tag-off">${esc(t("cl.disabled_tag"))}</span>` : "") + srvOffTag(c.devs) +
    (p.rules_mode === "custom" ? `<span class="tag">${esc(t("cl.custom_tag"))}</span>` : "") +
    (p.note ? `<span class="tag"><bdi>${esc(p.note)}</bdi></span>` : "") +
    (c.cps ? `<span class="tag" title="${esc(t("cl.cps"))}">${esc(cpsTag(c.cps))}</span>` : "") + limitTags(c);
  const find = [c.name, p.note, ...c.devs.flatMap((d) => [d.ip, d.device])].filter(Boolean).join(" ").toLowerCase();
  const chev = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true"><path d="M6 9l6 6 6-6"/></svg>`;
  const rows = [[c.id, `<tr class="click ${c.enabled ? "" : "row-off"}${c.group ? " cl-group" : ""}" ${endingSoon(c) ? 'data-soon="1"' : ""} data-pk="${esc(c.id)}" data-ps="${c.ps.join(" ")}" data-q="${esc(find)}">
      <td>${c.group ? `<button type="button" class="dev-exp" data-exp aria-expanded="${open}" aria-label="${esc(t("dv.title"))}">${chev}</button>` : ""}<span class="client-name"><bdi>${esc(c.name || t("cl.unnamed"))}</bdi></span>${tags}</td>
      <td data-m="${c.group ? "hide" : "sub"}" class="nowrap">${c.group ? "" : `<bdi>${esc(c.ip || "—")}</bdi>`}</td>
      <td data-m="sub" class="cl-act">${activityHtml(c)}</td>
      <td data-m="month" class="nowrap muted"><span class="m-label">${esc(t("ex.month"))}: </span>${trafficCell(c)}</td>
      <td data-m="right">${exits.length > 1 ? exits.map((x) => `<div class="cl-exit">${x}</div>`).join("") : exits[0]}</td>
    </tr>`]];
  for (const d of open ? c.devs : []) {
    rows.push([d.public_key, `<tr class="click dev-row ${d.enabled || d.wait ? "" : "row-off"}" data-pk="${esc(d.public_key)}" data-dev="${esc(c.id)}">
      <td><span class="client-name"><bdi>${esc(d.device || d.ip)}</bdi></span>${many ? protoTag(d.proto || "awg") : ""}${d.enabled || d.wait ? "" : `<span class="tag tag-off">${esc(t("cl.disabled_tag"))}</span>`}${srvOffTag([d])}${d.cps ? `<span class="tag" title="${esc(t("cl.cps"))}">${esc(cpsTag(d.cps))}</span>` : ""}</td>
      <td data-m="sub" class="nowrap"><bdi>${esc(d.ip || "—")}</bdi></td>
      <td data-m="sub" class="cl-act">${activityHtml({ ...d, devs: [d] })}</td>
      <td data-m="month" class="nowrap muted"><span class="m-label">${esc(t("ex.month"))}: </span>${esc(fmtBytes(monthBytes(d)))}</td>
      <td data-m="right">${exits.length > 1 ? exitCell(d, p) : ""}</td>
    </tr>`]);
  }
  return rows;
}
/** куда идёт устройство: чип выхода и под ним — «назначен вручную» или «балансировка» (и своя, #93) */
function exitCell(d, p) {
  const own = ownBal(p), wanted = p.outbound !== "inherit" && !own ? p.outbound : d.default;
  const note = p.outbound !== "inherit" && !(own && d.balanced) ? esc(t("cl.manual")) : d.balanced ? `⚖️ ${esc(t("cl.balanced"))}` : "";
  return effChip(d.effective, wanted, d.proto) + (note ? `<div class="small muted" style="margin-top:3px">${note}</div>` : "");
}
/** «в сети» (у клиента из устройств — сколько), когда был, и место под скорость сейчас — его заполняет fillSpeeds: строка не
    меняется на каждом опросе. Место — у каждого, кто в сети, и всегда одного размера (.cl-speed): скорость появилась — таблица не
    дёрнулась (#95). Кто не в сети — без него */
function activityHtml(c) {
  if (!c.enabled || c.devs.every((d) => protoOff(d.proto))) return `<span class="muted">—</span>`;
  const on = c.devs.filter(isOnline), last = lastSeen(c);
  const text = !on.length ? fmtAge(last ? S.now - last : null) : c.group ? t("dv.online", { n: on.length }) : t("cl.online");
  return `<span class="state"><span class="dot ${on.length ? "ok" : ""}"></span>${esc(text)}</span>`
    + (on.length ? `<span class="cl-speed small muted" data-speed="${esc(c.devs.map((d) => d.public_key).join(" "))}"></span>` : "");
}
const lastSeen = (c) => (c.enabled && Math.max(0, ...c.devs.map((d) => (d.live && d.live.handshake) || 0))) || 0;
/* Скорость клиентов сейчас (1.23.0): S.speeds приходит с каждым ответом опроса, и короткий ответ «ничего не
   изменилось» её тоже несёт — обновляются только эти места, не строки таблицы. «↓ к клиенту ↑ от клиента». */
function fillSpeeds() {
  const sp = (S && S.speeds) || {};
  $$("#main [data-speed]").forEach((el) => {
    // у клиента из устройств — вместе (ключи через пробел)
    const v = el.dataset.speed.split(" ").reduce((a, k) => (sp[k] ? [(a || [0, 0])[0] + sp[k][0], (a || [0, 0])[1] + sp[k][1]] : a), null);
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
  const list = [...people()];
  if (clientSort === "name") list.sort((a, b) => (a.name || "").localeCompare(b.name || "", LANG));
  else if (clientSort === "traffic") list.sort((a, b) => monthBytes(b) - monthBytes(a));
  else if (clientSort === "activity") list.sort((a, b) => lastSeen(b) - lastSeen(a));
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
  const one = (n) => fmtBytes(n).replace(/ /g, "\u00a0");       // «20 ГБ» — вместе, когда строка переносится (планшет)
  return `${esc(t("share.of", { used: one(used), limit: one(L.quota) }))}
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
  return `<span class="nowrap">↓ ${esc(fmtBytes(x[period + "_tx"]))}</span> <span class="nowrap">↑ ${esc(fmtBytes(x[period + "_rx"]))}</span>`;
}
function quotaSwitched(u) { return !!(u.enabled && u.over_quota && u.quota_action !== "notify"); }
// варианты «Когда лимит исчерпан»: уведомить, блокировать, напрямую, другие выходы (не сам)
function quotaOptions(u, ps) {
  const sel = u ? u.quota_action : "notify";
  const opts = [["notify", t("ex.qa_notify")], ["block", t("out.block")], ...directOptions(sel, ps)];   // «Напрямую — адрес»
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
  const gone = new Set();                       // строки устройств — вместе со строкой клиента
  $$("tr[data-q]").forEach((tr) => {
    tr.hidden = !!(q && !tr.dataset.q.includes(q)) || (clientSoon && !tr.dataset.soon) || !!(clientProto && !tr.dataset.ps.split(" ").includes(clientProto));
    if (tr.hidden) gone.add(tr.dataset.pk);
  });
  $$("tr[data-dev]").forEach((tr) => { tr.hidden = gone.has(tr.dataset.dev); });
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
  $$("#cl-protos [data-pick-proto]").forEach((b) => b.onclick = () => {
    clientProto = b.dataset.pickProto;
    $$("#cl-protos [data-pick-proto]").forEach((x) => x.setAttribute("aria-pressed", x === b));
    filterClients();
  });
  if ((clientSoon || clientProto) && s) filterClients();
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
  if (srvHold(name) || !leaveOk()) return;
  if (askDone) askDone(false);                  // вопрос в полосе сверху — о кнопке прежней вкладки
  if (tab === "server" && name !== "server") { SRV = null; srvDraft = null; }
  tab = name; history.replaceState(null, "", "#" + tab); render(); window.scrollTo(0, 0);
}
/** Уход с вкладки с несохранёнными правками маршрутизации или сервера: вкладка не меняется, полоса «Сохранить»
    загорается — «Сохраните или отмените изменения» (владелец 2026-11-27: окон браузера нет). */
function leaveOk() {
  const bar = tab === "routing" && routingDirty() ? $("#savebar") : tab === "server" && srvDirty() ? $("#s-bar")
    : tab === "system" && typedFields().length ? $("#sy-bar") : null;
  if (!bar) return true;
  bar.hidden = false;
  barLeave(bar);
  return false;
}

/** Свой адрес сервера в конфиге клиента (#37): «как у всех» и адреса с вкладки «Сервер».
 *  Выбора нет, пока у сервера один адрес. */
function hostSelect(id, cur, proto = "awg") {
  const socks = proto === "socks", ac = ((S.settings || {}).socks || {}).accept || {};
  if (socks && ac.internet === false && ac.local !== false) return "";       // одна «Из локальной сети»: в ссылке не входящий адрес, а local_hosts
  const H = ((S.hosts || {}).by_proto || {})[proto] || S.hosts || {}, choices = (H.choices || []).filter((h) => h !== H.default || (H.extra || []).includes(h) && inRec(h)[proto]);
  if (!choices.length && !cur) return "";
  const opts = [["", t("cl.host_default", { v: H.default || "—" })], ...choices.map((h) => [h, withPort(h, proto)])];       // со своим портом — вместе с ним (Р35)
  if (cur && !opts.some(([v]) => v === cur)) opts.push([cur, cur]);
  return `<label class="field"><span>${esc(t(socks ? "cl.link_host" : "cl.host"))}</span>
    <select id="${id}" dir="auto">${opts.map(([v, l]) => `<option value="${esc(v)}" ${v === cur ? "selected" : ""}>${esc(l)}</option>`).join("")}</select></label>`;
}
/** Подключение к прокси по частям — для программ, которые ссылку Telegram не понимают (Р28): [подпись, что копируется, что видно]. Пароль —
    точками, и на самой странице его нет */
const socksRows = (cfg) => [["cl.sx_server", cfg.at, cfg.at], ["cl.sx_login", cfg.login, cfg.login], ["cl.sx_pass", cfg.password, "•".repeat(20)],
  ["cl.sx_url", cfg.url, cfg.url.replace(/^(socks5h?:\/\/[^:@]*:)[^@]*@/, "$1••••@")]];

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

/** сколько секунд после «Сохранить» сервер ещё «подключается» к клиенту, а не «не может дозвониться»; dialAt — когда сохранили */
const DIAL_WAIT = 30, dialAt = new Map();
/** Окно клиента. id — его номер или ключ; dev — какое устройство показать в «Подключении» (ключ). Устройства (#88; этап 3.2,
    часть 3в): общее — выход, правила, срок, лимит, ссылка — в окне одно, своё у устройства — «Подключение» (выбор сверху) и окно
    устройства. Добавили, удалили, отделили — перерисовываются только эти места (reload): набранное в окне остаётся. bal — сразу
    выбрана «Балансировка» («Правила клиентов») */
function editClient(id, section = null, dev = null, bal = false) {
  let c = personOf(id);
  if (!c) return;
  const has = c.devs.some((d) => d.has_config);
  let d = c.devs.find((x) => x.public_key === dev) || c.devs.find((x) => x.enabled && x.has_config) || c.devs[0];
  const draft = { rules_mode: c.policy.rules_mode,
    rules: c.policy.rules_mode === "custom" ? structuredClone(c.policy.rules) : copyRules(S.routing.rules, c.ps) };
  const ownRules = () => (draft.rules_mode === "custom" ? JSON.stringify(draft.rules) : ""), rules0 = ownRules();
  let view = section || (has ? "connect" : "route");
  const L = c.limits || {}, out0 = clientOut(c.policy), note0 = c.policy.note || "";
  openModal(c.name || c.ip, `
    <p class="muted small" id="c-sub" style="margin-top:0"></p>
    <div class="seg seg-wide" id="c-view">
      <button type="button" data-v="connect">${esc(t("cl.v_connect"))}</button>
      <button type="button" data-v="route">${esc(t("cl.v_route"))}</button>
      <button type="button" data-v="manage">${esc(t("cl.v_manage"))}</button>
    </div>
    <div id="c-pane-connect" class="c-pane"><div id="c-devs"></div><div id="c-off"></div><div id="c-host-box"></div><div id="c-cps-box"></div><div id="c-conn"></div><div id="c-dial-row"></div>${clientLinks(c)}</div>
    <div id="c-pane-route" class="c-pane">
      <label class="field"><span>${esc(t("cl.default_exit"))}</span>
        <select id="c-out" data-field="outbound">${outOptions(out0, { inherit: inheritLabel(c.ps), balance: true, ps: c.ps })}</select>
        <span class="hint" id="c-out-bind">${bindHintHtml(out0)}</span>
      </label>
      ${balFields("c-bal", c.policy, c.ps)}
      <div class="field"><span>${esc(t("cl.rules"))}</span>
        <div class="seg" id="c-mode"><button type="button" data-v="inherit">${esc(t("cl.rules_global"))}</button><button type="button" data-v="custom">${esc(t("cl.rules_own"))}</button></div>
      </div>
      <div id="c-rules"></div>
      <label class="field" style="margin-top:14px"><span>${esc(t("cl.note"))}</span><input type="text" id="c-note" maxlength="120" value="${esc(c.policy.note)}"></label>
    </div>
    <div id="c-pane-manage" class="c-pane">
      <label class="field"><span>${esc(t("cl.name"))}</span><input type="text" id="c-name" maxlength="60" value="${esc(c.name)}"></label>
      <div class="field"><span>${esc(t("dv.title"))}</span><div id="c-devlist" class="dev-list"></div>
        <button type="button" class="btn sm" id="c-dev-add">+ ${esc(t("dv.add"))}</button></div>
      <div id="c-traffic"></div>
      <div class="row2">
        <label class="field"><span>${esc(t("cl.expires"))}</span>
          <input type="date" id="c-exp" value="${esc(L.expires ? isoDay(L.expires) : "")}"></label>
        <div class="field"><span>${esc(t("cl.quota"))}</span>
          <div class="input-btn"><input type="text" data-field="quota_gb" id="c-quota" inputmode="decimal" autocomplete="off" placeholder="${esc(t("cl.no_limit"))}" value="${L.quota ? +(L.quota / 1024 ** 3).toFixed(3) : ""}">
            <select id="c-period" style="width:auto"><option value="month" ${L.period !== "total" ? "selected" : ""}>${esc(t("cl.per_month"))}</option><option value="total" ${L.period === "total" ? "selected" : ""}>${esc(t("cl.in_total"))}</option></select></div>
          <span class="hint">${esc(t("cl.quota_hint", { time: monthResetLocal() }))}</span></div>
      </div>
      <div class="row2">
        <label class="field"><span>${esc(t("cl.rate_down"))}</span>
          <input type="text" data-field="rate_down" id="c-rd" inputmode="decimal" autocomplete="off" placeholder="${esc(t("cl.no_limit"))}" value="${L.rate_down || ""}"></label>
        <label class="field"><span>${esc(t("cl.rate_up"))}</span>
          <input type="text" data-field="rate_up" id="c-ru" inputmode="decimal" autocomplete="off" placeholder="${esc(t("cl.no_limit"))}" value="${L.rate_up || ""}"></label>
      </div>
      <div class="manage-row">
        <div><b>${esc(t(c.enabled ? "cl.disable" : "cl.enable"))}</b></div>
        <button class="btn sm" id="c-toggle">${esc(t(c.enabled ? "cl.disable_btn" : "cl.enable_btn"))}</button>
      </div>
    </div>
  `, // «Удалить клиента» — внизу окна слева, как «Удалить правило» в окне правила (владелец, 2026-11-20); на узком
  // телефоне подпись переносится внутри кнопки, кнопки остаются в одной строке
  `<button class="btn danger left" id="c-delete">${esc(t("cl.delete"))}</button><button class="btn" data-close>${esc(t("btn.close"))}</button><button class="btn primary" id="c-save">${esc(t("btn.save"))}</button>`);

  /* ---- устройства: строка сверху, выбор в «Подключении», список в «Управлении» */
  const drawDevs = () => {
    const off = (x) => (x.enabled || x.wait ? "" : ` · <span class="err">${esc(t("cl.disabled_tag"))}</span>`);
    const full = c.n >= DEVICES_MAX;
    $("#c-dev-add").hidden = full;
    $("#c-sub").innerHTML = c.group ? off(c).replace(" · ", "") : devLine(c.devs[0]) + off(c);
    $("#c-sub").hidden = !$("#c-sub").innerHTML;
    $("#c-devs").innerHTML = !c.group ? "" : `<div class="dev-chips">${c.devs.map((x, i) => `<button type="button" class="dev-chip" data-dv="${i}" aria-pressed="${x === d}"><span class="dot ${isOnline(x) ? "ok" : ""}"></span><bdi>${esc(x.device || x.ip)}</bdi></button>`).join("")}${full ? "" : `<button type="button" class="dev-chip dev-more" id="c-dev-plus" aria-label="${esc(t("dv.add"))}">+</button>`}</div>
      <p class="muted small" style="margin:0 0 12px">${devLine(d, false)}${c.enabled ? off(d) : ""}</p>`;
    $$("#c-devs [data-dv]").forEach((b) => b.onclick = () => { d = c.devs[+b.dataset.dv]; drawDevs(); drawConnect(); });
    if ($("#c-dev-plus")) $("#c-dev-plus").onclick = addDev;
    $("#c-devlist").innerHTML = c.devs.map((x, i) => deviceRowHtml(c, x, i)).join("");
    $$("#c-devlist [data-dv]").forEach((b) => b.onclick = () => deviceWindow(c, c.devs[+b.dataset.dv], reload));
    $("#c-traffic").innerHTML = trafficHtml(c);
  };
  const addDev = () => addDeviceWindow(c, reload);
  $("#c-dev-add").onclick = addDev;
  /** устройства поменялись: состояние заново и только их места в окне. next — какое показать; gone — ключ, который ушёл от клиента;
      relink — чьи логин или пароль прокси сменили: QR-код и ссылка на экране — уже новые */
  const reload = async ({ next = null, gone = null, relink = null } = {}) => {
    const was = d.public_key, keys = [next, ...c.devs.map((x) => x.public_key)].filter((k) => k && k !== gone);
    await refresh();
    const now = keys.map(personOf).find(Boolean);          // по устройствам: номер у клиента появляется и пропадает
    if (!now) { closeModal(); return; }
    c = now;
    d = c.devs.find((x) => x.public_key === (next || d.public_key)) || c.devs[0];
    const opt = $('#c-out option[value="inherit"]');
    if (opt) opt.textContent = inheritLabel(c.ps);
    drawDevs();
    drawLinks();
    if (!$("#c-pane-connect").dataset.loaded) return;
    if (d.public_key !== was) drawConnect();     // то же устройство — его поля и набранное в них остаются
    else if (relink === was) loadConnect();
  };

  /* ---- «Подключение» показанного устройства. Ответ, пришедший, когда уже смотрят другое, не рисуется */
  const shown = (my) => my.public_key === d.public_key;
  const cpsChanged = new Set();       // чью маскировку меняли в этом окне: строка «понадобится новый конфиг» остаётся
  const loadHost = () => {
    const my = d, box = $("#c-host-box");
    box.innerHTML = hostSelect("c-host", my.host || "", my.proto || "awg");
    const sel = $("#c-host");
    if (!sel) return;
    sel.onchange = async () => {
      sel.disabled = true;
      try {
        const r = await api("PUT", "hosts/" + encodeURIComponent(my.public_key), { host: sel.value });
        my.host = r.host; toast(t("toast.settings_saved"));
        if (shown(my)) loadConnect();
        refresh();
      } catch (e) { if (!(e instanceof AuthError)) toast(e.message, true); sel.value = my.host || ""; }
      sel.disabled = false;
    };
  };
  const loadCps = async () => {
    const my = d, box = $("#c-cps-box");
    // маскировка — только у AmneziaWG
    if (!my.has_config || (my.proto || "awg") !== "awg") { box.innerHTML = ""; return; }
    let info;
    try { info = await api("GET", "cps"); } catch { return; }
    if (!shown(my)) return;
    const cur = my.cps ? my.cps.preset : "server";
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
        <span class="field-warn" id="c-cps-warn" ${cpsChanged.has(my.public_key) ? "" : "hidden"}>${esc(t("cl.need_config"))}</span></label>
      <div id="c-cps-custom" hidden></div>`;
    const sel = $("#c-cps"), custom = $("#c-cps-custom");
    const save = async (body) => {
      sel.disabled = true;
      try {
        const r = await api("PUT", "cps/" + encodeURIComponent(my.public_key), body);
        my.cps = r.cps; cpsChanged.add(my.public_key); toast(t("toast.settings_saved"));
        if (shown(my)) { $("#c-cps-warn").hidden = false; loadConnect(); }
        refresh();
      } catch (e) { if (!(e instanceof AuthError)) toast(e.message, true); }
      sel.disabled = false;
    };
    const showCustom = () => {
      const start = my.cps && my.cps.preset === "custom" ? my.cps.values
        : my.cps ? (info.presets.find((p) => p.id === my.cps.preset) || {}).values || {} : info.server;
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
    const my = d, box = $("#c-conn");
    if (!my.has_config) {
      box.innerHTML = `<div class="notice">${esc(t("cl.no_config"))}</div>`;
      return;
    }
    box.innerHTML = `<p class="muted">${esc(t("probe.checking"))}</p>`;
    try {
      const cfg = await api("GET", `users/${encodeURIComponent(my.public_key)}/config`);
      if (!shown(my)) return;
      if (my.proto === "socks") { drawSocks(my, cfg); return; }
      box.innerHTML = `
        ${cfg.warn_host ? `<div class="notice warn">${esc(t("cl.warn_host"))}</div>` : ""}
        <div class="connect">
          <div class="qr-box">${qrImage(cfg.conf)}</div>
          <div class="connect-actions">
            <button class="btn" id="c-dl">${esc(t("cl.download"))}</button>
            ${cfg.link ? `<button class="btn" id="c-link">${esc(t("cl.copy_link"))}</button>` : ""}
            <button class="btn ghost" id="c-copy">${esc(t("cl.copy_conf"))}</button>
            <details class="small"><summary>${esc(t("cl.show_conf"))}</summary><pre class="code" dir="ltr">${esc(cfg.conf)}</pre></details>
          </div>
        </div>`;
      $("#c-dl").onclick = () => download(cfg.filename, cfg.conf);
      if (cfg.link) $("#c-link").onclick = () => copyText(cfg.link);
      $("#c-copy").onclick = () => copyText(cfg.conf);
    } catch (e) { if (shown(my)) box.innerHTML = `<p class="err">${esc(e.message)}</p>`; }
  };
  /* пользователь SOCKS5 (Р28; этап 3.2, часть 5): QR и ссылка для Telegram, то же по частям, «Новый пароль» */
  const drawSocks = (my, cfg) => {
    const box = $("#c-conn"), rows = socksRows(cfg);
    drawLinkHost(my, cfg);
    box.innerHTML = `
      ${cfg.warn_host ? `<div class="notice warn">${esc(t("cl.warn_host"))}</div>` : ""}
      <div class="connect">
        <div class="qr-box">${qrImage(cfg.link)}</div>
        <div class="connect-actions">
          <button class="btn" id="c-link">${esc(t("cl.copy_tg"))}</button>
          <div class="sx-rows">${rows.map(([k, , show], i) => `<div><span><span class="small muted">${esc(t(k))}</span><bdi class="mono" dir="ltr">${esc(show)}</bdi></span><button type="button" class="btn sm" data-sx="${i}" aria-label="${esc(t("btn.copy"))}: ${esc(t(k))}">${esc(t("btn.copy"))}</button></div>`).join("")}</div>
          <div class="sx-new"><button type="button" class="btn sm" id="c-pass">${esc(t("cl.sx_new"))}</button></div>
        </div>
      </div>`;
    $("#c-link").onclick = () => copyText(cfg.link);
    $$("#c-conn [data-sx]").forEach((b) => b.onclick = () => copyText(rows[+b.dataset.sx][1]));
    $("#c-pass").onclick = async () => {
      const btn = $("#c-pass");
      if (!await ask(t("cl.sx_ask"), { from: btn })) return;
      btn.disabled = true;
      try {
        await api("POST", "socks-password/" + encodeURIComponent(my.public_key), {});
        if (shown(my)) loadConnect();
      } catch (e) { if (!(e instanceof AuthError)) toast(e.message, true); btn.disabled = false; }
    };
  };
  /* «Адрес в ссылке»: одна «Из локальной сети» — снаружи порт закрыт, и в ссылке 127.0.0.1 (программы на самом сервере) или адрес сервера в
     его локальной сети. Сохраняется сразу, как входящий адрес: он на том же месте, и QR-код под ним — уже с новым */
  const drawLinkHost = (my, cfg) => {
    const box = $("#c-host-box"), hosts = cfg.local_hosts || [];
    if (hosts.length < 2) { if ($("#c-lhost")) box.innerHTML = ""; return; }
    if (!$("#c-lhost")) {
      box.innerHTML = `<label class="field"><span>${esc(t("cl.link_host"))}</span><select id="c-lhost">${hosts.map((h) => `<option value="${esc(h)}">${esc(h)}</option>`).join("")}</select></label>`;
      $("#c-lhost").onchange = async (e) => {
        const sel = e.target;
        sel.disabled = true;
        try {
          await api("PUT", "socks-host/" + encodeURIComponent(my.public_key), { host: sel.value });
          toast(t("toast.settings_saved"));
          if (shown(my)) await loadConnect();
        } catch (err) { if (!(err instanceof AuthError)) toast(err.message, true); if (shown(my)) await loadConnect(); }
        sel.disabled = false;
      };
    }
    $("#c-lhost").value = cfg.server;
  };
  /* сервер показанного устройства выключен: конфиг выдаётся и так (его можно отправить заранее), рядом — «Включить» */
  const drawOff = () => {
    const p = d.proto || "awg", box = $("#c-off");
    box.innerHTML = protoOff(p) ? `<div class="notice warn srv-off"><span>${esc(t("cl.server_off", { proto: PROTO_TITLE[p] }))}</span><button type="button" class="btn sm" id="c-turn">${esc(t("cl.enable_btn"))}</button></div>` : "";
    if (!$("#c-turn")) return;
    $("#c-turn").onclick = async () => {
      const btn = $("#c-turn");
      btn.disabled = true;
      btn.textContent = t("status.starting");
      try {
        await api("PUT", "server", p === "awg" ? { awg_on: true } : { [p]: { on: true } });
        for (let i = 0; i < SRV_WAIT && btn.isConnected; i++) {          // секунды: контейнер или служба, интерфейс, правила
          await refresh();
          if (((S || {}).servers || {})[p] === "on") break;
          await new Promise((r) => setTimeout(r, 1000));
        }
        if (!btn.isConnected) return;
        if ((S.servers || {})[p] !== "on") toast(t("srv.no_" + p), true);
        await reload();
      } catch (e) { if (!(e instanceof AuthError)) toast(e.message, true); }
      if (btn.isConnected) drawOff();
    };
  };
  /* «Сервер сам подключается к этому клиенту» — у каждого устройства VPN своё; набранное держится, пока окно открыто, и при выборе другого
     устройства. «Сохранить» в «Подключении» видна, когда есть что сохранять */
  const dials = new Map();
  const dialOf = (x) => dials.get(x.public_key) || { on: !!x.dial, to: x.dial ? x.dial.to : "" };
  const dialWas = (x) => (x.dial ? x.dial.to : "");
  const dialWant = (v) => (v.on ? v.to.trim() : "");
  const dialPort = (s) => (s.match(/:(\d+)$/) || [])[1] || "";
  const dialed = () => c.devs.filter((x) => dials.has(x.public_key) && (dialOf(x).on !== !!x.dial || dialWant(dialOf(x)) !== dialWas(x)));
  const drawDial = () => {
    const my = d, box = $("#c-dial-row");
    if ((my.proto || "awg") === "socks" || !my.has_config) { box.innerHTML = ""; showSave(); return; }
    const v = dialOf(my);
    box.innerHTML = dialFields("c-dial", v, true) + `<div id="c-dial-state" class="small dial-state"></div>`;
    const typed = () => {
      dials.set(my.public_key, v);
      // в конфиге клиента от звонка только порт (ListenPort) и то, что адреса сервера в нём нет: сменился один адрес — конфиг прежний
      $("#c-dial-warn").hidden = !v.on || !!my.dial && dialPort(v.to.trim()) === dialPort(dialWas(my));
      $("#c-dial-back").hidden = v.on || !my.dial;
      drawDialState();
      showSave();
    };
    bindDial("c-dial", v, typed);
    if (dials.has(my.public_key)) typed(); else drawDialState();
  };
  /* дозвонился ли: по тому, что панель знает сейчас, — окно живёт на своём состоянии, а новое ждёт в pendingS */
  const drawDialState = () => {
    const el = $("#c-dial-state"), now = pendingS || S, row = now.clients.find((x) => x.public_key === d.public_key);
    if (!el) return;
    const on = row && row.dial && row.enabled && !protoOff(row.proto) && dialWant(dialOf(d)) === dialWas(d);
    const age = on && row.dial.called ? now.now - row.dial.called : null;
    const [dot, text] = age !== null && age < 180 ? ["ok", t("cl.dial_ok", { ago: fmtAge(age) })]
      : Date.now() - (dialAt.get(d.public_key) || 0) < DIAL_WAIT * 1000 ? ["", t("st.connecting")] : ["bad", t("cl.dial_no")];
    el.innerHTML = on ? `<span class="dot ${dot}"></span> ${esc(text)}` : "";
  };
  const dialTick = setInterval(() => ($("#c-dial-state") ? drawDialState() : 0), 2000);
  $("#modal").addEventListener("close", () => clearInterval(dialTick), { once: true });
  const showSave = () => { $("#c-save").hidden = view === "connect" && !dialed().length; };
  const drawConnect = () => { $("#c-cps-box").innerHTML = ""; drawOff(); loadHost(); loadCps(); loadConnect(); drawDial(); };
  const showView = () => {
    $$("#c-view button").forEach((b) => b.setAttribute("aria-pressed", b.dataset.v === view));
    $$(".c-pane").forEach((el) => el.hidden = el.id !== "c-pane-" + view);
    showSave();
    if (view === "connect" && !$("#c-pane-connect").dataset.loaded) {
      $("#c-pane-connect").dataset.loaded = 1;
      drawConnect();
    }
  };
  $$("#c-view button").forEach((b) => b.onclick = () => { view = b.dataset.v; showView(); });
  drawDevs();

  // свои правила клиента — то же окно правила, что на «Маршрутизации» (1.23.0); «Готово» кладёт правило в черновик,
  // сохраняется всё кнопкой окна клиента. Списки, созданные в окне правила, — сразу на сервере: окно клиента закрыли
  // без сохранения — они удаляются (если не стоят в другом правиле)
  const newLists = [];
  $("#modal").addEventListener("close", () => dropNewLists(newLists.splice(0)), { once: true });
  const setRules = (next) => draft.rules.splice(0, draft.rules.length, ...next);
  const openOwn = (i) => ruleWindow(i === null ? { lists: [], outbound: "block", enabled: true, comment: "" } : draft.rules[i], {
    title: i === null ? t("rw.new") : t("rw.title"), okLabel: t("rw.done"), at: i === null ? draft.rules.length : i, pk: c.id,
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
  api("GET", "rule-traffic/" + encodeURIComponent(c.id)).then((r) => {
    ruleAt = r.assign || {};
    if (r.state === "ok") ruleTr = r.rules || {};
    fillOwn();
  }).catch(() => {});
  const elseLine = `<div class="small muted rule-else"><span aria-hidden="true">∗</span> ${esc(t("rt.else"))} · <span class="rule-tr" data-rtr-c="_d"></span></div>`;
  const drawMode = () => {
    $$("#c-mode button").forEach((b) => b.setAttribute("aria-pressed", b.dataset.v === draft.rules_mode));
    const box = $("#c-rules");
    if (draft.rules_mode === "inherit") {
      box.innerHTML = S.routing.rules.some((r) => ruleForAny(r, c.ps)) ? rulesSummary(S.routing.rules, "c", c.ps) + elseLine
        : `<p class="muted small">${esc(t("cl.no_global"))}</p>`;
      watchRules(box);
    } else {
      box.innerHTML = ruleRowsHtml(draft.rules, "c", "", c.ps) + elseLine + `<button class="btn sm" type="button" id="c-rule-add" style="margin-top:8px">${esc(t("rw.add"))}</button>`;
      bindRuleRows(box, draft.rules, (next) => { setRules(next); drawMode(); }, openOwn);
      $("#c-rule-add").onclick = () => openOwn(null);
    }
    fillOwn();
  };
  $$("#c-mode button").forEach((b) => b.onclick = () => { draft.rules_mode = b.dataset.v; drawMode(); });
  drawMode();
  showView();

  $("#c-save").onclick = async () => {
    const btn = $("#c-save");
    if (btn.disabled) return;                    // до трёх запросов подряд: второе нажатие — второй набор (П62)
    const way = pickedWay();
    if (!way) { view = "route"; showView(); toast(t("rbal.need"), true); return; }
    const calls = dialed(), blank = calls.find((x) => dialEmpty(dialOf(x)));
    if (blank) {
      d = blank; view = "connect"; drawDevs(); showView(); drawConnect();
      needText($("#c-dial"), "cl.bad_dial");
      return;
    }
    btn.disabled = true;
    try {
      for (const x of calls) {
        const to = dialWant(dialOf(x));
        await api("PUT", "dial/" + encodeURIComponent(x.public_key), { dial: to });
        dialAt.set(x.public_key, Date.now());
        x.dial = to ? { ...x.dial, to } : null;         // дальше что-то не сохранилось — окно остаётся, а это уже сохранено
      }
      const name = $("#c-name").value.trim();
      if (name && name !== c.name) await api("PUT", "users/" + encodeURIComponent(c.id), { name });
      // только то, что поменяли в этом окне: остальное тем временем могли сменить с телефона или ботом — «Блокировать», выход, срок (Я1а.05).
      // Срок, поставленный ботом, — с точностью до секунды, а поле — день: не меняли его — не трогать и срок (Я6б.05)
      const lim = {};
      const put = (key, val, was, send) => { if (val !== was) lim[key] = send; };
      const exp = $("#c-exp").value, q = $("#c-quota").value.trim(), per = $("#c-period").value, rd = $("#c-rd").value.trim(), ru = $("#c-ru").value.trim();
      put("expires", exp, L.expires ? isoDay(L.expires) : "", exp ? Math.floor(new Date(exp + "T23:59:59").getTime() / 1000) : null);
      put("quota_gb", q, L.quota ? String(+(L.quota / 1024 ** 3).toFixed(3)) : "", q || null);
      put("period", per, L.period || "month", per);
      put("rate_down", rd, String(L.rate_down || ""), rd || null);
      put("rate_up", ru, String(L.rate_up || ""), ru || null);
      if (Object.keys(lim).length) {
        const r = await api("PUT", "limits/" + encodeURIComponent(c.id), { who: c.id, ...lim });
        if (r.enabled) toast(t("toast.client_enabled"));
      }
      const note = $("#c-note").value.trim(), pol = {
        ...(JSON.stringify(way) !== way0 ? way : {}),
        ...(ownRules() !== rules0 ? { rules_mode: draft.rules_mode, rules: draft.rules_mode === "custom" ? draft.rules : [] } : {}),
        ...(note !== note0 ? { note } : {}) };
      if (Object.keys(pol).length) await api("PUT", "clients/" + encodeURIComponent(c.id), { who: c.id, ...pol });
      if (pol.rules) newLists.length = 0;        // сохранены вместе с правилами клиента
      closeModal(); toast(t("toast.saved_applying"));
      await refresh();
      if (calls.length) editClient(c.id, "connect", (calls.find(shown) || calls[0]).public_key);     // клиенту нужен новый конфиг — вот он
    } catch (e) { toast(e.message, true); markField(e, document.querySelector("dialog[open]")); }
    finally { btn.disabled = false; }
  };
  $("#c-out").addEventListener("change", (e) => {
    $("#c-bal").hidden = e.target.value !== "balance";
    $("#c-out-bind").innerHTML = bindHintHtml(e.target.value);
  });
  bindBalFields($("#c-bal"));
  // каким окно нарисовано: по нему «Сохранить» видит, что поменяли
  const pickedWay = () => clientWay($("#c-out").value, balPicked($("#c-bal")), $("#c-bal-fb").value), way0 = JSON.stringify(pickedWay());
  if (bal) { $("#c-out").value = "balance"; $("#c-bal").hidden = false; }
  const drawLinks = () => {
    const box = $("#modal .client-links");
    if (box) box.outerHTML = clientLinks(c);
    bindClientLinks(c, async () => { await refresh(); editClient(c.id, "connect", d.public_key); });
  };
  drawLinks();
  $("#c-toggle").onclick = async () => {
    try {
      await api("PUT", "users/" + encodeURIComponent(c.id), { enabled: !c.enabled });
      closeModal(); toast(t(c.enabled ? "toast.client_disabled" : "toast.client_enabled")); refresh();
    } catch (e) { toast(e.message, true); }
  };
  $("#c-delete").onclick = async () => {
    if (!await ask(t(c.group ? "dv.delete_all" : "cl.delete_confirm", { name: c.name || c.ip }), { from: $("#c-delete"), ok: t("btn.delete"), danger: true })) return;
    try {
      await api("DELETE", "users/" + encodeURIComponent(c.id));
      closeModal(); toast(t("toast.client_deleted")); refresh();
    } catch (e) { toast(e.message, true); }
  };
}
/** Выход клиента для PUT /api/clients: один выход — или своя балансировка (#93): выходы, «Если все выходы недоступны» и outbound —
    первый из них. null — балансировка выбрана, а выходов не отмечено */
function clientWay(out, ids, fb) {
  if (out !== "balance") return { outbound: out };
  return ids.length ? { outbound: "up:" + ids[0], balance: ids, balance_fb: fb } : null;
}

/* Личная ссылка и приглашение в бота — в «Подключении», под QR и кнопками (1.22.0). Обе — по одному ключу:
   есть с создания клиента, «Обновить» меняет обе сразу (прежние перестают работать); у клиентов до 1.22.0 без
   ссылки — «Создать». */
function clientLinks(c) {
  const ssh = S.panel && S.panel.access === "ssh";
  const has = !!c.share_url;
  const row = (title, hint, url, id) => `<div class="manage-row">
      <div style="min-width:0"><b>${esc(title)}</b>${hint ? `<div class="small muted">${esc(hint)}</div>` : ""}
        ${url ? `<div class="mono small share-url" dir="ltr">${esc(url)}</div>` : ""}</div>
      ${url ? `<div class="actions" style="flex:none"><button class="btn sm" id="${id}">${esc(t("btn.copy"))}</button></div>` : ""}
    </div>`;
  return `<div class="client-links">
    ${row(t("cl.share"), ssh ? t("cl.share_ssh") : "", ssh ? null : c.share_url, "c-share-copy")}
    ${row(t("cl.bot_invite"), c.bot_url ? "" : t("cl.bot_off"), c.bot_url, "c-bot-copy")}
    <div class="actions"><button class="btn sm" id="c-links-renew">${esc(t(has ? "cl.links_renew" : "cl.share_create"))}</button></div>
  </div>`;
}
function bindClientLinks(c, reopen) {
  const pk = c.id;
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
