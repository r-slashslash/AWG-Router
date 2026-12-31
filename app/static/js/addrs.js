// Адреса сервера (1.25.0): «Напрямую — адрес» в выборе выхода, поля вкладки «Сервер», блок «Адреса сервера» на
// «Маршрутизации» и его окна (входящий адрес — галочки клиентов, исходящий — галочки мест «Напрямую» и выходов).
"use strict";

/* ================================================================ общее */
const isDirect = (v) => v === "direct" || (typeof v === "string" && v.startsWith("direct@"));
/** основной исходящий адрес мест протоколов ps (нет — всех включённых): "" — адрес системы, null — у них он разный, и
    «Напрямую» там у каждого своё (этап 3.1, Ч2б.03). Выключенный протокол не в счёт, как и у сервера (srcaddr.in_play) */
function mainOf(ps) {
  const A = S.addrs || {}, on = shownProtos();
  const its = (ps || on).filter((p) => on.includes(p));
  const seen = new Set((its.length ? its : [ps.includes("awg") ? "awg" : ps[0]]).map((p) => (A.mains || {})[p] || ""));
  return seen.size > 1 ? null : [...seen][0];
}
/** чей основной исходящий адрес — key (IPv4 или system): включённые протоколы */
const mainFor = (key) => shownProtos().filter((p) => (((S.addrs || {}).mains || {})[p] || "system") === key);
/** исходящие адреса для выбора выхода: [{v, ip, state}], основной первым (ip null — у каждого протокола свой); пусто — адрес
    один (просто «Напрямую») */
function directAddrs(ps) {
  const A = S.addrs || {}, sys = (A.system || {}).ip || "";
  const extra = (A.out || []).filter((x) => x.state !== "bad");
  if (!extra.length) return [];
  const main = mainOf(ps);
  const st = (ip) => (extra.find((x) => x.ip === ip) || {}).state || "checking";
  const out = [{ v: "direct", ip: main === null ? null : main || sys, state: main ? st(main) : "ok" }];
  if (main !== "") out.push({ v: "direct@system", ip: sys, state: "ok" });
  for (const x of extra) if (x.ip !== main) out.push({ v: "direct@" + x.ip, ip: x.ip, state: x.state });
  return out;
}
/** адрес «Напрямую» (direct — основной, direct@system — адрес системы) → IP для показа; null — у каждого протокола свой */
function addrOf(v, ps) {
  const A = S.addrs || {};
  const a = !v || v === "direct" ? mainOf(ps) : v.slice(7);
  return a === "system" || a === "" ? ((A.system || {}).ip || "") : a;
}
/** «Напрямую»; когда исходящих адресов два и больше — «Напрямую — 198.51.100.7» или «Напрямую — основной адрес» */
function directName(v, ps) {
  if (!directAddrs(ps).length && (v === "direct" || v === "direct@system")) return t("out.direct");
  const ip = addrOf(v, ps);
  return ip === null ? t("out.direct_main") : t("out.direct_at", { addr: ip || "?" });
}
/** один и тот же путь: «Напрямую» и «Напрямую — основной адрес» — одно и то же */
function sameOut(a, b, ps) {
  return isDirect(a) && isDirect(b) ? addrOf(a, ps) === addrOf(b, ps) : a === b;
}
/** пункты «Напрямую» для outOptions: основной первым; неработающий — серый, «не работает» */
function directOptions(selected, ps) {
  const list = directAddrs(ps);
  if (!list.length) return [["direct", t("out.direct"), false]];
  const out = list.map((x) => [x.v, directName(x.v, ps) + (x.state === "failed" ? " — " + t("out.addr_down") : ""),
    x.state === "failed" && !sameOut(x.v, selected, ps)]);
  // выбран адрес, который так и не заработал (его нет в списке): показать его, а не молча «основной»
  if (typeof selected === "string" && selected.startsWith("direct@") && !list.some((x) => sameOut(x.v, selected, ps)))
    out.push([selected, t("out.direct_at", { addr: addrOf(selected) }) + " — " + t("out.addr_down"), false]);
  return out;
}
/** подсказка под выбором выхода через другой сервер: с какого адреса он подключается (адрес там не выбирается) */
function bindHintHtml(v) {
  if (typeof v !== "string" || !v.startsWith("up:") || !directAddrs().length) return "";
  const u = upstreamById(v.slice(3));
  if (!u || u.inside) return "";                                       // сервер во внутренней сети: подключается через неё (#70)
  const ip = addrOf(u.bind ? "direct@" + u.bind : "direct", ["awg"]);      // выходы подключаются с основного адреса AmneziaWG
  return th("addr.exit_from", { name: `<bdi>${esc(u.name)}</bdi>`, addr: `<bdi dir="ltr">${esc(ip)}</bdi>` });
}
/** «Сайты видят 203.0.113.5 · Германия» (lc — с маленькой буквы, внутри фразы) */
function seesHtml(seen, cc, lc = false) {
  if (!seen) return "";
  const c = cc ? " · " + esc(countryName(cc.toLowerCase())) : "";
  return `${th(lc ? "addr.sees_lc" : "addr.sees", { ip: `<bdi dir="ltr">${esc(seen)}</bdi>` })}${c}`;
}
/** состояние входящего адреса — строкой (окно входящего адреса); порт адреса не открыт — «Работает» не говорим: у порта своя красная строка.
    Причины нет (панель перезапустилась) — просто «Не работает» */
function inState(h) {
  const A = S.addrs || {};
  if (!/^[\d.]+$/.test(h)) return { cls: "muted", key: h.includes(":") ? "ra.in_v6" : "ra.in_domain" };
  const x = (A.in || []).find((o) => o.ip === h) || (A.out || []).find((o) => o.ip === h)
    || (h === (A.system || {}).ip || h === (A.system || {}).seen ? { state: "ok" } : null);
  if (x && x.cloud) return { cls: "muted", key: "ra.in_cloud" };          // сам сервер в облаке: внешних адресов в его системе нет
  if (!x || x.state === "checking") return { cls: "muted", key: "addr.checking" };
  if (x.state === "ok" || x.inside) return Object.keys(inRec(h).err || {}).length ? null : { cls: "ok-text", key: "ra.in_ok", dot: "ok" };
  return { cls: "bad-text", key: x.error ? "ra.in_bad" : "ra.in_down", dot: "bad", error: x.error };
}
/** «Подключаться с адреса» в окне выхода: основной первым (пусто), затем остальные исходящие адреса */
function bindOptions(cur) {
  return directAddrs(["awg"]).map((x, i) => {
    const v = i === 0 ? "" : x.v === "direct@system" ? "system" : x.ip;
    const sel = (cur || "") === v || (i === 0 && cur && addrOf("direct@" + cur) === x.ip);
    return `<option value="${esc(v)}" ${sel ? "selected" : ""} ${x.state === "failed" && !sel ? "disabled" : ""}>${esc(x.ip + (x.state === "failed" ? " — " + t("out.addr_down") : ""))}</option>`;
  }).join("");
}

/* ================================================================ вкладка «Сервер» */
/** входящие адреса для выбора: найденные IPv4 и IPv6 машины, дополнительные выбранного протокола и выбранный сейчас (у каждого
    протокола свои списки, С10) */
function inChoices() {
  const A = SRV.addrs || {}, V = srvView(), out = [];
  const add = (v) => { if (v && !out.includes(v)) out.push(v); };
  add(A.v4);
  (A.v6 || []).forEach(add);
  (V.extra_hosts || []).forEach(add);
  add(V.client_host);
  return out;
}
function inOptions() {
  const cur = srvView().client_host || "";
  return inChoices().map((v) => `<option value="${esc(v)}" ${v === cur ? "selected" : ""}>${esc(v)}</option>`).join("");
}
/** исходящие адреса для выбора основного: адрес системы и дополнительные выбранного протокола, которые работали (на машине —
    адреса всех протоколов, S.addrs.out; основной у протокола — только из своего списка, srcaddr.out_hosts_of) */
function outMainOptions() {
  const A = S.addrs || {}, V = srvView(), cur = V.out_main || "", sys = (A.system || {}).ip || "", mine = V.out_hosts || [];
  const opts = [["", sys || "—"]];
  for (const x of A.out || []) if ((x.state !== "bad" && mine.includes(x.ip)) || x.ip === cur) opts.push([x.ip, x.ip]);
  return opts.map(([v, l]) => `<option value="${esc(v)}" ${v === cur ? "selected" : ""}>${esc(l)}</option>`).join("");
}
/** IPv4 из частной сети — как srcaddr.PRIVATE_NETS */
function privateIp(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/.exec(ip || ""), a = m && +m[1], b = m && +m[2];
  return !!m && (a === 10 || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b < 128));
}
/** строка «адрес — что с ним» под полем дополнительных адресов */
function addrLine(x, out) {
  const ip = `<bdi dir="ltr">${esc(x.ip)}</bdi>`;
  if (!out && x.cloud) return `<div class="small addr-st muted">• ${th("addr.st_cloud", { ip })}</div>`;
  const err = esc(x.error ? tm(x.error) : "—");
  if (x.state === "ok" || (!out && x.inside)) {
    const s = out ? th("addr.st_works", { ip, sees: seesHtml(x.seen, x.cc, true) })
      : th("addr.st_here", { ip }) + (x.inside ? ` · ${esc(t("addr.st_inside"))}` : "");
    return `<div class="small addr-st ok">✓ ${s}</div>`;
  }
  if (!out && (x.state === "failed" || x.state === "bad")) return `<div class="small addr-st bad">✕ ${th(x.error ? "addr.st_in_bad" : "addr.st_in_down", { ip, error: err })}</div>`;
  if (x.state === "failed") return `<div class="small addr-st bad">✕ ${th("addr.st_failed", { ip, error: err })}</div>`;
  if (x.state === "bad") return `<div class="small addr-st bad">✕ ${th(x.removed ? "addr.st_bad" : "addr.st_bad_here", { ip, error: err })}</div>${
    privateIp(x.ip) ? `<div class="small addr-st muted">${esc(t("addr.out_inside_hint"))}</div>` : ""}`;
  return `<div class="small addr-st muted">… ${th("addr.st_checking", { ip })}</div>`;
}
/** состояния входящих (kind "in") или исходящих ("out") адресов — опрос обновляет их (drawAddrStatus) */
function addrStatusHtml(kind) {
  const A = S.addrs || {};
  const lines = [];
  if (kind === "in") {
    // только дополнительные: IP — есть ли он на сервере (адрес и исходящий — его проверка), домен и IPv6 — как есть; «это другой сервер»
    // панель не ставит и не проверяет (этап 4, Р36)
    for (const h of (SRV && srvView().extra_hosts) || []) {
      if (inRec(h).relay) { lines.push(`<div class="small addr-st muted">• ${th("addr.st_relay", { ip: `<bdi dir="ltr">${esc(h)}</bdi>` })}</div>`); continue; }
      const x = (A.in || []).find((o) => o.ip === h) || (A.out || []).find((o) => o.ip === h);
      const ip = `<bdi dir="ltr">${esc(h)}</bdi>`;
      // адрес на месте, а его порт у этого протокола не открыт: через него не подключиться — о порте и строка
      if (x && (x.state === "ok" || x.inside) && (inRec(h).err || {})[srvProto]) { lines.push(`<div class="small addr-st bad">✕ ${ip} — ${esc(portDown(h, srvProto))}</div>`); continue; }
      if (x) { lines.push(addrLine(x, false)); continue; }
      const key = h.includes(":") ? "addr.st_v6" : /^[\d.]+$/.test(h) ? "addr.st_checking" : "addr.st_domain";
      lines.push(`<div class="small addr-st muted">${key === "addr.st_checking" ? "…" : "•"} ${th(key, { ip })}</div>`);
    }
  } else {
    const mine = (SRV && srvView().out_hosts) || [];
    (A.out || []).filter((x) => mine.includes(x.ip)).forEach((x) => lines.push(addrLine(x, true)));
  }
  return `<div id="addr-st-${kind}" class="addr-sts">${lines.join("")}</div>`;
}
/** опрос: строки состояния адресов на вкладке «Сервер» (поля не трогаются) */
function drawAddrStatus() {
  for (const kind of ["in", "out"]) {
    const el = $("#addr-st-" + kind);
    if (!el) continue;
    const tpl = document.createElement("template");
    tpl.innerHTML = addrStatusHtml(kind).trim();
    const fresh = tpl.content.firstElementChild;
    if (fresh && fresh.outerHTML !== el.outerHTML) el.replaceWith(fresh);
  }
  const sees = $("#s-out-sees");
  if (sees) sees.innerHTML = outMainSees($("#s-out-main") ? $("#s-out-main").value : "");
}
/** «Сайты видят …» под выбором основного исходящего адреса */
function outMainSees(v) {
  const A = S.addrs || {};
  const x = v ? (A.out || []).find((o) => o.ip === v) : { ...(A.system || {}), state: "ok" };
  if (!x) return "";
  if (x.state === "failed") return `<span class="bad-text">${esc(t("ra.down"))}</span>`;
  return x.seen ? `<span class="ok-text">${seesHtml(x.seen, x.cc)}</span>` : "";
}
/** адреса выбранного протокола (С10: свои списки; в систему — адреса всех): ошибка у поля — srvField (wg.extra_hosts). Входящий
    адрес SOCKS5 — в ссылке для Telegram и на личной странице, а не в конфиге (Р26) */
function srvAddrFields() {
  const V = srvView();
  return `
    <label class="field"><span>${esc(t("srv.in_host"))}</span><select data-field="${srvField("client_host")}" id="s-in">${inOptions()}</select>
      <span class="hint" id="s-in-hint">${clientHostHint(V.client_host)}</span></label>
    <label class="field"><span>${esc(t("srv.in_extra"))}</span><input type="text" data-field="${srvField("extra_hosts")}" id="s-extra" dir="ltr" value="${esc((V.extra_hosts || []).join(", "))}">${addrStatusHtml("in")}</label>
    <label class="field"><span>${esc(t("srv.out_host"))}</span><select data-field="${srvField("out_main")}" id="s-out-main">${outMainOptions()}</select>
      <span class="small" id="s-out-sees">${outMainSees(V.out_main || "")}</span></label>
    <label class="field"><span>${esc(t("srv.out_extra"))}</span><input type="text" data-field="${srvField("out_hosts")}" id="s-out" dir="ltr" value="${esc((V.out_hosts || []).join(", "))}">
      <span class="hint">${esc(t("srv.out_extra_hint"))}</span>${addrStatusHtml("out")}</label>`;
}
/** Что сервер скажет перед сохранением адресов (в полосе «Сохранить»): что переедет на новый основной, что стоит на
    убранном, кому новый конфиг. Абзацы — через пустую строку. */
function addrConfirmText(c) {
  const parts = [];
  const more = (n, shown) => (n > shown ? " " + t("ra.more", { n: n - shown }) : "");
  if (c.moved) parts.push(t("addr.confirm_move", { from: c.from === "system" ? addrOf("direct@system") : c.from,
    to: c.to === "system" ? addrOf("direct@system") : c.to, where: tm(c.moved) + more(c.moved_n, c.moved.length) }));
  if (c.removed) parts.push(t("addr.confirm_removed", { where: tm(c.removed) + more(c.removed_n, c.removed.length) }));
  if (c.clients) parts.push(t("addr.confirm_clients", { where: tm(c.clients) + more(c.clients_n, c.clients.length) }));
  // «DNS на сервере»: сервер DNS своим способом не отвечает — DoH или DoT не умеет (Л2.05), сертификат не его, запись с именем молчит
  // (#96); без имён клиенты, только если не отвечает ни один
  if (c.dns_enc) {
    const by = new Map();
    for (const x of c.dns_enc) {
      const k = (x.cert ? "srv.confirm_dns_cert" : "srv.confirm_dns_enc") + " " + x.mode;
      by.set(k, [...(by.get(k) || []), x.server]);
    }
    const said = [...by].map(([k, addrs]) => {
      const [key, mode] = k.split(" ");
      return t(key, { addrs: addrs.join(sep("list")), mode: t("srv.pdns_mode_" + mode) });
    });
    parts.push([...said, ...(c.dns_rest ? [] : [t("srv.confirm_dns_none")]), t("srv.confirm_dns_save")].join(" "));
  }
  return parts.join("\n\n");
}

/* ================================================================ «Маршрутизация» → «Адреса сервера» */
function addrCount(n) { return n ? t("ra.in_count", { n }) : t("ra.in_nobody"); }
/* Свои порты дополнительных входящих адресов и «это другой сервер» (этап 4, Р31–Р38): S.hosts.ports — {адрес: {awg, wg, relay, err}};
   нет записи — порты сервера */
const inRec = (h) => ((S.hosts || {}).ports || {})[h] || {};
const inOf = (p) => ((S.hosts || {}).by_proto || {})[p] || {};
/** адрес в конфиге клиента протокола p, которому его выбрали: со своим портом — вместе с ним */
const withPort = (h, p) => (inRec(h)[p] ? hostPort(h, inRec(h)[p]) : h);
/** Входящие адреса включённых протоколов: [{host, main, ps — чьи}], основные первыми. Дополнительным бывает и тот же IP, что основной, — со
    своим портом (Р33): у его клиентов адрес выбран (c.host), у клиентов основного — нет. Адрес панели, если он не тот же, — тоже среди них */
function inEnds() {
  const out = [];
  const put = (host, main, p) => {
    if (!host) return;
    const x = out.find((e) => e.host === host && e.main === main);
    if (x) x.ps.push(p); else out.push({ host, main, ps: [p] });
  };
  shownProtos().forEach((p) => put(inOf(p).default, true, p));
  shownProtos().forEach((p) => new Set([...(inOf(p).choices || []).filter((h) => h !== inOf(p).default), ...(inOf(p).extra || [])]).forEach((h) => put(h, false, p)));
  return out;
}
/** выбранный клиенту адрес; null — основной (и когда выбрали его же, а второй карточки у него нет) */
function ownEnd(c) {
  const H = inOf(c.proto || "awg");
  return c.host && (c.host !== H.default || (H.extra || []).includes(c.host)) ? c.host : null;
}
const endHas = (e, c) => e.ps.includes(c.proto || "awg") && ownEnd(c) === (e.main ? null : e.host);
/** куда пересылать с другого сервера: основной адрес протокола; если «другой сервер» он сам — адрес этого сервера */
function homeOf(p) {
  const sys = (S.addrs || {}).system || {}, h = inOf(p).default;
  return h && !inRec(h).relay ? h : sys.seen || sys.ip || "";
}
/** почему порт не открыт; «Порт 443 уже занят …» говорит всё само */
function portDown(h, p) {
  const x = inRec(h).err[p];
  return x.$t === "srv.port_busy" ? tm(x) : t("ra.port_down", { port: inRec(h)[p], error: tm(x) });
}
function serverAddrsHtml() {
  const A = S.addrs || {};
  if (!S.hosts) return "";
  const ends = inEnds(), mains = ends.filter((e) => e.main).length, many = shownProtos().length > 1;
  const chev = `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true" class="chev"><path d="M9 6l6 6-6 6"/></svg>`;
  const inCards = ends.map((e) => {
    const h = e.host, R = inRec(h);
    const who = S.clients.filter((c) => endHas(e, c)), n = new Set(who.map((c) => c.client || c.public_key)).size;   // адрес — у устройства, счёт — по людям
    const names = e.main ? "" : who.map((c) => c.name || c.ip).slice(0, 4).join(sep("list")) + (who.length > 4 ? " " + t("ra.more", { n: who.length - 4 }) : "");
    const dom = !/^[\d.]+$/.test(h) && !h.includes(":");
    const pills = [e.main ? (mains > 1 ? t("ref.of_proto", { what: t("ra.main"), proto: protoNames(e.ps) }) : t("ra.main")) : "",
      R.relay ? t("ra.relay_pill") : dom ? t("ra.domain") : ""].filter(Boolean).map((x) => ` <span class="pill">${esc(x)}</span>`).join("");
    // порты — только свои (Р34): порт сервера виден на «Сервере»
    const ps = e.main ? [] : e.ps.filter((p) => R[p]), errs = ps.filter((p) => (R.err || {})[p]);
    const ports = ps.map((p) => `<span class="addr-port">${esc(many ? t("ra.port_line", { proto: PROTO_TITLE[p], port: R[p] }) : t("ra.port_only", { port: R[p] }))}</span>`).join(" · ");
    return `<button type="button" class="panel addr-card ${errs.length ? "down" : ""}" data-addr-in="${esc(h)}" data-main="${e.main ? 1 : ""}">
      <span class="addr-main"><span><b dir="ltr" class="mono">${esc(h)}</b>${pills}</span>
        ${errs.map((p) => `<span class="small bad-text"><span class="dot bad"></span>${esc(portDown(h, p))}</span>`).join("")}
        <span class="small muted">${esc(names ? t("ra.in_with", { count: addrCount(n), names }) : addrCount(n))}</span>
        ${ports ? `<span class="small muted">${ports}</span>` : ""}</span>${chev}</button>`;
  }).join("");
  const outs = [{ ip: (A.system || {}).ip || "", key: "system", state: "ok", seen: (A.system || {}).seen, cc: (A.system || {}).cc },
    ...(A.out || []).filter((x) => x.state !== "bad").map((x) => ({ ...x, key: x.ip }))];
  // основной — у протоколов он бывает разным (этап 3.1): тогда с именами тех, чей он
  const mainPill = (key) => {
    const ps = mainFor(key);
    return ps.length ? ` <span class="pill">${esc(mainOf() === null ? t("ref.of_proto", { what: t("ra.main"), proto: protoNames(ps) }) : t("ra.main"))}</span>` : "";
  };
  const outCards = (A.out || []).length ? outs.map((x) => {
    const u = (A.uses || {})[x.key] || { direct: [], direct_n: 0, exits: [] };
    const where = [];
    if (u.direct_n) where.push(t("ra.direct_where", { where: tm(u.direct) + (u.direct_n > u.direct.length ? " " + t("ra.more", { n: u.direct_n - u.direct.length }) : "") }));
    if (u.exits.length) where.push(t("ra.exits_from", { n: u.exits.length, names: u.exits.join(sep("list")) }));
    if (A.own_src && x.key === A.own_src) where.push(t("ref.own_src"));
    const down = x.state === "failed";
    return `<button type="button" class="panel addr-card ${down ? "down" : ""}" data-addr-out="${esc(x.key)}">
      <span class="addr-main"><span><b dir="ltr" class="mono">${esc(x.ip || "—")}</b>${mainPill(x.key)}</span>
        <span class="small ${down ? "bad-text" : x.state === "ok" ? "ok-text" : "muted"}"><span class="dot ${down ? "bad" : x.state === "ok" ? "ok" : ""}"></span>${down ? esc(t("ra.down")) : seesHtml(x.seen, x.cc) || esc(t("addr.checking"))}</span>
        ${where.length ? `<span class="small muted">${esc(where.join(" · "))}</span>` : ""}</span>${chev}</button>`;
  }).join("") : `<p class="muted small" style="margin:0">${esc(t("ra.out_none"))}</p>`;
  return `<section class="section" id="ra-sec">
    <div class="section-head"><div><h2>${esc(t("ra.title"))}</h2></div></div>
    <div class="addr-grp small muted">${esc(t("ra.in"))}</div><div class="addr-cards">${inCards}</div>
    <div class="addr-grp small muted">${esc(t("ra.out"))}</div><div class="addr-cards">${outCards}</div>
  </section>`;
}
/** опрос: блок «Адреса сервера» — по новому состоянию (адрес перестал работать, клиента перенесли) */
function drawServerAddrs() {
  const el = $("#ra-sec");
  if (!el) return;
  const tpl = document.createElement("template");
  tpl.innerHTML = serverAddrsHtml().trim();
  const fresh = tpl.content.firstElementChild;
  if (fresh && fresh.outerHTML !== el.outerHTML) { el.replaceWith(fresh); bindServerAddrs(); }
}
function bindServerAddrs() {
  $$("[data-addr-in]").forEach((b) => b.onclick = () => openAddrIn(b.dataset.addrIn, !!b.dataset.main));
  $$("[data-addr-out]").forEach((b) => b.onclick = () => openAddrOut(b.dataset.addrOut));
}
/** окно входящего адреса: галочка — клиент подключается к нему (адрес в его конфиге), снятая — к основному. У дополнительного — свои порты и
    «это другой сервер»; main — карточка основного (дополнительным бывает тот же IP) */
function openAddrIn(h, main) {
  const e = inEnds().find((x) => x.host === h && x.main === main);
  if (!e) return;                                                     // адрес убрали, пока смотрели
  const R = inRec(h), many = shownProtos().length > 1, listed = (p) => (inOf(p).extra || []).includes(h);
  const extra = main ? [] : e.ps.filter(listed), vpn = extra.filter((p) => p !== "socks");
  // «другой сервер» — кроме адреса, который и так стоит на этом сам, не панелью (Р32; то же проверяет ServerManager.in_ports)
  const st = [...((S.addrs || {}).in || []), ...((S.addrs || {}).out || [])].find((o) => o.ip === h) || {};
  const here = PROTO_ALL.some((p) => inOf(p).default === h) || (st.state === "ok" && !st.ours);
  const rows = S.clients.filter((c) => e.ps.includes(c.proto || "awg")).map((c) => {
    const p = c.proto || "awg", on = endHas(e, c), cur = c.host ? withPort(c.host, p) : inOf(p).default;
    return `<label class="check addr-row" data-q="${esc(((c.name || "") + " " + (c.ip || "")).toLowerCase())}"><input type="checkbox" data-pk="${esc(c.public_key)}" ${on ? "checked" : ""} ${main && on ? "disabled" : ""}>
      <span><span><bdi>${esc(c.name || c.ip)}</bdi>${many ? " " + protoTag(p) : ""} <span class="muted small" dir="ltr">${esc(c.ip || "")}</span></span>${on ? "" : `<span class="small muted addr-now">${th("ra.now", { addr: `<bdi dir="ltr">${esc(cur || "—")}</bdi>` })}</span>`}</span></label>`;
  }).join("");
  const s = inState(h);
  const port = (p) => `<label class="field"><span>${esc(many ? t("ra.port_of", { proto: PROTO_TITLE[p] }) : t("srv.port"))}</span>
      <input type="text" data-field="ports.${p}" data-port="${p}" dir="ltr" inputmode="numeric" maxlength="5" autocomplete="off" placeholder="${esc(inOf(p).port || "")}" value="${esc(R[p] || "")}">
      ${(R.err || {})[p] ? `<span class="small bad-text">${esc(portDown(h, p))}</span>` : ""}
      ${homeOf(p) && inOf(p).port ? `<span class="hint" data-relay-to ${R.relay ? "" : "hidden"}>${th("ra.relay_hint", { to: `<bdi dir="ltr" class="mono">${esc(hostPort(homeOf(p), inOf(p).port))}</bdi>` })}</span>` : ""}</label>`;
  const body = `<div class="addr-head"><b dir="ltr" class="mono">${esc(h)}</b>
      ${s ? `<div class="small ${s.cls}" id="ra-state" ${R.relay ? "hidden" : ""}>${s.dot ? `<span class="dot ${s.dot}"></span>` : ""}${esc(t(s.key, { error: s.error ? tm(s.error) : "" }))}</div>` : ""}</div>
    ${extra.length && (R.relay || !here) ? `<div class="field"><label class="check"><input type="checkbox" data-field="relay" id="ra-relay" ${R.relay ? "checked" : ""}><span>${esc(t("ra.relay"))}</span></label></div>` : ""}
    ${vpn.length ? `<div class="${vpn.length > 1 ? "row2" : ""}">${vpn.map(port).join("")}</div>` : ""}
    <label class="field"><span>${esc(t("ra.find"))}</span><input type="search" id="ra-q" placeholder="${esc(t("ra.find_ph"))}"></label>
    <div id="ra-rows">${rows || `<p class="muted small">${esc(t("cl.empty"))}</p>`}</div>`;
  // менять нечего (все галочки серые, портов и «пересылки» нет) — одна кнопка «Закрыть» (Я11а.32)
  const idle = !vpn.length && !/data-field="relay"/.test(body) && !/data-pk="[^"]*" (?:checked)? (?!disabled)>/.test(body);
  openModal(t("ra.in_title"), body, idle ? `<button class="btn" data-close>${esc(t("btn.close"))}</button>`
    : `<button class="btn ghost" data-close>${esc(t("btn.cancel"))}</button><button class="btn primary" id="ra-ok">${esc(t("btn.save"))}</button>`);
  if ($("#ra-relay")) $("#ra-relay").onchange = () => {
    const away = $("#ra-relay").checked;
    $$("[data-relay-to]").forEach((x) => { x.hidden = !away; });
    if ($("#ra-state")) $("#ra-state").hidden = away;
  };
  $$("[data-port]").forEach((x) => { x.oninput = () => { x.value = x.value.replace(/\D/g, ""); }; });
  $("#ra-q").oninput = (ev) => {
    const q = ev.target.value.trim().toLowerCase();
    $$("#ra-rows [data-q]").forEach((r) => { r.hidden = q && !r.dataset.q.includes(q); });
  };
  if (idle) return;
  $("#ra-ok").onclick = async () => {
    // клиенты, которых в окне нет, а адрес им выбран: выключенного протокола и того, у кого этот адрес — на другой карточке. Кого в запросе нет, с
    // того адрес снимается
    const kept = S.clients.filter((c) => !e.ps.includes(c.proto || "awg") && ownEnd(c) === h).map((c) => c.public_key);
    const req = { host: h, main, clients: [...$$("#ra-rows input[data-pk]").filter((i) => i.checked).map((i) => i.dataset.pk), ...kept] };
    if (vpn.length) {
      // порт выключенного протокола в окне не виден — вернуть его как был: чего в запросе нет, того у адреса больше нет
      req.ports = Object.fromEntries(PROTO_ALL.filter((p) => R[p]).map((p) => [p, R[p]]));
      $$("[data-port]").forEach((x) => { req.ports[x.dataset.port] = x.value.trim(); });
    }
    if ($("#ra-relay")) req.relay = $("#ra-relay").checked;
    $("#ra-ok").disabled = true;
    try {
      await api("PUT", "addr-in", req);
      closeModal();
      toast(t("toast.settings_saved"));
      refresh();
    } catch (x) { toast(x.message, true); markField(x, $("#modal")); $("#ra-ok").disabled = false; }
  };
}
/** окно исходящего адреса: «Напрямую» у каждого свой адрес; выход через другой сервер — один адрес на выход */
async function openAddrOut(key) {
  let P;
  try { P = await api("GET", "addr-places"); } catch (e) { toast(e.message, true); return; }
  const A = S.addrs || {};
  const x = key === "system" ? { ip: (A.system || {}).ip, ...(A.system || {}), state: "ok" } : (A.out || []).find((o) => o.ip === key) || { ip: key };
  const isMain = key === (P.main || "system");
  const ipOf = (a) => (a === "system" ? (A.system || {}).ip || "" : a);
  const row = (attr, id, label, cur, onKey, extra = "", main = false, fixed = false) => {
    const on = cur === key;
    // «Напрямую» у клиентов разных протоколов — с разных адресов (этап 3.1): одним адресом место не подписать
    const where = main ? esc(t("ra.from_main")) : on ? th(onKey, { addr: `<bdi dir="ltr">${esc(ipOf(key))}</bdi>` }) : th("ra.now_from", { addr: `<bdi dir="ltr">${esc(ipOf(cur))}</bdi>` });
    return `<label class="check addr-row"><input type="checkbox" ${attr}="${esc(id)}" ${on ? "checked" : ""} ${fixed || (isMain && on) ? "disabled" : ""}>
      <span>${label}<span class="small muted addr-now">${where}${extra}</span></span></label>`;
  };
  const direct = P.direct.map((p) => row("data-place", p.key, esc(tm(p.label)), p.addr, "ra.from", "", p.mains)).join("");
  const exits = P.exits.map((u) => row("data-exit", u.id, `<bdi>${esc(u.name)}</bdi>`, u.addr, "ra.exit_from",
    u.refs.length ? ` · ${esc(tm(u.refs))}` : "", false, u.inside)).join("");       // во внутреннюю сеть — всегда с адреса системы (#70)
  const down = x.state === "failed";
  const body = `<div class="addr-head"><b dir="ltr" class="mono">${esc(x.ip || "—")}</b>
      <div class="small ${down ? "bad-text" : x.state === "ok" ? "ok-text" : "muted"}"><span class="dot ${down ? "bad" : x.state === "ok" ? "ok" : ""}"></span>${down ? esc(t("ra.down"))
        : x.state === "ok" ? th("ra.works", { sees: seesHtml(x.seen, x.cc, true) }) : esc(t("addr.checking"))}</div></div>
    <p class="small muted">${esc(t("ra.out_text"))}</p>
    <div class="addr-grp small muted">${esc(t("ra.g_direct"))}</div>
    <div id="ra-direct">${direct || `<p class="muted small">${esc(t("ra.none_direct"))}</p>`}</div>
    <div class="addr-grp small muted">${esc(t("ra.g_exits"))}</div>
    <div id="ra-exits">${exits || `<p class="muted small">${esc(t("ra.none_exits"))}</p>`}</div>`;
  openModal(t("ra.out_title"), body, `<button class="btn ghost" data-close>${esc(t("btn.cancel"))}</button><button class="btn primary" id="ra-ok">${esc(t("btn.save"))}</button>`);
  $("#ra-ok").onclick = async () => {
    const pick = (sel, attr) => $$(sel).filter((i) => i.checked).map((i) => i.getAttribute(attr));
    $("#ra-ok").disabled = true;
    try {
      await api("PUT", "addr-out", { addr: key, direct: pick("#ra-direct input[data-place]", "data-place"),
        exits: pick("#ra-exits input[data-exit]", "data-exit") });
      closeModal();
      toast(t("toast.settings_saved"));
      refresh();
    } catch (e) { toast(e.message, true); $("#ra-ok").disabled = false; }
  };
}

/* ================================================================ «Система» → «Доступ к панели» */
/** «Адрес панели» и «С какого адреса выходит сам сервер» */
function panelAddrFields() {
  const P = S.panel || {}, T = P.tls || {}, A = S.addrs || {};
  const host = (P.access !== "ssh" && T.host) || P.ip || "";
  const fell = A.own_src && A.own_now && A.own_now !== A.own_src;
  return `<label class="field"><span>${esc(t("sy.panel_host"))}</span><input type="text" id="sy-host" data-field="tls_domain public_host" dir="ltr" autocomplete="off" spellcheck="false" value="${esc(host)}" data-orig="${esc(host)}">
      <span class="hint">${esc(t("sy.panel_host_hint"))}</span></label>
    <label class="field"><span>${esc(t("sy.own_src"))}</span><select id="sy-own" data-field="own_src">${ownSrcOptions()}</select>
      ${fell ? `<span class="field-warn" id="sy-own-fell">${th("sy.own_fell", { addr: `<bdi dir="ltr">${esc(A.own_now)}</bdi>` })}</span>` : ""}</label>
    <div class="actions" id="sy-addr-bar" hidden><button class="btn sm primary" id="sy-addr-save">${esc(t("btn.save"))}</button></div>`;
}
function bindPanelAddr() {
  const host = $("#sy-host"), own = $("#sy-own");
  if (!host || !own) return;
  const own0 = (S.addrs || {}).own_src || "";
  const dirty = () => { $("#sy-addr-bar").hidden = host.value.trim() === host.dataset.orig && own.value === own0; };
  host.oninput = dirty; own.onchange = dirty;
  const save = async (force = false) => {
    const P = S.panel || {}, T = P.tls || {}, btn = $("#sy-addr-save");
    btn.disabled = true;
    try {
      if (own.value !== own0) await api("PUT", "settings", { own_src: own.value });
      const h = host.value.trim();
      if (h !== host.dataset.orig) {
        const pub = P.access !== "ssh" && (T.mode === "letsencrypt" || T.mode === "selfsigned");
        if (!pub) await api("PUT", "server", { public_host: h });
        else {
          // тот же запрос, что и «Домен и сертификат»: способ и файлы сертификата прежние, меняется только адрес
          const r = await api("PUT", "tls", { domain: h, source: T.source || "letsencrypt", cert: T.cert || "", key: T.key || "",
            challenge: T.challenge || "http", cf_token: "", force });
          if (r.confirm) {
            btn.disabled = false;
            if (await ask(tm(r.confirm), { from: btn, ok: t("tls.dns_force"), warn: true })) return save(true);
            return;
          }
          if (r.warn) toast(tm(r.warn), true);
          else if (r.url && r.url !== P.url) toast(t("tls.moved", { url: r.url }));
          if (r.web && r.web.kind !== "none") webModal(r.web);
        }
      }
      toast(t("toast.settings_saved"));
      refreshKeep(btn);
    } catch (e) { toast(e.message, true); markField(e, $("#main")); btn.disabled = false; }
  };
  $("#sy-addr-save").onclick = () => save(false);
}
function ownSrcOptions() {
  const A = S.addrs || {}, cur = A.own_src || "", sys = (A.system || {}).ip || "";
  const opts = [["", t("sy.own_system", { addr: sys || "—" })]];
  for (const x of A.out || []) if (x.state === "ok" || x.ip === cur) opts.push([x.ip, x.ip + (x.state === "ok" ? "" : " — " + t("out.addr_down"))]);
  return opts.map(([v, l]) => `<option value="${esc(v)}" ${v === cur ? "selected" : ""}>${esc(l)}</option>`).join("");
}
