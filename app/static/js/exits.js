// Вкладка «Выходы»: карточки выходов и окно выхода (AmneziaWG и SOCKS5).
"use strict";

/* ================================================================ выходы */
const hostOf = (ep) => ((/^\[?(.+?)\]?:\d+$/.exec((ep || "").trim()) || [])[1] || "").toLowerCase();
/** клиент, который подключён сейчас с адреса этого сервера (ip) и чей трафик идёт в его же выход id (card — уже идёт, в окне — пойдёт и «как у всех»): может
    быть, это сам сервер. Два сервера — выходы друг друга, и трафик пойдёт по кругу: интернета нет ни у кого, а обе панели зелёные (Я11б.15).
    Двое и больше с одного адреса — дом или офис за роутером, а не сервер. Сервер, вписанный именем, виден только на карточке: его адрес знает
    панель */
function loopClient(ip, id, card) {
  const here = (d) => isOnline(d) && hostOf(d.live.endpoint) === ip, at = ip ? people().filter((c) => c.devs.some(here)) : [];
  if (at.length !== 1) return null;
  const p = at[0].policy, own = clientOut(p);
  const into = (d) => (d.balance.on ? !d.balance.skip.includes(id) : d.default === "up:" + id);
  const back = own === "balance" ? p.balance.includes(id) : own !== "inherit" ? own === "up:" + id : !card || at[0].devs.some((d) => here(d) && into(defOf(d.proto || "awg")));
  return back ? at[0] : null;
}
function loopHtml(u) {
  const who = u.enabled && loopClient(hostOf((u.health || {}).endpoint || u.endpoint), u.id, true);
  return who ? `<div class="small warn-text">${esc(t("ex.loop", { name: who.name || who.ip }))}</div>` : "";
}
/** вид выхода, как пометка на карточке: awg, wg, socks; конфиг не разобрался — "" (он виден только во «Все») */
const exitProto = (u) => (u.kind === "socks5" ? "socks" : u.version ? "awg" : u.config_error ? "" : "wg");
let exitKind = "";                              // кнопки над карточками (Р41): вид, чьи выходы показаны; "" — все
let exitIds = null;                             // какие выходы уже показаны
function viewExits() {
  // кнопки — когда видов два и больше; появился выход другого вида (добавили здесь или в другой вкладке) — «Все», он виден сразу
  const kinds = PROTO_ALL.filter((p) => S.upstreams.some((u) => exitProto(u) === p));
  const fresh = exitIds && S.upstreams.some((u) => !exitIds.has(u.id) && exitProto(u) !== exitKind);
  exitIds = new Set(S.upstreams.map((u) => u.id));
  if (kinds.length < 2 || !kinds.includes(exitKind) || fresh) exitKind = "";
  const filter = kinds.length > 1 ? protoSeg("ex-kinds", "data-pick-kind", kinds, exitKind, (p) => S.upstreams.filter((u) => !p || exitProto(u) === p).length) : "";
  const cards = S.upstreams.filter((u) => !exitKind || exitProto(u) === exitKind).map((u) => {
    const h = u.health || {};
    const rev = !!u.listen_port;                    // обратный выход (PR #71): его сервер звонит сюда сам
    let st = stateBadge(u);
    if (u.enabled && h.healthy && !quotaSwitched(u)) st = `<span class="state"><span class="dot ok"></span>${esc(u.kind === "socks5" ? t("ex.working_socks", { ms: h.latency_ms ?? "?" }) : t(rev ? "ex.working_rev" : "ex.working", { ago: fmtAge(h.handshake_age) }))}</span>`;
    // SOCKS5 — ошибка проверки прокси, AmneziaWG — «на связи, но трафик за выходом не проходит» (Л3.11)
    else if (u.enabled && h.error && h.state !== "error") st += ` <span class="small warn-text">${esc(tm(h.error))}</span>`;
    else if (u.enabled && h.state === "error") st = `<span class="state"><span class="dot bad"></span>${esc(tm(h.error) || t("st.error"))}</span>`;
    else if (u.enabled && h.handshake_age) st += ` <span class="muted small">${esc(t(rev ? "ex.last_call" : "ex.last_handshake", { ago: fmtAge(h.handshake_age) }))}</span>`;
    // прокси без UDP (Л3.14): выход рабочий (TCP идёт), но без «DNS на сервере» у клиентов не находятся имена сайтов
    if (u.enabled && u.kind === "socks5" && h.healthy && h.udp === false) st += `<div class="small warn-text">${esc(t(S.settings.panel_dns ? "ex.no_udp" : "ex.no_udp_dns"))}</div>`;
    const ver = u.kind === "socks5" ? "SOCKS5" : u.version ? `AWG ${u.version}` : u.config_error ? "" : "WireGuard";
    return `
    <div class="panel exit ${u.enabled ? "" : "disabled-exit"}" style="--c:${lineVar(u)}">
      <div class="exit-bar"></div>
      <div class="exit-main">
        <div class="exit-head">
          <h3><bdi>${esc(u.name)}</bdi>${ver ? ` <span class="tag">${esc(ver)}</span>` : ""}${rev ? ` <span class="tag">${esc(t("ex.reverse"))}</span>` : ""}</h3>
          <label class="switch" title="${esc(t(u.enabled ? "ex.turn_off" : "ex.turn_on"))}"><input type="checkbox" data-toggle="${u.id}" ${u.enabled ? "checked" : ""} aria-label="${esc(t("ex.enabled"))}"><span></span></label>
        </div>
        <div>${st}</div>
        ${u.config_error ? `<p class="err">${esc(tm(u.config_error))}</p>` : ""}
        <div class="kv">
          <div><span>${esc(t(rev ? "srv.port" : "ex.server"))}</span><b><bdi>${esc(u.listen_port || exitServer(u) || "—")}</bdi></b></div>
          ${u.kind === "socks5" ? `<div><span>${esc(t("ex.socks_user"))}</span><b><bdi>${esc(u.socks_user || t("ex.socks_noauth"))}</bdi></b></div>`
            : `<div><span>${esc(t("ex.address"))}</span><b><bdi>${esc(u.address || "—")}</bdi></b></div>`}
          ${acctOn()
            ? `<div><span>${esc(t("ex.month"))}</span><b>${arrows(u.traffic)}</b></div>
               <div><span>${esc(t("ex.all_time"))}</span><b>${arrows(u.traffic, "total")}</b></div>`
            : `<div><span>${esc(t("ex.traffic"))}</span><b>↓ ${esc(fmtBytes(h.rx))} ↑ ${esc(fmtBytes(h.tx))}</b></div>`}
          ${acctOn() && u.enabled ? `<div><span>${esc(t("ex.speed"))}</span><b class="speed2">${speedHtml(u)}</b></div>` : ""}
          ${(u.rate_down || u.rate_up) && !(acctOn() && u.enabled) ? `<div><span>${esc(t("ex.rate"))}</span><b>${rateHtml(u.rate_down, u.rate_up)}</b></div>` : ""}
          ${u.width_down || u.width_up ? `<div><span>${esc(t("ex.width"))}</span><b>${rateHtml(u.width_down, u.width_up)}</b></div>` : ""}
          ${balCount(u) !== null ? `<div><span>${esc(t("ex.bal"))}</span><b>${esc(t("ex.bal_clients", { n: balCount(u) }))}</b></div>` : ""}
          ${u.quota ? `<div><span>${esc(t(u.quota_action === "notify" ? "ex.limit_notify" : "ex.limit"))}</span><b>${exitQuota(u)}</b></div>` : ""}
          ${u.quota && u.quota_action !== "notify" ? `<div><span>${esc(t("ex.quota_action"))}</span><b>${outChip(u.quota_action)}</b></div>` : ""}
          <div><span>${esc(t("ex.on_fail"))}</span><b>${outChip(u.fallback)}</b></div>
        </div>
        ${throughHtml(u)}
        ${loopHtml(u)}
        <div class="actions">
          <button class="btn sm" data-probe="up:${u.id}">${esc(t("btn.check"))}</button>
          <button class="btn sm" data-edit="${u.id}">${esc(t("btn.edit"))}</button>
          <button class="btn sm ghost danger" data-del="${u.id}">${esc(t("btn.delete"))}</button>
          <span class="probe-res" data-probe-res="up:${u.id}">${probeHtml("up:" + u.id)}</span>
        </div>
      </div>
    </div>`;
  }).join("");
  const direct = acctOn() && !exitKind ? `
    <div class="panel exit" style="--c:var(--direct)">
      <div class="exit-bar"></div>
      <div class="exit-main">
        <div class="exit-head"><h3>${esc(t("out.direct"))}</h3></div>
        <div class="kv">
          <div><span>${esc(t("ex.month"))}</span><b>${arrows(S.direct_traffic)}</b></div>
          <div><span>${esc(t("ex.all_time"))}</span><b>${arrows(S.direct_traffic, "total")}</b></div>
        </div>
      </div>
    </div>` : "";
  const off = S.acct && S.acct.state === "off"
    ? `<div class="notice warn">${esc(t("ex.acct_off", { error: S.acct.error || "?" }))}</div>` : "";
  return `
  <section class="section">
    <div class="section-head">
      <div><h2>${esc(t("ex.title"))}</h2></div>
      <button class="btn primary" id="add-up">${esc(t("ov.add_exit"))}</button>
    </div>
    ${off}${shapingNotice()}${filter}
    ${cards || `<div class="panel empty"><p>${esc(t("ex.empty"))}</p></div>`}
    ${direct}
  </section>`;
}
bind.exits = () => {
  const add = () => editUpstream(null);
  $("#add-up").onclick = add;
  $$("[data-pick-kind]").forEach((b) => b.onclick = () => { exitKind = b.dataset.pickKind; render(); });
  $$("[data-edit]").forEach((b) => b.onclick = () => editUpstream(b.dataset.edit));
  $$("[data-probe]").forEach((b) => b.onclick = () => {
    const k = b.dataset.probe;
    runProbe(k, () => { const el = $(`[data-probe-res="${k}"]`); if (el) el.innerHTML = probeHtml(k); });
  });
  $$("[data-toggle]").forEach((i) => i.onchange = async () => {
    try { await api("PUT", "upstreams/" + i.dataset.toggle, { enabled: i.checked }); refresh(); }
    catch (err) { toast(err.message, true); i.checked = !i.checked; }
  });
  $$("[data-del]").forEach((b) => b.onclick = () => deleteUpstream(upstreamById(b.dataset.del), b));
};

/** «Через него идут: …» на карточке выхода (у неработающего — «Используется: …»; Р13; этап 3.1): чей трафик идёт сюда — «По умолчанию» включённых
    протоколов и их балансировка, включённые правила, клиенты с этим выходом; резерв — отдельной фразой. Идут так клиенты всех
    включённых протоколов — без имён, как строка на «Обзоре». Всё, где выход стоит и бездействует (выключенное правило, запись выключенного
    протокола), называет окно удаления — u.refs */
function throughHtml(u) {
  const out = "up:" + u.id, on = shownProtos();
  const line = (key, ps) => t(ps.length < on.length ? key + "_p" : key, { protos: protoNames(ps) });
  const way = [], spare = [];
  const at = (how) => on.filter((p) => how(defOf(p)));
  const plain = at((d) => !d.balance.on && d.default === out);
  const bal = u.enabled ? at((d) => d.balance.on && !d.balance.skip.includes(u.id)) : [];
  const balFb = at((d) => d.balance.on && d.default === out);
  if (plain.length) way.push(line("ex.thr_default", plain));
  if (bal.length) way.push(line("ex.thr_bal", bal));
  if (balFb.length) spare.push(line("ex.fb_bal", balFb));
  const rule = (r, client, own) => {
    if (r.enabled === false) return;
    const ps = own ? [] : on.filter((p) => ruleFor(r, p));
    if (!own && !ps.length) return;                                   // правило только для выключенного протокола
    const names = r.lists.map(listName), name = r.comment || (names.length > 1 ? `${names[0]} +${fmtNum(names.length - 1)}` : names[0] || "—");
    const main = r.balance && r.balance.length ? r.balance.includes(u.id) : r.outbound === out;
    if (main) way.push(own ? t("ref.client_rule", { rule: name, client }) : r.protos ? t("ex.thr_rule_p", { rule: name, protos: protoNames(ps) }) : t("ex.thr_rule", { rule: name }));
    else if (r.balance_fb === out || r.quota_action === out) spare.push(own ? t("ex.fb_client_rule", { rule: name, client }) : t("ex.fb_rule", { rule: name }));
  };
  S.routing.rules.forEach((r) => rule(r));
  for (const c of people()) {
    const client = c.name || c.ip, own = ownBal(c.policy);              // своя балансировка клиента (#93) — выходы и её запасной
    if (own ? c.policy.balance.includes(u.id) : c.policy.outbound === out) way.push(t("ref.client", { client }));
    else if (own && c.policy.balance_fb === out) spare.push(t("ex.fb_client", { client }));
    if (c.policy.rules_mode === "custom") (c.policy.rules || []).forEach((r) => rule(r, client, true));
  }
  const tg = S.settings.telegram || {};
  if (tg.enabled && tg.via === out) way.push(t("ref.telegram"));
  for (const x of S.upstreams) {
    if (x.fallback === out) spare.push(t("ref.fallback", { name: x.name }));
    if (x.quota && x.quota_action === out) spare.push(t("ref.quota", { name: x.name }));
  }
  const s = spare.join(sep("refs")), dot = LANG === "zh" ? "。" : ". ";
  // лежит, выключен или исчерпал лимит — его клиентов ведёт резерв: «идут через него» было бы неправдой (Щ4.02)
  const dead = !u.enabled || !(u.health || {}).healthy || quotaSwitched(u);
  const text = [way.length ? t(dead ? "ex.used_by" : "ex.through", { refs: way.join(sep("refs")) }) : "", s && s[0].toLocaleUpperCase(LANG) + s.slice(1)].filter(Boolean).join(dot);
  return text ? `<div class="small muted">${esc(text)}</div>` : "";
}
/** удаление выхода: если он где-то используется — выбрать, что встанет на его место */
async function deleteUpstream(u, from) {
  if (!u.refs.length) {
    if (!await ask(t("ex.delete_confirm", { name: u.name }), { from, ok: t("btn.delete"), danger: true })) return;
    try { await api("DELETE", "upstreams/" + u.id); toast(t("toast.exit_deleted")); refresh(); }
    catch (err) { if (!(err instanceof AuthError)) toast(err.message, true); }
    return;
  }
  // по умолчанию — его резервный выход: туда трафик и так ушёл бы, если бы выход перестал работать
  const self = "up:" + u.id;
  const fb = u.fallback && u.fallback !== self && (u.fallback === "direct" || u.fallback === "block"
    || upstreamById(u.fallback.slice(3))) ? u.fallback : "direct";
  openModal(t("ex.delete_title", { name: u.name }), `
    <p style="margin-top:0">${esc(t("ex.delete_used"))}</p>
    <ul class="small" style="margin:0 0 12px;padding-inline-start:20px">${u.refs.map((r) => `<li><bdi>${esc(tm(r))}</bdi></li>`).join("")}</ul>
    <label class="field"><span>${esc(t("ex.delete_replace"))}</span>
      <select id="del-repl">${outOptions(fb, { exclude: self })}</select>
      <span class="hint">${esc(t("ex.delete_hint"))}</span></label>`,
  `<button class="btn" data-close>${esc(t("btn.cancel"))}</button><button class="btn danger" id="del-go">${esc(t("btn.delete"))}</button>`);
  $("#del-go").onclick = async () => {
    $("#del-go").disabled = true;
    try {
      await api("DELETE", "upstreams/" + u.id, { replace: $("#del-repl").value });
      closeModal(); toast(t("toast.exit_deleted")); refresh();
    } catch (err) { if (!(err instanceof AuthError)) toast(err.message, true); $("#del-go").disabled = false; }
  };
}

/* Строка SOCKS5 ⇄ отдельные поля (как awgconf.parse_socks: socks5://логин:пароль@адрес:порт,
   socks5h://, socks://, логин:пароль@адрес:порт, адрес:порт:логин:пароль) */
function socksParse(text) {
  const s = text.trim(); let m;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s) && !/^socks(5h?)?:\/\//i.test(s)) return null;     // «http://…» — не SOCKS5: логином стал бы «http» (Я4б.07)
  const dec = (x) => { try { return decodeURIComponent(x); } catch (e) { return x; } };
  if (!/^socks(5h?)?:\/\//i.test(s) && (m = s.match(/^([^\s:@\/\[\]]+):(\d{1,5}):([^:]*):(.*)$/)))
    return { host: m[1], port: m[2], user: m[3], pass: m[4] };
  let rest = s.replace(/^socks(5h?)?:\/\//i, "").replace(/\/$/, ""), user = "", pass = "";
  const at = rest.lastIndexOf("@");
  if (at >= 0) {
    const up = rest.slice(0, at), i = up.indexOf(":");
    user = dec(i < 0 ? up : up.slice(0, i)); pass = i < 0 ? "" : dec(up.slice(i + 1));
    rest = rest.slice(at + 1);
  }
  m = rest.match(/^\[([0-9a-fA-F:.]+)\](?::(\d*))?$/) || rest.match(/^([^\s:\/\[\]@]*)(?::(\d*))?$/);
  return m ? { host: m[1], port: m[2] || "", user, pass } : null;
}
function socksBuild(f) {
  if (!f.host && !f.port && !f.user && !f.pass) return "";
  const q = encodeURIComponent, h = f.host.includes(":") ? `[${f.host}]` : f.host;
  return "socks5://" + (f.user || f.pass ? q(f.user) + (f.pass ? ":" + q(f.pass) : "") + "@" : "") + h + (f.port ? ":" + f.port : "");
}
// прокси — строка со схемой socks5:// или целиком «адрес:порт» (с логином и паролем): одна набранная буква
// («P» от PrivateKey) переключала окно на SOCKS5 (П65)
const looksSocks = (s) => {
  const v = s.trim();
  if (/^(socks(5h?)?:\/\/|https?:\/\/[^\s\/]+@)/i.test(v)) return true;       // HTTP-прокси — сюда же: отказ скажет о прокси, а не о ссылке vpn://
  if (!v || /[\[\]=\s]/.test(v) || /^vpn:\/\//i.test(v)) return false;
  const p = socksParse(v);
  return !!(p && p.host && p.port);
};

async function editUpstream(id) {
  const u = id ? upstreamById(id) : null;
  const out = u ? "up:" + u.id : null;
  let conf = "", ownText = "";
  if (u) {
    try { conf = (await api("GET", `upstreams/${id}/config`)).config; } catch (e) { toast(e.message, true); return; }
    // не прочитались — окна нет: с пустым полем «Сохранить» стёрло бы вписанные сайты (Я14.06)
    if (u.own_list && listObj(u.own_list)) { try { ownText = (await api("GET", "lists/" + u.own_list)).source || ""; } catch (e) { toast(e.message, true); return; } }
  }
  let kind = u ? (u.kind === "socks5" ? "socks5" : "awg") : "awg";
  const buf = { awg: kind === "awg" ? conf : "", socks5: kind === "socks5" ? conf : "" };
  // что сейчас ведёт на этот выход в общих правилах. Правило с балансировкой — не «через этот выход», даже если выход в
  // нём первый: галочки у него нет, оно меняется в своём окне (Л7.17 — снятая галочка удаляла всё правило)
  const whole = (r) => r.outbound === out && !(r.balance && r.balance.length);
  const routed = new Set(out ? S.routing.rules.filter((r) => whole(r) && r.enabled !== false).flatMap((r) => r.lists) : []);
  const balRules = u ? S.routing.rules.filter((r) => r.enabled !== false && (r.balance || []).includes(u.id)) : [];
  const balLine = (r) => {
    const name = ruleOwnName(r) || r.lists.map(listName).join(sep("list"));
    const exits = r.balance.map((id) => (upstreamById(id) || {}).name).filter(Boolean).join(" + ");
    return `<p class="small muted" data-rbal-ex>${th("ex.route_bal", { rule: `<bdi>${esc(name)}</bdi>`, exits: `<bdi>${esc(exits)}</bdi>` })}</p>`;
  };
  // «По умолчанию» — чьих клиентов (этап 3.1): включено два и больше протоколов — кнопками, один — прежней галочкой
  const defPs = shownProtos();
  const dlists = S.lists.filter((l) => l.kind === "domains" && l.id !== (u && u.own_list));
  const nlists = S.lists.filter((l) => l.kind !== "domains");
  const box = (l) => `<label class="check"><input type="checkbox" data-rl="${esc(l.id)}" ${routed.has(l.id) ? "checked" : ""}><span><bdi>${esc(listName(l.id))}</bdi></span></label>`;
  const group = (title, ls) => ls.length ? `<div class="field"><span>${esc(title)}</span><div class="check-cols">${ls.map(box).join("")}</div></div>` : "";
  openModal(u ? t("ex.modal_title", { name: u.name }) : t("ex.new"), `
    <div class="field"><span>${esc(t("ex.kind"))}</span>
      <div class="seg" id="u-kind"><button type="button" data-v="awg">AmneziaWG</button><button type="button" data-v="socks5">SOCKS5</button></div></div>
    <label class="field"><span>${esc(t("ex.name"))}</span><input type="text" data-field="name" id="u-name" maxlength="40" value="${esc(u ? u.name : "")}"></label>
    <div id="u-sf">
      <div class="row2 row2-port">
        <label class="field"><span>${esc(t("ex.socks_host"))}</span><input type="text" data-field="socks" id="u-sh" dir="ltr" spellcheck="false" autocomplete="off"></label>
        <label class="field"><span>${esc(t("ex.socks_port"))}</span><input type="text" data-field="socks" id="u-sp" dir="ltr" inputmode="numeric" maxlength="5" autocomplete="off"></label>
      </div>
      <div class="row2">
        <label class="field"><span>${esc(t("ex.socks_user"))}</span><input type="text" data-field="socks" id="u-su" dir="ltr" spellcheck="false" autocomplete="off" placeholder="${esc(t("ex.socks_opt"))}"></label>
        <label class="field"><span>${esc(t("ex.socks_pass"))}</span><input type="password" data-field="socks" id="u-sw" dir="ltr" autocomplete="new-password" placeholder="${esc(t("ex.socks_opt"))}"></label>
      </div>
      <div class="field"><label class="check"><input type="checkbox" data-field="quic" id="u-quic" ${u && u.quic === true && u.kind === "socks5" ? "checked" : ""}><span>${esc(t("ex.socks_quic"))}</span></label>
        <span class="hint">${esc(t("ex.socks_quic_hint"))}</span></div>
    </div>
    <label class="field"><span id="u-conf-l"></span>
      <textarea data-field="config socks" id="u-conf" dir="ltr" spellcheck="false"></textarea>
      <span class="hint" id="u-conf-h"></span>
    </label>
    <div class="field" id="u-filef"><span><label class="btn sm" for="u-file">${esc(t("ex.file"))}</label></span><input type="file" id="u-file" accept=".conf,.txt,.vpn" hidden></div>
    <label class="field" id="u-callf" hidden><span>${esc(t("ex.call_at"))}</span><select data-field="call" id="u-call"></select></label>
    <fieldset class="subbox" id="u-route">
      <legend>${esc(t("ex.route_title"))}</legend>
      <label class="field"><span>${esc(t("ex.route_sites"))}</span>
        <textarea data-field="routing" id="u-doms" class="short" dir="ltr" spellcheck="false">${esc(ownText)}</textarea>
        <span class="hint">${esc(t("ex.route_sites_hint"))}</span>${unreadHtml(u && listObj(u.own_list))}</label>
      ${group(t("ex.route_dlists"), dlists)}
      ${group(t("ex.route_nlists"), nlists)}
      ${balRules.map(balLine).join("")}
      ${defPs.length > 1 ? `<div class="field"><span>${esc(t("ex.route_default_p"))}</span>${protoPicks("u-rdefs", defPs, out ? defPs.filter((p) => !defOf(p).balance.on && defOf(p).default === out) : [])}</div>`
    : `<label class="check"><input type="checkbox" id="u-rdef" ${out && !defOf(defPs[0]).balance.on && defOf(defPs[0]).default === out ? "checked" : ""}><span>${esc(t("ex.route_default"))}</span></label>`}
      <span class="field-warn" id="u-loop" hidden></span>
    </fieldset>
    <label class="field" id="u-sparef"><span>${esc(t("ex.spare"))}</span>
      <input type="text" data-field="spare" id="u-spare" dir="ltr" spellcheck="false" autocomplete="off" maxlength="300" value="${esc(u ? u.spare || "" : "")}">
      <span class="hint">${esc(t("ex.spare_hint"))}</span></label>
    <label class="field"><span>${esc(t("ex.fallback"))}</span>
      <select data-field="fallback" id="u-fb">${outOptions(u ? u.fallback : "block", { exclude: out })}</select>
      <span class="hint">${esc(t("ex.fallback_hint"))}</span>
    </label>
    ${directAddrs().length ? `<label class="field" id="u-bindf"><span>${esc(t("ex.bind"))}</span>
      <select data-field="bind" id="u-bind">${bindOptions(u ? u.bind || "" : "")}</select>
      <span class="hint" id="u-inside" hidden>${esc(t("ex.bind_inside_hint"))}</span></label>` : ""}
    <div class="row2">
      <label class="field"><span>${esc(t("ex.quota"))}</span>
        <input type="text" data-field="quota_gb" id="u-quota" inputmode="decimal" autocomplete="off" placeholder="${esc(t("cl.no_limit"))}" value="${u && u.quota ? +(u.quota / 1024 ** 3).toFixed(3) : ""}"></label>
      <label class="field"><span>${esc(t("ex.quota_action"))}</span>
        <select data-field="quota_action" id="u-qa">${quotaOptions(u)}</select></label>
    </div>
    <p class="small muted" style="margin:-6px 0 14px">${esc(t("ex.quota_hint", { time: monthResetLocal() }))}</p>
    <div class="row2">
      <label class="field"><span>${esc(t("ex.rate_down"))}</span>
        <input type="text" data-field="rate_down" id="u-rd" inputmode="decimal" autocomplete="off" placeholder="${esc(t("cl.no_limit"))}" value="${u && u.rate_down ? u.rate_down : ""}"></label>
      <label class="field"><span>${esc(t("ex.rate_up"))}</span>
        <input type="text" data-field="rate_up" id="u-ru" inputmode="decimal" autocomplete="off" placeholder="${esc(t("cl.no_limit"))}" value="${u && u.rate_up ? u.rate_up : ""}"></label>
    </div>
    <div class="row2">
      <label class="field"><span>${esc(t("ex.width_down"))}</span>
        <input type="text" data-field="width_down" id="u-wd" inputmode="decimal" autocomplete="off" value="${u && u.width_down ? u.width_down : ""}"></label>
      <label class="field"><span>${esc(t("ex.width_up"))}</span>
        <input type="text" data-field="width_up" id="u-wu" inputmode="decimal" autocomplete="off" value="${u && u.width_up ? u.width_up : ""}"></label>
    </div>
  `, `<button class="btn" data-close>${esc(t("btn.cancel"))}</button><button class="btn primary" id="u-save">${esc(t(u ? "btn.save" : "btn.add"))}</button>`,
  u && u.kind !== "socks5" && u.iface);          // у SOCKS5 туннеля нет
  const F = { host: $("#u-sh"), port: $("#u-sp"), user: $("#u-su"), pass: $("#u-sw") };
  const ta = $("#u-conf");
  let routeTouched = false, rdefTouched = false;
  // новый выход AWG становится основным, если основного ещё нет и в нём не вписаны свои сайты: вписали сайты — выход для
  // них, а не для всего трафика (решение владельца 2026-11-21). При балансировке «По умолчанию» — её резерв, и нажатая сама галочка
  // молча меняла его на новый выход (Щ4.03). Сервер выхода сам подключён сюда клиентом — решает человек (Я11б.15)
  let loop = null;
  const rdefAuto = () => {
    const auto = (p) => kind !== "socks5" && !loop && !$("#u-doms").value.trim() && !defOf(p).balance.on && defOf(p).default === "direct";
    if ($("#u-rdef")) $("#u-rdef").checked = auto(defPs[0]);
    $$("#u-rdefs [data-pp]").forEach((x) => { x.checked = auto(x.dataset.pp); });
  };
  const toFields = () => {
    const f = socksParse(ta.value);
    if (f) for (const k in F) F[k].value = f[k];
  };
  // сервер выхода во внутренней сети (#70): выбранный адрес там ни при чём — кроме запасного снаружи. Имя знает только панель: для сохранённого
  // обратный выход (ListenPort без Endpoint): его сервер звонит сам — ни запасного адреса, ни адреса подключения у него нет (Щ4.01)
  const reverse = () => kind !== "socks5" && (u && u.listen_port && ta.value.trim() === conf.trim()
    || /^\s*ListenPort\s*=\s*\d/im.test(ta.value) && !/^\s*Endpoint\s*=/im.test(ta.value));
  // …зато у этого сервера адресов бывает несколько: на какой из них ему звонить — сразу с портом (Р37); панель стучится к нему с этого же
  const callAt = () => {
    const port = (/^\s*ListenPort\s*=\s*(\d+)/im.exec(ta.value) || [])[1], main = homeOf("awg"), sel = $("#u-call");
    const hosts = [...new Set(inEnds().map((e) => e.host))].filter((h) => h !== main && !inRec(h).relay);
    const cur = sel.options.length ? sel.value : (u && u.call) || "";
    if (cur && !hosts.includes(cur)) hosts.push(cur);
    $("#u-callf").hidden = !(reverse() && port && main && hosts.length);
    if ($("#u-callf").hidden) return;
    sel.innerHTML = [["", main], ...hosts.map((h) => [h, h])].map(([v, h]) => `<option value="${esc(v)}" ${v === cur ? "selected" : ""}>${esc(hostPort(h, port))}</option>`).join("");
  };
  const inside = () => {
    callAt();
    $("#u-sparef").hidden = kind === "socks5" || reverse();     // у SOCKS5 запасного адреса тоже нет
    const ep = kind === "socks5" ? (socksParse(ta.value) || {}).host : (/^\s*Endpoint\s*=\s*([^#\n]*):\d+\s*(?:#.*)?$/im.exec(ta.value) || [])[1];
    const same = u && ta.value.trim() === conf.trim();          // у сохранённого адрес сервера уже известен — и имени, и обратного выхода
    loop = loopClient((same && hostOf((u.health || {}).endpoint)) || (ep || "").trim().replace(/^\[|\]$/g, "").toLowerCase(), u && u.id);
    $("#u-loop").hidden = !loop;
    $("#u-loop").textContent = loop ? t("ex.loop", { name: loop.name || loop.ip }) : "";
    if (!u && !rdefTouched) rdefAuto();
    if (!$("#u-inside")) return;
    $("#u-bindf").hidden = reverse();
    const spare = kind === "socks5" ? "" : $("#u-spare").value.trim().replace(/:\d+$/, "");
    $("#u-inside").hidden = !(privateIp((ep || "").trim()) || (same && u.inside)) || !!(spare && !privateIp(spare));
  };
  const draw = () => {
    const socks = kind === "socks5";
    $$("#u-kind button").forEach((b) => {
      b.setAttribute("aria-pressed", b.dataset.v === kind);
      b.disabled = !!u && b.dataset.v !== kind;          // тип существующего выхода не меняется
    });
    $("#u-sf").hidden = !socks;
    $("#u-filef").hidden = socks;
    // новый выход AWG, пока ничего не выбрано, становится основным, если основного ещё нет (как раньше)
    if (!u && !routeTouched) rdefAuto();
    $("#u-conf-l").textContent = t(socks ? "ex.socks_line" : "ex.config");
    $("#u-conf-h").textContent = socks ? t("ex.socks_line_hint") : t("ex.config_hint");
    ta.placeholder = "";
    ta.classList.toggle("short", socks);
    ta.value = buf[kind];
    if (socks) toFields();
    inside();
  };
  $$("#u-kind button").forEach((b) => b.onclick = () => {
    if (b.disabled || b.dataset.v === kind) return;
    buf[kind] = ta.value; kind = b.dataset.v; draw();
  });
  Object.values(F).forEach((el) => el.oninput = () => {
    if (el === F.port) el.value = el.value.replace(/\D/g, "");
    ta.value = buf.socks5 = socksBuild({ host: F.host.value.trim(), port: F.port.value.trim(), user: F.user.value, pass: F.pass.value });
    inside();
  });
  $("#u-spare").oninput = inside;
  ta.oninput = () => {
    inside();
    if (kind === "socks5") { buf.socks5 = ta.value; toFields(); return; }
    buf.awg = ta.value;
    if (!u && looksSocks(ta.value)) { buf.socks5 = ta.value.trim(); buf.awg = ""; kind = "socks5"; draw(); }   // вставили прокси — сразу SOCKS5
  };
  $$("#u-route input, #u-route textarea").forEach((el) => el.addEventListener("input", () => routeTouched = true));
  $("#u-rdef, #u-rdefs").addEventListener("change", () => { rdefTouched = true; });
  $("#u-doms").addEventListener("input", () => { if (!u && !rdefTouched) rdefAuto(); });
  $("#u-file").onchange = async (e) => {
    const f = e.target.files[0]; if (!f) return;
    ta.value = buf.awg = (await f.text()).trim(); inside();
    if (!$("#u-name").value) $("#u-name").value = f.name.replace(/\.(conf|txt|vpn)$/i, "").slice(0, 40);
  };
  draw();
  // «Сохранить» у готового выхода шлёт только то, что в окне поменяли: «Блокировать», лимит, скорость, «По умолчанию» тем временем могли
  // сменить с телефона или ботом, и прежнее вернулось бы молча (Я4а.01). was — каким окно нарисовано; у нового — всё, что заполнено
  const ticks = (sel, key) => Object.fromEntries($$(sel).map((x) => [x.dataset[key], x.checked]));
  const now = () => ({
    body: { name: $("#u-name").value.trim(), fallback: $("#u-fb").value, spare: $("#u-sparef").hidden ? "" : $("#u-spare").value.trim(),
      quota_gb: $("#u-quota").value.trim(), quota_action: $("#u-qa").value,
      rate_down: $("#u-rd").value.trim() || null, rate_up: $("#u-ru").value.trim() || null,
      width_down: $("#u-wd").value.trim() || null, width_up: $("#u-wu").value.trim() || null,
      ...(kind === "socks5" ? { quic: $("#u-quic").checked } : {}),
      ...($("#u-bind") ? { bind: $("#u-bindf").hidden ? "" : $("#u-bind").value } : {}),          // «Подключаться с адреса» (1.25.0)
      ...($("#u-callf").hidden ? {} : { call: $("#u-call").value }) },
    route: { domains: $("#u-doms").value.trim(), ...($("#u-rdef") ? { default: $("#u-rdef").checked } : {}) },
    lists: ticks("#u-route [data-rl]", "rl"), protos: ticks("#u-rdefs [data-pp]", "pp") });
  const was = u ? now() : { body: {}, route: { domains: "", default: false }, lists: {}, protos: {} };
  $("#u-save").onclick = async () => {
    const f = now(), some = (x) => Object.keys(x).length > 0;
    const diff = (k, none) => Object.fromEntries(Object.entries(f[k]).filter(([x, v]) => v !== (x in was[k] ? was[k][x] : none)));
    const body = diff("body"), route = diff("route"), lists = diff("lists", false), ps = diff("protos", false);
    if (some(lists)) route.lists = lists;
    if (some(ps)) route.default = ps;
    if (some(route)) body.routing = route;
    let c = ta.value.trim();
    // прокси — так, как он разобран по полям: в строке продавца «/», «#» и «?» в пароле стоят как есть, и панель искала бы порт в нём (Я4б.07)
    const f5 = kind === "socks5" && c !== conf.trim() && socksParse(c);
    if (f5) c = socksBuild(f5);
    // окно в режиме SOCKS5: строка без схемы («proxy.example.com») — тоже прокси, а не ссылка vpn:// (П65)
    if (kind === "socks5" && c && !/^socks(5h?)?:\/\//i.test(c) && !/^[^\s:@\/\[\]]+:\d{1,5}:/.test(c)) c = "socks5://" + c;
    if (!u || c !== conf.trim()) body.config = c;
    const btn = $("#u-save"); btn.disabled = true;
    try {
      const r = u ? await api("PUT", "upstreams/" + u.id, body) : await api("POST", "upstreams", body);
      closeModal(); toast(t(u ? "toast.exit_saved" : "toast.exit_added"));
      if (r.unread) toast(unreadText(r), true);
      refresh();
    } catch (e) { toast(e.message, true); markField(e, $("#modal")); }
    btn.disabled = false;
  };
}
