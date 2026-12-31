// Вкладка «Маршрутизация»: общие правила и окно правила (со списками сетей и доменов внутри), балансировка.
"use strict";

/* ================================================================ правила (1.23.0)
   Списки — внутри правил: отдельного раздела «Списки» нет (решение владельца 2026-11-19). Правило правится в своём
   окне (ruleWindow): имя, списки (готовые, страны или новый — прямо в окне), свой DNS у правила по доменам, выход.
   На «Маршрутизации» «Сохранить» в окне, включение, место и удаление правила сохраняются сразу; в окне клиента —
   вместе с окном клиента («Готово»). Список, который после этого не стоит ни в одном правиле, сервер удаляет сам
   (api/routing.drop_unused_lists). */
const LIST_KINDS = ["country", "asn", "url", "manual", "domains"];
function addListTo(r, id) {
  if (!r.lists.includes(id)) r.lists.push(id);
}
const isDomainList = (id) => (listObj(id) || {}).kind === "domains";

/* Трафик по правилам за месяц (1.24.0). Строки правил держат пустые места [data-rtr] (общие правила и «По умолчанию» — у
   каждого протокола свой итог, одна строка на всех — их сумма, через пробел)
   и [data-rtr-c] (правила одного клиента: окно клиента, раздел «Правила клиентов» — data-rtr-pk), а цифры кладут
   fill*: опрос приносит новые цифры каждые несколько секунд, а строки из-за них не перерисовываются. */
function ruleTrafficHtml(v) {
  if (!S.rule_traffic || S.rule_traffic.state !== "ok") return "";
  const p = v || [0, 0];
  return `<span>${esc(t("rt.month"))}</span> <span class="nowrap">↓ ${esc(fmtBytes(p[1]))} ↑ ${esc(fmtBytes(p[0]))}</span>`;
}
function fillRuleTraffic(root = $("#main")) {
  if (!root) return;
  const g = (S.rule_traffic && S.rule_traffic.rules) || {};
  $$("[data-rtr]", root).forEach((el) => {
    const html = ruleTrafficHtml(el.dataset.rtr.split(" ").reduce((a, k) => [0, 1].map((n) => a[n] + ((g[k] || [])[n] || 0)), [0, 0]));
    if (el.innerHTML !== html) el.innerHTML = html;
  });
  const own = Object.fromEntries(people().map((c) => [c.id, c.rule_traffic || {}]));
  $$("[data-rtr-pk]", root).forEach((el) => {
    const html = ruleTrafficHtml((own[el.dataset.rtrPk] || {})[el.dataset.rtrC]);
    if (el.innerHTML !== html) el.innerHTML = html;
  });
}
/** строки правил: номер (выбор места), что ловит правило и выход; нажатие открывает окно правила. tr — места для
    трафика правила: "g" — общие правила, "c" — правила клиента (pk — в разделе «Правила клиентов»), proto — его протокол или
    протоколы его устройств */
function ruleRowsHtml(rules, tr = "", pk = "", proto = null) {
  if (!rules.length) return `<p class="muted small" style="margin:0 0 4px">${esc(t("re.none"))}</p>`;
  const s = esc(sep("list"));
  return `<div class="rules">${rules.map((r, i) => {
    const empty = r.enabled === false ? [] : r.lists.map(listObj).filter((l) => l && !l.busy && !l.count);
    const names = (ls) => ls.map((l) => `<bdi>${esc(listName(l.id))}</bdi>`).join(s);
    const warn = [["rl.lists_failed", empty.filter((l) => l.error)], ["rl.lists_empty", empty.filter((l) => !l.error)]]
      .filter(([, ls]) => ls.length)
      .map(([k, ls]) => `<div class="small warn-text">⚠ ${th(k, { lists: names(ls) })}</div>`).join("")
      // обработчик правил по доменам не запустился — правила по доменам не работают
      + (r.lists.some(isDomainList) && S.sni && S.sni.state === "error" ? `<div class="small warn-text">⚠ ${esc(t("ls.sni_error"))}</div>` : "");
    const what = r.lists.length ? r.lists.map(listLabel).join(s) : `<span class="muted">${esc(t("rw.no_lists"))}</span>`;
    // месячный лимит правила исчерпан (1.24.0): до нового месяца трафик правила идёт по «Когда лимит исчерпан»
    const over = r.quota && r.quota_hit === S.month && r.quota_action && r.quota_action !== "notify"
      ? `<div class="small warn-text">📦 ${th("rq.over", { gb: fmtNum(+(r.quota / 1024 ** 3).toFixed(3)), to: outChip(r.quota_action, "", proto ? [].concat(proto) : r.protos) })}</div>` : "";
    // ограничение скорости правила (1.24.0): на всех его клиентов вместе
    const rate = r.rate_down || r.rate_up ? `<div class="small ${S.rule_traffic && S.rule_traffic.limits ? "muted" : "warn-text"}">${S.rule_traffic && S.rule_traffic.limits ? "" : "⚠ "}${esc(t("ex.rate"))}: ${rateHtml(r.rate_down, r.rate_up)}</div>` : "";
    return `<div class="rule rule-item ${r.enabled === false ? "off" : ""}" data-i="${i}">
      ${rules.length > 1
    // место правила: выбрать номер — правило встаёт туда (на телефоне удобнее, чем жать ↑ ↓ много раз)
    ? `<select class="rule-n rule-pos" data-pos aria-label="${esc(t("re.position"))}" title="${esc(t("re.position"))}">${rules.map((_, j) => `<option value="${j}" ${j === i ? "selected" : ""}>${esc(fmtNum(j + 1))}</option>`).join("")}</select>`
    : `<div class="rule-n">${esc(fmtNum(i + 1))}</div>`}
      <button type="button" class="rule-open" data-open aria-label="${esc(t("rw.edit"))}">
        ${r.comment || r.protos ? `<span class="rule-title">${r.comment ? `<bdi>${esc(r.comment)}</bdi>` : ""}${onlyTag(r)}</span>` : ""}
        <span class="rule-line"><span class="rule-what">${what}</span> <span aria-hidden="true">—</span> ${ruleOutChip(r, proto ? [].concat(proto) : r.protos)}${r.balance && r.balance.length && tr === "c" ? ` <span class="small muted nowrap" data-rbal-c="${esc(r.id)}"></span>` : ""}</span>
        ${tr === "g" ? `<span class="small muted rule-tr" data-rtr="${esc(r.id)}"></span>` : ""}${tr === "c" ? `<span class="small muted rule-tr" data-rtr-c="${esc(r.id)}"${pk ? ` data-rtr-pk="${esc(pk)}"` : ""}></span>` : ""}
        ${rate}${over}${warn}
      </button>
      <div class="rule-ctl">
        <label class="switch" title="${esc(t("re.enabled"))}"><input type="checkbox" data-en ${r.enabled !== false ? "checked" : ""} aria-label="${esc(t("re.enabled"))}"><span></span></label>
        <button class="icon-btn" type="button" data-up ${i === 0 ? "disabled" : ""} aria-label="${esc(t("re.up"))}">↑</button>
        <button class="icon-btn" type="button" data-down ${i === rules.length - 1 ? "disabled" : ""} aria-label="${esc(t("re.down"))}">↓</button>
      </div>
    </div>`;
  }).join("")}</div>`;
}
/** Строки правил с кнопками. change(rules) — порядок или включение поменялись (страница сохраняет сразу, окно
    клиента — в свой черновик); open(i) — открыть окно правила i. */
function bindRuleRows(box, rules, change, open) {
  $$(".rule-item", box).forEach((el) => {
    const i = +el.dataset.i;
    const moved = (to) => { const next = [...rules]; const [r0] = next.splice(i, 1); next.splice(to, 0, r0); change(next); };
    $("[data-open]", el).onclick = () => open(i);
    $("[data-en]", el).onchange = (e) => change(rules.map((r, j) => j === i ? { ...r, enabled: e.target.checked } : r));
    const pos = $("[data-pos]", el);
    if (pos) pos.onchange = () => moved(+pos.value);
    $("[data-up]", el).onclick = () => moved(i - 1);
    $("[data-down]", el).onclick = () => moved(i + 1);
  });
}

/* ------------------------------------------------ окно правила */
/** что о списке видно в окне правила: вид, сколько записей, скачивается, ошибка, когда обновлён */
function listInfoHtml(l) {
  const parts = [esc(t("ls.kind." + l.kind))];
  if (l.busy) parts.push(esc(t("ls.busy")));
  else if (l.count) parts.push(esc(t(l.kind === "domains" ? "n.domains" : "n.networks", { n: l.count })));
  else parts.push(esc(t("ls.not_loaded")));
  if (!l.busy && l.updated && l.kind !== "manual") parts.push(esc(t("ls.updated", { time: fmtTime(l.updated) })));
  const err = !l.busy && l.error ? `<div class="err small">${esc(tm(l.error))}</div>` : "";
  const v6 = l.skipped_v6 ? `<div class="small warn-text">${esc(t("ls.skipped_v6", { n: l.skipped_v6 }))}</div>` : "";
  return `<div class="small muted">${parts.join(" · ")}</div>${err}${v6}${unreadHtml(l)}`;
}
/** строки, вписанные руками, которых панель не поняла: их сайты и адреса идут не по правилу — сказать, а не пропустить молча */
const unreadText = (l) => (l && l.unread ? t("ls.unread", { n: l.unread, line: l.unread_line || "" }) : "");
const unreadHtml = (l) => (unreadText(l) ? `<div class="small warn-text unread">${esc(unreadText(l))}</div>` : "");
/** в списке есть YouTube, а Google нет: Chrome шлёт запросы YouTube по соединению с Google, и они идут мимо правила (Я2а.11) */
const ytAlone = (s) => /(?:^|[\s,;:./])(?:www\.)?(?:youtube(?:\.com)?)(?=$|[\s,;/])/im.test(s) && !/(?:^|[\s,;:./])google(?:\.com)?(?=$|[\s,;/])/im.test(s);
const ytHtml = (s) => `<span class="field-warn" data-yt ${ytAlone(s) ? "" : "hidden"}>${esc(t("ls.yt_google"))}</span>`;
const bindYt = (ta) => { const el = ta && ta.parentElement.querySelector("[data-yt]"); if (el) ta.addEventListener("input", () => { el.hidden = !ytAlone(ta.value); }); };
/** поля нового или существующего списка (в окне правила, без второго окна) */
function listFormHtml(kind, l) {
  const nameField = () => `<label class="field"><span>${esc(t("ls.name"))}</span><input type="text" id="l-name" maxlength="40" value="${esc(l ? l.name : "")}"></label>`;
  if (kind === "country") {
    const have = new Set(S.lists.map((x) => x.id));
    const opts = S.country_codes.filter((cc) => !have.has(cc)).map((cc) => [cc, countryName(cc)])
      .sort((a, b) => a[1].localeCompare(b[1], LANG));
    return `<label class="field"><span>${esc(t("ls.cc"))}</span><input type="text" id="l-src" dir="ltr" list="cc-list" maxlength="2" style="text-transform:lowercase">
      <datalist id="cc-list">${opts.map(([cc, n]) => `<option value="${cc}">${esc(n)}</option>`).join("")}</datalist></label>`;
  }
  if (kind === "asn") {
    return nameField() + `<label class="field"><span>${esc(t("ls.asn"))}</span><textarea id="l-src" dir="ltr" style="min-height:80px">${esc(l ? l.source : "")}</textarea></label>`;
  }
  if (kind === "url") {
    return nameField() + `<label class="field"><span>${esc(t("ls.urls"))}</span><textarea id="l-src" dir="ltr" style="min-height:90px">${esc(l ? l.source : "")}</textarea>
      <span class="hint">${esc(t("ls.urls_hint"))}</span></label>`;
  }
  if (kind === "domains") {
    return nameField() + `<label class="field"><span>${esc(t("ls.domains"))}</span><textarea id="l-src" dir="ltr" spellcheck="false">${esc(l ? l.source || "" : "")}</textarea>${ytHtml(l ? l.source || "" : "")}
      <span class="hint">${esc(t("ls.domains_hint"))}</span></label>
      <p class="small muted" style="margin:0 0 10px">${esc(t("ls.domains_how"))}</p>
      ${S.sni && S.sni.quic && S.sni.quic !== "on" ? `<p class="small warn-text" style="margin:0 0 10px">${esc(t("ls.quic_off"))}</p>` : ""}`;
  }
  return nameField() + `<label class="field"><span>${esc(t("ls.cidrs"))}</span><textarea id="l-src" dir="ltr">${esc(l ? l.source : "")}</textarea></label>`;
}
/** списки, созданные в окне правила, чьё правило так и не сохранили, — удалить (сервер не тронет нужный где-то ещё) */
async function dropNewLists(ids) {
  if (!ids.length) return;
  for (const id of ids) {
    try { await api("DELETE", "lists/" + id); } catch { /* уже в правиле или удалён */ }
  }
  refresh();
}
/** Балансировка правила или клиента (#93): какие выходы и «Если все выходы недоступны». r — {balance, balance_fb}, ps — чьих клиентов
    касается, counts — {id выхода: сколько клиентов на нём} (у правила). Поля — id и id-fb, галочки — data-rbal */
function balFields(id, r, ps, counts = {}) {
  const ids = r.balance || [], on = ids.length > 0;
  const row = (u) => {
    // как у балансировки «По умолчанию»: сколько клиентов правила на выходе или почему он сейчас не в работе
    const yes = ids.includes(u.id), n = counts[u.id];
    const live = u.enabled !== false && !quotaSwitched(u) && (u.health || {}).healthy;
    const why = !yes ? "" : n ? t("ex.bal_clients", { n }) : !u.enabled ? t("bal.off") : quotaSwitched(u) ? t("bal.quota") : live ? "" : t("bal.down");
    return `<label class="check"><input type="checkbox" data-rbal="${esc(u.id)}" ${yes ? "checked" : ""}><span><bdi>${esc(u.name)}</bdi>${why ? ` <span class="muted small">— ${esc(why)}</span>` : ""}</span></label>`;
  };
  return `<div class="panel panel-pad bal-box rw-bal" id="${id}" data-field="balance" ${on ? "" : "hidden"}>
      <div class="field"><span>${esc(t("bal.exits"))}</span>${S.upstreams.length ? `<div class="check-cols">${S.upstreams.map(row).join("")}</div>${noWidthHtml(S.upstreams.filter((u) => ids.includes(u.id)))}`
    : `<p class="small muted" style="margin:0">${esc(t("bal.no_exits"))}</p>`}</div>
      <label class="field" style="margin-bottom:0"><span>${esc(t("bal.fallback"))}</span>
        <select id="${id}-fb" data-field="balance_fb">${outOptions(r.balance_fb || "block", { ps })}</select></label>
    </div>`;
}
/** отмеченные выходы — в порядке вкладки «Выходы» */
const balPicked = (m) => $$("[data-rbal]", m).filter((x) => x.checked).map((x) => x.dataset.rbal);
function bindBalFields(m) {
  $$("[data-rbal]", m).forEach((i) => i.onchange = () => {
    const on = balPicked(m);
    noWidthSet(m, S.upstreams.filter((u) => on.includes(u.id)));
  });
}
/** Окно правила. ok(правило, новые списки) — сохранить (страница) или положить в черновик (окно клиента); false —
    остаться в окне. del — удалить правило (нет — новое). Готовых правил стран здесь нет (владелец, 2026-11-20): список
    страны — просто список; правило её доменов со своим DNS делается так же, как любое. Готовые — в своём окне (readyRules). «Для клиентов» (этап 3.1, Р14) — только у общих правил: у своих клиент один (pk, pick) */
function ruleWindow(rule0, { title, okLabel, ok, del = null, at = 0, pick = null, top = false, pk = null }) {
  const r = structuredClone(rule0);
  // ключ балансировки правила (сколько клиентов на каждом выходе): общее правило — id, своё правило клиента — «клиент|id»
  const balKey = pk ? `${pk}|${r.id}` : r.id;
  // кнопки «Для клиентов»: включённые протоколы и те, что правило уже назвало. Нажаты все — правило для всех, и для
  // протокола, который включат позже; поэтому у правила «только …» хоть одна кнопка всегда не нажата: кого оно не берёт
  let forPs = PROTO_ALL.filter((p) => shownProtos().includes(p) || (r.protos || []).includes(p));
  if (r.protos && forPs.every((p) => r.protos.includes(p))) forPs = PROTO_ALL;
  if (pk || pick || forPs.length < 2) forPs = [];
  const psOf = (x) => (personOf(x) || { ps: ["awg"] }).ps;
  // чьих клиентов касается правило: «Напрямую» — основной адрес их протокола
  const whose = () => {
    if (pk) return psOf(pk);
    if (pick) return $("#rw-pk") && $("#rw-pk").value ? psOf($("#rw-pk").value) : undefined;
    if (!$("#rw-for")) return r.protos;
    const ps = picked($("#rw-for"));
    return ps.length && ps.length < forPs.length ? ps : undefined;
  };
  const ps0 = pk ? psOf(pk) : pick ? undefined : r.protos;
  const made = [];               // списки, созданные в этом окне: «Отмена» — удалить их
  let form = null;               // открытая форма списка: {kind, id}
  let timer = null;
  // pick — первой строкой выбор клиента («Правила клиентов» → «+ Добавить правило», 1.24.0): {choices: [[ключ, подпись]],
  // hint(ключ) → подсказка под выбором}; выбранный ключ — третьим аргументом ok
  const pickHtml = pick ? `<label class="field"><span>${esc(t("cr.client"))}</span><select id="rw-pk"><option value="">${esc(t("cr.pick"))}</option>${pick.choices.map(([v, l]) => `<option value="${esc(v)}">${esc(l)}</option>`).join("")}</select>
    <span class="hint" id="rw-pk-hint"></span></label>` : "";
  const body = `${pickHtml}
    <label class="field"><span>${esc(t("rw.name"))}</span><input type="text" id="rw-name" maxlength="80" value="${esc(r.comment || "")}"></label>
    ${forPs.length ? `<div class="field"><span>${esc(t("rw.for"))}</span>${protoPicks("rw-for", forPs, r.protos || forPs, `rule_protos_${at}`)}</div>` : ""}
    <div class="field"><span>${esc(t("rw.lists"))}</span><div id="rw-lists"></div></div>
    <div id="rw-dns"></div>
    <label class="field"><span>${esc(t("rw.exit"))}</span><select id="rw-out"><option value="balance" ${r.balance && r.balance.length ? "selected" : ""}>${esc(t("bal.option"))}</option>${outOptions(r.balance && r.balance.length ? "" : r.outbound, { ps: ps0 })}</select>
      <span class="hint" id="rw-out-bind">${bindHintHtml(r.balance && r.balance.length ? "" : r.outbound)}</span></label>
    ${balFields("rw-bal", r, ps0, (S.rule_balance && S.rule_balance[balKey]) || {})}
    ${S.rule_traffic && S.rule_traffic.state === "ok" || r.quota ? `<div class="row2">
      <label class="field"><span>${esc(t("rq.quota"))}</span>
        <input type="text" id="rw-quota" data-field="rule_quota_${at}" inputmode="decimal" autocomplete="off" placeholder="${esc(t("cl.no_limit"))}" value="${r.quota ? +(r.quota / 1024 ** 3).toFixed(3) : ""}"></label>
      <label class="field"><span>${esc(t("ex.quota_action"))}</span>
        <select id="rw-qa" data-field="rule_quota_action_${at}">${quotaOptions({ id: null, quota_action: r.quota_action || "notify" }, ps0)}</select></label>
    </div>
    <p class="small muted" style="margin:-6px 0 14px">${esc(t("rq.hint", { time: monthResetLocal() }))}</p>` : ""}
    ${S.rule_traffic && S.rule_traffic.limits || r.rate_down || r.rate_up ? `<div class="row2">
      <label class="field"><span>${esc(t("rs.down"))}</span>
        <input type="text" id="rw-rd" data-field="rule_rate_down_${at}" inputmode="decimal" autocomplete="off" placeholder="${esc(t("cl.no_limit"))}" value="${r.rate_down || ""}"></label>
      <label class="field"><span>${esc(t("rs.up"))}</span>
        <input type="text" id="rw-ru" data-field="rule_rate_up_${at}" inputmode="decimal" autocomplete="off" placeholder="${esc(t("cl.no_limit"))}" value="${r.rate_up || ""}"></label>
    </div>
    ${S.rule_traffic && S.rule_traffic.limits ? "" : `<p class="small warn-text" style="margin:-6px 0 14px">${esc(t("rs.off"))}</p>`}` : ""}
    <label class="check"><input type="checkbox" id="rw-en" ${r.enabled !== false ? "checked" : ""}><span>${esc(t("re.enabled"))}</span></label>
    ${top && r.id && S.rule_traffic && S.rule_traffic.state === "ok" ? `<div class="field by-exit rw-top" id="rw-top" hidden><span>${esc(t("rw.top"))}</span><div class="rw-top-list"></div></div>` : ""}`;
  const foot = `${del ? `<button class="btn danger left" id="rw-del">${esc(t("re.delete"))}</button>` : ""}
    <button class="btn" data-close>${esc(t("btn.cancel"))}</button><button class="btn primary" id="rw-ok">${esc(okLabel)}</button>`;
  openModal2(title, body, foot);
  const m = $("#modal2");
  // сменили «для кого» — «Напрямую» в выборе выхода могло стать другим адресом; выбранное остаётся
  const redrawOuts = () => {
    if (!directAddrs().length) return;
    const ps = whose(), val = (sel) => $(sel, m).value, bal = val("#rw-out") === "balance";
    $("#rw-out", m).innerHTML = `<option value="balance" ${bal ? "selected" : ""}>${esc(t("bal.option"))}</option>${outOptions(bal ? "" : val("#rw-out"), { ps })}`;
    $("#rw-bal-fb", m).innerHTML = outOptions(val("#rw-bal-fb"), { ps });
    if ($("#rw-qa", m)) $("#rw-qa", m).innerHTML = quotaOptions({ id: null, quota_action: val("#rw-qa") }, ps);
  };
  if (pick) $("#rw-pk", m).onchange = (e) => { $("#rw-pk-hint", m).textContent = e.target.value ? pick.hint(e.target.value) : ""; redrawOuts(); };
  if (forPs.length) $("#rw-for", m).onchange = redrawOuts;
  // кто больше всех потратил по правилу за месяц (общие правила, 1.24.0) — отдельным запросом, в опросе этого нет
  if ($("#rw-top", m)) {
    api("GET", "rule-top/" + encodeURIComponent(r.id)).then((res) => {
      const box = $("#rw-top", m);
      if (!box || !res.top || !res.top.length) return;
      $(".rw-top-list", box).outerHTML = res.top.map((x) => `<div><span><bdi>${esc(x.name)}</bdi></span><b><span class="nowrap">↓ ${esc(fmtBytes(x.tx))} ↑ ${esc(fmtBytes(x.rx))}</span></b></div>`).join("");
      box.hidden = false;
    }).catch(() => {});
  }
  m.addEventListener("close", () => { clearTimeout(timer); dropNewLists(made.splice(0)); }, { once: true });
  const keep = () => {
    r.comment = $("#rw-name").value.trim(); r.enabled = $("#rw-en").checked;
    if (forPs.length) {
      const ps = picked($("#rw-for", m));
      if (ps.length === forPs.length) delete r.protos; else r.protos = ps;
    }
    // месячный лимит правила (1.24.0): ГБ из поля — сервер переводит в байты; пусто — без лимита
    if ($("#rw-quota", m)) {
      const q = $("#rw-quota", m).value.trim();
      delete r.quota;
      r.quota_gb = q === "" ? null : q;
      r.quota_action = $("#rw-qa", m).value;
    }
    // ограничение скорости правила (1.24.0): Мбит/с; пусто — без ограничения
    if ($("#rw-rd", m)) {
      r.rate_down = $("#rw-rd", m).value.trim() || null;
      r.rate_up = $("#rw-ru", m).value.trim() || null;
    }
    if ($("#rw-out").value === "balance") {
      // балансировка в правиле (1.24.0): выходы — в порядке вкладки «Выходы»; outbound — первый (для панели до 1.24.0)
      r.balance = balPicked(m);
      r.balance_fb = $("#rw-bal-fb", m).value;
      if (r.balance.length) r.outbound = "up:" + r.balance[0];
    } else {
      r.outbound = $("#rw-out").value;
      delete r.balance; delete r.balance_fb;
    }
  };
  $("#rw-out", m).onchange = (e) => {
    $("#rw-bal", m).hidden = e.target.value !== "balance";
    $("#rw-out-bind", m).innerHTML = bindHintHtml(e.target.value);     // с какого адреса подключается этот выход
  };
  bindBalFields(m);

  const drawDns = (dom) => {
    const box = $("#rw-dns", m);
    if (!dom) { delete r.dns; box.innerHTML = ""; return; }
    if (box.firstElementChild) return;               // уже есть — не стирать ввод
    box.innerHTML = `<label class="field"><span>${esc(t("re.dns"))}</span><input type="text" id="rw-dns-in" data-field="rule_dns_${at}" dir="ltr" value="${esc((r.dns || []).join(", "))}" autocomplete="off" spellcheck="false">
      <span class="hint">${esc(t(S.settings.panel_dns ? "re.dns_hint" : "re.dns_off"))}</span></label>`;
    // свой DNS — списком, как его вернёт сервер
    $("#rw-dns-in", m).oninput = (e) => {
      const v = e.target.value.split(/[,\s]+/).filter(Boolean);
      if (v.length) r.dns = v; else delete r.dns;
    };
  };
  /* Списки правила, выбор «+ Добавить список» и форма списка — три части #rw-lists. Строки и выбор рисуются заново
     (скачался список, добавили, убрали), а форма — только когда открыли другую: иначе перерисовка, пока список в правиле
     скачивается (раз в 2,5 с), стирала набранное в форме (проверка 1.23.0). */
  const drawLists = (quiet = false) => {
    const box = $("#rw-lists", m);
    if (!box) return;
    if (!$("#rw-rows", box)) box.innerHTML = `<div id="rw-rows"></div><div id="rw-pick"></div><div id="rw-form" class="rw-form" hidden></div>`;
    const dom = r.lists.some(isDomainList);
    // списки доменов — отдельные правила (по имени сайта, раньше правил по адресам): с сетями не смешиваются
    const addable = S.lists.filter((l) => !r.lists.includes(l.id) && (!r.lists.length || (l.kind === "domains") === dom));
    const kinds = LIST_KINDS.filter((k) => !r.lists.length || (k === "domains") === dom);
    const rows = r.lists.map((id) => {
      const l = listObj(id);
      if (!l) return "";
      return `<div class="rw-list">
        <div class="rw-list-main"><b><bdi>${esc(listName(id))}</bdi></b>${listInfoHtml(l)}</div>
        <div class="rw-list-acts">
          ${l.kind !== "manual" ? `<button type="button" class="icon-btn" data-refresh="${esc(id)}" title="${esc(t("ls.refresh"))}" aria-label="${esc(t("ls.refresh"))}">⟳</button>` : ""}
          ${l.kind !== "country" ? `<button type="button" class="icon-btn" data-edit="${esc(id)}" title="${esc(t("btn.edit"))}" aria-label="${esc(t("btn.edit"))}">✎</button>` : ""}
          <button type="button" class="icon-btn" data-rm="${esc(id)}" title="${esc(t("re.remove_list"))}" aria-label="${esc(t("re.remove_list"))}">✕</button>
        </div></div>`;
    }).join("");
    $("#rw-rows", box).innerHTML = rows;
    // перерисовка по таймеру (quiet), а человек сейчас в выборе списка — не пересоздаём его под рукой
    const pick = $("#rw-pick", box);
    if (!(quiet && pick.contains(document.activeElement))) {
      pick.innerHTML = `<select class="add-list" id="rw-add" aria-label="${esc(t("re.add_list"))}"><option value="">${esc(t("re.add_list"))}</option>${addable.length ? `<optgroup label="${esc(t("rw.ready"))}">${addable.map((l) => `<option value="${esc(l.id)}">${esc(listName(l.id))} · ${esc(t("ls.kind." + l.kind))}</option>`).join("")}</optgroup>` : ""}<optgroup label="${esc(t("re.new_list"))}">${kinds.map((k) => `<option value="new:${k}">＋ ${esc(t("ls.new." + k))}</option>`).join("")}</optgroup></select>`;
    }
    drawDns(dom);
    $$("[data-rm]", box).forEach((b) => b.onclick = () => { r.lists = r.lists.filter((x) => x !== b.dataset.rm); drawLists(); });
    $$("[data-edit]", box).forEach((b) => b.onclick = () => { form = { kind: listObj(b.dataset.edit).kind, id: b.dataset.edit }; drawLists(); });
    $$("[data-refresh]", box).forEach((b) => b.onclick = async () => {
      b.disabled = true;
      try {
        const l = await api("POST", `lists/${b.dataset.refresh}/refresh`);
        if (l.busy) toast(t("ls.refresh_busy", { name: listName(l.id) }));
        else l.error ? toast(tm(l.error), true) : toast(t("ls.refreshed", { name: listName(l.id) }));
      } catch (e) { toast(e.message, true); }
      await refresh(); drawLists();
    });
    $("#rw-add", box).onchange = (e) => {
      const v = e.target.value;
      if (!v) return;
      if (v.startsWith("new:")) { form = { kind: v.slice(4), id: null }; drawLists(); return; }
      addListTo(r, v);
      drawLists();
    };
    // форма — заново только другая (или закрыта): открытая той же — с тем, что в ней уже набрано
    const fb = $("#rw-form", box);
    if (!form) { fb.hidden = true; fb.innerHTML = ""; delete fb.dataset.key; }
    else if (fb.dataset.key !== `${form.kind}:${form.id || ""}`) drawForm();
    // список скачивается — посмотреть ещё раз через пару секунд, пока окно открыто
    clearTimeout(timer);
    if (r.lists.some((id) => (listObj(id) || {}).busy)) {
      timer = setTimeout(async () => { if (m.open) { await refresh(); drawLists(true); } }, 2500);
    }
  };
  const drawForm = () => {
    const box = $("#rw-form", m), l = form.id ? listObj(form.id) : null;
    box.hidden = false;
    box.dataset.key = `${form.kind}:${form.id || ""}`;
    box.innerHTML = `<div class="rw-form-title">${esc(l ? t("ls.edit", { name: listName(l.id) }) : t("ls.new." + form.kind))}</div>
      ${listFormHtml(form.kind, l)}
      <div class="actions"><button type="button" class="btn sm primary" id="lf-save">${esc(t(l ? "btn.save" : "rw.add_list_btn"))}</button><button type="button" class="btn sm" id="lf-cancel">${esc(t("btn.cancel"))}</button></div>`;
    const ta = $("#l-src", box), save = $("#lf-save", box);
    bindYt(ta);
    if (l && (form.kind === "manual" || form.kind === "domains")) {
      // текст ручного списка не приходит в /api/state (он бывает в мегабайты) — берём отдельно
      ta.disabled = save.disabled = true;
      ta.placeholder = t("ls.loading");
      api("GET", "lists/" + l.id).then((x) => { ta.value = x.source || ""; ta.disabled = save.disabled = false; })
        .catch((err) => toast(err.message, true));
    }
    (ta || box).focus();
    $("#lf-cancel", box).onclick = () => { form = null; drawLists(); };
    save.onclick = async () => {
      const b = { kind: form.kind, source: ta.value.trim() };
      if ($("#l-name", box)) b.name = $("#l-name", box).value.trim();
      const label = save.textContent;
      save.disabled = true; save.textContent = t("ls.loading");
      try {
        const res = l ? await api("PUT", "lists/" + l.id, b) : await api("POST", "lists", b);
        if (!l && res && res.id) { addListTo(r, res.id); made.push(res.id); }
        form = null;
        await refresh();
        drawLists();
        if (res && res.busy) toast(t("ls.saved_busy", { name: listName(res.id) }));
        else if (res && res.error) toast(t("ls.saved_failed", { e: tm(res.error) }), true);
        else if (res) {
          toast(t("ls.saved", { name: listName(res.id), count: t(b.kind === "domains" ? "n.domains" : "n.networks", { n: res.count || 0 }) }));
        }
      } catch (err) { toast(err.message, true); save.disabled = false; save.textContent = label; }
    };
  };
  drawLists();
  $("#rw-ok", m).onclick = async (e) => {
    keep();
    if (pick && !$("#rw-pk", m).value) { toast(t("cr.need_client"), true); $("#rw-pk", m).focus(); return; }
    if (r.protos && !r.protos.length) { toast(t("err.rule_protos"), true); markField({ field: `rule_protos_${at}` }, m); return; }
    if (!r.lists.length) { toast(t("rw.need_list"), true); $("#rw-add", m).focus(); return; }
    if (r.balance && !r.balance.length) { toast(t("rbal.need"), true); return; }
    e.target.disabled = true;
    // созданные здесь списки, которые в правило так и не попали (убрали крестиком), удаляются при закрытии окна, как
    // при «Отмене»; остальные уходят вместе с правилом
    const keepIds = new Set(r.lists);
    try {
      if (await ok(r, made.filter((id) => keepIds.has(id)), pick ? $("#rw-pk", m).value : null) !== false) {
        made.splice(0, made.length, ...made.filter((id) => !keepIds.has(id)));
        closeModal2();
        return;
      }
    } catch (err) { toast(err.message, true); markField(err, m); }
    e.target.disabled = false;
  };
  if (del) {
    $("#rw-del", m).onclick = async () => {
      if (!await ask(t("rw.delete_confirm"), { from: $("#rw-del", m), ok: t("btn.delete"), danger: true })) return;
      try { await del.fn(); closeModal2(); } catch (err) { toast(err.message, true); }
    };
  }
}
/** правила с правилом из окна: на месте i (null — в конец) */
function withRule(rules, i, r) {
  const out = [...rules];
  if (i === null) out.push(r); else out[i] = r;
  return out;
}

/* ------------------------------------------------ «Готовые правила» (этап 5.1, владелец 2026-12-26) */
const COUNTRY_ORDER = { ru: ["ru", "cn", "ir"], zh: ["cn", "ru", "ir"], fa: ["ir", "ru", "cn"] };      // первой — страна языка панели
const readyBtn = (cls = "") => `<button type="button" class="btn${cls}" data-ready>${esc(t("cp.title"))}</button>`;
const CF_DNS = ["1.1.1.1", "1.0.0.1"];                       // users.DEFAULT_DNS
/** Окно «Готовые правила»: правила страны для каскада и отдельно — сайты проверки IP. Нажатие сохраняет правила (POST country-preset),
    окно остаётся: оба дела независимы, а в «Обзоре» после первого кнопки уже нет */
function readyRules() {
  const btn = (cc, label, one = "") => `<button type="button" class="btn" data-cc="${cc}" ${one}>${esc(label)}</button>`;
  const lands = (one) => (COUNTRY_ORDER[LANG] || COUNTRY_ORDER.ru).map((cc) => btn(cc, t("cp.apply_" + cc), one)).join("");
  openModal2(t("cp.title"), `<div class="ready"><h3>${esc(t("cp.single"))}</h3><p class="small muted">${esc(t("cp.single_hint"))}</p>${lands("data-one")}</div>
    <div class="ready"><h3>${esc(t("cp.cascade"))}</h3><p class="small muted">${esc(t("cp.cascade_hint"))}</p>
      ${lands("")}</div>
    <div class="ready"><h3>${esc(t("cp.ip"))}</h3><p class="small muted">${esc(t("cp.ip_hint"))}</p>${btn("ip", t("cp.ip_block"))}</div>`,
  `<button class="btn" data-close>${esc(t("btn.close"))}</button>`);
  const m = $("#modal2"), all = $$("[data-cc]", m);
  const mark = (b, on) => { const s = b.textContent.replace(/^✓ /, ""); b.textContent = on ? "✓ " + s : s; };
  /** «Для одного сервера»: сперва DNS — под кнопкой: Cloudflare или свои (вписанные на «Сервере» уже стоят в поле); правила — после выбора */
  const pickDns = async (b) => {
    const was = $(".ready-dns", m), again = was && was.previousElementSibling === b;
    if (was) was.remove();
    if (again) return;
    let mine = [];                               // «Серверов DNS» в /api/state нет — спросить у «Сервера»
    try { mine = (await api("GET", "server")).client_dns || []; } catch (e) { toast(e.message, true); return; }
    const box = document.createElement("div");
    box.className = "ready-dns";
    box.innerHTML = `<span class="small muted">${esc(t("cp.dns_pick"))}</span>
      <button type="button" class="dns-pick" data-cf><span><b>Cloudflare</b> <bdi dir="ltr">${CF_DNS[0]}</bdi></span><span class="small muted">${esc(t("cp.dns_best"))}</span></button>
      <div class="dns-own"><label class="field"><span>${esc(t("cp.dns_own"))}</span><input type="text" data-field="client_dns" dir="ltr" autocomplete="off" autocapitalize="off" spellcheck="false" value="${esc(mine.join() === CF_DNS.join() ? "" : mine.join(", "))}"></label>
        <button type="button" class="btn" data-own>${esc(t("tls.apply"))}</button></div>`;
    b.after(box);
    const el = $("input", box);
    const own = () => {
      if (!el.value.trim()) { el.classList.add("invalid"); el.focus(); el.addEventListener("input", () => el.classList.remove("invalid"), { once: true }); return; }
      go(b, el.value.trim(), box);
    };
    $("[data-cf]", box).onclick = () => go(b, CF_DNS, box);
    $("[data-own]", box).onclick = own;
    el.onkeydown = (e) => { if (e.key === "Enter") own(); };
    box.scrollIntoView({ block: "nearest" });
  };
  const go = async (b, dns, box) => {
    const send = (confirm) => api("POST", "country-preset", { cc: b.dataset.cc, name: t("cp.ipcheck"), confirm, ...(dns ? { one: true, dns } : {}) });
    [...all, ...(box ? $$("button", box) : [])].forEach((x) => { x.disabled = true; });
    try {
      let r = await send(false);
      // «DNS на сервере» включается вместе с правилами страны, а его серверы по DoH молчат — тот же вопрос, что на «Сервере»
      if (r.confirm) r = await ask(addrConfirmText(r.confirm), { from: b, ok: t("btn.continue"), warn: true }) ? await send(true) : null;
      if (r) {
        if (box) box.remove();
        // для одной страны действует что-то одно: галочка — у последнего нажатого
        all.forEach((x) => { if (x.dataset.cc === b.dataset.cc) mark(x, x === b); });
        toast(t("toast.rules_saved"));
        if (r.dns_on) toast(t("cp.dns_on"));
        await refreshKeep();
      }
    } catch (e) { toast(e.message, true); markField(e, m); }
    [...all, ...(box ? $$("button", box) : [])].forEach((x) => { x.disabled = false; });
  };
  all.forEach((b) => { b.onclick = () => ("one" in b.dataset ? pickDns(b) : go(b)); });
}
const bindReady = () => $$("[data-ready]").forEach((b) => { b.onclick = readyRules; });

/* ================================================================ вкладка «Маршрутизация» */
/** то, что на вкладке сохраняется строкой «несохранённые изменения» (правила сохраняются сразу): строки «По умолчанию» с
    балансировкой, у каждого включённого протокола своя (этап 3.1), и «блокировать» — из черновика или как сохранено */
function routingNow() {
  const d = routingDraft || { rows: {}, strict: !!S.routing.strict };
  return { rows: Object.fromEntries(shownProtos().map((p) => [p, d.rows[p] || defOf(p)])), strict: d.strict };
}
const sameDef = (a, b) => JSON.stringify(a) === JSON.stringify(b);
/** чья строка — запись AmneziaWG (routing.default), за которой идут все, у кого своей нет: её самой; она выключена, а строка
    на экране одна — и этой одной. null — записи на экране нет. ps — чьи строки нарисованы */
function baseRow(ps) {
  return ps.includes("awg") ? "awg" : ps.length === 1 && !ownRoute(ps[0]) ? ps[0] : null;
}
/** «По умолчанию» для PUT /api/routing. Сменили строку одного — другая остаётся, какой была на экране: кто шёл туда же, куда
    AmneziaWG, получает свою запись, когда их строки разошлись. Строк не трогали — protos нет (владелец 2026-12-19, решение 2) */
function defaultsBody(rows) {
  const ps = Object.keys(rows), base = baseRow(ps), top = base ? rows[base] : defOf("awg"), own = {};
  for (const p of ps) {
    if (p !== base && !sameDef(rows[p], ownRoute(p) ? defOf(p) : top)) own[p] = rows[p];
  }
  return { ...top, ...(Object.keys(own).length ? { protos: own } : {}) };
}
function routingDirty() {
  if (!routingDraft) return false;
  return routingDraft.strict !== !!S.routing.strict || Object.entries(routingDraft.rows).some(([p, d]) => !sameDef(d, defOf(p)));
}
/** правила сохранить сейчас: всё остальное — как сохранено (черновик строки сохранения не трогаем) */
async function saveRules(rules) {
  await api("PUT", "routing", { ...defOf("awg"), strict: !!S.routing.strict, rules });
  toast(t("toast.rules_saved"));
  // правила сохраняются сразу: перерисовка вкладки не стирает набранное в «Проверке маршрута» и «Обновлять списки
  // каждые» (Л7.10); прежний ответ проверки не возвращается — после правки он может быть уже неверен
  await refreshKeep();
  return true;
}
/** выходы балансировки us, у которых ширина канала не известна, а у других известна: такой считается самым широким (#89).
    Ограничение скорости загрузки — тоже ширина. У всех или ни у кого — строки нет */
function noWidthText(us) {
  const on = us.filter((u) => u.enabled), no = on.filter((u) => !u.width_down && !u.width_up && !u.rate_down);
  return no.length && no.length < on.length ? t("bal.no_width", { exits: no.map((u) => u.name).join(sep("list")) }) : "";
}
const noWidthHtml = (us) => `<span class="field-warn" data-no-width ${noWidthText(us) ? "" : "hidden"}>${esc(noWidthText(us))}</span>`;
const noWidthSet = (box, us) => { const el = $("[data-no-width]", box); el.textContent = noWidthText(us); el.hidden = !el.textContent; };
/** выходы балансировки протокола p: галочки и состояние каждого */
function balBox(d, p) {
  if (!S.upstreams.length) return `<p class="small muted" style="margin:0">${esc(t("bal.no_exits"))}</p>`;
  const now = balOf(p), live = new Set(now.members);
  const row = (u) => {
    const on = !d.balance.skip.includes(u.id);
    // балансировку только выбирают (не сохранена) — рабочих выходов у неё ещё нет: работающий выход не «не работает»
    const up = !defOf(p).balance.on && (u.health || {}).healthy;
    const why = !on ? "" : live.has(u.id) ? t("ex.bal_clients", { n: now.clients[u.id] || 0 })
      : !u.enabled ? t("bal.off") : quotaSwitched(u) ? t("bal.quota") : up ? "" : t("bal.down");
    return `<label class="check"><input type="checkbox" data-bal="${esc(u.id)}" ${on ? "checked" : ""}><span><bdi>${esc(u.name)}</bdi>${why ? ` <span class="muted small">— ${esc(why)}</span>` : ""}</span></label>`;
  };
  return `<div class="field"><span>${esc(t("bal.exits"))}</span><div class="check-cols">${S.upstreams.map(row).join("")}</div>${noWidthHtml(S.upstreams.filter((u) => !d.balance.skip.includes(u.id)))}</div>`;
}
/** строка «По умолчанию» протокола p с его балансировкой (Р16); одна на экране — без имени, трафик — всех протоколов */
function defaultRowHtml(p, d) {
  const one = shownProtos().length < 2, own = (x) => (x === "awg" ? "_default" : "_default_" + x);
  const name = one ? t("rt.else") : t("rt.else_p", { proto: PROTO_TITLE[p] });
  return `<div class="default-row" style="margin-top:8px">
      <div class="rule-n" style="padding:0">∗</div>
      <div><b>${esc(name)}</b><div class="small muted rule-tr" data-rtr="${one ? PROTO_ALL.map(own).join(" ") : own(p)}"></div></div>
      <select id="g-default-${p}" data-gd="${p}" data-field="default_${p}" aria-label="${esc(name)}"><option value="balance" ${d.balance.on ? "selected" : ""}>${esc(t("bal.option"))}</option>${outOptions(d.balance.on ? "" : d.default, { ps: [p] })}</select>
      <div></div>
    </div>
    <div class="panel panel-pad bal-box" id="g-bal-${p}" ${d.balance.on ? "" : "hidden"}>
      <div data-bal-of="${p}">${balBox(d, p)}</div>
      <label class="field" style="margin-bottom:0"><span>${esc(t("bal.fallback"))}</span>
        <select id="g-bal-fb-${p}" data-gfb="${p}">${outOptions(d.default, { ps: [p] })}</select></label>
    </div>`;
}
function viewRouting() {
  const { rows, strict } = routingNow();
  // «+ Добавить правило» и «Готовые правила» — своей строкой под заголовком: в шапке рядом с коротким подзаголовком (en, zh)
  // кнопки уезжали вправо (владелец, 2026-11-20)
  return `
  <div class="savebar" id="savebar" hidden><span>${esc(t("rt.unsaved"))}</span>
    <span class="actions"><button class="btn sm" id="g-reset">${esc(t("btn.discard"))}</button><button class="btn sm primary" id="g-save">${esc(t("rt.save"))}</button></span></div>
  <section class="section">
    <div class="section-head"><div><h2>${esc(t("rt.title"))}</h2><p class="muted small">${esc(t("rt.subtitle"))}</p></div></div>
    <div class="add-row rules-add"><button class="btn primary" id="g-add">${esc(t("rw.add"))}</button>${readyBtn()}</div>
    ${S.rule_traffic && S.rule_traffic.state === "off" ? `<p class="small muted" style="margin:0 0 8px">${esc(t("rt.off"))}</p>` : ""}
    <div id="g-rules">${ruleRowsHtml(S.routing.rules, "g")}</div>
    ${Object.entries(rows).map(([p, d]) => defaultRowHtml(p, d)).join("")}
    ${S.lists.some((l) => l.kind === "domains") || strict ? `<div class="field" style="margin-top:14px">
      <label class="check"><input type="checkbox" id="g-strict" ${strict ? "checked" : ""}><span>${esc(t("rt.strict"))}</span></label>
      ${S.sni && S.sni.strict ? `<div class="small warn-text">${esc(t("rt.strict_now"))}</div>` : ""}</div>` : ""}
    <div class="ls-hours" style="margin-top:14px"><label for="ls-hours">${esc(t("sy.hours"))}</label>
      <input type="number" id="ls-hours" min="1" max="720" step="1" data-field="list_update_hours" value="${S.settings.list_update_hours}">
      <button type="button" class="btn sm primary" id="ls-hours-save" hidden>${esc(t("btn.save"))}</button></div>
  </section>
  ${clientRulesHtml()}
  ${serverAddrsHtml()}
  <section class="section">
    <div class="section-head"><div><h2>${esc(t("tr.title"))}</h2></div></div>
    <div class="panel panel-pad">
      <form class="trace-form" id="trace-form">
        <label class="field"><span>${esc(t("tr.client"))}</span><select id="t-client">${anyClientOptions()}${S.clients.map((c) => `<option value="${esc(c.public_key)}">${esc(c.name || c.ip)} — ${esc(c.ip || "")}</option>`).join("")}</select></label>
        <label class="field"><span>${esc(t("tr.address"))}</span><input type="text" id="t-ip" data-field="trace_ip" dir="ltr"></label>
        <button class="btn primary" type="submit">${esc(t("btn.check"))}</button>
      </form>
      <div id="trace-out" class="trace-out"></div>
    </div>
  </section>`;
}
/** «Любой клиент WireGuard» в «Проверке маршрута» (Р17): по строке на включённый протокол — ответ у них бывает разным; один —
    «Любой (общие правила)», как раньше */
function anyClientOptions() {
  const ps = shownProtos(), v = (p) => (p === "awg" ? "" : "@" + p);
  return ps.map((p) => `<option value="${v(p)}">${esc(ps.length < 2 ? t("tr.any") : t("tr.any_p", { proto: PROTO_TITLE[p] }))}</option>`).join("");
}
/** окно правила i вкладки (null — новое): «Сохранить» и «Удалить правило» сохраняются сразу */
function openRoutingRule(i) {
  const rules = S.routing.rules;
  const r = i === null ? { lists: [], outbound: "block", enabled: true, comment: "" } : rules[i];
  ruleWindow(r, {
    title: i === null ? t("rw.new") : t("rw.title"), okLabel: t("btn.save"),
    at: i === null ? rules.length : i, top: i !== null,
    ok: async (nr) => saveRules(withRule(S.routing.rules, i, nr)),
    del: i === null ? null : { i, fn: () => saveRules(S.routing.rules.filter((_, j) => j !== i)) },
  });
}
/** строки правил вкладки заново (списки скачались, правило сохранено, правила поменяли в другой вкладке) — без
    перерисовки черновика. rulesDrawn — какие правила сейчас на экране (refresh сравнивает с пришедшими). */
let rulesDrawn = "";
function drawRoutingRules() {
  const box = $("#g-rules");
  if (!box) return;
  box.innerHTML = ruleRowsHtml(S.routing.rules, "g");
  fillRuleTraffic(box);
  rulesDrawn = JSON.stringify(S.routing.rules);
  bindRuleRows(box, S.routing.rules, async (next) => {
    // пока это сохраняется, строки не нажимаются: следующее нажатие считалось бы от прежних правил и отменяло это
    // (два переключателя подряд при медленной связи, проверка 1.23.0)
    box.inert = true;
    try { await saveRules(next); } catch (e) { toast(e.message, true); markField(e, $("#g-rules")); drawRoutingRules(); }
    finally { box.inert = false; }
  }, openRoutingRule);
}
bind.routing = () => {
  const draft = structuredClone(routingNow());
  const upd = () => { routingDraft = draft; $("#savebar").hidden = !routingDirty(); };
  drawRoutingRules();
  fillRuleTraffic();
  bindClientRules();
  bindServerAddrs();
  upd();
  bindListHours();
  if (scrollToLists) { scrollToLists = false; $("#g-rules").scrollIntoView(); }
  $("#g-add").onclick = () => openRoutingRule(null);
  bindReady();
  $$("[data-gd]").forEach((sel) => sel.onchange = () => {
    const p = sel.dataset.gd, d = draft.rows[p], v = sel.value;
    const was = defOf(p);
    // включили балансировку — «Если все выходы недоступны» сначала «Блокировать», а не прежний выход, часто «Напрямую» (владелец
    // 2026-12-26); сохранённая включённой — со своим
    if (v !== "balance") d.default = v; else if (!d.balance.on) d.default = was.balance.on ? was.default : "block";
    d.balance.on = v === "balance";
    $("#g-bal-" + p).hidden = !d.balance.on;
    $("#g-bal-fb-" + p).value = d.default;
    upd();
  });
  $$("[data-gfb]").forEach((sel) => sel.onchange = () => { draft.rows[sel.dataset.gfb].default = sel.value; upd(); });
  if ($("#g-strict")) $("#g-strict").onchange = (e) => { draft.strict = e.target.checked; upd(); };
  $$("[data-bal]").forEach((i) => i.onchange = () => {
    const id = i.dataset.bal, b = draft.rows[i.closest("[data-bal-of]").dataset.balOf].balance;
    b.skip = b.skip.filter((x) => x !== id);
    if (!i.checked) b.skip.push(id);
    noWidthSet(i.closest("[data-bal-of]"), S.upstreams.filter((u) => !b.skip.includes(u.id)));
    upd();
  });
  $("#g-reset").onclick = () => { routingDraft = null; render(); };
  $("#g-save").onclick = async () => {
    try {
      await api("PUT", "routing", { ...defaultsBody(draft.rows), strict: draft.strict, rules: S.routing.rules });
      routingDraft = null; toast(t("toast.rules_saved")); await refresh();
    } catch (e) { toast(e.message, true); markField(e, $("#main")); }
  };
  $("#trace-form").onsubmit = async (e) => {
    e.preventDefault();
    const out = $("#trace-out");
    // пустое поле — ошибка панели на её языке, а не подсказка браузера на его языке (Л7.18)
    if (!$("#t-ip").value.trim()) {
      out.innerHTML = `<p class="err">${esc(t("err.ip_or_domain"))}</p>`; markField({ field: "trace_ip" }, $("#trace-form"));
      return;
    }
    out.innerHTML = `<span class="muted">${esc(t("probe.checking"))}</span>`;
    try {
      const who = $("#t-client").value;
      const r = await api("POST", "trace", { client: who, ip: $("#t-ip").value.trim() });
      const proto = who.startsWith("@") ? who.slice(1) : (S.clients.find((c) => c.public_key === who) || {}).proto;
      out.innerHTML = `<div>${th("tr.result", { exit: effChip(r.effective, r.result, proto) })}</div>
        <ol>${r.steps.map((s) => `<li>${esc(tm(s))}</li>`).join("")}</ol>`;
    } catch (err) { out.innerHTML = `<p class="err">${esc(err.message)}</p>`; }
  };
};
/* как часто обновлять списки: «Сохранить» появляется, когда число изменили; Enter — тоже сохранить */
function bindListHours() {
  const hrs = $("#ls-hours"), hrsSave = $("#ls-hours-save");
  if (!hrs) return;
  hrs.oninput = () => { hrsSave.hidden = String(hrs.value) === String(S.settings.list_update_hours); };
  hrs.onkeydown = (e) => { if (e.key === "Enter") { e.preventDefault(); hrsSave.click(); } };
  hrsSave.onclick = async () => {
    // пусто, 0, дробь или больше 720 сервер молча превратил бы в 1 или 720 — лучше сказать сразу
    const v = hrs.value.trim();
    if (!/^\d+$/.test(v) || +v < 1 || +v > 720) { toast(t("err.hours"), true); markField({ field: "list_update_hours" }, $("#main")); return; }
    hrsSave.disabled = true;
    try { await api("PUT", "settings", { list_update_hours: +hrs.value }); toast(t("toast.settings_saved")); refresh(false, hrs.parentElement); }
    catch (e) { toast(e.message, true); hrsSave.disabled = false; }
  };
}
