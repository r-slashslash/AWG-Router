// Вкладка «Обзор».
"use strict";

/* ================================================================ обзор */
/** куда сейчас идёт трафик неработающего выхода. «Напрямую» — как в его настройке: у клиентов разных протоколов это могут быть
    разные адреса (этап 3.1), а u.effective — путь клиента AmneziaWG */
function insteadChip(u) {
  const to = quotaSwitched(u) ? u.quota_action : u.fallback;
  return isDirect(u.effective) && isDirect(to) ? outChip(to) : effChip(u.effective);
}
/** «По умолчанию» словами: у каждого включённого протокола своя строка; ведут все одинаково — одна, как раньше */
function defaultLines() {
  const ps = shownProtos(), eff = (p) => (S.proto_effective || {})[p];
  const same = ps.every((p) => sameDef(defOf(p), defOf(ps[0])) && eff(p) === eff(ps[0]));
  return (same ? ps.slice(0, 1) : ps).map((p) => {
    const d = defOf(p), now = effChip(eff(p), d.default, p), exits = S.upstreams.filter((u) => balOf(p).members.includes(u.id));
    const exit = !d.balance.on ? now : !exits.length ? th("ov.bal_down", { exit: now })
      : same ? th("ov.bal", { exits: exits.map((u) => outChip("up:" + u.id)).join(" ") })
        : balChip(exits.map((u) => `<bdi>${esc(u.name)}</bdi>`).join(" · "));
    const html = same ? th("ov.everything_else", { exit }) : th("ov.else_p", { proto: `<bdi>${esc(PROTO_TITLE[p])}</bdi>`, exit });
    return `<div style="margin-top:10px">${html}</div>`;
  }).join("");
}
function viewOverview() {
  const counts = {}, assigned = {};
  // по людям: у клиента из устройств выход один, а разные «По умолчанию» их протоколов — по одному разу на каждом (#88)
  const each = (c, f) => new Set(c.devs.map(f));
  for (const c of people()) {
    for (const e of each(c, (d) => (isDirect(d.effective) ? "direct" : d.effective))) counts[e] = (counts[e] || 0) + 1;     // «Напрямую» с любого адреса — одна строка
    for (const o of each(c, (d) => d.default)) assigned[o] = (assigned[o] || 0) + 1;
  }
  const track = (cls, color, title, meta, side) => `
    <div class="track ${cls}" style="--c:${color}">
      <div class="track-body"><div class="track-title">${title}</div><div class="track-meta">${meta}</div></div>
      <div class="track-side">${side}</div>
    </div>`;
  const countHtml = (k) => {
    const n = counts[k] || 0;
    return `<div class="track-count">${esc(fmtNum(n))}<small>${esc(t("ov.by_default", { n }))}</small></div>`;
  };
  const probeSide = (k) => {
    const p = probes[k];
    const label = !p ? "btn.check" : p === "…" ? null : p.ok ? "btn.refresh" : "btn.again";
    return `<span class="probe-res">${probeHtml(k)}</span>` +
      (label ? ` <button class="btn sm ${p ? "ghost" : ""}" data-probe="${esc(k)}">${esc(t(label))}</button>` : "");
  };

  let lines = "";
  for (const u of S.upstreams) {
    const h = u.health || {};
    const dead = !u.enabled || !h.healthy || quotaSwitched(u);
    const na = assigned["up:" + u.id] || 0;
    const meta = [
      u.listen_port ? `<span>${esc(t("srv.port"))} <bdi>${esc(u.listen_port)}</bdi></span>` : `<span><bdi>${esc(exitServer(u))}</bdi></span>`,
      h.healthy ? `<span>${esc(u.kind === "socks5" ? t("ov.socks_ms", { ms: h.latency_ms ?? "?" }) : t("ov.handshake", { ago: fmtAge(h.handshake_age) }))}</span>` : "",
      acctOn() ? `<span>${esc(t("ex.month"))} ${arrows(u.traffic)}</span>`
        : h.rx != null && u.enabled ? `<span>↓ ${esc(fmtBytes(h.rx))} ↑ ${esc(fmtBytes(h.tx))}</span>` : "",
      acctOn() && !dead && (u.rate_down || u.rate_up || Math.max(...(u.speed || [0])) >= 12500) ? `<span>${speedHtml(u)}</span>` : "",
      balCount(u) !== null ? `<span>⚖️ ${esc(t("ex.bal_clients", { n: balCount(u) }))}</span>` : "",
      dead ? `<span>${esc(na ? t("ov.assigned_now", { n: na }) : t("ov.traffic_goes"))} ${insteadChip(u)}</span>` : "",
    ].join("");
    lines += track(dead ? "dead" : "", lineVar(u), `<h3><bdi>${esc(u.name)}</bdi></h3>${stateBadge(u)}`, meta,
      countHtml(u.num) + (u.enabled ? probeSide("up:" + u.id) : ""));
  }
  lines += track("direct", "var(--direct)", `<h3>${esc(t("out.direct"))}</h3>`,
    acctOn() ? `<span>${esc(t("ex.month"))} ${arrows(S.direct_traffic)}</span>` : "", countHtml("direct") + probeSide("direct"));
  if (counts.block) lines += track("dead", "var(--block)", `<h3>${esc(t("ov.blocked"))}</h3>`, "", countHtml("block"));

  const evs = [];
  for (const e of S.events) {
    const msg = tm(e.msg);
    const last = evs[evs.length - 1];
    if (last && last.msg === msg) last.n++; else evs.push({ ...e, msg, n: 1 });
  }
  const ev = evs.length
    ? `<ul class="events">${evs.slice(0, 12).map((e) => `<li><time>${esc(fmtTime(e.t))}</time><span class="${e.level}">${esc(e.msg)}${e.n > 1 ? ` <span class="muted">×${esc(fmtNum(e.n))}</span>` : ""}</span></li>`).join("")}</ul>`
    : `<p class="muted small">${esc(t("ov.log_empty"))}</p>`;

  return `
  <div class="ov-grid">
    <div class="section-head ov-head ov-h1"><div><h2>${esc(t("ov.title"))}</h2></div>
      <button class="btn" data-goto="exits" data-add>${esc(t("ov.add_exit"))}</button></div>
    <div class="section-head ov-head ov-h2"><div><h2>${esc(t("ov.policy"))}</h2></div>
      <button class="btn" data-goto="routing">${esc(t("btn.edit"))}</button></div>
    <div class="map-lines ov-c1">${lines}</div>
    <div class="ov-c2">
      <div class="panel panel-pad">
        ${rulesSummary(S.routing.rules)}
        ${S.routing.rules.length ? "" : `<div style="margin-top:10px">${readyBtn(" sm")}</div>`}
        ${defaultLines()}
      </div>
      <div class="section-head" style="margin-top:20px"><h2>${esc(t("ov.log"))}</h2></div>
      <div class="panel panel-pad ov-log">${ev}</div>
    </div>
  </div>`;
}
/* Кнопок «Применить для России / Китая / Ирана» нет (владелец 2026-12-10 18:00; этап 2.4, часть 2е): пока правил нет —
   строка «Правил нет…» и «Изменить» в заголовке; правила страны делаются в окне правила, как любые другие. */

bind.overview = () => {
  // общий переход: закрывает вопрос в полосе сверху и прокручивает наверх; «Добавить выход» сразу открывает окно (П64)
  $$("[data-goto]").forEach((b) => b.onclick = () => {
    goTab(b.dataset.goto);
    if (b.hasAttribute("data-add") && tab === "exits") editUpstream(null);
  });
  bindReady();
  $$("[data-probe]").forEach((b) => b.onclick = () => runProbe(b.dataset.probe, render));
};
