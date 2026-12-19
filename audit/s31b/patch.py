import re
R='/home/claude/w/demo/app/static/'
def sub(f,pairs):
    s=open(R+f,encoding='utf8').read()
    for a,b in pairs:
        assert s.count(a)==1,(f,s.count(a),a[:90])
        s=s.replace(a,b)
    open(R+f,'w',encoding='utf8').write(s)
# --- общие помощники
sub('js/core.js',[('function balOn() {','''/** макет: протоколы, у которых видны свои строки (включённые) */
const protosOn = () => S.protos_on || ["awg"];
/** «По умолчанию» протокола: запись или — нет её — как у AmneziaWG */
function defOf(p) {
  const r = S.routing, own = p !== "awg" && r.protos && r.protos[p];
  const x = own || r;
  return { default: x.default, balance: { on: !!(x.balance && x.balance.on), skip: (x.balance && x.balance.skip) || [] } };
}
const protoNames = (ps) => ps.map((p) => PROTO_TITLE[p]).join(sep("list"));
/** пометка правила «только …» */
const onlyTag = (r) => r.protos ? `<span class="tag tag-proto">${esc(t("rl.only", { protos: protoNames(r.protos) }))}</span>` : "";
/** кнопки протоколов с галочками (окно правила, окно выхода) */
function protoPicks(id, ps, on) {
  return `<div class="picks" id="${id}">${ps.map((p) => `<label class="pick"><input type="checkbox" data-pp="${p}" ${on.includes(p) ? "checked" : ""}><span>${esc(PROTO_TITLE[p])}</span></label>`).join("")}</div>`;
}
function balOn() {''')])
sub('js/routing.js',[
 ('''${r.comment ? `<span class="rule-title"><bdi>${esc(r.comment)}</bdi></span>` : ""}''',
  '''${r.comment || r.protos ? `<span class="rule-title">${r.comment ? `<bdi>${esc(r.comment)}</bdi>` : ""}${onlyTag(r)}</span>` : ""}'''),
 ('''    <div class="field"><span>${esc(t("rw.lists"))}</span><div id="rw-lists"></div></div>''',
  '''    ${!pk && !pick && (protosOn().length > 1 || r.protos) ? `<div class="field"><span>${esc(t("rw.for"))}</span>${protoPicks("rw-for", ["awg", "wg", "socks"].filter((p) => protosOn().includes(p) || (r.protos || []).includes(p)), r.protos || protosOn())}</div>` : ""}
    <div class="field"><span>${esc(t("rw.lists"))}</span><div id="rw-lists"></div></div>'''),
 ('''    if (!r.lists.length) { toast(t("rw.need_list"), true);''','''    if ($("#rw-for", m) && !$$("[data-pp]", m).some((x) => x.checked)) { toast(t("rw.need_proto"), true); return; }
    if (!r.lists.length) { toast(t("rw.need_list"), true);'''),
 ('''    <div class="default-row" style="margin-top:8px">
      <div class="rule-n" style="padding:0">∗</div>
      <div><b>${esc(t("rt.else"))}</b><div class="small muted rule-tr" data-rtr="_default"></div></div>
      <select id="g-default"><option value="balance" ${rd.balance.on ? "selected" : ""}>${esc(t("bal.option"))}</option>${outOptions(rd.balance.on ? "" : rd.default)}</select>
      <div></div>
    </div>
    <div class="panel panel-pad bal-box" id="g-bal" ${rd.balance.on ? "" : "hidden"}>
      <div id="g-bal-exits">${balBox(rd)}</div>
      <label class="field" style="margin-bottom:0"><span>${esc(t("bal.fallback"))}</span>
        <select id="g-bal-fb">${outOptions(rd.default)}</select></label>
    </div>''','''    ${protosOn().map((p) => { const d = defOf(p), many = protosOn().length > 1; return `<div class="default-row" style="margin-top:8px">
      <div class="rule-n" style="padding:0">∗</div>
      <div><b>${esc(many ? t("rt.else_p", { proto: PROTO_TITLE[p] }) : t("rt.else"))}</b><div class="small muted rule-tr" data-rtr="${p === "awg" ? "_default" : "_default_" + p}"></div></div>
      <select><option value="balance" ${d.balance.on ? "selected" : ""}>${esc(t("bal.option"))}</option>${outOptions(d.balance.on ? "" : d.default)}</select>
      <div></div>
    </div>
    <div class="panel panel-pad bal-box" ${d.balance.on ? "" : "hidden"}>
      <div>${balBox(d)}</div>
      <label class="field" style="margin-bottom:0"><span>${esc(t("bal.fallback"))}</span>
        <select>${outOptions(d.default)}</select></label>
    </div>`; }).join("")}'''),
 ('''<option value="">${esc(t("tr.any"))}</option>''','''${protosOn().length > 1 ? protosOn().map((p) => `<option value="@${p}">${esc(t("tr.any_p", { proto: PROTO_TITLE[p] }))}</option>`).join("") : `<option value="">${esc(t("tr.any"))}</option>`}'''),
 ('''  $("#g-default").onchange = (e) => {''','''  if ($("#g-default")) $("#g-default").onchange = (e) => {'''),
 ('''  $("#g-bal-fb").onchange =''','''  if ($("#g-bal-fb")) $("#g-bal-fb").onchange ='''),
])
sub('js/exits.js',[
 ('''<label class="check"><input type="checkbox" id="u-rdef" ${out && S.routing.default === out ? "checked" : ""}><span>${esc(t("ex.route_default"))}</span></label>''',
  '''${protosOn().length > 1 ? `<div class="field" style="margin-bottom:0"><span>${esc(t("ex.route_default_p"))}</span>${protoPicks("u-rdefs", protosOn(), protosOn().filter((p) => out && !defOf(p).balance.on && defOf(p).default === out))}</div><input type="checkbox" id="u-rdef" hidden>` : `<label class="check"><input type="checkbox" id="u-rdef" ${out && S.routing.default === out ? "checked" : ""}><span>${esc(t("ex.route_default"))}</span></label>`}'''),
 ('''${u.refs.length ? `<div class="small muted">${esc(t("ex.used_by", { refs: tm(u.refs) }))}</div>` : ""}''',
  '''${S.mock_refs && S.mock_refs[u.name] ? `<div class="small muted">${esc(S.mock_refs[u.name])}</div>` : u.refs.length ? `<div class="small muted">${esc(t("ex.used_by", { refs: tm(u.refs) }))}</div>` : ""}'''),
])
s=open(R+'js/overview.js',encoding='utf8').read()
a=s.index('<div style="margin-top:10px">${!balOn()'); b=s.index('</div>\n',a)+6
old=s[a:b]
new='''${protosOn().map((p) => { const d = defOf(p), many = protosOn().length > 1;
          const ex = d.balance.on ? `<span class="line bal-chip"><span aria-hidden="true">⚖</span> ${balMembers().map((id) => `<bdi>${esc((upstreamById(id) || {}).name || "")}</bdi>`).join(" · ")}</span>` : outChip(d.default);
          return `<div style="margin-top:10px">${many ? th("ov.else_p", { proto: `<bdi>${esc(PROTO_TITLE[p])}</bdi>`, exit: ex }) : th("ov.everything_else", { exit: ex })}</div>`; }).join("")}'''
s=s[:a]+new+s[b:]
open(R+'js/overview.js','w',encoding='utf8').write(s)
T={
 'ru':{'rt.else_p':'По умолчанию — клиенты {proto}','rw.for':'Для клиентов','rw.need_proto':'Отметьте хотя бы один протокол','rl.only':'только {protos}','tr.any_p':'Любой клиент {proto}','ex.route_default_p':'По умолчанию для клиентов','ov.else_p':'По умолчанию, {proto} — {exit}'},
 'en':{'rt.else_p':'Default — {proto} clients','rw.for':'For clients','rw.need_proto':'Check at least one protocol','rl.only':'{protos} only','tr.any_p':'Any {proto} client','ex.route_default_p':'Default for clients','ov.else_p':'Default, {proto} — {exit}'},
 'zh':{'rt.else_p':'默认 — {proto} 客户端','rw.for':'适用的客户端','rw.need_proto':'请至少选择一个协议','rl.only':'仅 {protos}','tr.any_p':'任意 {proto} 客户端','ex.route_default_p':'设为这些客户端的默认出口','ov.else_p':'默认，{proto} — {exit}'},
 'fa':{'rt.else_p':'پیش‌فرض — کلاینت‌های {proto}','rw.for':'برای کلاینت‌های','rw.need_proto':'دست‌کم یک پروتکل را علامت بزنید','rl.only':'فقط {protos}','tr.any_p':'هر کلاینت {proto}','ex.route_default_p':'پیش‌فرض برای کلاینت‌های','ov.else_p':'پیش‌فرض، {proto} — {exit}'},
}
s=open(R+'i18n.js',encoding='utf8').read()
import json
anchor={'ru':'"rt.else": "По умолчанию"','en':'"rt.else": "Default"','zh':'"rt.else": "默认"','fa':'"rt.else": "پیش‌فرض"'}
for l,a in anchor.items():
    assert s.count(a)==1,(l,s.count(a))
    s=s.replace(a,a+', '+', '.join(f'{json.dumps(k)}: {json.dumps(v,ensure_ascii=False)}' for k,v in T[l].items()))
open(R+'i18n.js','w',encoding='utf8').write(s)
css=[f for f in __import__('os').listdir(R) if f.endswith('.css')]
print(css)
open(R+[c for c in css if 'app' in c or 'style' in c][0],'a',encoding='utf8').write('''
.tag-proto { margin-inline-start: 8px; color: var(--primary); border-color: color-mix(in srgb, var(--primary) 35%, transparent); background: color-mix(in srgb, var(--primary) 8%, var(--surface)); }
.rule-title > .tag-proto:first-child { margin-inline-start: 0; }
.picks { display: flex; flex-wrap: wrap; gap: 8px; }
.pick { display: inline-flex; align-items: center; gap: 8px; padding: 8px 14px 8px 11px; border: 1px solid var(--rule-strong); border-radius: 8px; background: var(--surface); cursor: pointer; }
.pick input { margin: 0; accent-color: var(--primary); }
.pick:has(input:checked) { border-color: var(--primary); background: color-mix(in srgb, var(--primary) 10%, var(--surface)); }
''')
