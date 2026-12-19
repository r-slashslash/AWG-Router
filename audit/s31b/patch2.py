R='/home/claude/w/demo/app/static/'
def sub(f,a,b):
    s=open(R+f,encoding='utf8').read(); assert s.count(a)==1,(f,s.count(a),a[:60]); open(R+f,'w',encoding='utf8').write(s.replace(a,b))
sub('js/exits.js','<div class="field" style="margin-bottom:0"><span>${esc(t("ex.route_default_p"))}','<div class="field"><span>${esc(t("ex.route_default_p"))}')
sub('js/core.js','${name ? `<div class="rule-name"><bdi>${esc(name)}</bdi></div>` : ""}','${name || r.protos ? `<div class="rule-name">${name ? `<bdi>${esc(name)}</bdi>` : ""}${onlyTag(r)}</div>` : ""}')
sub('js/routing.js','{ toast(t("rw.need_proto"), true); return; }','{ toast(t("rw.need_proto"), true); $$("[data-pp]", m).forEach((x) => { x.closest(".pick").classList.add("bad"); x.onchange = () => $$(".pick.bad", m).forEach((y) => y.classList.remove("bad")); }); return; }')
with open(R+'app.css','a') as f: f.write('\n.pick.bad { border-color: var(--bad); }\n.rule-name > .tag-proto:first-child { margin-inline-start: 0; }\n')
p='/home/claude/w/shoot.py'
s=open(p).read()
s=s.replace("D='/home/claude/w/data'","import tempfile\nD=tempfile.mkdtemp(prefix='awgmock')")
s=s.replace("tab(pg,'exits'); clip","pg.evaluate(\"document.querySelector('#toasts').innerHTML=''\"); tab(pg,'exits'); clip")
open(p,'w').write(s)
