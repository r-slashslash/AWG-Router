"""Прибор 11а: обходит вкладки и окна панели, снимает и проверяет вёрстку и тексты.
crawl.py <url> <папка> [--langs ru,en] [--widths 1280,375] [--only имя,имя] [--theme light] [--mock имя]"""
import sys, os, json, re, argparse, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from playwright.sync_api import sync_playwright
ap = argparse.ArgumentParser()
ap.add_argument("url"); ap.add_argument("out"); ap.add_argument("--langs", default="ru,en,zh,fa"); ap.add_argument("--widths", default="1280,375")
ap.add_argument("--only", default=""); ap.add_argument("--theme", default="light"); ap.add_argument("--noshot", action="store_true"); ap.add_argument("--pw", default="demo-password")
ap.add_argument("--mock", default="")
A = ap.parse_args(); os.makedirs(A.out, exist_ok=True)
only = [x for x in A.only.split(",") if x]
CHECK = r"""(o) => {
  const res = [], W = document.documentElement.clientWidth, LANG = document.documentElement.lang;
  const dlgs = [...document.querySelectorAll('dialog[open]')], top = dlgs[dlgs.length - 1], root = top || document.body;
  const vis = (e) => { const r = e.getBoundingClientRect(); const s = getComputedStyle(e); return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.opacity !== '0'; };
  const name = (e) => e.tagName.toLowerCase() + (e.id ? '#' + e.id : '') + (e.className && typeof e.className === 'string' ? '.' + e.className.trim().split(/\s+/).join('.') : '');
  const txt = (e) => (e.innerText || e.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 90);
  if (document.scrollingElement.scrollWidth > W + 1) res.push(['page-wide', document.scrollingElement.scrollWidth + '>' + W, '']);
  if (top && top.scrollWidth > top.clientWidth + 1) res.push(['dialog-wide', top.scrollWidth + '>' + top.clientWidth, '']);
  const box = top ? top.getBoundingClientRect() : { left: 0, right: W };
  const inScroll = (e) => { for (let p = e.parentElement; p && p !== root; p = p.parentElement) { const s = getComputedStyle(p); if (/(auto|scroll|hidden|clip)/.test(s.overflowX)) return true; } return false; };
  for (const e of root.querySelectorAll('*')) {
    if (!vis(e) || e.closest('svg') && e.tagName !== 'svg') continue;
    if (top ? false : e.closest('dialog')) continue;
    const r = e.getBoundingClientRect(), s = getComputedStyle(e);
    if ((r.right > box.right + 1 || r.left < box.left - 1) && !inScroll(e) && e.children.length === 0) res.push(['outside', name(e), txt(e)]);
    if (/(hidden|clip)/.test(s.overflowX) && e.scrollWidth > e.clientWidth + 1 && e.clientWidth > 0 && txt(e) && !e.matches('.switch *') ) {
      const tip = e.closest('[title]'); res.push([tip ? 'cut-tip' : 'cut', name(e), txt(e)]); }
    if (e.matches('select') && e.selectedOptions[0]) { const c = document.createElement('canvas').getContext('2d'); c.font = s.font; const need = c.measureText(e.selectedOptions[0].textContent.trim()).width + parseFloat(s.paddingInlineStart) + parseFloat(s.paddingInlineEnd); if (need > r.width + 1) res.push(['select-cut', name(e), e.selectedOptions[0].textContent.trim() + ` ${Math.round(need)}>${Math.round(r.width)}`]); }
    if (e.matches('input') && e.placeholder && !e.value) { const c = document.createElement('canvas').getContext('2d'); c.font = s.font; const need = c.measureText(e.placeholder).width + parseFloat(s.paddingInlineStart) + parseFloat(s.paddingInlineEnd); if (need > r.width + 1) res.push(['ph-cut', name(e), e.placeholder]); }
    if (e.matches('button, a.btn, label.btn')) {
      const lh = parseFloat(s.lineHeight) || 20, pad = parseFloat(s.paddingTop) + parseFloat(s.paddingBottom) + parseFloat(s.borderTopWidth) * 2;
      if (e.matches('.btn') && r.height > lh * 1.6 + pad) res.push(['btn-wrap', name(e), txt(e)]);
      if (e.matches('.seg button') && r.height > lh * 1.6 + pad) res.push(['seg-wrap', name(e), txt(e)]);
      if (!txt(e) && !e.getAttribute('aria-label') && !e.title) res.push(['noname', name(e), e.outerHTML.slice(0, 90)]);
      if (o.touch && (r.height < 24 || r.width < 24)) res.push(['small-target', name(e), txt(e) + ` ${Math.round(r.width)}x${Math.round(r.height)}`]);
    }
    if (e.matches('input:not([type=hidden]):not([type=file]), select, textarea')) {
      const lab = e.labels && e.labels.length && txt(e.labels[0]) || e.getAttribute('aria-label') || e.title || e.getAttribute('aria-labelledby');
      if (!lab) res.push(['nolabel', name(e), '']);
    }
  }
  // тексты
  const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT), seen = {}; const texts = [];
  for (let n; (n = w.nextNode());) { const p = n.parentElement; if (!p || !vis(p) || p.closest('script,style,.lang-select,pre') || (!top && p.closest('dialog'))) continue; const s = n.nodeValue.trim(); if (s) texts.push([s, p]); }
  for (const [s, p] of texts) {
    if (/\{\w+\}|undefined|NaN|\[object|\bnull\b|Infinity|\$t\b/.test(s)) res.push(['raw', name(p), s.slice(0, 120)]);
    if (/^(srv|cl|ex|sy|rt|rw|ra|ov|st|btn|tg|bk|pw|sec|ls|lf|re|cr|cp|dv|eng|ev|err|sys|sni|dns|tls|web|bal|addr|share|app|status|banner|probe|out|n|u|sh|rl|rq|rs)\.[a-z0-9_.]+$/.test(s)) res.push(['rawkey', name(p), s]);
    if (LANG !== 'ru' && /[А-Яа-яЁё]/.test(s)) res.push(['cyr', name(p), s.slice(0, 120)]);
    if (LANG !== 'zh' && /[\u4e00-\u9fff]/.test(s)) res.push(['han', name(p), s.slice(0, 80)]);
    if (LANG !== 'fa' && /[\u0600-\u06ff]/.test(s)) res.push(['arab', name(p), s.slice(0, 80)]);
    if (LANG !== 'en' && /[a-z]{3,}\s+[a-z]{3,}\s+[a-z]{2,}/i.test(s)) res.push(['english', name(p), s.slice(0, 140)]);
    if (LANG === 'ru' && /[A-Za-z]{3,}/.test(s) && !/[А-Яа-я]/.test(s)) res.push(['lat', name(p), s.slice(0, 60)]);
    if (/\s\s/.test(s.replace(/\n\s*/g, ' ')) ) res.push(['spaces', name(p), s.slice(0, 80)]);
    if (/::|\.\.(?!\.)|,,|\s[,.;:!?](\s|$)/.test(s.replace(/…/g, '')) ) res.push(['punct', name(p), s.slice(0, 100)]);
    const c = parseFloat(getComputedStyle(p).fontSize); if (c < 11) res.push(['tiny', name(p), s.slice(0, 60) + ' ' + c]);
  }
  // одно и то же дважды на одном экране: блоки от 25 знаков
  for (const e of root.querySelectorAll('p, .hint, .field-warn, .notice, .small, h2, h3, .field > span, .banner')) { if (!vis(e) || (!top && e.closest('dialog'))) continue; const s = txt(e); if (s.length > 24) (seen[s] = seen[s] || []).push(name(e)); }
  for (const [s, l] of Object.entries(seen)) if (l.length > 1) res.push(['twice', l.length + '× ' + l[0], s]);
  // контраст текста
  const lum = (c) => { const a = c.map((v) => { v /= 255; return v <= .03928 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4; }); return .2126 * a[0] + .7152 * a[1] + .0722 * a[2]; };
  const cv = document.createElement('canvas'); cv.width = cv.height = 1; const cx = cv.getContext('2d', { willReadFrequently: true });
  const rgb = (c) => { cx.clearRect(0, 0, 1, 1); cx.fillStyle = c; cx.fillRect(0, 0, 1, 1); return [...cx.getImageData(0, 0, 1, 1).data]; };
  const bg = (e) => { let acc = [0, 0, 0, 0]; const st = []; for (let p = e; p; p = p.parentElement) { const c = rgb(getComputedStyle(p).backgroundColor); if (c[3]) { st.push(c); if (c[3] === 255) break; } } let b = [255, 255, 255]; for (const c of st.reverse()) { const a = c[3] / 255; b = b.map((v, i) => c[i] * a + v * (1 - a)); } return b; };
  const done = new Set();
  for (const [s, p] of texts) { const st = getComputedStyle(p), k = st.color + name(p); if (done.has(k)) continue; done.add(k); let op = 1; for (let q = p; q; q = q.parentElement) op *= parseFloat(getComputedStyle(q).opacity); const b = bg(p), f0 = rgb(st.color).slice(0, 3), f = f0.map((v, i) => v * op + b[i] * (1 - op)); const l1 = lum(f), l2 = lum(b), cr = (Math.max(l1, l2) + .05) / (Math.min(l1, l2) + .05); const big = parseFloat(st.fontSize) >= 24 || parseFloat(st.fontSize) >= 18.66 && +st.fontWeight >= 700; if (cr < (big ? 3 : 4.5)) res.push(['contrast', name(p), s.slice(0, 50) + ' ' + cr.toFixed(2) + (op < 1 ? ' op ' + op.toFixed(2) : '')]); }
  return res;
}"""
def J(pg, js, *a): return pg.evaluate(js, *a)
def tab(pg, n):
    J(pg, "() => { for (const m of document.querySelectorAll('dialog[open]')) m.close(); }")
    pg.evaluate("(n) => { if (askDone) askDone(false); routingDraft = null; tab = n; if (n === 'server') { SRV = null; srvDraft = null; } history.replaceState(null, '', '#' + n); render(); }", n)
    pg.wait_for_timeout(700 if n != "server" else 1300)
def cl(name): return f"tr[data-pk]:has-text('{name}') td"
def opencl(pg, name, v):
    tab(pg, "clients"); pg.locator(f"tr[data-pk]:has-text('{name}')").first.click(); pg.wait_for_selector("#modal[open]"); pg.click(f"#c-view [data-v={v}]"); pg.wait_for_timeout(700)
def T(n): return lambda pg: tab(pg, n)
W = {}
for n in ("overview", "clients", "exits", "routing", "server", "system"): W["tab-" + n] = T(n)
W["tab-server"] = lambda pg: (tab(pg, "server"), pg.evaluate("() => { srvProto = 'awg'; render(); }"), pg.wait_for_timeout(400))
def exp(pg): tab(pg, "clients"); pg.locator("#main [data-exp]").first.click(); pg.wait_for_timeout(300)
W["clients-expanded"] = exp
for n in ("wg", "socks"):
    def f(pg, n=n): tab(pg, "server"); pg.click(f"#s-proto [data-proto={n}], [data-proto={n}]"); pg.wait_for_timeout(1200)
    W["server-" + n] = f
def srv(pg): tab(pg, "server"); pg.evaluate("() => { srvProto = 'awg'; render(); }"); pg.wait_for_timeout(300)
def gen(pg): srv(pg); pg.click("#s-gen"); pg.wait_for_timeout(200)
W["server-ask-gen"] = gen
def rst(pg): srv(pg); pg.click("#s-restart"); pg.wait_for_timeout(300)
W["server-ask-restart"] = rst
def sdirty(pg): srv(pg); pg.fill("#s-mtu", "1300"); pg.fill("#s-port", "50000"); pg.dispatch_event("#s-mtu", "input"); pg.wait_for_timeout(300)
W["server-dirty"] = sdirty
W["add-client"] = lambda pg: (tab(pg, "clients"), pg.click("#add-client"), pg.wait_for_timeout(300))
W["add-client-3dev"] = lambda pg: (tab(pg, "clients"), pg.click("#add-client"), pg.fill("#n-name", "Мария"), pg.click("#n-dev-add"), pg.click("#n-dev-add"), pg.select_option("#n-p1", "wg"), pg.select_option("#n-p2", "socks"), pg.wait_for_timeout(300))
W["add-client-dial"] = lambda pg: (tab(pg, "clients"), pg.click("#add-client"), pg.fill("#n-name", "Router"), J(pg, "() => { const x = document.querySelector('#n-dial-row input[type=checkbox]'); x && x.click(); }"), pg.wait_for_timeout(300))
for c, nm in (("My phone", "awg"), ("Home router", "wg"), ("Anna", "group"), ("Living room TV", "own"), ("Guest", "limit")):
    for v in ("connect", "route", "manage"):
        W[f"client-{nm}-{v}"] = (lambda pg, c=c, v=v: opencl(pg, c, v))
def conf(pg): opencl(pg, "My phone", "connect"); J(pg, "() => { const d = document.querySelector('#c-conn details'); if (d) d.open = true; }"); pg.wait_for_timeout(200)
W["client-show-conf"] = conf
def cps(pg): opencl(pg, "My phone", "connect"); pg.select_option("#c-cps", "custom"); pg.wait_for_timeout(300)
W["client-cps-custom"] = cps
def gs(pg): opencl(pg, "Anna", "connect"); pg.locator("#c-devs [data-dv]").nth(2).click(); pg.wait_for_timeout(600)
W["client-group-socks"] = gs
def bal(pg): opencl(pg, "My phone", "route"); pg.select_option("#c-out", "balance"); pg.wait_for_timeout(300)
W["client-balance"] = bal
def own(pg): opencl(pg, "My phone", "route"); pg.click("#c-mode [data-v=custom]"); pg.wait_for_timeout(300)
W["client-own-rules"] = own
def cdel(pg): opencl(pg, "My phone", "manage"); pg.click("#c-delete"); pg.wait_for_timeout(200)
W["client-ask-delete"] = cdel
def gdel(pg): opencl(pg, "Anna", "manage"); pg.click("#c-delete"); pg.wait_for_timeout(200)
W["client-group-ask-delete"] = gdel
def dw(i):
    def f(pg): opencl(pg, "Anna", "manage"); pg.locator("#c-devlist [data-dv]").nth(i).click(); pg.wait_for_timeout(600)
    return f
W["device-awg"], W["device-socks"] = dw(0), dw(2)
def dwd(pg): dw(0)(pg); pg.click("#d-delete"); pg.wait_for_timeout(200)
W["device-ask-delete"] = dwd
def ad(pg): opencl(pg, "Anna", "manage"); pg.click("#c-dev-add"); pg.wait_for_timeout(300)
W["device-add"] = ad
def adf(pg): ad(pg); pg.click("#a-mode [data-v='1']"); pg.locator("#a-from input[type=checkbox]").first.check(); pg.wait_for_timeout(200)
W["device-add-from"] = adf
W["exit-new"] = lambda pg: (tab(pg, "exits"), pg.click("#add-up"), pg.wait_for_timeout(300))
W["exit-new-socks"] = lambda pg: (tab(pg, "exits"), pg.click("#add-up"), pg.click("#u-kind [data-v=socks5]"), pg.wait_for_timeout(300))
W["exit-new-reverse"] = lambda pg: (tab(pg, "exits"), pg.click("#add-up"), pg.fill("#u-conf", "[Interface]\nPrivateKey = x\nAddress = 10.9.0.2/32\nListenPort = 51821\n\n[Peer]\nPublicKey = y\nAllowedIPs = 0.0.0.0/0\n"), pg.wait_for_timeout(300))
W["exit-edit"] = lambda pg: (tab(pg, "exits"), pg.locator("[data-edit]").first.click(), pg.wait_for_timeout(300))
W["exit-edit-socks"] = lambda pg: (tab(pg, "exits"), pg.locator("[data-edit]").nth(2).click(), pg.wait_for_timeout(300))
W["exit-delete-used"] = lambda pg: (tab(pg, "exits"), pg.locator("[data-del]").first.click(), pg.wait_for_timeout(300))
W["rule-new"] = lambda pg: (tab(pg, "routing"), pg.click("#g-add"), pg.wait_for_timeout(300))
def rform(k):
    def f(pg): W["rule-new"](pg); pg.select_option("#rw-add", "new:" + k); pg.wait_for_timeout(300)
    return f
for k in ("country", "asn", "url", "manual", "domains"): W["rule-form-" + k] = rform(k)
W["rule-edit"] = lambda pg: (tab(pg, "routing"), pg.locator("#g-rules .rule-open").first.click(), pg.wait_for_timeout(300))
def rbal(pg): W["rule-edit"](pg); pg.select_option("#rw-out", "balance"); pg.wait_for_timeout(300)
W["rule-balance"] = rbal
def rdel(pg): W["rule-edit"](pg); pg.click("#rw-del"); pg.wait_for_timeout(200)
W["rule-ask-delete"] = rdel
W["ready-rules"] = lambda pg: (tab(pg, "routing"), pg.locator("[data-ready]").first.click(), pg.wait_for_timeout(400))
W["client-rule-new"] = lambda pg: (tab(pg, "routing"), pg.click("#cr-add"), pg.wait_for_timeout(400))
W["routing-default-dirty"] = lambda pg: (tab(pg, "routing"), J(pg, "() => { const s = document.querySelector('[data-gd]'); s.value = 'direct'; s.dispatchEvent(new Event('change', {bubbles: true})); s.dispatchEvent(new Event('input', {bubbles: true})); }"), pg.wait_for_timeout(300))
W["addr-in"] = lambda pg: (tab(pg, "routing"), pg.locator("[data-addr-in]").first.click(), pg.wait_for_timeout(400))
W["addr-out"] = lambda pg: (tab(pg, "routing"), pg.locator("[data-addr-out]").first.click(), pg.wait_for_timeout(400))
def tr(q):
    def f(pg): tab(pg, "routing"); pg.fill("#t-ip", q); pg.locator("#trace-form button[type=submit]").click(); pg.wait_for_timeout(1500); pg.evaluate("() => document.querySelector('#trace-out').scrollIntoView()")
    return f
W["trace-ip"], W["trace-domain"] = tr("8.8.8.8"), tr("chatgpt.com")
W["tls"] = lambda pg: (tab(pg, "system"), pg.click("#tls-setup"), pg.wait_for_timeout(300))
def tlsc(pg): W["tls"](pg); pg.click("#tls-src [data-v=custom]"); pg.wait_for_timeout(200)
W["tls-custom"] = tlsc
W["app-phone"] = lambda pg: (tab(pg, "system"), pg.click("#app-phone"), pg.wait_for_timeout(300))
W["password"] = lambda pg: (tab(pg, "system"), pg.click("#pw-btn"), pg.wait_for_timeout(300))
W["backup"] = lambda pg: (tab(pg, "system"), J(pg, "() => [...document.querySelectorAll('#main button')].find((b) => b.textContent.trim() === t('bk.download')).click()"), pg.wait_for_timeout(300))
W["totp"] = lambda pg: (tab(pg, "system"), pg.click("#totp-btn"), pg.wait_for_timeout(700))
W["debug"] = lambda pg: (tab(pg, "system"), pg.click("#load-debug"), pg.wait_for_timeout(600), pg.evaluate("() => document.querySelector('#debug').scrollIntoView()"))
def tgon(pg): tab(pg, "system"); J(pg, "() => { const x = document.querySelector('#tg-on'); if (!x.checked) x.click(); }"); pg.wait_for_timeout(300)
W["telegram-on"] = tgon
rep = {}
with sync_playwright() as p:
    b = p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
    for width in [int(x) for x in A.widths.split(",")]:
        mob = width < 700
        for lang in A.langs.split(","):
            ctx = b.new_context(viewport={"width": width, "height": 812 if mob else 860}, is_mobile=mob, has_touch=mob, locale={"ru": "ru-RU", "en": "en-US", "zh": "zh-CN", "fa": "fa-IR"}[lang], color_scheme=A.theme, timezone_id="Asia/Singapore", device_scale_factor=1)
            pg = ctx.new_page(); errs = []
            if A.mock:
                import mocks
                def patch(route):
                    h = {k: v for k, v in route.request.headers.items() if k.lower() != "x-state-tag"}
                    r = route.fetch(headers=h); 
                    if r.status != 200: route.fulfill(response=r); return
                    d = r.json()
                    for m in A.mock.split("+"): mocks.MOCKS[m](d)
                    d["tag"] = "mock"
                    route.fulfill(status=200, content_type="application/json", body=json.dumps(d))
                pg.route("**/api/state", patch)
            pg.on("console", lambda m: errs.append(m.text[:300]) if m.type == "error" else None); pg.on("pageerror", lambda e: errs.append("PAGEERROR " + str(e)[:300]))
            pg.goto(A.url + "/"); pg.wait_for_selector("#login:not([hidden])")
            if not only or "login" in only:
                rep[f"login/{lang}/{width}"] = J(pg, CHECK, {"touch": mob}); pg.screenshot(path=f"{A.out}/login-{lang}-{width}.png")
            pg.fill("#login-pass", A.pw); pg.click("#login-form button[type=submit]"); pg.wait_for_selector("#brand-traffic b", timeout=15000); pg.wait_for_timeout(800)
            for n, f in W.items():
                if only and not any(n == o or (o.endswith("*") and n.startswith(o[:-1])) for o in only): continue
                key = f"{n}/{lang}/{width}"; errs.clear()
                try:
                    f(pg); r = J(pg, CHECK, {"touch": mob})
                except Exception as e:
                    r = [["FAIL", type(e).__name__, str(e)[:300]]]
                    J(pg, "() => { for (const m of document.querySelectorAll('dialog[open]')) m.close(); }")
                r += [["console", x, ""] for x in errs]; rep[key] = r
                if not A.noshot:
                    try:
                        if pg.evaluate("() => !!document.querySelector('dialog[open]')"):
                            pg.evaluate("() => { const d = [...document.querySelectorAll('dialog[open]')].pop(); d.style.maxHeight = 'none'; }")
                            h = pg.evaluate("() => Math.ceil([...document.querySelectorAll('dialog[open]')].pop().scrollHeight) + 40")
                            pg.set_viewport_size({"width": width, "height": max(h, 812 if mob else 860)}); pg.wait_for_timeout(120)
                            pg.screenshot(path=f"{A.out}/{n}-{lang}-{width}.png"); pg.set_viewport_size({"width": width, "height": 812 if mob else 860})
                            pg.evaluate("() => { for (const d of document.querySelectorAll('dialog')) d.style.maxHeight = ''; }")
                        else: pg.screenshot(path=f"{A.out}/{n}-{lang}-{width}.png", full_page=True)
                    except Exception as e: r.append(["SHOT", str(e)[:200], ""])
            ctx.close(); print("done", lang, width, flush=True)
    b.close()
json.dump(rep, open(f"{A.out}/report.json", "w"), ensure_ascii=False, indent=0)
print(len(rep), "экранов;", sum(any(x[0] == "FAIL" for x in v) for v in rep.values()), "не открылись")
