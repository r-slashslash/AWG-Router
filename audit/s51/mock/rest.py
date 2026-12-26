"""«Выходы», «Подключение к серверам», «Движок» — прежний код и прототип, 4 языка, 1280 и 375."""
import sys; sys.path.insert(0, "/home/claude/mock")
from ui import *
# слово, разорванное посередине: текстовый узел, у которого кусок без пробелов стоит на двух строках
TORN = """(sel) => { const out = []; document.querySelectorAll(sel).forEach((b) => { const w = document.createTreeWalker(b, NodeFilter.SHOW_TEXT);
  for (let n; (n = w.nextNode());) for (const m of n.nodeValue.matchAll(/[^\\s\\u2002/:]+/g)) { const r = document.createRange(); r.setStart(n, m.index); r.setEnd(n, m.index + m[0].length);
    const ys = new Set([...r.getClientRects()].map((x) => Math.round(x.top))); if (ys.size > 1) out.push(m[0]); } }); return out; }"""
langs = sys.argv[1].split(",") if len(sys.argv) > 1 else ("ru", "en", "zh", "fa")
with sync_playwright() as pw:
    for lang in langs:
        for w in (1280, 375):
            for which in ("base", "proto"):
                u = UI(pw, which, lang, w); s = f"{which}-{lang}-{w}"
                u.tab("exits"); torn = u.p.evaluate(TORN, ".exit .kv b"); a = u.wide(); u.clip("ex-" + s, "#main .section-head", ".exit", 8)
                if which == "proto":
                    u.p.click("[data-pick-kind=socks]"); u.p.wait_for_timeout(200); print("  фильтр socks:", u.p.locator(".exit h3 bdi").all_inner_texts(), end=" ")
                    u.clip("exf-" + s, "#main .section-head", ".exit", 8)
                    u.p.evaluate("() => { S.upstreams = [...S.upstreams, {...S.upstreams[0], id: 'new1', name: 'Новый AWG'}]; render(); }"); print("после добавления AWG:", len(u.p.locator(".exit h3 bdi").all()))
                u.tab("system"); u.clip("sy-" + s, ".kv:has(+ .actions #reapply), .kv", None, 0) if 0 else None
                sec = u.p.locator("section:has(#reapply)").first; sec.screenshot(path=f"{OUT}/sy-{s}.png"); b = u.wide()
                print(s, "wide", a, b, "порвано:", torn[:6], u.errs[:2], flush=True); u.b.close()
            for kind in ("noawg", "one"):
                hs = []
                for which in ("base", "proto"):
                    u = UI(pw, which, lang, w, kind); u.tab("system"); sec = u.p.locator("section:has(#reapply)").first; sec.screenshot(path=f"{OUT}/sy-{kind}-{which}-{lang}-{w}.png"); hs.append(sec.inner_text())
                    if kind == "noawg":
                        u.tab("server"); u.p.wait_for_timeout(500); u.shot(f"en-{which}-{lang}-{w}", "#engine")
                    if u.errs: print("ERR", u.errs[:2])
                    u.b.close()
                if kind == "one": print(lang, w, "один AmneziaWG — как прежде:", hs[0] == hs[1], flush=True)
