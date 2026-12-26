import sys; sys.path.insert(0, "/home/claude/mock")
from ui import *
X = "() => [...document.querySelectorAll('#main th')].map((e) => Math.round(e.getBoundingClientRect().left))"
with sync_playwright() as pw:
    for lang in ("fa",):
        for which in ("proto",):
            for w in (1280, 1000, 800, 765):
                u = UI(pw, which, lang, w); u.tab("clients")
                a = u.p.evaluate(X); m = u.p.evaluate("""() => { const el = document.querySelector('.cl-speed'); el.innerHTML = mbpsHtml(['↓ ' + fmtMbps(888.8*125000), '↑ ' + fmtMbps(88.8*125000)]); const r = document.createRange(); r.selectNodeContents(el); return [Math.round(r.getBoundingClientRect().width), Math.round(el.getBoundingClientRect().width), getComputedStyle(el).fontSize]; }""")
                u.p.evaluate("() => { S.speeds = {}; fillSpeeds(); }"); b = u.p.evaluate(X)
                print(lang, which, w, "колонки вбок:", max(abs(x - y) for x, y in zip(a, b)), "px; текст/место", m, "wide", u.wide()); u.b.close()
