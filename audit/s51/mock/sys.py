import sys; sys.path.insert(0, "/home/claude/mock")
from ui import *
with sync_playwright() as pw:
    for lang in ("ru", "en", "zh", "fa"):
        for w in (1280, 375):
            for kind in ("two", "noawg", "wgdown", "none", "one"):
                u = UI(pw, "proto", lang, w, kind); u.tab("system"); sec = u.p.locator("section:has(#reapply)").first; sec.screenshot(path=f"{OUT}/sy-{kind}-proto-{lang}-{w}.png")
                if kind == "two" and w == 1280: u.p.locator(".grid2:has(#reapply)").screenshot(path=f"{OUT}/sypair-{lang}.png")
                x = [u.wide()]
                if kind == "two":
                    u.tab("overview"); x.append(u.wide()); u.p.screenshot(path=f"{OUT}/ov-{lang}-{w}.png", full_page=True)
                    u.tab("exits"); x.append(u.wide()); u.clip(f"ex-proto-{lang}-{w}", "#main .section-head", ".exit", 8)
                    hh = "() => [...document.querySelectorAll('.exit')].map((e) => Math.round(e.getBoundingClientRect().height))"
                    h1 = u.p.evaluate(hh); u.p.evaluate("() => { S.upstreams.forEach((v) => v.speed = [0, 0]); render(); }"); h2 = u.p.evaluate(hh)
                    x.append("карточки выходов: " + ("ровно" if h1 == h2 else f"{h1} {h2}"))
                print(lang, w, kind, x, u.errs[:2], flush=True); u.b.close()
    for lang in ("ru", "fa"):          # прежний код: карточка выхода при тех же числах
        u = UI(pw, "base", lang, 1280); u.tab("exits"); h1 = u.p.evaluate(hh); u.p.evaluate("() => { S.upstreams.forEach((v) => v.speed = [0, 0]); render(); }"); print("base", lang, h1, u.p.evaluate(hh)); u.b.close()
