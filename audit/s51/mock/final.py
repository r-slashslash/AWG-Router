import sys; sys.path.insert(0, "/home/claude/mock")
from ui import *
import ui; ui.OUT = "/home/claude/mock/page/shots"; O = ui.OUT
S2 = 1.6
with sync_playwright() as pw:
    for which in ("base", "proto"):
        u = UI(pw, which, "ru", 960, scale=S2); u.tab("clients"); u.p.click("[data-exp]"); u.p.wait_for_timeout(200)
        u.clip(f"cl-on-{which}", "#main table", "#cl-rows tr", 2); u.p.evaluate("() => { S.speeds = {}; fillSpeeds(); }"); u.clip(f"cl-off-{which}", "#main table", "#cl-rows tr", 2); u.b.close()
        for lang in ("ru", "fa"):
            u = UI(pw, which, lang, 375); u.tab("clients"); u.clip(f"ph-{lang}-{which}", "#cl-rows tr:nth-child(4)", "#cl-rows tr", 2); u.b.close()
        u = UI(pw, which, "ru", 1280); u.tab("exits"); u.clip(f"ex-{which}", "#main .section-head", ".exit:nth-of-type(3), .exit", 8)
        u.p.evaluate("() => document.querySelectorAll('.exit').forEach((e, i) => { if (i > 2) e.remove(); })"); u.clip(f"ex-{which}", "#main .section-head", ".exit", 8); u.b.close()
        u = UI(pw, which, "fa", 1280); u.tab("exits"); u.p.evaluate("() => document.querySelectorAll('.exit').forEach((e, i) => { if (i > 1) e.remove(); })"); u.clip(f"exfa-{which}", ".exit", ".exit", 4); u.b.close()
        u = UI(pw, which, "ru", 1280, "noawg", scale=1.6); u.tab("system"); u.p.locator("section:has(#reapply)").first.screenshot(path=f"{O}/sy-off-{which}.png")
        u.tab("server"); u.p.wait_for_timeout(500); u.p.evaluate("() => document.querySelectorAll('#engine .field').forEach((e) => e.remove())"); u.shot(f"en-{which}", "#engine"); print(which, u.errs); u.b.close()
    u = UI(pw, "proto", "ru", 1280); u.tab("exits"); u.p.click("[data-pick-kind=wg]"); u.p.wait_for_timeout(200); u.clip("ex-pick", "#main .section-head", ".exit", 8); u.b.close()
    u = UI(pw, "proto", "ru", 375); u.tab("exits"); u.p.click("[data-pick-kind=socks]"); u.p.wait_for_timeout(200); u.clip("ex-pick-375", "#main .section-head", ".exit", 8); u.b.close()
    for lang, w, k in (("ru", 1280, "two"), ("ru", 1280, "wgdown"), ("fa", 1280, "two"), ("ru", 375, "two")):
        u = UI(pw, "proto", lang, w, k, scale=1.6 if w > 600 else 2); u.tab("system"); u.p.locator("section:has(#reapply)").first.screenshot(path=f"{O}/sy-{k}-{lang}-{w}.png"); print(lang, w, k, u.wide(), u.errs); u.b.close()
