from ui import *
SEC = "#main .section"
with sync_playwright() as pw:
    reset("base", False); reset("proto", False)
    for which in ("base", "proto"):
        for w in (1280, 375):
            u = UI(pw, which, "ru", w); u.p.evaluate("() => refresh()"); u.p.wait_for_timeout(1500); u.clip(f"ov-{which}-{w}", ".ov-h2", ".ov-c2 > .panel:first-child", 12); u.tab("routing"); u.clip(f"rt0-{which}-{w}", SEC, [SEC, ".default-row"], 12); u.b.close()
    for lang in ("ru", "fa"):
        u = UI(pw, "proto", lang, 375); u.tab("routing"); u.p.click("[data-ready]"); u.p.wait_for_timeout(300); u.p.mouse.move(2, 2); u.p.wait_for_timeout(150); u.p.locator("#modal2").screenshot(path=f"{OUT}/win-{lang}-375.png"); u.b.close()
