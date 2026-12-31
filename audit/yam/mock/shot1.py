import sys; sys.path.insert(0, "/home/claude/mock")
from ui import *
tok = json.load(open("/home/claude/mock/tok.json"))
def share(pw, which, lang, w, theme, name, dev=None):
    u = UI(pw, which, lang, w, theme, login=False, h=1000)
    t = tok[which]; url = t.get("url") or t.get("link") or ""
    path = "/s/" + url.rstrip("/").rsplit("/", 1)[-1]
    u.p.goto(u.D["url"].rsplit("/p", 1)[0] + path); u.p.wait_for_selector(".dev-chip", timeout=15000); u.p.wait_for_timeout(500)
    if dev is not None: u.p.locator(".dev-chip").nth(dev).click(); u.p.wait_for_timeout(900)
    u.p.locator("#main section").nth(1).screenshot(path=f"{OUT}/{name}.png"); print(name, [x for x in u.p.locator(".dev-chip").all_inner_texts()]); u.done(name)
with sync_playwright() as pw:
    for which in ("base", "proto"):
        share(pw, which, "ru", 1280, "light", f"dev-{which}-1280"); share(pw, which, "ru", 375, "light", f"dev-{which}-375")
        share(pw, which, "ru", 1280, "dark", f"devsx-{which}-1280-dark", 2)
    for l in ("en", "zh", "fa"):
        share(pw, "proto", l, 375, "light", f"dev-proto-375-{l}")
