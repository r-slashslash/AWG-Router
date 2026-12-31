import sys; sys.path.insert(0, "/home/claude/mock")
from ui import *
from shot3 import st, live
def win(pw, which, lang, w, host, main, name):
    u = UI(pw, which, lang, w, h=1500, state=st); u.tab("routing"); u.p.wait_for_selector("#ra-sec")
    if name.startswith("card"): u.p.locator("#ra-sec").screenshot(path=f"{OUT}/{name}.png"); return u.done(name)
    u.p.click(f"[data-addr-in='{host}'][data-main='{main}']"); u.p.wait_for_timeout(400); u.p.evaluate("document.activeElement.blur()")
    u.p.locator("#modal").screenshot(path=f"{OUT}/{name}.png"); print(name, u.p.locator("#modal .modal-foot button, #modal footer button").all_inner_texts()); u.done(name)
with sync_playwright() as pw:
    for which in ("base", "proto"):
        win(pw, which, "ru", 1280, "", "", f"card-{which}")
        win(pw, which, "ru", 1280, "198.51.100.7", "", f"win-{which}")
        win(pw, which, "ru", 1280, "vpn.example.com", "1", f"winmain-{which}")
    win(pw, "proto", "ru", 375, "198.51.100.7", "", "win-proto-375")
    win(pw, "proto", "fa", 375, "198.51.100.7", "", "win-proto-375-fa")
