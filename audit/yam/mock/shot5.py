"""Решение 5: «Готовые правила» → «Для одного сервера»."""
import sys; sys.path.insert(0, "/home/claude/mock")
from ui import *
def norules(which, dns="1.1.1.1, 1.0.0.1"):
    a, D, mk = api(which); s = a("GET", "state")["routing"]
    a("PUT", "routing", {"default": s["default"], "balance": s["balance"], "protos": s.get("protos") or {}, "rules": []}); a("PUT", "server", {"client_dns": dns, "confirm": True})
    return a
def win(pw, which, lang, w, name, act=None, h=1300, own=None):
    def srv(d):
        if own: d["client_dns"] = own
    u = UI(pw, which, lang, w, h=h, server=srv); u.tab("routing"); u.p.click("[data-ready]"); u.p.wait_for_selector("#modal2 .ready")
    if act: act(u); u.p.wait_for_timeout(500)
    u.p.mouse.move(2, 2); u.p.evaluate("document.activeElement.blur()"); u.p.wait_for_timeout(200)
    u.p.locator("#modal2").screenshot(path=f"{OUT}/{name}.png")
    r = u.p.evaluate("(() => { const d = document.querySelector('#modal2'), b = d.querySelector('.modal-body') || d; return [d.scrollHeight - d.clientHeight, b.scrollHeight - b.clientHeight, b.scrollWidth - b.clientWidth, d.getBoundingClientRect().height]; })()"); print(name, r); u.done(name)
one = lambda cc: lambda u: (u.p.click(f"#modal2 [data-one][data-cc={cc}]"), u.p.wait_for_selector(".ready-dns"))
if __name__ == "__main__":
    norules("base"); norules("proto")
    with sync_playwright() as pw:
        win(pw, "base", "ru", 1280, "rd-base-1280"); win(pw, "proto", "ru", 1280, "rd-proto-1280")
        win(pw, "proto", "ru", 1280, "rd-dns-1280", one("ru")); win(pw, "proto", "ru", 1280, "rd-own-1280", one("ru"), own=["94.140.14.14", "94.140.15.15"])
        win(pw, "proto", "ru", 375, "rd-dns-375", one("ru"))
        for l, cc in (("en", "ru"), ("zh", "cn"), ("fa", "ir")): win(pw, "proto", l, 375, f"rd-dns-375-{l}", one(cc)); win(pw, "proto", l, 1280, f"rd-dns-1280-{l}", one(cc))
        def apply(u): one("ru")(u); u.p.click(".dns-pick[data-i='0']"); u.p.wait_for_timeout(3500)
        win(pw, "proto", "ru", 1280, "rd-done-1280", apply)
        def solo(d):
            d["protos_on"] = ["awg"]; d["upstreams"] = []; d["routing"].update(default="direct", protos={}, balance={"on": False, "skip": []}); d["hosts"]["by_proto"] = {"awg": d["hosts"]["by_proto"]["awg"]}
            d["addrs"]["out"] = []
        for w in (1280, 375):
            u = UI(pw, "proto", "ru", w, h=1300, state=solo); u.tab("routing"); u.p.wait_for_timeout(1500)
            u.p.evaluate("(() => { const s = document.querySelector('.rules-add').closest('section'); s.setAttribute('data-shot','1'); })()")
            r = u.p.evaluate("(() => { const s = document.querySelector('[data-shot]').getBoundingClientRect(), q = [...document.querySelectorAll('[data-shot] .rule, [data-shot] [data-rtr], [data-shot] select')].map((x) => x.getBoundingClientRect().bottom); return [s.left, s.top + scrollY, s.width, Math.max(...q.filter((y) => y < s.top + 700)) - s.top + 26]; })()")
            u.p.screenshot(path=f"{OUT}/rd-rules-{w}.png", full_page=True, clip={"x": max(0, r[0] - 10), "y": r[1] - 10, "width": r[2] + 20, "height": r[3] + 10}); u.done()
        win(pw, "proto", "ru", 1280, "t-cascade-after", lambda u: (u.p.click("#modal2 [data-cc=ru]:not([data-one])"), u.p.wait_for_timeout(3500)))
        u = UI(pw, "proto", "ru", 1280); print(u.p.evaluate("JSON.stringify(S.routing.rules.map((r) => [r.lists.map(listName), r.outbound, r.dns]))")); u.done()
