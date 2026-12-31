from shot5 import *
a = norules("proto")
SRV = lambda: (lambda v: (v["client_dns"], v["panel_dns"]))(a("GET", "server"))
RUL = lambda: [(x["lists"], x["outbound"], x.get("dns")) for x in a("GET", "state")["routing"]["rules"]]
op = lambda cc: lambda u: (u.p.click(f"#modal2 [data-one][data-cc={cc}]"), u.p.wait_for_selector(".ready-dns"))
def own(text, wait=3000):
    def f(u): op("ru")(u); u.p.fill(".dns-own input", text); u.p.click("[data-own]"); u.p.wait_for_timeout(wait)
    return f
def info(u): print("   ", u.p.evaluate("[[...document.querySelectorAll('.ready-dns')].length, document.querySelector('.dns-own input') && [document.querySelector('.dns-own input').value, document.querySelector('.dns-own input').className], [...document.querySelectorAll('#modal2 [data-cc]')].map((b) => b.textContent).filter((x) => x.startsWith('✓')), [...document.querySelectorAll('.toast')].map((x) => x.textContent)]"))
with sync_playwright() as pw:
    win(pw, "proto", "ru", 1280, "rd-dns-1280", op("ru"))
    for l, cc in (("ru", "ru"), ("en", "ru"), ("zh", "cn"), ("fa", "ir")): win(pw, "proto", l, 375, f"rd-dns-375-{l}", op(cc))
    for name, text in (("t-empty", ""), ("t-bad", "мой днс")): win(pw, "proto", "ru", 1280, name, lambda u: (own(text, 1200)(u), info(u))); print(name, SRV(), RUL())
    a("PUT", "server", {"panel_dns": False, "confirm": True})
    win(pw, "proto", "ru", 1280, "t-own", lambda u: (own("94.140.14.14, https://dns.adguard-dns.com/dns-query")(u), info(u))); print("свои:", SRV(), RUL())
    win(pw, "proto", "ru", 1280, "rd-own-1280", op("ru"))
    win(pw, "proto", "ru", 1280, "rd-done-1280", lambda u: (op("ru")(u), u.p.click("[data-cf]"), u.p.wait_for_timeout(3000), info(u))); print("Cloudflare:", SRV(), RUL())
    win(pw, "proto", "ru", 1280, "t-cascade", lambda u: (u.p.click("#modal2 [data-cc=ru]:not([data-one])"), u.p.wait_for_timeout(3000), info(u))); print("каскад:", SRV(), RUL())
