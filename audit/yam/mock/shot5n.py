from shot5 import *
a = norules("proto")
press = lambda u: (u.p.click("#modal2 [data-one][data-cc=ru]"), u.p.wait_for_timeout(3500))
with sync_playwright() as pw:
    win(pw, "proto", "ru", 1280, "rd-proto-1280")
    for l in ("ru", "en", "zh", "fa"): win(pw, "proto", l, 375, f"rd-proto-375-{l}"); win(pw, "proto", l, 1280, f"t-1280-{l}")
    a("PUT", "server", {"client_dns": "94.140.14.14, 94.140.15.15", "panel_dns": False, "confirm": True})
    win(pw, "proto", "ru", 1280, "rd-done-1280", press)
    v = a("GET", "server"); print("DNS после нажатия:", v["client_dns"], "DNS на сервере:", v["panel_dns"], [(x["lists"], x["outbound"], x.get("dns")) for x in a("GET", "state")["routing"]["rules"]])
    win(pw, "proto", "ru", 1280, "t-cascade", lambda u: (u.p.click("#modal2 [data-cc=ru]:not([data-one])"), u.p.wait_for_timeout(3500)))
    print("каскад:", [(x["lists"], x["outbound"], x.get("dns")) for x in a("GET", "state")["routing"]["rules"]])
