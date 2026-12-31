"""Решение 3: общий список адресов."""
import sys; sys.path.insert(0, "/home/claude/mock")
from ui import *
def live(proto):
    def f(d):
        d["wg"].update(available=True, running=True, port=5186, address="10.9.1.0/24", kind="container", iface="awgw0", dns_configs=["10.8.1.1"], subnet_locked=True, subnet_lock="clients")
        d["socks"].update(available=True, running=True, listening=True, port=4777, udp_last=4779, address="10.10.1.0/24", kind="container", local_hosts=["127.0.0.1"], fails_day=0)
        if proto: d["socks"]["client_host"] = "vpn.example.com"
    return f
def st(d):
    for p, port in (("wg", 5186), ("socks", 4777)): d["hosts"]["by_proto"][p]["port"] = port
    return d
def addr(pw, which, lang, w, p, name, act=None, theme="light"):
    u = UI(pw, which, lang, w, theme, h=1400, server=live(which == "proto"), state=st); u.tab("server")
    u.p.click(f"#s-proto [data-proto={p}]"); u.p.wait_for_timeout(500)
    if act: act(u); u.p.wait_for_timeout(400)
    b = u.p.evaluate("(() => { let e = document.querySelector('#s-in').closest('.panel'); const s = e.closest('section') || e; const r = s.getBoundingClientRect(); return [s.tagName, s.className, r.width, r.height, scrollY]; })()")
    u.p.evaluate("document.querySelector('#s-in').closest('section').setAttribute('data-shot','1')")
    u.p.locator("[data-shot]").screenshot(path=f"{OUT}/{name}.png"); print(name, b, u.p.input_value("#s-in"), "|", u.p.input_value("#s-extra"), "|", u.p.input_value("#s-out-main"), "|", u.p.input_value("#s-out")); u.done(name)
if __name__ == "__main__":
    with sync_playwright() as pw:
        for p in ("awg", "wg", "socks"):
            for which in ("base", "proto"): addr(pw, which, "ru", 1280, p, f"ad-{which}-{p}")
        for l in ("en", "zh", "fa"): addr(pw, "proto", l, 375, "wg", f"ad-proto-wg-375-{l}")
        addr(pw, "proto", "ru", 375, "wg", "ad-proto-wg-375-ru")
