"""Решение 2: три кнопки типа выхода."""
import sys; sys.path.insert(0, "/home/claude/mock")
from ui import *
WG = """[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.66.66.2/32
DNS = 1.1.1.1

[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
AllowedIPs = 0.0.0.0/0
Endpoint = 198.51.100.23:51820
PersistentKeepalive = 25"""
AWG = WG.replace("DNS = 1.1.1.1", "Jc = 4\nJmin = 40\nJmax = 70\nS1 = 86\nS2 = 92\nH1 = 1148\nH2 = 2251\nH3 = 3391\nH4 = 4413")
for which in ("base", "proto"):
    a, D, mk = api(which)
    if not any(u["name"] == "Finland" for u in a("GET", "state")["upstreams"]):
        a("POST", "upstreams", {"name": "Finland", "config": WG, "fallback": "block"})
def top(u, name, last="#u-filef", pad=0):
    # от заголовка окна до поля конфига: остальное в окне прежнее
    r = u.p.evaluate("(q) => { const d = document.querySelector('#modal').getBoundingClientRect(), b = [...document.querySelectorAll(q)].filter((x) => !x.hidden && x.getClientRects().length).pop().getBoundingClientRect(); return [d.left, d.top, d.width, b.bottom - d.top + 14]; }", last)
    u.p.screenshot(path=f"{OUT}/{name}.png", clip={"x": r[0], "y": r[1], "width": r[2], "height": r[3]})
def new(pw, which, lang, w, name, act=None, last="#u-filef"):
    u = UI(pw, which, lang, w, h=1500); u.tab("exits"); u.p.click("#add-up"); u.p.wait_for_selector("#u-kind")
    if act: act(u)
    u.p.wait_for_timeout(300); u.p.evaluate("document.activeElement && document.activeElement.blur()")
    print(name, u.p.evaluate("[...document.querySelectorAll('#u-kind button')].map((b) => b.textContent + (b.getAttribute('aria-pressed') === 'true' ? '*' : '') + (b.disabled ? '-' : ''))"))
    top(u, name, last); u.done(name)
def edit(pw, which, lang, w, name, act=None):
    u = UI(pw, which, lang, w, h=1500); u.tab("exits")
    i = u.p.evaluate("S.upstreams.find((x) => x.name === 'Finland').id"); u.p.click(f"[data-edit='{i}']"); u.p.wait_for_selector("#u-kind")
    if act: act(u)
    u.p.wait_for_timeout(300); u.p.evaluate("document.activeElement && document.activeElement.blur()")
    print(name, u.p.evaluate("[...document.querySelectorAll('#u-kind button')].map((b) => b.textContent + (b.getAttribute('aria-pressed') === 'true' ? '*' : '') + (b.disabled ? '-' : ''))"))
    top(u, name); u.done(name)
if __name__ == "__main__":
    with sync_playwright() as pw:
        new(pw, "base", "ru", 1280, "ex-base-1280"); new(pw, "proto", "ru", 1280, "ex-proto-1280")
        new(pw, "proto", "ru", 1280, "ex-paste-wg", lambda u: u.p.fill("#u-conf", WG))
        new(pw, "base", "ru", 1280, "ex-paste-wg-base", lambda u: u.p.fill("#u-conf", WG))
        new(pw, "proto", "ru", 1280, "t-awg-under-wg", lambda u: (u.p.click("#u-kind [data-v=wg]"), u.p.fill("#u-conf", AWG)))
        new(pw, "proto", "ru", 1280, "t-socks-under-wg", lambda u: (u.p.click("#u-kind [data-v=wg]"), u.p.fill("#u-conf", "socks5://a:b@1.2.3.4:1080")), "#u-conf-h")
        new(pw, "proto", "ru", 1280, "t-vpn-under-wg", lambda u: (u.p.click("#u-kind [data-v=wg]"), u.p.fill("#u-conf", "vpn://AAAA")))
        edit(pw, "base", "ru", 1280, "ex-edit-base"); edit(pw, "proto", "ru", 1280, "ex-edit-proto")
        edit(pw, "proto", "ru", 1280, "t-edit-to-awg", lambda u: u.p.fill("#u-conf", AWG))
        for l in ("ru", "en", "zh", "fa"): new(pw, "proto", l, 375, f"ex-proto-375-{l}")
