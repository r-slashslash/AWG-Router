"""Новые слова (В19)."""
import sys, time; sys.path.insert(0, "/home/claude/mock")
from ui import *
from shot3 import live, st
def part(u, name, a, b=None, pad=12, box="#modal"):
    """кусок окна: от элемента a до b"""
    u.p.evaluate("(a) => [...document.querySelectorAll(a)].filter((x) => x.getClientRects().length)[0].scrollIntoView({ block: 'center' })", a)
    r = u.p.evaluate("([a, b]) => { const f = (q) => [...document.querySelectorAll(q)].filter((x) => x.getClientRects().length), A = f(a)[0].getBoundingClientRect(), B = (b ? f(b).pop() : f(a)[0]).getBoundingClientRect(); return [Math.min(A.left, B.left), A.top, Math.max(A.right, B.right), B.bottom]; }", [a, b])
    u.p.mouse.move(2, 2); u.p.evaluate("document.activeElement && document.activeElement.blur()"); u.p.wait_for_timeout(150)
    u.p.screenshot(path=f"{OUT}/{name}.png", clip={"x": max(0, r[0] - pad), "y": max(0, r[1] - pad), "width": r[2] - r[0] + 2 * pad, "height": r[3] - r[1] + 2 * pad})
LIST = "youtube.com\nytimg.com\ngooglevideo.com"
def rule(pw, which, lang, w, name, text, save=False):
    u = UI(pw, which, lang, w, h=1500 if w > 600 else 1000); u.tab("routing"); u.p.click(".rules-add .btn.primary"); u.p.wait_for_selector("#rw-add"); u.p.select_option("#rw-add", "new:domains"); u.p.wait_for_selector("#l-src")
    u.p.fill("#l-src", text); u.p.wait_for_timeout(200)
    if save:
        part(u, name + "-typed", "#rw-form"); u.p.click("#lf-save"); u.p.wait_for_selector(".rw-list"); u.p.wait_for_timeout(1200); part(u, name, "#rw-rows")
        print(name, u.p.locator("#rw-rows").inner_text().replace("\n", " | ")); u.p.click(".rw-list [data-edit]"); u.p.wait_for_timeout(900); print("   field:", repr(u.p.input_value("#l-src")))
    else: part(u, name, "#rw-form")
    u.done(name)
def exitw(pw, which, lang, w, name):
    u = UI(pw, which, lang, w, h=2400); u.tab("exits"); u.p.click("#add-up"); u.p.wait_for_selector("#u-doms"); u.p.fill("#u-doms", LIST); u.p.wait_for_timeout(200)
    part(u, "ex-sites-" + name, "#u-route legend", "#u-route .field:nth-of-type(1)"); part(u, "ex-spare-" + name, "#u-sparef"); u.done(name)
def dial(pw, which, lang, w, name):
    u = UI(pw, which, lang, w, h=1200); u.tab("clients"); u.p.click("#add-client"); u.p.wait_for_selector("#modal[open]"); u.p.wait_for_timeout(300)
    u.p.locator("#modal").screenshot(path=f"{OUT}/{name}.png"); u.done(name)
def accept(pw, which, lang, w, name, off):
    u = UI(pw, which, lang, w, h=1500, server=live(True), state=st); u.tab("server"); u.p.click("#s-proto [data-proto=socks]"); u.p.wait_for_selector("#s-accept")
    if off: u.p.click(f"#{off}"); u.p.wait_for_timeout(200)
    part(u, name, "#s-accept"); u.done(name)
def cloud(d):
    x = {"ip": "52.18.4.77", "state": "bad", "error": {"$t": "addr.taken", "p": {}}, "ours": False, "removed": True, "inside": False, "seen": None, "cc": None, "cloud": True}
    d["addrs"]["in"] = [x]; d["addrs"]["out"] = []
    for p, H in d["hosts"]["by_proto"].items(): H["extra"] = ["52.18.4.77"]; H["choices"] = ["203.0.113.5", "52.18.4.77"]; H["default"] = "203.0.113.5"
    return st(d)
def cloudsrv(d):
    live(True)(d); d["client_host"] = "203.0.113.5"; d["extra_hosts"] = ["52.18.4.77"]; d["out_hosts"] = []
def cl(pw, which, lang, w, name):
    u = UI(pw, which, lang, w, h=1500, server=cloudsrv, state=cloud); u.tab("server"); u.p.wait_for_selector("#s-extra")
    u.p.evaluate("document.querySelector('#s-extra').closest('.field').setAttribute('data-shot','1')"); part(u, name, "[data-shot]")
    if w > 600: u.tab("routing"); u.p.click("[data-addr-in='52.18.4.77']"); u.p.wait_for_timeout(300); part(u, name + "-win", "#modal h2, #modal h3", ".addr-head")
    u.done(name)
def upd(pw, which, lang, w, name, stop, dns=True):
    def f(d):
        d["version"] = {**d["version"], "available": True, "latest": "1.28.0"}; d["settings"]["on_stop"] = stop; d["settings"]["panel_dns"] = dns
        for c in d["clients"]:
            if c.get("effective") == "block" and stop == "restore": c["effective"] = "direct"
        return d
    u = UI(pw, which, lang, w, h=1000, state=f); u.tab("system"); u.p.click("[data-update]"); u.p.wait_for_timeout(400)
    b = u.p.evaluate("(() => { const e = document.querySelector(`#askbar`); return e && e.outerHTML.slice(0, 120); })()")
    u.p.mouse.move(2, 700); print(name, b, "|", u.p.locator("#askbar").first.inner_text().replace("\n", " ")); u.p.locator("#askbar").first.screenshot(path=f"{OUT}/{name}.png"); u.done(name)
def restore(pw, which, lang, w, name, bk, names):
    """копия сделана раньше; names — клиенты, заведённые после неё"""
    u = UI(pw, which, lang, w, h=1200); u.tab("system"); u.p.set_input_files("#bk-file", bk); u.p.wait_for_selector("#bk-srv"); u.p.wait_for_timeout(400)
    u.p.mouse.move(2, 2); u.p.evaluate("document.activeElement.blur()"); u.p.locator("#modal").screenshot(path=f"{OUT}/{name}.png"); print(name, "|", u.p.locator("#modal label.check").first.inner_text().replace("\n", " / "))
    if name.startswith("bk-proto-1280"):       # после восстановления: то же окно, что панель показывает о портах и адресах
        u.p.evaluate("(n) => { closeModal(); openModal(t('bk.restore_title'), `<p style=\"margin-top:0\">${esc(t('bk.done_server'))}</p><p class=\"warn-text\">${esc(t('ev.restored_dropped', { names: n }))}</p>`, `<button class=\"btn primary\" data-close>${esc(t('btn.close'))}</button>`); }", names)
        u.p.wait_for_timeout(300); u.p.evaluate("document.activeElement.blur()"); u.p.locator("#modal").screenshot(path=f"{OUT}/bk-after.png")
    u.done(name)
