"""Глаз на часть 5а: окно выхода (сервер во внутренней сети) и состояния адресов на «Сервере»."""
import base64, json, os, re, sys, tempfile, time
sys.path.insert(0, "/home/claude/awg-router/tools/screenshots")
import make
from playwright.sync_api import sync_playwright
OUT = "/home/claude/work31j/shots"
d = tempfile.mkdtemp(); p = make.Panel(d, make.free_port()); p.start()
try:
    api = make.Api(p.url); api("POST", "login", {"password": make.PASSWORD})
    k = lambda: base64.b64encode(bytes([0x40 | x if i == 31 else x for i, x in enumerate(os.urandom(32))])).decode()
    WG = lambda a, e: f"[Interface]\nPrivateKey = {k()}\nAddress = {a}/32\nMTU = 1280\n\n[Peer]\nPublicKey = {k()}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {e}\n"
    for _ in range(40):
        st = api("GET", "state")
        if st.get("target") and st["target"].get("exists"): break
        time.sleep(.5)
    print("server:", json.dumps(api("PUT", "server", {"out_hosts": ["10.0.0.5", "198.51.100.9", "198.51.100.10"], "extra_hosts": ["10.0.0.2"]}))[:200])
    uid = api("POST", "upstreams", {"name": "Internal", "config": WG("10.7.0.5", "10.0.0.3:51820"), "bind": "198.51.100.10", "spare": "203.0.113.7:51820"})["id"]
    err = {"k": "addr.no_connection"}
    OUTS = [{"ip": "10.0.0.5", "state": "bad", "seen": None, "cc": None, "error": {"$t": "socks.timeout", "p": {}}, "ours": False, "removed": False, "inside": True},
            {"ip": "198.51.100.9", "state": "bad", "seen": None, "cc": None, "error": {"$t": "socks.timeout", "p": {}}, "ours": False, "removed": True, "inside": False},
            {"ip": "198.51.100.10", "state": "ok", "seen": "198.51.100.10", "cc": "DE", "error": None, "ours": True, "removed": False, "inside": False}]
    INS = [{"ip": "10.0.0.2", "state": "ok", "seen": None, "cc": None, "error": None, "ours": False, "removed": False, "inside": True}]
    def patch(route):
        r = route.fetch(); j = r.json()
        if j.get("addrs"): j["addrs"]["out"], j["addrs"]["in"] = OUTS, INS
        route.fulfill(response=r, json=j)
    with sync_playwright() as pw:
        b = pw.chromium.launch(executable_path="/usr/bin/google-chrome")
        for lang in ("ru", "en", "zh", "fa"):
            for w, h in ((1280, 900), (375, 800)):
                cx = b.new_context(viewport={"width": w, "height": h}); pg = cx.new_page(); errs = []
                pg.on("console", lambda m: errs.append(m.text) if m.type == "error" else None); pg.on("pageerror", lambda e: errs.append(str(e)))
                pg.route("**/api/state*", patch)
                pg.goto(p.url + "/"); pg.evaluate(f"localStorage.setItem('awgr.lang','{lang}')")
                pg.reload(); pg.fill("#login-form input[type=password]", make.PASSWORD); pg.click("#login-form button[type=submit]")
                pg.wait_for_selector("#tabs [data-tab=server]"); errs.clear(); pg.click("#tabs [data-tab=server]"); pg.wait_for_timeout(1200)
                lines = pg.eval_on_selector_all(".addr-st", "x=>x.map(e=>e.innerText)")
                print(lang, w, "server lines:", lines)
                if pg.locator(".addr-st").count():
                    pg.locator(".addr-st").first.scroll_into_view_if_needed(); pg.screenshot(path=f"{OUT}/srv-{lang}-{w}.png")
                pg.click("#tabs [data-tab=upstreams]") if pg.locator("#tabs [data-tab=upstreams]").count() else pg.click("#tabs [data-tab=exits]")
                pg.wait_for_timeout(500)
                pg.evaluate("id=>editUpstream(id)", uid); pg.wait_for_timeout(700)
                hint = pg.locator("#u-inside")
                print(lang, w, "hint:", hint.count(), hint.count() and hint.is_visible(), hint.count() and hint.inner_text())
                pg.locator("#u-spare").scroll_into_view_if_needed()
                pg.screenshot(path=f"{OUT}/spare-{lang}-{w}.png")
                wide = pg.evaluate("()=>document.documentElement.scrollWidth-innerWidth")
                print("   overflow", wide, "errors", errs[:3]); cx.close()
        b.close()
finally: p.stop()
