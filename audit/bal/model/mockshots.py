import os, sys, tempfile, time, importlib.util, json
ROOT = "/home/claude/work/mock"
spec = importlib.util.spec_from_file_location("make", ROOT + "/tools/screenshots/make.py")
make = importlib.util.module_from_spec(spec); spec.loader.exec_module(make)
from playwright.sync_api import sync_playwright
OUT = "/home/claude/work/shots"; os.makedirs(OUT, exist_ok=True)
Panel = next(v for v in vars(make).values() if isinstance(v, type) and hasattr(v, "start") and hasattr(v, "stop"))
d = tempfile.mkdtemp()
pn = Panel(d, 8123); pn.start()
try:
    api = make.Api(pn.url)
    api("POST", "login", {"password": make.PASSWORD})
    api("POST", "users", {"name": "Телефон"})
    base = api("GET", "users/" + make.urllib.parse.quote(next(c["public_key"] for c in api("GET", "state")["clients"] if c["name"] == "Телефон"), safe="") + "/config")["conf"]
    import re
    def awg(addr, ep):
        import base64
        c = re.sub(r"(?m)^PublicKey\s*=.*$", "PublicKey = " + base64.b64encode(os.urandom(32)).decode(), base)
        c = re.sub(r"(?m)^Address\s*=.*$", "Address = " + addr, c)
        return re.sub(r"(?m)^Endpoint\s*=.*$", "Endpoint = " + ep, c)
    ids = {}
    for n, (name, w) in enumerate((("Финляндия", 1000), ("Германия", 300), ("Нидерланды", None)), 1):
        ids[name] = api("POST", "upstreams", {"name": name, "config": awg(f"10.9.{n}.2/32", f"203.0.113.{n}0:47823"), "fallback": "block", "width": w or ""})["id"]
    st = api("GET", "state")
    old = [u["id"] for u in st["upstreams"] if u["id"] not in ids.values()]
    for o in old:
        api("DELETE", "upstreams/" + o, {"replace": "direct"})
    api("PUT", "routing", {"default": "block", "rules": [], "balance": {"on": True, "skip": []}})
    time.sleep(12)
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
        def page(w, h, mobile, lang="ru", mock="1"):
            ctx = b.new_context(viewport={"width": w, "height": h}, device_scale_factor=2, is_mobile=mobile, has_touch=mobile, color_scheme="light", locale="ru-RU")
            ctx.add_init_script(f"localStorage.setItem('awgr.lang','{lang}');localStorage.setItem('awgr-theme','light');localStorage.setItem('mock','{mock}')")
            pg = ctx.new_page(); errs = []
            pg.on("pageerror", lambda e: errs.append(str(e)))
            pg.goto(pn.url + "/")
            pg.fill("#login-pass", make.PASSWORD); pg.click("#login-form button[type=submit]")
            pg.wait_for_selector("#brand-traffic b", timeout=15000); pg.wait_for_timeout(1500)
            pg.evaluate(make.CLEAN)
            return pg, errs
        def window(pg, name, uid):
            pg.click("#tabs [data-tab=exits]"); pg.wait_for_timeout(700)
            pg.click(f"[data-edit='{uid}']"); pg.wait_for_selector("#u-w"); pg.wait_for_timeout(400)
            pg.evaluate("() => { let e = document.querySelector('#u-w'); while (e && !(e.scrollHeight > e.clientHeight + 5 && /auto|scroll/.test(getComputedStyle(e).overflowY))) e = e.parentElement; if (e) e.scrollTop = e.scrollHeight; }")
            pg.wait_for_timeout(300)
            pg.locator("#modal").screenshot(path=f"{OUT}/{name}.png")
        pg, e1 = page(1280, 860, False)
        pg.click("#tabs [data-tab=exits]"); pg.wait_for_timeout(700)
        pg.locator("#main .panel.exit").first.screenshot(path=f"{OUT}/card.png")
        window(pg, "window", ids["Германия"])
        pg.keyboard.press("Escape"); pg.wait_for_timeout(300)
        pg.click("#tabs [data-tab=routing]"); pg.wait_for_timeout(700)
        pg.locator("#g-bal-awg").screenshot(path=f"{OUT}/bal.png")
        pg2, e2 = page(1280, 860, False, mock="2")
        window(pg2, "window2", ids["Германия"])
        pg3, e3 = page(375, 760, True)
        window(pg3, "window-m", ids["Германия"])
        for lang in ("en", "zh", "fa"):
            q, e = page(1280, 860, False, lang); window(q, "window-" + lang, ids["Германия"]); print(lang, e)
        print(e1, e2, e3)
        b.close()
finally:
    pn.stop()
