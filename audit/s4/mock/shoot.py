"""Снимки макетов: shoot.py [вид …]. Код — временная ветка (wt4), данные об адресах подставлены в ответ /api/state."""
import json, sys, os
from playwright.sync_api import sync_playwright
D = json.load(open("/home/claude/mock/demo.json")); OUT = "/home/claude/mock/shots"
A2, RL = "203.0.113.20", "relay.example.com"
WG = {"Dad": "10.8.2.2", "Office router": "10.8.2.3"}
def patch(body, kind):
    by = {"awg": {"default": "203.0.113.5", "extra": [A2, RL], "port": 47823}, "wg": {"default": "203.0.113.5", "extra": [A2, RL], "port": 6184},
          "socks": {"default": "203.0.113.5", "extra": [], "port": 4777}}
    ports = {A2: {"awg": 443, "wg": 8443}, RL: {"relay": True, "awg": 5000, "wg": 5001}}
    host = {"Guest": A2, "Living room TV": A2, "Office router": RL, "Anna MacBook": RL}
    if kind == "same":
        by["awg"]["extra"] = ["203.0.113.5"]; by["wg"]["extra"] = []; ports = {"203.0.113.5": {"awg": 443}}; host = {"Guest": "203.0.113.5"}
    if kind == "err": ports[A2]["err"] = {"awg": "nft: Operation not supported"}
    if kind == "new": ports = {}
    if kind == "one": by["awg"]["extra"] = [A2]
    for p, x in by.items(): x["choices"] = list(dict.fromkeys([x["default"], *x["extra"]]))
    st = body
    one = kind in ("one", "same")
    st["protos_on"] = ["awg"] if one else ["awg", "wg"]
    st["servers"] = {**st.get("servers", {}), "awg": "on", "wg": "off" if one else "on"}
    for c in st["clients"]:
        if not one and c["name"] in WG: c["proto"], c["ip"] = "wg", WG[c["name"]]
        c["host"] = host.get(c["name"])
    st["hosts"] = {"default": "203.0.113.5", "choices": by["awg"]["choices"], "by_proto": by, "ports": ports}
    st["addrs"]["in"] = [{"ip": A2, "state": "ok", "ours": True}]
    return st
def srvpatch(b, kind):
    b["extra_hosts"] = [A2, RL] if kind != "same" else ["203.0.113.5"]
    return b
def page(pw, lang="ru", w=1280, h=900, kind="two", theme="dark"):
    b = pw.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
    ctx = b.new_context(viewport={"width": w, "height": h}, device_scale_factor=1.25 if w > 600 else 2, is_mobile=w < 600, has_touch=w < 600, color_scheme=theme, bypass_csp=True, timezone_id="Asia/Singapore")
    ctx.add_init_script(f"localStorage.setItem('awgr.lang','{lang}');localStorage.setItem('awgr-theme','{theme}')")
    pg = ctx.new_page(); errs = []
    pg.on("pageerror", lambda e: errs.append(str(e))); pg.on("console", lambda m: errs.append(m.text) if m.type == "error" and "401" not in m.text else None)
    def rt(route, req):
        r = route.fetch()
        if r.status != 200: return route.fulfill(response=r)
        j = r.json()
        if "clients" in j and "upstreams" in j: j = patch(j, kind)
        return route.fulfill(response=r, body=json.dumps(j), headers={**r.headers, "content-type": "application/json"})
    pg.route("**/api/state*", rt)
    def rs(route, req):
        r = route.fetch(); j = r.json() if req.method == "GET" and r.status == 200 else None
        return route.fulfill(response=r, body=json.dumps(srvpatch(j, kind))) if j else route.fulfill(response=r)
    pg.route("**/api/server", rs)
    pg.goto(D["url"] + "/"); pg.fill("#login-pass", D["pw"]); pg.click("#login-form button[type=submit]"); pg.wait_for_selector("#brand-traffic b", timeout=20000); pg.wait_for_timeout(1500)
    pg.evaluate("() => { pollOn = false; clearTimeout(pollTimer); document.querySelectorAll('.banner.info').forEach((b) => b.remove()); }")
    return b, pg, errs
def tab(pg, n): pg.click(f"#tabs [data-tab={n}]"); pg.wait_for_timeout(700)
def wide(pg, name):
    o = pg.evaluate("() => document.documentElement.scrollWidth - document.documentElement.clientWidth")
    m = pg.evaluate("() => { const d=document.querySelector('dialog[open]'); return d ? d.scrollWidth - d.clientWidth : 0 }")
    if o > 0 or m > 0: print("WIDE", name, o, m)
def cards(pg, name):
    tab(pg, "routing"); el = pg.locator("#ra-sec"); el.scroll_into_view_if_needed(); pg.wait_for_timeout(200); wide(pg, name)
    g = pg.locator("#ra-sec .addr-cards").first
    bb = pg.locator("#ra-sec").bounding_box(); gb = g.bounding_box()
    y = pg.evaluate("() => scrollY")
    pg.screenshot(path=f"{OUT}/{name}.png", full_page=True, clip={"x": max(0, bb["x"] - 12), "y": bb["y"] + y - 8, "width": bb["width"] + 24, "height": gb["y"] + gb["height"] - bb["y"] + 20})
def win(pg, i, name, act=None):
    pg.locator("[data-addr-in]").nth(i).click(); pg.wait_for_selector("dialog[open] #ra-q"); pg.wait_for_timeout(250)
    if act: act(pg); pg.wait_for_timeout(150)
    wide(pg, name); pg.locator("dialog[open]").screenshot(path=f"{OUT}/{name}.png"); pg.keyboard.press("Escape"); pg.wait_for_timeout(200)
def run(what):
    with sync_playwright() as pw:
        for lang, w, kind in what:
            b, pg, errs = page(pw, lang, w, 1500 if w > 600 else 1400, kind); s = f"{lang}-{w}" + ("" if kind == "two" else "-" + kind)
            cards(pg, "cards-" + s)
            if kind == "two":
                win(pg, 1, "own-" + s); win(pg, 2, "relay-" + s)
                tab(pg, "server"); pg.wait_for_timeout(600)
                f = pg.locator("#s-extra").locator("xpath=ancestor::label"); f.screenshot(path=f"{OUT}/srv-{s}.png")
                tab(pg, "clients"); pg.locator("tr[data-pk]:has-text('Guest'), [data-pk]:has-text('Guest')").first.click(); pg.wait_for_selector("dialog[open] #c-view"); pg.click("#c-view [data-v=connect]"); pg.wait_for_selector("dialog[open] #c-host", timeout=8000); pg.wait_for_timeout(500)
                print(s, "client select:", pg.locator("#c-host option").all_inner_texts()); wide(pg, "client-" + s)
                pg.locator("#c-host").locator("xpath=ancestor::label").screenshot(path=f"{OUT}/client-{s}.png"); pg.keyboard.press("Escape"); pg.wait_for_timeout(300)
                tab(pg, "exits")
                for v in ("a", "b"):
                    pg.evaluate(f"() => {{ window.MOCK_CALL='{v}'; window.MOCK_AT=1; editUpstream('{D['rev']}'); }}"); pg.wait_for_selector("dialog[open] #u-conf"); pg.wait_for_timeout(500); wide(pg, "exit-" + v + s)
                    bx = pg.locator("dialog[open]").bounding_box(); ro = pg.locator("#u-route").bounding_box()
                    pg.screenshot(path=f"{OUT}/exit{v}-{s}.png", clip={"x": bx["x"], "y": bx["y"], "width": bx["width"], "height": ro["y"] - bx["y"] - 4}); pg.keyboard.press("Escape"); pg.wait_for_timeout(300)
            elif kind == "same": win(pg, 1, "win-" + s)
            elif kind == "err": win(pg, 1, "win-" + s)
            elif kind == "one": win(pg, 1, "win-" + s)
            if errs: print(s, "ERR", errs[:3])
            b.close()
if __name__ == "__main__":
    a = sys.argv[1:] or ["ru:1280:two"]
    run([(x.split(":")[0], int(x.split(":")[1]), x.split(":")[2]) for x in a])
