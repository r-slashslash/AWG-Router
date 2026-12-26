import json, os, sys, time
from playwright.sync_api import sync_playwright
OUT = "/home/claude/mock/shots"
MB = 125000                       # байт/с в 1 Мбит/с
SPEED = {"Anna iPhone": (8.7, .1), "Anna MacBook": (87.4, 12.6), "Dad": (234, 18.2), "Guest": (9.8, 4.7), "My phone": (0.31, 0.04)}
ON = {"Anna iPhone", "Anna MacBook", "Dad", "Guest", "My phone"}
def patch(st, kind, D):
    f = f"/home/claude/mock/state-{kind}.json"           # обоим кодам — один и тот же ответ панели
    if not os.path.exists(f):
        json.dump(patch_(st, kind, D), open(f, "w"))
    return json.load(open(f))
def patch_(st, kind, D):
    now, name = st["now"], {v: k for k, v in D["pk"].items()}
    st["awg_engine"]["notice"] = None; st["demo"] = False
    up = {u["name"]: "up:" + u["id"] for u in st["upstreams"]}
    if kind != "bal":                                    # «По умолчанию» — один выход, без балансировки: как у большинства
        st["routing"]["default"] = up["Netherlands"]; st["routing"]["balance"] = {"on": False, "skip": []}; st["routing"]["protos"] = {}
        st["balance"] = {**st["balance"], "members": [], "protos": {}}; n0 = [x["num"] for x in st["upstreams"] if x["name"] == "Netherlands"][0]
        st["global_effective"] = n0; st["proto_effective"] = {q: n0 for q in ("awg", "wg", "socks")}
    for c in st["clients"]:
        man = {"Dad": up["Germany"], "Living room TV": up["Germany"], "Office router": "direct"}.get(c["name"])
        num = {"up:" + x["id"]: x["num"] for x in st["upstreams"]}
        c["effective"] = num.get(man or up["Netherlands"], man)
        if kind != "bal": c["default"], c["balanced"] = up["Netherlands"], False
    for c in st["clients"]:
        n = c["name"]
        if n in ON: c["live"] = {**(c.get("live") or {}), "handshake": now - 25}
        elif n == "Office router": c["live"] = {**(c.get("live") or {}), "handshake": now - 3 * 3600}
        elif n == "Living room TV": c["live"] = None            # никогда не был в сети
        if n == "Office router" and kind != "one": c["proto"], c["ip"] = "wg", "10.8.2.3"
    if kind != "nogroup":
        ks = [D["pk"]["Anna iPhone"], D["pk"]["Anna MacBook"]]
        rows = [c for c in st["clients"] if c["public_key"] in ks]
        tr = {k: sum((r.get("traffic") or {}).get(k, 0) for r in rows) for k in ("month_rx", "month_tx", "total_rx", "total_tx")}
        for r, d in zip(rows, ("iPhone", "MacBook")): r["client"], r["device"], r["name"] = "c_anna", d, "Anna"; r["limits"] = {}
        st["groups"] = {"c_anna": {"name": "Anna", "enabled": True, "devices": [r["public_key"] for r in rows], "traffic": tr}}
    sp = {D["pk"][n]: [int(a * MB), int(b * MB)] for n, (a, b) in SPEED.items()}
    st["speeds"] = sp if kind != "still" else {}
    for u in st["upstreams"]:
        u["health"] = {**(u.get("health") or {}), "state": "up", "healthy": True, "handshake_age": 40, "latency_ms": 62, "error": None}
        u["speed"] = {"Netherlands": [int(18.4 * MB), int(243 * MB)], "Germany": [int(.4 * MB), int(12.5 * MB)], "USA proxy": [int(2.1 * MB), int(96.3 * MB)]}.get(u["name"], [0, 0])
        if u["name"] == "Germany": u["width_down"], u["width_up"] = 800, 300
    st["protos_on"] = {"one": ["awg"], "noawg": ["wg", "socks"], "none": []}.get(kind, ["awg", "wg", "socks"])
    st["servers"] = {p: "on" if p in st["protos_on"] else "off" for p in ("awg", "wg", "socks")}
    st["all_off"] = not st["protos_on"]
    st["target"] = {**st["target"], "container": "amnezia-awg2", "kind": "container", "off": "awg" not in st["protos_on"]}
    if kind == "wgdown": st["servers"]["wg"] = "down"
    st["servers_at"] = {"wg": {"container": "awg-router-wg", "kind": "container", "iface": "awgw0", "conf": "/opt/amnezia/wg/awgw0.conf"}, "socks": {"container": "awg-router-socks", "kind": "container"}}
    st["awg_engine"].update({"server": "kernel", "exits_now": "kernel", "exits_wg": "wg"}); st["awg_engine"]["module"] = {**st["awg_engine"]["module"], "loaded": True, "ok": True, "version": "3.1.20260812"}
    v = st["version"]; v.update({"current": "1.27.0", "latest": "1.28.0" if kind == "upd" else "1.27.0", "available": kind == "upd", "error": None})
    return st
class UI:
    def __init__(s, pw, which, lang="ru", w=1280, kind="two", theme="dark", h=None, scale=None):
        s.D = json.load(open(f"/home/claude/mock/{which}.json")); s.errs = []; s.tag = f"{which}-{lang}-{w}"
        s.b = pw.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
        c = s.b.new_context(viewport={"width": w, "height": h or 900}, device_scale_factor=scale or (1.25 if w > 600 else 2), is_mobile=w < 600, has_touch=w < 600, color_scheme=theme, bypass_csp=True, timezone_id="Asia/Singapore")
        c.add_init_script(f"localStorage.setItem('awgr.lang','{lang}');localStorage.setItem('awgr-theme','{theme}')")
        s.p = c.new_page(); s.p.on("pageerror", lambda e: s.errs.append(str(e)))
        s.p.on("console", lambda m: s.errs.append(m.text) if m.type == "error" and "401" not in m.text else None)
        def rt(route):
            r = route.fetch()
            j = r.json() if r.status == 200 else None
            if j is None or "upstreams" not in j: return route.fulfill(response=r)
            return route.fulfill(response=r, body=json.dumps(patch(j, kind, s.D)))
        s.p.route("**/api/state*", rt)
        s.p.goto(s.D["url"] + "/"); s.p.fill("#login-pass", s.D["pw"]); s.p.click("#login-form button[type=submit]"); s.p.wait_for_selector("#brand-traffic b", timeout=20000); s.p.wait_for_timeout(600)
        s.p.evaluate("() => { pollOn = false; clearTimeout(pollTimer); }")
    def tab(s, n):
        s.p.click(f"#tabs [data-tab={n}]"); s.p.wait_for_timeout(500)
    def wide(s): return s.p.evaluate("() => document.documentElement.scrollWidth - document.documentElement.clientWidth")
    def shot(s, name, loc): s.p.locator(loc).first.screenshot(path=f"{OUT}/{name}.png")
    def clip(s, name, a, b=None, pad=10):
        """от верха элемента a до низа элемента b"""
        r = s.p.evaluate("([a, b]) => { const f = (e) => e.getBoundingClientRect(), A = f(document.querySelector(a)), B = f(b ? [...document.querySelectorAll(b)].pop() : document.querySelector(a)); return [Math.min(A.left, B.left), A.top + scrollY, Math.max(A.right, B.right), B.bottom + scrollY]; }", [a, b])
        s.p.screenshot(path=f"{OUT}/{name}.png", full_page=True, clip={"x": max(0, r[0] - pad), "y": max(0, r[1] - pad), "width": r[2] - r[0] + 2 * pad, "height": r[3] - r[1] + 2 * pad})
