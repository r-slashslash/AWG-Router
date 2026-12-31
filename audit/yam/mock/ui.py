import json, os, sys
from playwright.sync_api import sync_playwright
OUT = os.environ.get("OUT", "/home/claude/mock/page/shots")
class UI:
    def __init__(s, pw, which, lang="ru", w=1280, theme="light", h=None, scale=None, state=None, server=None, login=True):
        s.D = json.load(open(f"/home/claude/mock/{which}.json")); s.errs = []
        s.b = pw.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
        c = s.b.new_context(viewport={"width": w, "height": h or 900}, device_scale_factor=scale or (1.5 if w > 600 else 2), is_mobile=w < 600, has_touch=w < 600, color_scheme=theme, bypass_csp=True, timezone_id="Asia/Singapore", accept_downloads=True)
        c.add_init_script(f"localStorage.setItem('awgr.lang','{lang}');localStorage.setItem('awgr-theme','{theme}')")
        s.p = c.new_page(); s.p.on("pageerror", lambda e: s.errs.append(str(e)))
        s.p.on("console", lambda m: s.errs.append(m.text) if m.type == "error" and "401" not in m.text else None)
        def patch(fn):
            def f(route):
                if route.request.method != "GET": return route.continue_()
                r = route.fetch()
                if r.status != 200: return route.fulfill(response=r)
                d = r.json()
                if "state" in route.request.url and "clients" not in d: return route.fulfill(response=r)      # «ничего не изменилось»
                d = fn(d) or d
                route.fulfill(response=r, body=json.dumps(d))
            return f
        if state: s.p.route("**/api/state*", patch(state))
        if server: s.p.route("**/api/server", patch(server))
        if login:
            s.p.goto(s.D["url"] + "/"); s.p.fill("#login-pass", s.D["pw"]); s.p.click("#login-form button[type=submit]")
            s.p.wait_for_selector("#brand-traffic b", timeout=20000); s.p.wait_for_timeout(500)
            s.p.add_style_tag(content="#banners, .toast { display: none !important }")
    def tab(s, n): s.p.click(f"#tabs [data-tab={n}]"); s.p.wait_for_timeout(500)
    def wide(s): return s.p.evaluate("() => document.documentElement.scrollWidth - document.documentElement.clientWidth")
    def el(s, name, sel, pad=0):
        s.p.locator(sel).first.screenshot(path=f"{OUT}/{name}.png")
    def clip(s, name, a, b=None, pad=10):
        r = s.p.evaluate("([a, b]) => { const f = (e) => e.getBoundingClientRect(), A = f(document.querySelector(a)), B = f([...document.querySelectorAll(b || a)].pop()); return [Math.min(A.left, B.left), A.top + scrollY, Math.max(A.right, B.right), B.bottom + scrollY]; }", [a, b])
        s.p.screenshot(path=f"{OUT}/{name}.png", full_page=True, clip={"x": max(0, r[0] - pad), "y": max(0, r[1] - pad), "width": r[2] - r[0] + 2 * pad, "height": r[3] - r[1] + 2 * pad})
    def done(s, name=""):
        w = s.wide(); s.b.close()
        if w > 0 or s.errs: print("!!", name, "wide", w, s.errs[:3])
def api(which):
    import importlib.util
    R = "/home/claude/awg-router"
    sp = importlib.util.spec_from_file_location("mk", R + "/tools/screenshots/make.py"); mk = importlib.util.module_from_spec(sp); sp.loader.exec_module(mk)
    D = json.load(open(f"/home/claude/mock/{which}.json")); a = mk.Api(D["url"]); a("POST", "login", {"password": D["pw"]}); return a, D, mk
