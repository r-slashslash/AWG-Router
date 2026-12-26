import json, os, sys, time
sys.path.insert(0, "/home/claude/mock")
from api import api as mkapi
from playwright.sync_api import sync_playwright
OUT = "/home/claude/mock/page3/shots"
class UI:
    def __init__(s, pw, which, lang="ru", w=1280, theme="dark", h=None, scale=None):
        s.D = json.load(open(f"/home/claude/mock/{which}.json")); s.errs = []
        s.b = pw.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
        c = s.b.new_context(viewport={"width": w, "height": h or 900}, device_scale_factor=scale or (1.5 if w > 600 else 2), is_mobile=w < 600, has_touch=w < 600, color_scheme=theme, bypass_csp=True, timezone_id="Asia/Singapore")
        c.add_init_script(f"localStorage.setItem('awgr.lang','{lang}');localStorage.setItem('awgr-theme','{theme}')")
        s.p = c.new_page(); s.p.on("pageerror", lambda e: s.errs.append(str(e)))
        s.p.on("console", lambda m: s.errs.append(m.text) if m.type == "error" and "401" not in m.text else None)
        s.p.goto(s.D["url"] + "/"); s.p.fill("#login-pass", s.D["pw"]); s.p.click("#login-form button[type=submit]"); s.p.wait_for_selector("#brand-traffic b", timeout=20000); s.p.wait_for_timeout(500)
        s.p.add_style_tag(content="#banners, .notice { display: none !important }")
    def tab(s, n): s.p.click(f"#tabs [data-tab={n}]"); s.p.wait_for_timeout(500)
    def wide(s): return s.p.evaluate("() => document.documentElement.scrollWidth - document.documentElement.clientWidth")
    def clip(s, name, a, b=None, pad=10):
        r = s.p.evaluate("([a, b]) => { const f = (e) => e.getBoundingClientRect(), A = f(document.querySelector(a)), B = f(b ? (!Array.isArray(b) ? [...document.querySelectorAll(b)] : [...document.querySelector(b[0]).querySelectorAll(b[1])]).pop() : document.querySelector(a)); return [Math.min(A.left, B.left), A.top + scrollY, Math.max(A.right, B.right), B.bottom + scrollY]; }", [a, b])
        s.p.screenshot(path=f"{OUT}/{name}.png", full_page=True, clip={"x": max(0, r[0] - pad), "y": max(0, r[1] - pad), "width": r[2] - r[0] + 2 * pad, "height": r[3] - r[1] + 2 * pad})
def reset(which, human=True, name="Кинопоиск"):
    a, D = mkapi(which); r = a("GET", "state")["routing"]; rules = []
    if human:
        l1 = a("POST", "lists", {"kind": "domains", "source": "kinopoisk.ru\nkinopoisk.dev", "name": name})["id"]; rules = [{"lists": [l1], "outbound": "up:" + D["de"]}]
    a("PUT", "routing", {"default": "up:" + D["nl"], "balance": {"on": False, "skip": []}, "rules": rules}); a("PUT", "server", {"panel_dns": False}); return a, D
