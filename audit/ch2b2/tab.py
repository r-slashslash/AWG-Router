"""Round 2: the real Server tab in Chrome on a real new install. What the person sees right after Save and 12 s later, the header when a
server is down, the raw answer of GET server right after the Save that empties the tab."""
import json, subprocess, sys, time
from playwright.sync_api import sync_playwright
URL, PW, MODE = sys.argv[1:4]
sh = lambda c: subprocess.run(c, shell=True, capture_output=True, text=True).stdout.strip()
def R(*a): print("RESULT", *a, flush=True)
with sync_playwright() as pw:
    b = pw.chromium.launch(channel="chrome", args=["--no-sandbox"])
    ctx = b.new_context(viewport={"width": 1280, "height": 900}); ctx.add_init_script("localStorage.setItem('awgr.lang','en')")
    pg = ctx.new_page(); errs = []; pg.on("pageerror", lambda e: errs.append(str(e)))
    gets = []
    def resp(r):
        if r.url.endswith("/api/server") and r.request.method == "GET":
            try: j = r.json()
            except Exception as e: j = {"?": str(e)}
            gets.append((round(time.time(), 2), r.status, j.get("detail") or j.get("error") or ("exists" if j.get("exists") else j)))
    pg.on("response", resp)
    pg.goto(URL); pg.fill("#login-pass", PW); pg.click("#login-form button[type=submit]"); pg.wait_for_selector("#tabs"); pg.wait_for_timeout(1500)
    head = lambda: pg.evaluate("() => headerState().join(' | ')")
    JS = """() => { const m = document.querySelector('#main'); const kv = [...m.querySelectorAll('.kv div')].find(d => d.children[0] && d.children[0].textContent === t('srv.state'));
      return {state: kv ? kv.children[1].textContent : null, proto: srvProto, on: (document.querySelector('#s-on')||{}).checked, dns: [...m.querySelectorAll('.small.muted, .small.warn-text')].map(e => e.textContent).filter(x => /DNS|10\\./.test(x)).slice(0, 2),
              tab: document.querySelector('#s-proto') ? 'form' : m.innerText.slice(0, 200)}; }"""
    def open_tab(p):
        pg.click("#tabs [data-tab=overview]"); pg.wait_for_timeout(300); pg.click("#tabs [data-tab=server]"); pg.wait_for_selector("#s-proto", timeout=20000); pg.wait_for_timeout(300)
        if p != "awg": pg.click(f"#s-proto [data-proto={p}]"); pg.wait_for_timeout(150)
    def saved(what, p):
        gets.clear(); t0 = time.time(); pg.click("#s-save")
        try: pg.wait_for_function  # noqa: B018
        except Exception: pass
        seen = []
        while time.time() - t0 < 14:
            x = pg.evaluate(JS); k = (x["state"], x["tab"], bool(x["dns"]))
            if not seen or seen[-1][1] != k: seen.append((round(time.time() - t0, 2), k))
            pg.wait_for_timeout(100)
        last = pg.evaluate(JS); pg.click("#tabs [data-tab=overview]") if last["tab"] == "form" else pg.evaluate("() => { tab = 'overview'; SRV = null; srvDraft = null; render(); }")
        pg.wait_for_timeout(300); pg.click("#tabs [data-tab=server]"); pg.wait_for_selector("#s-proto", timeout=20000); pg.wait_for_timeout(300)
        if p != "awg" and pg.evaluate("() => srvProto") != p: pg.click(f"#s-proto [data-proto={p}]"); pg.wait_for_timeout(100)
        again = pg.evaluate(JS)
        R(f"{MODE} {what}: the tab {seen}; GET server answers {[(round(t - t0, 2), s, d) for t, s, d in gets][:6]}; left for 14 s: {last['state']!r}/{last['tab'][:120]!r}; opened again: {again['state']!r}; header {head()}")
    def flip(p, on):
        open_tab(p)
        if pg.is_checked("#s-on") != on: pg.click("#s-on")
        saved(f"{p} {'on' if on else 'off'}", p)
    R(MODE, "header right after a new install, every protocol off:", head())
    for p in ("awg", "wg", "socks"): flip(p, True)
    for p, port in (("awg", "41001"), ("wg", "41002"), ("socks", "41003")):
        open_tab(p); pg.fill("#s-port", port); saved(f"{p} new port", p)
    for i, net in enumerate(("10.66.5.0/24", "10.66.8.0/24")):
        open_tab("socks"); pg.fill("#s-addr", net); saved(f"socks new subnet #{i + 1}", "socks")
    open_tab("awg"); pg.click("#s-pdns"); saved("DNS on the server on", "awg")
    # servers that are down while on: what the header says
    wait = lambda s: pg.wait_for_timeout(int(s * 1000))
    if MODE == "container":
        sh("docker stop -t 2 amnezia-awg2"); wait(20); R(MODE, "AmneziaWG's container stopped by docker stop, 20 s:", head(), "| events", pg.evaluate("() => S.events.slice(0, 3).map(e => tm(e.msg || e.text))"))
        open_tab("awg"); R("   the tab:", pg.evaluate(JS)); R("   state.target:", pg.evaluate("() => JSON.stringify(S.target)"))
        sh("docker start amnezia-awg2"); wait(20); R("   started again:", head())
    flip("socks", False); port = "41003"
    hold = subprocess.Popen(["python3", "-c", f"import socket,time;s=socket.socket(socket.AF_INET6);s.setsockopt(41,26,0);s.bind(('::',{port}));s.listen();time.sleep(400)"]); time.sleep(1)
    flip("socks", True); wait(12); R(MODE, "SOCKS5 on, its port taken by another program:", head(), "| events", pg.evaluate("() => S.events.slice(0, 3).map(e => tm(e.msg || e.text))")); hold.kill()
    wait(25); open_tab("socks"); R("   the port is free again, 25 s:", pg.evaluate(JS)["state"], head())
    for p in ("socks", "wg", "awg"): flip(p, False)
    R(MODE, "every protocol off:", head())
    # a slow server: the panel on a third of a core
    sh("docker update --cpus 0.3 awg-router"); wait(3)
    for p in ("awg", "wg", "socks"): flip(p, True)
    R(MODE, "page errors", errs[:5]); b.close()
