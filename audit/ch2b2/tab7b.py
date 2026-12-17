"""Part 7b of the decisions on check Ch: the real Server tab in Chrome on a real new install. Every line RESULT has PASS or FAIL."""
import json, subprocess, sys, time
from playwright.sync_api import sync_playwright
URL, PW, MODE = sys.argv[1:4]
sh = lambda c: subprocess.run(c, shell=True, capture_output=True, text=True).stdout.strip()
N = {"PASS": 0, "FAIL": 0}
def R(ok, *a):
    k = "PASS" if ok else "FAIL"; N[k] += 1; print("RESULT", k, MODE, *a, flush=True)
with sync_playwright() as pw:
    b = pw.chromium.launch(channel="chrome", args=["--no-sandbox"])
    ctx = b.new_context(viewport={"width": 1280, "height": 900}); ctx.add_init_script("localStorage.setItem('awgr.lang','en')")
    pg = ctx.new_page(); errs = []; pg.on("pageerror", lambda e: errs.append(str(e)))
    gets, puts = [], []
    def resp(r):
        if r.url.endswith("/api/server"):
            if r.request.method == "PUT": puts.append((round(time.time(), 2), r.status, None if r.status == 200 else r.text()[:200]))
            else: gets.append((round(time.time(), 2), r.status))
    pg.on("response", resp)
    pg.goto(URL); pg.fill("#login-pass", PW); pg.click("#login-form button[type=submit]"); pg.wait_for_selector("#tabs button[data-tab=server]"); pg.wait_for_timeout(1500)
    T = lambda k: pg.evaluate("(k) => t(k)", k)
    ON, OFF, DOWN, START, HAND = (T(k) for k in ("srv.st_on", "srv.st_off", "srv.st_down", "eng.starting", "srv.st_hand"))
    head = lambda: pg.evaluate("() => headerState()")
    JS = """() => { const kv = [...document.querySelectorAll('#s-kv div')].find(d => d.children[0] && d.children[0].textContent === t('srv.state')); const d = document.querySelector('#s-dns-state');
      return {state: kv ? kv.children[1].textContent : null, form: !!document.querySelector('#s-proto'), text: document.querySelector('#s-proto') ? '' : document.querySelector('#main').innerText.slice(0, 160), dns: d ? d.innerText : ''}; }"""
    def open_tab(p):
        pg.click("#tabs [data-tab=overview]"); pg.wait_for_timeout(300); pg.click("#tabs [data-tab=server]"); pg.wait_for_selector("#s-proto", timeout=20000); pg.wait_for_timeout(300)
        if pg.evaluate("() => srvProto") != p: pg.click(f"#s-proto [data-proto={p}]"); pg.wait_for_timeout(150)
    def save(what, want, secs=24, typed=None):
        gets.clear(); puts.clear(); t0 = time.time(); pg.click("#s-save"); seen, done, put = [], None, False
        while time.time() - t0 < secs:
            x = pg.evaluate(JS); k = x["state"] if x["form"] else "EMPTY " + x["text"]
            locked = pg.evaluate("() => !!document.querySelector('#s-form[inert]')")
            if not seen or seen[-1][1:] != (k, locked): seen.append((round(time.time() - t0, 2), k, locked))
            if typed and not put and not locked and len(puts) and pg.evaluate("() => !srvSaving"): pg.fill("#s-ka" if pg.query_selector("#s-ka") else "#sh-up", typed); put = True
            if puts and not locked and k == want and pg.evaluate("() => !srvWaitTill && !srvSaving") and not typed: done = round(time.time() - t0, 2); break
            pg.wait_for_timeout(60)
        last = pg.evaluate(JS); states = [s[1] for s in seen]
        kept = None if not typed else pg.input_value("#s-ka" if pg.query_selector("#s-ka") else "#sh-up") == typed
        ok = last["state"] == want and not any(s.startswith("EMPTY") for s in states if s) and (want == DOWN or DOWN not in states[1:]) and (kept is not False) and all(x[1] == 200 for x in puts)
        R(ok, f"{what}: {seen}; done {done}; PUT {puts} GET {[(round(t - t0, 2), s) for t, s in gets][:24]}" + (f"; typed kept {kept}" if typed else ""))
        if typed: pg.click("#s-reset"); pg.wait_for_timeout(300)
        return last
    def flip(p, on, want=None, **kw):
        open_tab(p)
        if pg.is_checked("#s-on") != on: pg.click("#s-on")
        return save(f"{p} {'on' if on else 'off'}", want or (ON if on else OFF), **kw)
    wait = lambda s: pg.wait_for_timeout(int(s * 1000))
    def until(cond, secs):
        t0 = time.time()
        while time.time() - t0 < secs:
            if cond(): return round(time.time() - t0, 1)
            pg.wait_for_timeout(300)
        return None
    wait(6); h = head(); R(h[0] == "off" and h[1] == T("srv.all_off").rstrip("."), "a new install, every protocol off — the header:", h)
    for p in ("awg", "wg", "socks"): flip(p, True)
    wait(6); h = head(); R(h[0] == "ok", "all three are on — the header:", h)
    open_tab("awg"); on = pg.is_checked("#s-pdns"); pg.click("#s-pdns"); save(f"DNS on the server {'off' if on else 'on'}", ON)
    if on: open_tab("awg"); pg.click("#s-pdns"); save("DNS on the server on", ON)
    x = pg.evaluate(JS); R("10." in x["dns"], "the DNS line came by itself:", x["dns"][:120])
    for n in (1, 2):
        open_tab("awg"); pg.fill("#s-port", str(42000 + n)); save(f"awg new port #{n}", ON)
        flip("awg", False); flip("awg", True)
    open_tab("awg"); pg.fill("#s-addr", "10.67.1.0/24"); save("awg new subnet", ON)
    open_tab("awg"); pg.click("#s-gen"); pg.click("#askbar [data-ask='1']"); wait(1); save("awg new masking", ON)
    open_tab("wg"); pg.fill("#s-port", "42011"); save("wg new port, typed at once after", ON, typed="27", secs=14)
    open_tab("awg"); pg.fill("#s-port", "42012"); save("awg new port, typed at once after", ON, typed="26", secs=14)
    open_tab("socks"); pg.fill("#sh-down", "40"); pg.fill("#s-port", "42013"); save("socks new port and a speed limit, one Save", ON); open_tab("socks"); R(pg.input_value("#sh-down") == "40", "the speed limit is there")
    # two things in a row: the second one used to answer «server not found»
    J = """async (steps) => { const out = []; for (const [m, p, b] of steps) { try { const r = await api(m, p, b ?? undefined); out.push(m + ' ' + p + ' ok'); } catch (e) { out.push(m + ' ' + p + ' ' + (e.key || e.message)); } } return out; }"""
    out = pg.evaluate(J, [["PUT", "server", {"confirm": True, "awg_on": False}], ["PUT", "server", {"confirm": True, "client_mtu": 1311}], ["POST", "users", {"name": "one"}], ["PUT", "server", {"confirm": True, "awg_on": True}], ["GET", "server", None], ["PUT", "server", {"confirm": True, "port": 42021}], ["POST", "users", {"name": "two"}], ["GET", "server", None], ["PUT", "server", {"confirm": True, "client_mtu": 1376}]])
    R(all(o.endswith("ok") for o in out), "one after another without a pause:", out)
    if MODE == "container":
        open_tab("awg"); pg.fill("#s-mtu", "1300"); sh("docker stop -t 2 amnezia-awg2"); s = until(lambda: pg.evaluate(JS)["state"] == HAND, 30)
        R(s is not None and pg.input_value("#s-mtu") == "1300", f"docker stop with the tab open: the tab says so itself after {s} s, typed is kept", pg.evaluate(JS))
        s = until(lambda: head()[0] == "bad" and head()[1] == T("srv.awg_stopped"), 60); R(s is not None, f"the header after {s} s more:", head())
        sh("docker start amnezia-awg2"); s = until(lambda: pg.evaluate(JS)["state"] == ON and head()[0] == "ok", 60); R(s is not None and pg.input_value("#s-mtu") == "1300", f"docker start: running again after {s} s", head(), pg.evaluate(JS)["state"]); pg.click("#s-reset")
        # the port is taken by another container: Docker names a new endpoint id at every try
        flip("wg", False); port = pg.evaluate("() => SRV.wg.port"); img = sh("docker inspect -f '{{.Image}}' awg-router"); sh(f"docker run -d --name portholder -p {port}:{port}/udp --entrypoint sleep {img} 600")
        flip("wg", True, want=DOWN, secs=24); wait(45)
        ev = pg.evaluate("() => S.events.filter(e => tm(e.msg).includes('already allocated') || (e.msg || {}).$t === 'ev.wg_input_failed').map(e => [tm(e.msg), e.n || 1])"); import re
        R(len(ev) == 1 and ev[0][1] == 1 and "port is already allocated" in ev[0][0] and not re.search(r"[0-9a-f]{64}", ev[0][0]), "WireGuard's port is taken by a container: one event with the reason", ev)
        h = head(); R(h[0] == "bad" and h[1] == T("srv.no_wg"), "the header:", h)
        sh("docker rm -f portholder"); s = until(lambda: head()[0] == "ok", 400); R(s is not None, f"the port is free: green again after {s} s", head()); R(pg.evaluate(JS)["state"] == ON, "and the tab", pg.evaluate(JS)["state"])
    flip("socks", False); port = str(pg.evaluate("() => SRV.socks.port"))
    hold = subprocess.Popen(["python3", "-c", f"import socket,time;s=socket.socket(socket.AF_INET6);s.setsockopt(41,26,0);s.bind(('::',{port}));s.listen();time.sleep(400)"]); time.sleep(1)
    flip("socks", True, want=DOWN); s = until(lambda: head()[0] == "bad" and head()[1] == T("srv.no_socks"), 40); R(s is not None, f"SOCKS5's port is taken by another program: the header after {s} s more", head()); hold.kill()
    s = until(lambda: pg.evaluate(JS)["state"] == ON and head()[0] == "ok", 90); R(s is not None, f"the port is free: the tab by itself after {s} s", pg.evaluate(JS)["state"], head())
    for p in ("socks", "wg", "awg"): flip(p, False)
    s = until(lambda: head()[0] == "off", 20); R(s is not None, "every protocol off:", head())
    sh("docker update --cpus 0.3 awg-router"); wait(3)
    for p in ("awg", "wg", "socks"): flip(p, True, secs=30)
    R(not errs, "page errors", errs[:5]); b.close()
print(f"RESULT TOTAL {MODE} PASS {N['PASS']} FAIL {N['FAIL']}", flush=True); sys.exit(1 if N["FAIL"] else 0)
