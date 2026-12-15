"""What the Server tab sees right after Save (check Ch, part 2b2, 2b.17): the same requests as the tab — PUT server, GET state, GET server —
then GET server every 0.4 s until the state settles. The label is computed as srvKv / socksKv in server.js do."""
import http.cookiejar, json, sys, time, urllib.error, urllib.request
BASE, PW = sys.argv[1], sys.argv[2]
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.ProxyHandler({}))
def call(m, p, body=None):
    r = urllib.request.Request(BASE + p, method=m, headers={"Content-Type": "application/json"}, data=json.dumps(body).encode() if body is not None else None)
    try:
        with op.open(r, timeout=120) as x: return x.status, json.loads(x.read() or b"null")
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read() or b"null")
assert call("POST", "login", {"password": PW})[0] == 200
def label(v, p):
    s = v if p == "awg" else (v.get(p) or {})
    on = (v.get("awg_on") if p == "awg" else s.get("on")) is not False
    if not on: return "off"
    if p == "awg" and v.get("hand"): return "hand"
    if p == "socks": return "on" if s.get("running") and s.get("listening") else "DOWN"
    return "on" if s.get("running") else "DOWN"
def dns(v):
    d = v.get("panel_dns_state"); return None if not v.get("panel_dns") else (d or {}).get("state", "no-state") + ("/" + str(d.get("error"))[:60] if d and d.get("error") else "")
def labels(v): return {p: label(v, p) for p in ("awg", "wg", "socks")}
def header():
    s = call("GET", "state")[1]; return f"target={bool(s.get('target'))} exists={(s.get('target') or {}).get('exists')} off={(s.get('target') or {}).get('off')} err={s.get('target_error')} phase={s.get('phase')}"
def save(what, body, want=None, proto=None, secs=25):
    t0 = time.time(); st, r = call("PUT", "server", body); t1 = time.time()
    if isinstance(r, dict) and r.get("confirm"): st, r = call("PUT", "server", {**body, "confirm": True}); t1 = time.time()
    h = header(); v = call("GET", "server")[1]; t2 = time.time()
    first = labels(v); d0 = dns(v); settled = None; seen = [(0.0, first.get(proto), d0)]
    while time.time() - t1 < secs:
        v = call("GET", "server")[1]; now = (first if False else labels(v)).get(proto), dns(v)
        if now != seen[-1][1:]: seen.append((round(time.time() - t1, 2), *now))
        if proto and now[0] == want and time.time() - t1 > 4: break
        if not proto and time.time() - t1 > 8: break
        time.sleep(0.4)
    tab = first.get(proto)
    verdict = "ok" if (proto is None or tab == want) else "TAB-LIES"
    print(f"RESULT {what}: PUT {st} in {t1 - t0:.2f}s restarted={r.get('restarted') if isinstance(r, dict) else r}; the tab's answer at +{t2 - t1:.2f}s: {first} dns={d0}; then {seen}; header {h} — {verdict}", flush=True)
    return v
v = call("GET", "server")[1]
print("RESULT new install:", labels(v), "header", header(), flush=True)
B = lambda p, **k: {"confirm": False, **({("awg_on" if a == "on" else a): x for a, x in k.items()} if p == "awg" else {p: k})}
for rnd in (1, 2, 3):
    for p in ("awg", "wg", "socks"):
        save(f"round {rnd}: {p} on", B(p, on=True), "on", p)
    if rnd == 1:
        for p, port in (("awg", 41001), ("wg", 41002), ("socks", 41003)):
            save(f"{p} new port {port}", B(p, port=port), "on", p)
        save("socks new subnet", B("socks", address="10.66.5.0/24"), "on", "socks")
        save("awg new subnet", B("awg", address="10.66.6.0/24"), "on", "awg")
        save("wg new subnet", B("wg", address="10.66.7.0/24"), "on", "wg")
        save("DNS on the server on", {"confirm": False, "client_dns": "1.1.1.1", "panel_dns": True, "panel_dns_enc": "doh"})
        save("DNS plain", {"confirm": False, "client_dns": "1.1.1.1", "panel_dns": True, "panel_dns_enc": "plain"})
        save("socks local only", B("socks", accept={"internet": False, "local": True}), "on", "socks")
    for p in ("socks", "wg", "awg"):
        save(f"round {rnd}: {p} off", B(p, on=False), "off", p, 5)
print("RESULT all off again: header", header(), flush=True)
s = call("GET", "state")[1]
print("RESULT events:", [(e.get("msg") or e.get("text")) if isinstance(e, dict) else e for e in (s.get("events") or s.get("log") or [])][:12])
