"""ВРЕМЕННО, проверка Я, часть 8б: что видит человек, пока идёт обновление кнопкой: раз в 0,5 с — /api/state и /api/update/status, строка — только когда
что-то изменилось. y9poll.py <адрес api/> <пароль> <секунд> [run|run2|poll] — run: сам нажимает «Обновить», run2 — дважды разом."""
import http.cookiejar, json, ssl, sys, threading, time, urllib.error, urllib.request
url, pw, limit, act = sys.argv[1], sys.argv[2], float(sys.argv[3]), (sys.argv[4:] or ["poll"])[0]
jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
T0 = time.time()
def say(*a): print(f"t+{time.time() - T0:6.1f}", *a, flush=True)
def call(m, p, body=None, t=15):
    r = urllib.request.Request(url + p, method=m, headers={"Content-Type": "application/json"}, data=json.dumps(body).encode() if body is not None else None)
    try:
        return json.loads(op.open(r, timeout=t).read() or b"{}")
    except urllib.error.HTTPError as e:
        return {"_http": e.code, "_body": e.read().decode("utf-8", "replace")[:200]}
def login():
    try: return "_http" not in call("POST", "login", {"password": pw}, 5)
    except Exception: return False
login()
if act.startswith("run"):
    def one(i): say(f"press {i}:", json.dumps(call("POST", "update/run", {}, 60), ensure_ascii=False)[:260])
    th = [threading.Thread(target=one, args=(i,)) for i in range(2 if act == "run2" else 1)]
    [t.start() for t in th]; [t.join() for t in th]
last, line, seen = None, None, False
while time.time() - T0 < limit:
    try:
        s = call("GET", "state", t=8)
        if s.get("_http") == 401: login(); continue
        u = (s.get("version") or {}).get("update") or {}
        now = f"HTTP {s['_http']}: {s['_body']}" if "_http" in s else f"panel {s['version']['current']}, latest {s['version'].get('latest')} available={s['version'].get('available')}, update={u.get('state')} to={u.get('to')} exit={u.get('exit')}{' cli' if u.get('cli') else ''}"
        st = u.get("state"); seen = seen or st == "running"
        lg = call("GET", "update/status", t=8).get("log") or []
        if lg and lg[-1] != line: line = lg[-1]; say("   log:", line[:120])
    except Exception as e:  # noqa: BLE001
        now, st = f"no answer ({type(e).__name__})", None
    if now != last: say(now); last = now
    if act != "poll" and seen and st in ("done", "failed", "idle"):       # 6в: и дальше — «идёт» больше не появляется, пока установщик прибирает
        END = globals().setdefault("END", time.time() + 25)
        if time.time() > END: break
    time.sleep(0.5)
say("end:", last)
