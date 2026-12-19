"""Стенд части 2б: после каждого события — сколько клиентов на каком выходе, когда каждый выход ответил и сколько клиентов сменили
выход. Строки RESULT — итог; «ждём» — для этого кода (проверка) здесь не решается, только показ."""
import collections
import http.cookiejar
import json
import os
import subprocess
import time
import urllib.request

BASE = f"http://127.0.0.1:{os.environ['ST_PORT']}{os.environ['ST_BASE']}/api/"
MODE, LOGS, PASS = os.environ["ST_MODE"], os.environ["ST_LOGS"], os.environ["ST_PASS"]
N = int(os.environ.get("ST_CLIENTS", "30"))
op = None
BAD = []


def call(m, p, body=None, timeout=30):
    global op
    if op is None:
        o = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                        urllib.request.ProxyHandler({}))
        r = urllib.request.Request(BASE + "login", method="POST", headers={"Content-Type": "application/json"},
                                   data=json.dumps({"password": PASS}).encode())
        o.open(r, timeout=timeout).read()
        op = o
    r = urllib.request.Request(BASE + p, method=m, headers={"Content-Type": "application/json"},
                               data=json.dumps(body).encode() if body is not None else None)
    try:
        return json.loads(op.open(r, timeout=timeout).read() or b"{}")
    except urllib.error.HTTPError as e:
        if e.code == 401:
            op = None
        raise


def sh(*c):
    return subprocess.run(c, capture_output=True, text=True)


def look():
    """(состояния выходов, {клиент: выход}) или None — панель не отвечает."""
    try:
        s = call("GET", "state", timeout=5)
    except Exception:  # noqa: BLE001
        return None
    names = {"up:" + u["id"]: u["name"] for u in s["upstreams"]}
    who = {c["name"]: names.get(c["default"], c["default"]) for c in s["clients"] if c.get("name", "").startswith("k")}
    return {u["name"]: u["health"].get("state") for u in s["upstreams"]}, who


def cnt(who):
    c = collections.Counter(who.values())
    return " ".join(f"{k}:{v}" for k, v in sorted(c.items()))


def watch(label, do, secs=60, before=None, want=None):
    before = before or (look() or ({}, {}))[1]
    t0 = time.time()
    do()
    t1 = time.time()
    last, rows, got = None, [], None
    while time.time() - t1 < secs:
        x = look()
        if x:
            got = x
            line = (tuple(sorted(x[0].items())), cnt(x[1]))
            if line != last:
                last = line
                rows.append(f"    {time.time() - t0:6.1f} с  {' '.join(f'{k}={v}' for k, v in line[0])}  |  {line[1]}")
        time.sleep(0.2)
    print(f"== {label}", flush=True)
    print("\n".join(rows), flush=True)
    now = got[1] if got else {}
    moved = sum(1 for k, v in now.items() if before.get(k) != v)
    ok = "" if want is None else " | PASS" if want(now, before, moved) else " | FAIL"
    BAD.append(label) if "FAIL" in ok else None
    print(f"RESULT {MODE} | {label} | {cnt(now)} | сменили выход {moved} из {len(now)}{ok}", flush=True)
    return now


def count(who):
    return dict(collections.Counter(who.values()))


SAME = lambda now, was, moved: moved == 0 and len(now) == N  # noqa: E731


for _ in range(60):
    if look():
        break
    time.sleep(2)
call("PUT", "server", {"awg_on": True})
time.sleep(15)
for i in range(N):
    call("POST", "users", {"name": f"k{i:02d}"})
ids = []
for n in (1, 2, 3):
    with open(f"{LOGS}/ex{n}.conf") as f:
        ids.append(call("POST", "upstreams", {"name": f"E{n}", "config": f.read(), "fallback": "block"})["id"])
time.sleep(20)
watch("балансировка включена, все три выхода работают", lambda: call("PUT", "routing", {
    "default": "block", "rules": [], "balance": {"on": True, "skip": []}}), 25,
      want=lambda n, w, m: count(n) == {"E1": 10, "E2": 10, "E3": 10})
for i in range(2):
    watch(f"перезапуск панели, раз {i + 1}", lambda: sh("docker", "restart", "awg-router"), 50, want=SAME)
if MODE == "container":
    watch("перезапуск маршрутизатора при работающей панели", lambda: sh("docker", "restart", "-t", "3", "awg-router-net"), 50, want=SAME)
for i in range(2):
    watch(f"перезапуск Docker (как перезагрузка), раз {i + 1}", lambda: sh("systemctl", "restart", "docker"), 80, want=SAME)
conf = open(f"{LOGS}/ex2.conf").read()
watch("у E2 сменили MTU в конфиге (туннель перезапущен)", lambda: call(
    "PUT", "upstreams/" + ids[1], {"config": conf.replace("[Peer]", "MTU = 1300\n\n[Peer]", 1)}), 40, want=SAME)
f = "/opt/awg-router/data/balance.json"
print("файл:", os.path.getsize(f) if os.path.exists(f) else "нет", flush=True)
sh("rm", "-f", f)
watch("перезапуск панели без файла (первый запуск новой версии)", lambda: (sh("docker", "stop", "awg-router"), sh("rm", "-f", f), sh("docker", "start", "awg-router")), 50,
      want=lambda n, w, m: count(n) == {"E1": 10, "E2": 10, "E3": 10})
for n in (1, 2, 3):
    sh("docker", "stop", "-t", "1", f"ex{n}")
was = look()[1]
watch("интернет пропал у всех выходов", lambda: None, 215, before=was)


def back():
    for n in (2, 1, 3):
        sh("docker", "start", f"ex{n}")
        time.sleep(15)


watch("выходы возвращаются по одному через 15 с", back, 60, before=was, want=SAME)
sh("docker", "stop", "-t", "1", "ex3")
watch("перезапуск панели, E3 мёртв", lambda: sh("docker", "restart", "awg-router"), 60,
      want=lambda n, w, m: count(n) == {"E1": 15, "E2": 15} and m == 10)
watch("E3 снова запущен", lambda: sh("docker", "start", "ex3"), 60, want=SAME)
raise SystemExit(f"красных: {BAD}" if BAD else 0)
