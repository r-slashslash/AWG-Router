"""ВРЕМЕННЫЙ стенд проверки Э (ветка audit-tmp-eh-mem): обычная жизнь через выход SOCKS5 — страницы, загрузка, видео кусками, звонок,
толпа, сто молчащих вкладок, медленный читатель. Код: new — f90dc64, old — 38b8460 (папка old127), hev — программа 1.26.0.
Сеть и программы — из audit/s31/stand.py. CODES=new,old,hev ROADSP=40,150 (до прокси, мс) ROUNDS=2 ALONE=1 (чужую память не считать)."""
import json, os, struct, subprocess, sys, time
R = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
os.environ.setdefault("CODE", R)
sys.path.insert(0, os.path.join(R, "audit", "s31"))
import stand as S
S.HERE = os.path.join(R, "audit", "s31")
PAGE = r"""
import selectors, socket, struct, sys, time
ip, n, size, rounds, gap = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), float(sys.argv[5])
out = []
for _ in range(rounds):
    t = time.time(); sel = selectors.DefaultSelector(); left = {}
    for i in range(n):
        s = socket.socket(); s.setblocking(False)
        try: s.connect((ip, 5006))
        except BlockingIOError: pass
        sel.register(s, 2); left[s] = size
    while left:
        for k, ev in sel.select(30) or sys.exit("stuck"):
            s = k.fileobj
            if ev & 2: s.send(struct.pack("<Q", size)); sel.modify(s, 1); continue
            d = s.recv(262144); left[s] -= len(d)
            if not d or left[s] <= 0: sel.unregister(s); s.close(); del left[s]
    out.append(time.time() - t); time.sleep(gap)
out.sort(); print("%.2f/%.2f" % (out[len(out) // 2], out[-1]))
"""
SLOW = r"""
import socket, sys, time
s = socket.create_connection((sys.argv[1], 5002)); t0 = time.time(); n = 0
while time.time() - t0 < float(sys.argv[2]):
    n += len(s.recv(20000)); time.sleep(max(0, n / 100_000 - (time.time() - t0)))
print("%.0f" % (n / 1000 / float(sys.argv[2])))
"""
def py(code, *a): return S.bg("s31c", sys.executable, "-c", code, S.SITE, *[str(x) for x in a], log="cli", stdout=subprocess.PIPE, text=True)
def page(n, size, rounds, gap=0.3): return py(PAGE, n, size, rounds, gap)
def txt(p, t=120):
    try: return p.communicate(timeout=t)[0].strip() or "FAIL"
    except subprocess.TimeoutExpired: p.kill(); return "TIMEOUT"
def js(p, k="mbps", t=120):
    try: return json.loads(txt(p, t)).get(k)
    except ValueError: return "FAIL"
down = lambda n, secs, skip: S.start_cli("down", S.SITE, n, secs, skip)
call = lambda secs: S.start_cli("udp", S.SITE, 1, 50, 160, secs)
def callr(p):
    try: r = json.loads(txt(p)); return f"потери {r['loss']:.1%}, p95 {r['p95']:.0f} мс, худшая {r['max']:.0f}"
    except (ValueError, KeyError): return "FAIL"
def tight(pr):
    st = pr.stats(); return st.get("tight"), round(st.get("mem", 0) / 2**20, 1)

def one(code, dev, p, rnd):
    out = []
    say = lambda what, v: print(f"LIFE {os.uname().release.split('-')[0]} до прокси {p} мс | {what} | {code} | круг {rnd} | {v}", flush=True)
    os.environ["CODE"] = {"new": R, "old": R + "/old127", "hev": R}[code]
    os.environ["TCPMEM"] = "9825"
    pr = S.Prog("hev" if code == "hev" else "new-alone" if os.environ.get("ALONE") == "1" else "new", dev)
    S.netem(40, p)
    try:
        txt(page(1, 1000, 2))                                  # прогрев
        if os.environ.get("ONLY") != "crowds":
            say("страница 30×100 КБ, с (середина/худшая)", txt(page(30, 100_000, 8)))
            say("файл 20 МБ, с", txt(page(1, 20_000_000, 2)))
            say("видео: кусок 4 МБ раз в 3 с, с", txt(page(1, 4_000_000, 5, 3)))
            d, c = down(1, 14, 3), call(15); time.sleep(3)
            a = txt(page(30, 100_000, 8)); t = tight(pr)
            say("страница рядом с загрузкой и звонком, с", a); say("загрузка рядом со страницами, Мбит/с", js(d)); say("звонок рядом", callr(c)); say("сжато, МБ (рядом с загрузкой)", t)
            h = S.start_cli("hold", S.SITE, 100); h.stdout.readline(); time.sleep(6)
            say("одна загрузка, сто вкладок молчат, Мбит/с", js(down(1, 8, 4))); say("страница, сто вкладок молчат, с", txt(page(30, 100_000, 6)))
            h.stdin.write("x\n"); h.stdin.flush(); h.stdin.close(); say("вкладки живы", (h.stdout.read() or "").strip()); h.wait()
            s, c = py(SLOW, 12), call(12); say("медленный читатель, КБ/с (хочет 100)", txt(s)); say("звонок рядом с медленным читателем", callr(c))
            cr = down(40, 5, 1); time.sleep(1.0); o = down(1, 20, 12); say("толпа 40 загрузок, Мбит/с", js(cr)); say("открытая в толпе — через 6 с после неё, Мбит/с", js(o))
            o = down(1, 6, 44)                                     # «тесно» — «не тесно» по кругу десять раз, рядом одна загрузка
            for _ in range(10): js(down(40, 1.6, 0.4)); time.sleep(2)
            say("одна загрузка после десяти толп, Мбит/с", js(o))
            if code != "hev": say("сжато, МБ (в конце)", tight(pr))
        for n in [int(x) for x in os.environ.get("CROWDS", "").split(",") if x]:      # толпа подольше: с 4-й по 14-ю секунду
            d = down(n, 10, 4); time.sleep(9); t = tight(pr) if code != "hev" else "-"; g = [x for x in open("/proc/net/sockstat") if x.startswith("TCP:")][0].split()[-1]
            r = json.loads(txt(d)); say(f"{n} загрузок разом, 4–14 с, Мбит/с (всего; худшая; лучшая)", f"{r.get('mbps')}; {r.get('lo')}; {r.get('hi')}; сжато, МБ {t}; память TCP машины {int(g) // 256} МБ"); time.sleep(3)
    finally:
        pr.stop(); S.netem()

def main():
    os.makedirs(S.W, exist_ok=True); dev = S.setup(); sink = S.bg("s31s", S.NT, "sink", log="sink"); time.sleep(0.5)
    codes = os.environ.get("CODES", "new,old,hev").split(",")
    if "hev" in codes:                                         # настройки hev пишет код 1.26.0
        sys.path.insert(0, R + "/old126")
        S.socks.hev_config = lambda iface, num, ip, s: subprocess.run([sys.executable, "-c", "import sys,json; sys.path.insert(0, sys.argv[1]); from app import socks; a = json.loads(sys.argv[2]); print(socks.hev_config(*a))", R + "/old126", json.dumps([iface, num, ip, s])], capture_output=True, text=True, check=True).stdout
    try:
        for rnd in range(1, int(os.environ.get("ROUNDS", "2")) + 1):
            for p in [int(x) for x in os.environ.get("ROADSP", "40,150").split(",")]:
                for c in codes if rnd % 2 else codes[::-1]:
                    try: one(c, dev, p, rnd)
                    except Exception as e: print("LIFE FAIL", c, p, repr(e)[:300], flush=True)
    finally:
        sink.kill(); [S.run("ip", "netns", "del", n, check=False) for n in S.NS]
main()
