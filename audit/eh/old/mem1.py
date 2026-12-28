"""Местный стенд памяти: клиент — линия — сервер с программой выходов — линия — прокси и сайт. Настоящие socksout.py, tproxy, ядро песочницы.
python3 mem1.py <код> <сценарий> [NAME=число …] ; CMS, PMS — задержка в одну сторону, RATE — Мбит/с, LOW — tcp_mem (страниц), как у 1 ГБ — 9825."""
import json, os, subprocess, sys, time
B = "/home/claude/sb"
if os.environ.get("IN") != "1":
    os.execvpe("unshare", ["unshare", "-n", sys.executable, *sys.argv], {**os.environ, "IN": "1"})
CODE, SCN, OPT = os.path.abspath(sys.argv[1]), sys.argv[2], sys.argv[3:]
sys.dont_write_bytecode = True
sys.path[:0] = [CODE, "/home/claude/wt/tests"]
import sox_net as sn
from app import socksinput
import tempfile
W = tempfile.mkdtemp(prefix="mem1-")
SITE, PRX = "198.51.100.7", "10.31.2.2"
E = os.environ.get
CMS, PMS, RATE, Q, LOW = E("CMS", "20"), E("PMS", "20"), E("RATE", "300"), E("QKB", "4096"), int(E("LOW", "9825"))
procs = []
C, P = sn.Space(), sn.Space()
def pop(sp, *c, **kw):
    pre = ["nsenter", "-t", str(sp.p.pid), "-n", "--"] if sp else []
    p = subprocess.Popen([*pre, *c], stdout=kw.pop("stdout", subprocess.PIPE), stderr=open(W + "/err", "a"), text=True, **kw); procs.append(p); return p
for sp, a, b, ms, r in ((C, "r0", "c0", CMS, RATE), (P, "r1", "p0", PMS, RATE)):
    pop(None, B + "/wire", str(os.getpid()), a, str(sp.p.pid), b, ms, r, Q).stdout.readline()
def cc():
    sn.link_up("lo"); sn.link_up("c0"); sn.addr("c0", "10.31.1.2/24"); sn.route("0.0.0.0/0", dev="c0")
def pp():
    sn.link_up("lo"); sn.link_up("p0"); sn.addr("p0", PRX + "/24"); sn.route("0.0.0.0/0", dev="p0")
    for i in (7, 77, 78): sn.addr("lo", f"198.51.100.{i}/32")
sn.link_up("lo"); sn.link_up("r0"); sn.link_up("r1"); sn.addr("r0", "10.31.1.1/24"); sn.addr("r1", "10.31.2.1/24")
C.run(cc); P.run(pp)
for k, v in (("net.ipv4.ip_forward", 1), ("net.ipv4.conf.all.src_valid_mark", 1), ("net.ipv4.conf.all.rp_filter", 2)): sn.sysctl(k, v)
sn.batch("rule add to 10.31.1.0/24 lookup main priority 90"); sn.batch("rule add fwmark 0x8001 lookup 1001 priority 100")
sn.batch("route replace local default dev lo src 127.0.0.1 table 1001")
subprocess.run(["nft", "-f", "-"], text=True, check=True, input='table inet t {\n chain c {\n type filter hook prerouting priority -140;\n iifname != "r0" return\n meta mark set 0x8001\n meta l4proto { tcp, udp } tproxy ip to 127.0.0.1:10501 accept\n }\n}\n')
pop(P, B + "/nt", "sink"); pop(P, B + "/nt", "proxy", PRX, "1080", "a", "b"); time.sleep(.3)
json.dump({"version": 1, "beat": W + "/beat", "cc": "bbr", "tcp_mem": [LOW] * 3, "exits": {"e1": {"ip": PRX, "port": 1080, "user": "a", "password": "b", "burst": True}},
           "listen": [{"port": 10501, "exit": "e1"}]}, open(W + "/c.json", "w"))
pr = pop(None, sys.executable, "/home/claude/st-r2-mem/audit/s31/newrun.py", "--conf", W + "/c.json", "--ctl", W + "/ctl",
         env={**os.environ, "CODE": CODE, "NEWOPT": ",".join(["alone", *OPT])}); time.sleep(.8)
st = lambda: socksinput.control(W + "/ctl", {"op": "stats"})
down = lambda n, secs, skip, ip=SITE: pop(C, B + "/nt", "down", ip, str(n), str(secs), str(skip))
val = lambda p: json.loads(p.communicate(timeout=120)[0] or "{}")
def rcv():
    """Окна приёма от прокси, КБ."""
    return st()["tight"], round(st()["mem"] / 2**20, 1)
try:
    if SCN.startswith("late"):          # late:N — N загрузок разом 5 с; через секунду ещё одна на 20 с: какова она через 6 с после толпы
        n = int(SCN.partition(":")[2] or 40)
        alone = val(down(1, 8, 4))
        crowd = down(n, 5, 1); time.sleep(1.0)
        one = down(1, 20, 12); time.sleep(3); t1 = rcv(); time.sleep(8); t2 = rcv()
        print(f"{os.path.basename(CODE):5} {','.join(OPT) or '-':18} дорога до прокси {2*float(PMS):.0f} мс: одна сама по себе {alone.get('mbps')}; толпа {n}: {val(crowd).get('mbps')}; открытая в толпе — через 6 с после неё {val(one).get('mbps')} Мбит/с; сжато/МБ в толпе {t1}, потом {t2}", flush=True)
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
        for k, ev in sel.select(20) or sys.exit("stuck"):
            s = k.fileobj
            if ev & 2: s.send(struct.pack("<Q", size)); sel.modify(s, 1); continue
            d = s.recv(262144); left[s] -= len(d)
            if not d or left[s] <= 0: sel.unregister(s); s.close(); del left[s]
    out.append(time.time() - t); time.sleep(gap)
out.sort(); print("%.2f %.2f" % (out[len(out) // 2], out[-1]))
""".replace("\\\\", "\\")
    page = lambda n, size, rounds, gap=0.3: pop(C, sys.executable, "-c", PAGE, SITE, str(n), str(size), str(rounds), str(gap))
    if SCN.startswith("life"):          # life: страница за страницей (30 соединений по 100 КБ), рядом загрузка, звонок (UDP 50/с); hold N молчащих вкладок
        n = int(SCN.partition(":")[2] or 0)
        h = pop(C, B + "/nt", "hold", SITE, str(n), stdin=subprocess.PIPE) if n else None
        time.sleep(2 if n else 0)
        a = page(30, 100_000, 12).communicate(timeout=100)[0].strip()
        big = page(1, 20_000_000, 3).communicate(timeout=100)[0].strip()
        d = down(1, 16, 3); time.sleep(1); b = page(30, 100_000, 12).communicate(timeout=100)[0].strip(); m = rcv(); r = val(d)
        print(f"{os.path.basename(CODE):5} {','.join(OPT) or '-':12} LOW {LOW} до прокси {2*float(PMS):.0f} мс, вкладок {n}: страница одна (середина/худшая) {a} с; 20 МБ {big} с; рядом с загрузкой {b} с, загрузка {r.get('mbps')} Мбит/с; сжато/МБ {m}", flush=True)
    if SCN.startswith("crowd"):         # crowd:N — N загрузок разом: всего Мбит/с на 1–5-й и на 6–16-й секунде, худшая и лучшая
        n = int(SCN.partition(":")[2]); out = []
        for r in range(int(E("REP", "3"))):
            a = json.loads(down(n, 4, 1).communicate(timeout=60)[0]); time.sleep(1.5)
            d = down(n, 10, 6); time.sleep(11); t = rcv(); b = json.loads(d.communicate(timeout=60)[0]); time.sleep(1.5)
            out.append(f"{a['mbps']:.0f} / {b['mbps']:.0f} ({b['lo']:.1f}–{b['hi']:.1f}; сжато {t[0]}, {t[1]} МБ)")
        print(f"{os.uname().release.split('-')[0]:8} {os.path.basename(CODE):5} {','.join(OPT) or '-':8} LOW {LOW} до прокси {2*float(PMS):.0f} мс, {n} загрузок разом, Мбит/с на 1–5 с / 6–16 с: {' | '.join(out)}", flush=True)
    if SCN.startswith("with"):          # with:N[:KB] — страница из N соединений и в ту же секунду долгая загрузка (видео на той же странице); повторить REP раз
        a = SCN.split(":"); n, kb = int(a[1]), int(a[2]) if len(a) > 2 else 100
        got = []
        for r in range(int(E("REP", "8"))):
            d = down(1, 9, 5); pg = page(n, kb * 1000, 1).communicate(timeout=100)[0].split()[0] if n else "-"
            time.sleep(4); t = rcv(); got.append((val(d).get("mbps"), pg, t[0])); time.sleep(.7)
        v = sorted(g[0] for g in got)
        print(f"{os.uname().release.split('-')[0]:8} {os.path.basename(CODE):5} {','.join(OPT) or '-':8} LOW {LOW} до прокси {2*float(PMS):.0f} мс, страница {n}×{kb} КБ и загрузка разом: загрузка через 5–14 с после начала, Мбит/с: {' '.join(f'{x:.0f}' if x >= 20 else f'{x:.1f}' for x in v)}; ниже четверти лучшей — {sum(x < v[-1] / 4 for x in v)} из {len(v)}; страница, с {got[0][1]}; сжато {[g[2] for g in got]}", flush=True)
finally:
    for p in procs:
        if p.poll() is None: p.kill()
    C.close(); P.close()
