"""Местный стенд памяти: python3 st.py <папка кода> <сценарии через запятую> [NAME=число …]. Запускать: unshare -n (сам себя)."""
import json, os, subprocess, sys, time, struct, socket
if os.environ.get("IN") != "1":
    os.execvpe("unshare", ["unshare", "-n", sys.executable, *sys.argv], {**os.environ, "IN": "1"})
CODE, SCN, OPT = os.path.abspath(sys.argv[1]), sys.argv[2].split(","), sys.argv[3:]
H = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [CODE, "/home/claude/awg-router/tests"]
import sox_net as sn
from app import socksinput
W = os.environ.get("W", "/tmp/mst"); os.makedirs(W, exist_ok=True)
SITE, PRX, NT = "198.51.100.7", "10.31.2.2", H + "/nt"
CMS, PMS = float(os.environ.get("CMS", "20")), float(os.environ.get("PMS", "10"))
RATE, Q = os.environ.get("RATE", "450"), os.environ.get("QKB", "4096")
STUCK = open("/home/claude/st2/audit/s31/stand.py").read().split('STUCK = r"""', 1)[1].split('"""', 1)[0]
procs = []
def pop(sp, *c, **kw):
    pre = ["nsenter", "-t", str(sp.p.pid), "-n", "--"] if sp else []
    p = subprocess.Popen([*pre, *c], stdout=kw.pop("stdout", subprocess.DEVNULL), stderr=open(W + "/err", "a"), **kw); procs.append(p); return p
C, P = sn.Space(), sn.Space()
for sp, a, b, ms, r in ((C, "r0", "c0", CMS, RATE), (P, "r1", "p0", PMS, "0")):
    x = pop(None, H + "/wire", str(os.getpid()), a, str(sp.p.pid), b, str(ms), r, Q, stdout=subprocess.PIPE); x.stdout.readline()
def small(mb):
    for k, d in (("rmem", 131072), ("wmem", 16384)):
        sn.sysctl(f"net.ipv4.tcp_{k}", f"4096 {min(d, int(mb * 2**19))} {int(mb * 2**20)}")
def cc():
    sn.link_up("lo"); sn.link_up("c0"); sn.addr("c0", "10.31.1.2/24"); sn.route("0.0.0.0/0", dev="c0"); small(float(os.environ.get("SBC","1")))
def pp():
    sn.link_up("lo"); sn.link_up("p0"); sn.addr("p0", PRX + "/24"); sn.route("0.0.0.0/0", dev="p0"); small(float(os.environ.get("SBP",".25")))
    for i in (7, 77, 78): sn.addr("lo", f"198.51.100.{i}/32")
sn.link_up("lo"); sn.link_up("r0"); sn.link_up("r1"); sn.addr("r0", "10.31.1.1/24"); sn.addr("r1", "10.31.2.1/24")
C.run(cc); P.run(pp); sn.sysctl("net.ipv4.ip_forward", 1); sn.sysctl("net.ipv4.conf.all.src_valid_mark", 1); sn.sysctl("net.ipv4.conf.all.rp_filter", 2)
if os.environ.get("RMEM"): sn.sysctl("net.ipv4.tcp_rmem", os.environ["RMEM"])
sn.batch("rule add to 10.31.1.0/24 lookup main priority 90"); sn.batch("rule add fwmark 0x8001 lookup 1001 priority 100")
sn.batch("route replace local default dev lo src 127.0.0.1 table 1001")
subprocess.run(["nft", "-f", "-"], text=True, check=True, input="table inet t {\n chain c {\n type filter hook prerouting priority -140;\n iifname != \"r0\" return\n meta mark set 0x8001\n meta l4proto { tcp, udp } tproxy ip to 127.0.0.1:10501 accept\n meta l4proto tcp reject with tcp reset\n }\n}\n")
pop(P, NT, "sink"); time.sleep(0.2)
def cnt():
    ls = open("/proc/net/netstat").read().splitlines(); d = dict(zip(ls[0].split()[1:], map(int, ls[1].split()[1:])))
    return {k: d.get(k, 0) for k in ("PruneCalled", "TCPRcvQDrop", "TCPOFODrop", "TCPMemoryPressures", "TCPRcvCollapsed")}
glob = lambda: int(next(x for x in open("/proc/net/sockstat") if x.startswith("TCP:")).split()[-1]) / 256
def one(scn):
    how, _, k = scn.partition(":"); k = int(k or 0); free = "free" in OPT
    px = pop(P, NT, "proxy", PRX, "1080", "a", "b"); time.sleep(0.2)
    json.dump({"version": 1, "beat": W + "/beat", "cc": "bbr", "tcp_mem": [100000000 if free else 9825] * 3, "exits": {"e1": {"ip": PRX, "port": 1080, "user": "a", "password": "b", "burst": True}},
               "listen": [{"port": 10501, "exit": "e1"}]}, open(W + "/c.json", "w"))
    env = {**os.environ, "CODE": CODE, "NEWOPT": ",".join(x for x in OPT if "=" in x), "PROGNAME": scn}
    if os.environ.get("PROG") == "sni":
        env["HELLO"] = os.environ["HELLO"] = "GET / HTTP/1.1\r\nHost: video.example\r\n\r\n"
        open(W + "/names", "w").write("video.example\n")
        json.dump({"listen": "0.0.0.0", "port": 10080, "clients": "0.0.0.0/0", "lists": {"yt": W + "/names"}, "stats": W + "/sni.stats", "tcp_mem": [9825] * 3, "sox": {"path": "", "exits": []},
                   "policies": {"p_global": {"mark": 0, "acct": {"default": "direct"}, "rules": [{"lists": ["yt"], "to": {"mark": 0, "acct": "direct"}}]}}}, open(W + "/sni.json", "w"))
        subprocess.run(["nft", "-f", "-"], text=True, check=True, input="table inet t\ndelete table inet t\ntable ip snr\ndelete table ip snr\ntable ip snr {\n chain p {\n type nat hook prerouting priority dstnat;\n iifname \"r0\" tcp dport 5002 redirect to :10080\n }\n}\n")
        sn.batch("route replace 198.51.100.0/24 dev r1") if False else sn.route("198.51.100.0/24", via=PRX)
        env["DATA_DIR"] = W
        pr = pop(None, sys.executable, H + "/snirun.py", W + "/sni.json", env=env); time.sleep(1.2)
    else: pr = pop(None, sys.executable, "/home/claude/st2/audit/s31/newrun.py", "--conf", W + "/c.json", "--ctl", W + "/ctl", env=env); time.sleep(0.8)
    st = lambda: socksinput.control(W + "/ctl", {"op": "stats"}) if os.environ.get("PROG") != "sni" else json.load(open(W + "/ceil"))
    cpu = lambda: sum(map(int, open(f"/proc/{pr.pid}/stat").read().rsplit(")", 1)[1].split()[11:13])) / 100
    c0, h, crowd = cnt(), None, 0
    def meas(d, secs):
        m, g, tt = [], [], 0
        for _ in range(int(secs * 5)):
            time.sleep(0.2); s = st(); m.append(s["mem"] / 2**20); g.append(glob()); tt = max(tt, s["tight"])
        r = json.loads(d.communicate(timeout=60)[0] or "{}")
        return r, m, g, tt
    if how in ("stuck", "paused", "gradual"):
        ip = "198.51.100.78" if how == "paused" else "198.51.100.77"
        h = pop(C, sys.executable, "-c", STUCK, ip, str(k), how, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True); h.stdout.readline(); time.sleep(4); crowd = st()["mem"] / 2**20
        c1 = cpu(); d = pop(C, NT, "down", SITE, "4", "8", "3", stdout=subprocess.PIPE, text=True); r, m, g, tt = meas(d, 7.6)
    else:
        c1 = cpu(); d = pop(C, NT, "down", SITE, str(k), "8", "3", stdout=subprocess.PIPE, text=True); r, m, g, tt = meas(d, 7.6)
    late = sorted(m[14:]); c2 = cnt()
    print(f"{scn:12} {r.get('mbps') or 0:7.1f} Мбит/с (хуже {r.get('lo')}, лучше {r.get('hi')}) | толпа {crowd:5.1f} МБ, наши: середина {late[len(late)//2]:5.1f}, больше всего {max(m):5.1f}; вся TCP {max(g):5.1f}; сжато {tt}; процессор {cpu()-c1:.2f} с | {({a: c2[a]-c0[a] for a in c0 if c2[a]-c0[a]})}", flush=True)
    for p in (h, pr, px):
        if p: p.kill(); p.wait()
    time.sleep(0.5)
print("==", CODE, OPT, flush=True)
try:
    for s in SCN: one(s)
finally:
    for p in procs:
        if p.poll() is None: p.kill()
    C.close(); P.close()
