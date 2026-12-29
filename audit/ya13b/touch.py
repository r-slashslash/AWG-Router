"""touch.py <папка кода> <прежний код> [потоков] — что каждый файл тестов от root меняет на самой машине: таблицы nft, правила iptables,
файлы вне /tmp, запросы к сокету Docker. Каждый — в своих сети, процессах и слое поверх корня (overlay); заранее стоит то, что бывает на
сервере с панелью. Печатает строку на файл, у которого что-то изменилось."""
import json, os, subprocess, sys, textwrap, threading
from pathlib import Path
SRC, PREV = Path(sys.argv[1]), sys.argv[2]
N = int(sys.argv[3]) if len(sys.argv) > 3 else 4
IN = textwrap.dedent('''
import ctypes, json, os, socket, struct, fcntl, subprocess, sys, threading
mod, src, prev = sys.argv[1:4]
def m(*a): subprocess.run(["mount", *a], check=True)
m("--make-rprivate", "/")
base = "/mnt/ov"; os.makedirs(base, exist_ok=True); m("-t", "tmpfs", "tmpfs", base)
for d in ("up", "work", "root"): os.mkdir(f"{base}/{d}")
m("-t", "overlay", "overlay", "-o", f"lowerdir=/,upperdir={base}/up,workdir={base}/work", f"{base}/root")
R = f"{base}/root"
m("-t", "proc", "proc", R + "/proc"); m("--rbind", "/dev", R + "/dev"); m("--rbind", "/sys", R + "/sys")
for d in ("/tmp", "/run"): m("-t", "tmpfs", "-o", "mode=1777", "tmpfs", R + d)
os.makedirs(R + src, exist_ok=True); m("--bind", src, R + src); m("-o", "remount,bind,ro", R + src)
if not os.path.isdir(R + prev): os.makedirs(R + prev, exist_ok=True)
m("--bind", prev, R + prev)
os.chroot(R); os.chdir(src)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); fl = struct.unpack("16sH14x", fcntl.ioctl(s, 0x8913, struct.pack("16sH14x", b"lo", 0)))[1]
fcntl.ioctl(s, 0x8914, struct.pack("16sH14x", b"lo", fl | 1)); s.close()
T = ["ip awgr", "ip awgr_acct", "ip awgr_racct", "inet awgr_in", "inet awgr_out", "inet awgr_sport", "inet awgr_gate", "ip6 awgr6", "inet awgr_guard6", "inet foreign_t", "ip awgr_hold"]
for t in T: subprocess.run(["nft", "add", "table", *t.split()])
RU = [("INPUT", "-p udp --dport 47001 -m comment --comment awgr-rexit-47001 -j ACCEPT"), ("INPUT", "-p tcp --dport 1080 -m comment --comment awgr-socks-1080-internet -j ACCEPT"),
      ("INPUT", "-p udp --dport 51820 -m comment --comment awg-router -j ACCEPT"), ("FORWARD", "-i awg0 -j ACCEPT"), ("FORWARD", "-i awgw0 -j ACCEPT"), ("INPUT", "-p tcp --dport 22 -j ACCEPT")]
for tool in ("iptables", "ip6tables"):
    for c, r in RU: subprocess.run([tool, "-A", c, *r.split()], capture_output=True)
subprocess.run("iptables -t nat -A POSTROUTING -s 10.8.1.0/24 -o eth0 -j MASQUERADE", shell=True)
F = {"/usr/local/bin/awg-router": "x", "/etc/amnezia/amneziawg/awg0.conf": "x", "/etc/amnezia/amneziawg/awgr-hold-awg0.nft": "x", "/opt/awg-router/data/state.json": "{}",
     "/var/run/amneziawg/awgr1.sock": "x", "/etc/modprobe.d/awg-router-amneziawg.conf": "x", "/etc/systemd/system/awg-quick@awg0.service.d/awgr.conf": "x"}
for p, t in F.items():
    os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "w").write(t)
LOG = []
d = socket.socket(socket.AF_UNIX); 
try: os.unlink("/run/docker.sock")
except OSError: pass
d.bind("/run/docker.sock"); d.listen(64); os.chmod("/run/docker.sock", 0o666)
def dk():
    while True:
        c, _ = d.accept()
        def h(c=c):
            try:
                c.settimeout(3); x = c.recv(4096).split(b"\\r\\n")[0].decode("latin1"); LOG.append(x)
                b = b'{"message":"no such thing"}'; c.sendall(b"HTTP/1.1 404 Not Found\\r\\nContent-Type: application/json\\r\\nContent-Length: %d\\r\\n\\r\\n" % len(b) + b)
            except OSError: pass
            finally: c.close()
        threading.Thread(target=h, daemon=True).start()
threading.Thread(target=dk, daemon=True).start()
def shot():
    q = lambda *a: subprocess.run(a, capture_output=True, text=True).stdout
    return {"nft": sorted(x for x in q("nft", "list", "tables").split("\\n") if x), "ipt": sorted(q("iptables", "-S").split("\\n")), "ip6": sorted(q("ip6tables", "-S").split("\\n")), "nat": sorted(q("iptables", "-t", "nat", "-S").split("\\n")),
            "files": {p: (open(p).read(200) if os.path.exists(p) else None) for p in F}, "links": sorted(os.listdir("/sys/class/net")) }
def tree():
    out = set()
    for a, ds, fs in os.walk("/"):
        if a.startswith(("/proc", "/sys", "/dev", "/tmp", src, prev, "/run", "/home", "/mnt", "/w")): ds[:] = []; continue
        for f in fs:
            try: st = os.lstat(os.path.join(a, f)); out.add((os.path.join(a, f), st.st_mtime_ns, st.st_size))
            except OSError: pass
    return out
b, tb = shot(), tree()
e = dict(os.environ, AWGR_PREV_SRC=prev, PYTHONDONTWRITEBYTECODE="1", HOME="/root")
r = subprocess.run([sys.executable, "-m", "unittest", mod], cwd=src, env=e, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=900)
a, ta = shot(), tree()
dif = {}
for k in ("nft", "ipt", "ip6", "nat", "links"):
    x = {"ушло": sorted(set(b[k]) - set(a[k])), "пришло": sorted(set(a[k]) - set(b[k]))}
    if x["ушло"] or x["пришло"]: dif[k] = x
fd = {p: "пропал" if a["files"][p] is None else "переписан" for p in F if a["files"][p] != b["files"][p]}
new = sorted({p for p, *_ in ta - tb} | {p for p, *_ in tb - ta} - {p for p, *_ in ta})
new = [p for p in new if p not in fd and not p.startswith(("/var/log", "/root/.cache", "/var/cache"))]
if fd: dif["файлы панели"] = fd
if new: dif["другие файлы"] = new[:12]
w = sorted({x for x in LOG if not x.startswith("GET")})
if w: dif["docker"] = w[:12]
if LOG and not w: dif["docker, только чтение"] = sorted(set(LOG))[:4]
import re
red = re.findall(r"^(?:FAIL|ERROR): (\\S+)", r.stderr, re.M)
print("@@" + json.dumps({"m": mod, "rc": r.returncode, "red": red[:8], "d": dif}, ensure_ascii=False))
''')
p = Path("/tmp/touch_in.py"); p.write_text(IN, encoding="utf-8")
mods = sorted("tests." + x.stem for x in (SRC / "tests").glob("test_*.py"))
if os.environ.get("ONLY"): mods = os.environ["ONLY"].split(",")
it, lock = iter(mods), threading.Lock()
def w():
    while True:
        with lock: x = next(it, None)
        if x is None: return
        try:
            r = subprocess.run(["unshare", "-nmp", "--fork", "--kill-child", sys.executable, "-I", str(p), x, str(SRC), PREV], capture_output=True, text=True, timeout=1000)
        except subprocess.TimeoutExpired:
            print(x, "СРОК", flush=True); continue
        o = [l for l in r.stdout.splitlines() if l.startswith("@@")]
        if not o: print(x, "НЕТ ОТВЕТА", r.stderr[-400:].replace("\n", " | "), flush=True); continue
        j = json.loads(o[0][2:])
        print(("МЕНЯЕТ " if set(j["d"]) - {"docker, только чтение"} else "чисто ") + x, "rc", j["rc"], j["red"], json.dumps(j["d"], ensure_ascii=False), flush=True)
ts = [threading.Thread(target=w) for _ in range(N)]
[t.start() for t in ts]; [t.join() for t in ts]
