"""Перезапуски панели под открытыми закачками (conn.py): сколько оборвалось. Настоящий трафик через настоящие выходы: ширина вписана, каналу становится тесно — клиента переносят, открытая закачка цела, новые
соединения идут через новый выход; панель перезапустили — каждый на своём выходе."""
import os
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

sys.argv = ["st"]
src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "st.py"), encoding="utf-8").read()
exec(compile(src[:src.index("for _ in range(60):")], "st", "exec"))  # noqa: S102  — call, look, cnt
from app import awgconf  # noqa: E402

HOST, IMG = os.environ["ST_HOST"], os.environ["ST_IMG"]
for x in ("amneziawg-go", "awg"):
    cid = sh("docker", "create", IMG).stdout.strip()
    sh("docker", "cp", f"{cid}:/usr/bin/{x}", f"/usr/local/bin/{x}")
    sh("docker", "rm", cid)
for _ in range(60):
    if look():
        break
    time.sleep(2)
call("PUT", "server", {"awg_on": True})
time.sleep(15)
KS = [f"k{i:02d}" for i in range(4)]
for k in KS:
    call("POST", "users", {"name": k})
ids = []
for n in (1, 2, 3):
    with open(f"{LOGS}/ex{n}.conf") as f:
        ids.append(call("POST", "upstreams", {"name": f"E{n}", "config": f.read(), "fallback": "block", "width_down": 40, "width_up": 40})["id"])
time.sleep(15)
call("PUT", "routing", {"default": "block", "rules": [], "balance": {"on": True, "skip": []}})
pks = {c["name"]: c["public_key"] for c in call("GET", "state")["clients"]}
res = []


def ok(name, cond, info=""):
    res.append(bool(cond))
    print(f"RESULT {MODE} | {name} | {'PASS' if cond else 'FAIL'} | {info}", flush=True)


def up(i, k):
    conf = call("GET", "users/" + urllib.parse.quote(pks[k], safe="") + "/config")["conf"]
    u = awgconf.parse_upstream(conf)
    port = u.endpoint.rsplit(":", 1)[1]
    ns, net = f"c{i}", f"10.250.{i}"
    for c in (["ip", "netns", "add", ns], ["ip", "link", "add", f"v{i}", "type", "veth", "peer", "name", f"w{i}"], ["ip", "link", "set", f"w{i}", "netns", ns],
              ["ip", "addr", "add", f"{net}.1/24", "dev", f"v{i}"], ["ip", "link", "set", f"v{i}", "up"], ["ip", "-n", ns, "addr", "add", f"{net}.2/24", "dev", f"w{i}"],
              ["ip", "-n", ns, "link", "set", f"w{i}", "up"], ["ip", "-n", ns, "link", "set", "lo", "up"]):
        r = sh(*c)
        if r.returncode:
            print(c, r.stderr)
    subprocess.Popen(["ip", "netns", "exec", ns, "amneziawg-go", "-f", f"t{i}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.5)
    with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
        f.write(u.setconf.replace(u.endpoint, f"{net}.1:{port}"))
    for c in (["awg", "setconf", f"t{i}", f.name], ["ip", "addr", "add", f"{u.address}/32", "dev", f"t{i}"], ["ip", "link", "set", f"t{i}", "mtu", "1280", "up"],
              ["ip", "route", "add", "198.51.100.80/32", "dev", f"t{i}"]):
        r = sh("ip", "netns", "exec", ns, *c)
        if r.returncode:
            print(c, r.stderr)


def who(i):
    return sh("ip", "netns", "exec", f"c{i}", "curl", "-s", "-m", "5", "http://198.51.100.80/who").stdout


class Dl:
    """Закачка одним соединением: сколько пришло и жива ли."""

    def __init__(self, i, mbit):
        self.n, self.end = 0, None
        self.p = subprocess.Popen(["ip", "netns", "exec", f"c{i}", "curl", "-s", "-N", f"http://198.51.100.80/dl?{mbit}"], stdout=subprocess.PIPE)
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while b := self.p.stdout.read1(1 << 16):
            self.n += len(b)
        self.end = time.time()


for i, k in enumerate(KS):
    up(i, k)
time.sleep(12)
dl = [(k, Dl(i, 2)) for i, k in enumerate(KS) for _ in range(4)]
time.sleep(10)
broken = []
for n in range(8):
    sh("docker", "restart", "awg-router")
    time.sleep(25)
    bad = [k for k, d in dl if d.end]
    broken.append(len(bad))
    dl = [(k, Dl(KS.index(k), 2) if d.end else d) for k, d in dl]       # оборванные — заново
    time.sleep(5)
moved = [d.n for _, d in dl]
time.sleep(5)
print(f"RESULT {MODE} | {os.environ.get('ST_OLD') and 'как раньше' or 'новый код'} | 8 перезапусков панели, 16 закачек: оборвалось {broken}, всего {sum(broken)} | идут {sum(d.n > a for (_, d), a in zip(dl, moved))} из 16", flush=True)
for u, n in ((ids[1], 2),):
    with open(f"{LOGS}/ex{n}.conf") as f:
        conf = f.read()
    for mtu in (1300, 1310, 1320, 1330):
        call("PUT", "upstreams/" + u, {"config": conf.replace("[Peer]", f"MTU = {mtu}\n\n[Peer]", 1)})
        time.sleep(12)
print(f"RESULT {MODE} | {os.environ.get('ST_OLD') and 'как раньше' or 'новый код'} | 4 перезапуска туннеля E2: оборвалось {sum(1 for _, d in dl if d.end)}", flush=True)
