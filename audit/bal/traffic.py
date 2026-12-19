"""Настоящий трафик через настоящие выходы: ширина вписана, каналу становится тесно — клиента переносят, открытая закачка цела, новые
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
for n in (1, 2):
    with open(f"{LOGS}/ex{n}.conf") as f:
        ids.append(call("POST", "upstreams", {"name": f"E{n}", "config": f.read(), "fallback": "block", "width_down": 40, "width_up": 40})["id"])
sh("docker", "rm", "-f", "ex3")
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
where = look()[1]
ok("клиенты поровну", sorted(count(where).values()) == [2, 2], cnt(where)) if "count" in globals() else None
seen = {k: who(i) for i, k in enumerate(KS)}
ok("сайт видит назначенный выход", seen == where, (seen, where))
one = [k for k in KS if where[k] == where[KS[0]]]
two = [k for k in KS if k not in one]
dl = {k: Dl(KS.index(k), 8 if k in one else 2) for k in KS}
t0 = time.time()
while time.time() - t0 < 420:
    time.sleep(10)
ok("16 из 40 Мбит/с, 7 минут — никого не переносят", look()[1] == where, cnt(look()[1]))
big = Dl(KS.index(one[0]), 8)
print("к", one[0], "добавлено ещё 8 Мбит/с: 24 из 40", flush=True)
t0, at = time.time(), None
while time.time() - t0 < 900 and not at:
    time.sleep(5)
    x = look()
    if x and x[1] != where:
        at = time.time() - t0
now = look()[1]
moved = [k for k in KS if now[k] != where[k]]
ok("тесно несколько минут — перенесён один", at and len(moved) == 1 and moved[0] in one, (round(at or 0), moved, cnt(now)))
ev = [e for e in call("GET", "state")["events"] if "balance_move" in json.dumps(e)]
ok("в «Событиях» — одна строка", len(ev) == 1, ev)
k = moved[0] if moved else one[0]
i = KS.index(k)
a = dl[k].n
time.sleep(15)
ok("открытая закачка идёт дальше", dl[k].end is None and dl[k].n - a > 8e6, (dl[k].end, dl[k].n - a))
ok("новое соединение — через новый выход", who(i) == now[k] != where[k], (who(i), now[k]))
time.sleep(240)
ok("дальше не переносят", look()[1] == now, cnt(look()[1]))
sh("docker", "restart", "awg-router")
time.sleep(25)
ok("панель перезапущена — каждый на своём выходе", look()[1] == now, cnt(look()[1]))
ok("и все закачки целы", all(d.end is None for d in (*dl.values(), big)), [d.end for d in (*dl.values(), big)])
print("всего", sum(res), "из", len(res))
sys.exit(0 if all(res) else 1)
