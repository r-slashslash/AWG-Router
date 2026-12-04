"""Стенд части 2б: опрос раз в ~0,03 с. Вход (amnezia-awg2): Pid, awg0 в его сети, страж (table ip awgr_guard), прежняя
таблица панели (table ip awgr — устройство до 1.27.0). Маршрутизатор (awg-router-net): Pid, правила (table ip awgr),
адрес готовности (локальный адрес в его сети). Ворота на хосте (inet awgr_gate). Строка — при каждой смене состояния."""
import http.client
import ipaddress
import json
import re
import socket
import subprocess
import sys
import time

LINK = "/opt/awg-router/data/link.json"


class UHTTP(http.client.HTTPConnection):
    def __init__(self):
        super().__init__("localhost", timeout=2)

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(2)
        s.connect("/var/run/docker.sock")
        self.sock = s


def pid(name):
    try:
        c = UHTTP()
        c.request("GET", f"/containers/{name}/json")
        r = c.getresponse()
        d = json.loads(r.read() or b"{}")
        c.close()
        st = d.get("State") or {}
        return int(st.get("Pid") or 0) if st.get("Running") else 0
    except Exception:  # noqa: BLE001
        return -1


def tables(p):
    """Таблицы nft в сети процесса; None — узнать не вышло (процесс уже ушёл)."""
    try:
        r = subprocess.run(["nsenter", "-t", str(p), "-n", "--", "nft", "list", "tables"], capture_output=True, text=True,
                           timeout=3)
    except Exception:  # noqa: BLE001
        return None
    return r.stdout + "\n" if r.returncode == 0 else None


def read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return None


def ready_ip():
    try:
        n = ipaddress.ip_network(json.loads(read(LINK) or "{}")["subnet"])
        return str(n.network_address + 14)
    except Exception:  # noqa: BLE001
        return None


def yn(v):
    return "?" if v is None else ("yes" if v else "no")


end = time.time() + float(sys.argv[1])
prev = None
n, last, worst, since = 0, time.time(), 0.0, time.time()
while time.time() < end:
    now = time.time()
    n, worst, last = n + 1, max(worst, now - last), now
    if now - since >= 5:
        print(f"# {now:.3f} avg={(now - since) / n:.4f} max={worst:.3f}", flush=True)
        n, worst, since = 0, 0.0, now
    try:
        g = subprocess.run(["nft", "list", "set", "inet", "awgr_gate", "ports"], capture_output=True, text=True,
                           timeout=3).stdout
    except Exception:  # noqa: BLE001
        g = ""
    gate = "yes" if "elements" in g else "no"
    pi, pr = pid("amnezia-awg2"), pid("awg-router-net")
    up = guard = old = rules = ready = False
    if pi > 0:
        dev = read(f"/proc/{pi}/net/dev")
        up = None if dev is None else "awg0:" in dev
        t = tables(pi)
        guard = None if t is None else "table ip awgr_guard\n" in t
        old = None if t is None else "table ip awgr\n" in t
    if pr > 0:
        rip, fib = ready_ip(), read(f"/proc/{pr}/net/fib_trie")
        ready = None if fib is None else bool(rip and re.search(r"\|-- " + re.escape(rip) + r"\n\s+/32 host LOCAL", fib))
        t = tables(pr)
        rules = None if t is None else "table ip awgr\n" in t
    cur = (pi, yn(up), yn(guard), yn(old), pr, yn(rules), yn(ready), gate)
    if cur != prev:
        print(f"{time.time():.3f} in={pi} up={cur[1]} guard={cur[2]} old={cur[3]} rt={pr} rules={cur[5]} ready={cur[6]} "
              f"gate={gate}", flush=True)
        prev = cur
    time.sleep(0.012)
