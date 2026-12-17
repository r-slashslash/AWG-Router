"""Проверка Х: взгляд на снятие устройства по времени (откат, удаление, режим хоста). Раз в ~0,1 с: таблица хоста
awgr_out, есть ли маршрутизатор, у входа — Pid и время запуска, таблицы в его сети. Печатает только перемены, со временем
(как у журнала ядра: секунды с 1970), чтобы сравнить с пакетами с адресом клиента.
    watch.py <секунд>"""
import http.client
import json
import socket
import subprocess
import sys
import time

END = time.time() + float(sys.argv[1])


class UConn(http.client.HTTPConnection):
    def __init__(self):
        super().__init__("localhost", timeout=2)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(2)
        self.sock.connect("/var/run/docker.sock")


def dget(path):
    try:
        c = UConn()
        c.request("GET", path)
        r = c.getresponse()
        b = r.read()
        c.close()
        return json.loads(b) if r.status == 200 else None
    except (OSError, ValueError, http.client.HTTPException):
        return None


def tables(args):
    try:
        p = subprocess.run(args + ["nft", "list", "tables"], capture_output=True, text=True, timeout=3)
        return " ".join(sorted(ln.split(" ", 1)[1] for ln in p.stdout.splitlines() if ln.startswith("table ")))
    except (OSError, subprocess.SubprocessError):
        return "?"


last = {}
while time.time() < END:
    now = time.time()
    host = tables([])
    r = dget("/containers/awg-router-net/json")
    i = dget("/containers/amnezia-awg2/json") or {}
    st = i.get("State") or {}
    pid = st.get("Pid") or 0
    cur = {
        "awgr_out": "yes" if "inet awgr_out" in host else "no",
        "gate": "yes" if "inet awgr_gate" in host else "no",
        "router": (r.get("State") or {}).get("Status", "?") if r else "none",
        "input": f"{st.get('Status')}/{st.get('StartedAt', '')[11:22]}",
        "input_tables": tables(["nsenter", "-t", str(pid), "-n", "--"]) if pid else "-",
        "wg": ((dget("/containers/awg-router-wg/json") or {}).get("State") or {}).get("Status", "none"),
    }
    for k, v in cur.items():
        if last.get(k) != v:
            print(f"watch {now:.3f} {k}={v}", flush=True)
    last = cur
    time.sleep(0.05)
