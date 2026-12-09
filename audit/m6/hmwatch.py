"""Стенд части 6в этапа 2.3 (перенос «хост → контейнер», move_host): раз в ~0,02 с — что стоит на хосте и в Docker, по чему
видно шаг переноса: отметка data/host-move, панель (состояние/политика), awg0 на хосте, ссылка автозапуска службы, папка
сервера хоста и отложенные .moved-*, свой контейнер (состояние/политика, awg0 в его сети), маршрутизатор, таблица панели
на хосте, туннели выходов режима хоста. Печатает перемены со временем (секунды с 1970, как журнал ядра).
    hmwatch.py <секунд>"""
import glob
import http.client
import json
import os
import socket
import subprocess
import sys
import time

END = time.time() + float(sys.argv[1])
DIR = "/opt/awg-router"
HOSTDIR = "/etc/amnezia/amneziawg"
WANTS = "/etc/systemd/system/multi-user.target.wants/awg-quick@awg0.service"


class UConn(http.client.HTTPConnection):
    def __init__(self):
        super().__init__("localhost", timeout=2)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(2)
        self.sock.connect("/var/run/docker.sock")


def cinfo(name):
    try:
        c = UConn()
        c.request("GET", f"/containers/{name}/json")
        r = c.getresponse()
        body = r.read()
        c.close()
        return json.loads(body) if r.status == 200 else None
    except (OSError, ValueError, http.client.HTTPException):
        return "?"


def cst(name):
    i = cinfo(name)
    if i == "?":
        return "?", 0
    if not i:
        return "none", 0
    st = i.get("State") or {}
    return f"{st.get('Status')}/{(i.get('HostConfig') or {}).get('RestartPolicy', {}).get('Name')}", st.get("Pid") or 0


def has_awg0(pid):
    if not pid:
        return "-"
    try:
        with open(f"/proc/{pid}/net/dev") as f:
            return "up" if any(ln.strip().startswith("awg0:") for ln in f) else "none"
    except OSError:
        return "?"


def tables():
    try:
        p = subprocess.run(["nft", "list", "tables"], capture_output=True, text=True, timeout=3)
    except (OSError, subprocess.SubprocessError):
        return "?"
    return "yes" if "table ip awgr\n" in p.stdout else "no"


def exits():
    try:
        return ",".join(sorted(n for n in os.listdir("/sys/class/net") if n.startswith("awg") and n not in ("awg0", "awgw0")))
    except OSError:
        return "?"


last = {}
n = 0
while time.time() < END:
    now = time.time()
    own, pid = cst("amnezia-awg2")
    cur = {
        "mark": "yes" if os.path.exists(f"{DIR}/data/host-move") else "no",
        "panel": cst("awg-router")[0],
        "host_awg0": "up" if os.path.isdir("/sys/class/net/awg0") else "none",
        "autostart": "on" if os.path.lexists(WANTS) else "off",
        "hostdir": "yes" if os.path.isdir(HOSTDIR) else "no",
        "moved": str(len(glob.glob(HOSTDIR + ".moved-*"))),
        "own": own,
        "own_awg0": has_awg0(pid),
        "router": cst("awg-router-net")[0],
        "old_data": str(len(glob.glob(f"{DIR}/awg-server/data.old-*"))),
    }
    n += 1
    if n % 5 == 0 or not last:          # nft — раз в ~0,1 с: программа медленнее остального
        cur["awgr"], cur["exits"] = tables(), exits() or "-"
    else:
        cur["awgr"], cur["exits"] = last.get("awgr", "?"), last.get("exits", "?")
    ch = [f"{k}={v}" for k, v in cur.items() if last.get(k) != v]
    if ch:
        print(f"hm {now:.3f} " + " ".join(ch), flush=True)
    last = cur
    time.sleep(0.02)
