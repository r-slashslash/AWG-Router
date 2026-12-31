"""Стенд этапа 2.5, часть 4б: взгляд «что поднято» раз в ~0,05 с, пока протоколы новой установки должны быть выключены.
Строка — при каждой перемене: время, свой контейнер AmneziaWG, awg0 на хосте, вход WireGuard, awgw0 на хосте, вход SOCKS5,
какие из портов серверов слушают на хосте (порты — из файла, их меняет стенд: «awg:4712 wg:7001 socks:7002»):
    <время> awg=<run|created|exited|none> awg0=<0|1> wg=<…> awgw0=<0|1> socks=<…> listen=[awg:4712,…]
    niwatch.py <файл портов> <секунд>"""
import http.client
import json
import os
import socket
import sys
import time

PFILE, DUR = sys.argv[1], float(sys.argv[2])


class UConn(http.client.HTTPConnection):
    def __init__(self):
        super().__init__("localhost", timeout=3)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(3)
        self.sock.connect("/var/run/docker.sock")


def containers():
    """Имя → состояние (running, created, exited…) наших трёх контейнеров; Docker не ответил — None."""
    try:
        c = UConn()
        c.request("GET", "/containers/json?all=1")
        r = c.getresponse()
        body = r.read()
        c.close()
        if r.status != 200:
            return None
        got = json.loads(body)
    except (OSError, ValueError, http.client.HTTPException):
        return None
    out = {}
    for x in got:
        for n in x.get("Names") or []:
            n = n.lstrip("/")
            if n in ("amnezia-awg2", "awg-router-wg", "awg-router-socks"):
                out[n] = x.get("State", "?")
    return out


def ports():
    try:
        out = {}
        for w in open(PFILE).read().split():
            k, _, v = w.partition(":")
            if v.isdigit():
                out[k] = int(v)
        return out
    except OSError:
        return {}


def listening():
    """Порты, которые слушают на хосте: UDP (состояние 07) и TCP LISTEN (0A), IPv4 и IPv6."""
    got = set()
    for f, st in (("/proc/net/udp", "07"), ("/proc/net/udp6", "07"), ("/proc/net/tcp", "0A"), ("/proc/net/tcp6", "0A")):
        try:
            with open(f) as fh:
                next(fh, None)
                for ln in fh:
                    p = ln.split()
                    if len(p) > 3 and p[3] == st:
                        got.add(int(p[1].rsplit(":", 1)[1], 16))
        except OSError:
            pass
    return got


last = None
end = time.time() + DUR
while time.time() < end:
    cs = containers()
    lp = listening()
    pm = ports()
    lis = ",".join(f"{k}:{v}" for k, v in sorted(pm.items()) if v in lp)
    if cs is None:
        cur = "docker=down"
    else:
        cur = (f"awg={cs.get('amnezia-awg2', 'none')} awg0={int(os.path.isdir('/sys/class/net/awg0'))} "
               f"wg={cs.get('awg-router-wg', 'none')} awgw0={int(os.path.isdir('/sys/class/net/awgw0'))} "
               f"socks={cs.get('awg-router-socks', 'none')}")
    cur += f" listen=[{lis}]"
    if cur != last:
        print(f"{time.time():.2f} {cur}", flush=True)
        last = cur
    time.sleep(0.05)
