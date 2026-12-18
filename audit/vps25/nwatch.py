"""ВРЕМЕННЫЙ стенд этапа 2.5, часть 5б (основа — audit/m6/niwatch.py части 4б): взгляд раз в ~0,05 с на тестовом VPS, пока
протоколы новой установки должны быть выключены, — с начала установки и с первых секунд загрузки (служба проб до Docker).
Строка — при каждой перемене: время, свой контейнер AmneziaWG, awg0 на хосте, вход WireGuard, awgw0 на хосте, вход SOCKS5,
порты серверов, которые слушают (из файла портов: «awg:4712 wg:7001 …» — его дописывает стенд), и ВСЕ порты, которые
слушают на хосте (UDP и TCP, IPv4 и IPv6): порт, о котором стенд ещё не знал, разбор найдёт задним числом.
    <время> awg=<…> awg0=<0|1> wg=<…> awgw0=<0|1> socks=<…> listen=[awg:4712,…] u=[…] t=[…]
    nwatch.py <файл портов> <секунд>"""
import http.client
import json
import os
import socket
import sys
import time

PFILE, DUR = sys.argv[1], float(sys.argv[2])


class UConn(http.client.HTTPConnection):
    def __init__(self):
        super().__init__("localhost", timeout=2)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(2)
        self.sock.connect("/var/run/docker.sock")


def containers():
    """Имя → состояние наших трёх контейнеров; Docker не ответил (ещё не запущен при загрузке) — None."""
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
    """(UDP, TCP): порты, которые слушают на хосте — UDP без удалённого конца (07), TCP LISTEN (0A), IPv4 и IPv6."""
    u, t = set(), set()
    for f, st, into in (("/proc/net/udp", "07", u), ("/proc/net/udp6", "07", u),
                        ("/proc/net/tcp", "0A", t), ("/proc/net/tcp6", "0A", t)):
        try:
            with open(f) as fh:
                next(fh, None)
                for ln in fh:
                    p = ln.split()
                    if len(p) > 3 and p[3] == st:
                        into.add(int(p[1].rsplit(":", 1)[1], 16))
        except OSError:
            pass
    return u, t


last = None
end = time.time() + DUR
while time.time() < end:
    cs = containers()
    lu, lt = listening()
    pm = ports()
    lis = ",".join(f"{k}:{v}" for k, v in sorted(pm.items()) if v in lu or v in lt)
    if cs is None:
        cur = "docker=down"
    else:
        cur = (f"awg={cs.get('amnezia-awg2', 'none')} wg={cs.get('awg-router-wg', 'none')} "
               f"socks={cs.get('awg-router-socks', 'none')}")
    cur += (f" awg0={int(os.path.isdir('/sys/class/net/awg0'))} awgw0={int(os.path.isdir('/sys/class/net/awgw0'))}"
            f" listen=[{lis}] u=[{','.join(map(str, sorted(lu)))}] t=[{','.join(map(str, sorted(lt)))}]")
    if cur != last:
        print(f"{time.time():.2f} {cur}", flush=True)
        last = cur
    time.sleep(0.05)
