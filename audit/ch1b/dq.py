"""Проверка Ч, часть 1б: пробы DNS клиента (запуск в его сети: ip netns exec <сеть> python3 dq.py …).

    dq.py <fresh|one> <адрес сервера> <вписанный DNS> <период, с> <секунд> <журнал>

Каждый круг — три запроса: «srv» — новое имя r<N>.q.test к адресу сервера (он в конфиге), «can» — сигнал Firefox
use-application-dns.net туда же, «dev» — новое имя v<N>.q.test к DNS, вписанному в устройство. fresh — каждый запрос с нового
сокета (как большинство устройств); one — все круги с одних и тех же двух сокетов (один порт к серверу, один к вписанному), как
клиент с одним сокетом на весь прогон. Строка журнала: «<время> <режим> srv=<ответ>/<мс> can=… dev=…».
Ответ: D — адрес 198.51.100.80 (зона D1, первого из «Серверов DNS»: им отвечает и программа панели, она спрашивает D1),
X — 198.51.100.82 (зона D2, вписанного), nx — «нет такого имени» (на сигнал — только программа панели; D1 и D2 дают адрес),
ref, sf, rc<N>, to — нет ответа за 1 с, err — ошибка сокета."""
import os
import select
import socket
import struct
import sys
import time

CANARY = "use-application-dns.net"
NAMES = {"198.51.100.80": "D", "198.51.100.82": "X"}
# другой «интернет» (режим контейнера): DQ_MAP="<адрес D1>=D,<адрес D2>=X"
NAMES.update(dict(x.split("=", 1) for x in os.environ.get("DQ_MAP", "").split(",") if "=" in x))


def query(name: str, qid: int) -> bytes:
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    return q + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", 1, 1)


def verdict(r: bytes) -> str:
    rc = r[3] & 15
    if rc == 3:
        return "nx"
    if rc == 5:
        return "ref"
    if rc == 2:
        return "sf"
    if rc:
        return f"rc{rc}"
    if not struct.unpack(">H", r[6:8])[0] or len(r) < 16:
        return "empty"
    return NAMES.get(socket.inet_ntoa(r[-4:]), "addr")


def main() -> None:
    mode, srv, dev, period, secs, out = sys.argv[1:7]
    period, secs = float(period), float(secs)
    log = open(out, "a", buffering=1)
    keep = {}
    if mode == "one":
        for k in ("srv", "dev"):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(("0.0.0.0", 0))
            keep[k] = s
        log.write(f"# one: ports srv={keep['srv'].getsockname()[1]} dev={keep['dev'].getsockname()[1]}\n")
    end, n, pid = time.time() + secs, 0, os.getpid()
    while time.time() < end:
        n += 1
        t = time.time()
        jobs = []                   # (ключ, сокет, id)
        for k, dst, name in (("srv", srv, f"r{pid}x{n}.q.test"), ("can", srv, CANARY), ("dev", dev, f"v{pid}x{n}.q.test")):
            if mode == "one":
                s = keep["dev" if k == "dev" else "srv"]
            else:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            qid = (n * 4 + len(jobs)) & 0xFFFF
            try:
                s.sendto(query(name, qid), (dst, 53))
                jobs.append((k, s, qid))
            except OSError:
                jobs.append((k, None, qid))
        got = {k: "err" for k, s, _ in jobs if s is None}
        sent = {k: time.time() for k, s, _ in jobs}
        ms = {}
        wait = [(k, s, q) for k, s, q in jobs if s is not None]
        dl = t + 1.0
        while wait and time.time() < dl:
            socks = list({id(s): s for _, s, _ in wait}.values())
            rd, _, _ = select.select(socks, [], [], max(0.0, dl - time.time()))
            for s in rd:
                try:
                    r = s.recv(4096)
                except OSError:
                    continue
                if len(r) < 12:
                    continue
                qid = struct.unpack(">H", r[:2])[0]
                for job in list(wait):
                    if job[1] is s and job[2] == qid:
                        got[job[0]] = verdict(r)
                        ms[job[0]] = int((time.time() - sent[job[0]]) * 1000)
                        wait.remove(job)
        for k, s, _ in wait:
            got[k] = "to"
        if mode != "one":
            for _, s, _ in jobs:
                if s is not None:
                    s.close()
        log.write(f"{t:.3f} {mode} " + " ".join(f"{k}={got.get(k, 'to')}/{ms.get(k, -1)}" for k in ("srv", "can", "dev"))
                  + "\n")
        time.sleep(max(0.0, t + period - time.time()))


if __name__ == "__main__":
    main()
