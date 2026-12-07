"""Стенд части 2г: устройства клиентов, которые спрашивают DNS на сервере, как настоящие — с повтором запроса.

python3 cli.py <spec.json> <out.json>
spec: {"server", "port", "devices": [адрес источника, …], "retry": [через сколько секунд после первой отправки повторить,
…], "giveup": секунд, "names": [[секунда от старта, номер устройства, "имя."], …]} или "gen": {"rate": новых имён в секунду,
"duration": секунд, "prefix": "b", "start": секунда} — имена по кругу устройств.
Модели (CLAUDE.md, уроки проверок): Windows и iOS повторяют через 1–2 с, Linux и Android — через 5 с; бросают ждать ~10 с.
Выход — список [секунда отправки, устройство, имя, секунд до первого ответа или null, rcode или "TO", адрес из ответа,
отправок]."""
import asyncio
import json
import random
import socket
import struct
import sys
import time


def query(qid, name):
    return struct.pack("!6H", qid, 0x0100, 1, 0, 0, 0) + b"".join(
        bytes([len(x)]) + x.encode() for x in name.strip(".").split(".")) + b"\0\0\1\0\1"


def parse(data):
    """→ (rcode, первый адрес A или "")."""
    rc = data[3] & 0xF
    an = struct.unpack("!H", data[6:8])[0]
    i = 12
    while data[i]:
        i += 1 + data[i]
    i += 5
    for _ in range(an):
        if data[i] & 0xC0 == 0xC0:
            i += 2
        else:
            while data[i]:
                i += 1 + data[i]
            i += 1
        typ, _, _, ln = struct.unpack("!HHIH", data[i:i + 10])
        i += 10
        if typ == 1 and ln == 4:
            return rc, socket.inet_ntoa(data[i:i + 4])
        i += ln
    return rc, ""


class Dev(asyncio.DatagramProtocol):
    def __init__(self):
        self.pending = {}
        self.tr = None

    def connection_made(self, tr):
        self.tr = tr

    def datagram_received(self, data, addr):
        if len(data) < 12:
            return
        fut = self.pending.pop(data[:2], None)
        if fut is not None and not fut.done():
            fut.set_result((time.monotonic(), data))

    def error_received(self, exc):
        pass


async def ask(dev, name, server, retry, giveup, t0, out, di):
    loop = asyncio.get_running_loop()
    while True:
        qid = random.getrandbits(16)
        key = struct.pack("!H", qid)
        if key not in dev.pending:
            break
    fut = loop.create_future()
    dev.pending[key] = fut
    msg = query(qid, name)
    sent = time.monotonic()
    dev.tr.sendto(msg, server)
    sends = 1
    for r in list(retry) + [giveup]:
        wait = sent + r - time.monotonic()
        if wait > 0:
            try:
                await asyncio.wait_for(asyncio.shield(fut), wait)
            except asyncio.TimeoutError:
                pass
        if fut.done():
            break
        if r == giveup:
            break
        dev.pending[key] = fut
        dev.tr.sendto(msg, server)
        sends += 1
    dev.pending.pop(key, None)
    if fut.done():
        at, data = fut.result()
        rc, ip = parse(data)
        out.append([round(sent - t0, 3), di, name, round(at - sent, 3), rc, ip, sends])
    else:
        fut.cancel()
        out.append([round(sent - t0, 3), di, name, None, "TO", "", sends])


async def main(spec, path):
    loop = asyncio.get_running_loop()
    server = (spec["server"], int(spec["port"]))
    devs = []
    for src in spec["devices"]:
        _, d = await loop.create_datagram_endpoint(Dev, local_addr=(src, 0))
        devs.append(d)
    names = spec.get("names") or []
    g = spec.get("gen")
    if g:
        n = int(g["rate"] * g["duration"])
        zone = g.get("zone", "example.")
        names = [[g.get("start", 0) + i / g["rate"], i % len(devs), f"{g['prefix']}{i}-{random.getrandbits(32):x}.{zone}"]
                 for i in range(n)]
        names += spec.get("extra") or []          # часть 2д: свои имена поверх потока (медленное имя перед блокировкой)
    names.sort()
    out, tasks = [], []
    t0 = time.monotonic()
    for at, di, name in names:
        wait = t0 + at - time.monotonic()
        if wait > 0:
            await asyncio.sleep(wait)
        tasks.append(asyncio.ensure_future(ask(devs[di], name, server, spec.get("retry") or [],
                                               float(spec.get("giveup") or 10), t0, out, di)))
    await asyncio.gather(*tasks)
    with open(path, "w") as f:
        json.dump(out, f)


with open(sys.argv[1]) as _f:
    asyncio.run(main(json.load(_f), sys.argv[2]))
