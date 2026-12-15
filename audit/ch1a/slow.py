"""Часть 1а: сколько настоящие серверы DNS думают над «медленными» именами (DoT, код программы, по одному запросу на соединение).
Имена — обратные имена (PTR) случайных адресов интернета: их спрашивают торрент-клиенты, сетевые экраны, журналы; у части молчат
серверы имён. По 400 на сервер, 24 сразу, срок 12 с (в программе: 5 с на запрос, ещё 5 с на новом соединении, потом второй сервер)."""
import asyncio
import collections
import os
import random
import struct
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "app"))
import dnsproxy as D  # noqa: E402


def q(name, qt):
    return struct.pack("!6H", random.randrange(65536), 0x0100, 1, 0, 0, 0) + b"".join(
        bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0" + struct.pack("!HH", qt, 1)


def ptr():
    while True:
        a = [random.randrange(1, 224), random.randrange(256), random.randrange(256), random.randrange(1, 255)]
        if a[0] not in (10, 127, 100, 169, 172, 192, 198, 203):
            return ".".join(map(str, a[::-1])) + ".in-addr.arpa"


async def main():
    D.ENC_TIMEOUT = 12.0
    for srv in ("1.1.1.1", "8.8.8.8", "9.9.9.9", "77.88.8.8"):
        p = D.Proxy.__new__(D.Proxy)
        p.cfg, p.pools, p.up_port = {}, {}, 53
        p.ctx, p.ctx_doh = D.tls_contexts()
        sem, out = asyncio.Semaphore(24), []

        async def one(p=p, srv=srv, sem=sem, out=out):
            async with sem:
                t = time.monotonic()
                try:
                    r = await asyncio.wait_for(p._enc(q(ptr(), 12), srv, 0, "dot"), 12)
                    out.append((time.monotonic() - t, r[3] & 15))
                except Exception as e:  # noqa: BLE001
                    out.append((time.monotonic() - t, type(e).__name__))
        await asyncio.gather(*(one() for _ in range(400)))
        ds = sorted(x[0] for x in out)
        n = len(ds)
        busy = sum(min(x, 10) for x in ds) / n
        print(f"RESULT SLOW {srv}: {dict(collections.Counter(x[1] for x in out))}; median {ds[n // 2]:.2f} s, 90% {ds[int(.9 * n)]:.2f}, max {ds[-1]:.2f}; "
              f"over 1 s {sum(x > 1 for x in ds)}, over 3 s {sum(x > 3 for x in ds)}, over 5 s {sum(x > 5 for x in ds)} of {n}; "
              f"mean time a connection is held {busy:.2f} s -> 16 connections carry {16 / busy:.0f} such names a second", flush=True)

asyncio.run(main())
os._exit(0)
