"""Клиент: <в секунду> новых соединений <с>, Host — имя из списка; время до первого байта; рядом 5 долгих соединений.
    hcli.py <адрес> <порт> <в секунду> <секунд>"""
import asyncio
import collections
import sys
import time

IP, PORT, RATE, SECS = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), float(sys.argv[4])
res, lng = [], []


T0 = time.monotonic()


async def one(path, box):
    t = time.monotonic()
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(IP, PORT), 10)
        w.write(f"GET {path} HTTP/1.1\r\nHost: awgr6.test\r\n\r\n".encode())
        await asyncio.wait_for(r.readexactly(12), 10)
        first = time.monotonic() - t
        n = len(await asyncio.wait_for(r.read(-1), 40))
        w.close()
        box.append((first, n, "ok", t - T0))
    except Exception as e:  # noqa: BLE001
        box.append((time.monotonic() - t, 0, type(e).__name__ + (f' {e.errno}' if getattr(e, 'errno', None) else ''), t - T0))


async def main():
    ts = [asyncio.ensure_future(one("/long", lng)) for _ in range(5)]
    t0, n = time.monotonic(), 0
    while (a := time.monotonic() - t0) < SECS:
        while n < a * RATE:
            ts.append(asyncio.ensure_future(one("/", res)))
            n += 1
        await asyncio.sleep(0.004)
    await asyncio.gather(*ts)
    ok = sorted(x[0] for x in res if x[2] == "ok") or [0]
    bad = sorted(x[3] for x in res if x[2] != "ok")
    print(f"port {PORT} {RATE:g} connections/s for {SECS:g} s: {dict(collections.Counter(x[2] for x in res))}; first byte median {ok[len(ok) // 2] * 1000:.0f} ms, "
          f"90% {ok[int(.9 * len(ok))] * 1000:.0f}, max {ok[-1] * 1000:.0f}; failed {len(bad)} of {len(res)}{f', begun from +{bad[0]:.0f} to +{bad[-1]:.0f} s' if bad else ''}; long ones {dict(collections.Counter((x[2], x[1] >= 400000) for x in lng))}")
asyncio.run(main())
