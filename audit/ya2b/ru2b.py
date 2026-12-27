"""Часть 2б на тестовом VPS в России, без прав root и без установки: python3 -I ru2b.py <код> <names.txt>. Долгая работа одних и тех же соединений к настоящим серверам DNS
(замерзает ли соединение после скольких-то байт), простой, залп. Своих адресов не печатает."""
import asyncio, functools, json, os, random, struct, sys, tempfile, time
CODE = os.path.abspath(sys.argv[1]); sys.path.insert(0, CODE + "/app")
import dnsproxy as D
print = functools.partial(print, flush=True)
N = [x.strip() for x in open(sys.argv[2]) if x.strip()]; TMP = tempfile.mkdtemp(); SECS = float(os.environ.get("SECS", 150))
def q(name): return struct.pack("!6H", random.randrange(65536), 0x100, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in name.split(".") if x) + b"\0" + struct.pack("!HH", 1, 1)
def cfg(k, ups, enc):
    p = f"{TMP}/{k}.json"; json.dump({"listen": "127.0.0.1", "port": 5300, "clients": "0.0.0.0/0", "upstreams": ups, "encrypt": enc, "default": {"mark": 0, "tcp": False}, "routes": {}, "dom": {}, "stats": f"{TMP}/{k}.st", "beat": f"{TMP}/{k}.b"}, open(p, "w")); return p
async def one(p, n, i):
    m = q(n); t = time.monotonic()
    try: r = await asyncio.wait_for(p.resolve(m, D.parse_query(m), f"10.8.1.{2 + i % 30}"), 30); return time.monotonic() - t, r[3] & 15
    except asyncio.TimeoutError: return 30.0, 99
def said(v):
    w = sorted(x[0] for x in v); bad = sum(x[1] not in (0, 3) for x in v)
    return f"{len(v)} имён, медиана {w[len(w) // 2] * 1000:.0f} мс, 95 % {w[int(len(w) * .95)] * 1000:.0f} мс, дольше 1 с {sum(x > 1 for x in w)}, дольше 4 с {sum(x > 4 for x in w)}, худшее {w[-1]:.1f} с, без ответа {bad}"
async def server(k, ups, enc, off):
    p = D.Proxy(cfg(k, ups, enc)); opened = [0]; seen = []
    was = D.Conn.__init__
    names = N[off:] + N[:off]; it = iter(names); t0 = time.monotonic(); jobs = []
    while time.monotonic() - t0 < SECS:
        jobs.append((time.monotonic() - t0, asyncio.create_task(one(p, next(it), len(jobs))))); await asyncio.sleep(.2)
    v = [(at, *(await j)) for at, j in jobs]; slow = [f"{at:.0f}с:{w:.1f}" for at, w, c in v if w > 2]
    print(f"RESULT ru {k}: пять в секунду, {SECS:.0f} с: {said([x[1:] for x in v])}; медленные: {' '.join(slow[:25])}; счётчики { {x: y for x, y in p.stats.items() if y and x not in ('queries',)} }")
    for idle in (20, 45, 70):
        await asyncio.sleep(idle); r = await asyncio.gather(*(one(p, next(it), i) for i in range(12))); print(f"RESULT ru {k}: молчали {idle} с, 12 имён разом: {said(r)}")
    r = await asyncio.gather(*(one(p, next(it), i) for i in range(120))); print(f"RESULT ru {k}: 120 имён разом: {said(r)}")
async def main():
    S = [("cf-doh", ["1.1.1.1"], "doh"), ("cf-dot", ["1.1.1.1"], "dot"), ("cf-plain", ["1.1.1.1"], "plain"), ("google-doh", ["8.8.8.8"], "doh"), ("google-dot", ["8.8.8.8"], "dot"), ("quad9-doh", ["9.9.9.9"], "doh"),
         ("quad9-dot", ["9.9.9.9"], "dot"), ("adguard-doh", ["94.140.14.14"], "doh"), ("yandex-doh", ["77.88.8.8"], "doh"), ("yandex-dot", ["77.88.8.8"], "dot"), ("default-doh", ["1.1.1.1", "8.8.8.8"], "doh")]
    for i in range(0, len(S), 4): await asyncio.gather(*(server(*s, off=(i + j) * 130) for j, s in enumerate(S[i:i + 4])))
asyncio.run(main()); os._exit(0)
