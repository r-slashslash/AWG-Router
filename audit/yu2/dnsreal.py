"""Д11: настоящие серверы DNS через настоящий dnsproxy.py — именем и цифрами, DoH и DoT, по одному; потом вчетвером, когда первые молчат, и 300 новых имён в
секунду. Клиенты повторяют вопрос, как Windows, iOS, Linux, Android.   python3 dnsreal.py <папка кода> [all|quick]     Адреса сервера не печатает."""
import asyncio
import collections
import json
import os
import random
import signal
import struct
import subprocess
import sys
import tempfile
import time

SRC = os.path.abspath(sys.argv[1])
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ["PYTHONUNBUFFERED"] = "1"            # как в образе панели: проба выходит через os._exit
sys.path.insert(0, SRC)
from app import dnsaddr  # noqa: E402

D = tempfile.mkdtemp()
PORT, T = 5300, {"mark": 0, "tcp": False}
ONE = """https://cloudflare-dns.com/dns-query tls://one.one.one.one https://1.1.1.1/dns-query tls://1.1.1.1 1.1.1.1 1.0.0.1
https://dns.google/dns-query tls://dns.google 8.8.8.8 https://dns.quad9.net/dns-query tls://dns.quad9.net 9.9.9.9
https://dns.adguard-dns.com/dns-query tls://dns.adguard-dns.com 94.140.14.14 https://dns.nextdns.io/dns-query tls://dns.nextdns.io
https://common.dot.dns.yandex.net/dns-query tls://common.dot.dns.yandex.net 77.88.8.8 https://doh.pub/dns-query tls://dot.pub
https://dns.alidns.com/dns-query tls://dns.alidns.com 223.5.5.5 https://dns.mullvad.net/dns-query tls://dns.mullvad.net
https://freedns.controld.com/p0 tls://p0.freedns.controld.com https://doh.opendns.com/dns-query 208.67.222.222
https://doh.cleanbrowsing.org/doh/security-filter/ tls://security-filter-dns.cleanbrowsing.org https://ordns.he.net/dns-query tls://ordns.he.net
https://doh.dns.sb/dns-query tls://dot.sb https://dns3.digitalcourage.de/dns-query tls://dns3.digitalcourage.de https://wikimedia-dns.org/dns-query
https://dns.switch.ch/dns-query https://doh.libredns.gr/dns-query https://dns.njal.la/dns-query https://unfiltered.adguard-dns.com/dns-query""".split()
NAMES = """google.com youtube.com wikipedia.org github.com microsoft.com apple.com amazon.com cloudflare.com mozilla.org debian.org python.org kernel.org
ubuntu.com archlinux.org gnu.org bbc.co.uk nytimes.com reddit.com stackoverflow.com telegram.org whatsapp.com signal.org zoom.us netflix.com spotify.com
twitch.tv yandex.ru vk.com ozon.ru mail.ru habr.com baidu.com qq.com taobao.com bilibili.com openstreetmap.org nginx.org docker.com npmjs.com pypi.org""".split()
OS_ = {"windows": ((0, 1, 2, 4, 8), 12.0), "ios": ((0, 1, 4, 9), 15.0), "linux": ((0, 5, 10, 15), 20.0), "android": ((0, 5, 10, 15), 20.0)}
pr = None


def start(**kw):
    global pr
    stop()
    cfg = {"listen": "127.0.0.1", "port": PORT, "clients": "127.0.0.0/8", "stats": f"{D}/stats.json", "watch": f"{D}/watch", "encrypt": "doh", "default": T, "routes": {}, **kw}
    json.dump(cfg, open(f"{D}/dns.json", "w"))
    pr = subprocess.Popen([sys.executable, f"{SRC}/app/dnsproxy.py", f"{D}/dns.json"], stdout=open(f"{D}/log", "a"), stderr=subprocess.STDOUT)
    import socket
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", PORT), 0.3).close()
            return
        except OSError:
            time.sleep(0.05)


def stop():
    global pr
    if pr:
        pr.send_signal(signal.SIGTERM)
        pr.wait(8)
        pr = None


class C(asyncio.DatagramProtocol):
    def __init__(self):
        self.w = {}

    def connection_made(self, t):
        self.t = t

    def datagram_received(self, d, a):
        f = self.w.pop(d[:2], None)
        if f and not f.done():
            f.set_result(d)

    async def ask(self, name, how):
        plan, end = OS_[how]
        q = os.urandom(2) + struct.pack("!5H", 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0\0\1\0\1"
        f = self.w[q[:2]] = asyncio.get_running_loop().create_future()
        t0 = time.monotonic()
        for i, at in enumerate((*plan, end)):
            left = t0 + at - time.monotonic()
            if left > 0:
                try:
                    d = await asyncio.wait_for(asyncio.shield(f), left)
                    return {0: "ok", 3: "nx"}.get(d[3] & 15, f"rc{d[3] & 15}"), time.monotonic() - t0
                except asyncio.TimeoutError:
                    pass
            if i < len(plan):
                self.t.sendto(q)
        return "-", end


async def client(i=0):
    return (await asyncio.get_running_loop().create_datagram_endpoint(C, local_addr=(f"127.0.9.{i + 1}", 0), remote_addr=("127.0.0.1", PORT)))[1]


def med(v, p=.5):
    v = sorted(v)
    return round(1000 * v[min(len(v) - 1, int(len(v) * p))]) if v else None


async def told():
    """Что говорит о себе программа: последняя ошибка и время сервера, как на вкладке."""
    open(f"{D}/watch", "a").close()
    os.utime(f"{D}/watch")
    await asyncio.sleep(2.3)
    os.unlink(f"{D}/watch")
    try:
        s = json.load(open(f"{D}/stats.json"))
    except (OSError, ValueError):
        return "?", None, {}
    return s.get("last_error"), (s.get("times") or [[0, 0, None]])[0][2], {k: s.get(k) for k in ("srv_checks", "srv_failed", "busy", "client_full", "inflight_full", "hedges", "hedge_won", "join_full", "errors") if s.get(k)}


def control(full):
    """Тот же сервер без нашего кода: curl (HTTP/2) или openssl (DoT)."""
    ip, rest = full.split("#")[-1] if "#" in full else "", full.split("#")[0]
    host = rest.split("://")[-1].split("/")[0]
    if rest.startswith("https"):
        r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-m", "8", "--http2", "-w", "%{http_code} http/%{http_version} %{time_total}s %{errormsg}", *(["--resolve", f"{host}:443:{ip}"] if ip else []),
                            "-H", "accept: application/dns-message", rest + "?dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB"], capture_output=True, text=True)
        return "curl GET: " + r.stdout.strip()[:120]
    r = subprocess.run(["timeout", "8", "openssl", "s_client", "-connect", f"{ip or host}:853", "-servername", host, "-verify_return_error", "-brief"], input="", capture_output=True, text=True)
    return "openssl: " + " ".join((r.stdout + r.stderr).split())[:120]


async def main():
    ips = {n: v[0] if isinstance(v, list) else v for n, v in dnsaddr.lookup(dnsaddr.names(ONE), timeout=10).items()}
    import socket
    many = {}
    for n in dnsaddr.names(ONE):
        try:
            many[n] = len({a[4][0] for a in socket.getaddrinfo(n, None, socket.AF_INET, socket.SOCK_STREAM)})
        except OSError:
            pass
    print("RESULT note адресов у имени:", many, flush=True)
    print("RESULT note имена серверов, которых резолвер не нашёл:", [n for n in dnsaddr.names(ONE) if n not in ips] or "нет", flush=True)
    good = []
    for e in ONE:
        full = dnsaddr.for_proxy(e, ips)
        for enc in (("doh", "dot", "plain") if "://" not in e else ("-",)):
            start(upstreams=[full], encrypt=enc if enc != "-" else "plain")
            c, took, got = await client(), [], collections.Counter()
            r = random.Random(e)
            for n in r.sample(NAMES, 12):
                a, t = await c.ask(n, "windows")
                got[a] += 1
                took.append(t)
            page = await asyncio.gather(*(c.ask(n, "ios") for n in r.sample(NAMES, 25)))
            got.update(x[0] for x in page)
            why, shown, _ = await told()
            stop()
            p = subprocess.run([sys.executable, f"{SRC}/app/dnsproxy.py", "--probe"], input=json.dumps({"servers": [full], "mode": enc}), capture_output=True, text=True).stdout.strip()
            ok = got["ok"] == 37
            good += [full] * (ok and enc == "-")
            if len(sys.argv) > 2 and sys.argv[2] == "quick" and ok:
                continue
            print(f"RESULT {'ok  ' if ok else 'FAIL'} {e} {enc if enc != '-' else ''} | {dict(got)} | мс: по одному {med(took)}, страница p90 {med([x[1] for x in page], .9)} | проба при сохранении "
                  f"{ {k: v for k, v in (list(json.loads(p).values()) or [{}])[0].items()} if p.startswith('{') else p[:80]} | на «Сервере» {shown} мс" + ("" if ok else f" | ошибка: {why} | {control(full)}"), flush=True)
    # четыре настоящих, первые k — «чёрная дыра» (192.0.2.x молчит на SYN), имена — как у людей
    hole = [f"https://hole{i}.example/dns-query#192.0.2.{i}" for i in range(1, 4)]
    for k in (0, 1, 2, 3):
        start(upstreams=hole[:k] + good[:4 - k])
        cl = [await client(10 + i) for i in range(8)]
        t0, tasks, i = time.monotonic(), [], 0
        while time.monotonic() - t0 < 25:
            how = list(OS_)[i % 4]
            tasks.append((time.monotonic() - t0, how, asyncio.ensure_future(cl[i % 8].ask(f"w{i}x{k}-{os.getpid()}.wikipedia.org" if i % 3 else NAMES[i % len(NAMES)], how))))
            i += 1
            await asyncio.sleep(0.1)
        xs = [(a, h, *(await f)) for a, h, f in tasks]
        for lo, hi in ((0, 8), (8, 25)):
            print(f"RESULT note первые {k} из 4 молчат, {lo}–{hi} с: " + "; ".join(
                f"{h} {sum(x[2] in ('ok', 'nx') for x in xs if x[1] == h and lo <= x[0] < hi)}/{sum(x[1] == h and lo <= x[0] < hi for x in xs)} p50 {med([x[3] for x in xs if x[1] == h and lo <= x[0] < hi])} p95 {med([x[3] for x in xs if x[1] == h and lo <= x[0] < hi], .95)}" for h in OS_), flush=True)
        stop()
    # 300 новых имён в секунду, первый замолчал
    for k in (0, 1):
        start(upstreams=hole[:k] + good[:2])
        cl = [await client(30 + i) for i in range(30)]
        t0, tasks, i = time.monotonic(), [], 0
        while time.monotonic() - t0 < 12:
            for _ in range(6):
                tasks.append((time.monotonic() - t0, asyncio.ensure_future(cl[i % 30].ask(f"r{i}z{k}-{os.getpid()}.wikipedia.org", list(OS_)[i % 4]))))
                i += 1
            await asyncio.sleep(max(0, t0 + i / 300 - time.monotonic()))
        xs = [(a, *(await f)) for a, f in tasks]
        for lo, hi in ((0, 6), (6, 12)):
            x = [y for y in xs if lo <= y[0] < hi]
            if lo == 0:
                counts = (await told())[2]
            print(f"RESULT note 300 новых имён в секунду, молчащих впереди {k}, {lo}–{hi} с: {collections.Counter(y[1] for y in x)}, p50 {med([y[2] for y in x])} p95 {med([y[2] for y in x], .95)} мс; счётчики {counts}", flush=True)
        stop()
try:
    asyncio.run(main())
finally:
    stop()
