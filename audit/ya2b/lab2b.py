"""Прибор части 2б: настоящий dnsproxy.Proxy (этот код или 1.26.0) со своими серверами DNS: обычный, DoT; серверы умеют молчать, замирать, терять, врать.
python3 -I lab2b.py <код> <сценарий>…"""
import asyncio, collections, inspect, json, os, random, resource, signal, socket, ssl, struct, subprocess, sys, tempfile, time
CODE = sys.argv[1]; sys.path.insert(0, CODE + "/app")
import dnsproxy as D, functools
print = functools.partial(print, flush=True)
TMP = tempfile.mkdtemp(); A, B = "127.0.0.2", "127.0.0.3"; UP = 15354
subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "30", "-subj", "/CN=t", "-addext", f"subjectAltName=IP:{A},IP:{B},DNS:dns.test",
                "-keyout", TMP + "/k.pem", "-out", TMP + "/c.pem"], check=True, capture_output=True)
def q(name, typ=1, opt=None, rid=7, flags=0x0100):
    n = b"".join(bytes([len(x)]) + x for x in (name if isinstance(name, list) else name.encode().split(b".")) if x) + b"\0"
    return struct.pack("!6H", rid, flags, 1, 0, 0, opt is not None) + n + struct.pack("!HH", typ, 1) + (b"" if opt is None else b"\0" + struct.pack("!HHIH", 41, 1232, 0, len(opt)) + opt)
def rr(typ, ttl, data, owner=b"\xc0\x0c"): return owner + struct.pack("!HHIH", typ, 1, ttl, len(data)) + data
def rep(m, an=b"", n=0, ns=b"", nn=0, rc=0):
    qe = D.skip_name(m, 12) + 4
    return m[:2] + struct.pack("!5H", 0x8180 | rc, 1, n, nn, 0) + m[12:qe] + an + ns
def a_(m, ip="1.2.3.4", ttl=300): return rep(m, rr(1, ttl, socket.inet_aton(ip)), 1)
class Up(asyncio.DatagramProtocol):
    """Сервер DNS: do(имя, вопрос) -> ответ | None (молчит) | число секунд (ответит позже)."""
    def __init__(self, ip): self.ip, self.do, self.seen, self.gen, self.conns = ip, lambda n, m: a_(m), [], 0, 0
    def connection_made(self, t): self.t = t
    def datagram_received(self, m, a): asyncio.ensure_future(self.one(m, lambda r: self.t.sendto(r, a)))
    async def one(self, m, send):
        n = D.read_name(m, 12); self.seen.append((time.monotonic(), n)); r = self.do(n, m)
        if isinstance(r, (int, float)): await asyncio.sleep(r); r = a_(m)
        if r is not None: send(r)
    async def dot(self, r, w):
        self.conns += 1; g = self.gen
        try:
            while True:
                m = await r.readexactly(struct.unpack("!H", await r.readexactly(2))[0])
                if g < self.gen: self.seen.append((time.monotonic(), "МЁРТВОЕ")); continue
                await self.one(m, lambda x: w.write(struct.pack("!H", len(x)) + x))
        except Exception: pass
    async def start(self):
        loop = asyncio.get_running_loop(); await loop.create_datagram_endpoint(lambda: self, local_addr=(self.ip, UP))
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(TMP + "/c.pem", TMP + "/k.pem"); await asyncio.start_server(self.dot, self.ip, UP, ssl=c, backlog=512); return self
def cfg(ups=(A,), enc="plain", **kw):
    c = {"listen": "127.0.0.1", "port": 15353, "clients": "10.8.1.0/24", "upstreams": list(ups), "encrypt": enc, "ca_file": TMP + "/c.pem", "default": {"mark": 0, "tcp": False}, "routes": {}, "dom": {}, "upstream_port": UP, "stats": TMP + "/st", **kw}
    json.dump(c, open(TMP + "/dns.json", "w")); return TMP + "/dns.json"
async def ask(p, name, ip="10.8.1.2", typ=1, **kw):
    m = q(name, typ, **kw); t = time.monotonic(); r = await p.resolve(m, D.parse_query(m), ip); return r, r[3] & 15, round(time.monotonic() - t, 2)
def said(p):
    (getattr(p, "_write_stats", None) or p.stats_loop)(); s = json.load(open(TMP + "/st")); e, o, now = s["last_error_at"], s["last_ok"], time.time()
    return {"«Серверы DNS не отвечают»": e > o and now - e < 300, "«…не отвечают напрямую»": s["direct_fail_at"] > s["direct_ok_at"] and now - s["direct_fail_at"] < 900}
S = {}
def sc(f): S[f.__name__] = f; return f
@sc
async def cname(a, b):
    "Г5: имя ведёт на другое, у того адреса нет (SOA — 60 с)"
    soa = b"\3net\0" + struct.pack("!HHIH", 6, 1, 60, 22) + b"\0\0" + struct.pack("!5I", 1, 2, 3, 4, 60)
    for kind, an, n in (("CNAME без адреса", rr(5, 3600, b"\3cdn\3net\0"), 1), ("просто нет записей", b"", 0)):
        a.do = lambda _, m: rep(m, an, n, soa, 1); p = D.Proxy(cfg()); await ask(p, "x.site"); v = [x for x in p.cache.values()]
        print(f"  {kind}: ответ «адреса нет» хранится {round(v[0][0] - time.monotonic()) if v else 0} с")
@sc
async def nameaddr(a, b):
    "Г4: адрес имени своего DNS правила ищут общие серверы; путь молчал один вопрос"
    open(TMP + "/l", "w").write("ru\n"); b.do = lambda n, m: a_(m, "5.5.5.5")
    a.do = lambda n, m: a_(m, B) if n == "dns.test." else a_(m)
    dom = {"lists": {"l": TMP + "/l"}, "policies": {"p_global": [[["l"], {"mark": 0x2001, "tcp": False}, ["tls://dns.test"], True]]}, "clients": {}}
    p = D.Proxy(cfg(dom=dom)); print("  контроль:", (await ask(p, "a.ru"))[1:])
    p = D.Proxy(cfg(dom=dom)); old, a.do = a.do, lambda n, m: None; x = (await ask(p, "a.ru"))[1:]; a.do = old; t0, out = time.monotonic(), []
    while time.monotonic() - t0 < 66:
        r = (await ask(p, f"b{len(out)}.ru"))[1]; out.append((round(time.monotonic() - t0), r))
        if r == 0: break
        await asyncio.sleep(3)
    print(f"  первое имя {x}; путь ожил сразу; сайты правила открылись через {out[-1][0]} с (отказов {len(out) - 1})")
@sc
async def clock(a, b):
    "Г7: часы ушли на 3 часа вперёд, за это время сервер один раз промолчал, часы вернулись"
    p = D.Proxy(cfg()); real = time.time; time.time = lambda: real() + 10800; a.do = lambda n, m: None; await ask(p, "x.com"); await asyncio.sleep(5.3); a.do = lambda n, m: a_(m); time.time = real
    for i in range(3): await ask(p, f"y{i}.com")
    print("  сервер отвечает, панель говорит:", said(p))
@sc
async def onedead(a, b):
    "Г8: живой сервер, одно имя без ответа, больше никто ничего не спрашивает"
    for ups in ((A,), (A, B)):
        for enc in ("plain", "dot"):
            for mark in (0, 0x2001):
                a.do = lambda n, m: None if "dead" in n else a_(m); p = D.Proxy(cfg(ups, enc, default={"mark": mark, "tcp": False})); b.do = a.do
                await ask(p, "ok.com"); r = (await ask(p, "dead.com"))[1:]; await asyncio.sleep(.5); print(f"  серверов {len(ups)}, {enc}, {'через выход' if mark else 'напрямую'}: имя без ответа {r}; панель говорит:", said(p))
@sc
async def refuse(a, b):
    "сервер отказывает (REFUSED) всем именам и «. NS»: что получает устройство и что говорит панель; REFUSE_FRESH 300 с сжат до 4 с"
    if hasattr(D, "REFUSE_FRESH"): D.REFUSE_FRESH = 4.0
    no = lambda n, m: rep(m, rc=5)
    for ups in ((A,), (A, B)):
        for was in (False, True):
            a.do = (lambda n, m: a_(m)) if was else no; b.do = lambda n, m: a_(m); p = D.Proxy(cfg(ups)); got = []
            if was: await ask(p, "was.com"); a.do = no
            t0 = time.monotonic(); tm = getattr(p, "_time_servers", None) or getattr(p, "times_once", None)
            while time.monotonic() - t0 < 8: got.append((await ask(p, f"n{len(got)}.com"))[1]); await asyncio.sleep(.25)
            (getattr(p, "_write_stats", None) or p.stats_loop)(); s = json.load(open(TMP + "/st"))
            print(f"  серверов {len(ups)}, {'сначала отвечал' if was else 'отказывал сразу'}: коды {''.join(map(str, got))}; строки {s.get('times')}; за 10 минут [имён, без ответа] {s.get('recent')}; {said(p)}")
@sc
async def cookie(a, b):
    "Г6 (Е8, решено 2026-11-28 «не делать»): чужая метка COOKIE из кэша"
    a.do = lambda n, m: (lambda qe: m[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 1) + m[12:qe] + rr(1, 300, b"\1\2\3\4") + m[qe:])(D.skip_name(m, 12) + 4)
    p = D.Proxy(cfg()); ck = lambda c: struct.pack("!HH", 10, 8) + c
    await ask(p, "a.com", opt=ck(b"AAAAAAAA")); r = (await ask(p, "a.com", "10.8.1.3", opt=ck(b"BBBBBBBB")))[0]; print("  второй клиент получил свою метку:", b"BBBBBBBB" in r)
@sc
async def nonascii(a, b):
    "Г16: имена не из ASCII"
    a.do = lambda n, m: a_(m, f"9.9.9.{len([x for x in a.seen])}"); p = D.Proxy(cfg()); ip = lambda r: socket.inet_ntoa(r[0][-4:])
    print("  два разных имени:", ip(await ask(p, [b"\xd0\xb0", b"lan"])), ip(await ask(p, [b"\xd1\x8f", b"lan"])), "(одинаковый адрес — ответ чужого имени)")
@sc
async def badlist(a, b):
    "Г1: байт не из UTF-8 в файле одного списка"
    lst = TMP + "/l"; open(lst, "wb").write(b"youtube.com\n\xff\n"); dom = {"lists": {"l": lst}, "policies": {"p_global": [[["l"], {"mark": 0x2001, "tcp": False}]]}, "clients": {}}
    c = cfg(dom=dom, listen="127.0.0.8")
    try: x = subprocess.run([sys.executable, "-I", CODE + "/app/dnsproxy.py", c], capture_output=True, text=True, timeout=5)
    except subprocess.TimeoutExpired: return print("  программа работает")
    print("  программа при запуске: код", x.returncode, x.stderr.strip().split("\n")[-1][:140])
@sc
async def tcpline(a, b):
    "Г15: два вопроса подряд в одном соединении клиента, первое имя медленное (3 с)"
    a.do = lambda n, m: 1.5 if "slow" in n else a_(m); p = D.Proxy(cfg()); p.net = None; p.nets = ()
    s = await asyncio.start_server(p.handle_tcp, "127.0.0.1", 15399); r, w = await asyncio.open_connection("127.0.0.1", 15399); t = time.monotonic()
    for i, n in enumerate(("slow.com", "fast.com")): m = q(n, rid=i + 1); w.write(struct.pack("!H", len(m)) + m)
    for _ in range(2):
        x = await r.readexactly(struct.unpack("!H", await r.readexactly(2))[0]); print(f"  ответ на вопрос {x[1]} через {time.monotonic() - t:.2f} с")
    s.close()
@sc
async def biglist(a, b):
    "Г14: список сменился — сколько стоит программа"
    import string
    for n in (100_000, 300_000, 1_000_000):
        rnd = random.Random(1); f = TMP + "/big"; dom = {"lists": {"l": f}, "policies": {"p_global": [[["l"], {"mark": 0, "tcp": False}]]}, "clients": {}}
        names = ["".join(rnd.choices(string.ascii_lowercase, k=12)) + ".com" for _ in range(n)]; open(f, "w").write("\n".join(names))
        r0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss; p = D.Proxy(cfg(dom=dom)); open(f + "2", "w").write("\n".join(names[1:])); os.replace(f + "2", f)
        t = time.monotonic(); p.load(); print(f"  {n} имён: перечитывание (ответов в это время нет) {time.monotonic() - t:.2f} с, память процесса +{(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - r0) // 1024} МБ на пике"); del p
@sc
async def frozen(a, b):
    "Г2: простаивающие соединения замёрзли (их режет провайдер), новые работают; устройство спрашивает один раз / повторяет через 1, 2, 5 с"
    for ups in ((A,), (A, B)):
        for rp in ((), (1, 2, 4), (5,)):
            p = D.Proxy(cfg(ups, "dot")); a.do = b.do = lambda n, m: a_(m)
            await asyncio.gather(*(ask(p, f"w{i}.com", f"10.8.1.{i}") for i in range(2, 14))); await asyncio.sleep(4); a.gen += 1
            async def dev(i):
                t = time.monotonic(); n = f"y{random.random()}.com"; ts = [asyncio.ensure_future(ask(p, n, f"10.8.1.{i}"))]
                for d in rp:
                    done, _ = await asyncio.wait(ts, timeout=max(0, t + d - time.monotonic()), return_when=asyncio.FIRST_COMPLETED)
                    if done: break
                    ts.append(asyncio.ensure_future(ask(p, n, f"10.8.1.{i}")))
                await asyncio.wait(ts, return_when=asyncio.FIRST_COMPLETED); return round(time.monotonic() - t, 1)
            print(f"  серверов {len(ups)}, повтор {rp or 'нет'}: 12 имён ждали", sorted(await asyncio.gather(*(dev(i) for i in range(2, 14)))))
@sc
async def busyport(a, b):
    "Г9: порт занят; через сколько программа об этом говорит, если процессор занят (панель смотрит через 0,5 с)"
    s1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s1.bind(("127.0.0.1", 15353)); c = cfg()
    for hogs in (0, 1, 3, 6):
        b_ = [subprocess.Popen(["taskset", "-c", "0", sys.executable, "-c", "while 1: pass"]) for _ in range(hogs)]; v = []
        for _ in range(5):
            t = time.monotonic(); p = subprocess.Popen(["taskset", "-c", "0", sys.executable, CODE + "/app/dnsproxy.py", c], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); p.wait(); v.append(round(time.monotonic() - t, 2))
        [x.kill() for x in b_]; [x.wait() for x in b_]; print(f"  занятых процессов рядом {hogs}: умирает через {sorted(v)} с")
    s1.close()
@sc
async def early(a, b):
    "Г19: SIGHUP через N мс после запуска, процессор занят"
    c = cfg(listen="127.0.0.9")
    for hogs in (0, 1, 3):
        b_ = [subprocess.Popen(["taskset", "-c", "0", sys.executable, "-c", "while 1: pass"]) for _ in range(hogs)]; out = {}
        for ms in (5, 20, 50, 100, 200, 400, 600, 800, 1200):
            ok = 0
            for _ in range(5):
                p = subprocess.Popen(["taskset", "-c", "0", sys.executable, CODE + "/app/dnsproxy.py", c], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(ms / 1000); p.send_signal(signal.SIGHUP); time.sleep(.6 + hogs * .4); ok += p.poll() is None; p.kill(); p.wait()
            out[ms] = ok
            if ok == 5 and ms > 50: break
        [x.kill() for x in b_]; [x.wait() for x in b_]; print(f"  занятых процессов {hogs}: выжила из 5 через N мс: {out}")
@sc
async def soak(a, b):
    "Ф2.5: настоящая программа, SECS с: 250 новых имён в секунду, половина повторов, серверы теряют 3 % и рвут, настройки меняются раз в секунду (лёгкие и целиком)"
    secs = int(os.environ.get("SECS", "240")); lst = TMP + "/sl"; open(lst, "w").write("one.test\n"); rnd = random.Random(3)
    a.do = lambda n, m: None if rnd.random() < .03 else 0.05 if rnd.random() < .3 else a_(m); b.do = a.do
    dom = {"lists": {"l": lst}, "policies": {"p_global": [[["l"], {"mark": 0, "tcp": False}, ["tls://dns.test#" + B]]]}, "clients": {}}
    base = dict(port=15353, clients="127.0.0.0/8", client_nets=["127.0.0.0/8"], dom=dom, beat=TMP + "/beat")
    kinds = [lambda i: cfg((A, B), "dot", listen=["127.0.0.5"], **base), lambda i: cfg((A, B), "dot", listen=["127.0.0.5", "127.0.0.6"], **base), lambda i: cfg((B, A), "dot", listen=["127.0.0.5"], **base), lambda i: cfg((A,), "plain", listen=["127.0.0.5"], **base)]
    path = kinds[0](0); log = open(TMP + "/log", "w"); p = subprocess.Popen([sys.executable, CODE + "/app/dnsproxy.py", path], stdout=log, stderr=log); await asyncio.sleep(1)
    st = lambda: (int([x for x in open(f"/proc/{p.pid}/status") if "VmRSS" in x][0].split()[1]) // 1024, len(os.listdir(f"/proc/{p.pid}/fd")))
    loop, got, c, t0 = asyncio.get_running_loop(), {}, collections.Counter(), time.monotonic()
    class Cl(asyncio.DatagramProtocol):
        def connection_made(self, t): self.t = t
        def datagram_received(self, d, _): c[got.pop(d[:2], None) is not None and d[3] & 15] += 1
    cl = [(await loop.create_datagram_endpoint(Cl, local_addr=(f"127.0.1.{i + 1}", 0), remote_addr=("127.0.0.5", 15353)))[1] for i in range(20)]
    i, rows, nexts = 0, [], 0
    while time.monotonic() - t0 < secs:
        for _ in range(5):
            i += 1; n = f"s{i if i % 2 else rnd.randrange(max(1, i - 400), i + 1)}.{'one.test' if i % 5 == 0 else 'free.test'}"; m = q(n, rnd.choice([1, 1, 1, 28, 65]), rid=i & 65535); got[m[:2]] = 1; cl[i % 20].t.sendto(m); c["вопросов"] += 1
        now = int(time.monotonic() - t0)
        if now > nexts:
            nexts = now; rnd.choice(kinds)(now); p.send_signal(signal.SIGHUP)
            if now % 40 == 5: rows.append((now, *st()))
        await asyncio.sleep(.02)
    await asyncio.sleep(12); rows.append(("после тишины", *st())); t = time.monotonic(); p.send_signal(signal.SIGTERM); p.wait(10); txt = open(TMP + "/log").read()
    print(f"  {dict(c)}; без ответа {c['вопросов'] - sum(v for k, v in c.items() if k != 'вопросов')}; (с, МБ, дескрипторов): {rows}; остановилась за {time.monotonic() - t:.2f} с, код {p.returncode}; ошибки в журнале: {sorted(set(x[:120] for x in txt.split(chr(10)) if 'rror' in x or 'never' in x or 'Traceback' in x))[:5]}")
async def main():
    a, b = Up(A), Up(B); await a.start(); await b.start()
    for n in sys.argv[2:] or S:
        a.do = b.do = lambda n, m: a_(m)
        print(f"{n} — {S[n].__doc__}", flush=True)
        try: await S[n](a, b)
        except Exception as e: print("  ОШИБКА ПРИБОРА", type(e).__name__, e)
asyncio.run(main()); os._exit(0)
