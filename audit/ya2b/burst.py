"""Часть 2б, из России, без установки: python3 -I burst.py <код> raw|page …   Сколько новых соединений к серверу DNS разом доживает до ответа и сколько ждёт первая страница после паузы.
Имена — случайные .com («нет такого имени» отвечают быстро: мёртвых среди них нет). Своих адресов не печатает."""
import asyncio, collections, functools, json, os, random, socket, string, struct, sys, tempfile, time
CODE = os.path.abspath(sys.argv[1]); sys.path.insert(0, CODE + "/app")
import dnsproxy as D
print = functools.partial(print, flush=True); TMP = tempfile.mkdtemp(); ROUNDS, GAP = int(os.environ.get("ROUNDS", 12)), float(os.environ.get("GAP", 12)); CTX, CTXH = D.tls_contexts()
def q(name): return struct.pack("!6H", random.randrange(65536), 0x100, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in name.split(".") if x) + b"\0" + struct.pack("!HH", 1, 1)
def name(): return "ya2b" + "".join(random.choices(string.ascii_lowercase, k=12)) + ".com"
async def one(ip, port, doh, sni=None):
    """Новое соединение и один вопрос: где встало."""
    t = time.monotonic(); s = socket.socket(); s.setblocking(False); st = "TCP"; host = sni or D.KNOWN_NAMES.get(ip, ip); w = None
    async def go():
        nonlocal st, w
        await asyncio.get_running_loop().sock_connect(s, (ip, port)); st = "TLS"
        r, w = await asyncio.open_connection(sock=s, ssl=CTXH if doh else CTX, server_hostname=host); st = "ответ"; c = D.Conn(r, w)
        if doh and w.get_extra_info("ssl_object").selected_alpn_protocol() == "h2": c.h2 = D.dohttp.H2(); w.write(D.dohttp.H2_PREFACE)
        m = q(name()); a = await (D.doh_query(c, m, host) if doh else D.dot_query(c, m)); return ("ok" if a[3] & 15 in (0, 3) else f"rcode{a[3] & 15}"), time.monotonic() - t
    try: return await asyncio.wait_for(go(), 5)
    except (TimeoutError, asyncio.TimeoutError): return f"нет: {st}", 5.0
    except Exception as e: return f"{st}: {type(e).__name__}", time.monotonic() - t
    finally: (w or s).close()
async def raw():
    T = [("1.1.1.1", 443, True), ("1.0.0.1", 443, True), ("1.1.1.1", 853, False), ("8.8.8.8", 443, True), ("9.9.9.9", 443, True), ("77.88.8.8", 443, True), ("94.140.14.14", 443, True)]
    got = collections.defaultdict(collections.Counter); w = collections.defaultdict(list)
    for k in range(ROUNDS):
        for n in (1, 3, 6, 12):
            for t in T:
                for st, sec in await asyncio.gather(*(one(*t) for _ in range(n))): got[t, n][st] += 1; w[t, n].append(sec)
            await asyncio.sleep(4)
    for t in T: print(f"RESULT burst {t[0]}:{t[1]}: " + "; ".join(f"по {n} разом — {dict(got[t, n])}, медиана {sorted(w[t, n])[len(w[t, n]) // 2] * 1000:.0f} мс" for n in (1, 3, 6, 12)))
async def page():
    """Страница с 12 новыми именами после паузы: соединений нет (POOL_IDLE прошёл)."""
    V = [("1.1.1.1, 8.8.8.8 DoH — серверы из примера README", ["1.1.1.1", "8.8.8.8"], "doh", 16), ("1.1.1.1, 1.0.0.1 DoH — как на новой установке", ["1.1.1.1", "1.0.0.1"], "doh", 16), ("то же, соединений не больше 4", ["1.1.1.1", "8.8.8.8"], "doh", 4), ("то же, не больше 2", ["1.1.1.1", "8.8.8.8"], "doh", 2), ("8.8.8.8, 1.1.1.1 DoH", ["8.8.8.8", "1.1.1.1"], "doh", 16), ("1.1.1.1, 8.8.8.8 DoT", ["1.1.1.1", "8.8.8.8"], "dot", 16), ("77.88.8.8, 1.1.1.1 DoH", ["77.88.8.8", "1.1.1.1"], "doh", 16)]
    if os.environ.get('SHORT'): V = V[:2]
    got = collections.defaultdict(list); P = {}
    for k in range(ROUNDS):
        for tag, ups, enc, size in V:
            D.POOL_SIZE = size
            if tag not in P: json.dump({"listen": "127.0.0.1", "port": 5300, "clients": "0.0.0.0/0", "upstreams": ups, "encrypt": enc, "default": {"mark": 0, "tcp": False}, "routes": {}, "dom": {}, "stats": TMP + "/st", "beat": TMP + "/b"}, open(TMP + "/c.json", "w")); P[tag] = D.Proxy(TMP + "/c.json")
            p = P[tag]
            for x in p.pools.values(): x.close()
            p.pools.clear()                    # как после POOL_IDLE: соединения закрыты
            async def ask():
                m = q(name()); t = time.monotonic(); r = await p.resolve(m, D.parse_query(m), "10.8.1.2"); return time.monotonic() - t, r[3] & 15
            got[tag].append(await asyncio.gather(*(ask() for _ in range(12)))); await asyncio.sleep(GAP / 6)
    for tag, v in got.items():
        a = [x[0] for r in v for x in r]; worst = sorted(max(x[0] for x in r) for r in v)
        print(f"RESULT page {tag}: страниц {len(v)}; имён дольше 2 с {sum(x > 2 for x in a)} из {len(a)}, без ответа {sum(x[1] not in (0, 3) for r in v for x in r)}; последнее имя страницы, с: {' '.join(f'{x:.1f}' for x in worst)}")
for w in sys.argv[2:]: asyncio.run({"raw": raw, "page": page}[w]())
os._exit(0)
