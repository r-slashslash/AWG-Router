"""Разбор DNS: случайные и испорченные вопросы и ответы; сверка с независимым разбором (написан здесь по RFC 1035, 2308, 6891). dfuzz.py <код> <тысяч> <зерно>"""
import asyncio, collections, json, os, random, struct, sys, tempfile, time
CODE, K, SEED = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
sys.path.insert(0, CODE + "/app")
import dnsproxy as D
rnd = random.Random(SEED); c = collections.Counter(); worst = 0
def nm(ls): return b"".join(bytes([len(x)]) + x for x in ls) + b"\0"
def lab(): return bytes(rnd.choice(b"abcXYZ019-_.\xd0\xff ") for _ in range(rnd.choice([1, 2, 5, 12, 63])))
def query():
    ls = [lab() for _ in range(rnd.randint(0, 6))]; n = nm(ls); typ = rnd.choice([1, 28, 65, 64, 16, 255, 2, 12, 33, 0, 65535]); cl = rnd.choice([1, 1, 1, 3, 255])
    ar = b""; na = 0; do = edns = False; mx = 512
    if rnd.random() < .5:
        na = 1; mx0 = rnd.choice([0, 100, 512, 1232, 4096, 65535]); do = rnd.random() < .3; opt = b"" if rnd.random() < .5 else struct.pack("!HH", 10, 8) + os.urandom(8)
        ar = b"\0" + struct.pack("!HHIH", 41, mx0, 0x8000 if do else 0, len(opt)) + opt; edns = True; mx = max(512, min(mx0, 4096))
    m = struct.pack("!6H", rnd.randrange(65536), rnd.choice([0x100, 0x120, 0x110, 0]), 1, 0, 0, na) + n + struct.pack("!HH", typ, cl) + ar
    return m, ls, typ, cl, edns, do, mx
def rr(owner, typ, ttl, data): return owner + struct.pack("!HHIH", typ, 1, ttl, len(data)) + data
def answer(m, ls):
    """ответ и что о нём должно быть известно: срок хранения по RFC 2308"""
    qe = 12 + len(nm(ls)) + 4; rc = rnd.choice([0, 0, 0, 3, 2, 5]); an = [] if rc else [(rnd.choice([1, 5, 16]), rnd.choice([0, 1, 60, 300, 86400, 2**31, 2**32 - 1])) for _ in range(rnd.choice([0, 1, 3, 40]))]
    soa = rnd.choice([None, (rnd.choice([0, 60, 900]), rnd.choice([0, 30, 86400]))]); b = b""
    for t, ttl in an: b += rr(b"\xc0\x0c", t, ttl, {1: b"\1\2\3\4", 5: b"\3cdn\xc0\x0c", 16: b"\2hi"}[t])
    if soa: b += rr(b"\0" if rnd.random() < .5 else b"\xc0\x0c", 6, soa[0], b"\2ns\xc0\x0c\0" + struct.pack("!5I", 1, 2, 3, 4, soa[1]))
    if rnd.random() < .5: b += b"\0" + struct.pack("!HHIH", 41, 1232, 0, 0); ar = 1
    else: ar = 0
    r = m[:2] + struct.pack("!5H", 0x8180 | rc, 1, len(an), 1 if soa else 0, ar) + m[12:qe] + b
    if rc == 3 or rc == 0 and not an: want = min(300, min(soa) if soa else 30)
    elif rc: want = 0
    else: want = min(3600, min(t for _, t in an))
    return r, want
def spoil(m):
    m = bytearray(m)
    for _ in range(rnd.randint(1, 4)):
        x = rnd.random()
        if x < .5 and m: m[rnd.randrange(len(m))] = rnd.randrange(256)
        elif x < .75: del m[rnd.randrange(len(m) + 1):]
        else: m += os.urandom(rnd.randint(1, 40))
    return bytes(m)
def timed(f, *a):
    global worst; t = time.perf_counter()
    try: return f(*a)
    finally: worst = max(worst, time.perf_counter() - t)
OKERR = (ValueError, struct.error)
for i in range(K * 1000):
    m, ls, typ, cl, edns, do, mx = query()
    q = timed(D.parse_query, m); long_ = len(nm(ls)) > 255; dot = any(b"." in x for x in ls)
    if (q is None) != (dot or len(nm(ls)) > 256): c["разбор вопроса: принят/отброшен не так"] += 1; c.setdefault("пример", 0)
    if q:
        name = ".".join(x.decode("ascii", "replace") for x in ls).lower() + "."
        if (q["name"], q["qtype"], q["qclass"], q["edns"], q["do"], q["udp_max"]) != (name, typ, cl, edns, do, mx): c["разбор вопроса: другое содержание"] += 1
        r, want = answer(m, ls); got = timed(D.cache_ttl, r)[0]
        if got != want: c[f"срок хранения {got}, а не {want}" if c["срок"] < 5 else "срок"] += 1; c["срок"] += 1
        ttl, offs = D.cache_ttl(r); w = D.with_ttl(r, offs, 7)
        if D.ttl_fields(w)[0] != D.ttl_fields(r)[0] or len(w) != len(r): c["TTL испортил ответ"] += 1
        f = D._for_client(r, m, q)
        if f[:2] != m[:2] or f[12:q["qend"]] != m[12:q["qend"]]: c["чужой вопрос в ответе"] += 1
        t = D.truncated(r, q)
        if len(t) > 512 or not t[2] & 2: c["обрезанный больше 512"] += 1
        for g, bad in ((D.cache_ttl, spoil(r)), (D.answer_v4, spoil(r)), (D.parse_query, spoil(m))):
            try: timed(g, bad)
            except OKERR: pass
            except Exception as e: c["исключение " + type(e).__name__ + " в " + g.__name__] += 1
print(f"вопросов и ответов {K * 1000}: расхождения {dict(c) or 'нет'}; самое долгое {worst * 1000:.2f} мс")
