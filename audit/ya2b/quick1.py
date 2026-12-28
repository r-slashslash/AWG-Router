"""Прикидки догадок части 2б в песочнице: настоящий dnsproxy.Proxy, свой сервер DNS на 127.0.0.x. quick1.py <корень кода>"""
import asyncio, json, os, socket, struct, sys, tempfile, time
root = sys.argv[1]
sys.path.insert(0, root + "/app")
import dnsproxy as d
tmp = tempfile.mkdtemp()

def q(name, typ=1, opt=b"", rid=None, flags=0x0100, edns=False):
    rid = rid if rid is not None else 0x1234
    n = b"".join(bytes([len(x)]) + x for x in name.encode().split(b".") if x) + b"\0"
    ar = 1 if edns else 0
    m = struct.pack("!6H", rid, flags, 1, 0, 0, ar) + n + struct.pack("!HH", typ, 1)
    if edns:
        m += b"\0" + struct.pack("!HHIH", 41, 1232, 0, len(opt)) + opt
    return m

def rr(typ, ttl, data, name=b"\xc0\x0c"):
    return name + struct.pack("!HHIH", typ, 1, ttl, len(data)) + data

class Srv(asyncio.DatagramProtocol):
    seen = []
    mode = staticmethod(lambda msg: None)
    def connection_made(self, t): self.t = t
    def datagram_received(self, data, a):
        Srv.seen.append(data)
        r = Srv.mode(data)
        if r is not None: self.t.sendto(r, a)

def cfg(**kw):
    c = {"listen": "127.0.0.1", "port": 15353, "clients": "10.8.1.0/24", "upstreams": ["127.0.0.2"], "encrypt": "plain",
         "default": {"mark": 0, "tcp": False}, "routes": {}, "dom": {}, "upstream_port": 15354}
    c.update(kw)
    p = f"{tmp}/dns.json"
    json.dump(c, open(p, "w"))
    return p

async def ask(p, msg, ip="10.8.1.2"):
    return await p.resolve(msg, d.parse_query(msg), ip)

async def main():
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(Srv, local_addr=("127.0.0.2", 15354))
    # Г50: CNAME без адреса: сколько хранится «адреса нет»
    def dangling(msg):
        qe = d.skip_name(msg, 12) + 4
        cn = rr(5, 3600, b"\x03cdn\x07example\x03net\0")
        soa = b"\x07example\x03net\0" + struct.pack("!HHIH", 6, 1, 60, 22) + b"\0\0" + struct.pack("!5I", 1, 2, 3, 4, 60)
        return msg[:2] + struct.pack("!5H", 0x8180, 1, 1, 1, 0) + msg[12:qe] + cn + soa
    Srv.mode = staticmethod(dangling)
    p = d.Proxy(cfg())
    await ask(p, q("new.site.com"))
    k, v = next(iter(p.cache.items()))
    print("Г50 CNAME без A, SOA 60 с: в кэше на", round(v[0] - time.monotonic()), "с")
    # Г55: cookie чужого клиента
    def cookie(msg):
        qe = d.skip_name(msg, 12) + 4
        opt = msg[qe:]
        ans = rr(1, 300, b"\1\2\3\4")
        return msg[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 1 if opt else 0) + msg[12:qe] + ans + opt
    Srv.mode = staticmethod(cookie)
    p = d.Proxy(cfg())
    ck = lambda c: struct.pack("!HH", 10, 8) + c
    await ask(p, q("a.com", opt=ck(b"AAAAAAAA"), edns=True))
    r = await ask(p, q("a.com", opt=ck(b"BBBBBBBB"), edns=True), "10.8.1.3")
    print("Г55 cookie второго клиента в ответе:", b"BBBBBBBB" in r, "; первого:", b"AAAAAAAA" in r)
    # Г1: байт не из UTF-8 в файле списка
    lst = f"{tmp}/l.domains"
    open(lst, "wb").write(b"youtube.com\n\xff\n")
    dom = {"lists": {"l": lst}, "policies": {"p_global": [[["l"], {"mark": 0x2001, "tcp": False}]]}, "clients": {}}
    try:
        d.Proxy(cfg(dom=dom)); print("Г1 запуск: поднялась")
    except Exception as e:
        print("Г1 запуск с испорченным файлом списка:", type(e).__name__)
    ok = d.Proxy(cfg())
    cfg(dom=dom); ok.stale = True
    print("Г1 на ходу: настройки прочитаны:", ok.fresh(), "; правило для youtube.com:", ok.domain_route("10.8.1.2", "youtube.com."))
asyncio.run(main())
