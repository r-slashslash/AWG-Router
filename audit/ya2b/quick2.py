"""Прикидки, вторая порция: Г8 (часы назад), Г13 (адрес имени — минута отказа), Г14/47 (мёртвые соединения пула), Г16 (одно мёртвое имя = «серверы не отвечают»). quick2.py <корень>"""
import asyncio, json, os, socket, ssl, struct, subprocess, sys, tempfile, time
root = sys.argv[1]
sys.path.insert(0, root + "/app")
import dnsproxy as d
tmp = tempfile.mkdtemp()
def q(name, typ=1, rid=0x1234):
    n = b"".join(bytes([len(x)]) + x for x in name.encode().split(b".") if x) + b"\0"
    return struct.pack("!6H", rid, 0x0100, 1, 0, 0, 0) + n + struct.pack("!HH", typ, 1)
def a_reply(msg, ip="1.2.3.4", ttl=300):
    qe = d.skip_name(msg, 12) + 4
    return msg[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + msg[12:qe] + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + socket.inet_aton(ip)
subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "30", "-subj", "/CN=t", "-addext", "subjectAltName=IP:127.0.0.2,DNS:dns.test",
                "-keyout", tmp + "/k.pem", "-out", tmp + "/c.pem"], check=True, capture_output=True)
class Dot:
    """DoT; freeze() — все уже открытые соединения замерзают (сервер забыл их: NAT выхода перезапущен), новые работают."""
    def __init__(self): self.gen, self.opened, self.dead = 0, 0, set()
    async def h(self, r, w):
        self.opened += 1; g = self.gen
        try:
            while True:
                n = struct.unpack("!H", await r.readexactly(2))[0]
                m = await r.readexactly(n)
                if g < self.gen or b"dead" in m: continue
                a = a_reply(m); w.write(struct.pack("!H", len(a)) + a); await w.drain()
        except Exception: pass
    async def start(self, ip="127.0.0.2"):
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(tmp + "/c.pem", tmp + "/k.pem")
        await asyncio.start_server(self.h, ip, 15354, ssl=c)
def cfg(**kw):
    c = {"listen": "127.0.0.1", "port": 15353, "clients": "10.8.1.0/24", "upstreams": ["127.0.0.2"], "encrypt": "dot", "ca_file": tmp + "/c.pem",
         "default": {"mark": 0, "tcp": False}, "routes": {}, "dom": {}, "upstream_port": 15354, **kw}
    json.dump(c, open(tmp + "/dns.json", "w")); return tmp + "/dns.json"
async def ask(p, name, ip="10.8.1.2"):
    m = q(name); t = time.monotonic(); r = await p.resolve(m, d.parse_query(m), ip)
    return r[3] & 15, round(time.monotonic() - t, 2)
async def main():
    s = Dot(); await s.start()
    p = d.Proxy(cfg())
    await asyncio.gather(*(ask(p, f"w{i}.com", f"10.8.1.{i}") for i in range(2, 14)))
    print("соединений в пуле:", len(next(iter(p.pools.values())).idle))
    s.gen += 1
    print("Г47 выход моргнул, прежние соединения мертвы; имена подряд (код, с):", [await ask(p, f"x{i}.com") for i in range(5)])
    s.gen += 1
    print("    и двенадцать имён разом после второго раза:", sorted((await asyncio.gather(*(ask(p, f"y{i}.com", f"10.8.1.{i}") for i in range(2, 14))))))
asyncio.run(main())
