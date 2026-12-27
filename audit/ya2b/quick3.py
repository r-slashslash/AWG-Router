"""Прикидки, третья порция: Г4 (адрес имени), Г7 (часы назад), Г8 (одно мёртвое имя), Г17 (запятые). quick3.py <корень кода>"""
import asyncio, json, os, socket, struct, sys, tempfile, time
root = sys.argv[1]
sys.path.insert(0, root + "/app"); sys.path.insert(0, root)
os.environ["DATA_DIR"] = tempfile.mkdtemp()
import dnsproxy as d
tmp = tempfile.mkdtemp()
def q(name, typ=1):
    n = b"".join(bytes([len(x)]) + x for x in name.encode().split(b".") if x) + b"\0"
    return struct.pack("!6H", 7, 0x0100, 1, 0, 0, 0) + n + struct.pack("!HH", typ, 1)
class Srv(asyncio.DatagramProtocol):
    up, names = True, []
    def connection_made(self, t): self.t = t
    def datagram_received(self, m, a):
        n = d.read_name(m, 12); Srv.names.append(n)
        if not Srv.up or n.startswith("dead"): return
        qe = d.skip_name(m, 12) + 4
        self.t.sendto(m[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + m[12:qe] + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + b"\x7f\0\0\2", a)
def cfg(**kw):
    c = {"listen": "127.0.0.1", "port": 15353, "clients": "10.8.1.0/24", "upstreams": ["127.0.0.2"], "encrypt": "plain", "default": {"mark": 0, "tcp": False}, "routes": {}, "dom": {},
         "upstream_port": 15354, "stats": tmp + "/st", **kw}
    json.dump(c, open(tmp + "/dns.json", "w")); return tmp + "/dns.json"
async def ask(p, name):
    m = q(name); t = time.monotonic(); r = await p.resolve(m, d.parse_query(m), "10.8.1.2"); return r[3] & 15, round(time.monotonic() - t, 2)
def said(p):
    """что покажет панель: те же строки, что в engine/dns._dns_view_of и _down"""
    p._write_stats(); s = json.load(open(tmp + "/st")); e, o = s["last_error_at"], s["last_ok"]; now = time.time()
    return {"не отвечают": e > o and now - e < 300, "напрямую не отвечают": s["direct_fail_at"] > s["direct_ok_at"] and now - s["direct_fail_at"] < 900}
async def main():
    await asyncio.get_running_loop().create_datagram_endpoint(Srv, local_addr=("127.0.0.2", 15354))
    p = d.Proxy(cfg())
    print("Г8 живой сервер, одно мёртвое имя:", await ask(p, "ok.com"), await ask(p, "dead.com"), said(p), "| ещё одно живое имя:", await ask(p, "ok2.com"), said(p))
    real = time.time
    time.time = lambda: real() + 3 * 3600          # часы ушли на 3 часа вперёд, в это время сервер молчал
    Srv.up = False; await ask(p, "x.com"); await asyncio.sleep(5.2); Srv.up = True
    time.time = real                                # часы вернулись, сервер отвечает
    print("Г7 после возврата часов, имя:", await ask(p, "y.com"), said(p))
    # Г4: свой DNS правила по имени, адрес ищется общими серверами; первые 5 с путь молчит
    open(tmp + "/l", "w").write("ru\n")
    dom = {"lists": {"l": tmp + "/l"}, "policies": {"p_global": [[["l"], {"mark": 0, "tcp": False}, ["tls://dns.test"]]]}, "clients": {}}
    p = d.Proxy(cfg(dom=dom)); Srv.up = False
    a = await ask(p, "a.ru"); Srv.up = True; n0 = len(Srv.names)
    b = [await ask(p, f"b{i}.ru") for i in range(3)]
    hit = next(iter(p.names.items()))
    print("Г4 первое имя:", a, "| путь ожил, следующие:", b, "| искали ли адрес снова:", len(Srv.names) > n0, "| до следующего поиска, с:", round(hit[1][1] - time.monotonic()))
    from app import users
    for v in ("1.1.1.1，8.8.8.8", "1.1.1.1، 8.8.8.8", "۸.۸.۸.۸", "1.1.1.1;8.8.8.8", "1.1.1.1:53", "1.1.1.1,8.8.8.8,9.9.9.9,1.0.0.1,77.88.8.8"):
        try: print("Г17", v, "→", users.check_client_dns(v))
        except Exception as e: print("Г17", v, "→", type(e).__name__, getattr(e, "msg", e))
asyncio.run(main())
