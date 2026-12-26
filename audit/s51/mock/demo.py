"""Демо-панель: demo.py <папка кода> <порт> <файл с адресом>. Данные — как у снимков README и ещё выход WireGuard и второй SOCKS5."""
import base64, importlib.util, json, os, re, sys, tempfile, time, urllib.parse
R, port, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
sp = importlib.util.spec_from_file_location("mk", R + "/tools/screenshots/make.py"); mk = importlib.util.module_from_spec(sp); sp.loader.exec_module(mk)
d = tempfile.mkdtemp(prefix="mock5-"); p = mk.Panel(d, port); p.start()
api = mk.Api(p.url); ids = mk.build(api)
q = lambda n: urllib.parse.quote(ids["pk"][n], safe="")
base = api("GET", f"users/{q('My phone')}/config")["conf"]
c = re.sub(r"(?m)^PublicKey\s*=.*$", "PublicKey = " + base64.b64encode(os.urandom(32)).decode(), base)
c = re.sub(r"(?m)^Address\s*=.*$", "Address = 10.6.0.2/32", c); c = re.sub(r"(?m)^Endpoint\s*=.*$", "Endpoint = 198.51.100.7:51820", c)
c = "\n".join(l for l in c.splitlines() if re.match(r"\s*(\[|PrivateKey|PublicKey|PresharedKey|Address|DNS|Endpoint|AllowedIPs|PersistentKeepalive|$)", l)) + "\n"
wg = api("POST", "upstreams", {"name": "WARP", "config": c, "fallback": "block"})["id"]
time.sleep(3); p.stop(); mk.write_traffic(d, ids); p.start()
json.dump({"url": p.url, "pw": mk.PASSWORD, "pk": ids["pk"], "wg": wg, "dir": d}, open(out, "w"))
print("up", p.url, flush=True)
while True: time.sleep(60)
