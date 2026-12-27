"""Демо-панель кода wt4 (временная ветка) для макетов: python3 demo.py <порт>. Данные — как у снимков README."""
import json, os, sys, time, tempfile, importlib.util
R = "/home/claude/wt4"
sp = importlib.util.spec_from_file_location("mk", R + "/tools/screenshots/make.py"); mk = importlib.util.module_from_spec(sp); sp.loader.exec_module(mk)
d = tempfile.mkdtemp(prefix="mock4-"); p = mk.Panel(d, int(sys.argv[1])); p.start()
api = mk.Api(p.url); ids = mk.build(api, rules=False)
import base64, re, urllib.parse
q = lambda n: urllib.parse.quote(ids["pk"][n], safe="")
base = api("GET", f"users/{q('My phone')}/config")["conf"]
c = re.sub(r"(?m)^PublicKey\s*=.*$", "PublicKey = " + base64.b64encode(os.urandom(32)).decode(), base)
c = re.sub(r"(?m)^Address\s*=.*$", "Address = 10.6.0.2/32", c); c = re.sub(r"(?m)^Endpoint\s*=.*\n", "", c)
c = re.sub(r"(?m)^\[Interface\]\s*$", "[Interface]\nListenPort = 51999", c)
rev = api("POST", "upstreams", {"name": "Finland", "config": c, "fallback": "block"})["id"]
time.sleep(3); p.stop(); mk.write_traffic(d, ids); p.start()
json.dump({"url": p.url, "pw": mk.PASSWORD, "pk": ids["pk"], "rev": rev, "dir": d}, open("/home/claude/mock/demo.json", "w"))
print("up", p.url, flush=True)
while True: time.sleep(60)
