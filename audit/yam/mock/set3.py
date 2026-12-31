import sys; sys.path.insert(0, "/home/claude/mock")
from ui import *
a, D, mk = api("base")
print(a("PUT", "server", {"extra_hosts": "198.51.100.7, vpn.example.com", "out_hosts": "198.51.100.7", "client_host": "vpn.example.com", "confirm": True}))
a, D, mk = api("proto")
both = {"extra_hosts": "198.51.100.7, vpn.example.com", "out_hosts": "198.51.100.7"}
print(a("PUT", "server", {**both, "client_host": "vpn.example.com", "wg": both, "socks": both, "confirm": True}))
import time; time.sleep(6)
for w in ("base", "proto"):
    a, D, mk = api(w); s = a("GET", "state"); print(w, json.dumps(s["hosts"], ensure_ascii=False)); print(json.dumps(s["addrs"], ensure_ascii=False)[:900])
