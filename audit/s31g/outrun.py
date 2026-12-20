import os, sys
sys.path.insert(0, os.environ["CODE"])
from app import socksout as so, tcpmem
if os.environ.get("ALONE") == "1":
    tcpmem.Ceiling.__init__.__defaults__ = (None, lambda: None, *tcpmem.Ceiling.__init__.__defaults__[2:])
if hasattr(so, "Link"):
    real = so.Link.take
    def take(self, data, sk):
        import json
        h, _, rest = data.partition(b"\n"); d = json.loads(h)
        so.name_key = lambda n, p, ip=d.get("ip"): so.key_of(ip, p)
        return real(self, data, sk)
    so.Link.take = take
sys.exit(so.main())
