import os, sys, time, json, struct
sys.path.insert(0, os.environ["CODE"])
from app import sniproxy, tcpmem
W = os.path.dirname(sys.argv[1]); json.dump({"mem": 0, "tight": 0}, open(W + "/ceil", "w")); real = tcpmem.Ceiling.tick; last = [0]
def tick(self):
    real(self)
    if time.monotonic() - last[0] > .15:
        last[0] = time.monotonic()
        with open(W + "/ceil.t", "w") as f: json.dump({"mem": self.total, "tight": len(self.tight)}, f)
        os.replace(W + "/ceil.t", W + "/ceil")
        if os.environ.get("PARTS"):
            t = dict(cli=[0]*3, px=[0]*3); bufs = []; sb = []
            for x in self.big.union(self.hot):
                if x.closed: continue
                for k, sk in zip(("cli", "px"), x.socks):
                    m = struct.unpack("=9i", sk.getsockopt(1, 55, 36))
                    for i, v in enumerate((m[0], m[5], m[4])): t[k][i] += v
                    (bufs if k == "px" else sb).append(m[1] if k == "px" else m[3])
            bufs.sort(); sb.sort()
            print("PARTS %.2f n %d L %s cli r/s/f %s px r/s/f %s rcvbuf p50 %d max %d cli sndbuf p50 %d max %d tight %d room %.1f" % (last[0] % 1000, len(bufs), self.L and int(self.L), *[[round(v / 2**20, 1) for v in t[k]] for k in ("cli", "px")], bufs[len(bufs)//2] if bufs else 0, bufs[-1] if bufs else 0, sb[len(sb)//2] if sb else 0, sb[-1] if sb else 0, len(self.tight), self.room() / 2**20), file=sys.stderr, flush=True)
tcpmem.Ceiling.tick = tick
sniproxy.main()
