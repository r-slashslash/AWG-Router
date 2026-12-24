"""Программа выходов для стенда: NEWOPT — «alone» (соседей по памяти нет: сайт и клиент стенда — на этой же машине), имя=число — константы."""
import os, sys
sys.path.insert(0, os.environ["CODE"])
from app import socksout, tcpmem
for o in os.environ.get("NEWOPT", "").split(","):
    if o == "alone":
        tcpmem.Ceiling.__init__.__defaults__ = (None, lambda: None, *tcpmem.Ceiling.__init__.__defaults__[2:])
    elif "=" in o:
        k, v = o.split("=")
        m = tcpmem if hasattr(tcpmem, k) else socksout
        setattr(m, k, type(getattr(m, k))(float(v)))
if os.environ.get("PARTS"):                 # из чего складывается занятое: раз в секунду — в журнал
    import struct, time
    real = tcpmem.Ceiling.tick
    last = [0.0]
    def tick(self):
        if time.monotonic() - last[0] > float(os.environ["PARTS"]):
            last[0] = time.monotonic()
            t = dict(cli=[0, 0, 0], px=[0, 0, 0]); n = 0; rb = dict(cli=[], px=[]); sb = []; cw = []; still = 0
            for x in set(self.alive) | self.big.union(self.hot):
                if x.closed: continue
                n += 1
                still += last[0] - self.alive.get(x, last[0]) >= tcpmem.HOLD if hasattr(tcpmem, "HOLD") else 0
                for k, sk in zip(("cli", "px"), x.socks):
                    m = struct.unpack("=9i", sk.getsockopt(1, 55, 36))
                    for i, v in enumerate((m[0], m[5], m[4])): t[k][i] += v
                    rb[k].append(m[1])
                    if k == "cli":
                        sb.append(m[3]); cw.append(struct.unpack_from("=I", sk.getsockopt(6, 11, 104), 80)[0])
            for v in (*rb.values(), sb, cw): v.sort()
            q = lambda v: "%d/%d" % (v[len(v) // 2] // 1024, v[-1] // 1024) if v else "-"
            sys.stderr.write("PARTS t=%.2f n=%d still=%d busy=%d L=%s cli r/s/f %s px r/s/f %s rcvbuf px sum %.1f p50/max %s cli %s sndbuf cli %s cwnd %s tight %d/%d room %.1f all %.1f\n" % (last[0] % 1000, n, still, getattr(self, "busy", 0), self.L and int(self.L), *[[round(v / 2**20, 1) for v in t[k]] for k in ("cli", "px")],
                             sum(rb["px"]) / 2**20, q(rb["px"]), q(rb["cli"]), q(sb), "%d/%d" % (cw[len(cw) // 2], cw[-1]) if cw else "-", sum(w == 0 for _, w in self.tight), sum(w for _, w in self.tight), self.room() / 2**20, (self.usage() or 0) / 2**20))
        real(self)
    tcpmem.Ceiling.tick = tick
sys.exit(socksout.main())
