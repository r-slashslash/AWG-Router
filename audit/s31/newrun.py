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
            t = dict(cli=[0, 0, 0], px=[0, 0, 0]); n = 0; bufs = []
            for x in self.big.union(self.hot):
                if x.closed: continue
                n += 1
                for k, sk in zip(("cli", "px"), x.socks):
                    m = struct.unpack("=9i", sk.getsockopt(1, 55, 36))
                    for i, v in enumerate((m[0], m[5], m[4])): t[k][i] += v
                    if k == "px": bufs.append(m[1])
            bufs.sort()
            sys.stderr.write("PARTS %s t=%.2f n=%d L=%s cli r/s/f %s px r/s/f %s rcvbuf p50 %d max %d tight %d room %.1f\n" % (os.environ.get("PROGNAME", ""), last[0] % 1000, n, self.L and int(self.L), *[[round(v / 2**20, 1) for v in t[k]] for k in ("cli", "px")],
                             bufs[len(bufs) // 2] if bufs else 0, bufs[-1] if bufs else 0, len(self.tight), self.room() / 2**20))
        real(self)
    tcpmem.Ceiling.tick = tick
sys.exit(socksout.main())
