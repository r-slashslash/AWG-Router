"""Программа входа со счётчиком os.splice: сколько вызовов, байт, отказов «нет места» и пробуждений — раз в 2 с в файл SPY."""
import collections, os, sys, threading, time
sys.path.insert(0, os.getcwd())
from app import socksinput as si
C = collections.Counter(); real = os.splice
def splice(a, b, n, **k):
    try: r = real(a, b, n, **k)
    except BlockingIOError: C["eagain"] += 1; raise
    C["calls"] += 1; C["bytes"] += r; return r
os.splice = splice
for name in ("on_read", "flush", "_wait", "copy"):
    f = getattr(si.Pump, name)
    def w(self, *a, _f=f, _n=name): C[_n] += 1; return _f(self, *a)
    setattr(si.Pump, name, w)
if os.environ.get("LOWB"): si.tcpmem.low_bound = lambda *a, **k: int(os.environ["LOWB"])       # как на сервере с 1 ГБ
t = si.tcpmem.Ceiling.tick
def tick(self):
    a = time.thread_time(); t(self); C["tick"] += 1; C["tick_us"] += int((time.thread_time() - a) * 1e6)
si.tcpmem.Ceiling.tick = tick
def out():
    was = collections.Counter()
    while True:
        time.sleep(2); d = {k: C[k] - was[k] for k in C}; was = collections.Counter(C)
        if d.get("calls"): open(os.environ["SPY"], "a").write(f"средний splice {d['bytes'] // max(1, d['calls'])} байт; " + " ".join(f"{k}={v}" for k, v in sorted(d.items())) + "\n")
if os.environ.get("SPYASSOC"):
    f0 = si.Server.do_assoc
    def do(self, s, cport): open(os.environ["SPYASSOC"], "a").write(("0 (любой)" if not cport else "свой порт") + "\n"); return f0(self, s, cport)
    si.Server.do_assoc = do
if os.environ.get("SPY"): threading.Thread(target=out, daemon=True).start()
sys.exit(si.main(sys.argv[1:]))
