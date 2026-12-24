"""Э1.06, устройство: окно приёма заперли на HOLD секунд, отпустили (SO_BUF_LOCK 0) — растёт ли скорость. Одно соединение, дорога 40 и 150 мс.
«С порогом чтения» — отпустить и на миг поднять SO_RCVLOWAT: ядро само раздвигает окно (tcp_set_rcvlowat). Варианты: «как есть» — вернуть прежний размер и отпустить (tcpmem._free); «вдвое» — вернуть вдвое больший и отпустить. python3 locktest.py <код>"""
import os, socket, struct, subprocess, sys, time
B = "/home/claude/sb"
if len(sys.argv) > 2 and os.environ.get("IN") != "1": os.execvpe("unshare", ["unshare", "-n", sys.executable, *sys.argv], {**os.environ, "IN": "1"})      # один замер — своя сеть
sys.path[:0] = [sys.argv[1], "/home/claude/wt/tests"]
import sox_net as sn
FORCE, LOCK = 33, 72
def run(ms, hold, twice):
    P = sn.Space(); w = subprocess.Popen([B + "/wire", str(os.getpid()), "r1", str(P.p.pid), "p0", str(ms / 2), "300", "4096"], stdout=subprocess.PIPE, text=True); w.stdout.readline()
    sn.link_up("lo"); sn.link_up("r1"); sn.addr("r1", "10.31.2.1/24")
    P.run(lambda: (sn.link_up("lo"), sn.link_up("p0"), sn.addr("p0", "10.31.2.2/24")))
    s = subprocess.Popen(["nsenter", "-t", str(P.p.pid), "-n", "--", B + "/nt", "sink"]); time.sleep(.3)
    k = socket.create_connection(("10.31.2.2", 5002), 5); size = struct.unpack("=9i", k.getsockopt(1, 55, 36))[1]
    k.setsockopt(1, FORCE, size // 2); t0 = time.monotonic(); n = m = 0; free = False; a = 0
    while (t := time.monotonic() - t0) < hold + 7:
        n += len(k.recv(262144))
        if not free and t >= hold: k.setsockopt(1, FORCE, size if twice == 1 else size // 2); k.setsockopt(1, LOCK, 0); free = True; twice == 2 and (k.setsockopt(1, socket.SO_RCVLOWAT, size), k.setsockopt(1, socket.SO_RCVLOWAT, 1))
        if t < hold + 4: a = n; m = t
    v = (n - a) * 8e-6 / (time.monotonic() - t0 - m); k.close(); s.kill(); w.kill(); P.close(); return v
try: socket.socket().getsockopt(1, LOCK)
except OSError: print("ядро", os.uname().release, "отпустить не умеет"); sys.exit()
if len(sys.argv) > 2: print(run(float(sys.argv[2]), float(sys.argv[3]), int(sys.argv[4]))); sys.exit()
one = lambda *a: float(subprocess.run([sys.executable, __file__, sys.argv[1], *map(str, a)], capture_output=True, text=True, timeout=60).stdout.split()[-1])
VAR = [int(x) for x in os.environ.get('VAR', '0,1').split(',')]
for ms in (40, 150):
    for hold in (0.03, 0.3, 3) if 0 in VAR else (0.3, 3):
        for twice in VAR:
            v = [one(ms, hold, twice) for _ in range(4)]
            print(f"ядро {os.uname().release.split('-')[0]}, дорога {ms} мс, заперто {hold} с, {('как есть', 'вдвое', 'с порогом чтения')[twice]}: через 4–7 с после, Мбит/с: {' '.join('%.0f' % x if x >= 20 else '%.1f' % x for x in v)}", flush=True)
