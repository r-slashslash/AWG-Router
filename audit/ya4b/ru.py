"""Из России: сколько раз из N отвечают адреса, по которым панель судит о прокси и выходах (начало TLS на 443, как socks.connect_check и probe.answer_ms). Без установки и без прав root."""
import os, socket, struct, sys, threading, time
sys.path.insert(0, sys.argv[1])
from app import socks
A = ("1.1.1.1", "8.8.8.8", "77.88.8.8", "223.5.5.5", "1.0.0.1", "9.9.9.9")
N, GAP = int(sys.argv[2]), float(sys.argv[3])
R = {a: [] for a in A}
def one(a):
    t = time.monotonic(); s = socket.socket(); s.settimeout(8)
    try:
        s.connect((a, 443)); c = time.monotonic() - t; s.sendall(socks.client_hello()); ok = bool(s.recv(1)); R[a].append((ok, "" if ok else "закрыл", round(c * 1000)))
    except OSError as e: R[a].append((False, type(e).__name__ + (" до соединения" if time.monotonic() - t > 7.5 or isinstance(e, ConnectionRefusedError) else ""), 0))
    finally: s.close()
for i in range(N):
    th = [threading.Thread(target=one, args=(a,)) for a in A]
    [x.start() for x in th]; [x.join() for x in th]; time.sleep(GAP)
for a in A:
    row = R[a]; bad = [r for r in row if not r[0]]; run = best = 0
    pairs = sum(1 for x, y in zip(row, row[1:]) if not x[0] and not y[0])
    for r in row: run = 0 if r[0] else run + 1; best = max(best, run)
    print(f"RESULT ru {a}:443 — ответили {len(row) - len(bad)} из {len(row)}; отказы {sorted({r[1] for r in bad})}; два отказа подряд {pairs} раз, самая длинная полоса {best}; ряд {''.join('.' if r[0] else 'x' for r in row)}", flush=True)
