#!/usr/bin/env python3
"""ВРЕМЕННЫЙ стенд проверки Ш, часть 2: «телефон», весь трафик которого идёт через прокси (туннель hev или sing-box): поток UDP к эху сайта.
app.py <метка> <куда> <порт> <секунд> <потоков в секунду> — запросы имён парами (повтор через 5 с, как у glibc и Android), потоки вида QUIC
(повтор через 0,3, 1, 3 и 7 с, потом 10 датаграмм), редкие звонки (датаграмма раз в 0,1 с 30 с). Метка датаграммы — <метка>-<поток>-<номер>."""
import random, select, socket, sys, time
tag, dst, port, secs, rate = sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5])
rnd, flows, i, N = random.Random(tag), [], 0, {"dns": [0, 0], "quic": [0, 0], "call": [0, 0]}
sent = got = late = 0


class Flow:
    def __init__(self, kind):
        global i
        i += 1
        self.k, self.id, self.n, self.ok, self.born = kind, i, 0, False, time.time()
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); self.s.setblocking(False); self.s.connect((dst, port))
        self.plan = {"dns": [0, 5], "quic": [0, 0.3, 1, 3, 7], "call": [0.1 * x for x in range(300)]}[kind]
        self.end = self.born + {"dns": 10, "quic": 14, "call": 32}[kind]; N[kind][0] += 1

    def step(self, now):
        global sent, got, late
        while self.plan and now - self.born >= self.plan[0]:
            t = self.plan.pop(0)
            if t >= 3 and not self.ok and self.k != "call": late += 1
            try: self.s.send(f"{tag}-{self.k}{self.id}-{self.n} ".encode() + b"x" * 60); self.n += 1; sent += 1
            except OSError: pass
        try:
            while True:
                self.s.recv(2048); got += 1
                if not self.ok:
                    self.ok = True; N[self.k][1] += 1
                    if self.k == "dns": self.plan = []; self.end = now
                    if self.k == "quic": self.plan = [now - self.born + 0.2 * x for x in range(1, 11)]; self.end = now + 4
        except OSError: pass
        return now < self.end


t0 = time.time(); nxt = t0
while time.time() - t0 < secs + 35:
    now = time.time()
    if now >= nxt and now - t0 < secs:
        nxt = now + rnd.expovariate(rate); r = rnd.random()
        if r < 0.7: flows += [Flow("dns"), Flow("dns")]
        elif r < 0.99: flows.append(Flow("quic"))
        else: flows.append(Flow("call"))
    keep = []
    for f in flows:
        if f.step(now): keep.append(f)
        else: f.s.close()
    flows = keep
    if not flows and now - t0 >= secs: break
    time.sleep(0.01)
print(f"APP {tag}: flows {i}, datagrams sent {sent} answered {got}, flows answered " + ", ".join(f"{k} {b}/{a}" for k, (a, b) in N.items()) + f"; first answer still missing 3 s and more later: {late} datagrams")
