"""Стенд части 6а этапа 2.3 (часть 6в этапа 2.4 — тем же): поток новых имён к DNS на сервере изнутри клиента (запросы идут по туннелю, страж входа
ведёт их к программе DNS своего протокола). Каждое имя новое (<случайное>.<суффикс>) — кэш не помогает; суффикс —
из списка правила по доменам «Напрямую», так что имя спрашивается у настоящих серверов протокола.

    dnsload.py <адрес DNS> <имён в секунду> <секунд> <суффикс> <метка> [ждать ответа, с]
Строка RESULT: отправлено, отвечено (по кодам), без ответа, задержки (медиана, 90 %, макс.); строки «T» — раз в секунду:
сколько начато и сколько отвечено в эту секунду (по времени начала)."""
import asyncio
import os
import random
import socket
import string
import struct
import sys
import time

SRV, RATE, SECS, SUF, LABEL = sys.argv[1], float(sys.argv[2]), float(sys.argv[3]), sys.argv[4], sys.argv[5]
WAIT = float(sys.argv[6]) if len(sys.argv) > 6 else 10.0
SOCKS = 64
PORT = int(os.environ.get("DPORT", "53"))
SRC = os.environ.get("DSRC")
REPEAT = float(os.environ.get("REPEAT", "0"))      # 0 — без повторов, 1 — Windows (1, 2, 4 с), 5 — Linux и Android
ALPH = string.ascii_lowercase + string.digits


def ptr():                                  # суффикс «PTR» — обратные имена случайных адресов интернета
    while True:
        a = [random.randrange(1, 224), random.randrange(256), random.randrange(256), random.randrange(1, 255)]
        if a[0] not in (10, 127, 100, 169, 172, 192, 198, 203):
            return ".".join(map(str, a[::-1])) + ".in-addr.arpa"


def query(qid, name):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack("!HH", 12 if name.endswith("arpa") else 1, 1)
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q


class Proto(asyncio.DatagramProtocol):
    def __init__(self, box):
        self.box = box

    def datagram_received(self, data, addr):
        if len(data) < 12:
            return
        qid = struct.unpack("!H", data[:2])[0]
        w = self.box.pop((id(self), qid), None)
        if w and not w.done():
            w.set_result(data[3] & 15)


async def main():
    loop = asyncio.get_running_loop()
    box = {}
    trs = []
    for _ in range(SOCKS):
        tr, pr = await loop.create_datagram_endpoint(lambda: Proto(box), family=socket.AF_INET,
                                                       **({"local_addr": (SRC, 0)} if SRC else {}))
        trs.append((tr, pr))
    res = []          # (начало, задержка или None, код)
    tasks = []

    async def one(i, t0):
        tr, pr = trs[i % SOCKS]
        while True:
            qid = random.randint(0, 65535)
            if (id(pr), qid) not in box:
                break
        name = ptr() if SUF == "PTR" else "".join(random.choice(ALPH) for _ in range(12)) + "." + SUF
        fut = loop.create_future()
        box[(id(pr), qid)] = fut
        tr.sendto(query(qid, name), (SRV, PORT))
        if REPEAT:
            def again(at, step, m=query(qid, name)):
                if not fut.done() and at < WAIT:
                    tr.sendto(m, (SRV, PORT))
                    loop.call_later(step, again, at + step, step * 2 if REPEAT == 1 else step)
            loop.call_later(REPEAT, again, REPEAT, REPEAT)
        try:
            rc = await asyncio.wait_for(fut, WAIT)
            res.append((t0, time.time() - t0, rc, name))
        except asyncio.TimeoutError:
            box.pop((id(pr), qid), None)
            res.append((t0, None, None, name))

    start = time.time()
    print(f"S {LABEL} start {start:.3f}", flush=True)     # часть 6в: начало — сверять с отметками стенда
    n = 0
    while True:
        now = time.time()
        if now - start >= SECS:
            break
        due = int((now - start) * RATE)
        while n < due:
            tasks.append(asyncio.ensure_future(one(n, time.time())))
            n += 1
        await asyncio.sleep(0.005)
    await asyncio.gather(*tasks)
    for tr, _ in trs:
        tr.close()
    lat = sorted(x[1] for x in res if x[1] is not None)
    codes = {}
    for _, d, rc, _n in res:
        codes["none" if rc is None else f"RC{rc}"] = codes.get("none" if rc is None else f"RC{rc}", 0) + 1

    def pct(p):
        return f"{lat[min(len(lat) - 1, int(p * len(lat)))]:.2f}" if lat else "-"
    over2 = sum(1 for x in lat if x > 2)
    print(f"RESULT {LABEL}: sent {len(res)} new names at {RATE:g}/s for {SECS:g}s; answered {len(lat)} {codes}; "
          f"latency median {pct(0.5)} s, 90% {pct(0.9)} s, max {lat[-1] if lat else 0:.2f} s; over 2 s {over2}; "
          f"no answer in {WAIT:g} s: {codes.get('none', 0)}", flush=True)
    for s in range(int(SECS) + 1):
        a = [x for x in res if int(x[0] - start) == s]
        if a:
            ok = sum(1 for x in a if x[1] is not None and x[1] <= 2)
            print(f"T {LABEL} +{s:3d}s started {len(a)} answered<=2s {ok} none {sum(1 for x in a if x[1] is None)}")

    if os.environ.get("DUMP"):
        import json
        json.dump({"start": start, "bad": [x for x in res if x[1] is None or x[2] not in (0, 3)]}, open(os.environ["DUMP"], "w"))

asyncio.run(main())
sys.stdout.flush()          # часть 6в: без этого строки «T» в файле терялись (os._exit буфер не сбрасывает)
os._exit(0)
