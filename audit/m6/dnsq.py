"""Стенд части 2д2 этапа 2.4: DNS клиента без программы DNS панели. Запускается в сети клиента (ucli — AmneziaWG, uwg —
WireGuard), раз в ~1,3 с три запроса UDP сразу (срок 1,2 с), строка в stdout:
  «t Q a=<…> c=<…> b=<…>»
  a — адрес A (DNS в настоящем конфиге панели: адрес сервера в VPN), новое имя q<N>.dd.test (кэш его не знает);
  c — адрес A, имя use-application-dns.net (сигнал Firefox): программа панели 1.27.0 отвечает «нет такого имени» сама
      (nx), «интернет» стенда — адресом 198.18.0.2 (up): так видно, КТО ответил на адрес сервера;
  b — адрес B (первый из «Серверов DNS» — второй адрес прежнего конфига), новое имя.
Ответы: ok (адрес из зоны стенда), up, nx, ref (REFUSED), sf (SERVFAIL), rc<N>, to (нет ответа), err (ошибка сокета).
    dnsq.py A B SECONDS
Окно: dnsq.py sum <журнал> <t0> <t1> <метка> — итог для строки RESULT."""
import os
import random
import select
import socket
import struct
import sys
import time

CANARY = "use-application-dns.net"


def query(name: str) -> tuple[int, bytes]:
    qid = random.randint(0, 65535)
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", 1, 1)
    return qid, q


def verdict(r: bytes, canary: bool) -> str:
    if len(r) < 12:
        return "bad"
    rc = r[3] & 15
    an = struct.unpack(">H", r[6:8])[0]
    if rc == 3:
        return "nx"
    if rc == 5:
        return "ref"
    if rc == 2:
        return "sf"
    if rc:
        return f"rc{rc}"
    if not an:
        return "empty"
    ip = socket.inet_ntoa(r[-4:])
    if canary:
        return "up" if ip == "198.18.0.2" else "addr"
    return "ok" if ip == "198.18.0.1" else "addr"


def probe(a: str, b: str, dur: float) -> None:
    end = time.time() + dur
    n = 0
    while time.time() < end:
        n += 1
        t = time.time()
        jobs = {}
        for key, ip, name in (("a", a, f"q{os.getpid()}x{n}.dd.test"), ("c", a, CANARY), ("b", b, f"r{os.getpid()}x{n}.dd.test")):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            qid, q = query(name)
            try:
                s.sendto(q, (ip, 53))
                jobs[s] = (key, qid)
            except OSError:
                s.close()
                jobs[key] = "err"
        got = {k: v for k, v in jobs.items() if isinstance(k, str)}
        socks = [s for s in jobs if not isinstance(s, str)]
        dl = t + 1.2
        while socks and time.time() < dl:
            rd, _, _ = select.select(socks, [], [], max(0.0, dl - time.time()))
            for s in rd:
                key, qid = jobs[s]
                try:
                    r = s.recv(4096)
                except OSError:
                    got[key] = "err"
                    socks.remove(s)
                    continue
                if len(r) >= 2 and struct.unpack(">H", r[:2])[0] == qid:
                    got[key] = verdict(r, key == "c")
                    socks.remove(s)
        for s in jobs:
            if not isinstance(s, str):
                if jobs[s][0] not in got:
                    got[jobs[s][0]] = "to"
                s.close()
        print(f"{t:.2f} Q a={got.get('a', 'to')} c={got.get('c', 'to')} b={got.get('b', 'to')}", flush=True)
        time.sleep(max(0.0, t + 1.3 - time.time()))


def summary(log: str, t0: float, t1: float, label: str) -> None:
    rows = []
    try:
        with open(log) as f:
            for ln in f:
                p = ln.split()
                if len(p) == 5 and p[1] == "Q":
                    t = float(p[0])
                    if t0 <= t <= t1:
                        rows.append((t, dict(x.split("=", 1) for x in p[2:])))
    except OSError:
        pass
    if not rows:
        print(f"{label}: no probes")
        return

    def gap(bad):           # самый долгий кусок подряд, где bad(строка) — в секундах (от первой плохой до первой хорошей)
        best, start = 0.0, None
        for t, r in rows:
            if bad(r):
                start = t if start is None else start
            elif start is not None:
                best, start = max(best, t - start), None
        if start is not None:
            best = max(best, rows[-1][0] - start + 1.3)
        return best

    n = len(rows)
    new_ok = sum(r["a"] == "ok" for _, r in rows)
    old_ok = sum(r["a"] == "ok" or r["b"] == "ok" for _, r in rows)
    b_ok = sum(r["b"] == "ok" for _, r in rows)
    prog = sum(r["c"] == "nx" for _, r in rows)
    up = sum(r["c"] == "up" for _, r in rows)
    kinds = {}
    for _, r in rows:
        if r["a"] != "ok":
            kinds[r["a"]] = kinds.get(r["a"], 0) + 1
    last = rows[-1][1]
    print(f"{label}: probes={n} new_cfg_ok={new_ok} old_cfg_ok={old_ok} b_ok={b_ok} canary: program={prog} upstream={up} "
          f"new_cfg_gap={gap(lambda r: r['a'] != 'ok'):.1f}s old_cfg_gap={gap(lambda r: r['a'] != 'ok' and r['b'] != 'ok'):.1f}s "
          f"a_fail=[{','.join(f'{k}:{v}' for k, v in sorted(kinds.items()))}] now=a:{last['a']}/c:{last['c']}/b:{last['b']}")


if __name__ == "__main__":
    if sys.argv[1] == "sum":
        summary(sys.argv[2], float(sys.argv[3]), float(sys.argv[4]), sys.argv[5])
    else:
        probe(sys.argv[1], sys.argv[2], float(sys.argv[3]))
