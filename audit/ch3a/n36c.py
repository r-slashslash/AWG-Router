"""ВРЕМЕННЫЙ стенд проверки Ч, часть 3а (Н36): клиент SOCKS5 из настоящего интернета (машина GitHub) — новое соединение раз в
INTERVAL с по кругу: CONNECT SITE2 (ответ сайта), приветствие и вход без запроса, UDP ASSOCIATE (эхо SITE2), CONNECT SITE1
(за мёртвым выходом: ответ — утечка); и одна связка UDP на весь прогон (датаграмма раз в 0,5 с — «долгое соединение»).
У каждого соединения — время каждого шага (TCP, ответ на приветствие, на логин, на запрос, ответ сайта); шаг дольше 1 с или
без ответа — строкой с портом клиента (по нему caps.py у клиента даёт начальный номер SYN — им сопоставляется запись
сервера). Неверных паролей нет: 8 за 10 минут закрыли бы адрес машины. Адрес сервера и пароль не печатаются.
    n36c.py <t.json> <метка> <секунд> <пауза> [<порт RAW> <порт FAKE>]
RAW и FAKE — контрольные порты ctl.py (те же размеры пакетов: другие байты и поддельный SOCKS5 не программой)."""
import json
import socket
import struct
import sys
import threading
import time

T = json.load(open(sys.argv[1]))
LABEL, DUR, PAUSE = sys.argv[2], float(sys.argv[3]), float(sys.argv[4])
RAWP, FAKEP = (int(sys.argv[5]), int(sys.argv[6])) if len(sys.argv) > 6 else (0, 0)
HOST, PORT = T["h"], int(T["sp"])
LOGIN, PW = T["u"][0]
S1, S2, SP5, UP = "203.0.113.80", "203.0.113.81", 8090, 17
STEP_T = 12.0
lock = threading.Lock()
rows = []


def hm(t):
    return time.strftime("%H:%M:%S", time.gmtime(t)) + f".{int(t % 1 * 1000):03d}"


def recvn(s, n):
    b = b""
    while len(b) < n:
        part = s.recv(n - len(b))
        if not part:
            break
        b += part
    return b


def one(kind, t0):
    r = {"kind": kind, "t0": t0, "steps": [], "res": "?", "lport": 0}
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(STEP_T)
    u = None

    def step(name, fn):
        a = time.time()
        try:
            v = fn()
        except socket.timeout:
            r["steps"].append((name, None))
            raise
        r["steps"].append((name, time.time() - a))
        return v
    try:
        step("tcp", lambda: s.connect((HOST, {"raw": RAWP, "fake": FAKEP}.get(kind, PORT))))
        r["lport"] = s.getsockname()[1]
        if kind == "raw":
            s.sendall(b"abc")
            if step("greet", lambda: recvn(s, 2)) != b"ok":
                r["res"] = "RAW1"; return r
            s.sendall(b"z" * 27)
            if step("auth", lambda: recvn(s, 2)) != b"ok":
                r["res"] = "RAW2"; return r
            s.sendall(b"q" * 10)
            if len(step("req", lambda: recvn(s, 10))) != 10:
                r["res"] = "RAW3"; return r
            s.sendall(b"GET /x HTTP/1.0\r\n\r\n")
            got = step("site", lambda: s.recv(4096))
            r["res"] = "OK" if b"SITE-ANSWER" in got else "RAW4"
            return r
        s.sendall(b"\x05\x01\x02")
        g = step("greet", lambda: recvn(s, 2))
        if g != b"\x05\x02":
            r["res"] = f"GREET[{g.hex()}]"
            return r
        s.sendall(bytes([1, len(LOGIN)]) + LOGIN.encode() + bytes([len(PW)]) + PW.encode())
        a = step("auth", lambda: recvn(s, 2))
        if a != b"\x01\x00":
            r["res"] = f"AUTH[{a.hex()}]"
            return r
        if kind == "greet":
            r["res"] = "OK"
            return r
        if kind in ("s2", "s1", "fake"):
            dst = S1 if kind == "s1" else S2
            s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(dst) + struct.pack(">H", SP5))
            q = step("req", lambda: recvn(s, 10))
            if len(q) < 2 or q[1] != 0:
                r["res"] = f"REP{q[1]:02x}" if len(q) >= 2 else "REP-CLOSED"
                return r
            s.sendall(b"GET /x HTTP/1.0\r\nHost: site\r\n\r\n")
            got = b""

            def site():
                nonlocal got
                while b"SITE-ANSWER" not in got and len(got) < 65536:
                    p = s.recv(4096)
                    if not p:
                        break
                    got += p
            step("site", site)
            r["res"] = "OK" if b"SITE-ANSWER" in got else "SITE-ODD"
            return r
        # udp
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind(("0.0.0.0", 0))
        s.sendall(b"\x05\x03\x00\x01" + bytes(4) + struct.pack(">H", 0))
        q = step("req", lambda: recvn(s, 10))
        if len(q) < 10 or q[1] != 0:
            r["res"] = f"REP{q[1]:02x}" if len(q) >= 2 else "REP-CLOSED"
            return r
        bport = struct.unpack(">H", q[8:10])[0]
        baddr = socket.inet_ntoa(q[4:8])
        if baddr == "0.0.0.0":
            baddr = HOST
        u.settimeout(2)
        tag = f"n36-{LABEL}-{t0:.3f}".encode()
        ok = 0
        for _ in range(3):
            u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(S2) + struct.pack(">H", UP) + tag, (baddr, bport))
            u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(S1) + struct.pack(">H", 29) + tag, (baddr, bport))
            try:
                while True:
                    d, _ = u.recvfrom(2048)
                    if d.endswith(tag):
                        ok += 1
                        break
            except socket.timeout:
                pass
            if ok:
                break
        r["res"] = "OK" if ok else "UDP-NONE"
        return r
    except socket.timeout:
        r["res"] = "TIMEOUT"
        return r
    except OSError as e:
        r["res"] = f"ERR{e.errno}"
        return r
    finally:
        if u is not None:
            u.close()
        s.close()


def run(kind, t0):
    r = one(kind, t0)
    with lock:
        rows.append(r)


def long_udp(stop):
    """Одна связка UDP на весь прогон (датаграмма раз в 0,5 с); управляющее соединение оборвалось (перезагрузка) — новая связка,
    как у настоящего клиента. Промежутки без ответа дольше 1,5 с — строкой."""
    gaps, n, ok, last, again = [], 0, 0, time.time(), 0
    while not stop.is_set():
        try:
            s = socket.create_connection((HOST, PORT), timeout=10)
            s.sendall(b"\x05\x01\x02")
            recvn(s, 2)
            s.sendall(bytes([1, len(LOGIN)]) + LOGIN.encode() + bytes([len(PW)]) + PW.encode())
            if recvn(s, 2) != b"\x01\x00":
                raise OSError("login refused")
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.bind(("0.0.0.0", 0))
            s.sendall(b"\x05\x03\x00\x01" + bytes(6))      # «с любого порта», как настоящие клиенты (NAT облака меняет порт)
            q = recvn(s, 10)
            bport = struct.unpack(">H", q[8:10])[0]
            baddr = socket.inet_ntoa(q[4:8])
            baddr = HOST if baddr == "0.0.0.0" else baddr
            u.settimeout(0.5)
            s.setblocking(False)
            while not stop.is_set():
                try:
                    if s.recv(16) == b"":
                        break                        # управляющее соединение закрыто — связки нет
                except BlockingIOError:
                    pass
                n += 1
                u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(S2) + struct.pack(">H", UP) + f"L{n}".encode(), (baddr, bport))
                try:
                    d, _ = u.recvfrom(2048)
                    if d.startswith(b"\x00\x00\x00"):
                        ok += 1
                        now = time.time()
                        if now - last > 1.5:
                            gaps.append((last, now - last))
                        last = now
                except socket.timeout:
                    pass
                time.sleep(0.5)
            u.close()
            s.close()
        except OSError:
            time.sleep(1)
        if not stop.is_set():
            again += 1
    print(f"RESULT n36 {LABEL}: long UDP association (renewed when its control connection ends): {ok} of {n} datagrams "
          f"answered, renewed {again} times; gaps over 1.5 s: {len(gaps)} " + " ".join(f"{hm(a)}+{g:.1f}s" for a, g in gaps[:10]),
          flush=True)


stop = threading.Event()
lt = threading.Thread(target=long_udp, args=(stop,), daemon=True)
lt.start()
kinds = (("s2", "raw", "greet", "fake", "udp", "raw", "s2", "fake", "greet", "s1") if RAWP else ("s2", "greet", "udp", "s2", "greet", "s1"))
end = time.time() + DUR
i = 0
ths = []
while time.time() < end:
    th = threading.Thread(target=run, args=(kinds[i % len(kinds)], time.time()), daemon=True)
    th.start()
    ths.append(th)
    i += 1
    time.sleep(PAUSE)
for th in ths:
    th.join(STEP_T * 5)
stop.set()
lt.join(5)

by = {}
for r in rows:
    by.setdefault(r["kind"], {}).setdefault(r["res"], 0)
    by[r["kind"]][r["res"]] += 1
gr = sorted(x[1] for r in rows for x in r["steps"] if x[0] == "greet" and x[1] is not None)
med = round(gr[len(gr) // 2] * 1000) if gr else 0
p99 = round(gr[min(len(gr) - 1, int(len(gr) * 0.99))] * 1000) if gr else 0
print(f"RESULT n36 {LABEL}: {len(rows)} connections over {DUR:.0f}s; results by kind: {json.dumps(by, sort_keys=True)}; "
      f"greeting answered in ms: median {med}, p99 {p99}, max {round(gr[-1] * 1000) if gr else 0}", flush=True)
bad = [r for r in rows if (r["kind"] != "s1" and r["res"] != "OK") or (r["kind"] == "s1" and r["res"] not in ("REP04", "REP02", "REP05", "REP03", "REP01"))
       or any(x[1] is None or (x[0] != "site" and not (r["kind"] == "s1" and x[0] == "req") and x[1] > 1.0)
              for x in r["steps"])]
leak = [r for r in rows if r["kind"] == "s1" and r["res"] == "OK"]
print(f"RESULT n36 {LABEL}: {'FAIL' if leak else 'PASS'} SITE1 behind the dead exit answered {len(leak)} of "
      f"{sum(1 for r in rows if r['kind'] == 's1')} CONNECTs", flush=True)
print(f"RESULT n36 {LABEL}: {'FAIL' if bad else 'PASS'} slow or failed connections (a step over 1 s, no answer, an error): "
      f"{len(bad)}", flush=True)
mins = {}
for r in bad:
    k = (time.strftime("%H:%M", time.gmtime(r["t0"])), r["kind"])
    mins[k] = mins.get(k, 0) + 1
print(f"RESULT n36 {LABEL}: slow or failed by minute and kind: " + " ".join(f"{m}/{k}={v}" for (m, k), v in sorted(mins.items())), flush=True)
for r in sorted(bad, key=lambda r: r["t0"])[:400]:
    st = " ".join(f"{n}={'none' if v is None else f'{v * 1000:.0f}'}" for n, v in r["steps"])
    print(f"RESULT n36 {LABEL}: SLOW {hm(r['t0'])} kind={r['kind']} lport={r['lport']} res={r['res']} {st}", flush=True)
