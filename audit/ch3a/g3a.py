#!/usr/bin/env python3
"""ВРЕМЕННЫЙ стенд проверки Ч, часть 3а (1.27.0): вход SOCKS5 на настоящей новой установке кода dec0615 (основа — стенд
настоящих клиентов audit/p5c этапа 2.4: сеть «интернет» uout, «телефоны» ucl1 и ucl2 за одним NAT, сайт usite с SITE1 за
мёртвым выходом). Сценарии (шаг c5.sh ch3a):
  p21  куда может пользователь SOCKS5: служебные адреса облака (168.63.129.16, 169.254.169.254), шлюз Docker, адрес самого
       сервера — с правилом «Напрямую» к ним (подводный камень 25: облако и сети Docker закрыты клиентам до политики);
  p17  один логин держит связки UDP до предела программы (настоящие 16 384 и настоящий предел дескрипторов) — входит ли другой;
  p18  «телефоны» за одним NAT: пользователь в ucl1 открывает связки «с любого порта», чужой в ucl2 без логина шлёт поток
       датаграмм — сколько связок забрал чужой (счётчик маршрутизатора по адресу пользователя), сколько потоков пользователя
       сломано;
  p19  поток датаграмм к новым именам при молчащем DNS — память, сокеты, процессор настоящей программы, вход другого;
  p07  splice (Н27): тысячи соединений CONNECT от нескольких пользователей с данными в обе стороны, полузакрытием и обрывом
       посередине — хеши потоков побайтно;
  p09  долгое соединение через всё: 40 пользователей добавлены и удалены, пароль другого сменён, смена порта;
  p25  управляющее соединение по IPv4, датаграммы — на IPv6 сервера.
Итог — строки RESULT (PASS/FAIL/INFO). Удалить с веткой audit-tmp-ch3a-net."""
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.environ["C5_HERE"])
import c5  # noqa: E402
from c5 import (LOGS, S2, SDNS, OUT4, OUT6, USERS, pw, res, check, sh, api, port, peers, stats,  # noqa: E402
                prog_pid, rss_mb, cpu_secs, router_ns, leak_check)

HERE3 = os.path.dirname(os.path.abspath(__file__))


def fds():
    p = prog_pid()
    try:
        return len(os.listdir(f"/proc/{p}/fd")) if p else -1
    except OSError:
        return -1


def nofile():
    p = prog_pid()
    try:
        for ln in open(f"/proc/{p}/limits"):
            if ln.startswith("Max open files"):
                return " ".join(ln.split()[3:5])
    except OSError:
        pass
    return "?"


def py_ns(ns, code, *args, timeout=600, nofile_=None):
    """Код Python в сетевом пространстве (файл во временной папке — без -c с кавычками)."""
    f = os.path.join(LOGS, f"g3a-{abs(hash(code)) % 10**8}.py")
    open(f, "w").write(code)
    pre = ["prlimit", f"--nofile={nofile_}:{nofile_}", "--"] if nofile_ else []
    return sh(pre + ["ip", "netns", "exec", ns, "python3", f] + [str(a) for a in args], timeout=timeout)


CLIENT_LIB = r'''
import socket, struct, sys, time, os, threading, random, hashlib
def recvn(s, n):
    b = b""
    while len(b) < n:
        x = s.recv(n - len(b))
        if not x:
            raise ConnectionError("eof")
        b += x
    return b
def login(proxy, port, user, pw, bind=None, timeout=10):
    s = socket.socket(socket.AF_INET6 if ":" in proxy else socket.AF_INET); s.settimeout(timeout)
    if bind: s.bind((bind, 0))
    s.connect((proxy, port)); s.sendall(b"\x05\x01\x02")
    if recvn(s, 2) != b"\x05\x02": s.close(); return None
    s.sendall(bytes([1, len(user)]) + user.encode() + bytes([len(pw)]) + pw.encode())
    if recvn(s, 2) != b"\x01\x00": s.close(); return None
    return s
def connect(s, ip, port):
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(ip) + struct.pack(">H", port)); return recvn(s, 10)
def assoc(s, cport=0):
    s.sendall(b"\x05\x03\x00\x01" + bytes(4) + struct.pack(">H", cport)); r = recvn(s, 10)
    return r[1], socket.inet_ntoa(r[4:8]), struct.unpack(">H", r[8:10])[0]
def hdr(ip, port):
    return b"\x00\x00\x00\x01" + socket.inet_aton(ip) + struct.pack(">H", port)
'''


# ------------------------------------------------------------------ p21: куда может пользователь
def p21():
    a = api()
    hostip = sh(["sh", "-c", "ip -4 route get 1.1.1.1 | awk '{for (i = 1; i < NF; i++) if ($i == \"src\") print $(i + 1)}'"]).stdout.strip()
    pport = int(os.environ.get("PANEL_PORT", "0") or 0)
    rootw = sh(["curl", "-s", "-m", "4", "-o", "/dev/null", "-w", "%{http_code}", "http://168.63.129.16/?comp=versions"]).stdout
    rooti = sh(["curl", "-s", "-m", "4", "-o", "/dev/null", "-w", "%{http_code}", "-H", "Metadata:true",
                "http://169.254.169.254/metadata/instance?api-version=2021-02-01"]).stdout
    res(f"p21 from the machine itself (root): WireServer HTTP {rootw or '-'}, IMDS HTTP {rooti or '-'}")
    targets = [("WireServer 168.63.129.16:80", "168.63.129.16", 80, "closed"),
               ("IMDS 169.254.169.254:80", "169.254.169.254", 80, "closed"),
               (f"the Docker gateway 172.17.0.1:{pport} (the panel)", "172.17.0.1", pport, "closed"),
               (f"the server's own address :{pport} (the panel)", hostip, pport, "info")]
    lid = a.call("POST", "lists", {"kind": "manual", "source": "\n".join(f"{t[1]}/32" for t in targets), "name": "ch3a-p21"}).get("id")
    rt = (a.call("GET", "state") or {}).get("routing") or {}
    rules = rt.get("rules") or []
    r = a.call("PUT", "routing", {"default": rt.get("default"), "rules": [{"lists": [lid], "outbound": "direct"}] + rules})
    res(f"p21 a rule 'Direct' to them for every client: {'ok' if 'http_error' not in r else str(r)[:160]}")
    time.sleep(8)
    p = port()
    code = CLIENT_LIB + r'''
proxy, port, user, pw, ip, dport = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5], int(sys.argv[6])
try:
    s = login(proxy, port, user, pw, bind="192.0.2.41", timeout=14)
    r = connect(s, ip, dport)
    if r[1] != 0:
        print(f"REP{r[1]:02x}")
    else:
        s.settimeout(4); s.sendall(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n")
        try:
            d = s.recv(200); print("CONNECTED " + (d[:12].decode("latin-1").split("\r")[0] if d else "no-bytes"))
        except socket.timeout:
            print("CONNECTED silent")
except Exception as e:
    print("ERR " + type(e).__name__)
'''
    for name, ip, dport, want in targets:
        if not ip or not dport:
            continue
        o = (py_ns("uout", code, OUT4, p, USERS["a"], pw("a"), ip, dport, timeout=40).stdout or "").strip()
        if want == "closed":
            check(f"p21 a SOCKS5 user to {name}, rule 'Direct': closed to clients (pitfall 25)", not o.startswith("CONNECTED"), o)
        else:
            res(f"p21 a SOCKS5 user to {name}, rule 'Direct': INFO {o}")
    r = a.call("PUT", "routing", {"default": rt.get("default"), "rules": rules})
    res(f"p21 routing back (the list goes with its rule): {'ok' if 'http_error' not in r else str(r)[:160]}")


# ------------------------------------------------------------------ p17: один логин и все места программы
def p17():
    p = port()
    flag = os.path.join(LOGS, "p17-release")
    for f in (flag, os.path.join(LOGS, "p17.out")):
        if os.path.exists(f):
            os.remove(f)
    code = CLIENT_LIB + r'''
proxy, port, user, pw, n, flag, outp = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], int(sys.argv[5]), sys.argv[6], sys.argv[7]
held, fails, t0 = [], {}, time.time()
binds = ["192.0.2.30"]
for i in range(n):
    try:
        s = login(proxy, port, user, pw, bind=binds[0], timeout=5)
        if s is None:
            fails["login"] = fails.get("login", 0) + 1
        else:
            rep, _, _ = assoc(s)
            if rep == 0:
                held.append(s)
            else:
                fails[f"rep{rep}"] = fails.get(f"rep{rep}", 0) + 1; s.close()
    except Exception as e:
        fails[type(e).__name__] = fails.get(type(e).__name__, 0) + 1
    if sum(fails.values()) > 200:
        break
open(outp, "w").write(f"HELD {len(held)} in {time.time() - t0:.1f}s fails {fails}\n")
while not os.path.exists(flag):
    time.sleep(0.5)
for s in held:
    s.close()
'''
    f = os.path.join(LOGS, "p17-holder.py")
    open(f, "w").write(code)
    pr = subprocess.Popen(["prlimit", "--nofile=60000:60000", "--", "ip", "netns", "exec", "uout", "python3", f, OUT4, str(p),
                           USERS["a"], pw("a"), "17000", flag, os.path.join(LOGS, "p17.out")],
                          stdout=subprocess.DEVNULL, stderr=open(os.path.join(LOGS, "p17-holder.err"), "w"))
    t0 = time.time()
    while time.time() - t0 < 300 and not os.path.exists(os.path.join(LOGS, "p17.out")):
        time.sleep(1)
    held = open(os.path.join(LOGS, "p17.out")).read().strip() if os.path.exists(os.path.join(LOGS, "p17.out")) else "none"
    s = stats()
    res(f"p17 user A from one address: {held}; the program: sessions {s.get('sessions')}, assocs {s.get('assocs')}, "
        f"limited {s.get('limited')}, rss {rss_mb()} MB, descriptors {fds()} (its limit {nofile()})")
    code2 = CLIENT_LIB + r'''
proxy, port, user, pw = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
out = []
for b in ("192.0.2.31", "192.0.2.32", "192.0.2.33"):
    t = time.time()
    try:
        s = login(proxy, port, user, pw, bind=b, timeout=5)
        out.append(("IN" if s else "REFUSED") + f"@{time.time() - t:.2f}s"); s and s.close()
    except Exception as e:
        out.append(type(e).__name__ + f"@{time.time() - t:.2f}s")
print(" ".join(out))
'''
    o = (py_ns("uout", code2, OUT4, p, USERS["b"], pw("b"), timeout=60).stdout or "").strip()
    full = "HELD 2048 " in held         # предел логина (решения Ч, часть 5, Ч3а.02)
    check("p17 user A is stopped at its own limit", full, held)
    check("p17 user B from other addresses while user A holds every place: gets in (one login can't take the whole proxy)",
          o.count("IN@") == 3, f"B: {o}; A {'holds its 2048' if full else 'is not at the limit'}")
    open(flag, "w").write("x")
    pr.wait(60)
    time.sleep(3)
    o2 = (py_ns("uout", code2, OUT4, p, USERS["b"], pw("b"), timeout=60).stdout or "").strip()
    res(f"p17 after A let go: B {o2}; the program rss {rss_mb()} MB, descriptors {fds()}")


# ------------------------------------------------------------------ p18: чужой за тем же NAT
def p18():
    p = port()
    pr = peers()
    ua = pr.get(USERS["a"])
    t = ("table inet c5p18 {\n  counter ua {}\n  chain pre {\n    type filter hook prerouting priority -300; policy accept;\n"
         f"    ip saddr {ua} ip daddr {S2} udp dport 17 counter name ua\n  }}\n}}\n")
    sh(router_ns() + ["nft", "delete", "table", "inet", "c5p18"])
    sh(router_ns() + ["nft", "-f", "-"], inp=t)
    spray = CLIENT_LIB + r'''
proxy, port, secs, rate = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), int(sys.argv[4])
socks_ = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(64)]
for x in socks_:
    x.bind(("0.0.0.0", 0)); x.setblocking(False)
end, n, got = time.time() + secs, 0, 0
while time.time() < end:
    for x in socks_:
        x.sendto(hdr("203.0.113.81", 17) + b"stranger-" + str(n).encode() + b" ", (proxy, port)); n += 1
        try:
            while True:
                d = x.recv(2048)
                if b"stranger-" in d: got += 1
        except BlockingIOError:
            pass
    time.sleep(64 / rate)
print(f"SPRAY sent {n} got_back {got}")
'''
    flows = CLIENT_LIB + r'''
proxy, port, user, pw, nflows = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], int(sys.argv[5])
ok = bad = 0
gaps = []
for i in range(nflows):
    try:
        s = login(proxy, port, user, pw, timeout=8)
        rep, ba, bp = assoc(s, 0)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("0.0.0.0", 0)); u.settimeout(1.5)
        t = time.time()
        u.sendto(hdr("203.0.113.81", 17) + f"user-{i} ".encode(), (proxy if ba == "0.0.0.0" else ba, bp))
        try:
            d = u.recv(2048); ok += f"user-{i}".encode() in d
        except socket.timeout:
            bad += 1
        u.close(); s.close()
    except Exception as e:
        bad += 1
    time.sleep(0.05)
print(f"FLOWS ok {ok} broken {bad}")
'''
    c0 = c5.out(router_ns() + ["nft", "-j", "list", "counter", "inet", "c5p18", "ua"])
    sp = subprocess.Popen(["ip", "netns", "exec", "ucl2", "python3", "-c", spray, OUT4, str(p), "40", "3000"],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(1)
    fl = py_ns("ucl1", flows, OUT4, p, USERS["a"], pw("a"), 200, timeout=120)
    so, _ = sp.communicate(timeout=90)
    s = stats()
    r = sh(router_ns() + ["nft", "-j", "list", "counter", "inet", "c5p18", "ua"])
    try:
        n_ua = json.loads(r.stdout)["nftables"][1]["counter"]["packets"]
    except (ValueError, KeyError, IndexError):
        n_ua = -1
    fo = (fl.stdout or "").strip()
    stg = so.strip()
    got_back = int(stg.split("got_back")[1]) if "got_back" in stg else -1
    check("p18 a stranger without a login behind the same NAT gets nothing through the user's associations",
          got_back == 0, f"stranger: {stg}; user A's flows from the phone ucl1: {fo}; datagrams from A's address to the echo at "
          f"the router: {n_ua} (A sent 200); udp_drop {s.get('udp_drop')}, udp_ambiguous {s.get('udp_ambiguous')}")
    sh(router_ns() + ["nft", "delete", "table", "inet", "c5p18"])


# ------------------------------------------------------------------ p19: имена при молчащем DNS
def p19():
    p = port()
    sh(["nft", "add", "table", "inet", "c5p19"], ns="usite")
    sh(["nft", "add", "chain", "inet", "c5p19", "i", "{ type filter hook input priority -5; policy accept; }"], ns="usite")
    sh(["nft", "add", "rule", "inet", "c5p19", "i", "ip", "daddr", SDNS, "meta", "l4proto", "{", "tcp,", "udp", "}", "th",
        "dport", "53", "drop"], ns="usite")
    flood = CLIENT_LIB + r'''
proxy, port, user, pw, rate, secs = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], int(sys.argv[5]), float(sys.argv[6])
s = login(proxy, port, user, pw, bind="192.0.2.42")
rep, ba, bp = assoc(s, 0)
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("192.0.2.42", 0))
n, end = 0, time.time() + secs
tag = os.urandom(3).hex()
while time.time() < end:
    for _ in range(rate // 50):
        nm = f"n{n}-{tag}.flood.test".encode(); n += 1
        u.sendto(b"\x00\x00\x00\x03" + bytes([len(nm)]) + nm + struct.pack(">H", 80) + b"x" * 16, (proxy, bp))
    time.sleep(0.02)
print(f"FLOOD sent {n}")
time.sleep(1)
s.close()
'''
    r0, f0, c0 = rss_mb(), fds(), cpu_secs()
    fp = subprocess.Popen(["ip", "netns", "exec", "uout", "python3", "-c", flood, OUT4, str(p), USERS["c"], pw("c"), "4000", "15"],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    peak_r, peak_f, logins = r0 or 0, f0, []
    code_b = CLIENT_LIB + r'''
t = time.time()
try:
    s = login(sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], bind="192.0.2.43", timeout=8); print(f"IN {time.time() - t:.2f}"); s and s.close()
except Exception as e:
    print(f"{type(e).__name__} {time.time() - t:.2f}")
'''
    t0 = time.time()
    while fp.poll() is None and time.time() - t0 < 60:
        peak_r, peak_f = max(peak_r, rss_mb() or 0), max(peak_f, fds())
        logins.append((py_ns("uout", code_b, OUT4, p, USERS["b"], pw("b"), timeout=20).stdout or "").strip())
        time.sleep(1)
    fo, _ = fp.communicate(timeout=30)
    time.sleep(8)
    res(f"p19 {fo.strip()} names in 15 s (4000 a second) with the DNS servers silent: the program rss {r0} -> peak {peak_r} -> "
        f"{rss_mb()} MB after, descriptors {f0} -> peak {peak_f} -> {fds()} (limit {nofile()}), cpu {round(cpu_secs() - c0, 1)} s; "
        f"user B logins meanwhile: {logins[:15]}")
    check("p19 the program's memory does not grow by more than 50 MB from one user's names", peak_r - (r0 or 0) <= 50,
          f"+{round(peak_r - (r0 or 0), 1)} MB")
    sh(["nft", "delete", "table", "inet", "c5p19"], ns="usite")


# ------------------------------------------------------------------ p07: splice побайтно
STREAM_SRV = r'''
import hashlib, random, socket, sys, threading
ip, port = sys.argv[1], int(sys.argv[2])
ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind((ip, port)); ls.listen(4096)
def one(c):
    try:
        f = c.makefile("rb")
        seed, down, up = f.readline().split()
        rnd = random.Random(seed.decode()); data = rnd.randbytes(int(down))
        h = hashlib.sha256()
        left = int(up)
        tx = threading.Thread(target=c.sendall, args=(data,), daemon=True)
        tx.start()                      # отдача и приём вместе: иначе 2 МБ туда и 500 КБ обратно встали бы
        while left > 0:
            d = f.read(min(65536, left))
            if not d: break
            h.update(d); left -= len(d)
        tx.join()
        c.sendall(("\nUP " + h.hexdigest() + "\n").encode())
        c.shutdown(socket.SHUT_WR)
        c.recv(1)
    except OSError:
        pass
    finally:
        c.close()
while True:
    c, _ = ls.accept()
    threading.Thread(target=one, args=(c,), daemon=True).start()
'''


def p07():
    p = port()
    f = os.path.join(LOGS, "streamsrv.py")
    open(f, "w").write(STREAM_SRV)
    srv = subprocess.Popen(["ip", "netns", "exec", "usite", "python3", f, S2, "8093"], stdout=subprocess.DEVNULL,
                           stderr=open(os.path.join(LOGS, "streamsrv.err"), "w"))
    time.sleep(1)
    code = CLIENT_LIB + r'''
proxy, port, total, conc = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
users = [(sys.argv[5 + 2 * i], sys.argv[6 + 2 * i]) for i in range((len(sys.argv) - 5) // 2)]
res = {"ok": 0, "bad": 0, "aborted": 0, "err": {}}
lock = threading.Lock(); sem = threading.Semaphore(conc)
def one(i):
    with sem:
        user, pw = users[i % len(users)]
        rnd = random.Random(i)
        down, up = rnd.choice((100, 3000, 65536, 300000, 2000000)), rnd.choice((0, 50, 70000, 500000))
        mode = rnd.choices(("full", "abort", "half"), (6, 2, 2))[0]
        seed = f"s{i}-{os.getpid()}"
        try:
            s = login(proxy, port, user, pw, bind=f"192.0.2.{2 + i % 20}", timeout=30)
            r = connect(s, "203.0.113.81", 8093)
            if r[1] != 0:
                raise ConnectionError(f"rep{r[1]}")
            s.sendall(f"{seed} {down} {up}\n".encode())
            if mode == "abort":
                got = s.recv(min(down, 30000))
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)); s.close()
                with lock: res["aborted"] += 1
                return
            want = random.Random(seed).randbytes(down)
            payload = random.Random(seed + "u").randbytes(up)
            if up:
                s.sendall(payload)
            if mode == "half":
                s.shutdown(socket.SHUT_WR)
            buf = b""
            while True:
                d = s.recv(65536)
                if not d: break
                buf += d
            okd = buf[:down] == want
            tail = buf[down:].decode("latin-1")
            oku = tail.strip() == "UP " + hashlib.sha256(payload).hexdigest()
            with lock:
                if okd and oku: res["ok"] += 1
                else:
                    res["bad"] += 1
                    print(f"BAD i={i} user={user} down={down} up={up} mode={mode} got={len(buf)} okd={okd} oku={oku}", flush=True)
            s.close()
        except Exception as e:
            with lock: res["err"][type(e).__name__ + str(e)[:20]] = res["err"].get(type(e).__name__ + str(e)[:20], 0) + 1
ts = [threading.Thread(target=one, args=(i,)) for i in range(total)]
t0 = time.time()
for t in ts: t.start()
for t in ts: t.join()
print(f"SPLICE {res} in {time.time() - t0:.1f}s")
'''
    users = []
    for k in ("a", "b", "c", "d"):
        users += [USERS[k], pw(k)]
    s0 = stats()
    o = py_ns("uout", code, OUT4, p, 3000, 150, *users, timeout=900, nofile_=20000)
    lines = (o.stdout or "").strip().splitlines()
    summ = next((x for x in lines if x.startswith("SPLICE")), "none: " + (o.stderr or "")[-200:])
    bads = [x for x in lines if x.startswith("BAD")]
    s1 = stats()
    check("p07 3000 CONNECTs of four users through os.splice, data both ways, half-closes and resets midway: every stream "
          "byte-exact", not bads and "'ok': 0" not in summ, f"{summ}; pipes {s1.get('pipes')} free {s1.get('pipes_free')}; "
          + "; ".join(bads[:5]))
    srv.terminate()


# ------------------------------------------------------------------ p09: долгое соединение через всё
def p09():
    a = api()
    p0 = port()
    code = CLIENT_LIB + r'''
proxy, port, user, pw, secs = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], float(sys.argv[5])
s = login(proxy, port, user, pw, bind="192.0.2.44", timeout=10)
r = connect(s, "203.0.113.81", 8091)
s.settimeout(5); recvn(s, 5)
end, n, bad = time.time() + secs, 0, []
while time.time() < end:
    n += 1
    try:
        t = time.time(); s.sendall(f"{n}\n".encode()); d = recvn(s, len(f"{n}\n"))
        if time.time() - t > 1: bad.append(f"slow{n}:{time.time() - t:.1f}")
    except Exception as e:
        print(f"LONG CUT after {n} at {time.time():.1f} {type(e).__name__}"); sys.exit()
    time.sleep(0.5)
print(f"LONG UP {n} lines, slow {bad[:5]}")
'''
    lp = subprocess.Popen(["ip", "netns", "exec", "uout", "python3", "-c", code, OUT4, str(p0), USERS["d"], pw("d"), "150"],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(3)
    pks = []
    for i in range(40):
        u = a.call("POST", "users", {"name": f"g3a-{i}", "proto": "socks"})
        pks.append(u.get("public_key"))
    time.sleep(10)
    for pk in pks:
        if pk:
            a.call("DELETE", f"users/{pk}")
    pkb = json.load(open(os.path.join(LOGS, "pks.json"))).get(USERS["b"])
    r1 = a.call("POST", f"socks-password/{pkb}", {"password": pw("b") + "x"})
    time.sleep(5)
    a.call("POST", f"socks-password/{pkb}", {"password": pw("b")})
    newp = p0 + 7 if p0 < 9990 else p0 - 7
    r2 = a.call("PUT", "server", {"socks": {"port": newp, "confirm": True}})
    t0 = time.time()
    while time.time() - t0 < 90 and newp not in (stats().get("tcp") or []):
        time.sleep(1)
    res(f"p09 port {p0} -> {newp}: the program listens on {stats().get('tcp')} after {round(time.time() - t0)}s ({str(r2)[:100]}); "
        f"new password of B {'ok' if 'login' in r1 else str(r1)[:80]}")
    lo, le = lp.communicate(timeout=200)
    check("p09 one long connection through 40 users added and removed, another's password changed twice and a port change: "
          "never cut", "LONG UP" in lo, (lo or le).strip()[-300:])
    r3 = a.call("PUT", "server", {"socks": {"port": p0, "confirm": True}})
    t0 = time.time()
    while time.time() - t0 < 90 and p0 not in (stats().get("tcp") or []):
        time.sleep(1)
    res(f"p09 the port back to {p0}: {stats().get('tcp')}")


# ------------------------------------------------------------------ p25: TCP по IPv4, датаграммы на IPv6
def p25():
    p = port()
    code = CLIENT_LIB + r'''
proxy4, proxy6, port, user, pw = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5]
s = login(proxy4, port, user, pw, bind="192.0.2.45")
rep, ba, bp = assoc(s, 0)
u = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); u.bind(("2001:db8:e2e::5", 0)); u.settimeout(2)
u.sendto(hdr("203.0.113.81", 17) + b"v6dgram ", (proxy6, bp))
try:
    print("ANSWER " + u.recv(2048)[10:20].decode("latin-1"))
except socket.timeout:
    print("NO ANSWER")
'''
    o = (py_ns("uout", code, OUT4, OUT6, p, USERS["a"], pw("a"), timeout=40).stdout or "").strip()
    s = stats()
    res(f"p25 the control connection over IPv4, datagrams to the server's IPv6: INFO {o} (udp_drop {s.get('udp_drop')})")


# ------------------------------------------------------------------ p26: два телефона «всё через прокси» за одним NAT (Ч6.09)
PHONE = CLIENT_LIB + r'''
proxy, port, user, pw, tag, nflows, every = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5], int(sys.argv[6]), float(sys.argv[7])
res = {"ok": 0, "lost": 0, "refused": 0, "err": {}}; slow = []; lock = threading.Lock()
def flow(i):
    k = "ok"
    try:
        t = time.time()
        s = login(proxy, port, user, pw, timeout=10)
        rep, ba, bp = assoc(s, 0)
        slow.append(time.time() - t)
        if rep: raise ConnectionError(f"rep{rep}")
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(3)
        for j in range(12 if i % 5 == 0 else 1):          # каждый пятый поток — долгий: датаграмма раз в 0,5 с
            u.sendto(hdr("203.0.113.81", 17) + f"{tag}-{i}-{j} ".encode(), (proxy, bp))
            d = u.recv(2048)
            if f"{tag}-{i}-{j}".encode() not in d: raise ConnectionError("foreign answer")
            if i % 5 == 0: time.sleep(0.5)
        u.close(); s.close()
    except socket.timeout:
        k = "lost"
    except Exception as e:
        k = "refused"; res["err"][str(e)[:30]] = res["err"].get(str(e)[:30], 0) + 1
    with lock: res[k] += 1
ts = []
for i in range(nflows):
    ts.append(threading.Thread(target=flow, args=(i,))); ts[-1].start(); time.sleep(every)
for t in ts: t.join()
slow.sort()
print(f"PHONE {tag} {res} answer to UDP ASSOCIATE: median {slow[len(slow) // 2]:.2f}s worst {slow[-1]:.2f}s")
'''


def p26():
    p = port()
    a = api()
    for n in ("1", "2"):
        sh(["tc", "qdisc", "replace", "dev", f"ul{n}", "root", "netem", "delay", "30ms", "25ms"], ns="uout")
        sh(["tc", "qdisc", "replace", "dev", f"ulc{n}", "root", "netem", "delay", "30ms", "25ms"], ns=f"ucl{n}")
    f = os.path.join(LOGS, "phone.py")
    open(f, "w").write(PHONE)
    echo = os.path.join(LOGS, "echo-s2.log")

    def both(ta, tb):
        s0 = stats()
        ps = [subprocess.Popen(["ip", "netns", "exec", ns, "python3", f, OUT4, str(p), USERS[k], pw(k), t, "120", "0.12"],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
              for ns, k, t in (("ucl1", "a", ta), ("ucl2", "b", tb))]
        o = [x.communicate(timeout=240) for x in ps]
        s1 = stats()
        d = {k: (s1.get(k) or 0) - (s0.get(k) or 0) for k in ("udp_ambiguous", "turned", "turn_late", "udp_drop")}
        return [(x[0].strip() or x[1][-200:]) for x in o], d

    o, d = both("pA", "pB")
    check("p26 two phones behind one NAT, 120 UDP flows each with jitter: every flow of both answered",
          all("'ok': 120" in x for x in o), f"{o}; {d}")
    pks = json.load(open(os.path.join(LOGS, "pks.json")))
    import urllib.parse
    rb = a.call("PUT", "clients/" + urllib.parse.quote(pks[USERS["b"]], safe=""), {"outbound": "block", "rules_mode": "custom", "rules": []})
    time.sleep(8)
    o, d = both("qA", "qB")
    n = sum(1 for ln in open(echo) if "qB-" in ln)
    na = sum(1 for ln in open(echo) if "qA-" in ln)
    check("p26 the same with the second login on Block: not one of its datagrams at the site (never through the first login)",
          n == 0 and na >= 120, f"qB lines at the echo {n}, qA lines {na}; {o}; {d}; {str(rb)[:60]}")
    check("p26 ... and the first login's flows are all answered", "'ok': 120" in o[0], o[0])
    a.call("PUT", "clients/" + urllib.parse.quote(pks[USERS["b"]], safe=""), {"outbound": "inherit", "rules_mode": "inherit"})
    for n in ("1", "2"):
        sh(["tc", "qdisc", "del", "dev", f"ul{n}", "root"], ns="uout")
        sh(["tc", "qdisc", "del", "dev", f"ulc{n}", "root"], ns=f"ucl{n}")
    time.sleep(6)


# ------------------------------------------------------------------ p27: дескрипторы программы кончились (Ч3а.06)
def p27():
    p, a = port(), api()
    u = a.call("POST", "users", {"name": "g3a-fd", "proto": "socks"})
    lg, pw_, pk = u.get("login"), u.get("password"), u.get("public_key")
    pid = prog_pid()
    was = nofile().split()
    lim = fds() + 120
    r = sh(["prlimit", "--pid", str(pid), f"--nofile={lim}:{was[1] if len(was) > 1 else lim}"])
    res(f"p27 the program's descriptors {fds()}, its limit now {nofile()} {r.stderr.strip()[:80]}")
    code = CLIENT_LIB + r'''
proxy, port, user, pw = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
held = []
for i in range(200):
    try:
        s = login(proxy, port, user, pw, bind="192.0.2.46", timeout=1.5)
        if s is None or assoc(s)[0] != 0: break
        held.append(s)
    except Exception as e:
        print("STOP", i, type(e).__name__, flush=True); break
extra = []
for i in range(20):
    s = socket.socket(); s.bind(("192.0.2.46", 0)); s.settimeout(2)
    try: s.connect((proxy, port)); extra.append(s)
    except OSError: pass
print("HELD", len(held), f"{time.time():.2f}", flush=True)
held[0].settimeout(60)
try: x = held[0].recv(1)
except OSError as e: x = type(e).__name__
print("CUT", x, f"{time.time():.2f}", flush=True)
'''
    f = os.path.join(LOGS, "p27.py")
    open(f, "w").write(code)
    h = subprocess.Popen(["ip", "netns", "exec", "uout", "python3", f, OUT4, str(p), str(lg), str(pw_)], stdout=subprocess.PIPE, text=True)
    line = ""
    while "HELD" not in line and h.poll() is None:
        line = h.stdout.readline()
    c0, t0 = cpu_secs(), time.time()
    time.sleep(5)
    used = (cpu_secs() - c0) / (time.time() - t0)
    s = stats()
    check("p27 the program is out of descriptors: its processor is idle and it answers the panel",
          used < 0.1 and s.get("ok") is True and (s.get("fd_full") or 0) > 0,
          f"{line.strip()}; cpu {round(100 * used)} %, descriptors {fds()} of {lim}, fd_full {s.get('fd_full')}, limited {s.get('limited')}")
    t = time.time()
    r = a.call("DELETE", f"users/{pk}")
    took = round(time.time() - t, 2)
    out_ = h.communicate(timeout=70)[0].strip().splitlines()
    cut = next((x for x in out_ if x.startswith("CUT")), "none")
    dt = round(float(cut.split()[-1]) - t, 2) if cut != "none" else None
    check("p27 the user deleted in the panel is cut at once", dt is not None and dt < 3 and "Reset" in cut, f"{cut} -> {dt}s; the panel answered in {took}s {str(r)[:60]}")
    code2 = CLIENT_LIB + r'''
t = time.time()
try:
    s = login(sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], bind="192.0.2.47", timeout=8); print(f"IN {time.time() - t:.2f}" if s else "REFUSED")
except Exception as e:
    print(type(e).__name__)
'''
    o = (py_ns("uout", code2, OUT4, p, USERS["b"], pw("b"), timeout=30).stdout or "").strip()
    check("p27 and the others get in again", o.startswith("IN"), o)
    sh(["prlimit", "--pid", str(pid), "--nofile=" + (f"{was[0]}:{was[1]}" if len(was) > 1 else "65536:65536")])
    res(f"p27 the limit back: {nofile()}")


if __name__ == "__main__":
    only = os.environ.get("G3A_ONLY", "")
    for name, fn in (("p21", p21), ("p18", p18), ("p07", p07), ("p09", p09), ("p25", p25), ("p26", p26), ("p19", p19),
                     ("p27", p27), ("p17", p17)):
        if only and name not in only.split(","):
            continue
        t = time.time()
        try:
            fn()
        except Exception as e:  # noqa: BLE001
            res(f"{name}: FAIL the stand itself: {type(e).__name__} {str(e)[:200]}")
        res(f"{name}: took {round(time.time() - t)}s")
        leak_check(name)
