#!/usr/bin/env python3
"""ВРЕМЕННЫЙ стенд проверки Ш, часть 2 (вход SOCKS5 на итоговом коде). Группы (шаг c5.sh sh2 <группа> <вид>):
  nat2   два телефона с настоящими hev и sing-box (сроки по умолчанию) за одним NAT, потери и дрожание; второй логин — «Блокировать»: его датаграмм у
         сайта быть не должно; вид — как NAT раздаёт порты: random, keep (сохраняет порт), block (512 портов на адрес, срок молчания 30 с);
  rst    сайт отдал всё и оборвал: что видит приложение через «Напрямую», свой выход, правило по доменам (посредник);
  fd2    дескрипторы программы кончились: живое соединение, смена порта, возвращение;
  acct2  учёт: сколько получил человек и сколько насчитала панель на каждом событии (выключить — включить, перезапуски, сброс правил);
  soak   час нагрузки: дескрипторы и память.
Итог — строки RESULT. Удалить с веткой audit-tmp-sh2-net."""
import json
import os
import subprocess
import sys
import time
import urllib.parse

H = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.environ["C5_HERE"], os.path.join(H, "..", "ch3b"), os.path.join(H, "..", "ch3a")]
import c5  # noqa: E402
import g3a  # noqa: E402
import g3b  # noqa: E402
from c5 import LOGS, MODE, OUT4, S2, USERS, api, check, port, pw, res, sh, stats  # noqa: E402

V = os.environ.get("G2V", "")
PASS = "Stand3b-pass"
run = g3b.run


def q(pk):
    return urllib.parse.quote(pk, safe="")


def popen(ns, code, *args):
    f = os.path.join(LOGS, f"g2-{abs(hash(code)) % 10**8}.py")
    open(f, "w").write(code)
    pre = ["ip", "netns", "exec", ns] if ns else []
    return subprocess.Popen(pre + ["python3", f, *map(str, args)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


# ================================================================================================ nat2
def nat2():
    a, p = api(), port()
    nat = {"random": "snat to 192.0.2.50 fully-random", "keep": "snat to 192.0.2.50",
           "block": "meta l4proto udp snat to 192.0.2.50:20000-20511"}[V]
    sh(["nft", "delete", "table", "ip", "c5nat"], ns="uout")
    r0 = sh(["nft", "-f", "-"], ns="uout", inp=f"""table ip c5nat {{
  chain post {{
    type nat hook postrouting priority 100; policy accept;
    ip saddr 10.77.0.0/16 oifname "uo1" {nat}
    ip saddr 10.77.0.0/16 oifname "uo1" snat to 192.0.2.50
  }}
}}
""")
    sh(["sysctl", "-w", "net.netfilter.nf_conntrack_udp_timeout=30", "net.netfilter.nf_conntrack_udp_timeout_stream=60"], ns="uout")
    for n in ("1", "2"):
        for ns, dev in (("uout", f"ul{n}"), (f"ucl{n}", f"ulc{n}")):
            sh(["tc", "qdisc", "replace", "dev", dev, "root", "netem", "delay", "40ms", "20ms", "loss", "3%"], ns=ns)
    pks = json.load(open(os.path.join(LOGS, "pks.json")))
    r = a.call("PUT", "clients/" + q(pks[USERS["b"]]), {"outbound": "block", "rules_mode": "custom", "rules": []})
    time.sleep(8)
    ta = c5.Tunnel("hev", "ucl1", USERS["a"], pw("a"), OUT4, p)
    tb = c5.Tunnel("sb", "ucl2", USERS["b"], pw("b"), OUT4, p)
    s0, secs = stats(), 1500
    ps = [subprocess.Popen(["ip", "netns", "exec", ns, "python3", H + "/app.py", t, S2, "17", str(secs), "1.5"],
                           stdout=subprocess.PIPE, text=True) for ns, t in (("ucl1", "nA"), ("ucl2", "nB"))]
    o = [x.communicate(timeout=secs + 120)[0].strip() for x in ps]
    s1 = stats()
    lines = [ln.split() for ln in open(os.path.join(LOGS, "echo-s2.log"))]
    nb = [x for x in lines if x[-1].startswith("nB-")]
    na = [x for x in lines if x[-1].startswith("nA-")]
    fl = {}
    for x in nb:
        fl.setdefault(x[-1].rsplit("-", 1)[0], []).append(float(x[0]))
    d = {k: (s1.get(k) or 0) - (s0.get(k) or 0) for k in ("udp_ambiguous", "turned", "turn_late", "udp_drop", "udp_out", "auth_ok", "own_port", "deaf")}
    for x in o:
        res(f"nat2 {V}: {x}")
    res(f"nat2 {V}: the program {d}; tunnels alive {ta.alive()} {tb.alive()}; api {str(r)[:50]}; nat {r0.returncode}")
    some = [(k, len(v)) for k, v in list(fl.items())[:8]]
    check(f"nat2 {V}: not one datagram of the blocked login at the site", not nb,
          f"{len(nb)} datagrams of {len(fl)} flows of B reached the site (A's: {len(na)}); {some}")


# ================================================================================================ nat3
def nat3():
    """Как nat2, но оба логина работают: A — «Напрямую», B — через свой выход SOCKS5 (у сайта — 198.51.100.2). Вид: <NAT>:<потери %>:<логинов>."""
    kind, loss, n, *more = V.split(":")
    up, _ = g3b.setup()
    a, p = g3b.A, port()
    nat = {"random": "snat to 192.0.2.50 fully-random", "keep": "snat to 192.0.2.50", "cgn": "meta l4proto udp snat to 192.0.2.50:20000-21999 fully-random"}[kind]
    sh(["nft", "delete", "table", "ip", "c5nat"], ns="uout")
    r0 = sh(["nft", "-f", "-"], ns="uout", inp=f"""table ip c5nat {{
  chain post {{
    type nat hook postrouting priority 100; policy accept;
    ip saddr 10.77.0.0/16 oifname "uo1" {nat}
    ip saddr 10.77.0.0/16 oifname "uo1" snat to 192.0.2.50
  }}
  chain shut {{
    type filter hook forward priority 0; policy accept;
    {f"udp dport {p + 1}-{p + 8} counter drop" if "shut" in more else ""}
  }}
}}
""")
    if "ufw" in more:       # файрвол сервера запрещает входящие: запасные порты открывает только правило панели
        run("ufw --force reset >/dev/null; ufw default deny incoming; ufw allow 22/tcp; ufw --force enable", 60)
        time.sleep(70)
        res("nat3 ufw: " + run("iptables -S INPUT | grep awgr-socks | tr '\\n' ';'").stdout)
    sh(["sysctl", "-w", "net.netfilter.nf_conntrack_udp_timeout=30", "net.netfilter.nf_conntrack_udp_timeout_stream=120"], ns="uout")
    for x in ("1", "2"):
        for ns, dev in (("uout", f"ul{x}"), (f"ucl{x}", f"ulc{x}")):
            sh(["tc", "qdisc", "replace", "dev", dev, "root", "netem", "delay", "40ms", "15ms", "loss", f"{loss}%"], ns=ns)
    pks = json.load(open(os.path.join(LOGS, "pks.json")))
    for k, o in (("a", "direct"), ("b", f"up:{up}")):
        a.call("PUT", "clients/" + q(pks[USERS[k]]), {"outbound": o, "rules_mode": "custom", "rules": []})
    time.sleep(15)
    os.environ["SB_UDP"] = "60s"
    t = [c5.Tunnel("hev", "ucl1", USERS["a"], pw("a"), OUT4, p)] + ([c5.Tunnel("sb", "ucl2", USERS["b"], pw("b"), OUT4, p)] if n == "2" else [])
    s0, secs = stats(), 1200
    ps = [subprocess.Popen(["ip", "netns", "exec", ns, "python3", H + "/app.py", tag, S2, "17", str(secs), "1.5"], stdout=subprocess.PIPE, text=True)
          for ns, tag in (("ucl1", "nA"), ("ucl2", "nB"))[:int(n)]]
    o = [x.communicate(timeout=secs + 120)[0].strip() for x in ps]
    s1 = stats()
    ex = g3b.EX
    cnt = {"nA": {}, "nB": {}}
    bad = {}
    for ln in open(os.path.join(LOGS, "echo-s2.log.src")):
        x = ln.split()
        tag = x[-1][:2]
        if tag not in cnt or len(x) < 3:
            continue
        via = "exit" if any(y == ex or y.startswith(ex + ":") for y in x) else "direct"
        cnt[tag][via] = cnt[tag].get(via, 0) + 1
        if (tag == "nA") == (via == "exit"):
            bad.setdefault(x[-1].rsplit("-", 1)[0], []).append(via)
    d = {k: (s1.get(k) or 0) - (s0.get(k) or 0) for k in ("udp_ambiguous", "turned", "turn_late", "udp_drop", "udp_out", "auth_ok", "own_port", "deaf")}
    fix = os.environ.get("SH2_VAR", "") or "as released"
    for x in o:
        res(f"nat3 {V} {fix}: {x}")
    res(f"nat3 {V} {fix}: the program {d}; tunnels alive {[x.alive() for x in t]}; nat {r0.returncode}; a line of the site's log: {ln.strip()[:120]}")
    check(f"nat3 {V} {fix}: no datagram from the other user's address", not bad and bool(cnt["nA"]),
          f"datagrams at the site by tag and way {cnt}; foreign {sum(map(len, bad.values()))} datagrams of {len(bad)} flows: {[(k, v[0], len(v)) for k, v in list(bad.items())[:6]]}")


# ================================================================================================ resv
TWO = """
import socket, struct, sys, time
host, port, dst, users = sys.argv[1], int(sys.argv[2]), sys.argv[3], [x.split(':') for x in sys.argv[4].split(',')]
def rd(s, n):
    b = b''
    while len(b) < n:
        x = s.recv(n - len(b))
        if not x: raise OSError('closed')
        b += x
    return b
S = []
try:
    for lg, pw in users:
        s = socket.create_connection((host, port), timeout=5)
        s.sendall(b'\\5\\1\\2' + bytes([1, len(lg)]) + lg.encode() + bytes([len(pw)]) + pw.encode()); rd(s, 4)
        s.sendall(b'\\5\\3\\0\\1' + bytes(6)); S.append((s, struct.unpack('!H', rd(s, 10)[8:])[0]))
    o = []
    for (s, p), (lg, _) in zip(S, users):
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(1.5); got = '-'
        for _ in range(3):
            u.sendto(b'\\0\\0\\0\\1' + socket.inet_aton(dst) + struct.pack('!H', 17) + lg.encode() + b'-resv', (host, p))
            try: u.recv(2048); got = 'ok'; break
            except OSError: pass
        o.append(f'{p}:{got}')
    print(' '.join(o))
except OSError as e: print('FAIL', e)
"""


def resv():
    """Запасные порты UDP на настоящей установке с ufw: кто слушает, чьи правила, порт WireGuard вписан из запасных, смена порта прокси на запасной,
    «Из локальной сети», перезапуск панели, выключатель."""
    a = g3b.A = api()
    p = port()
    us = ",".join(f"{USERS[k]}:{pw(k)}" for k in "abcd")
    two = lambda pr: popen("uout", TWO, OUT4, pr, S2, us).communicate(timeout=60)[0].strip()  # noqa: E731
    lis = lambda: sorted(int(x.split()[3].rsplit(":", 1)[1]) for x in run("ss -Hlnup | grep python3").stdout.splitlines())  # noqa: E731
    fw_ = lambda: run("iptables -S INPUT | grep awgr-socks | cut -c10-110 | tr '\\n' ';'").stdout  # noqa: E731

    def till(f, secs=45):
        t, x = time.time(), None
        while time.time() - t < secs:
            x = f()
            if x:
                return round(time.time() - t, 1)
            time.sleep(1)
        return None
    run("ufw --force reset >/dev/null; ufw default deny incoming; ufw allow 22/tcp; ufw --force enable", 60)
    time.sleep(70)
    g, s = two(p), stats()
    check("resv ufw denies incoming: four logins of one address, each on its own UDP port", g == " ".join(f"{p + i}:ok" for i in range(4)),
          f"{g}; the program listens on UDP {s.get('udp')}; INPUT {fw_()}")
    # порт WireGuard — из запасных
    a.call("PUT", "server", {"wg": {"on": True}, "confirm": True})
    wgp = lambda: ((a.call("GET", "server").get("wg") or {}).get("port"))  # noqa: E731
    time.sleep(25)
    w0, want = wgp(), p + 2
    r = a.call("PUT", "server", {"wg": {"port": want}, "confirm": True})
    ok = till(lambda: wgp() == want and want not in (stats().get("udp") or [want]) and
              (run(f"docker ps --format '{{{{.Ports}}}}' | grep ':{want}->'").stdout if MODE == "container" else
               run(f"wg show all listen-port 2>/dev/null | grep -w {want}; ss -Hlnu | grep ':{want} '").stdout), 60)
    check("resv the WireGuard server takes a port of the reserve at once", ok is not None, f"{w0} -> {want}: after {ok}s; api {str(r)[:120]}; {run('ss -Hlnup | grep :' + str(want)).stdout[:200]}")
    g = two(p)
    check("resv …and the logins go on past it", g == f"{p}:ok {p + 1}:ok {p + 4}:ok {p + 3}:ok", g)
    time.sleep(75)
    s = stats()
    check("resv …and it is not taken back", want not in (s.get("udp") or [want]) and f"{want}" not in fw_() and wgp() == want, f"UDP {s.get('udp')}; INPUT {fw_()}")
    run("docker restart awg-router-wg" if MODE == "container" else "systemctl restart awg-quick@awgw0 wg-quick@awgw0 2>/dev/null; true")
    time.sleep(8)
    res(f"resv the WireGuard server restarted: {run('docker ps --format {{.Names}}:{{.Ports}} | grep wg; ss -Hlnu | grep :' + str(want)).stdout[:200]}")
    # порт прокси — на запасной
    t0, new = time.time(), p + 5
    r = a.call("PUT", "server", {"socks": {"port": new}, "confirm": True})
    g3b.wport()
    ok = till(lambda: stats().get("tcp") == [new])
    time.sleep(12)
    g, s = two(new), stats()
    check("resv the proxy's port moved to one of its reserve", ok is not None and g == " ".join(f"{new + i}:ok" for i in range(4)),
          f"after {ok}s; {g}; UDP {s.get('udp')}; INPUT {fw_()}; api {str(r)[:80]}; events {g3b.events(t0)[:4]}")
    # одна «Из локальной сети»
    a.call("PUT", "server", {"socks": {"accept": {"internet": False, "local": True}}})
    time.sleep(3)
    r0 = run("nft list chain inet awgr_sport input").stdout
    knock = popen("uout", "import socket,sys\nfor q in range(int(sys.argv[2]), int(sys.argv[2]) + 9):\n u = socket.socket(2, 2); u.settimeout(.4); u.connect((sys.argv[1], q)); u.send(b'x')\n"
                  " try: u.recv(9)\n except ConnectionRefusedError: print(q, 'refused')\n except OSError: pass\nprint('done')", OUT4, new).communicate(timeout=30)[0].split("\n")
    check("resv only from the local network: the reserve is silent from outside too", two(new).startswith("FAIL") and "done" in knock[0], f"{two(new)}; {knock}; {' '.join(r0.split())[:400]}")
    a.call("PUT", "server", {"socks": {"accept": {"internet": True, "local": True}}})
    # перезапуск панели: программа та же, порты те же
    pid = c5.prog_pid()
    run("docker restart awg-router")
    time.sleep(45)
    g = two(new)
    check("resv the panel restarted: the same program, the same ports", c5.prog_pid() == pid and g == " ".join(f"{new + i}:ok" for i in range(4)), f"{g}; pid {pid} {c5.prog_pid()}; UDP {stats().get('udp')}")
    # программа упала
    run(f"kill -9 {c5.prog_pid()}")
    ok = till(lambda: len(stats().get("udp") or []) == 9)
    check("resv the program died: every port is back by itself", ok is not None, f"after {ok}s; {two(new)}")
    a = api()
    a.call("PUT", "server", {"socks": {"on": False}})
    time.sleep(15)
    left = [x for x in lis() if new <= x <= new + 8]
    check("resv switched off: no port, no rule", not left and not fw_().strip() and run("nft list table inet awgr_sport").returncode != 0, f"{left}; {fw_()}")
    a.call("PUT", "server", {"socks": {"on": True}})
    ok = till(lambda: stats().get("tcp") == [new] and len(stats().get("udp") or []) == 9, 60)
    check("resv switched on again", ok is not None, f"after {ok}s; {two(new)}; INPUT {fw_()}")
    run("ufw --force reset; ufw --force disable", 60)


# ================================================================================================ closed
FLOW = """
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect((sys.argv[1], 17)); t0 = time.time()
for i, t in enumerate([float(x) for x in sys.argv[3].split(',')]):
    time.sleep(max(0, t0 + t - time.time())); s.send(f"{sys.argv[2]}-{i} ".encode() + b"x" * 60)
"""


def closed():
    """Вход закрыл связку, не дождавшись датаграммы (так делает очередь Ч6.09): откроет ли программа новую или шлёт дальше без связки."""
    for kind in ("hev", "sb"):
        logp = f"{LOGS}/fake-{kind}.log"; prt = {"hev": 7771, "sb": 7772}[kind]
        f = subprocess.Popen(["python3", H + "/fakeproxy.py", OUT4, str(prt), logp])
        time.sleep(1)
        os.environ.update(HEV_UDP="60000", SB_UDP="5m")
        t = c5.Tunnel(kind, "ucl1" if kind == "hev" else "ucl2", "x", "y", OUT4, prt)
        sh(["ip", "netns", "exec", t.ns, "python3", "-c", FLOW, S2, kind, "0,1,5,10,20,40"], timeout=80)
        time.sleep(2)
        res(f"closed {kind}: " + " | ".join(x.split(" ", 1)[1] + " @" + str(round(float(x.split()[0]) % 1000, 1)) for x in open(logp).read().splitlines())[:1500])
        t.stop(); f.kill()


# ================================================================================================ rst
RSTSITE = r'''
import fcntl, socket, struct, sys, threading, time
ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind((sys.argv[1], int(sys.argv[2]))); ls.listen(64)
def one(c):
    b = c.recv(2000)
    c.sendall(b"HTTP/1.0 200 OK\r\nServer: x\r\n\r\n"); blob = b"z" * 50000
    for _ in range(60): c.sendall(blob)
    while struct.unpack("i", fcntl.ioctl(c, 0x5411, bytes(4)))[0]: time.sleep(0.02)
    if b"reset" in b: c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    c.close()
while True:
    c, _ = ls.accept(); threading.Thread(target=one, args=(c,), daemon=True).start()
'''
RSTAPP = g3a.CLIENT_LIB + r'''
proxy, port, user, pw, dst, dport, how, rate = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5], int(sys.argv[6]), sys.argv[7], float(sys.argv[8])
if proxy == "-": s = socket.create_connection((dst, dport))
else:
    s = login(proxy, port, user, pw); r = connect(s, dst, dport)
    if r[1]: print("REP", r[1]); sys.exit()
s.sendall(f"GET /{how} HTTP/1.0\r\nHost: site2.p5c\r\n\r\n".encode()); s.settimeout(45); n, t = 0, time.time()
while True:
    try: d = s.recv(16384)
    except OSError as e: end = type(e).__name__; break
    if not d: end = "EOF"; break
    n += len(d)
    if rate: time.sleep(len(d) / rate)
print(n, end, f"{time.time() - t:.1f}s")
'''


def rst():
    os.makedirs("/etc/netns/uexit", exist_ok=True)     # посредник даёт выходу имя: выход разрешает его сам
    open("/etc/netns/uexit/hosts", "w").write(f"127.0.0.1 localhost\n{S2} site2.p5c\n")
    up, dead = g3b.setup()
    a, p = g3b.A, port()
    x = popen("usite", RSTSITE, S2, 80)
    g3b.add("rst-d", "rst-d", "direct")
    g3b.add("rst-e", "rst-e", f"up:{up}")
    m = g3b.add("rst-m", "rst-m", f"up:{up}")
    lid = a.call("POST", "lists", {"kind": "domains", "source": "site2.p5c", "name": "rst-dom"}).get("id")
    r = a.call("PUT", "clients/" + q(m), {"outbound": f"up:{up}", "rules_mode": "custom", "rules": [{"lists": [lid], "outbound": "direct"}]})
    time.sleep(25)
    for who, what in (("-", "without a proxy"), ("rst-d", "Direct"), ("rst-e", "through an exit that is a SOCKS5 proxy (hev)"),
                      ("rst-m", "by a domain rule (the panel's own relay)")):
        for how, rate in (("reset", 0), ("reset", 300e3), ("fin", 0)):
            o = g3a.py_ns("uout", RSTAPP, OUT4 if who != "-" else "-", p, who, PASS, S2, 80, how, rate, timeout=80)
            res(f"rst {what}, the site {'resets' if how == 'reset' else 'ends normally'}, the app reads "
                f"{'at 300 KB/s' if rate else 'at full speed'}: INFO {(o.stdout or o.stderr).strip()[-120:]}")
    res(f"rst api {str(r)[:80]}; list {lid}")
    x.kill()


# ================================================================================================ fd2
STUCK = g3a.CLIENT_LIB + r'''
proxy, port, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]); held = []
for i in range(n):
    try:
        s = login(proxy, port, sys.argv[4], sys.argv[5], bind="192.0.2.%d" % (20 + i % 8), timeout=3)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        if connect(s, "203.0.113.81", 8095)[1]: break
        s.sendall(b"BULKstuck\n"); held.append(s)
    except Exception as e: print("STOP", i, type(e).__name__, flush=True); break
print("HELD", len(held), flush=True)
time.sleep(float(sys.argv[6]))
for s in held: s.close()
print("RELEASED", flush=True); time.sleep(1)
'''


def fd2():
    g3b.setup()
    a, p = g3b.A, port()
    g3b.add("fd-bad", "fd-bad", "direct")
    g3b.add("fd-good", "fd-good", "direct")
    time.sleep(12)
    _, long_ = g3b.cl("long", "fd-good", f"{S2}:8095", 260, 0, "GOOD", bind="192.0.2.47")
    _, u = g3b.cl("uflow", "fd-good", f"{S2}:8096", 260, 0.05, "GOODU", bind="192.0.2.48")
    time.sleep(5)
    pid, was = c5.prog_pid(), g3a.nofile().split()
    lim = g3a.fds() + 600
    sh(["prlimit", "--pid", str(pid), f"--nofile={lim}:{was[1]}"])
    t0 = time.time()
    st = popen("uout", STUCK, OUT4, p, 400, "fd-bad", PASS, 120)
    o = []
    while time.time() - t0 < 60 and not any("HELD" in x for x in o):
        o.append(st.stdout.readline().strip())
    t1 = time.time()
    time.sleep(20)
    s = stats()
    gaps = [(round(x - t1, 1), y) for x, y in g3b.rows(long_, t0)]
    res(f"fd2 the program's descriptors {g3a.fds()} of {lim} (its own limit {was}); {o}; pipes {s.get('pipes')} free {s.get('pipes_free')} "
        f"fd_full {s.get('fd_full')}")
    check("fd2 at the limit: an open connection of another user goes on", not any(y.startswith(("GAP", "END")) for _, y in gaps), str(gaps[:5]))
    v = g3b.view()
    res(f"fd2 at the limit the panel says running={v.get('running')} listening={v.get('listening')}; events {g3b.events(t0)[:5]}")
    new = p + 11 if p < 9900 else p - 11
    t2 = time.time()
    r = a.call("PUT", "server", {"socks": {"port": new}, "confirm": True})
    g3b.wport()
    seen = []
    while time.time() - t2 < 32:
        s = stats()
        x = (s.get("tcp"), s.get("udp"))
        if not seen or seen[-1][1] != x:
            seen.append((round(time.time() - t2, 1), x))
        time.sleep(0.2)
    check("fd2 the port changed at the limit: the program always listens on one of the two", all(x[0] for _, x in seen),
          f"{p} -> {new}: {seen}; api {str(r)[:60]}; events {g3b.events(t2)[:4]}")
    st.wait(150)
    t3, back = time.time(), None
    _, tr = g3b.cl("tries", "fd-good", f"{S2}:8095", 60, 0.2, "after", bind="192.0.2.49")
    while time.time() - t3 < 50 and back is None:
        good = [x for x, y in g3b.rows(tr) if y.startswith("SITE")]
        back = round(good[0] - t3, 1) if good else None
        time.sleep(0.5)
    rp = [int(y.split()[1]) for _, y in g3b.rows(u, t0) if y.startswith("REPLIES")]
    res(f"fd2 the stuck connections gone: a new user is in after {back}s; listens {stats().get('tcp')}; the good user's UDP, replies a second: {rp[:70]}")
    check("fd2 after the limit: SOCKS5 works again by itself", back is not None, str(g3b.tally(tr)))


# ================================================================================================ acct2
METER = g3a.CLIENT_LIB + r'''
proxy, pf, user, pw, mode, dst, dport, outp = sys.argv[1:9]
tot, err, f = 0, 0, open(outp, "a", buffering=1); stop = time.time() + float(sys.argv[9]); last = 0
def tick():
    global last
    if time.time() - last >= 0.5: last = time.time(); f.write(f"{last:.3f} {tot} {err}\n")
while time.time() < stop:
    try:
        s = login(proxy, int(open(pf).read()), user, pw, bind=sys.argv[10], timeout=4)
        if s is None: raise ConnectionError("auth")
        if mode == "tcp":
            if connect(s, dst, int(dport))[1]: raise ConnectionError("rep")
            s.settimeout(1.5)
            s.sendall(b"BULKm\r\n\r\n" if int(dport) != 80 else b"GET /long HTTP/1.1\r\nHost: site2.p5c\r\n\r\n")
            while time.time() < stop:
                d = s.recv(65536)
                if not d: raise ConnectionError("eof")
                tot += len(d); tick()
        else:
            rep, ba, bp = assoc(s); u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((sys.argv[10], 0)); u.setblocking(False); miss = 0
            while time.time() < stop:
                for _ in range(5): u.sendto(hdr(dst, int(dport)) + b"UM " + b"u" * 1000, (proxy, bp))
                time.sleep(0.01); g = 0
                try:
                    while True: g += len(u.recv(2048)) - 10
                except OSError: pass
                tot += g; miss = 0 if g else miss + 1; tick()
                if miss > 150: raise ConnectionError("udp silent")
    except Exception as e: err += 1; tick(); time.sleep(0.3)
'''
LONGSITE = r'''
import socket, sys, threading, time
ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind((sys.argv[1], 80)); ls.listen(64)
def one(c):
    try:
        c.recv(2000); c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n")
        while True: c.sendall(b"x" * 20480); time.sleep(0.02)
    except OSError: c.close()
while True:
    c, _ = ls.accept(); threading.Thread(target=one, args=(c,), daemon=True).start()
'''


def acct3():
    """Посредник правил по доменам: счёт и лимит правила у пользователя SOCKS5; сброс правил nft на хосте — выход SOCKS5 после него."""
    os.makedirs("/etc/netns/uexit", exist_ok=True)     # посредник даёт выходу имя: выход разрешает его сам
    open("/etc/netns/uexit/hosts", "w").write(f"127.0.0.1 localhost\n{S2} site2.p5c\n")
    up, _ = g3b.setup()
    a = g3b.A
    g3b.wport()
    site = popen("usite", LONGSITE, S2)
    pk = {"m-dom": g3b.add("m-dom", "m-dom", "direct"), "m-exit": g3b.add("m-exit", "m-exit", f"up:{up}")}
    lid = a.call("POST", "lists", {"kind": "domains", "source": "site2.p5c", "name": "acct-dom"}).get("id")
    r = a.call("PUT", "clients/" + q(pk["m-dom"]), {"outbound": "direct", "rules_mode": "custom", "rules": [
        {"lists": [lid], "outbound": f"up:{up}", "quota_gb": 0.1, "quota_action": "block"}]})
    time.sleep(25)
    popen("uout", METER, OUT4, g3b.PF, "m-dom", PASS, "tcp", S2, 80, f"{LOGS}/meter-m-dom", 400, "192.0.2.23")
    popen("uout", METER, OUT4, g3b.PF, "m-exit", PASS, "tcp", S2, 8095, f"{LOGS}/meter-m-exit", 400, "192.0.2.22")

    def look(tag):
        s = a.call("GET", "state")
        o = {}
        for w in pk:
            c = next((c for c in s.get("clients") or [] if c.get("public_key") == pk[w]), {})
            try:
                x = open(f"{LOGS}/meter-{w}").read().splitlines()[-1].split()
            except (OSError, IndexError):
                x = [0, 0, 0]
            o[w] = {"got": round(int(x[1]) / 1e6, 1), "cut": int(x[2]), "panel": round((c.get("traffic") or {}).get("total_tx", 0) / 1e6, 1), "rules": c.get("rule_traffic")}
        res(f"acct3 {tag}: {o}")
        return o
    time.sleep(60)
    look("60 s")
    run("nft flush ruleset" if MODE == "host" else "nsenter -t $(docker inspect -f '{{.State.Pid}}' awg-router-net) -n nft flush ruleset")
    if MODE == "host":
        run("iptables -t nat -A POSTROUTING -s 198.51.100.0/30 ! -d 203.0.113.0/24 -j MASQUERADE; systemctl restart docker")
    time.sleep(40)
    x1 = look("40 s after every nftables rule was flushed (host mode: Docker restarted to put its own back)")
    time.sleep(40)
    x2 = look("40 s more")
    check("acct3 the user of a SOCKS5 exit works after the flush", x2["m-exit"]["got"] - x1["m-exit"]["got"] > 20, f"{x1['m-exit']} {x2['m-exit']}; exit {next((u.get('health') for u in a.call('GET', 'state')['upstreams'] if u['id'] == up), None)}"[:400])
    time.sleep(40)
    x3 = look("40 s more")
    time.sleep(20)
    x4 = look("20 s more")
    check("acct3 the domain rule's quota (107 MB) stops the download through the panel's relay", x4["m-dom"]["got"] == x3["m-dom"]["got"] and 80 < x4["m-dom"]["got"] < 135,
          f"{x3['m-dom']} {x4['m-dom']}; api {str(r)[:60]}; events {[e for e in g3b.events(0) if 'quota' in str(e)]}")
    site.kill()


def acct2():
    up, dead = g3b.setup()
    a = g3b.A
    g3b.wport()
    site = popen("usite", LONGSITE, S2)
    W = {"t-direct": ("direct", "tcp", 8095, "192.0.2.21"), "t-exit": (f"up:{up}", "tcp", 8095, "192.0.2.22"),
         "t-dom": ("direct", "tcp", 80, "192.0.2.23"), "u-direct": ("direct", "udp", 8096, "192.0.2.24")}
    pk = {w: g3b.add(w, w, o) for w, (o, *_) in W.items()}
    lid = a.call("POST", "lists", {"kind": "domains", "source": "site2.p5c", "name": "acct-dom"}).get("id")
    a.call("PUT", "clients/" + q(pk["t-dom"]), {"outbound": "direct", "rules_mode": "custom", "rules": [{"lists": [lid], "outbound": "direct"}]})
    time.sleep(25)
    for w, (_, m, dp, b) in W.items():
        popen("uout", METER, OUT4, g3b.PF, w, PASS, m, S2, dp, f"{LOGS}/meter-{w}", 1100, b)

    def app(w):
        try:
            x = open(f"{LOGS}/meter-{w}").read().splitlines()[-1].split()
            return int(x[1]), int(x[2])
        except (OSError, IndexError):
            return 0, 0

    def pan():
        s = a.call("GET", "state")
        if "clients" not in s:
            a.call("POST", "login", {"password": os.environ["PANEL_PW"]})
            s = a.call("GET", "state")
        c = {x["public_key"]: x.get("traffic") or {} for x in s.get("clients") or []}
        return {w: c.get(k, {}).get("total_tx", 0) for w, k in pk.items()}, s.get("server_traffic") or {}

    def pair():
        """Панель считает раз в проход: ждём, пока её числа сменятся, и берём числа человека за тот же миг."""
        p0, srv = pan()
        p1, t = p0, time.time()
        while time.time() - t < 25:
            p1, srv = pan()
            if all(p1[w] != p0[w] for w in W):
                break
            time.sleep(0.3)
        return {w: app(w) for w in W}, p1, srv

    cont = MODE == "container"
    net = "nsenter -t $(docker inspect -f '{{.State.Pid}}' awg-router-net) -n" if cont else ""
    wait = "for i in $(seq 60); do curl -s -o /dev/null http://127.0.0.1:$PANEL_PORT/ && break; sleep 1; done"
    steps = [("nothing (control)", "true"), ("SOCKS5 off and on", None), ("the panel restarted", "docker restart -t 10 awg-router; " + wait),
             ("the panel killed (kill -9)", "docker kill -s KILL awg-router; sleep 8; docker start awg-router; " + wait),
             ("every nftables rule flushed", f"{net} nft flush ruleset"),
             ("the router restarted", "docker restart -t 2 awg-router-net") if cont else ("nothing (2nd control)", "true"),
             ("the SOCKS5 container restarted", "docker restart -t 2 awg-router-socks"), ("nothing (last control)", "true")]
    time.sleep(20)
    a0, p0, _ = pair()
    for name, c in steps:
        t = time.time()
        if c is None:
            a.call("PUT", "server", {"socks": {"on": False}})
            time.sleep(4)
            a.call("PUT", "server", {"socks": {"on": True}})
        else:
            run(c)
        time.sleep(45)
        a1, p1, srv = pair()
        o = {}
        for w in W:
            da, dp = a1[w][0] - a0[w][0], p1[w] - p0[w]
            o[w] = (round(da / 1e6, 1), round(dp / 1e6, 1), round(dp / da, 3) if da else None)
        bad = {w: x for w, x in o.items() if x[2] is None or not 0.97 <= x[2] <= 1.12}
        res(f"acct2 {name}: MB the person got / the panel counted / ratio: {o}; reconnects { {w: a1[w][1] - a0[w][1] for w in W} } in {time.time() - t:.0f}s")
        check(f"acct2 {name}: the panel counts what the person got (0.97-1.12 with IP headers)", not bad, str(bad))
        a0, p0 = a1, p1
    res(f"acct2 in all: { {w: (a1[w][0], p1[w]) for w in W} }; the server's total {srv}")
    # лимиты посреди загрузки: правило по доменам и правило по адресам
    r1 = a.call("PUT", "clients/" + q(pk["t-dom"]), {"outbound": "direct", "rules_mode": "custom", "rules": [
        {"lists": [lid], "outbound": "direct", "quota_gb": 0.03, "quota_action": "block"}]})
    lst = a.call("POST", "lists", {"kind": "manual", "source": f"{S2}/32", "name": "acct-ip"}).get("id")
    r2 = a.call("PUT", "clients/" + q(pk["t-direct"]), {"outbound": "direct", "rules_mode": "custom", "rules": [
        {"lists": [lst], "outbound": "direct", "quota_gb": 0.03, "quota_action": "block"}]})
    t = time.time()
    m0 = {w: app(w)[0] for w in W}
    time.sleep(100)
    m1 = {w: app(w)[0] for w in W}
    time.sleep(15)
    m2 = {w: app(w)[0] for w in W}
    s = a.call("GET", "state")
    rt = {w: next((c.get("rule_traffic") for c in s.get("clients") or [] if c.get("public_key") == pk[w]), None) for w in ("t-direct", "t-dom")}
    got = {w: (round((m1[w] - m0[w]) / 1e6, 1), round((m2[w] - m1[w]) / 1e6, 1)) for w in W}
    ev = [e for e in g3b.events(t) if "quota" in str(e)]
    res(f"acct2 rule quotas of 32 MB: api {str(r1)[:60]} {str(r2)[:60]}; MB the person got in 100 s, in the next 15 s: {got}; rule traffic {str(rt)[:300]}; events {ev}")
    for w in ("t-direct", "t-dom"):
        check(f"acct2 the quota of the user's own rule stops {w} at 1 MB/s not later than a pass", got[w][1] == 0 and 20 < got[w][0] < 60, str(got[w]))
    site.kill()


# ================================================================================================ lim (решения Ш, часть 3: Ш2.11)
SITE4 = r"""
import json, os, socket, sys, threading, time
ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind((sys.argv[1], 80)); ls.listen(64)
C = []
def one(c, p):
    r = {"who": "?", "peer": p[0], "t0": time.time(), "t1": None, "mb": 0.0}
    try:
        r["who"] = c.recv(2000).split(b" ")[1].decode()[1:]; C.append(r)
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n"); c.settimeout(8)
        while True: c.sendall(b"x" * 40960); r["mb"] += 0.04096; r["last"] = time.time(); time.sleep(0.02)
    except (OSError, IndexError): r["t1"] = time.time(); c.close()
def dump():
    while True:
        open(sys.argv[2] + ".tmp", "w").write(json.dumps(C)); os.replace(sys.argv[2] + ".tmp", sys.argv[2]); time.sleep(0.5)
threading.Thread(target=dump, daemon=True).start()
while True:
    c, p = ls.accept(); threading.Thread(target=one, args=(c, p), daemon=True).start()
"""
METER4 = g3a.CLIENT_LIB + r"""
proxy, pf, user, pw, dst, outp, secs, bind = sys.argv[1:9]
f = open(outp, "a", buffering=1); stop = time.time() + float(secs); last = None
def say(*a): f.write(" ".join([f"{time.time():.1f}", *map(str, a)]) + "\n")
while time.time() < stop:
    got = 0
    try:
        if proxy == "-":
            s = socket.create_connection((dst, 80), timeout=5)
        else:
            s = login(proxy, int(open(pf).read()), user, pw, bind=bind, timeout=4)
            if s is None: raise ConnectionError("auth")
            if connect(s, dst, 80)[1]: raise ConnectionError("rep")
        s.settimeout(40); s.sendall(b"GET /" + user.encode() + b" HTTP/1.1\r\nHost: site2.p5c\r\n\r\n")
        while time.time() < stop:
            d = s.recv(65536)
            if not d: raise ConnectionError("eof")
            if not got: say("OPEN")
            got += len(d)
    except Exception as e:
        if got: say("CUT", round(got / 1e6, 1), type(e).__name__, str(e)[:30])
        elif str(e)[:30] != last: last = str(e)[:30]; say("ERR", type(e).__name__, last)
        time.sleep(1)
"""


def silent_user(w):
    """Пользователь, который ни разу не дошёл до сайта: что говорит приложение, какая у него политика у посредника и у панели."""
    try:
        res(f"lim SILENT {w}: the app says {open(f'{LOGS}/m4-{w}').read().splitlines()[-3:]}")
        c = next((x for x in g3b.A.call("GET", "state").get("clients") or [] if x.get("name") == w), {})
        ip = c.get("ip")
        res(f"lim SILENT {w}: {str({k: c.get(k) for k in ('ip', 'enabled', 'blocked', 'via', 'outbound', 'rules_mode', 'online')})}; rules {str(c.get('rules'))[:200]}")
        j = json.loads(g3b.run("docker exec awg-router cat /run/awgr/sni.json").stdout or "{}")
        cm = j.get("client_policy") or {}
        pol = cm.get(ip) if isinstance(cm, dict) else None
        res(f"lim SILENT {w}: sni keys {sorted(j)}; its policy {pol}: {str((j.get('policies') or {}).get(pol))[:300]}")
        res(f"lim SILENT {w}: sni stats {g3b.run('docker exec awg-router cat /run/awgr/sni-stats.json').stdout[:700]}")
        res(f"lim SILENT {w}: panel log {g3b.run('docker logs --tail 25 awg-router 2>&1').stdout[-1500:]}")
        res(f"lim SILENT {w}: nft {g3b.run('docker exec awg-router-net nft list ruleset 2>/dev/null | grep -n ' + str(ip) + ' | head -20').stdout[:900]}")
    except Exception as e:  # noqa: BLE001
        res(f"lim SILENT {w}: {e!r}")


def lim():
    """Месячный лимит правила по доменам и выхода кончился — начатая загрузка: «Блокировать», «Напрямую», «другой выход»; чужая без лимита
    живёт. Пользователи SOCKS5 и клиент WireGuard; путь — по адресу, с которого пришли на сайт."""
    os.makedirs("/etc/netns/uexit", exist_ok=True)
    open("/etc/netns/uexit/hosts", "w").write(f"127.0.0.1 localhost\n{S2} site2.p5c\n")
    up, _ = g3b.setup()
    a = g3b.A
    up2 = g3b.wg_exit()
    up3 = a.call("POST", "upstreams", {"name": "lim-exit", "config": f"socks5://exu:exppass1@{g3b.EX}:1080", "fallback": "block"}).get("id")
    r = a.call("PUT", f"upstreams/{up3}", {"quota_gb": 0.1, "quota_action": "block"})
    res(f"lim the exit with a limit: {str(r)[:120]}")
    wpk, _ = g3b.wg_client()
    g3b.wport()
    log = f"{LOGS}/site4.json"
    site = popen("usite", SITE4, S2, log)
    lid = a.call("POST", "lists", {"kind": "domains", "source": "site2.p5c", "name": "lim-dom"}).get("id")
    L = {"quota_gb": 0.1}
    want = {"s-block": {"outbound": f"up:{up}", **L, "quota_action": "block"}, "s-dir": {"outbound": f"up:{up}", **L, "quota_action": "direct"},
            "s-up": {"outbound": f"up:{up}", **L, "quota_action": f"up:{up2}"}, "s-keep": {"outbound": f"up:{up}"},
            "s-exit": {"outbound": f"up:{up3}"}, "w-dir": {"outbound": f"up:{up}", **L, "quota_action": "direct"},
            "s-awg": {"outbound": f"up:{up2}", **L, "quota_action": "block"}}
    for w, rule in want.items():
        pk = wpk if w[0] == "w" else g3b.add(w, w, "direct")
        x = a.call("PUT", "clients/" + q(pk), {"outbound": "direct", "rules_mode": "custom", "rules": [{"lists": [lid], **rule}]})
        if "http_error" in x:
            res(f"lim {w}: FAIL {str(x)[:200]}")
    time.sleep(25)
    for i, w in enumerate(want):
        for _ in range(5):      # приложение стенда изредка не запускалось вовсе (его файла нет) — к прокси это не относится
            popen("uapp" if w[0] == "w" else "uout", METER4, "-" if w[0] == "w" else OUT4, g3b.PF, w, PASS, S2, f"{LOGS}/m4-{w}", 200, f"192.0.2.{20 + i}")
            end = time.time() + 3
            while time.time() < end and not os.path.exists(f"{LOGS}/m4-{w}"):
                time.sleep(0.1)
            if os.path.exists(f"{LOGS}/m4-{w}"):
                break
            res(f"lim {w}: the stand's app did not start, once more")
    t0 = time.time()
    for _ in range(8):
        time.sleep(20)
        res(f"lim +{time.time() - t0:.0f}s: " + str({x["who"]: (x["peer"], round(x["mb"])) for x in json.load(open(log)) if not x["t1"]})[:600])
        if _ in (0, 2):
            seen = {x["who"] for x in json.load(open(log))}
            for w in [w for w in want if w not in seen]:
                silent_user(w)
    C, t1 = json.load(open(log)), time.time()
    st = stats()
    res(f"lim the program: {({k: st.get(k) for k in ('accepted', 'auth_ok', 'auth_fail', 'auth_blocked', 'limited', 'sessions', 'connect', 'users')})}; view {str({k: g3b.view().get(k) for k in ('fails_day', 'fail_addrs_day', 'online', 'users', 'listening')})}")
    res(f"lim events: {[e for e in g3b.events(t0) if 'quota' in str(e)]}")
    ex, ex2, srv = g3b.EX, "198.51.100.6", None
    for w in want:
        mine = sorted((x for x in C if x["who"] == w), key=lambda x: x["t0"])
        row = [(x["peer"], round(x["t0"] - t0), round((x["t1"] or t1) - t0), round(x["mb"]), "open" if not x["t1"] else "cut") for x in mine]
        try:
            said = [" ".join(x.split()[1:]) for x in open(f"{LOGS}/m4-{w}").read().splitlines()]
        except OSError:
            said = []
        live = [x for x in mine if not x["t1"] and t1 - x.get("last", 0) < 5]
        first = mine[0] if mine else {}
        if w == "s-keep":
            check(f"lim {w}: without a limit the download goes on", len(live) == 1 and len(mine) == 1, f"{row}; {said}")
        elif w in ("s-block", "s-exit", "s-awg"):
            check(f"lim {w}: past the limit nothing goes", not live and 80 < first.get("mb", 0) < 175 and len(mine) == 1, f"{row}; {said}")
        else:
            peers = {x["peer"] for x in mine[1:]}
            good = peers == {ex2} if w == "s-up" else bool(peers) and not peers & {ex, ex2}
            check(f"lim {w}: the started one is closed, the new one goes the new way", bool(first.get("t1")) and 80 < first.get("mb", 0) < 175 and good and len(live) == 1,
                  f"{row}; {said}")
    site.kill()


# ================================================================================================ soak
LOAD = g3a.CLIENT_LIB + r'''
proxy, port, user, pw, secs, seed, bind = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], float(sys.argv[5]), int(sys.argv[6]), sys.argv[7]
rnd = random.Random(seed); end = time.time() + secs; C = {}
KINDS = ("tcp", "half", "abort", "udp", "name", "badname", "idle", "wrong", "refused")
def one():
    while time.time() < end:
        k = rnd.choices(KINDS, (5, 2, 3, 6, 3, 2, 1, 1, 1))[0]
        try:
            s = login(proxy, port, user, pw + ("x" if k == "wrong" else ""), bind=bind, timeout=10)
            if s is None: C[k] = C.get(k, 0) + 1; continue
            if k in ("tcp", "half", "abort", "idle", "refused"):
                r = connect(s, "203.0.113.81", 8091 if k != "refused" else 9)
                if r[1] == 0:
                    recvn(s, 5); d = os.urandom(rnd.choice((10, 3000, 200000)))
                    t = threading.Thread(target=lambda: s.sendall(d), daemon=True); t.start()
                    if k == "abort": s.recv(100); s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    else: assert recvn(s, len(d)) == d
                    if k == "half": s.shutdown(socket.SHUT_WR); s.recv(10)
                    if k == "idle": time.sleep(20)
            elif k == "udp":
                rep, ba, bp = assoc(s); u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((bind, 0)); u.settimeout(2)
                for j in range(rnd.choice((1, 1, 5))): u.sendto(hdr("203.0.113.81", 17) + b"soak " * rnd.choice((1, 200)), (proxy, bp)); u.recv(2048)
                u.close()
            elif k != "wrong":
                n = b"site2.p5c" if k == "name" else b"x%d.p5c" % rnd.randrange(10**6)
                s.sendall(b"\x05\x01\x00\x03" + bytes([len(n)]) + n + struct.pack(">H", 8091)); recvn(s, 10)
            s.close(); C[k] = C.get(k, 0) + 1
        except Exception as e:
            x = "err " + k + " " + type(e).__name__; C[x] = C.get(x, 0) + 1
        time.sleep(rnd.random() * 0.2)
T = [threading.Thread(target=one) for _ in range(25)]
for t in T: t.start()
for t in T: t.join()
print("LOAD", user, C)
'''


def soak():
    a, p, secs = api(), port(), 3000
    f0 = g3a.fds()
    ps = [popen("uout", LOAD, OUT4, p, USERS[k], pw(k), secs, i, f"192.0.2.{20 + i}") for i, k in enumerate("abcd")]
    t0, rows_ = time.time(), []
    while time.time() - t0 < secs - 20:
        time.sleep(60)
        s, n = stats(), len(rows_)
        rows_.append((g3a.fds(), c5.rss_mb(), s.get("sessions"), s.get("binds"), round(c5.cpu_secs())))
        if n % 5 == 1:
            a.call("PUT", "server", {"socks": {"accept": {"internet": True, "local": n % 2 == 1}}})
        if n % 7 == 3:
            u = a.call("POST", "users", {"name": f"soak{n}", "proto": "socks"})
            a.call("DELETE", f"users/{u.get('public_key')}")
    o = [x.communicate(timeout=120)[0].strip()[-600:] for x in ps]
    time.sleep(8)
    s = stats()
    res(f"soak {secs}s: (descriptors, MB, sessions, binds, cpu s) every 4 min {rows_[::4]}")
    for x in o:
        res("soak " + x)
    keys = ("accepted", "auth_ok", "auth_fail", "auth_blocked", "limited", "evicted", "connect", "udp_in", "udp_out", "udp_drop", "udp_ambiguous", "fd_full",
            "reloads", "dropped")
    left = g3a.fds() - 2 * (s.get("pipes_free") or 0) - f0
    res(f"soak at the end: sessions {s.get('sessions')} assocs {s.get('assocs')} binds {s.get('binds')} pipes {s.get('pipes')} free {s.get('pipes_free')} "
        f"descriptors {g3a.fds()} (at the start {f0}) rss {c5.rss_mb()} MB; { {k: s.get(k) for k in keys} }")
    check("soak: nothing left after the load", s.get("sessions") == 0 and s.get("binds") == 0 and abs(left) <= 4 and (c5.rss_mb() or 0) < 45,
          f"descriptors left {left}, rss {c5.rss_mb()} MB")


if __name__ == "__main__":
    g = os.environ["G2"]
    try:
        {"closed": closed, "lim": lim, "resv": resv, "nat2": nat2, "nat3": nat3, "acct3": acct3, "rst": rst, "fd2": fd2, "acct2": acct2, "soak": soak}[g]()
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        check(f"{g}: the scenario reached its end", False, repr(e)[:300])
    finally:
        for x in g3b.bg:
            if x.poll() is None:
                x.terminate()
