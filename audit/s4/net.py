"""ВРЕМЕННЫЙ стенд этапа 4, часть 1: перенаправление «адрес и порт, куда звонят» на сетях (ip netns), движки go | kernel | awgk (модуль AmneziaWG).
  net.py <папка программ> <движок>[,…]    Итог — строки RESULT <AS-EXPECTED|UNEXPECTED|note>.
Сети: s — сервер (wan1: A1 главный, A2 второй; wan2: B2 — второй провайдер; lan0: L1 — внутренняя), i — интернет (провайдеры чужой адрес не
пускают), n — NAT клиента, c — клиент, l — клиент во внутренней сети (входящее — только ответы)."""
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
from app import inaddr  # noqa: E402

BIN, ENGINES = sys.argv[1], sys.argv[2].split(",")
os.environ["PATH"] = BIN + ":" + os.environ["PATH"]
A1, A2, B2, L1 = "198.51.100.10", "198.51.100.20", "192.0.2.10", "10.5.0.5"
P, E = 47823, 51999
MASK = "Jc = 4\nJmin = 40\nJmax = 70\nS1 = 30\nS2 = 40\nH1 = 1234567\nH2 = 2345678\nH3 = 3456789\nH4 = 4567890\n"
NS = ("s", "i", "n", "c", "l")
odd = []


def sh(cmd, ns=None, check=True, inp=None, timeout=60):
    a = ["ip", "netns", "exec", ns, "sh", "-c", cmd] if ns else ["sh", "-c", cmd]
    r = subprocess.run(a, capture_output=True, text=True, input=inp, timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f"[{ns}] {cmd}: {(r.stderr or r.stdout).strip()[-400:]}")
    return r


def spawn(cmd, ns):
    return subprocess.Popen(["ip", "netns", "exec", ns, "sh", "-c", cmd], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


def key():
    k = sh("wg genkey").stdout.strip()
    return k, sh("wg pubkey", inp=k + "\n").stdout.strip()


SK, CK, OK_ = key(), key(), key()


def down():
    for n in NS:
        for p in sh(f"ip netns pids {n}", check=False).stdout.split():
            sh(f"kill -9 {p}", check=False)
    time.sleep(0.3)
    for n in NS:
        sh(f"ip netns del {n}", check=False)
    sh("rm -f /var/run/amneziawg/srv0.sock /var/run/amneziawg/cli0.sock", check=False)
    time.sleep(0.3)


def up():
    down()
    for n in NS:
        sh(f"ip netns add {n}")
        sh("ip link set lo up; for f in all default; do echo 0 > /proc/sys/net/ipv4/conf/$f/rp_filter; done", n)
    for a, na, b, nb in (("wan1", "s", "isp1", "i"), ("wan2", "s", "isp2", "i"), ("lan0", "s", "e", "l"), ("wup", "i", "wout", "n"), ("win", "n", "e", "c")):
        sh(f"ip link add {a} netns {na} type veth peer name {b} netns {nb}")
    for n, dev, *ads in (("s", "wan1", A1 + "/24", A2 + "/24"), ("s", "wan2", B2 + "/24"), ("s", "lan0", L1 + "/24"), ("i", "isp1", "198.51.100.1/24"),
                         ("i", "isp2", "192.0.2.1/24"), ("i", "wup", "203.0.113.1/24"), ("n", "wout", "203.0.113.77/24"), ("n", "win", "10.9.0.1/24"),
                         ("c", "e", "10.9.0.2/24"), ("l", "e", "10.5.0.9/24")):
        for a in ads:
            sh(f"ip addr add {a} dev {dev}", n)
        sh(f"echo 0 > /proc/sys/net/ipv4/conf/{dev}/rp_filter; ip link set {dev} up", n)
    sh("ip route add default via 198.51.100.1; ip rule add from 192.0.2.10 lookup 102; ip route add default via 192.0.2.1 table 102", "s")
    sh("ip route add default via 203.0.113.1", "n")
    sh("ip route add default via 10.9.0.1", "c")
    for n in ("i", "n"):
        sh("echo 1 > /proc/sys/net/ipv4/ip_forward", n)
    sh("nft -f -", "n", inp="table ip nat {\n chain p {\n  type nat hook postrouting priority 100;\n  oifname \"wout\" masquerade\n }\n}\n")
    # провайдер выпускает только свои адреса
    sh("nft -f -", "i", inp="table ip isp {\n chain f {\n  type filter hook forward priority 0;\n  iifname \"isp1\" ip saddr != 198.51.100.0/24 counter drop\n"
       "  iifname \"isp2\" ip saddr != 192.0.2.0/24 counter drop\n }\n}\n")
    sh("nft -f -", "l", inp="table ip fw {\n chain i {\n  type filter hook input priority 0;\n  iifname \"e\" ct state established accept\n  iifname \"e\" drop\n }\n}\n")
    names = {"a1": A1, "a2": A2, "b2": B2, "l1": L1}
    text = "table inet cnt {\n" + "".join(f" counter {k} {{\n }}\n" for k in names) + " chain o {\n  type filter hook postrouting priority 300;\n" + \
        "".join(f"  ip saddr {v} meta l4proto udp counter name \"{k}\"\n" for k, v in names.items()) + " }\n}\n"
    sh("nft -f -", "s", inp=text)


def cnt():
    out = {}
    for k in ("a1", "a2", "b2", "l1"):
        m = re.search(r"packets (\d+)", sh(f"nft list counter inet cnt {k}", "s").stdout)
        out[k] = int(m.group(1))
    return out


def tool(eng):
    return "wg" if eng == "kernel" else "awg"


def link(eng, ns, dev):
    if eng == "go":
        spawn(f"amneziawg-go -f {dev}", ns)
        for _ in range(50):
            if os.path.exists(f"/var/run/amneziawg/{dev}.sock"):
                break
            time.sleep(0.1)
        time.sleep(0.2)
    else:
        sh(f"ip link add {dev} type {'wireguard' if eng == 'kernel' else 'amneziawg'}", ns)


def conf(eng, ns, dev, text):
    f = f"/tmp/{dev}.conf"
    open(f, "w").write(text)
    sh(f"{tool(eng)} setconf {dev} {f}", ns)


def serve(eng, port=P, peer_ep=None):
    link(eng, "s", "srv0")
    m = "" if eng == "kernel" else MASK
    ep = f"Endpoint = {peer_ep}\nPersistentKeepalive = 25\n" if peer_ep else ""
    conf(eng, "s", "srv0", f"[Interface]\nPrivateKey = {SK[0]}\nListenPort = {port}\n{m}[Peer]\nPublicKey = {CK[1]}\nAllowedIPs = 10.77.0.2/32\n{ep}")
    sh("ip addr add 10.77.0.1/24 dev srv0; ip link set srv0 up", "s")


def dial(eng, ns, addr, port):
    link(eng, ns, "cli0")
    m = "" if eng == "kernel" else MASK
    conf(eng, ns, "cli0", f"[Interface]\nPrivateKey = {CK[0]}\n{m}[Peer]\nPublicKey = {SK[1]}\nAllowedIPs = 10.77.0.0/24\nEndpoint = {addr}:{port}\nPersistentKeepalive = 5\n")
    sh("ip addr add 10.77.0.2/24 dev cli0; ip link set cli0 up", ns)


def works(ns, secs=20, need=3):
    ok, end = 0, time.time() + secs
    while time.time() < end and ok < need:
        t = time.time()
        if sh("ping -c1 -W1 10.77.0.1", ns, check=False).returncode == 0:
            ok += 1
        elif time.time() - t < 0.9:
            time.sleep(0.5)
    return ok >= need


def res(good, name, detail=""):
    if good is False:
        odd.append(name)
    print(f"RESULT {'note' if good is None else 'AS-EXPECTED' if good else 'UNEXPECTED'} | {name}" + (f" | {detail}" if detail else ""), flush=True)


def rules(text):
    if text:
        sh("nft -f -", "s", inp=text)


def srv(eng, go=None):
    return {"awg": {"port": P, "go": eng == "go" if go is None else go}}


def T(eng, own=(), exits=(), go=None, calls=()):
    es = {inaddr.Entry("awg", a, p, P) for a, p, _ in own} | {inaddr.Entry("exit", "!" + A1, p, p) for p in exits}
    if eng == "go" if go is None else go:
        es.add(inaddr.Entry("go", "!" + A1, P, P))
    return inaddr.table(es, "wan1", A1, ("srv0",), calls)


def gate(ports, pairs=()):
    r = [f"udp dport {p} fib daddr type local counter drop" for p in ports] + [inaddr._match(inaddr.Entry("awg", a, p, P)) + " counter drop" for a, p in pairs]
    return "table inet t_gate\ndelete table inet t_gate\ntable inet t_gate {\n chain pre {\n  type filter hook prerouting priority raw; policy accept;\n  " + "\n  ".join(r) + "\n }\n}\n"


PLAIN = "table ip fix {{\n chain p {{\n  type nat hook prerouting priority -105;\n  {}\n }}\n}}\n"


def one(eng, name, addr, port, text, want, ns="c"):
    up()
    rules(text)
    serve(eng)
    dial(eng, ns, addr, port)
    got = works(ns)
    k = {a: v for a, v in cnt().items() if v}
    res(None if want is None else got == want, f"{eng}: {name}", f"connected={'yes' if got else 'no'} answers from {k}")
    return got


def basics(eng):
    go = eng == "go"
    one(eng, "main address (control)", A1, P, "", True)
    one(eng, "second address, no rules (today)", A2, P, "", not go)
    one(eng, "second address, the table", A2, P, T(eng), True)
    one(eng, "own port 443 at the second address", A2, 443, T(eng, [(A2, 443, "awg")]), True)
    one(eng, "own port 443 at the main address", A1, 443, T(eng, [(A1, 443, "awg")]), True)
    one(eng, "own port 53 at the second address", A2, 53, T(eng, [(A2, 53, "awg")]), True)
    one(eng, "own port of a domain (any address), called at the main one", A1, 443, T(eng, [("*", 443, "awg")]), True)
    one(eng, "own port of a domain (any address), called at the second one", A2, 443, T(eng, [("*", 443, "awg")]), True)


def isps(eng):
    one(eng, "second provider, no rules (today)", B2, P, "", eng != "go")
    one(eng, "second provider, the table", B2, P, T(eng), True if eng != "go" else None)
    one(eng, "second provider, own port 443, the table", B2, 443, T(eng, [(B2, 443, "awg")]), True if eng != "go" else None)
    if eng != "go":
        one(eng, "second provider, a DNAT to the MAIN address (the prompt's rule)", B2, P, PLAIN.format(f"ip daddr {B2} udp dport {P} dnat to {A1}:{P}"), False)


def kernel_as_go(eng):
    # одна таблица на любой движок: адрес без своего порта — на главный и у ядра. Не ломает ли того, что работает
    if eng == "go":
        return
    t = T(eng, [(A2, 443, "awg")], go=True)
    one(eng, "the table as for amneziawg-go: second address", A2, P, t, True)
    one(eng, "the table as for amneziawg-go: second provider", B2, P, t, True)
    one(eng, "the table as for amneziawg-go: internal network", L1, P, t, True, ns="l")


def lan(eng):
    one(eng, "a client of the internal network, no rules (today)", L1, P, "", True, ns="l")
    one(eng, "a client of the internal network, the table", L1, P, T(eng), True, ns="l")
    one(eng, "a client of the internal network, own port 443, the table", L1, 443, T(eng, [(L1, 443, "awg")]), True, ns="l")
    one(eng, "a client of the internal network, a plain DNAT to the MAIN address", L1, P, PLAIN.format(f"ip daddr {L1} udp dport {P} dnat to {A1}:{P}"), eng != "go", ns="l")


def flush(cond=""):
    return sh(f"conntrack -D -p udp {cond}", "s", check=False).stdout.count("udp")


def order(eng):
    # клиент стучится раньше правила: запись соединения помнит «без перенаправления»
    up()
    sh("nft -f -", "s", inp="table inet ctk {\n chain i {\n  type filter hook input priority 0;\n  ct state new counter\n }\n}\n")     # conntrack включён, как у людей (ufw, Docker)
    sh("nft -f -", "s", inp="table ip othernat {\n chain p {\n  type nat hook prerouting priority -100;\n }\n chain o {\n  type nat hook postrouting priority 100;\n }\n chain u {\n"
       "  type nat hook output priority -100;\n }\n chain i {\n  type nat hook input priority 100;\n }\n}\n")     # и чужой NAT (Docker): без него с нашей цепочкой уходят и хуки NAT ядра
    port = P if eng == "go" else 443
    serve(eng)
    dial(eng, "c", A2, port)
    before = works("c", 12)
    rules(T(eng, [(A2, 443, "awg")]))
    t = time.time()
    after = works("c", 45)
    res(None, f"{eng}: the client knocked before the rule came ({A2}:{port})", f"before={before}, 45 s after the rule={after} (in {time.time() - t:.0f} s)")
    if not after:
        n = flush(f"--orig-dst {A2} --orig-port-dst {port}")
        t = time.time()
        res(works("c", 30), f"{eng}: …and once its conntrack records are deleted ({n})", f"in {time.time() - t:.0f} s")
    # правило ушло: открытое соединение живёт записью, пока её не удалят
    sh("nft delete table inet awgr_in", "s")
    held = works("c", 6)
    time.sleep(8)
    held2 = works("c", 6)
    n = flush(f"--orig-dst {A2} --orig-port-dst {port}")
    time.sleep(1)
    left = works("c", 15)
    res(held and held2 and (not left), f"{eng}: the rule is gone: the open flow goes on until its records are deleted ({n})", f"held={held},{held2} after the flush={left}")


def gates(eng):
    up()
    rules(T(eng, [(A2, 443, "awg")]))
    serve(eng)
    # чужая программа на 443/udp главного адреса — ворота её не трогают
    spawn(f"python3 -c \"import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('{A1}',443))\nwhile 1:\n d,a=s.recvfrom(99);s.sendto(b'site',a)\"", "s")
    ask = f"python3 -c \"import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(2);s.sendto(b'x',('{A1}',443));print(s.recv(9))\""
    dial(eng, "c", A2, 443)
    ok = works("c")
    site0 = "site" in sh(ask, "c", check=False).stdout
    rules(gate([P]))
    time.sleep(1)
    today = works("c", 6)
    rules(gate([P], [(A2, 443)]))
    time.sleep(1)
    shut = works("c", 6)
    site = "site" in sh(ask, "c", check=False).stdout
    sh("nft delete table inet t_gate", "s")
    again = works("c", 20)
    res(ok and today and not shut and again and site and site0, f"{eng}: gate", f"open flow at 443: gate of the server's port only={today}, with the pair={shut}, opened again={again}; "
        f"another program at {A1}:443 before={site0} during={site}")


def fw(eng):
    up()
    sh("nft -f -", "s", inp=f"table inet fw {{\n chain i {{\n  type filter hook input priority 0; policy drop;\n  iifname \"srv0\" accept\n  ct state established,related accept\n  udp dport {P} accept\n }}\n}}\n")
    rules(T(eng, [(A2, 443, "awg"), (A1, 8443, "awg")]))
    serve(eng)
    dial(eng, "c", A2, 443)
    res(works("c"), f"{eng}: a firewall that lets only the server's port in: own port 443 works without a rule of its own", str(cnt()))


def prog(eng):
    # программа на всех адресах (0.0.0.0:443): на своём адресе порт у неё отбирают, на главном — нет
    up()
    spawn("python3 -c \"import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('0.0.0.0',443))\nwhile 1:\n d,a=s.recvfrom(99);s.sendto(b'site',a)\"", "s")
    ask = "python3 -c \"import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(2);s.connect(('%s',443));s.send(b'x');print(s.recv(9))\""
    serve(eng)
    was = ["site" in sh(ask % a, "c", check=False).stdout for a in (A1, A2)]
    rules(T(eng, [(A2, 443, "awg")]))
    now = ["site" in sh(ask % a, "c", check=False).stdout for a in (A1, A2)]
    res(now == [True, False], f"{eng}: a program on every address and an own port at the second one", f"before main/second={was}, after={now}")


def b_hs(eng, ns="c"):
    o = sh(f"{tool(eng)} show cli0 latest-handshakes", ns, check=False).stdout.split()
    return int(o[1]) if len(o) > 1 else 0


def knock(eng):
    # обратный выход: B звонил на второй адрес и молчит (ходит одно продление раз в 25 с); туннель A начат заново и сам стучится к B.
    # B за NAT пускает только ответы с адреса, куда звонил. Записи соединений на месте (перезапуск панели) или стёрты (перезагрузка)
    for text, name, boots in (("", "today", (False, True)), (T(eng, exits=(E,)), "the table", (False, True)),
                              (T(eng, exits=(E,), calls=((E, A2),)), "the table and the chosen address (snat)", (False, True))):
        for boot in boots:
            up()
            sh("nft -f -", "s", inp="table inet ctk {\n chain i {\n  type filter hook input priority 0;\n  ct state new counter\n }\n}\n")
            rules(text)
            serve(eng, E)
            dial(eng, "c", A2, E)
            sh(f"{tool(eng)} set cli0 peer {SK[1]} persistent-keepalive 25", "c")
            ok = works("c", 15)
            t = tool(eng)
            ep = re.search(r"\t(203\.0\.113\.77:\d+)\t", sh(f"{t} show srv0 dump", "s").stdout)
            ep = ep.group(1) if ep else None
            time.sleep(8)
            for p in sh("ip netns pids s", check=False).stdout.split():
                sh(f"kill -9 {p}", check=False)
            sh("ip link del srv0", "s", check=False)
            sh("rm -f /var/run/amneziawg/srv0.sock")
            time.sleep(1.5)
            if boot:
                sh("conntrack -F", "s", check=False)
            before, t0 = b_hs(eng), time.time()
            serve(eng, E, ep)
            while time.time() - t0 < 200 and b_hs(eng) <= before:
                time.sleep(1)
            back = b_hs(eng) > before
            must = ok and (not boot and text or "snat" in name)
            want = bool(back and time.time() - t0 < 40) if must else None
            res(want, f"{eng}: a reverse exit made again, {name}, {'after a reboot (no records)' if boot else 'the records are there'}",
                f"was up={ok}; the session is back {'in %.0f s' % (time.time() - t0) if back else 'not in 200 s'}")


def speed(eng):
    if sh("command -v iperf3", check=False).returncode:
        return
    out = []
    for addr, port in ((A1, P), (A2, 443), (A1, P), (A2, 443)):
        up()
        rules(T(eng, [(A2, 443, "awg")]))
        serve(eng)
        dial(eng, "c", addr, port)
        works("c")
        spawn("iperf3 -s -1", "s")
        time.sleep(0.7)
        r = sh("iperf3 -c 10.77.0.1 -t 5 -J | python3 -c \"import json,sys;print(round(json.load(sys.stdin)['end']['sum_received']['bits_per_second']/1e6))\"", "c", check=False)
        out.append(f"{'own port' if port != P else 'server port'} {r.stdout.strip() or r.stderr.strip()[-80:]}")
    res(None, f"{eng}: speed, Mbit/s", "; ".join(out))


only = sys.argv[3].split(",") if len(sys.argv) > 3 and sys.argv[3] else None
print(os.uname().release, sh("nft --version").stdout.strip())
for e in ENGINES:
    for f in (basics, isps, lan, kernel_as_go, order, gates, fw, prog, knock, speed):
        if only and f.__name__ not in only:
            continue
        try:
            f(e)
        except Exception as x:  # noqa: BLE001
            res(False, f"{e}: {f.__name__} broke", str(x)[:400])
down()
print(f"SUMMARY {'all as expected' if not odd else 'UNEXPECTED: ' + '; '.join(odd)}")
sys.exit(bool(odd))
