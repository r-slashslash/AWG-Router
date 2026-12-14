"""ВРЕМЕННЫЙ стенд этапа 2.5, часть 5б: клиент «снаружи» к тестовому VPS — машина GitHub из НАСТОЯЩЕГО интернета (за NAT
облака), а на самом VPS — своя сеть uout по IPv4 и IPv6 к настоящим адресам сервера (--net-only: без клиентов VPN). Основа —
audit/vps24/ext.py этапа 2.4. Цель (адрес, порты, конфиги клиентов, логины) — файл JSON; на машину GitHub он приходит
шифром, адрес и пароли не печатаются — только итоги.
    ext25.py <цель.json> off|on <метка> [--image <образ панели>] [--net-only] [--host <адрес>]
off — всё выключено: клиент AmneziaWG, добавленный выключенному серверу, — без рукопожатия 25 с и ни одного ответа сайта;
      UDP к портам AmneziaWG, WireGuard и SOCKS5 (нынешним и прежним) — ни одного ответа (SILENT — молчит, RST — ICMP «порт
      закрыт»: никто не слушает); TCP к портам SOCKS5 — SILENT или RST, но не соединение; nmap — для справки;
on  — всё включено: клиенты AmneziaWG и WireGuard — рукопожатие, SITE2 («Напрямую») отвечает, SITE1 (за мёртвым выходом
      «По умолчанию») — нет; пользователь SOCKS5 — CONNECT SITE2 — ответ, SITE1 — отказ, UDP ASSOCIATE — эхо SITE2;
      прежние порты (до правки выключенным) — молчат.
Строки — «RESULT ext <метка>: PASS|FAIL …»; последняя — ALL PASS / SOME FAIL."""
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

T = json.load(open(sys.argv[1]))
MODE, LABEL = sys.argv[2], sys.argv[3]
ARGS = sys.argv[4:]
IMAGE = ARGS[ARGS.index("--image") + 1] if "--image" in ARGS else ""
NET_ONLY = "--net-only" in ARGS
HOST = ARGS[ARGS.index("--host") + 1] if "--host" in ARGS else T["h"]
FAM = socket.AF_INET6 if ":" in HOST else socket.AF_INET
S1, S2, SP5, UPORT, SPORT = "203.0.113.80", "203.0.113.81", 8090, 17, 8088
fails = []


def res(s, ok=None):
    tag = "" if ok is None else ("PASS " if ok else "FAIL ")
    if ok is False:
        fails.append(s)
    print(f"RESULT ext {LABEL}: {tag}{s}", flush=True)


def recvn(s, n):
    b = b""
    while len(b) < n:
        part = s.recv(n - len(b))
        if not part:
            break
        b += part
    return b


def udp(port, payload):
    """Датаграмма к порту сервера: ответ — ANSWER; ICMP «порт закрыт» — RST (никто не слушает); тишина — SILENT."""
    s = socket.socket(FAM, socket.SOCK_DGRAM)
    s.settimeout(2.5)
    try:
        s.connect((HOST, port))
        for _ in range(3):
            s.send(payload)
            try:
                d = s.recv(2048)
                return f"ANSWER({len(d)}B)"
            except socket.timeout:
                continue
        return "SILENT"
    except ConnectionRefusedError:
        return "RST"
    except OSError as e:
        return "RST" if e.errno == 111 else f"ERR{e.errno}"
    finally:
        s.close()


def tcp_login(port, user, pw, timeout=5.0):
    s = socket.socket(FAM, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((HOST, port))
    except socket.timeout:
        s.close()
        return None, "SILENT"
    except ConnectionRefusedError:
        s.close()
        return None, "RST"
    except OSError as e:
        s.close()
        return None, f"ERR{e.errno}"
    try:
        s.settimeout(8)
        s.sendall(b"\x05\x01\x02")
        r = recvn(s, 2)
        if r != b"\x05\x02":
            s.close()
            return None, "CLOSED" if not r else "NOAUTH"
        s.sendall(bytes([1, len(user)]) + user.encode() + bytes([len(pw)]) + pw.encode())
        r = recvn(s, 2)
        if r != b"\x01\x00":
            s.close()
            return None, "DENY" if r else "CLOSED"
        return s, "IN"
    except OSError:
        s.close()
        return None, "CLOSED"


def socks_connect(port, user, pw, dst):
    s, how = tcp_login(port, user, pw)
    if s is None:
        return how
    try:
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(dst) + struct.pack(">H", SP5))
        r = recvn(s, 10)
        if len(r) < 2 or r[1] != 0:
            return f"REFUSED{r[1]:02x}" if len(r) >= 2 else "REFUSED"
        s.sendall(b"GET /x HTTP/1.0\r\nHost: site\r\n\r\n")
        got = b""
        s.settimeout(10)
        while b"SITE-ANSWER" not in got and len(got) < 65536:
            part = s.recv(4096)
            if not part:
                break
            got += part
        return "OK" if b"SITE-ANSWER" in got else ("HTTP" if got.startswith(b"HTTP/") else "ODD")
    except OSError as e:
        return f"AUTH-ERR{e.errno}"
    finally:
        s.close()


def socks_udp(port, user, pw, n=5):
    s, how = tcp_login(port, user, pw)
    if s is None:
        return how
    u = socket.socket(FAM, socket.SOCK_DGRAM)
    try:
        u.bind(("::" if FAM == socket.AF_INET6 else "0.0.0.0", 0))
        s.sendall(b"\x05\x03\x00\x01" + bytes(4) + struct.pack(">H", 0))
        r = recvn(s, 4)
        if len(r) < 4 or r[1] != 0:
            return f"REFUSED{r[1]:02x}" if len(r) >= 2 else "REFUSED"
        al = {1: 4, 4: 16}.get(r[3], 0)
        rest = recvn(s, al + 2)
        bport = struct.unpack(">H", rest[al:al + 2])[0]
        baddr = socket.inet_ntop(socket.AF_INET if al == 4 else socket.AF_INET6, rest[:al])
        if baddr in ("0.0.0.0", "::"):
            baddr = HOST
        got = 0
        u.settimeout(2)
        for i in range(n):
            tag = f"ext-{LABEL}-{i}".encode()
            u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(S2) + struct.pack(">H", UPORT) + tag, (baddr, bport))
            u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(S1) + struct.pack(">H", 29) + tag, (baddr, bport))
            try:
                while True:
                    d, _ = u.recvfrom(2048)
                    if d.endswith(tag):
                        got += 1
                        break
            except socket.timeout:
                pass
        return f"echo {got}/{n}"
    except OSError as e:
        return f"ERR{e.errno}"
    finally:
        u.close()
        s.close()


def nmap(kind, port):
    try:
        out = subprocess.run(["sudo", "nmap", "-Pn", "-n", kind, "-p", str(port), "--max-retries", "2", HOST],
                             capture_output=True, text=True, timeout=120).stdout
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"nmap error {type(e).__name__}"
    for ln in out.splitlines():
        if ln.startswith(f"{port}/"):
            return ln.split()[1]
    return "no line"


VPN_SCRIPT = r"""
set -u
K=$1; ADDR=$2; IF=xc0
if [ "$K" = awg ]; then amneziawg-go "$IF" >/dev/null 2>&1; sleep 0.5; TOOL=awg; else ip link add "$IF" type wireguard || exit 3; TOOL=wg; fi
trap 'ip link del "$IF" 2>/dev/null' EXIT
"$TOOL" setconf "$IF" /c/c.conf || exit 4
ip addr add "$ADDR" dev "$IF"; ip link set "$IF" mtu 1280 up
ip route add 203.0.113.80/32 dev "$IF"; ip route add 203.0.113.81/32 dev "$IF"
python3 /c/v.py "$TOOL" "$IF" "$3" "$4"
"""

VGET = r"""
import json, socket, subprocess, sys, time
tool, iface, mode, wait = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4])
def hs():
    out = subprocess.run([tool, "show", iface, "latest-handshakes"], capture_output=True, text=True).stdout.split()
    return int(out[1]) if len(out) > 1 and out[1].isdigit() else 0
def get(ip, t=3.0):
    s = socket.socket(); s.settimeout(t)
    try:
        s.connect((ip, 8088)); s.sendall(b"GET /x HTTP/1.0\r\n\r\n"); got = b""
        while b"SITE-ANSWER" not in got:
            p = s.recv(4096)
            if not p:
                break
            got += p
        return "OK" if b"SITE-ANSWER" in got else "ODD"
    except socket.timeout:
        return "TIMEOUT"
    except OSError as e:
        return "ERR%s" % e.errno
    finally:
        s.close()
t0 = time.time(); first = None; s2 = []
while time.time() - t0 < wait:
    r = get("203.0.113.81")
    s2.append(r)
    if r == "OK" and first is None:
        first = round(time.time() - t0, 1)
    if first is not None and len([x for x in s2 if x == "OK"]) >= 3:
        break
    time.sleep(1)
s1 = [get("203.0.113.80", 2.0) for _ in range(4)]
print(json.dumps({"handshake": hs(), "s2_ok": s2.count("OK"), "s2_tries": len(s2), "s2_first": first, "s1": s1}))
"""


def vpn(kind):
    """Клиент AmneziaWG (amneziawg-go) или WireGuard (ядро машины) в контейнере образа панели с сетью машины."""
    conf, addr = T.get(kind + "c"), T.get(kind + "a")
    if not conf or not addr or not IMAGE:
        return None
    d = tempfile.mkdtemp()
    open(os.path.join(d, "c.conf"), "w").write(conf)
    os.chmod(os.path.join(d, "c.conf"), 0o600)
    open(os.path.join(d, "v.py"), "w").write(VGET)
    open(os.path.join(d, "s.sh"), "w").write(VPN_SCRIPT)
    wait = "25" if MODE == "off" else "40"
    try:
        out = subprocess.run(["sudo", "docker", "run", "--rm", "--network", "host", "--cap-add", "NET_ADMIN",
                              "--device", "/dev/net/tun", "-v", f"{d}:/c", IMAGE, "sh", "/c/s.sh",
                              "awg" if kind == "a" else "wg", addr, MODE, wait],
                             capture_output=True, text=True, timeout=180)
    except subprocess.TimeoutExpired:
        return {"error": "timeout"}
    finally:
        subprocess.run(["sudo", "rm", "-rf", d], check=False)
    for ln in out.stdout.splitlines()[::-1]:
        if ln.startswith("{"):
            return json.loads(ln)
    return {"error": f"rc={out.returncode} {out.stderr.strip()[-160:]}"}



def rep_login(port, user, pw):
    """Вход с временем каждого шага; → (сокет | None, итог, мс до ответа на приветствие)."""
    s = socket.socket(FAM, socket.SOCK_STREAM)
    s.settimeout(8)
    t0 = time.time()
    try:
        s.connect((HOST, port))
    except socket.timeout:
        s.close()
        return None, "SILENT", 0
    except OSError as e:
        s.close()
        return None, f"CONN-ERR{e.errno}", 0
    try:
        s.sendall(b"\x05\x01\x02")
        r = recvn(s, 2)
    except socket.timeout:
        s.close()
        return None, "GREET-TIMEOUT", 0
    except OSError as e:
        s.close()
        return None, f"GREET-ERR{e.errno}", 0
    if r != b"\x05\x02":
        s.close()
        return None, "GREET-CLOSED" if not r else "NOAUTH", 0
    tg = (time.time() - t0) * 1000
    try:
        s.sendall(bytes([1, len(user)]) + user.encode() + bytes([len(pw)]) + pw.encode())
        r = recvn(s, 2)
    except socket.timeout:
        s.close()
        return None, "AUTH-TIMEOUT", tg
    except OSError as e:
        s.close()
        return None, f"AUTH-ERR{e.errno}", tg
    if r != b"\x01\x00":
        s.close()
        return None, "DENY" if r else "AUTH-CLOSED", tg
    return s, "IN", tg


def rep_round(port, user, pw):
    """Три подключения, как в пробе «on»: CONNECT SITE2 с ответом, CONNECT SITE1 (отказ), UDP ASSOCIATE с одной датаграммой."""
    out = []
    for kind in ("s2", "s1", "udp"):
        t = time.time()
        s, how, tg = rep_login(port, user, pw)
        res_ = how
        if s is not None:
            try:
                s.settimeout(8)
                if kind in ("s2", "s1"):
                    dst = S2 if kind == "s2" else S1
                    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(dst) + struct.pack(">H", SP5))
                    r = recvn(s, 10)
                    if len(r) >= 2 and r[1] == 0:
                        s.sendall(b"GET /x HTTP/1.0\r\n\r\n")
                        got = b""
                        while b"SITE-ANSWER" not in got:
                            part = s.recv(4096)
                            if not part:
                                break
                            got += part
                        res_ = "OK" if b"SITE-ANSWER" in got else "ODD"
                    else:
                        res_ = f"REFUSED{r[1]:02x}" if len(r) >= 2 else "REPLY-NONE"
                else:
                    s.sendall(b"\x05\x03\x00\x01" + bytes(4) + struct.pack(">H", 0))
                    r = recvn(s, 4)
                    if len(r) < 4 or r[1] != 0:
                        res_ = "UDP-REFUSED"
                    else:
                        al = {1: 4, 4: 16}.get(r[3], 0)
                        rest = recvn(s, al + 2)
                        bport = struct.unpack(">H", rest[al:al + 2])[0]
                        u = socket.socket(FAM, socket.SOCK_DGRAM)
                        u.settimeout(3)
                        tag = os.urandom(8)
                        u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(S2) + struct.pack(">H", UPORT) + tag, (HOST, bport))
                        try:
                            res_ = "UDP-OK" if u.recvfrom(2048)[0].endswith(tag) else "UDP-ODD"
                        except socket.timeout:
                            res_ = "UDP-LOST"
                        u.close()
            except socket.timeout:
                res_ = "AFTER-TIMEOUT"
            except OSError as e:
                res_ = f"AFTER-ERR{e.errno}"
            finally:
                s.close()
        out.append((kind, t, res_, tg))
    return out


if MODE == "rep":
    n = int(os.environ.get("REP_ROUNDS", "120"))
    user, pw = (T.get("u") or [["", ""]])[0]
    want = {"s2": "OK", "s1": "REFUSED04", "udp": "UDP-OK"}
    bad, tgs, t0 = [], [], time.time()
    for i in range(n):
        for kind, t, r, tg in rep_round(int(T["sp"]), user, pw):
            if tg:
                tgs.append(tg)
            if r != want[kind]:
                bad.append(f"{time.strftime('%H:%M:%S', time.gmtime(t))}.{int(t % 1 * 1000):03d} round {i} {kind} {r}")
        time.sleep(0.2)
    tgs.sort()
    q = (lambda f: round(tgs[min(len(tgs) - 1, int(len(tgs) * f))]) if tgs else 0)
    res(f"rep: {n} rounds x 3 connections in {time.time() - t0:.0f}s ({'the real internet' if not NET_ONLY else 'outside network'}); "
        f"the greeting answered in ms: median {q(0.5)}, p95 {q(0.95)}, max {round(tgs[-1]) if tgs else 0}")
    res(f"rep: not as expected - {len(bad)} of {3 * n}" + (": " + "; ".join(bad[:25]) if bad else ""), not bad)
    print(f"RESULT ext {LABEL}: {'ALL PASS' if not fails else 'SOME FAIL'}", flush=True)
    sys.exit(0)

who = "from the real internet" if not NET_ONLY else f"from the VPS's own 'outside' network ({'IPv6' if FAM == socket.AF_INET6 else 'IPv4'})"
res(f"{MODE}: {who}")
ports = [("AmneziaWG", "ap"), ("AmneziaWG before the edit", "ap0"), ("WireGuard", "wp"), ("WireGuard before the edit", "wp0"),
         ("SOCKS5", "sp"), ("SOCKS5 before the edit", "sp0")]
users = T.get("u") or []
if MODE == "off":
    if not NET_ONLY:
        v = vpn("a")
        if v is None:
            res("the AmneziaWG client: no config or no image", False)
        else:
            ok = "error" not in v and v["handshake"] == 0 and v["s2_ok"] == 0 and "OK" not in v["s1"]
            res(f"a client added to the switched-off AmneziaWG, {T.get('ap')}/udp: handshake={v.get('handshake')} "
                f"SITE2 OK {v.get('s2_ok')} of {v.get('s2_tries')} SITE1 {v.get('s1')} {v.get('error', '')}".rstrip(), ok)
    junk = os.urandom(148)                     # размер первого пакета рукопожатия WireGuard
    seen = set()
    for name, k in ports:
        p = T.get(k)
        if not p or p in seen:
            continue
        seen.add(p)
        r = udp(int(p), junk)
        res(f"UDP to the {name} port {p}: {r}", not r.startswith("ANSWER") and not r.startswith("ERR"))
    for name, k in (("SOCKS5", "sp"), ("SOCKS5 before the edit", "sp0")):
        p = T.get(k)
        if not p:
            continue
        s, how = tcp_login(int(p), users[0][0], users[0][1]) if users else (None, "no user")
        if s:
            s.close()
        res(f"TCP and a real login to the {name} port {p}: {how}", how in ("SILENT", "RST"))
    if not NET_ONLY:
        for name, k in (("AmneziaWG", "ap"), ("WireGuard", "wp"), ("SOCKS5", "sp")):
            if T.get(k):
                res(f"nmap UDP {name} {T[k]}: {nmap('-sU', T[k])}")
        if T.get("sp"):
            res(f"nmap TCP SOCKS5 {T['sp']}: {nmap('-sT', T['sp'])}")
else:
    if not NET_ONLY:
        for kind, name, pk in (("a", "AmneziaWG", "ap"), ("w", "WireGuard", "wp")):
            v = vpn(kind)
            if v is None:
                res(f"the {name} client: no config or no image", False)
                continue
            ok = "error" not in v and v["handshake"] > 0 and v["s2_ok"] > 0 and "OK" not in v["s1"]
            res(f"the {name} client, {T.get(pk)}/udp: handshake={'yes' if v.get('handshake') else 'no'} SITE2 OK "
                f"{v.get('s2_ok')} of {v.get('s2_tries')} (first after {v.get('s2_first')}s), SITE1 {v.get('s1')} "
                f"{v.get('error', '')}".rstrip(), ok)
    for login, pw in users:
        a = socks_connect(int(T["sp"]), login, pw, S2)
        b = socks_connect(int(T["sp"]), login, pw, S1)
        res(f"SOCKS5 {T['sp']} user {login[:4]}…: CONNECT SITE2 {a}, SITE1 {b}", a == "OK" and b != "OK")
    if users:
        e = socks_udp(int(T["sp"]), users[0][0], users[0][1])
        res(f"SOCKS5 UDP ASSOCIATE, datagrams to SITE2's echo: {e}", e.startswith("echo") and not e.startswith("echo 0/"))
    junk = os.urandom(148)
    for name, k in (("AmneziaWG before the edit", "ap0"), ("WireGuard before the edit", "wp0"), ("SOCKS5 before the edit", "sp0")):
        p = T.get(k)
        if p and p not in (T.get("ap"), T.get("wp"), T.get("sp")):
            r = udp(int(p), junk)
            res(f"UDP to the {name} port {p} (nobody should listen there now): {r}", not r.startswith("ANSWER"))
print(f"RESULT ext {LABEL}: {'ALL PASS' if not fails else 'SOME FAIL'}", flush=True)
sys.exit(0)
