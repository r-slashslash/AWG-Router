"""Бот настоящей панели и свой Telegram за пределами сервера: прямо, через выход WireGuard, выход упал, перезапуск панели. Кто пришёл в Telegram и к DNS — видно по адресу: .1 — сам сервер, .11 и .12 — выходы.
Сети: мост br-ya 198.51.100.1 (сервер) — yi .2 (Telegram 149.154.167.220, DNS 1.1.1.1 и 8.8.8.8), e1 .11, e2 .12 (серверы WireGuard)."""
import collections, ctypes, glob, struct, threading
import tgsrv
from common import *
W = "/root/ya10"; os.makedirs(W, exist_ok=True)
TGIP, SRV, X1, X2 = "149.154.167.220", "198.51.100.1", "198.51.100.11", "198.51.100.12"
NAME = {SRV: "СЕРВЕР", X1: "E1", X2: "E2"}
CHAT, TOKEN = "424242", "123456789:" + "A" * 35
ns = lambda n, *a, **k: sh("ip", "netns", "exec", n, *a, **k)
DNSQ = []


def in_ns(n, fn):
    """fn() в сети n: сокеты остаются там."""
    out = []
    def w():
        with open(f"/run/netns/{n}") as f: os.setns(f.fileno(), 0x40000000)
        out.append(fn())
    t = threading.Thread(target=w); t.start(); t.join(); return out[0]


def lsock(typ, a):
    s = socket.socket(socket.AF_INET, typ); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(a)
    if typ == socket.SOCK_STREAM: s.listen(64)
    return s


def dns_reply(q):
    i, n = 12, []
    while q[i]: n.append(q[i + 1:i + 1 + q[i]].decode("latin-1")); i += q[i] + 1
    name, t = ".".join(n).lower(), struct.unpack(">H", q[i + 1:i + 3])[0]
    ip = TGIP if name == "api.telegram.org" else "198.51.100.2"
    an = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 5, 4) + socket.inet_aton(ip) if t == 1 else b""
    return name, q[:2] + struct.pack(">HHHHH", 0x8180, 1, 1 if an else 0, 0, 0) + q[12:i + 5] + an


def world():
    title("сети и свой Telegram")
    sh("bash", "-c", """set -e
    ip link add br-ya type bridge; ip addr add 198.51.100.1/24 dev br-ya; ip link set br-ya up
    for x in yi:2 e1:11 e2:12; do n=${x%:*}; a=${x#*:}; ip netns add $n; ip link add v$n type veth peer name eth0 netns $n; ip link set v$n master br-ya up; ip -n $n addr add 198.51.100.$a/24 dev eth0; ip -n $n link set eth0 up; ip -n $n link set lo up; done
    for a in 149.154.167.220 1.1.1.1 8.8.8.8 77.88.8.8 223.5.5.5; do ip -n yi addr add $a/32 dev lo; ip route add $a/32 via 198.51.100.2; done
    iptables -I FORWARD -i br-ya -o br-ya -j ACCEPT
    modprobe wireguard""")
    for n in ("e1", "e2"):
        sh("ip", "-n", n, "route", "add", "default", "via", "198.51.100.2"); ns(n, "sysctl", "-qw", "net.ipv4.ip_forward=1"); ns(n, "iptables", "-t", "nat", "-A", "POSTROUTING", "-o", "eth0", "-j", "MASQUERADE")
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{W}/k.pem", "-out", f"{W}/c.pem", "-days", "3", "-subj", "/CN=api.telegram.org", "-addext", "subjectAltName=DNS:api.telegram.org")
    cx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); cx.load_cert_chain(f"{W}/c.pem", f"{W}/k.pem")
    tg = tgsrv.Tg(sock=in_ns("yi", lambda: lsock(socket.SOCK_STREAM, (TGIP, 443))), ctx=cx)
    for a in ("1.1.1.1", "8.8.8.8"):
        u = in_ns("yi", lambda: lsock(socket.SOCK_DGRAM, (a, 53))); s = in_ns("yi", lambda: lsock(socket.SOCK_STREAM, (a, 53)))
        def udp(u=u):
            while True:
                d, p = u.recvfrom(2000)
                try: n, r = dns_reply(d); DNSQ.append((time.time(), p[0], n)); u.sendto(r, p)
                except Exception: pass
        def tcp(s=s):
            while True:
                c, p = s.accept()
                try: d = c.recv(2000); n, r = dns_reply(d[2:]); DNSQ.append((time.time(), p[0], n)); c.sendall(struct.pack(">H", len(r)) + r)
                except Exception: pass
                c.close()
        for f in (udp, tcp): threading.Thread(target=f, daemon=True).start()
    def any443(a):
        s = in_ns("yi", lambda: lsock(socket.SOCK_STREAM, (a, 443)))
        while True: s.accept()[0].close()
    for a in ("1.1.1.1", "8.8.8.8", "77.88.8.8", "223.5.5.5", "198.51.100.2"): threading.Thread(target=any443, args=(a,), daemon=True).start()
    return tg


def know():
    """Имя и сертификат своего Telegram — в контейнер панели."""
    code = ("import ssl,sys;p=ssl.get_default_verify_paths();f=p.cafile or p.openssl_cafile;t=sys.stdin.read();o=open(f).read();open(f,'a').write('' if t in o else '\\n'+t);"
            "h=open('/etc/hosts').read();open('/etc/hosts','a').write('' if 'api.telegram' in h else '\\n149.154.167.220 api.telegram.org\\n')")
    sh("docker", "exec", "-i", "awg-router", "python3", "-c", code, input=open(f"{W}/c.pem").read())


def wg_exit(n, addr, net):
    key = lambda: (lambda k: (k, sh("wg", "pubkey", input=k).stdout.strip()))(sh("wg", "genkey").stdout.strip())
    (sk, sp), (ck, cp) = key(), key()
    open(f"{W}/{n}.conf", "w").write(f"[Interface]\nPrivateKey = {sk}\nListenPort = 51820\n[Peer]\nPublicKey = {cp}\nAllowedIPs = {net}.2/32\n")
    sh("ip", "-n", n, "link", "add", "wg0", "type", "wireguard"); ns(n, "wg", "setconf", "wg0", f"{W}/{n}.conf"); sh("ip", "-n", n, "addr", "add", f"{net}.1/24", "dev", "wg0"); sh("ip", "-n", n, "link", "set", "wg0", "up")
    return f"[Interface]\nPrivateKey = {ck}\nAddress = {net}.2/32\n\n[Peer]\nPublicKey = {sp}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {addr}:51820\nPersistentKeepalive = 5\n"


def by(tg, t0):
    d = collections.Counter(NAME.get(p, p) for t, p in tg.peers if t >= t0); q = collections.Counter(NAME.get(p, p) for t, p, n in DNSQ if t >= t0 and "telegram" in n)
    return f"Telegram видел: {dict(d)}; имя api.telegram.org спрашивали: {dict(q)}"


def direct(tg, t0): return sum(1 for t, p in tg.peers if t >= t0 and p == SRV) + sum(1 for t, p, n in DNSQ if t >= t0 and p == SRV and "telegram" in n)


def health(a): return {u["name"]: (u.get("health") or {}).get("healthy") for u in a("GET", "state")["upstreams"]}


def until(fn, secs, step=1):
    t = time.time()
    while time.time() - t < secs:
        try:
            if fn(): return round(time.time() - t, 1)
        except (OSError, RuntimeError): pass
        time.sleep(step)
    return None


def main():
    sh("bash", "-c", "which wg || (apt-get update -qq; apt-get install -y -qq wireguard-tools >/dev/null)"); tg = world(); a = Api(); b = tg.bot(TOKEN); know()
    say = lambda t: tg.push(TOKEN, {"message": {"message_id": 1, "date": int(time.time()), "text": t, "chat": {"id": int(CHAT), "type": "private"}, "from": {"id": int(CHAT), "language_code": "ru"}}})
    sent = lambda t0, w="": [c for c in tg.calls if c[0] >= t0 and c[2].startswith("send") and c[4]["ok"] and w in json.dumps(c[3], ensure_ascii=False)]
    # сторож: любой пакет сервера в Telegram мимо выходов — на проводе
    cap = subprocess.Popen(["tcpdump", "-lni", "br-ya", f"src host {SRV} and dst host {TGIP}"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True); wire = []
    threading.Thread(target=lambda: [wire.append(time.time()) for _ in cap.stdout], daemon=True).start()
    base = {"enabled": True, "token": TOKEN, "chat_id": CHAT, "control": True, "clients": True, "lang": "ru", "fallback": True, "via": "direct"}
    title("напрямую"); t0 = time.time(); a("PUT", "telegram", base); say("/status"); s = until(lambda: sent(t0), 60); res(s is not None, "бот настоящей панели отвечает", f"{s} с; {by(tg, t0)}")
    a("POST", "telegram/test", base); a("POST", "telegram/backup", base); res(sent(t0, "Резервная копия"), "«Тест» и «Отправить копию» дошли")
    r1 = a("POST", "telegram/detect", {"token": TOKEN, "via": "direct", "fresh": True}); say(r1["code"]); time.sleep(3); r2 = a("POST", "telegram/detect", {"token": TOKEN, "via": "direct"}); res(r2.get("id") == CHAT, "«Найти» при работающем боте", r1.get("bot"))
    title("через выход WireGuard E1, резерв выхода — «Напрямую»")
    u1 = a("POST", "upstreams", {"name": "E1", "config": wg_exit("e1", X1, "10.99.1"), "fallback": "direct"})["id"]; s = until(lambda: health(a).get("E1"), 120); note(f"E1 работает через {s} с")
    a("PUT", "telegram", {**base, "via": "up:" + u1}); time.sleep(30); t0 = time.time(); say("/status"); s = until(lambda: sent(t0), 60); time.sleep(30); res(s is not None and not direct(tg, t0) and not [w for w in wire if w >= t0], "бот ходит только через E1", f"{s} с; {by(tg, t0)}; пакетов мимо: {len([w for w in wire if w >= t0])}")
    title("перезапуск панели при боте через выход")
    miss, first = 0, []
    for i in range(5):
        json.dump({"started": time.time() - 90, "from": "1.26.0", "to": a("GET", "state")["version"]["current"]}, open(f"{DIR}/data/update.json", "w")); open(f"{DIR}/data/update.log", "w").write("x\nexit=0\n")
        sh("docker", "stop", "-t", "20", "awg-router"); st = json.load(open(f"{DIR}/data/tgbot.json")); st["update"] = {"to": a_ver, "t": time.time() - 80} if (a_ver := json.load(open(f"{DIR}/data/update.json"))["to"]) else None; json.dump(st, open(f"{DIR}/data/tgbot.json", "w"))
        t0 = time.time(); sh("docker", "start", "awg-router"); know_ok = until(lambda: (know(), True)[1], 20, .2); s = until(lambda: [c for c in tg.calls if c[0] >= t0], 180, .3); s2 = until(lambda: sent(t0, "Панель обновлена"), 60)
        left = json.load(open(f"{DIR}/data/tgbot.json")).get("update"); first.append(s); miss += s2 is None
        note(f"{i + 1}: бот снова на связи через {s} с; «Панель обновлена»: {'пришло' if s2 is not None else 'НЕ пришло'}, отметка {'есть' if left else 'стёрта'}; {by(tg, t0)}; пакетов мимо: {len([w for w in wire if w >= t0])}")
        note(logs("2m", "telegram")[:3]); wait_port(a.port); a = Api()
    res(miss == 0, "«Панель обновлена» приходит после каждого перезапуска", f"не пришло {miss} из 5")
    title("E1 упал: второй выход, а напрямую — никогда")
    a("POST", "upstreams", {"name": "E2", "config": wg_exit("e2", X2, "10.99.2"), "fallback": "block"}); until(lambda: health(a).get("E2"), 120); time.sleep(5)
    t0 = time.time(); sh("ip", "-n", "e1", "link", "set", "wg0", "down"); say("/status"); s = until(lambda: sent(t0), 300); res(s is not None and not direct(tg, t0), "E1 упал — бот через E2, ни разу напрямую", f"{s} с; {by(tg, t0)}; пакетов мимо: {len([w for w in wire if w >= t0])}")
    until(lambda: health(a).get("E1") is False, 300); time.sleep(20); note(f"уведомления: {[c[3].get('text', '')[-130:] for c in sent(t0) if 'E1' in c[3].get('text', '')]}")
    title("упали оба: уведомления ждут"); t0 = time.time(); sh("ip", "-n", "e2", "link", "set", "wg0", "down"); time.sleep(200); note(f"200 с без выходов: {by(tg, t0)}"); res(not direct(tg, t0) and not [w for w in wire if w >= t0], "оба выхода лежат — в Telegram напрямую не ушло ни пакета", len([w for w in wire if w >= t0]))
    t1 = time.time(); sh("ip", "-n", "e2", "link", "set", "wg0", "up"); s = until(lambda: sent(t1, "E2"), 400); res(s is not None, "связь вернулась — отложенные сообщения дошли", f"{s} с: {[c[3].get('text', '')[-150:] for c in sent(t1)][:4]}")
    sh("ip", "-n", "e1", "link", "set", "wg0", "up"); until(lambda: health(a).get("E1"), 200)
    title("запасные пути выключены"); a("PUT", "telegram", {**base, "via": "up:" + u1, "fallback": False}); time.sleep(3); t0 = time.time(); sh("ip", "-n", "e1", "link", "set", "wg0", "down"); time.sleep(260); d = by(tg, t0); res("E2" not in d and not direct(tg, t0), "галочка снята — ни E2, ни напрямую", d); note({k: a("GET", "state")["tg_bot"].get(k) for k in ("state", "error")}); note(f"ошибка в «Системе»: {a('GET', 'state').get('notify_error')}"); sh("ip", "-n", "e1", "link", "set", "wg0", "up")
    title("файлы панели: кто на хосте их читает"); note(sh("bash", "-c", f"stat -c '%a %U %n' {DIR} {DIR}/data {DIR}/.env; find {DIR}/data -maxdepth 2 -type f -perm /044 -printf '%m %P\\n' | head -40").stdout)
    st = f"{DIR}/data/status.json"; r = sh("runuser", "-u", "nobody", "--", "sh", "-c", f"cat {st} | head -c 20; cat {DIR}/data/state.json | head -c 5; cat {DIR}/.env | head -c 5", check=False); note(f"nobody читает: status.json {'ДА' if r.stdout.startswith('{') else 'нет'}; ошибки: {r.stderr[-200:]}")
    title("куда сама панель ходит: имена и адреса за 6 минут после запуска")
    a("PUT", "telegram", {**base, "enabled": False}); c2 = subprocess.Popen(["timeout", "420", "tcpdump", "-lni", "any", "udp dst port 53 or (tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn)"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True); seen = collections.Counter()
    def rd():
        for x in c2.stdout:
            m = re.search(r"(?:A|AAAA)\? (\S+?)\.? ", x)
            if m: seen["имя " + m[1]] += 1
    threading.Thread(target=rd, daemon=True).start(); sh("docker", "restart", "awg-router"); wait_port(a.port); time.sleep(360); c2.terminate(); note(sorted(seen.items(), key=lambda z: -z[1])[:25])
    note(("журнал панели, ошибки", logs("60m", "ERROR|Traceback")[:8]))


try: main()
except Exception as e:  # noqa: BLE001
    import traceback; traceback.print_exc(); res(False, "стенд оборвался", repr(e)[:400])
finish()
