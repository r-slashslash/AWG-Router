"""Прибор части 7: настоящие приложения через прокси — строкой, которую выдаёт панель (socksbox.proxy_url).
sudo unshare -n python3 apps7.py <папка кода> url|udp   — клиент за роутером, который меняет порты UDP, у клиента есть IPv6, у сайта — оба адреса.
Программы — из /tmp/apps (apps7.sh скачал)."""
import contextlib, glob, json, os, socket, struct, subprocess, sys, tempfile, threading, time
import lab7 as L7
from lab7 import SRV, CLI, SITE, DNS, PORT, PW, SRV, dg, rx, say
from app import socksbox
V6C, V6S = "2001:db8:1::2", "2001:db8:2::2"
AP = "/tmp/apps"
def sh(*a, **k): return subprocess.run([str(x) for x in a], capture_output=True, text=True, **k)
def ns(L, who): return ["nsenter", f"--net=/proc/{getattr(L, who).p.pid}/ns/net"]
def incli(L, *cmd, secs=25, env=None):
    "команда у клиента, с его DNS"
    r = L.d + "/resolv"; open(r, "w").write(f"nameserver {DNS}\noptions timeout:2 attempts:1\n")
    try: return sh(*ns(L, "cli"), "unshare", "-m", "sh", "-c", f'mount --bind {r} /etc/resolv.conf && exec "$@"', "x", *cmd, timeout=secs, env={**os.environ, "HOME": L.d, **(env or {})})
    except subprocess.TimeoutExpired: return subprocess.CompletedProcess(cmd, 124, "", "ВРЕМЯ ВЫШЛО")
def lay(v6=True):
    os.environ["SPYASSOC"] = "/tmp/assoc.txt"; open("/tmp/assoc.txt", "w").close()
    L = L7.Lab(names={"both.test": [SITE, V6S], "four.test": [SITE]}); L.start()
    if v6:
        sh("sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
        for w, d, h, a, g in (("cli", "c1", "c0", V6C, "2001:db8:1::1"), ("site", "s1", "s0", V6S, "2001:db8:2::1")):
            sh("ip", "-6", "addr", "add", g + "/64", "dev", h, "nodad"); sh(*ns(L, w), "ip", "-6", "addr", "add", a + "/64", "dev", d, "nodad"); sh(*ns(L, w), "ip", "-6", "route", "add", "default", "via", g)
    def web(c, a):
        with contextlib.suppress(OSError):
            q = b""
            while b"\r\n\r\n" not in q and len(q) < 8000:
                d = c.recv(4000)
                if not d: break
                q += d
            b = a[0].encode() + b"\n"; c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s" % (len(b), b))
        c.close()
    def srv6():
        s = socket.create_server((V6S, 80), family=socket.AF_INET6)
        def loop():
            while True: c, a = s.accept(); threading.Thread(target=web, args=(c, a), daemon=True).start()
        threading.Thread(target=loop, daemon=True).start()
    L.serve(80, web); v6 and L.site.run(srv6); L7.udp_echo(L); time.sleep(1)
    # роутер дома: порт UDP наружу — случайный
    sh(*ns(L, "cli"), "nft", "-f", "-", input=f"table ip r {{ chain p {{ type nat hook postrouting priority 100; oifname \"c1\" meta l4proto udp snat to {CLI}:20000-60000 fully-random; }}\n}}\n")
    return L
def url():
    "Г4: каждое приложение — как есть, строкой панели, и с socks5h://; сайт с обоими видами адресов и только с IPv4"
    L = lay(); u = socksbox.proxy_url(SRV, PORT, "anna", PW); h = u.replace("socks5://", "socks5h://"); say("строка панели:", u.replace(PW, "…"))
    r = incli(L, "getent", "ahosts", "both.test"); say("что видит сам компьютер у both.test:", [x.split()[0] for x in r.stdout.splitlines() if "STREAM" in x])
    ok = lambda r: "ДА, с адреса пользователя" if "10.77.0.2" in r.stdout else ("МИМО ПРОКСИ " + r.stdout.strip()[:60] if CLI in r.stdout or V6C in r.stdout else "НЕТ: " + (r.stderr or r.stdout).strip().splitlines()[-1][:170] if (r.stderr or r.stdout).strip() else f"НЕТ (код {r.returncode})")
    py = "import requests,sys; print(requests.get(sys.argv[2], proxies={'http': sys.argv[1]}, timeout=10).text)"
    hx = "import httpx,sys; print(httpx.Client(proxy=sys.argv[1], timeout=10).get(sys.argv[2]).text)"
    V = AP + "/venv/bin/python"
    apps = {
        "curl": lambda p, s: ["curl", "-sS", "-m", "10", "-x", p, s], "curl, переменная ALL_PROXY": lambda p, s: ["env", "ALL_PROXY=" + p, "curl", "-sS", "-m", "10", s],
        "git (http.proxy)": lambda p, s: ["git", "-c", "http.proxy=" + p, "ls-remote", s + "x.git"], "Python requests (pip, Telegram-боты)": lambda p, s: [V, "-c", py, p, s], "Python httpx": lambda p, s: [V, "-c", hx, p, s],
        "yt-dlp": lambda p, s: [AP + "/venv/bin/yt-dlp", "-q", "--no-warnings", "--proxy", p, "-o", "-", s], "apt": lambda p, s: ["/usr/lib/apt/apt-helper", "-o", "Acquire::http::Proxy=" + p, "-o", "Acquire::http::Timeout=8", "-o", "Acquire::Retries=0", "-o", "APT::Sandbox::User=root", "download-file", s, L.d + "/apt.out"],
        "программа на Go": lambda p, s: [AP + "/goget", p, s], "Node (socks-proxy-agent)": lambda p, s: ["node", AP + "/nodeget.mjs", p, s],
    }
    for name, cmd in apps.items():
        out = []
        for site in ("http://both.test/", "http://four.test/"):
            for p in (u, h):
                with contextlib.suppress(OSError): os.unlink(L.d + "/apt.out")
                L.asked.clear(); r = incli(L, *cmd(p, site))
                if name == "apt" and os.path.exists(L.d + "/apt.out"): r.stdout = open(L.d + "/apt.out").read()
                if name.startswith("git") and "not valid: is this a git repository" in r.stderr: r.stdout = "10.77.0.2"       # до сайта дошли: ответ не похож на git
                who = sorted({"сам компьютер" if a == CLI else "прокси" for a, n, t in L.asked if n.endswith(".test")})
                out.append(f"{site[7:11]} {p.split(':')[0]}: {ok(r)} [имя спрашивал: {', '.join(who) or 'никто'}]")
        say(name); [print("            ", x, flush=True) for x in out]
    L.close()
def udp():
    "Г3: какой порт называет программа в запросе UDP и доходит ли её датаграмма за роутером, который порты меняет"
    L = lay(False); f = lambda: open("/tmp/assoc.txt").read().splitlines(); procs = []
    def told(n0): return [x for x in f()[n0:]] or ["UDP ASSOCIATE не просила"]
    def via(port, name):
        "программа с местным входом SOCKS5 без пароля: своя датаграмма через неё"
        n0 = len(f())
        def go():
            s = socket.create_connection(("127.0.0.1", port), 5); s.settimeout(4); s.sendall(b"\5\1\0"); rx(s, 2); s.sendall(b"\5\3\0\1\0\0\0\0\0\0"); r = rx(s, 10)
            if len(r) < 10: return "местный вход не ответил"
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("127.0.0.1", 0)); u.settimeout(4)
            for i in range(3):
                u.sendto(dg(SITE, 53000, b"hello"), ("127.0.0.1", struct.unpack("!H", r[8:10])[0]))
                try: return "ОТВЕТ ПРИШЁЛ" if u.recv(100)[10:] == b"hello" else "не то"
                except OSError: pass
            return "ответа нет"
        try: a = L.cli.run(go)
        except OSError as e: a = f"{type(e).__name__}: {e}"
        say(f"{name}: {a}; порт в запросе: {told(n0)}")
    def run(*cmd, wait=2, cwd=None):
        p = subprocess.Popen([*ns(L, "cli"), *map(str, cmd)], stdout=open(L.d + "/app.log", "a"), stderr=subprocess.STDOUT, cwd=cwd or L.d); procs.append(p); time.sleep(wait); return p
    out = {"type": "socks", "tag": "p", "server": SRV, "server_port": PORT, "version": "5", "username": "anna", "password": PW}
    json.dump({"log": {"level": "warn"}, "inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": 2001}], "outbounds": [out]}, open(L.d + "/sb.json", "w"))
    json.dump({"log": {"loglevel": "warning"}, "inbounds": [{"listen": "127.0.0.1", "port": 2002, "protocol": "socks", "settings": {"udp": True}}],
               "outbounds": [{"protocol": "socks", "settings": {"servers": [{"address": SRV, "port": PORT, "users": [{"user": "anna", "pass": PW}]}]}}]}, open(L.d + "/xr.json", "w"))
    open(L.d + "/config.yaml", "w").write(f"socks-port: 2003\nmode: rule\nlog-level: warning\nipv6: false\nproxies:\n- {{name: p, type: socks5, server: {SRV}, port: {PORT}, username: anna, password: {PW}, udp: true}}\nrules:\n- MATCH,p\n")
    for exe, name, port, cmd in (("sing-box", "sing-box", 2001, ["run", "-c", L.d + "/sb.json"]), ("xray", "Xray", 2002, ["run", "-c", L.d + "/xr.json"]), ("mihomo", "mihomo (Clash)", 2003, ["-d", L.d]),
                                 ("gost", "gost 3", 2004, ["-L", "socks5://127.0.0.1:2004?udp=true", "-F", f"socks5://anna:{PW}@{SRV}:{PORT}"])):
        if not os.path.exists(f"{AP}/{exe}"): say(name, "не скачан"); continue
        open(L.d + "/app.log", "w").close(); p = run(f"{AP}/{exe}", *cmd, wait=4); via(port, name); say("   ", name, "работает" if p.poll() is None else f"вышел с кодом {p.poll()}", "|", open(L.d + "/app.log").read().replace(PW, "…")[-300:].replace("\n", " / ") if port in (2002, 2004) else "")
    # программы «весь трафик устройства»: сетевая карта tun
    sh(*ns(L, "cli"), "ip", "link", "set", "lo", "up")
    for exe, name, mk in (("tun2socks", "tun2socks", lambda: ["--device", "tun9", "--proxy", f"socks5://anna:{PW}@{SRV}:{PORT}", "--loglevel", "warn"]), ("tun2proxy-bin", "tun2proxy", lambda: ["--tun", "tun9", "--proxy", f"socks5://anna:{PW}@{SRV}:{PORT}", "--dns", "direct"])):
        if not os.path.exists(f"{AP}/{exe}"): say(name, "не скачан"); continue
        n0 = len(f()); sh(*ns(L, "cli"), "ip", "tuntap", "add", "tun9", "mode", "tun"); sh(*ns(L, "cli"), "ip", "addr", "add", "10.99.0.2/24", "dev", "tun9"); sh(*ns(L, "cli"), "ip", "link", "set", "tun9", "up")
        p = run(f"{AP}/{exe}", *mk(), wait=3); sh(*ns(L, "cli"), "ip", "route", "replace", SITE, "dev", "tun9")
        def go():
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(3)
            for _ in range(3):
                try: u.sendto(b"hello", (SITE, 53000)); return "ОТВЕТ ПРИШЁЛ" if u.recv(99) == b"hello" else "не то"
                except OSError: pass
            return "ответа нет"
        say(f"{name}: {L.cli.run(go)}; порт в запросе: {told(n0)}"); p.kill(); p.wait(); sh(*ns(L, "cli"), "ip", "route", "del", SITE, "dev", "tun9"); sh(*ns(L, "cli"), "ip", "link", "del", "tun9")
    # программы, которые говорят UDP через прокси сами
    n0 = len(f()); r = incli(L, "python3", AP + "/qtudp.py", SRV, PORT, "anna", PW, SITE, 53000); say(f"программа на Qt (QUdpSocket): {(r.stdout or r.stderr).strip()[-160:]}; порт в запросе: {told(n0)}")
    open(L.d + "/socks.conf", "w").write(f"route {{ from: 0.0.0.0/0 to: 0.0.0.0/0 via: {SRV} port = {PORT}\n protocol: tcp udp\n proxyprotocol: socks_v5\n socksmethod: username }}\n")
    n0 = len(f()); r = incli(L, "socksify", "python3", "-c", f"import socket; u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.settimeout(4); u.sendto(b'hello',('{SITE}',53000)); print(u.recv(99))", env={"SOCKS_CONF": L.d + "/socks.conf", "SOCKS_USERNAME": "anna", "SOCKS_PASSWORD": PW}); say(f"dante (socksify): {(r.stdout or r.stderr).strip()[-160:]}; порт в запросе: {told(n0)}")
    n0 = len(f()); r = incli(L, "python3", AP + "/lt.py", SRV, PORT, "anna", PW, SITE, secs=40); say(f"торренты (libtorrent, как qBittorrent): {(r.stdout or r.stderr).strip()[-200:]}; порт в запросе: {sorted(set(told(n0)))[:4]}")
    [p.kill() for p in procs]; say("журнал приложений:", open(L.d + "/app.log").read()[-900:]); L.close()
if __name__ == "__main__":
    for n in sys.argv[2:]: print(n, "—", globals()[n].__doc__, flush=True); globals()[n]()
