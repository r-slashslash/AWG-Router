"""Настоящий интернет: клиент — машина GitHub, прокси — тестовый VPS. Адрес, логин и пароль идут между машинами только зашифрованными
(RSA клиента, секретная половина живёт на его диске), через «check runs» коммита; в журнал не печатается ничего из них.
  VPS (root):  inet7.py seal | patch | unpatch | end      GitHub: inet7.py key | a | b      Нужны GH_TOKEN, REPO, SHA, RUN."""
import base64, json, os, re, socket, statistics, struct, subprocess, sys, threading, time, urllib.parse, urllib.request
E = os.environ; D = E.get("INET_DIR", "/tmp/inet7"); os.makedirs(D, 0o700, exist_ok=True); HIDE = []
def say(*a):
    t = " ".join(map(str, a))
    for h in HIDE: t = t.replace(h, "…")
    print("RESULT inet", re.sub(r"\b(\d{1,3}\.){3}\d{1,3}\b", "<ip>", t), flush=True)
def sh(*c, t=60, **k): return subprocess.run([str(x) for x in c], capture_output=True, text=True, timeout=t, **k)
def gh(m, p, b=None):
    r = urllib.request.Request(f"https://api.github.com/repos/{E['REPO']}/{p}", method=m, data=None if b is None else json.dumps(b).encode(), headers={"Authorization": "Bearer " + E["GH_TOKEN"], "Accept": "application/vnd.github+json"})
    for i in range(8):
        try: return json.loads(urllib.request.urlopen(r, timeout=25).read() or b"{}")
        except OSError as e:
            if i == 7: raise RuntimeError(f"github: {type(e).__name__}") from None
            time.sleep(4)
def put(name, text): gh("POST", "check-runs", {"name": f"ya7-{E['RUN']}-{name}", "head_sha": E["SHA"], "status": "completed", "conclusion": "neutral", "output": {"title": name, "summary": "temporary stand", "text": text}})
def get(name, secs):
    end = time.time() + secs
    while time.time() < end:
        x = gh("GET", f"commits/{E['SHA']}/check-runs?check_name=" + urllib.parse.quote(f"ya7-{E['RUN']}-{name}"))["check_runs"]
        if x: return x[0]["output"]["text"]
        time.sleep(6)
    raise SystemExit(f"no «{name}» in {secs} s")
# ------------------------------------------------------------------ VPS
def panel():
    sys.argv = ["dv.py", "none"]; here = os.path.dirname(os.path.abspath(__file__)); s = open(here + "/../s32f/dv.py").read(); s = s[:s.index("class Seen")]
    g = {"__file__": here + "/../s32f/dv.py", "__name__": "dv"}; exec(compile(s, "dv.py", "exec"), g); return g
def seal():
    pub = get("pub", 900); assert pub.startswith("-----BEGIN PUBLIC KEY"); open(D + "/pub.pem", "w").write(pub); g = panel(); api = g["api"]
    st = api("GET", "state", tries=30); on = "socks" in st.get("protos_on", [])
    r = api("POST", "users", {"name": "inet", "proto": "socks", **({} if on else {"turn_on": ["socks"]})}); pk = r["public_key"]; api("PUT", "clients/" + g["q"](pk), {"outbound": "direct"}); time.sleep(12)
    c = api("GET", f"users/{g['q'](pk)}/config", tries=5); six = [x["local"] for i in json.loads(sh("ip", "-j", "-6", "addr", "show", "scope", "global").stdout or "[]") for x in i["addr_info"] if x.get("local", "").startswith("2") and not x.get("temporary")]
    v4 = c["server"]; HIDE[:] = [v4, c["login"], c["password"], *six]; [print("::add-mask::" + h, flush=True) for h in HIDE]; b = json.dumps({"h": v4, "p": c["port"], "l": c["login"], "w": c["password"], "s": six[:1]}).encode(); open(D + "/pk", "w").write(pk)
    x = subprocess.run(["openssl", "pkeyutl", "-encrypt", "-pubin", "-inkey", D + "/pub.pem", "-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256"], input=b, capture_output=True); assert x.returncode == 0, "openssl"
    put("letter", base64.b64encode(x.stdout).decode()); v = api("GET", "server")["socks"]; say("VPS: пользователь есть, письмо отправлено; вход слушает:", v.get("listening"), "IPv6 у сервера:", bool(six), "congestion:", sh("sysctl", "-n", "net.ipv4.tcp_congestion_control").stdout.strip()); tcpmem("p1", 1800)
def tcpmem(name, secs):
    "ждать клиента и записывать память TCP всего сервера"
    mem = lambda: int(open("/proc/net/sockstat").read().split("TCP:")[1].split("mem ")[1].split()[0]) * 4 / 1024
    low = [round(int(x) * 4 / 1024) for x in open("/proc/sys/net/ipv4/tcp_mem").read().split()]; stop, rows, t0 = threading.Event(), [], time.time()
    def loop():
        while not stop.is_set(): rows.append((time.time() - t0, mem())); time.sleep(1)
    threading.Thread(target=loop, daemon=True).start()
    try: get(name, secs)
    finally:
        stop.set(); step = {}
        for t, m in rows: step[int(t // 10) * 10] = max(step.get(int(t // 10) * 10, 0), m)
        say("VPS: память TCP сервера, МБ, наибольшее за каждые 10 с:", " ".join(f"{m:.0f}" for m in step.values())); say("VPS: границы ядра, МБ (мало / сжимать / всё):", low)
P = r'''
import app.socksinput as m
p=m.__file__; s=open(p).read(); a='        s.bind((host, int(port)))\n'; assert s.count(a)==1
open(p,'w').write(s.replace(a, a+'        if typ == socket.SOCK_STREAM:\n            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, b"bbr")\n')); print('patched')
'''
def again(g):
    time.sleep(12); sh("docker", "kill", "awg-router-socks")
    for _ in range(60):
        time.sleep(2)
        try:
            if g["api"]("GET", "server", tries=3)["socks"].get("listening"): return True
        except RuntimeError: pass
    return False
def patch():
    g = panel(); r = sh("docker", "exec", "awg-router", "python3", "-c", P); sh("docker", "restart", "-t", "10", "awg-router", t=120); say("VPS: проба bbr", r.stdout.strip() or r.stderr.strip()[-120:], "вход слушает:", again(g)); put("p2go", "go"); get("done", 1500)
def end():
    g = panel(); g["api"]("DELETE", "users/" + g["q"](open(D + "/pk").read()), quiet=True); r = sh("docker", "compose", "up", "-d", "--force-recreate", "awg-router", t=180, cwd="/opt/awg-router"); say("VPS: пользователь удалён, панель без пробы:", r.returncode == 0, "вход слушает:", again(g))
# ------------------------------------------------------------------ GitHub
def key():
    sh("openssl", "genrsa", "-out", D + "/k.pem", "3072"); os.chmod(D + "/k.pem", 0o600); put("pub", sh("openssl", "rsa", "-in", D + "/k.pem", "-pubout").stdout)
def letter():
    f = D + "/c.json"
    if not os.path.exists(f):
        x = subprocess.run(["openssl", "pkeyutl", "-decrypt", "-inkey", D + "/k.pem", "-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256"], input=base64.b64decode(get("letter", 1500)), capture_output=True).stdout; fd = os.open(f, os.O_WRONLY | os.O_CREAT, 0o600); os.write(fd, x); os.close(fd)
    c = json.load(open(f)); HIDE[:] = [c["h"], c["l"], c["w"], *c["s"]]; [print("::add-mask::" + h, flush=True) for h in HIDE]; return c
def rx(s, n):
    b = b""
    while len(b) < n:
        p = s.recv(n - len(b))
        if not p: raise EOFError("closed")
        b += p
    return b
def hs(c, pw=None, t=10):
    s = socket.create_connection((c["h"], c["p"]), t); s.settimeout(t); s.setsockopt(6, 1, 1); s.sendall(b"\5\1\2"); rx(s, 2); l, w = c["l"].encode(), (pw or c["w"]).encode(); s.sendall(bytes([1, len(l)]) + l + bytes([len(w)]) + w); return s, rx(s, 2)[1] == 0
def con(c, host, port, t=10):
    s, ok = hs(c, t=t); assert ok, "login"; h = host.encode(); s.sendall(b"\5\1\0\3" + bytes([len(h)]) + h + struct.pack("!H", port)); r = rx(s, 10)
    if r[1]: s.close(); raise OSError(f"reply {r[1]}")
    return s
def curl(c, url, t=12, *more):
    cfg = f'proxy = "socks5h://{c["h"]}:{c["p"]}"\nproxy-user = "{c["l"]}:{c["w"]}"\n'
    r = subprocess.run(["curl", "-K", "-", "-s", "-S", "-o", D + "/body", "-w", "%{http_code} %{size_download} %{speed_download} %{time_starttransfer}", "-m", str(t), *more, url], input=cfg, capture_output=True, text=True); return r.returncode, r.stdout.split(), r.stderr.strip()[-90:]
def speed(c, what):
    urls = ("http://speedtest.selectel.ru/1GB", "https://speedtest.selectel.ru/1GB", "https://mirror.yandex.ru/ubuntu-releases/24.04/ubuntu-24.04.4-live-server-amd64.iso", "http://mirror.yandex.ru/debian/ls-lR.gz", "https://proof.ovh.net/files/1Gb.dat")
    url = next((u for u in urls if (r := curl(c, u, 6))[1] and float(r[1][1]) > 200000), None); say(what, "источник:", url and url.split("/")[2])
    if not url: return
    v = []
    for i in range(6): r = curl(c, url, 13); v.append(round(float(r[1][2]) * 8 / 1e6, 1))
    say(what, "одна загрузка, Мбит/с:", v, "медиана", statistics.median(v)); out = []
    ths = [threading.Thread(target=lambda: out.append(par(c, url))) for _ in range(6)]; [t.start() for t in ths]; [t.join() for t in ths]; say(what, "шесть разом, Мбит/с:", round(sum(out), 1))
def par(c, url):
    cfg = f'proxy = "socks5h://{c["h"]}:{c["p"]}"\nproxy-user = "{c["l"]}:{c["w"]}"\n'; r = subprocess.run(["curl", "-K", "-", "-s", "-o", "/dev/null", "-w", "%{speed_download}", "-m", "13", url], input=cfg, capture_output=True, text=True); return float(r.stdout or 0) * 8 / 1e6
def stun(c, secs=20, pps=10):
    "как звонок: STUN через UDP ASSOCIATE — потери, задержка, чей адрес видит сервер"
    s, ok = hs(c); s.sendall(b"\5\3\0\1" + bytes(6)); r = rx(s, 10); assert r[1] == 0, f"reply {r[1]}"; same = socket.inet_ntoa(r[4:8]); to = (same if same != "0.0.0.0" else c["h"], struct.unpack("!H", r[8:10])[0]); say("UDP: адрес в ответе — адрес сервера:", same == c["h"], "порт прокси:", to[1] == c["p"])
    for host in ("stun.cloudflare.com", "stun.l.google.com", "stun.sipnet.ru"):
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(0.02); h = host.encode(); p = {"stun.l.google.com": 19302}.get(host, 3478); sent, got, who = {}, [], set(); end = time.time() + secs; nxt = time.time()
        while time.time() < end + 2:
            if time.time() >= nxt and time.time() < end: i = os.urandom(12); sent[i] = time.time(); u.sendto(b"\0\0\0\3" + bytes([len(h)]) + h + struct.pack("!H", p) + b"\0\1\0\0\x21\x12\xa4\x42" + i, to); nxt += 1 / pps
            try: d = u.recv(2000)
            except OSError: continue
            b = d[10:]
            if len(b) >= 20 and b[8:20] in sent:
                got.append(time.time() - sent[b[8:20]]); k = 20
                while k + 4 <= len(b):
                    ty, ln = struct.unpack("!HH", b[k:k + 4])
                    if ty == 0x20 and b[k + 5] == 1: who.add(socket.inet_ntoa(bytes(x ^ y for x, y in zip(b[k + 8:k + 12], b"\x21\x12\xa4\x42"))))
                    k += 4 + ln + (-ln % 4)
        say(f"UDP {host}: послано {len(sent)}, пришло {len(got)}, задержка медиана {round(statistics.median(got) * 1000) if got else '—'} мс; сервер виден как адрес VPS: {who == {c['h']}}")
        if got: break
    s.close()
def paused(c):
    "загрузки, которые человек не дочитывает (видео на паузе): соседу по прокси и самой загрузке — что остаётся"
    for n in map(int, E.get("PAUSED", "0,30,60,90").split(",")):
        ss = []
        for _ in range(n):
            try: s = con(c, "speedtest.selectel.ru", 80, 15); s.setsockopt(1, 8, 32768); s.sendall(b"GET /1GB HTTP/1.1\r\nHost: speedtest.selectel.ru\r\n\r\n"); ss.append(s)
            except (OSError, EOFError, AssertionError): pass
        for s in ss:
            try: s.recv(20000)
            except OSError: pass
        time.sleep(10); v = []
        for _ in range(3): r = curl(c, "http://speedtest.selectel.ru/1GB", 12); v.append(round(float(r[1][2]) * 8 / 1e6, 1) if r[1] else 0)
        t = []
        for _ in range(5):
            z = time.time()
            try: x = con(c, "ya.ru", 80, 15); x.sendall(b"HEAD / HTTP/1.0\r\n\r\n"); x.recv(20); t.append(round(time.time() - z, 1)); x.close()
            except (OSError, EOFError, AssertionError) as e: t.append(type(e).__name__)
        say(f"не дочитывают {len(ss)} загрузок: сосед качает {v} Мбит/с, открыть сайт — {t} с"); [s.close() for s in ss]; time.sleep(8)
def a():
    c = letter(); t = []
    for _ in range(10): z = time.time(); s = socket.create_connection((c["h"], c["p"]), 10); t.append(time.time() - z); s.close()
    say("дорога GitHub ↔ VPS:", round(min(t) * 1000), "мс туда-обратно"); say("верный пароль:", hs(c)[1], "неверный:", hs(c, "wrong-pass-1")[1], "верный после неверного:", hs(c)[1])
    for u in ("http://example.com/", "https://www.wikipedia.org/", "https://ya.ru/", "https://github.com/robots.txt"): say("сайт", u.split("/")[2], *curl(c, u, 15, "-A", "Mozilla/5.0"))
    r = curl(c, "https://api.ipify.org", 15); b = open(D + "/body").read().strip() if r[0] == 0 else ""; say("сайт видит адрес VPS:", b == c["h"] if b else r[2])
    try: con(c, "ipv6.google.com", 443); say("имя без IPv4: соединилось")
    except (OSError, EOFError) as e: say("имя без IPv4 (ждём reply 8):", e)
    out = []
    def one():
        z = time.time()
        try: s = con(c, "example.com", 80, 20); s.sendall(b"HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"); out.append((s.recv(12) == b"HTTP/1.1 200", time.time() - z)); s.close()
        except (OSError, EOFError, AssertionError): out.append((False, time.time() - z))
    ths = [threading.Thread(target=one) for _ in range(60)]; [x.start() for x in ths]; [x.join() for x in ths]; say("шестьдесят соединений разом: удалось", sum(o for o, _ in out), "медиана", round(statistics.median(x for _, x in out), 2), "с, дольше всех", round(max(x for _, x in out), 2), "с")
    try: stun(c)
    except Exception as e: say("UDP:", type(e).__name__, e)
    speed(c, "сейчас"); paused(c); put("p1", "ok")
def again7():
    "только недочитанные загрузки, другим порядком — случайность ли падение у соседа"
    c = letter(); paused(c); put("p1", "ok"); get("p2go", 1500); put("done", "ok")
def b():
    c = letter(); get("p2go", 1500); speed(c, "с пробой bbr"); put("done", "ok")
if __name__ == "__main__":
    try: globals()[sys.argv[1]]()
    except Exception as e:
        if sys.argv[1] in ("a", "b", "again7"): put({"a": "p1", "b": "done", "again7": "p1"}[sys.argv[1]], "failed")
        say("СБОЙ", sys.argv[1] if len(sys.argv) > 1 else "", type(e).__name__, e); sys.exit(1)
