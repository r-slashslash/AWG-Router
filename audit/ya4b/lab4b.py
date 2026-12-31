"""Прибор части 4б: настоящий движок, правила nft и socksout.py в своей сети ядра (основа — lab2a.py части 2а).
unshare -n python3 lab4b.py <папка кода> <сценарий>…   — печатает, что увидел клиент."""
import contextlib, json, os, socket, struct, subprocess, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lab2a as L
from lab2a import f, SITE, SITE2, config
import test_v127_s31e as e31, sox_net
T0 = time.monotonic()

def say(*a): print(f"  [{time.monotonic()-T0:6.1f}]", *a, flush=True)
def drain(s, secs):
    "→ (байт, чем кончилось) за secs"
    n, end = 0, time.monotonic() + secs
    while time.monotonic() < end:
        s.settimeout(max(0.05, end - time.monotonic()))
        try: d = s.recv(1 << 18)
        except TimeoutError: return n, "молчит"
        except OSError as e: return n, "ОБРЫВ " + type(e).__name__
        if not d: return n, "КОНЕЦ"
        n += len(d)
    return n, "идёт"

class Lab(L.Lab):
    def plain(self, default="up:u1", **kw):
        return self.st(default=default, rule={"enabled": False}, **kw)
    def flood(self, at):
        "сайт в «интернете», который льёт без конца"
        def srv():
            s = socket.create_server(at); self.stack.callback(s.close)
            def one(c):
                with contextlib.suppress(OSError):
                    while True: c.sendall(bytes(65536))
            def loop():
                with contextlib.suppress(OSError):
                    while True: threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()
            threading.Thread(target=loop, daemon=True).start()
        self.net.run(srv)
    def pause(self):
        "Приложение перестало читать (пауза видео, загрузки) на 330 с, потом читает дальше: выход SOCKS5 и «Напрямую»"
        self.ready(self.plain()); self.flood((SITE2, 5001))
        # SITE2 — «Напрямую» (правило r2 по адресам), SITE — через выход 1
        cs = {"SOCKS5": self.dial(SITE, 5001, timeout=5), "напрямую": self.dial(SITE2, 5001, timeout=5)}
        cs["SOCKS5"].sendall(b"x")
        for k, s in cs.items(): say(k, "до паузы", drain(s, 1))
        for t in (int(x) for x in os.environ.get("AT", "200,330").split(",")):
            pass
            time.sleep(max(0, t - (time.monotonic() - T0)))
            say("прошло", t, "с; соединений у программы:", self.stats()["exits"]["u1"]["tcp"])
        for k, s in cs.items(): say(k, "после паузы", drain(s, 3))
    def asleep(self):
        "Открытое соединение без данных, а устройство 330 с без сети (сон, самолёт); вернулось и шлёт дальше"
        self.ready(self.plain())
        cs = {"SOCKS5": self.dial(SITE, 443, timeout=5), "напрямую": self.dial(SITE2, 443, timeout=5)}
        for k, s in cs.items(): say(k, "до сна", self.says(s))
        subprocess.run(["nft", "-f", "-"], input='table ip zz { chain a { type filter hook prerouting priority -500; iifname "awg0" drop; }; }', text=True, check=True)
        t0 = time.monotonic()
        for t in (int(x) for x in os.environ.get("AT", "240,300,330").split(",")):
            time.sleep(max(0, t - (time.monotonic() - t0))); say("спит", t, "с; соединений у программы:", self.stats()["exits"]["u1"]["tcp"])
        subprocess.run(["nft", "delete", "table", "ip", "zz"], check=True); time.sleep(1)
        for k, s in cs.items():
            s.settimeout(5)
            try: say(k, "после сна", self.says(s))
            except OSError as e: say(k, "после сна ОБРЫВ", type(e).__name__)

    def asleep2(self):
        "То же у сайта из правила: ведёт посредник («Напрямую» и выход SOCKS5)"
        for to in ("direct", "up:u2"):
            self.ready(self.st(default="direct", to=to))
            s = self.dial(SITE, 443, timeout=5); say(to, "до сна", self.says(s, L.HELLO)[:12])
            subprocess.run(["nft", "-f", "-"], input='table ip zz { chain a { type filter hook prerouting priority -500; iifname "awg0" drop; }; }', text=True, check=True)
            time.sleep(int(os.environ.get("SLEEP", "330")))
            subprocess.run(["nft", "delete", "table", "ip", "zz"], check=True); time.sleep(1); s.settimeout(5)
            try: say(to, "после сна", self.says(s)[:12])
            except OSError as e: say(to, "после сна ОБРЫВ", type(e).__name__)

    # --- настоящие прокси (папка программ — REAL)
    def real(self):
        "Девять настоящих прокси через настоящий движок: TCP, UDP, отказ, тишина, закрытие вслед за клиентом, неверный пароль"
        W = os.environ["REAL"]
        def inet():
            for a in ("1.1.1.1", "8.8.8.8"): sox_net.addr("lo", a + "/32"); self.serve("CHK", (a, 443))
            for p, keep in ((7001, False), (7002, True)):      # 7001 — закрывает вслед, 7002 — сайт, который своего не закрывает
                s = socket.create_server((SITE, p), backlog=200); self.stack.callback(s.close)
                def one(c, keep):
                    with contextlib.suppress(OSError):
                        while d := c.recv(65536): c.sendall(d)
                        if keep: time.sleep(900)
                        c.close()
                def loop(s=s, keep=keep):
                    with contextlib.suppress(OSError):
                        while True: threading.Thread(target=one, args=(s.accept()[0], keep), daemon=True).start()
                threading.Thread(target=loop, daemon=True).start()
            subprocess.run(["nft", "-f", "-"], input="table ip z { chain i { type filter hook input priority 0; tcp dport 7003 drop; }; }", text=True, check=True)
        self.net.run(inet)
        U, PW = "alice", "s3cret"
        open(W + "/d.conf", "w").write(f"""logoutput: {W}/dante.log
internal: 127.0.0.1 port = 2001
external: wan0
clientmethod: none
socksmethod: none
user.privileged: root
user.unprivileged: nobody
client pass {{ from: 0.0.0.0/0 to: 0.0.0.0/0 }}
socks pass {{ from: 0.0.0.0/0 to: 0.0.0.0/0 }}
""")
        json.dump({"log": {"loglevel": "error"}, "inbounds": [{"listen": "127.0.0.1", "port": 2003, "protocol": "socks", "settings": {"auth": "password", "accounts": [{"user": U, "pass": PW}], "udp": True}}],
                   "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]}, open(W + "/x.json", "w"))
        json.dump({"log": {"level": "error"}, "inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": 2004, "users": [{"username": U, "password": PW}]}], "outbounds": [{"type": "direct"}]}, open(W + "/s.json", "w"))
        open(W + "/h.yml", "w").write(f"main:\n  workers: 1\n  port: 2005\n  listen-address: 127.0.0.1\nauth:\n  username: {U}\n  password: {PW}\n")
        open(W + "/3.cfg", "w").write(f"users {U}:CL:{PW}\nauth strong\nallow {U}\nsocks -p2006 -i127.0.0.1\n")
        P = {"dante": (2001, 0, ["danted", "-f", W + "/d.conf"]), "microsocks": (2002, 1, ["microsocks", "-i", "127.0.0.1", "-p", "2002", "-u", U, "-P", PW]),
             "xray": (2003, 1, [W + "/xray", "run", "-c", W + "/x.json"]), "sing-box": (2004, 1, [W + "/sing-box", "run", "-c", W + "/s.json"]), "hev-socks5-server": (2005, 1, [W + "/hev-srv", W + "/h.yml"]),
             "3proxy": (2006, 1, [W + "/3p/bin/3proxy", W + "/3.cfg"]), "gost": (2007, 1, [W + "/gost", "-L", f"socks5://{U}:{PW}@127.0.0.1:2007?udp=true"]),
             "ssh -D": (2008, 0, ["ssh", "-i", W + "/k", "-p", "2222", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-N", "-D", "127.0.0.1:2008", "root@127.0.0.1"]),
             "ss-local": (2009, 0, ["ss-local", "-u", "-s", "127.0.0.1", "-p", "2101", "-l", "2009", "-k", "kk", "-m", "aes-256-gcm"])}
        for c in (["/usr/sbin/sshd", "-D", "-p", "2222", "-o", "StrictModes=no", "-o", "PermitRootLogin=yes", "-o", f"AuthorizedKeysFile={W}/k.pub"], ["ss-server", "-u", "-s", "127.0.0.1", "-p", "2101", "-k", "kk", "-m", "aes-256-gcm"]):
            subprocess.Popen(c, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1)
        for name, (port, auth, cmd) in P.items():
            pr = subprocess.Popen(cmd, stdout=open(f"{W}/{name.split()[0]}.log", "a"), stderr=subprocess.STDOUT, start_new_session=True)
            for _ in range(50):
                with contextlib.suppress(OSError):
                    socket.create_connection(("127.0.0.1", port), 1).close(); break
                time.sleep(0.1)
            st = self.plain(); u = st["upstreams"][0]
            u["config"] = f"socks5://{U}:{PW}@127.0.0.1:{port}" if auth else f"socks5://127.0.0.1:{port}"
            st["upstreams"] = [u]; r = {"прокси": name}
            try:
                try: self.ready(st)
                except AssertionError: r["не готов"] = str({k: str(v.get("error")) for k, v in self.e.health.items()}); print("RESULT", json.dumps(r, ensure_ascii=False), flush=True); continue
                r["пачкой"] = self.stats()["exits"]["u1"]["burst"]
                t = time.monotonic(); s = self.dial(SITE, 7001, timeout=5); s.sendall(b"q"); s.recv(1); r["первый байт, мс"] = round(1000 * (time.monotonic() - t), 1)
                big, got = os.urandom(3_000_000), bytearray()
                th = threading.Thread(target=s.sendall, args=(big,)); th.start()
                with contextlib.suppress(OSError):
                    while len(got) < len(big): got += s.recv(262144) or 1 / 0
                th.join(); r["3 МБ туда и обратно"] = bytes(got) == big; s.close()
                ud = self.dial(SITE, 53, udp=True, timeout=3); ok = 0
                for n in (100, 1200, 1400) * 3:
                    with contextlib.suppress(OSError): ud.send(b"u" * n); ok += ud.recv(65536).endswith(b"u" * n)
                r["UDP из 9"] = ok; ud.close()
                for port_, what in ((7009, "закрытый порт"), (7003, "сайт молчит")):
                    t = time.monotonic(); e = "ответ"
                    try: x = self.dial(SITE, port_, timeout=25); x.sendall(b"q"); e = "данные" if x.recv(1) else "КОНЕЦ"
                    except TimeoutError: e = "молчит"
                    except OSError as er: e = type(er).__name__
                    r[what] = f"{e} за {time.monotonic() - t:.1f} с"
                time.sleep(12)
                b0 = self.stats()["exits"]["u1"]["tcp"]
                for port_, what in ((7001, "сайт закрывает"), (7002, "сайт не закрывает")):
                    cs = [self.dial(SITE, port_, timeout=5) for _ in range(5)]
                    for c in cs: c.sendall(b"q"); c.recv(1)
                    for c in cs: c.close()
                    row = []
                    for w in (1, 10, 60, 150):
                        time.sleep(w - (row[-1][0] if row else 0)); row.append((w, self.stats()["exits"]["u1"]["tcp"] - b0))
                    r[f"клиент закрыл 5, {what}: осталось через с"] = row
                if auth:
                    from app import socks
                    r["неверный пароль"] = str(socks.check({"host": "127.0.0.1", "port": port, "user": U, "password": "wrong"})["error"])
                    r["без пароля"] = str(socks.check({"host": "127.0.0.1", "port": port})["error"])
            except Exception as e:  # noqa: BLE001
                r["ошибка"] = repr(e)[:200]
            finally:
                print("RESULT", json.dumps(r, ensure_ascii=False), flush=True)
                with contextlib.suppress(OSError): os.killpg(pr.pid, 9)

if __name__ == "__main__":
    for name in sys.argv[2:]:
        t = Lab(name); t.setUp()
        print(f"== {name}: {getattr(Lab, name).__doc__}", flush=True)
        try: getattr(t, name)()
        finally: t.doCleanups()
    sys.stdout.flush(); os._exit(0)
