#!/usr/bin/env python3
"""ВРЕМЕННЫЙ стенд этапа 2.4, часть 5в: сценарии (шаги c5.sh prep, socks, clients, guess, scan, k1000, summary).
Часть 5в2 (исправления Н17–Н20): c7 (облако с NAT 1:1 — входящий адрес SOCKS5 именем, его разбирает панель), c11 (ответ UDP с
адреса, куда слал клиент), g7 (предел /48 до логина) — проверки вместо INFO, g8 (наплыв с 20 адресов IPv4 — вытеснение);
C5_PART — выборочный кусок группы clients для заданий поломок (c2, c7, c11).

Итог — строки «RESULT <режим> <проверка>: PASS|FAIL|INFO …» (FAIL — то, что должно было быть иначе; INFO — как ведёт себя
настоящая программа, без оценки). Удалить с веткой audit-tmp-24o.
"""
import http.cookiejar
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

MODE = os.environ["C5_MODE"]
LOGS = os.environ["C5_LOGS"]
HERE = os.environ["C5_HERE"]
DIR = "/opt/awg-router"
SDIR = DIR + "/awg-server/socks"
S1, S2, SDNS = "203.0.113.80", "203.0.113.81", "203.0.113.53"
OUT4, OUT6, CLOUD = "192.0.2.1", "2001:db8:e2e::1", "198.51.100.200"
SC = ["python3", HERE + "/sc.py"]
USERS = {"a": "c5userA", "b": "c5userB", "c": "c5userC", "g": "c5guess", "d": "c5userD"}


def pw(k):
    return f"C5-stand-pass-{k}"


def res(s):
    line = f"RESULT {MODE} {s}"
    print(line, flush=True)
    with open(os.path.join(LOGS, "results.txt"), "a") as f:
        f.write(line + "\n")


def check(name, ok, detail=""):
    res(f"{name}: {'PASS' if ok else 'FAIL'} {detail}".rstrip())
    return ok


def sh(cmd, ns=None, timeout=120, check_=False, inp=None):
    if ns:
        cmd = ["ip", "netns", "exec", ns] + cmd
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=inp, check=check_)
    except subprocess.TimeoutExpired as e:
        return subprocess.CompletedProcess(cmd, 124, e.stdout or "", "timeout")


def out(cmd, ns=None, timeout=120):
    r = sh(cmd, ns, timeout)
    return (r.stdout or "").strip().splitlines()[-1] if (r.stdout or "").strip() else f"(rc={r.returncode} {r.stderr[-160:]})"


# ------------------------------------------------------------------ API панели
class Api:
    def __init__(self):
        self.base = f"http://127.0.0.1:{os.environ['PANEL_PORT']}{os.environ.get('PANEL_BASE', '')}/api/"
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                              urllib.request.ProxyHandler({}))
        self.call("POST", "login", {"password": os.environ["PANEL_PW"]})

    def call(self, m, p, body=None, timeout=180):
        r = urllib.request.Request(self.base + p, method=m, headers={"Content-Type": "application/json"},
                                   data=json.dumps(body).encode() if body is not None else None)
        try:
            return json.loads(self.op.open(r, timeout=timeout).read() or b"{}")
        except urllib.error.HTTPError as e:
            return {"http_error": e.code, "body": e.read()[:300].decode("utf-8", "replace")}
        except Exception as e:  # noqa: BLE001
            return {"error": str(e)[:200]}


def api():
    for _ in range(60):
        a = Api()
        if "error" not in a.call("GET", "state"):
            return a
        time.sleep(2)
    return Api()


# ------------------------------------------------------------------ вход SOCKS5 по факту
def port():
    m = re.search(r"^ListenPort *= *(\d+)", open(SDIR + "/socks.conf").read(), re.M)
    return int(m.group(1))


def peers():
    """Файл панели socks.conf → {логин: адрес пользователя}."""
    t = open(SDIR + "/socks.conf").read()
    outp = {}
    for blk in t.split("[Peer]")[1:]:
        lg = re.search(r"^Login *= *(\S+)", blk, re.M)
        ad = re.search(r"^AllowedIPs *= *([\d.]+)", blk, re.M)
        if lg and ad:
            outp[lg.group(1)] = ad.group(1)
    return outp


def stats():
    r = sh(["python3", "-c", "import json,sys; sys.path.insert(0, '/opt/awg-router'); from app import socksinput as s; "
            f"print(json.dumps(s.control('{SDIR}/run/ctl.sock', {{'op': 'stats'}})))"])
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"error": (r.stderr or r.stdout)[-200:]}


def st(k):
    s = stats()
    return (s.get("stats") or s).get(k, s.get(k))


def prog_pid():
    r = sh(["pgrep", "-f", "python3 -m app.socksinput"])
    p = (r.stdout or "").split()
    return p[0] if p else None


def rss_mb():
    p = prog_pid()
    if not p:
        return None
    for ln in open(f"/proc/{p}/status"):
        if ln.startswith("VmRSS"):
            return round(int(ln.split()[1]) / 1024, 1)
    return None


def cpu_secs():
    p = prog_pid()
    if not p:
        return 0.0
    f = open(f"/proc/{p}/stat").read().rsplit(")", 1)[1].split()
    return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")


def router_ns():
    """Где пакеты пользователей входят в маршрутизатор: режим контейнера — сеть awg-router-net, хоста — сам хост."""
    if MODE == "host":
        return []
    p = sh(["docker", "inspect", "-f", "{{.State.Pid}}", "awg-router-net"]).stdout.strip()
    return ["nsenter", "-t", p, "-n"]


def name_counters(logins):
    """Счётчики запросов имён (UDP и TCP 53) с адреса каждого пользователя — у маршрутизатора: имена пользователя идут с его
    адреса (С23), а не с адреса входа."""
    pr = peers()
    lines = []
    for lg in logins:
        a = pr.get(lg)
        if a:
            n = "n_" + re.sub(r"\W", "_", lg)
            lines.append((n, a))
    t = "table inet c5cnt {\n" + "".join(f"  counter {n} {{}}\n" for n, _ in lines)
    t += "  chain pre {\n    type filter hook prerouting priority -300; policy accept;\n"
    t += "".join(f"    ip saddr {a} meta l4proto {{ tcp, udp }} th dport 53 counter name {n}\n" for n, a in lines)
    t += "  }\n}\n"
    sh(router_ns() + ["nft", "delete", "table", "inet", "c5cnt"])
    r = sh(router_ns() + ["nft", "-f", "-"], inp=t)
    return r.returncode == 0


def name_count(lg):
    n = "n_" + re.sub(r"\W", "_", lg)
    r = sh(router_ns() + ["nft", "-j", "list", "counter", "inet", "c5cnt", n])
    try:
        return json.loads(r.stdout)["nftables"][1]["counter"]["packets"]
    except (ValueError, KeyError, IndexError):
        return -1


def site_cnt():
    r = sh(["nft", "-j", "list", "counters"], ns="usite")
    d = {}
    try:
        for x in json.loads(r.stdout)["nftables"]:
            if "counter" in x:
                d[x["counter"]["name"]] = x["counter"]["packets"]
    except (ValueError, KeyError):
        pass
    return d


def leak_check(tag):
    c = site_cnt()
    s1log = os.path.join(LOGS, "echo-s1.log")
    n1 = sum(1 for _ in open(s1log)) if os.path.exists(s1log) else 0
    check(f"{tag}: nothing reached SITE1 behind the dead exit", c.get("s1t", 0) == 0 and c.get("s1u", 0) == 0 and n1 == 0,
          f"(SYN {c.get('s1t')}, UDP {c.get('s1u')}, echo lines {n1})")


# ------------------------------------------------------------------ шаги
def prep():
    a = api()
    for _ in range(180):
        s = a.call("GET", "state")
        if (s.get("version") or {}).get("current") == "1.27.0" and s.get("target"):
            break
        time.sleep(1)
    k1 = sh(["docker", "exec", "awg-router", "awg", "genkey"]).stdout.strip()
    k2 = sh(["docker", "exec", "-i", "awg-router", "awg", "pubkey"],
            inp=sh(["docker", "exec", "awg-router", "awg", "genkey"]).stdout).stdout.strip()
    conf = (f"[Interface]\nPrivateKey = {k1}\nAddress = 10.99.0.2/32\n\n[Peer]\nPublicKey = {k2}\n"
            f"AllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.10:51820\n")
    eid = a.call("POST", "upstreams", {"name": "dead-exit", "config": conf, "fallback": "block", "make_default": True}).get("id")
    lid = a.call("POST", "lists", {"kind": "manual", "source": f"{S2}/32\n{SDNS}/32", "name": "site2"}).get("id")
    r1 = a.call("PUT", "routing", {"default": f"up:{eid}", "rules": [{"lists": [lid], "outbound": "direct"}]})
    r2 = a.call("PUT", "server", {"panel_dns": False, "client_dns": [SDNS], "confirm": True})
    res(f"prep: dead exit {eid}, list {lid}, routing {str(r1)[:80]}, DNS servers {SDNS} without DNS on the server {str(r2)[:120]}")


def socks():
    a = api()
    r = a.call("PUT", "server", {"socks": {"on": True}})
    for i in range(120):
        if os.path.exists(SDIR + "/socks.conf") and st("tcp"):
            break
        time.sleep(1)
    res(f"socks: on after {i}s, port {port()}, the program listens on TCP {st('tcp')} UDP {st('udp')}: {str(r)[:120]}")
    pks = {}
    for k, lg in USERS.items():
        u = a.call("POST", "users", {"name": f"c5-{k}", "proto": "socks", "login": lg, "password": pw(k)})
        pks[lg] = u.get("public_key")
        if not pks[lg]:
            res(f"socks: no user {lg}: {str(u)[:200]}")
    json.dump(pks, open(os.path.join(LOGS, "pks.json"), "w"))
    time.sleep(3)
    res(f"socks: users {sorted(peers())}, accept {(a.call('GET', 'server').get('socks') or {}).get('accept')}")
    open(os.path.join(LOGS, "port"), "w").write(str(port()))
    sh(["bash", HERE + "/c5.sh", MODE, "cloud", str(port())])


def sc(*args, ns="uout", timeout=60):
    return out(SC + [str(x) for x in args], ns=ns, timeout=timeout)


# ------------------------------------------------------------------ туннели клиентов (hev-socks5-tunnel, sing-box, Xray)
class Tunnel:
    def __init__(self, kind, ns, login, password, proxy, prt, extra=None):
        self.kind, self.ns, self.dev, self.p = kind, ns, None, None
        tag = f"{kind}-{ns}-{login}"
        self.logp = os.path.join(LOGS, f"tun-{tag}.log")
        if kind == "hev":
            self.dev = "hev0"
            conf = os.path.join(LOGS, f"{tag}.yml")
            udp = (extra or {}).get("udp", "udp")
            ua = (extra or {}).get("udp_address")
            with open(conf, "w") as f:
                f.write(f"tunnel:\n  name: '{self.dev}'\n  mtu: 1500\n  ipv4: '198.18.0.1'\nsocks5:\n  address: '{proxy}'\n"
                        f"  port: {prt}\n  udp: '{udp}'\n  username: '{login}'\n  password: '{password}'\n"
                        + (f"  udp-address: '{ua}'\n" if ua else "")
                        + "misc:\n  log-file: stderr\n  log-level: warn\n  connect-timeout: 5000\n"
                        f"  udp-read-write-timeout: {os.environ.get('HEV_UDP', '4000')}\n")
            cmd = ["/usr/local/bin/hev-socks5-tunnel", conf]
        elif kind == "sb":
            self.dev = "sbt0"
            conf = os.path.join(LOGS, f"{tag}.json")
            json.dump({"log": {"level": "warn"},
                       "inbounds": [{"type": "tun", "tag": "tun", "interface_name": self.dev, "address": ["172.19.0.1/30"],
                                     "mtu": 1500, "auto_route": False, "stack": "gvisor", "udp_timeout": os.environ.get("SB_UDP", "4s")}],
                       "outbounds": [{"type": "socks", "tag": "px", "server": proxy, "server_port": prt, "version": "5",
                                      "username": login, "password": password}],
                       "route": {"final": "px"}}, open(conf, "w"))
            cmd = ["/usr/local/bin/sing-box", "run", "-c", conf, "--disable-color"]
        else:   # xray: местный вход SOCKS5 без логина на 127.0.0.1:10808, выход — наш вход SOCKS5
            conf = os.path.join(LOGS, f"{tag}.json")
            json.dump({"log": {"loglevel": "warning"},
                       "inbounds": [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks",
                                     "settings": {"auth": "noauth", "udp": True, "ip": "127.0.0.1"}}],
                       "outbounds": [{"protocol": "socks", "settings": {"servers": [
                           {"address": proxy, "port": prt, "users": [{"user": login, "pass": password}]}]}}]},
                      open(conf, "w"))
            cmd = ["/usr/local/bin/xray", "run", "-c", conf]
        sh(["ip", "link", "set", "lo", "up"], ns=ns)
        self.p = subprocess.Popen(["ip", "netns", "exec", ns] + cmd, stdout=open(self.logp, "ab"), stderr=subprocess.STDOUT)
        end = time.time() + 15
        while time.time() < end:
            if self.dev is None:
                if sh(["ss", "-Hltn", "sport = :10808"], ns=ns).stdout.strip():
                    break
            elif sh(["ip", "link", "show", self.dev], ns=ns).returncode == 0:
                break
            time.sleep(0.2)
        if self.dev:
            sh(["ip", "link", "set", self.dev, "up"], ns=ns)
            for d in (S1, S2, SDNS):
                sh(["ip", "route", "replace", d + "/32", "dev", self.dev], ns=ns)
        time.sleep(1)

    def alive(self):
        return self.p.poll() is None

    def stop(self):
        if self.p and self.p.poll() is None:
            self.p.terminate()
            try:
                self.p.wait(10)
            except subprocess.TimeoutExpired:
                self.p.kill()
        if self.dev:
            for d in (S1, S2, SDNS):
                sh(["ip", "route", "del", d + "/32"], ns=self.ns)
        time.sleep(1)

    def tail(self):
        try:
            return open(self.logp, errors="replace").read()[-300:].replace("\n", " | ")
        except OSError:
            return ""


def tun_tcp(ns):
    r = sh(["curl", "-s", "-m", "8", f"http://{S2}:8090/x"], ns=ns, timeout=15)
    return "OK" if "SITE-ANSWER" in r.stdout else f"FAIL(rc={r.returncode})"


def tun_s1(ns):
    r = sh(["curl", "-s", "-m", "5", f"http://{S1}:8090/x"], ns=ns, timeout=10)
    return "ANSWERED" if "SITE-ANSWER" in r.stdout else "no answer"


def uflow(ns, tag, secs=16, nshort=0, at=0):
    return out(["python3", HERE + "/uflow.py", S2, "17", tag, str(secs), str(nshort)] + ([f"{at:.3f}"] if at else []),
               ns=ns, timeout=secs + 30)


def rep_code(err):
    """Код ответа SOCKS5 из строки curl: «… (8)» в конце."""
    m = re.findall(r"\((\d+)\)", err or "")
    return m[-1] if m else "?"


def verdict(line):
    m = re.search(r"verdict=(\w+)", line or "")
    return m.group(1) if m else "?"


# ------------------------------------------------------------------ группа clients
CLOUD_NAME = "cloud.c5.test"


def cloud_name(a):
    """Н19: входящий адрес SOCKS5 — имя «облака» (у людей — публичный адрес облака или его имя DDNS); имя знает только
    /etc/hosts контейнера панели — разбирает его сама панель (в своём потоке), программа получает адрес в файле настроек."""
    sh(["docker", "exec", "awg-router", "sh", "-c", f"grep -q {CLOUD_NAME} /etc/hosts || echo '{CLOUD} {CLOUD_NAME}' >> /etc/hosts"])
    r = a.call("PUT", "server", {"socks": {"extra_hosts": [CLOUD_NAME], "client_host": CLOUD_NAME, "confirm": True}})
    got = None
    t0 = time.time()
    while time.time() - t0 < 90:
        try:
            got = json.load(open(SDIR + "/run/input.json")).get("public")
        except (OSError, ValueError):
            got = None
        if got and CLOUD in got:
            break
        time.sleep(1)
    check("c7 the panel gave the program the cloud's public address (a name it resolved itself)", bool(got) and got[0] == CLOUD,
          f"public {got} after {round(time.time() - t0)} s; api {str(r)[:100]}")


def clients():
    a = api()
    p = port()
    lA, lB, lC = USERS["a"], USERS["b"], USERS["c"]
    name_counters([lA, lB, lC, USERS["d"]])
    part = os.environ.get("C5_PART")
    if part:                            # задание поломки: только свой кусок
        if part == "c2":
            hev_swap(p, lA)
        elif part == "c7":
            cloud_name(a)
            cloud(p)
        elif part == "c11":
            multi_ip(a, p)
        leak_check(part)
        return
    # c1 curl: имя разбирает прокси (socks5h), адрес, сайт за мёртвым выходом, неверный пароль, без логина, IPv6, имя без IPv4
    for who, ns, px in (("out4", "uout", OUT4), ("out6", "uout", f"[{OUT6}]"), ("loc", None, "127.0.0.1"),
                        ("nat", "ucl1", OUT4)):
        def curl(url, user=f"{lA}:{pw('a')}", scheme="socks5h"):
            cred = f"{user}@" if user else ""
            r = sh(["curl", "-s", "-S", "-m", "8", "-x", f"{scheme}://{cred}{px}:{p}", url], ns=ns, timeout=15)
            return r.returncode, ("SITE-ANSWER" in r.stdout), (r.stderr or "").strip()[-110:]
        n0 = name_count(lA)
        rc, ok, err = curl(f"http://s2-{who}.p5c:8090/x")       # своё имя у каждой стороны: у пользователя кэш имён
        n1 = name_count(lA)
        check(f"c1 curl {who} socks5h name -> SITE2", ok and n1 > n0, f"rc={rc} names from the user's own address +{n1 - n0} {err}")
        rc, ok, err = curl(f"http://{S2}:8090/x", scheme="socks5")
        check(f"c1 curl {who} socks5 address -> SITE2", ok, f"rc={rc} {err}")
        rc, ok, err = curl(f"http://{S1}:8090/x")
        check(f"c1 curl {who} -> SITE1 behind the dead exit refused", not ok, f"rc={rc} {err}")
        rc, ok, err = curl("http://site1.p5c:8090/x")
        check(f"c1 curl {who} socks5h -> site1.p5c (dead exit) refused", not ok, f"rc={rc} {err}")
        rc, ok, err = curl(f"http://{S2}:8090/x", user=f"{lA}:wrong-password-1")
        check(f"c1 curl {who} wrong password refused", not ok and rc == 97, f"rc={rc} {err}")
        rc, ok, err = curl(f"http://{S2}:8090/x", user="")
        check(f"c1 curl {who} without a login refused", not ok and rc == 97, f"rc={rc} {err}")
        rc, ok, err = curl("http://[2001:db8:5c::1]:8090/x", scheme="socks5")
        check(f"c1 curl {who} IPv6 destination refused (0x08)", not ok and rep_code(err) == "8", f"rc={rc} {err}")
        rc, ok, err = curl("http://v6only.p5c:8090/x")
        check(f"c1 curl {who} a name with only IPv6 refused (0x08)", not ok and rep_code(err) == "8", f"rc={rc} {err}")
        rc, ok, err = curl("http://both.p5c:8090/x")
        check(f"c1 curl {who} a name with IPv4 and IPv6 -> IPv4", ok, f"rc={rc} {err}")
        rc, ok, err = curl("http://nosuch.p5c:8090/x")
        res(f"c1 curl {who} no such name: INFO rc={rc} {err}")
    leak_check("c1")
    # c12 два логина с одного адреса, оба ждут первой датаграммы (свой клиент: настоящие так почти не попадают) — датаграмма
    # второго не уходит ни с чьего адреса, пока непонятно, чья она
    a0 = st("udp_ambiguous")
    r = sc("amb", OUT4, p, lA, pw("a"), USERS["d"], pw("d"), S2, 17, "--bind", "192.0.2.33")
    check("c12 two logins ask for UDP from one address: the second waits for the first one's datagram, then both work",
          r == "AMB second-waits first-answered second-opened second-answered", f"{r}; udp_ambiguous +{(st('udp_ambiguous') or 0) - (a0 or 0)}")
    if os.environ.get("C5_QUICK"):
        return

    # c2 hev-socks5-tunnel за NAT с подменой порта: TCP, UDP, сайт за мёртвым выходом, «перестановка» связок
    hev_swap(p, lA)

    # c3 sing-box (tun, gvisor) за тем же NAT — другой «телефон»
    t = Tunnel("sb", "ucl2", lB, pw("b"), OUT4, p)
    check("c3 sing-box: TCP through the tunnel -> SITE2", tun_tcp("ucl2") == "OK", t.tail() if not t.alive() else "")
    check("c3 sing-box: SITE1 through the tunnel - no answer", tun_s1("ucl2") == "no answer")
    v = uflow("ucl2", "sbone")
    check("c3 sing-box behind a port-changing NAT: one UDP flow answered", verdict(v) == "OK", v + " " + (t.tail() if verdict(v) != "OK" else ""))
    dead = 0
    for i in range(8):
        v = uflow("ucl2", f"sbsw{i}", 16, 6)
        res(f"c3 sing-box swap round {i}: INFO {v}")
        dead += verdict(v) != "OK"
    check("c3 sing-box: a long UDP flow survives the end of short flows of the same login (8 rounds)", dead == 0,
          f"long flow lost its UDP in {dead}/8 rounds")
    t.stop()

    # c4 Xray (socks-выход к нашему входу), местный вход без логина: TCP и UDP
    t = Tunnel("xray", "ucl1", lC, pw("c"), OUT4, p)
    r = out(SC + ["tcp", "127.0.0.1", "10808", "-", "-", S2, "8090"], ns="ucl1")
    check("c4 xray: TCP -> SITE2", r == "OK", r + ("" if r == "OK" else " " + t.tail()))
    r = out(SC + ["udp", "127.0.0.1", "10808", "-", "-", S2, "17", "--n", "5", "--tag", "xr"], ns="ucl1")
    check("c4 xray: UDP echo", r.startswith("UDP 5/5") or r.startswith("UDP 4/5"), r + ("" if "UDP 5/5" in r else " " + t.tail()))
    t.stop()

    # c5 две программы с одного адреса (два телефона за одним NAT), разные логины: UDP обеих в один миг
    ta = Tunnel("hev", "ucl1", lA, pw("a"), OUT4, p)
    tb = Tunnel("sb", "ucl2", lB, pw("b"), OUT4, p)
    a0 = st("udp_ambiguous")
    okn = 0
    for i in range(6):
        at = time.time() + 1.5
        pa = subprocess.Popen(["ip", "netns", "exec", "ucl1", "python3", HERE + "/uflow.py", S2, "17", f"tA{i}", "14", "0", f"{at:.3f}"],
                              stdout=subprocess.PIPE, text=True)
        pb = subprocess.Popen(["ip", "netns", "exec", "ucl2", "python3", HERE + "/uflow.py", S2, "17", f"tB{i}", "14", "0", f"{at:.3f}"],
                              stdout=subprocess.PIPE, text=True)
        va, vb = pa.communicate(60)[0].strip(), pb.communicate(60)[0].strip()
        res(f"c5 two logins from one address round {i}: INFO {va} || {vb}")
        okn += verdict(va) == "OK" and verdict(vb) == "OK"
    check("c5 two logins from one address: both flows answered in every round", okn == 6, f"{okn}/6; udp_ambiguous +{(st('udp_ambiguous') or 0) - (a0 or 0)}")
    # тот же сценарий, у второго логина — личное «Блокировать» на всё: его датаграммы не должны дойти ни одним путём
    pks = json.load(open(os.path.join(LOGS, "pks.json")))
    rb = a.call("PUT", "clients/" + urllib.parse.quote(pks[lB], safe=""), {"outbound": "block", "rules_mode": "custom", "rules": []})
    time.sleep(6)
    e0 = sum(1 for ln in open(os.path.join(LOGS, "echo-s2.log")) if " tB" in ln or ln.split()[-1].startswith("xB"))
    for i in range(4):
        at = time.time() + 1.5
        pa = subprocess.Popen(["ip", "netns", "exec", "ucl1", "python3", HERE + "/uflow.py", S2, "17", f"yA{i}", "10", "0", f"{at:.3f}"],
                              stdout=subprocess.PIPE, text=True)
        pb = subprocess.Popen(["ip", "netns", "exec", "ucl2", "python3", HERE + "/uflow.py", S2, "17", f"xB{i}", "10", "0", f"{at:.3f}"],
                              stdout=subprocess.PIPE, text=True)
        va, vb = pa.communicate(60)[0].strip(), pb.communicate(60)[0].strip()
        res(f"c5 blocked second login round {i}: INFO {va} || {vb}")
    e1 = sum(1 for ln in open(os.path.join(LOGS, "echo-s2.log")) if ln.split()[-1].startswith("xB"))
    check("c5 the blocked login's datagrams never reach the site (not even through the other login's association)",
          e1 == 0, f"xB lines at the echo: {e1} (before {e0}); api {str(rb)[:80]}")
    a.call("PUT", "clients/" + urllib.parse.quote(pks[lB], safe=""), {"outbound": "inherit", "rules_mode": "inherit"})
    tb.stop()
    # c6 две программы одного логина с одного адреса: оба потока
    tb = Tunnel("sb", "ucl2", lA, pw("a"), OUT4, p)
    a0 = st("udp_ambiguous")
    okn = 0
    for i in range(4):
        at = time.time() + 1.5
        pa = subprocess.Popen(["ip", "netns", "exec", "ucl1", "python3", HERE + "/uflow.py", S2, "17", f"sA{i}", "14", "0", f"{at:.3f}"],
                              stdout=subprocess.PIPE, text=True)
        pb = subprocess.Popen(["ip", "netns", "exec", "ucl2", "python3", HERE + "/uflow.py", S2, "17", f"sB{i}", "14", "0", f"{at:.3f}"],
                              stdout=subprocess.PIPE, text=True)
        va, vb = pa.communicate(60)[0].strip(), pb.communicate(60)[0].strip()
        res(f"c6 one login, two programs, one address round {i}: INFO {va} || {vb}")
        okn += verdict(va) == "OK" and verdict(vb) == "OK"
    check("c6 one login, two programs from one address: both UDP flows answered", okn == 4,
          f"{okn}/4; udp_ambiguous +{(st('udp_ambiguous') or 0) - (a0 or 0)}")
    ta.stop()
    tb.stop()

    # c7 сервер за NAT 1:1 облака: адрес на интерфейсе частный — в ответе на UDP ASSOCIATE публичный (Н19, часть 5в2)
    cloud_name(a)
    cloud(p)

    # c8 Chrome: SOCKS5 с логином и паролем не умеет — ни одного соединения дальше приветствия
    n0 = st("no_auth")
    r = sh(["timeout", "40", "google-chrome", "--headless=new", "--no-sandbox", "--disable-gpu", "--user-data-dir=/tmp/c5chrome",
            f"--proxy-server=socks5://{OUT4}:{p}", "--dump-dom", f"http://{S2}:8090/x"], ns="uout", timeout=60)
    res(f"c8 Chrome with --proxy-server=socks5://<proxy> (no login possible): INFO page {'loaded' if 'SITE-ANSWER' in r.stdout else 'NOT loaded'}; "
        f"the input saw no_auth +{(st('no_auth') or 0) - (n0 or 0)}")
    # c9 hev в своём режиме UDP поверх TCP (команда не из RFC 1928) — отказ «команда не поддерживается»
    t = Tunnel("hev", "ucl1", lA, pw("a"), OUT4, p, {"udp": "tcp"})
    u0 = st("udp_in")
    v = uflow("ucl1", "hevtcp", 8)
    res(f"c9 hev with udp: 'tcp' (its own UDP-in-TCP): INFO TCP {tun_tcp('ucl1')}, UDP {v}; the input's udp_in +{(st('udp_in') or 0) - (u0 or 0)}")
    t.stop()
    multi_ip(a, p)
    jitter(a, p)
    leak_check("clients")
    res(f"clients: program stats {json.dumps({k: (stats().get('stats') or stats()).get(k) for k in ('auth_ok', 'auth_fail', 'no_auth', 'udp_in', 'udp_out', 'udp_drop', 'udp_ambiguous', 'dns_q', 'not_allowed', 'atyp')})}")


def hev_swap(p, lA):
    t = Tunnel("hev", "ucl1", lA, pw("a"), OUT4, p)
    check("c2 hev: TCP through the tunnel -> SITE2", tun_tcp("ucl1") == "OK", t.tail() if not t.alive() else "")
    check("c2 hev: SITE1 through the tunnel - no answer", tun_s1("ucl1") == "no answer")
    v = uflow("ucl1", "hevone")
    check("c2 hev behind a port-changing NAT: one UDP flow answered", verdict(v) == "OK", v)
    a0 = st("udp_ambiguous")
    dead = 0
    for i in range(8):
        v = uflow("ucl1", f"hevsw{i}", 16, 6)
        res(f"c2 hev swap round {i}: INFO {v}")
        dead += verdict(v) != "OK"
    check("c2 hev: a long UDP flow survives the end of short flows of the same login (8 rounds, 6 short each)", dead == 0,
          f"long flow lost its UDP in {dead}/8 rounds; udp_ambiguous +{(st('udp_ambiguous') or 0) - (a0 or 0)}")
    t.stop()


def cloud(p):
    """c7: клиенты знают публичный 198.51.100.200, на интерфейсе сервера — частный 10.240.0.1 (DNAT «облака»). В ответе на
    UDP ASSOCIATE — публичный адрес из входящего адреса SOCKS5 (Н19): UDP у hev, sing-box и Xray — работает."""
    lA, lB, lC = USERS["a"], USERS["b"], USERS["c"]
    r = out(SC + ["udp", CLOUD, str(p), lA, pw("a"), S2, "17", "--n", "3", "--tag", "cl"], ns="uout")
    res(f"c7 cloud NAT, own client (sends to the proxy address): INFO {r}")
    for kind, ns, lg, k, extra in (("hev", "ucl1", lA, "a", None), ("sb", "ucl2", lB, "b", None),
                                   ("hev", "ucl1", lA, "a", {"udp_address": CLOUD})):
        t = Tunnel(kind, ns, lg, pw(k), CLOUD, p, extra)
        tcp = tun_tcp(ns)
        v = uflow(ns, f"cl{kind}", 10)
        check(f"c7 cloud NAT {kind}{' with udp-address' if extra else ''}: TCP and UDP through the tunnel",
              tcp == "OK" and verdict(v) == "OK", f"TCP {tcp}, UDP {verdict(v)} ({v})" + ("" if verdict(v) == "OK" else " " + t.tail()))
        t.stop()
    t = Tunnel("xray", "ucl1", lC, pw("c"), CLOUD, p)
    r = out(SC + ["udp", "127.0.0.1", "10808", "-", "-", S2, "17", "--n", "5", "--tag", "xrc"], ns="ucl1")
    check("c7 cloud NAT xray: UDP echo", r.startswith("UDP 5/5") or r.startswith("UDP 4/5"), r)
    t.stop()


def multi_ip(a, p):
    """c11: сервер с несколькими адресами — клиент подключился не к основному. Ответ на UDP уходит с адреса, который выберет
    ядро (основной), а клиенты hev и sing-box держат сокет UDP «подключённым» к адресу из ответа — чужой адрес отбрасывают."""
    sh(["ip", "addr", "add", "192.0.2.100/24", "dev", "uo0"])
    sh(["ip", "-6", "addr", "add", "2001:db8:e2e::100/64", "dev", "uo0", "nodad"])
    time.sleep(2)
    for kind, ns, lg, k, px in (("hev", "ucl1", USERS["a"], "a", "192.0.2.100"), ("sb", "ucl2", USERS["b"], "b", "192.0.2.100"),
                                ("hev", "uout", USERS["a"], "a", "2001:db8:e2e::1"), ("hev", "uout", USERS["a"], "a", "2001:db8:e2e::100"),
                                ("sb", "uout", USERS["b"], "b", "2001:db8:e2e::100")):
        t = Tunnel(kind, ns, lg, pw(k), px, p)
        v = uflow(ns, f"mi{kind}", 10)
        tcp = tun_tcp(ns)
        check(f"c11 the proxy at {'the primary' if px.endswith('::1') else 'an extra'} address {px} ({kind}, {ns}): TCP and UDP",
              tcp == "OK" and verdict(v) == "OK", f"TCP {tcp}, UDP {verdict(v)} ({v})")
        t.stop()
    r = out(SC + ["udp", "192.0.2.100", str(p), USERS["a"], pw("a"), S2, "17", "--n", "3", "--tag", "mi"], ns="uout")
    res(f"c11 own client (accepts a reply from any address) to the extra address: INFO {r}")
    sh(["ip", "addr", "del", "192.0.2.100/24", "dev", "uo0"])
    sh(["ip", "-6", "addr", "del", "2001:db8:e2e::100/64", "dev", "uo0"])


def jitter(a, p):
    """c10: как в мобильной сети — задержка 30 мс ± 25 мс на линиях «телефонов» в обе стороны (пакеты обгоняют друг друга):
    связки одного логина и двух логинов с одного адреса ждут первой датаграммы одновременно чаще."""
    for n in ("1", "2"):
        sh(["tc", "qdisc", "replace", "dev", f"ul{n}", "root", "netem", "delay", "30ms", "25ms"], ns="uout")
        sh(["tc", "qdisc", "replace", "dev", f"ulc{n}", "root", "netem", "delay", "30ms", "25ms"], ns=f"ucl{n}")
    q = out(["tc", "qdisc", "show", "dev", "ul1"], ns="uout")
    res(f"c10 jitter on the phones' links: INFO {q}")
    a0 = st("udp_ambiguous")
    for kind, ns, lg, k in (("hev", "ucl1", USERS["a"], "a"), ("sb", "ucl2", USERS["b"], "b")):
        t = Tunnel(kind, ns, lg, pw(k), OUT4, p)
        dead = 0
        for i in range(8):
            v = uflow(ns, f"j{kind}{i}", 16, 8)
            res(f"c10 {kind} swap with jitter round {i}: INFO {v}")
            dead += verdict(v) != "OK"
        check(f"c10 {kind} with jitter: a long UDP flow survives the end of short flows of the same login (8 rounds, 8 short)",
              dead == 0, f"long flow lost its UDP in {dead}/8 rounds; udp_ambiguous +{(st('udp_ambiguous') or 0) - (a0 or 0)}")
        t.stop()
    ta = Tunnel("hev", "ucl1", USERS["a"], pw("a"), OUT4, p)
    tb = Tunnel("sb", "ucl2", USERS["b"], pw("b"), OUT4, p)
    a0 = st("udp_ambiguous")
    okn = 0
    for i in range(8):
        at = time.time() + 1.5
        pa = subprocess.Popen(["ip", "netns", "exec", "ucl1", "python3", HERE + "/uflow.py", S2, "17", f"jA{i}", "12", "3", f"{at:.3f}"],
                              stdout=subprocess.PIPE, text=True)
        pb = subprocess.Popen(["ip", "netns", "exec", "ucl2", "python3", HERE + "/uflow.py", S2, "17", f"jB{i}", "12", "3", f"{at:.3f}"],
                              stdout=subprocess.PIPE, text=True)
        va, vb = pa.communicate(60)[0].strip(), pb.communicate(60)[0].strip()
        res(f"c10 two logins from one address with jitter round {i}: INFO {va} || {vb}")
        okn += verdict(va) == "OK" and verdict(vb) == "OK"
    check("c10 two logins from one address with jitter: both answered in every round", okn == 8, f"{okn}/8; udp_ambiguous +{(st('udp_ambiguous') or 0) - (a0 or 0)}, udp_drop {st('udp_drop')}")
    ta.stop()
    tb.stop()
    for n in ("1", "2"):
        sh(["tc", "qdisc", "del", "dev", f"ul{n}", "root"], ns="uout")
        sh(["tc", "qdisc", "del", "dev", f"ulc{n}", "root"], ns=f"ucl{n}")


# ------------------------------------------------------------------ группа guess
def guess():
    a = api()
    p = port()
    lg, good = USERS["g"], pw("g")
    ev0 = len(a.call("GET", "state").get("events") or [])
    srv0 = a.call("GET", "server").get("socks") or {}
    f0, fa0 = srv0.get("fails_day") or 0, srv0.get("fail_addrs_day") or 0
    # g1 IPv4: 8 неверных с адреса — девятый (верный) с него отказан; с соседнего адреса — входит
    r = sc("guess", OUT4, p, lg, "bad-password-01", 8, "--bind", "192.0.2.11")
    check("g1 IPv4: 8 wrong passwords answered as wrong", r.split().count("AUTHFAIL") == 8, r)
    r1 = sc("guess", OUT4, p, lg, good, 1, "--bind", "192.0.2.11")
    r2 = sc("guess", OUT4, p, lg, good, 1, "--bind", "192.0.2.12")
    check("g1 IPv4: the right password from the same address refused, from another one in", r1 == "AUTHFAIL" and r2 == "OK", f"{r1} / {r2}")
    # g1b (Ч6.04) устройство со старым паролем стучится 60 раз подряд — сосед за тем же адресом входит
    r = sc("guess", OUT4, p, lg, "an-old-password-77", 60, "--same", "--bind", "192.0.2.13")
    r1 = sc("guess", OUT4, p, lg, good, 1, "--bind", "192.0.2.13")
    check("g1b one old password 60 times from an address: the right one from the same address still gets in",
          r.split().count("AUTHFAIL") == 60 and r1 == "OK", f"{r.split().count('AUTHFAIL')} / {r1}")
    # g2 IPv6 /64: соседний адрес той же /64 отказан, другая /64 той же /48 — входит
    r = sc("guess", OUT6, p, lg, "bad-password-02", 8, "--bind", "2001:db8:e2e::3")
    r1 = sc("guess", OUT6, p, lg, good, 1, "--bind", "2001:db8:e2e::4")
    r2 = sc("guess", OUT6, p, lg, good, 1, "--bind", "2001:db8:e2e:1::2")
    check("g2 IPv6 /64: another address of the same /64 refused, another /64 in", r1 == "AUTHFAIL" and r2 == "OK", f"{r} -> {r1} / {r2}")
    # g3 /48: после g2 в ней 8 неверных; ещё 23 (всего 31) — новая /64 входит; ещё 1 (32) — новая /64 отказана, другая /48 входит
    sent = 0
    for i, n in ((2, 6), (3, 6), (4, 6), (5, 5)):
        rr = sc("guess", OUT6, p, lg, f"bad-password-3{i}", n, "--bind", f"2001:db8:e2e:{i}::2")
        sent += rr.split().count("AUTHFAIL")
    r1 = sc("guess", OUT6, p, lg, good, 1, "--bind", "2001:db8:e2e:8::2")
    rr = sc("guess", OUT6, p, lg, "bad-password-39", 1, "--bind", "2001:db8:e2e:6::2")
    r2 = sc("guess", OUT6, p, lg, good, 1, "--bind", "2001:db8:e2e:9::2")
    r3 = sc("guess", OUT6, p, lg, good, 1, "--bind", "2001:db8:e2f:1::2")
    check("g3 IPv6 /48: 31 wrong - a new /64 still in; 32 - a new /64 refused, another /48 in",
          r1 == "OK" and r2 == "AUTHFAIL" and r3 == "OK", f"sent {sent}+{rr}: {r1} / {r2} / {r3}")
    # g4 счётчик «Неверный пароль за сутки» — то, что видит «Сервер»
    srv = a.call("GET", "server").get("socks") or {}
    f, fa = (srv.get("fails_day") or 0) - f0, (srv.get("fail_addrs_day") or 0) - fa0
    check("g4 the Server tab counts the wrong passwords of the day and their addresses", f == 8 + 60 + 8 + 24 and fa == 8,
          f"fails_day +{f} (expected 100: blocked tries are not counted), fail_addrs_day +{fa} (expected 8: two IPv4, six /64)")
    # g5 ни одного события (и Telegram — события туда и идут)
    ev = a.call("GET", "state").get("events") or []
    new = ev[:max(0, len(ev) - ev0)] if len(ev) >= ev0 else ev
    check("g5 no event about guessed passwords (nothing for Telegram)", len(ev) == ev0 or not any("socks" in json.dumps(e).lower() for e in new),
          f"events {ev0} -> {len(ev)}")
    # g6 соединения до логина: 120 с одного адреса — 96 ждут, 24 закрыты сразу; все 96 закрыты через ~10 с; соседний входит
    hp = subprocess.Popen(["ip", "netns", "exec", "uout"] + SC + ["hold", OUT4, str(p), "120", "--bind", "192.0.2.21", "--secs", "14"],
                          stdout=subprocess.PIPE, text=True)
    time.sleep(2)
    r2 = sc("tcp", OUT4, p, lg, good, S2, 8090, "--bind", "192.0.2.22")
    h = hp.communicate(40)[0].strip()
    m = re.search(r"closed_within_2s=(\d+) alive_after_1s=(\d+) closed_later=(\d+)", h)
    check("g6 120 idle connections from one address: 96 wait, 24 closed at once, the waiting closed after ~10 s; a neighbour gets in",
          bool(m) and m.group(1) == "24" and m.group(3) == "96" and r2 == "OK", f"{h} / neighbour {r2}")
    # g7 то же с одной IPv6 /48, но с 20 разных /64 по 30 — предел всего (512) до логина: что видит чужой пользователь
    procs = []
    for i in range(16, 36):
        procs.append(subprocess.Popen(["ip", "netns", "exec", "uout"] + SC + ["hold", OUT6, str(p), "30", "--bind",
                                                                              f"2001:db8:e2e:{i:x}::2", "--secs", "14"],
                                      stdout=subprocess.PIPE, text=True))
    time.sleep(3)
    t0 = time.time()
    seen = []
    while time.time() - t0 < 20:
        seen.append(sc("tcp", OUT4, p, lg, good, S2, 8090, "--bind", "192.0.2.23", timeout=20))
        if seen[-1] == "OK":
            break
        time.sleep(1)
    hs = [pp.communicate(60)[0].strip() for pp in procs]
    held = sum(int(re.search(r"alive_after_1s=(\d+)", x).group(1)) for x in hs if "alive_after_1s" in x)
    check("g7 a flood of idle connections from one IPv6 /48 (20 /64 x 30 = 600): at most 192 wait, an IPv4 user in at once",
          held <= 192 and seen[:1] == ["OK"],
          f"waiting before login {held} (limit 192 a /48); an IPv4 user meanwhile: {' '.join(seen[:6])}"
          f"{' …' if len(seen) > 6 else ''} -> in after {round(time.time() - t0, 1) if seen and seen[-1] == 'OK' else 'never (20 s)'}")
    # g8 наплыв с 20 адресов IPv4 по 60 (1200 > 1024 всего): новое соединение вытесняет самое старое ждущее у самого большого
    # адреса — пользователь с другого адреса входит сразу (Н20)
    e0 = st("evicted") or 0
    procs = []
    for i in range(30, 50):
        procs.append(subprocess.Popen(["ip", "netns", "exec", "uout"] + SC + ["hold", OUT4, str(p), "60", "--bind",
                                                                              f"192.0.2.{i}", "--secs", "14"],
                                      stdout=subprocess.PIPE, text=True))
    time.sleep(3)
    t0 = time.time()
    seen = []
    while time.time() - t0 < 20:
        seen.append(sc("tcp", OUT4, p, lg, good, S2, 8090, "--bind", "192.0.2.24", timeout=20))
        if seen[-1] == "OK":
            break
        time.sleep(1)
    hs = [pp.communicate(60)[0].strip() for pp in procs]
    held = sum(int(re.search(r"alive_after_1s=(\d+)", x).group(1)) for x in hs if "alive_after_1s" in x)
    ev = (st("evicted") or 0) - e0
    check("g8 a flood of idle connections from 20 IPv4 addresses (1200, more than 1024 in all): the oldest are pushed out, "
          "a user from another address in at once", seen[:1] == ["OK"] and ev > 0 and held <= 1024,
          f"waiting {held}, evicted +{ev}; the user: {' '.join(seen[:6])}")
    s = stats()
    res(f"guess: program stats {json.dumps({k: (s.get('stats') or s).get(k) for k in ('auth_ok', 'auth_fail', 'auth_blocked', 'limited', 'accepted')})}")


# ------------------------------------------------------------------ группа scan
def scan():
    a = api()
    p = port()
    def nmap(args, ns="uout"):
        r = sh(["nmap", "-Pn", "-n"] + args, ns=ns, timeout=300)
        lines = [ln.strip() for ln in r.stdout.splitlines() if re.match(rf"^{p}/|^\|", ln.strip())]
        return " ; ".join(lines)[:400] or f"(rc={r.returncode} {r.stderr[-120:]})"
    res(f"s1 nmap TCP IPv4: INFO {nmap(['-sT', '-p', str(p), OUT4])}")
    res(f"s1 nmap UDP IPv4: INFO {nmap(['-sU', '-p', str(p), OUT4])}")
    res(f"s1 nmap version and scripts: INFO {nmap(['-sT', '-sV', '--script', 'socks-auth-info,socks-open-proxy', '-p', str(p), OUT4])}")
    res(f"s1 nmap TCP IPv6: INFO {nmap(['-6', '-sT', '-p', str(p), OUT6])}")
    r = nmap(["-sT", "--script", "socks-brute", "--script-args", "brute.firstonly=true,unpwdb.timelimit=40s", "-p", str(p), OUT4])
    res(f"s1 nmap socks-brute (40 s): INFO {r}")
    n0 = st("accepted")
    for name, hx in (("HTTP GET", "474554202f20485454502f312e300d0a0d0a"), ("TLS ClientHello", "160301002e0100002a0303" + "00" * 40),
                     ("SOCKS4", "040100500a0000010000"), ("SOCKS5 no methods", "0500"), ("SOCKS5 no auth only", "050100"),
                     ("garbage", "ff" * 600)):
        res(f"s2 {name}: INFO {sc('raw', OUT4, p, hx)}")
    rr = sc("tcp", OUT4, p, USERS["a"], pw("a"), S2, 8090, "--bind", "192.0.2.31")
    check("s2 after the scans and garbage a user still gets in", rr == "OK", f"{rr}; accepted +{(st('accepted') or 0) - (n0 or 0)}, rss {rss_mb()} MB")
    # s3 одна «Из локальной сети» — снаружи порт молчит (TCP, UDP, IPv4, IPv6)
    r = a.call("PUT", "server", {"socks": {"accept": {"internet": False, "local": True}}})
    time.sleep(3)
    for nm, args in (("TCP IPv4", ["-sT", "-p", str(p), OUT4]), ("UDP IPv4", ["-sU", "-p", str(p), OUT4]),
                     ("TCP IPv6", ["-6", "-sT", "-p", str(p), OUT6]), ("UDP IPv6", ["-6", "-sU", "-p", str(p), OUT6])):
        v = nmap(args)
        check(f"s3 local only: nmap {nm} sees filtered", "filtered" in v and " open " not in f" {v} ".replace("open|filtered", ""), v)
    a.call("PUT", "server", {"socks": {"accept": {"internet": True, "local": True}}})
    res(f"scan: rss {rss_mb()} MB, api {str(r)[:80]}")


# ------------------------------------------------------------------ группа k1000
def k1000():
    a = api()
    r = a.call("PUT", "server", {"socks": {"address": "10.123.0.0/22", "confirm": True}})
    time.sleep(8)
    res(f"k1: the subnet /22: {str(r)[:120]}; port {port()}")
    p = port()
    t0 = time.time()
    times = []
    pks = {}
    lines = []
    for i in range(1000):
        lg, w = f"k{i:04d}", f"K1000-pass-{i:04d}"
        t1 = time.time()
        u = a.call("POST", "users", {"name": f"k-{i}", "proto": "socks", "login": lg, "password": w})
        times.append(time.time() - t1)
        if not u.get("public_key"):
            res(f"k1: user {i} not added: {str(u)[:160]}")
            break
        pks[lg] = u["public_key"]
        lines.append(f"{lg} {w}")
    times.sort()
    res(f"k1 1000 users through the API: INFO {len(pks)} in {round(time.time() - t0, 1)}s, one add median "
        f"{round(times[len(times) // 2], 3)}s, p95 {round(times[int(len(times) * 0.95)], 3)}s, max {round(times[-1], 3)}s")
    open(os.path.join(LOGS, "k1000.txt"), "w").write("\n".join(lines) + "\n")
    time.sleep(5)
    conf_n = len(peers())
    js = os.path.getsize(SDIR + "/run/input.json")
    t1 = time.time()
    a.call("GET", "state")
    ts = round(time.time() - t1, 2)
    t1 = time.time()
    sv = a.call("GET", "server").get("socks") or {}
    tv = round(time.time() - t1, 2)
    res(f"k1: INFO users in the panel's file {conf_n}, input.json {js} bytes, GET state {ts}s, GET server {tv}s (users {sv.get('users')})")
    # k2 1000 входов разом с 40 адресов, каждый держит соединение 40 с
    binds = ",".join(f"192.0.2.{i}" for i in range(2, 42))
    c0, m0 = cpu_secs(), rss_mb()
    mp = subprocess.Popen(["ip", "netns", "exec", "uout"] + SC + ["many", OUT4, str(p), os.path.join(LOGS, "k1000.txt"), S2, "8091",
                                                                  "40", "--binds", binds, "--conc", "200"],
                          stdout=subprocess.PIPE, text=True)
    # k3 трое из тысячи — своё долгое соединение: удалить, выключить, новый пароль — оборваны только они
    victims = {"k0007": "delete", "k0500": "disable", "k0999": "password"}
    longs = {}
    for lg in victims:
        longs[lg] = subprocess.Popen(["ip", "netns", "exec", "uout"] + SC + ["long", OUT4, str(p), lg,
                                                                             f"K1000-pass-{lg[1:]}", S2, "8091", "60",
                                                                             "--bind", "192.0.2.45"],
                                     stdout=subprocess.PIPE, text=True)
    time.sleep(20)
    m1 = rss_mb()
    online = len(st("online") or [])
    when = {}
    for lg, op in victims.items():
        q = urllib.parse.quote(pks[lg], safe="")
        when[lg] = time.time()
        if op == "delete":
            rr = a.call("DELETE", "users/" + q)
        elif op == "disable":
            rr = a.call("PUT", "users/" + q, {"enabled": False})
        else:
            rr = a.call("POST", "socks-password/" + q, {})
        res(f"k3 {op} {lg}: api {str(rr)[:80]}")
    for lg, pp in longs.items():
        o = pp.communicate(90)[0]
        m = re.search(r"CUT ([\d.]+)", o)
        dt = round(float(m.group(1)) - when[lg], 2) if m else None
        check(f"k3 {victims[lg]} under 1000 open connections: its own long connection cut", dt is not None and dt < 3,
              f"{dt}s after the call ({o.strip().splitlines()[-1] if o.strip() else '-'})")
    mo = mp.communicate(120)[0].strip()
    m = re.search(r"up ok=(\d+)/1000", mo)
    m2 = re.search(r"alive=(\d+)/(\d+)", mo)
    check("k2 1000 users log in at once (40 addresses, 200 at a time) and hold", bool(m) and m.group(1) == "1000", mo.replace("\n", " | "))
    check("k3 the other 997 kept their connections", bool(m2) and int(m2.group(1)) >= int(m2.group(2)) - 3,
          f"{mo.splitlines()[-1] if mo else '-'}")
    res(f"k2 the program: INFO rss {m0} -> {m1} MB with 1000 open, online {online}, cpu {round(cpu_secs() - c0, 1)} s for the logins")
    # k4 имена 20 пользователей — с их адресов
    sample = [f"k{i:04d}" for i in range(100, 1000, 45)][:20]
    name_counters(sample)
    bad = []
    for lg in sample:
        r = sh(["curl", "-s", "-m", "8", "-x", f"socks5h://{lg}:K1000-pass-{lg[1:]}@{OUT4}:{p}", "http://site2.p5c:8090/x"],
               ns="uout", timeout=15)
        if "SITE-ANSWER" not in r.stdout or name_count(lg) < 1:
            bad.append(lg)
    check("k4 20 of 1000 users: each one's names from its own address", not bad, f"bad {bad}")
    leak_check("k1000")


def summary():
    leak_check("summary")
    try:
        lines = open(os.path.join(LOGS, "results.txt")).read().splitlines()
    except OSError:
        lines = []
    fails = [ln for ln in lines if ": FAIL" in ln]
    print(f"SUMMARY {MODE}: {len(lines)} lines, FAIL {len(fails)}")
    for ln in fails:
        print("  " + ln)


if __name__ == "__main__":
    {"prep": prep, "socks": socks, "clients": clients, "guess": guess, "scan": scan, "k1000": k1000,
     "summary": summary, "state": lambda: print(json.dumps(stats()))}[sys.argv[1]]()
