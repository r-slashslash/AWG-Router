# ВРЕМЕННЫЙ стенд проверки Ю, часть 2 (DNS): сценарии сверх dv.py. Подключается в конце dv.py (exec) и видит всё его. Удалить с веткой audit-tmp-yu-dns.
# Вид «d» — имя, пришедшее к серверу DNS стенда; «D» — с адреса самого сервера (мимо выхода), E1/E2 — через выход.
NOEXIT = W_()


def names_of(devs, t0, t1=None):
    return [e for e in seen.of({d.tag for d in devs}, t0, t1) if e[2] == "d"]


def routing(default, rules=(), **protos):
    return api("PUT", "routing", {"default": default, "rules": list(rules), "protos": {p: ({"default": v} if v else None) for p, v in protos.items()}})


def _cut(self, on):
    """Сервер выхода не слышит никого (провайдер закрыл порт): рукопожатий нет. «link down» у программы с маской рукопожатий не останавливает."""
    nx("de", "iptables", "-w", "-I" if on else "-D", "INPUT", "-p", "udp", "--dport", str(self.port), "-j", "DROP", check=False)


Exit.cut = _cut


def exit_down(x):
    """Выход лёг — и панель это знает (рукопожатие старое: до трёх минут)."""
    x.cut(True)
    for i in range(300):
        h = next(u.get("health") or {} for u in state()["upstreams"] if u["id"] == x.uid)
        if not h.get("healthy"):
            return i
        time.sleep(1)
    return None


def one_client(tag, p):
    """Клиент без своих настроек: ходит по «По умолчанию» своего протокола."""
    cred = {"login": f"dv{tag}", "password": "dv-pass-0123456789"} if p == "socks" else {}
    r = api("POST", "users", {"name": tag, "proto": p, **cred})
    return Dev(tag, p).start(r["public_key"])


def split():
    """Ю2.01: «По умолчанию» AmneziaWG — «Блокировать» и правило, которое что-то разрешает; у WireGuard и SOCKS5 — выход E2 с резервом «Блокировать».
    Выход лёг, панель перезапустили: имена их клиентов — никуда."""
    ds = [one_client("spwg", "wg"), one_client("spsocks", "socks")]
    allow = [{"lists": [T.lip], "outbound": "direct", "enabled": True}]
    try:
        for label, rules, awg in (("the rule allows something, AmneziaWG by default — Block", allow, "block"),
                                  ("the same rule, AmneziaWG by default — Direct (control)", allow, "direct")):
            routing(awg, rules, wg=T.up2, socks=T.up2)
            w = W_("E2", r=["D"])
            ok = settle(ds, w, 60)
            res(ok is not None, f"split, {label}: WireGuard and SOCKS5 go by their exit E2", f"{ok}s {tally(seen.of({d.tag for d in ds}, time.time() - 3))[:300]}")
            t0 = time.time()
            down = exit_down(T.e2)
            t1 = time.time()
            time.sleep(25)
            n = names_of(ds, t0)
            past = [e for e in n if e[3] == "D"]
            other = [e for e in seen.of({d.tag for d in ds}, t0) if e[2] not in "dr" and e[3] == "D"]
            res(down is not None and not past, f"split, {label}: the exit is down (reserve Block) — no names past it", f"down after {down}s; names from the server itself {len(past)} "
                f"{tally(past)[:200]}, other traffic past {len(other)}; first +{round(past[0][0] - t0, 1) if past else '-'}s")
            t2 = time.time()
            sh("docker", "restart", "awg-router", timeout=120)
            time.sleep(25)
            past = [e for e in names_of(ds, t2) if e[3] == "D"]
            res(not past, f"split, {label}: the panel restarted while the exit is down — no names past it", f"names from the server itself {len(past)} {tally(past)[:200]}; first +{round(past[0][0] - t2, 1) if past else '-'}s")
            T.e2.cut(False)
            ok = settle(ds, w, 200)
            t2 = time.time()
            sh("docker", "restart", "awg-router", timeout=120)
            ok = settle(ds, w, 120)
            past = [e for e in names_of(ds, t2) if e[3] == "D"]
            res(ok is not None and not past, f"split, {label}: the panel restarted, the exit works — no names past it", f"back {ok}s, past {len(past)} {tally(past)[:200]}")
    finally:
        T.e2.cut(False)
        for d in ds:
            api("DELETE", f"users/{q(d.key)}", quiet=True)
            d.down()
        routing("direct", wg="", socks="")
    settle(T.iv, E1, 60)


def split2():
    """Как split, но у WireGuard — балансировка E1 и E2 с «Если все выходы недоступны» — «Блокировать»; у SOCKS5 — как у AmneziaWG («Блокировать» и правило).
    Легли оба выхода: имена клиента WireGuard — никуда. И наоборот: балансировка у AmneziaWG, у WireGuard — «Блокировать» и правило: его имена идут как решено (#65)."""
    ds = [one_client("sbwg", "wg"), one_client("sbawg", "awg")]
    allow = [{"lists": [T.lip], "outbound": "direct", "enabled": True}]
    bal = {"default": "block", "balance": {"on": True, "skip": []}}
    try:
        for label, body, who in (("WireGuard balances, AmneziaWG — Block and a rule", {"default": "block", "rules": allow, "protos": {"wg": bal, "socks": None}}, ds[0]),
                                 ("AmneziaWG balances, WireGuard — Block and a rule", {**bal, "rules": allow, "protos": {"wg": {"default": "block"}, "socks": None}}, ds[1])):
            api("PUT", "routing", body)
            ok = settle([who], W_("E1", "E2", r=["D"]), 90)
            time.sleep(4)
            v = seen.of({who.tag}, time.time() - 3)
            res(any(e[3] in ("E1", "E2") for e in v) and not [e for e in v if e[3] == "D" and e[2] != "r"], f"split2, {label}: the balancing client goes by the exits", f"{ok}s {tally(v)[:300]}")
            t0 = time.time()
            T.e1.cut(True)
            a = exit_down(T.e2)
            for _ in range(200):
                if not any((u.get("health") or {}).get("healthy") for u in state()["upstreams"]):
                    break
                time.sleep(1)
            time.sleep(25)
            n = [e for e in names_of([who], t0) if e[3] == "D"]
            other = [e for e in seen.of({who.tag}, t0) if e[2] not in "dr" and e[3] == "D"]
            res(a is not None and not n, f"split2, {label}: both exits are down — no names past them", f"down after {a}s; names from the server itself {len(n)} {tally(n)[:200]}, other traffic past {len(other)}; "
                f"first +{round(n[0][0] - t0, 1) if n else '-'}s")
            t2 = time.time()
            sh("docker", "restart", "awg-router", timeout=120)
            time.sleep(25)
            n = [e for e in names_of([who], t2) if e[3] == "D"]
            res(not n, f"split2, {label}: the panel restarted while both are down — no names past them", f"{len(n)} {tally(n)[:200]}")
            T.e1.cut(False)
            T.e2.cut(False)
            for _ in range(200):
                if all((u.get("health") or {}).get("healthy") for u in state()["upstreams"]):
                    break
                time.sleep(1)
    finally:
        for x in (T.e1, T.e2):
            x.cut(False)
        for d in ds:
            api("DELETE", f"users/{q(d.key)}", quiet=True)
            d.down()
        api("PUT", "routing", {"default": "direct", "rules": [], "balance": {"on": False}, "protos": {"wg": None, "socks": None}})
    settle(T.iv, E1, 200)


def gone():
    """Д1: панели нет — все способы её лишиться, оба «Когда панель останавливают»; имя — никуда, ни у кого, SOCKS5 тоже. Потом панель вернулась."""
    devs = T.iv + T.bo + T.gl + T.pe
    vpn = [d for d in devs if d.proto != "socks"]
    for on_stop in ("keep", "restore"):
        api("PUT", "settings", {"on_stop": on_stop})
        time.sleep(2)
        for how, cmd in (("stopped", ["docker", "stop", "-t", "15", "awg-router"]), ("killed", ["docker", "kill", "awg-router"])):
            t0 = time.time()
            for d in vpn:
                d.kick()
            sh(*cmd, timeout=60)
            t1 = time.time() + 1.5
            time.sleep(20)
            n = names_of(devs, t1)
            # что идёт мимо, пока программа уже умерла, а правила ещё нет: с первого мига
            early = [e for e in names_of(T.iv + T.bo + T.gl, t0) if e[3] == "D"]
            tr = len(seen.of({d.tag for d in vpn}, t1))
            res(not n and not early, f"panel {how}, «{on_stop}»: names go nowhere", f"names after {len(n)} {tally(n)[:200]}; past while it was going down {len(early)}; other arrivals {tr}")
            sh("docker", "start", "awg-router")
            ok = settle(T.iv, E1, 150)
            settle(T.pe, D, 60)
            v = [e for e in names_of(T.iv, t0) if e[3] != "E1"] + names_of(T.bo, t0)
            res(ok is not None and not v, f"panel {how}, «{on_stop}», then started: no name past the exit or Block all that time", f"back {ok}s {tally(v)[:200]}")
    api("PUT", "settings", {"on_stop": "keep"})
    for d in vpn:
        d.kick(False)


def onstop():
    """Ю2.03: «Вернуть всё напрямую» → «Оставить правила», через gap с панель остановили, серверы запустились сами (как после перезагрузки)."""
    vpn = [d for d in T.iv + T.bo if d.proto != "socks"]
    for gap in (0, 3, 8):
        api("PUT", "settings", {"on_stop": "restore"})
        time.sleep(8)
        api("PUT", "settings", {"on_stop": "keep"})
        time.sleep(gap)
        for d in vpn:
            d.kick()
        sh("docker", "stop", "-t", "15", "awg-router", timeout=60)
        if MODE == "host":
            sh("systemctl", "stop", "awg-quick@awg0", "awg-router-wg", timeout=120)
            for x in ("ip awgr", "ip6 awgr6", "inet awgr_out"):
                sh("nft", "delete", "table", *x.split(), check=False)
            sh("systemctl", "start", "awg-quick@awg0", "awg-router-wg", timeout=120)
        else:
            for c in ("awg-router-net", "amnezia-awg2", "awg-router-wg"):
                sh("docker", "restart", "-t", "3", c, timeout=60)
        t1 = time.time()
        time.sleep(12)
        v = bad(vpn, W_(), t1)
        res(not v, f"«Send everything direct» → «Keep», the server restarted {gap}s later: Block and own exit get nowhere before the panel", f"past {len(v)} {tally(v)[:200]}")
        sh("docker", "start", "awg-router")
        settle(T.iv, E1, 150)
        for d in vpn:
            d.kick(False)


NEI = r"""
import socket, struct, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 53)); log = open(sys.argv[1], "a", buffering=1)
print("bound", flush=True)
while True:
    d, a = s.recvfrom(2048)
    off, lab = 12, []
    try:
        while d[off]:
            lab.append(d[off + 1:off + 1 + d[off]].decode("ascii", "replace")); off += d[off] + 1
        log.write(f"{time.time():.3f} {a[0]} {'.'.join(lab)}\n")
        s.sendto(d[:2] + b"\x81\x80" + d[4:6] + b"\0\1\0\0\0\0" + d[12:off + 5] + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + bytes([198, 51, 100, 80]), a)
    except (IndexError, OSError):
        pass
"""


def neighbor():
    """На сервере своя программа DNS на всех адресах (AdGuard Home, dnsmasq, bind): кто отвечает клиентам — пока панель работает, остановлена, вернулась."""
    log = f"{W}/nei.log"
    open(log, "w").close()
    had = sh("systemctl", "is-active", "systemd-resolved", check=False).stdout.strip() == "active"
    keep = open("/etc/resolv.conf").read()
    if had:
        sh("systemctl", "stop", "systemd-resolved")
        os.path.islink("/etc/resolv.conf") and os.unlink("/etc/resolv.conf")
        open("/etc/resolv.conf", "w").write("nameserver 8.8.8.8\n")
    devs = T.iv + T.bo + T.pe
    ips = {d.tag: re.search(r"^Address *= *([^,/\s]+)", d.conf, re.M).group(1) for d in devs if d.proto != "socks"}

    def heard(t0):
        c = collections.Counter()
        for x in open(log):
            t, ip, name = x.split(" ", 2)
            m = re.match(r"n\d+-([a-z0-9]+)\.q\.t\.test", name)
            if float(t) >= t0 and m:
                c[m.group(1)] += 1
        return dict(c)

    def run():
        p = subprocess.Popen([sys.executable, "-I", "-c", NEI, log], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        said = p.stdout.readline().strip()
        return p, said if said == "bound" else (p.stdout.read() or said).strip()[-120:]
    p = None
    try:
        p, said = run()
        note(f"neighbor starts next to a working panel: {said}")
        if said != "bound":
            api("PUT", "server", {"client_dns": [DNS], "panel_dns": False, "confirm": True})
            time.sleep(4)
            p, said = run()
            note(f"neighbor starts with «DNS on the server» off: {said}; who holds port 53: {[mask(' '.join(x.split()[3:7:3])) for x in sh('ss', '-Hlnup', 'sport = :53', check=False).stdout.splitlines()]}")
            t0 = time.time()
            api("PUT", "server", {"client_dns": [DNS], "panel_dns": True, "panel_dns_enc": "plain", "confirm": True})
            time.sleep(20)
            h = heard(t0 + 3)
            st = (api("GET", "server").get("panel_dns_state") or {})
            res(not h, "DNS on the server switched on while the neighbor holds the port: the clients' names do not go to it", f"answered {h}; the panel says {st.get('state')} {json.dumps(st.get('error'), ensure_ascii=False)[:200]}")
        t0 = time.time()
        sh("docker", "stop", "-t", "15", "awg-router", timeout=60)
        if said != "bound":
            p, said = run()
            note(f"neighbor starts while the panel is stopped: {said}")
        time.sleep(15)
        h = heard(t0 + 2)
        res(not h, "the panel is stopped («keep»), the neighbor runs: the clients' names do not go to it", f"answered {h}")
    finally:
        if p:
            p.kill()
        sh("docker", "start", "awg-router", check=False)
        if had:
            open("/etc/resolv.conf", "w").write(keep)
            sh("systemctl", "start", "systemd-resolved", check=False)
    ok = settle(T.iv, E1, 150)
    res(ok is not None, "the neighbor is gone: names work again", f"{ok}s")


def neighbor2():
    """Настоящие dnsmasq и AdGuard Home на всех адресах сервера (режим хоста): поднялись раньше панели — как после перезагрузки. Их верхний DNS — DNS стенда:
    имя клиента, которое они спросили, приходит туда с адреса сервера («D»)."""
    if MODE != "host":
        return note("neighbor2: host mode only")
    keep = open("/etc/resolv.conf").read()
    sh("systemctl", "stop", "systemd-resolved", check=False)
    if os.path.islink("/etc/resolv.conf"):
        os.unlink("/etc/resolv.conf")
    open("/etc/resolv.conf", "w").write("nameserver 8.8.8.8\n")
    sh("sh", "-c", "apt-get install -y -qq dnsmasq-base >/dev/null 2>&1", timeout=300)
    d = f"{W}/agh"
    os.makedirs(d, exist_ok=True)
    sh("sh", "-c", f"curl -fsSL --retry 3 https://github.com/AdguardTeam/AdGuardHome/releases/latest/download/AdGuardHome_linux_amd64.tar.gz | tar -xz -C {d}", timeout=300)
    open(f"{d}/c.yaml", "w").write(f"http:\n  address: 127.0.0.1:3999\nusers: []\ndns:\n  bind_hosts:\n    - 0.0.0.0\n  port: 53\n  ratelimit: 0\n  upstream_dns:\n    - {DNS}\n"
                                   f"  bootstrap_dns:\n    - {DNS}\nschema_version: 28\n")
    progs = {"dnsmasq": ["dnsmasq", "-k", "--no-resolv", "--no-hosts", "--conf-file=/dev/null", f"--server={DNS}", "--user=root"],
             "AdGuard Home": [f"{d}/AdGuardHome/AdGuardHome", "-c", f"{d}/c.yaml", "-w", d, "--no-check-update"]}
    who = T.iv + T.bo
    want = lambda t: [e for e in names_of(T.iv, t) if e[3] != "E1"] + names_of(T.bo, t)  # noqa: E731
    try:
        for name, cmd in progs.items():
            log = open(f"{W}/nei2.log", "w")
            p = subprocess.Popen(cmd, stdout=log, stderr=log)
            time.sleep(6)
            note(f"{name} starts next to a working panel: {'runs' if p.poll() is None else 'exits: ' + mask(open(f'{W}/nei2.log').read().strip()[-160:])}")
            if p.poll() is None:
                t0 = time.time()
                time.sleep(12)
                v = want(t0)
                res(not v, f"{name} next to a working panel: names by the rules", f"past {len(v)} {tally(v)[:200]}")
                p.terminate()
                p.wait(20)
            sh("docker", "stop", "-t", "15", "awg-router", timeout=60)
            p = subprocess.Popen(cmd, stdout=log, stderr=log)
            time.sleep(6)
            on = p.poll() is None
            t0 = time.time()
            time.sleep(12)
            v = want(t0)
            res(not v, f"{name} is up before the panel, no panel yet: a client with an exit of its own or Block gets no names", f"runs {on}; past {len(v)} {tally(v)[:200]}")
            sh("docker", "start", "awg-router")
            settle(T.iv, {**E1, "d": set()}, 60)
            t0 = time.time()
            time.sleep(20)
            v = want(t0)
            st = api("GET", "server").get("panel_dns_state") or {}
            res(not v, f"{name} holds port 53, the panel runs: names by the rules or none", f"past {len(v)} {tally(v)[:260]}; the panel: {st.get('state')} {mask(json.dumps(st.get('error') or st.get('closed'), ensure_ascii=False))[:260]}")
            p.terminate()
            p.wait(20)
            t0 = time.time()
            ok = settle(T.iv, E1, 150)
            res(ok is not None, f"{name} is gone: the panel's DNS answers again by itself", f"{round(time.time() - t0)}s")
    finally:
        sh("pkill", "-f", "AdGuardHome -c", check=False)
        sh("pkill", "-x", "dnsmasq", check=False)
        sh("docker", "start", "awg-router", check=False)
        open("/etc/resolv.conf", "w").write(keep)
        sh("systemctl", "start", "systemd-resolved", check=False)
    assert who


def load():
    """300 новых имён в секунду на маленьком сервере: четыре клиента, система повторяет вопрос через 5 с (Android, Linux). Имён *.awgr6.test нет — ответ NXDOMAIN.
    Настоящие серверы DNS именем; потом первый замолчал; потом то же без шифрования (Ю2.07)."""
    own = [one_client("ldwg", "wg"), one_client("ldawg", "awg"), one_client("ldwg2", "wg")]        # все четверо — «Напрямую»
    who = [T.pe[0], *own]
    here = os.path.dirname(os.path.abspath(__file__))
    tool = next(x for x in (f"{here}/../yu2/dnsload.py", f"{here}/dnsload.py") if os.path.exists(x))
    pid = lambda: sh("sh", "-c", "pgrep -f 'dnsproxy.py' | head -1", check=False).stdout.strip()  # noqa: E731

    def cpu(p):
        try:
            f = open(f"/proc/{p}/stat").read().rsplit(")", 1)[1].split()
            return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK"), int(open(f"/proc/{p}/status").read().split("VmRSS:")[1].split()[0]) // 1024
        except (OSError, IndexError):
            return 0, 0

    def go(what, rate, secs):
        p0 = pid()
        c0, t0 = cpu(p0), time.time()
        ps = [subprocess.Popen(["ip", "netns", "exec", d.ns, sys.executable, "-I", tool, dns_of(d.conf), str(rate / len(who)), str(secs), "awgr6.test", d.tag, "10"],
                               stdout=subprocess.PIPE, text=True, env={**os.environ, "REPEAT": "5"}) for d in who]
        outs = [p.communicate(timeout=secs + 60)[0] for p in ps]
        c1, el = cpu(p0), time.time() - t0
        good = tot = none = sf = 0
        per = collections.Counter()
        for o in outs:
            for ln in o.splitlines():
                if ln.startswith("RESULT"):
                    tot += int(re.search(r"sent (\d+)", ln)[1])
                    good += sum(int(x) for x in re.findall(r"'RC[03]': (\d+)", ln))
                    sf += sum(int(x) for x in re.findall(r"'RC[25]': (\d+)", ln))
                    none += int(re.search(r"no answer in \d+ s: (\d+)", ln)[1])
                    note(f"  {ln[:260]}")
                elif ln.startswith("T "):
                    m = re.search(r"\+ *(\d+)s started (\d+) answered<=2s (\d+)", ln)
                    if m:
                        per[int(m[1])] += int(m[2]) - int(m[3])
        same = pid() == p0
        res(good >= tot * 0.99, f"{what}: {rate} new names a second from {len(who)} clients for {secs}s", f"answered {good} of {tot}, SERVFAIL/REFUSED {sf}, nothing {none}; later than 2 s or none, by second: "
            f"{ {k: v for k, v in sorted(per.items()) if v} }; the program: {round((c1[0] - c0[0]) / el * 100)} % of a core, {c1[1]} MB, the same process {same}")
        time.sleep(12)
    drop = [[c, "-d", a, "-p", p, "--dport", n, "-j", "DROP"] for c in ("FORWARD", "OUTPUT") for a in ("8.8.8.8", "8.8.4.4") for p, n in (("tcp", "443"), ("udp", "53"), ("tcp", "53"))]
    secs = int(os.environ.get("LOAD_S", "30"))
    for ip in ("8.8.8.8", "77.88.8.8"):          # контроль: тот же поток прямо с сервера, без панели
        o = subprocess.run([sys.executable, "-I", tool, ip, "300", "15", "awgr6.test", f"control, no panel, {ip}", "5"], capture_output=True, text=True, env={**os.environ, "REPEAT": "0"}).stdout
        note("  " + " ".join(x for x in o.splitlines() if x.startswith("RESULT"))[:300])
        time.sleep(5)
    try:
        api("PUT", "server", {"client_dns": ["https://dns.google/dns-query", "https://common.dot.dns.yandex.net/dns-query"], "panel_dns": True, "panel_dns_enc": "doh", "confirm": True})
        time.sleep(8)
        go("two servers by name (DoH), both answer", 300, secs)
        for x in drop:
            sh("iptables", "-w", "-I", *x)
        go("two servers by name (DoH), the first has just gone silent", 300, secs)
        for x in drop:
            sh("iptables", "-w", "-D", *x)
        api("PUT", "server", {"client_dns": ["8.8.8.8", "77.88.8.8"], "panel_dns": True, "panel_dns_enc": "plain", "confirm": True})
        time.sleep(8)
        go("no encryption, both answer", 300, secs)
        for x in drop:
            sh("iptables", "-w", "-I", *x)
        go("no encryption, the first has just gone silent", 300, secs)
    finally:
        for x in drop:
            sh("iptables", "-w", "-D", *x, check=False)
        for d in own:
            api("DELETE", f"users/{q(d.key)}", quiet=True)
            d.down()
        api("PUT", "server", {"client_dns": [DNS], "panel_dns": True, "panel_dns_enc": "plain", "confirm": True})
    settle(T.pe, D, 60)


def tab():
    """Ю2.12 на настоящих серверах: два одинаковых (Яндекс), DoH; страница из 10 имён раз в 70 с; что показывает «Сервер»."""
    import random
    import signal
    d = T.pe[0]
    dns = dns_of(d.conf)
    base = ["wikipedia.org", "github.io", "blogspot.com", "wordpress.com", "ya.ru", "mail.ru", "vk.com", "habr.com", "ozon.ru", "tumblr.com"]
    try:
        for ups in (["77.88.8.8", "77.88.8.1"], ["77.88.8.1", "77.88.8.8"]):
            api("PUT", "server", {"client_dns": ups, "panel_dns": True, "panel_dns_enc": "doh", "confirm": True})
            time.sleep(5)
            for x in T.devs.values():            # свои имена устройств (раз в 0,4 с) держали бы соединение открытым, а у чужих выходов сервер не отвечает
                x.cli.send_signal(signal.SIGSTOP)
            time.sleep(60)
            took, codes = [], collections.Counter()
            for i in range(4):
                n = [f"y{i}t{random.randrange(10**6)}.{x}" for x in base]
                ps = [subprocess.Popen(["ip", "netns", "exec", d.ns, sys.executable, "-I", "-c", REAL, dns, x], stdout=subprocess.PIPE, text=True) for x in n]
                got = [json.loads(p.communicate(timeout=60)[0])[0] for p in ps]
                took += [x[1] for x in got]
                codes.update(x[0] for x in got)
                if i < 3:
                    time.sleep(70)
            for _ in range(8):
                v = api("GET", "server")
                time.sleep(1.5)
            note(f"tab, two equal servers, a page of 10 names every 70 s: {dict(codes)}, names waited {sorted(took)[len(took) // 2]} s (median); the page shows "
                 f"{[(x['server'], x.get('ms'), x.get('down')) for x in (v.get('panel_dns_state') or {}).get('servers') or []]}")
    finally:
        for x in T.devs.values():
            x.cli.send_signal(signal.SIGCONT)
        api("PUT", "server", {"client_dns": [DNS], "panel_dns": True, "panel_dns_enc": "plain", "confirm": True})
    settle(T.pe, D, 60)


def load3():
    """Разбор «300 имён в секунду» на одном ядре: устройства стенда на паузе, у каждого прогона — сколько соединений открыла система, потери в очереди UDP, занятость ядра,
    счётчики программы. Порядок серверов разный: замечено, что с Google первым имена не отвечаются вовсе."""
    import signal
    own = [one_client("ldwg", "wg"), one_client("ldawg", "awg"), one_client("ldwg2", "wg")]
    who = [T.pe[0], *own]
    here = os.path.dirname(os.path.abspath(__file__))
    tool = next(x for x in (f"{here}/../yu2/dnsload.py", f"{here}/dnsload.py") if os.path.exists(x))
    pid = lambda: sh("sh", "-c", "pgrep -f 'dnsproxy.py' | head -1", check=False).stdout.strip()  # noqa: E731

    def snap():
        n = {}
        for f in ("/proc/net/snmp", "/proc/net/netstat"):
            t = [x.split() for x in open(f)]
            for a, b in zip(t[::2], t[1::2], strict=True):
                n.update({a[0] + k: int(v) for k, v in zip(a[1:], b[1:], strict=True)})
        c = [int(x) for x in open("/proc/stat").readline().split()[1:9]]
        f = open(f"/proc/{pid()}/stat").read().rsplit(")", 1)[1].split()
        return time.time(), n, c, (int(f[11]) + int(f[12])) / 100

    def stats():
        try:
            return json.loads(sh("docker", "exec", "awg-router", "sh", "-c", "cat $(find /run /tmp -name dns-stats.json | head -1)", check=False).stdout)
        except ValueError:
            return {}
    calm = [d.cli for d in T.devs.values()] + [d.cli for d in own]
    for x in calm:
        x.send_signal(signal.SIGSTOP)
    try:
        for what, ups, enc in (("Yandex, Google — by name, DoH", ["https://common.dot.dns.yandex.net/dns-query", "https://dns.google/dns-query"], "doh"),
                               ("Google, Yandex — by name, DoH", ["https://dns.google/dns-query", "https://common.dot.dns.yandex.net/dns-query"], "doh"),
                               ("Google alone — by name, DoH", ["https://dns.google/dns-query"], "doh"),
                               ("77.88.8.8, 1.1.1.1 — DoH", ["77.88.8.8", "1.1.1.1"], "doh"),
                               ("77.88.8.8, 1.1.1.1 — no encryption", ["77.88.8.8", "1.1.1.1"], "plain")):
            api("PUT", "server", {"client_dns": ups, "panel_dns": True, "panel_dns_enc": enc, "confirm": True})
            time.sleep(8)
            for rate in (100, 300):
                a, sa = snap(), stats()
                ps = [subprocess.Popen(["ip", "netns", "exec", d.ns, sys.executable, "-I", tool, dns_of(d.conf), str(rate / 4), "20", "awgr6.test", d.tag, "10"],
                                       stdout=subprocess.PIPE, text=True, env={**os.environ, "REPEAT": "5"}) for d in who]
                outs = " ".join(p.communicate(timeout=90)[0] for p in ps)
                b, sb = snap(), stats()
                codes = collections.Counter()
                for k, v in re.findall(r"'(RC\d|none)': (\d+)", outs):
                    codes[k] += int(v)
                med = re.findall(r"latency median ([\d.-]+) s, 90% ([\d.-]+)", outs)
                cpu = [y - x for x, y in zip(a[2], b[2], strict=True)]
                d = {k: b[1][k] - a[1][k] for k in ("Tcp:ActiveOpens", "Udp:RcvbufErrors", "Udp:InDatagrams")}
                st = {k: round(sb.get(k, 0) - sa.get(k, 0)) for k in ("queries", "cached", "errors", "busy", "client_full", "inflight_full", "hedges", "srv_checks", "srv_failed") if isinstance(sb.get(k, 0), (int, float))}
                res(codes["RC3"] >= 0.97 * sum(codes.values()), f"load3 {what}, {rate}/s", f"{dict(codes)}, median and 90% {med}; {d}; the core: idle {round(100 * cpu[3] / sum(cpu))} %, steal {round(100 * cpu[7] / sum(cpu))} %, "
                    f"the program {round(100 * (b[3] - a[3]) / (b[0] - a[0]))} %; {st}; last error {mask(str(sb.get('last_error')))[:120]}")
                time.sleep(11)
    finally:
        for x in calm:
            x.send_signal(signal.SIGCONT)
        for d in own:
            api("DELETE", f"users/{q(d.key)}", quiet=True)
            d.down()
        api("PUT", "server", {"client_dns": [DNS], "panel_dns": True, "panel_dns_enc": "plain", "confirm": True})
    settle(T.pe, D, 60)


def deadres():
    """Д4: резолвер самого сервера молчит. Сколько без имён после перезапуска панели — рядом с тем же, но при живом; и сколько стоит проход."""
    sites = [api("POST", "lists", {"kind": "domains", "source": f"s{i}.example", "name": f"dv-s{i}"})["id"] for i in range(5)]
    own = ["https://dns.google/dns-query", "tls://dns.quad9.net", "https://cloudflare-dns.com/dns-query", "tls://dns.adguard-dns.com", "https://dns.mullvad.net/dns-query"]
    drop = [["iptables", "-w", "-I", "OUTPUT", "-p", p, "--dport", "53", "!", "-d", DNS, "-j", "DROP"] for p in ("udp", "tcp")]

    def back(what):
        sh("docker", "restart", "awg-router", timeout=120)
        t0 = time.time()
        first = back = None
        while time.time() - t0 < 120 and (first is None or back is None):
            n, g = names_of(T.pe, t0), [e for e in seen.of({d.tag for d in T.iv}, t0) if e[2] in "ut" and e[3] == "E1"]
            first, back = round(n[0][0] - t0, 1) if n else None, round(g[0][0] - t0, 1) if g else None
            time.sleep(0.2)
        time.sleep(3)
        v = [e for e in names_of(T.iv, t0) if e[3] != "E1"]
        res(first is not None and not v, f"resolver {what}: the panel restarted — nothing past", f"first name after {first}s, the exit's client goes after {back}s; past {len(v)} {tally(v)[:200]}")
        return first
    try:
        routing("direct", [{"lists": [s], "outbound": "direct", "enabled": True, "dns": [d]} for s, d in zip(sites, own, strict=True)])
        api("PUT", "server", {"client_dns": [DNS, "https://dns.google/dns-query", "tls://dns.quad9.net"], "panel_dns": True, "panel_dns_enc": "plain", "confirm": True})
        settle(T.pe, D, 60)
        a = back("works")
        for x in drop:
            sh(*x)
        sh("resolvectl", "flush-caches", check=False)
        b = back("is silent")
        note(f"first name after a restart: {a}s with the resolver, {b}s without")
        t0 = time.time()
        gaps, last = [], time.time()
        while time.time() - t0 < 75:              # раз в минуту — снова поиск: слышат ли его клиенты и панель
            t = time.time()
            api("GET", "state", quiet=True)
            took = time.time() - t
            t = time.time()
            api("PUT", f"clients/{q(T.boris)}", {"outbound": "block"}, quiet=True)
            gaps.append((round(took, 2), round(time.time() - t, 2)))
            time.sleep(0.5)
        note(f"meanwhile the panel: /api/state up to {max(g[0] for g in gaps)}s, saving a client up to {max(g[1] for g in gaps)}s")
    finally:
        for x in drop:
            sh(*[("-D" if y == "-I" else y) for y in x], check=False)
        routing("direct")
        api("PUT", "server", {"client_dns": [DNS], "panel_dns": True, "panel_dns_enc": "plain", "confirm": True})
        for s in sites:
            api("DELETE", f"lists/{s}", quiet=True)
    settle(T.pe, D, 60)


def allowed1():
    """Д8 на настоящей панели: «Блокировать» с одним разрешающим правилом; правило выключили, включили, лимит кончился; сервер DNS — в списке правила."""
    ld = api("POST", "lists", {"kind": "manual", "source": DNS, "name": "dv-dns"})["id"]
    cl = f"clients/{q(T.boris)}"
    rule = lambda l, o, **k: {"outbound": "block", "rules_mode": "custom", "rules": [{"lists": [l], "outbound": o, "enabled": True, **k}]}  # noqa: E731
    try:
        # u, t… — сайт стенда ни в одном правиле: блок; r — сайт правила
        change("Block + a rule by address through E1: names by the server itself (#65), the site through E1", T.bo, lambda: api("PUT", cl, rule(T.lip, T.up1)), NOEXIT, W_(r=["E1"], d=["D"]))
        change("the rule switched off: nothing is allowed — no names either", T.bo, lambda: api("PUT", cl, rule(T.lip, T.up1, enabled=False)), W_(r=["E1"], d=["D"]), NOEXIT)
        change("Block + the DNS server's address through E2: names through E2 only", T.bo, lambda: api("PUT", cl, rule(ld, T.up2)), NOEXIT, W_(d=["E2"]))
        t0 = time.time()
        down = exit_down(T.e2)
        ok = settle(T.bo, NOEXIT, 90)
        time.sleep(20)
        v = [e for e in names_of(T.bo, t0) if e[3] != "E2"]
        res(down is not None and ok is not None and not v, "that exit is down (reserve Block): names stop, none past it", f"down after {down}s, {ok}s {tally(v)}")
        T.e2.cut(False)
        settle(T.bo, W_(d=["E2"]), 90)
        change("back to plain Block", T.bo, lambda: api("PUT", cl, {"outbound": "block"}), W_(d=["E2"]), NOEXIT)
        change("Block + a site list through E1: that name through E1, the rest by the server itself", T.bo, lambda: api("PUT", cl, rule(T.ldom, T.up1)), NOEXIT, W_(h=["E1"], d=["D"]))
        change("plain Block again", T.bo, lambda: api("PUT", cl, {"outbound": "block"}), W_(h=["E1"], d=["D"]), NOEXIT)
    finally:
        T.e2.cut(False)
        api("PUT", cl, {"outbound": "block"})
        api("DELETE", f"lists/{ld}", quiet=True)


REAL = r"""
import os, socket, struct, sys, time, json
dns, names = sys.argv[1], sys.argv[2].split(",")
out = []
for n in names:
    q = os.urandom(2) + struct.pack("!5H", 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in n.split(".")) + b"\0\0\1\0\1"
    t = time.time(); got = "-"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for at in (1, 1, 2, 4, 4):
            s.sendto(q, (dns, 53)); s.settimeout(at)
            try:
                d = s.recvfrom(2048)[0]; got = {0: "ok", 3: "ok"}.get(d[3] & 15, f"rc{d[3] & 15}"); break
            except socket.timeout:
                pass
    out.append((got, round(time.time() - t, 2)))
print(json.dumps(out))
"""


def real():
    """Д11 на настоящей панели: записи именем, как их вписал бы человек; спрашивает клиент «Напрямую». Первый замолчал; адрес имени сменился."""
    d = T.pe[0]
    dns = dns_of(d.conf)
    ask = lambda *n: json.loads(nx(d.ns, sys.executable, "-I", "-c", REAL, dns, ",".join(n), timeout=300).stdout)  # noqa: E731
    k = [0]

    def fresh(n):
        k[0] += 1
        return [f"y{k[0]}x{i}.{x}" for i, x in enumerate((["wikipedia.org", "github.io", "blogspot.com", "wordpress.com"] * 9)[:n])]
    sets = (["https://dns.google/dns-query", "tls://dns.google", "8.8.8.8"], ["https://cloudflare-dns.com/dns-query", "tls://one.one.one.one", "1.1.1.1"],
            ["https://dns.quad9.net/dns-query", "tls://dns.quad9.net"], ["https://dns.adguard-dns.com/dns-query", "tls://dns.adguard-dns.com", "94.140.14.14"],
            ["https://dns.mullvad.net/dns-query", "tls://dns.mullvad.net"], ["https://dns.nextdns.io/dns-query", "tls://dns.nextdns.io"])
    try:
        for s in sets:
            for enc in ("doh", "dot"):
                for one in s if enc == "doh" else [x for x in s if "://" not in x]:
                    r = api("PUT", "server", {"client_dns": [one], "panel_dns": True, "panel_dns_enc": enc, "confirm": True}, quiet=True)
                    time.sleep(3)
                    got = ask(*fresh(6)) if r else []
                    ok = [g for g in got if g[0] == "ok"]
                    res(len(ok) >= 5, f"real server {one}{' (' + enc + ')' if '://' not in one else ''}: names of a client", f"{len(ok)} of {len(got)}, {[g[1] for g in got]}")
        four = ["https://dns.google/dns-query", "tls://one.one.one.one", "9.9.9.9", "https://dns.adguard-dns.com/dns-query"]
        api("PUT", "server", {"client_dns": four, "panel_dns": True, "panel_dns_enc": "doh", "confirm": True})
        time.sleep(3)
        for _ in range(8):
            v = api("GET", "server")
            time.sleep(1.5)
        note(f"four at once, their times on the page: {[(x['server'], x.get('ms'), x.get('down')) for x in (v.get('panel_dns_state') or {}).get('servers') or []]}")
        ip = socket.gethostbyname("dns.google")
        both = [a for a in ("8.8.8.8", "8.8.4.4")]
        for c in ("FORWARD", "OUTPUT"):
            for a in both:
                sh("iptables", "-w", "-I", c, "-d", a, "-p", "tcp", "--dport", "443", "-j", "DROP")
        nn = fresh(20)
        got = ask(*nn)
        odd = [n for n, g in zip(nn, got) if g[0] != "ok"]
        for srv in ("1.1.1.1", "9.9.9.9", "94.140.14.14") if odd else ():
            note(f"refused by whom: {srv} from the server itself in plain DNS: {list(zip(odd, json.loads(subprocess.run([sys.executable, '-I', '-c', REAL, srv, ','.join(odd)], capture_output=True, text=True, timeout=100).stdout)))}")
        got = ask(*nn[:0] or nn) if False else got
        res(sum(g[0] == "ok" for g in got) >= 18, "the first of four went silent (packets dropped): names go on", f"{collections.Counter(g[0] for g in got)}, waited {[g[1] for g in got]}")
        for _ in range(4):
            v = api("GET", "server")
            time.sleep(1.5)
        note(f"the page: {[(x['server'], x.get('ms'), x.get('down')) for x in (v.get('panel_dns_state') or {}).get('servers') or []]}")
        for c in ("FORWARD", "OUTPUT"):
            for a in both:
                sh("iptables", "-w", "-D", c, "-d", a, "-p", "tcp", "--dport", "443", "-j", "DROP")
        note(f"the names file: {mask(sh('cat', DIR + '/data/dns-names.json', check=False).stdout) != ''}, resolved here {bool(ip)}")
    finally:
        for c in ("FORWARD", "OUTPUT"):
            for a in ("8.8.8.8", "8.8.4.4"):
                sh("iptables", "-w", "-D", c, "-d", a, "-p", "tcp", "--dport", "443", "-j", "DROP", check=False)
        api("PUT", "server", {"client_dns": [DNS], "panel_dns": True, "panel_dns_enc": "plain", "confirm": True})
    settle(T.pe, D, 60)


def times():
    """«Время ответа» на «Сервере», когда все ходят напрямую: против того, что ждёт клиент; первый замолчал; ни у кого нет имён, а вкладка открыта."""
    d = T.pe[0]
    dns = dns_of(d.conf)
    keep = [(T.ivan, {"outbound": T.up1})] + ([] if SMALL else [(T.gleb, {"outbound": T.up1}), (T.vera, {"balance": [T.e1.uid, T.e2.uid], "balance_fb": "block"})])
    rules = [[c, "-d", a, "-p", "tcp", "--dport", "443", "-j", "DROP"] for c in ("FORWARD", "OUTPUT") for a in ("8.8.8.8", "8.8.4.4")]
    page = lambda: [(x["server"], x.get("ms"), x.get("down")) for x in (api("GET", "server").get("panel_dns_state") or {}).get("servers") or []]  # noqa: E731
    try:
        for c, _ in keep:
            api("PUT", f"clients/{q(c)}", {"outbound": "direct"})
        api("PUT", "server", {"client_dns": ["https://dns.google/dns-query", "tls://one.one.one.one", "9.9.9.9", "https://dns.adguard-dns.com/dns-query"], "panel_dns": True, "panel_dns_enc": "doh", "confirm": True})
        time.sleep(3)
        for _ in range(8):
            v = page()
            time.sleep(1.5)
        r = json.loads(nx(d.ns, sys.executable, "-I", "-c", REAL, dns, ",".join(f"t{i}.github.io" for i in range(12)), timeout=60).stdout)
        res(all(x[1] and not x[2] for x in v), "all go directly: every one of four real servers has its time", f"{v}; a client waited {sorted(x[1] for x in r)}")
        for x in rules:
            sh("iptables", "-w", "-I", *x)
        r = json.loads(nx(d.ns, sys.executable, "-I", "-c", REAL, dns, ",".join(f"s{i}.github.io" for i in range(15)), timeout=120).stdout)
        time.sleep(8)
        page()
        time.sleep(3)
        v = page()
        res(bool(v) and v[0][2] and not any(x[2] for x in v[1:]) and all(x[0] == "ok" for x in r), "the first went silent: the page says so about it alone, names go on", f"{v}; waited {[x[1] for x in r]}")
        for x in rules:
            sh("iptables", "-w", "-D", *x)
        t0 = time.time()
        while time.time() - t0 < 60 and (v := page())[0][2]:
            time.sleep(2)
        res(not v[0][2], "it answers again: the page knows", f"after {round(time.time() - t0)}s {v}")
        change_ = json.loads(json.dumps(api("PUT", "server", {"client_dns": ["https://wrong.host.badssl.com/dns-query"], "panel_dns": True, "panel_dns_enc": "doh", "confirm": False})))
        note(f"a server with a certificate of another name, before saving the panel asks: {json.dumps(change_, ensure_ascii=False)[:300]}")
    finally:
        for x in rules:
            sh("iptables", "-w", "-D", *x, check=False)
        for c, p in keep:
            api("PUT", f"clients/{q(c)}", p)
        api("PUT", "server", {"client_dns": [DNS], "panel_dns": True, "panel_dns_enc": "plain", "confirm": True})
    settle(T.iv, E1, 60)


def moved():
    """Д3: адрес имени сервера DNS сменился в резолвере сервера (hosts панели): через сколько панель это узнала, и пропали ли имена. Долго: поиск — раз в 10 минут."""
    hosts = lambda ip: sh("docker", "exec", "awg-router", "sh", "-c", f"grep -v dns.google /etc/hosts > /tmp/h; {'echo ' + ip + ' dns.google >> /tmp/h;' if ip else ''} cat /tmp/h > /etc/hosts")  # noqa: E731
    d = T.pe[0]
    dns = dns_of(d.conf)
    addr = lambda: (json.load(open(f"{DIR}/data/dns-names.json")) if os.path.exists(f"{DIR}/data/dns-names.json") else {}).get("dns.google")  # noqa: E731
    try:
        hosts("8.8.8.8")
        api("PUT", "server", {"client_dns": ["https://dns.google/dns-query"], "panel_dns": True, "panel_dns_enc": "doh", "confirm": True})
        time.sleep(5)
        res(addr() == "8.8.8.8", "the address the resolver gives is kept", addr() == "8.8.8.8")
        hosts("8.8.4.4")
        t0, bad_, n, i = time.time(), 0, 0, 0
        while addr() != "8.8.4.4" and time.time() - t0 < 720:
            i += 1
            r = json.loads(nx(d.ns, sys.executable, "-I", "-c", REAL, dns, f"m{i}.wikipedia.org,k{i}.github.io", timeout=60).stdout)
            n, bad_ = n + 2, bad_ + sum(x[0] != "ok" for x in r)
            time.sleep(1)
        for _ in range(20):
            i += 1
            r = json.loads(nx(d.ns, sys.executable, "-I", "-c", REAL, dns, f"m{i}.wikipedia.org,k{i}.github.io", timeout=60).stdout)
            n, bad_ = n + 2, bad_ + sum(x[0] != "ok" for x in r)
        res(addr() == "8.8.4.4" and bad_ <= 1, "the address of the DNS server's name changed: names go on", f"noticed after {round(time.time() - t0)}s, {bad_} of {n} without an answer")
        hosts("198.51.100.80")                    # резолвер сервера соврал: адрес не тот
        t0 = time.time()
        while addr() != "198.51.100.80" and time.time() - t0 < 720:
            time.sleep(1)
        r = json.loads(nx(d.ns, sys.executable, "-I", "-c", REAL, dns, "z1.wikipedia.org,z2.wikipedia.org", timeout=60).stdout)
        note(f"the resolver gave a wrong address after {round(time.time() - t0)}s: names {r}; the page {[(x.get('ms'), x.get('down')) for x in (api('GET', 'server').get('panel_dns_state') or {}).get('servers') or []]}")
        hosts("8.8.8.8")
        t0 = time.time()
        while addr() != "8.8.8.8" and time.time() - t0 < 720:
            time.sleep(1)
        note(f"and the right one again: names are back after {round(time.time() - t0)}s")
    finally:
        hosts("")
        api("PUT", "server", {"client_dns": [DNS], "panel_dns": True, "panel_dns_enc": "plain", "confirm": True})
    settle(T.pe, D, 60)


def left():
    """Д1: панель удалили, серверы оставили. Имя — никуда; DNS, вписанный в устройство руками, — напрямую (трафик без панели — напрямую, выбрано при удалении)."""
    vpn = [d for d in T.iv + T.bo + T.gl + T.pe if d.proto != "socks"]
    for d in vpn:
        d.kick()
    r = subprocess.run(["timeout", "900", "script", "-qec", "awg-router uninstall", "/dev/null"], input="yes\n1\n1\n", capture_output=True, text=True)
    text = re.sub(r"\x1b\[[0-9;]*m", "", r.stdout)
    print("   | " + "\n   | ".join(mask(x)[:260] for x in text.splitlines() if re.search(r"DNS|remain|kept|left|removed|\?", x))[:3500], flush=True)
    t0 = time.time() + 3
    time.sleep(30)
    n = names_of(vpn, t0)
    note(f"uninstall rc={r.returncode}, containers: {sh('docker', 'ps', '--format', '{{.Names}}').stdout.split()}, handshakes {[bool(d.hs() > t0) for d in vpn]}")
    tr = len(seen.of({d.tag for d in vpn}, t0))
    res(not n, "the panel is removed, the servers stay: names go nowhere", f"names {len(n)} {tally(n)[:200]}, other arrivals {tr}")
    d = T.pe[0]
    r = nx(d.ns, sys.executable, "-I", "-c", REAL, DNS, "a.q.t.test", check=False, timeout=60)
    note(f"a DNS server written into the device by hand: {r.stdout.strip() or r.stderr[-200:]}")
    T.iv, T.bo, T.gl = [], [], []
