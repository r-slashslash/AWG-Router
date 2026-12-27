# ВРЕМЕННЫЙ стенд проверки Я, часть 2б: DNS на сервере на настоящей панели. Подключается в конце dv.py (exec), видит всё его, yu.py, ya.py, yb.py, yc.py. Удалить с веткой.
YSRV = r"""
import os, socket, struct, sys, threading, time
# свой сервер DNS: yd.py <журнал> <ip> — на *.t.test отвечает адресом сайта; пишет «время адрес имя»; файл <журнал>.mute есть — молчит, .refuse — отказывает
log = open(sys.argv[1], "a", buffering=1); ip = sys.argv[2]; mute, ref = sys.argv[1] + ".mute", sys.argv[1] + ".refuse"
def ans(d, a):
    off, lab = 12, []
    while d[off]: lab.append(d[off + 1:off + 1 + d[off]].decode("ascii", "replace")); off += d[off] + 1
    n = ".".join(lab).lower(); log.write("%.3f %s %s\n" % (time.time(), a, n or "."))
    if os.path.exists(mute): return None
    t = struct.unpack("!H", d[off + 1:off + 3])[0]; ok = n.endswith(".t.test") and t == 1
    if os.path.exists(ref): return d[:2] + struct.pack("!5H", 0x8185, 1, 0, 0, 0) + d[12:off + 5]
    return d[:2] + struct.pack("!5H", 0x8180 | (0 if ok or n == "" else 3), 1, int(ok), 0, 0) + d[12:off + 5] + (b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton("198.51.100.80") if ok else b"")
def tcp():
    s = socket.create_server((ip, 53))
    while True:
        c, a = s.accept()
        try:
            c.settimeout(5); m = c.recv(struct.unpack("!H", c.recv(2))[0]); r = ans(m, a[0])
            if r: c.sendall(struct.pack("!H", len(r)) + r)
        except (OSError, IndexError, struct.error): pass
        c.close()
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((ip, 53)); threading.Thread(target=tcp, daemon=True).start(); print("up", flush=True)
while True:
    try:
        d, a = u.recvfrom(4096); r = ans(d, a[0])
        if r: u.sendto(r, a)
    except (OSError, IndexError, struct.error): pass
"""
YASK = r"""
import socket, struct, sys, time
# устройство спрашивает новые имена: <dns> <метка> <каждые с> <с> [хвост] — «время имя ответ мс»
dns, tag, ev, secs, tail = sys.argv[1], sys.argv[2], float(sys.argv[3]), float(sys.argv[4]), sys.argv[5] if len(sys.argv) > 5 else "q.t.test"
t0, i = time.time(), 0
while time.time() - t0 < secs:
    i += 1; n = "x%d-%s-%d.%s" % (i, tag, t0 % 1000, tail); m = struct.pack("!6H", i & 65535, 256, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in n.split(".")) + b"\0\0\1\0\1"
    t = time.time()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(6)
        try: s.sendto(m, (dns, 53)); r = s.recv(600); v = "ok" if r[3] & 15 == 0 and r[7] else "rcode%d" % (r[3] & 15)
        except OSError: v = "-"
    print("%.3f %s %s %d" % (t, n, v, (time.time() - t) * 1000), flush=True); time.sleep(max(0, ev - (time.time() - t)))
"""
YPROG = lambda: [int(p) for p in sh("pgrep", "-f", "dnsproxy.py", check=False).stdout.split() if "python" in open(f"/proc/{p}/comm").read()]  # noqa: E731


def yvpn(ds):
    return [d for d in ds if d.proto != "socks"]


def ynames(d, t0, t1=None):
    """Имена глазами устройства (журнал cli.py): сколько ответов, отказов, молчания; самый долгий перерыв без ответа."""
    c, last, hole = collections.Counter(), t0, 0
    for x in open(d.log):
        p = x.split()
        if len(p) == 3 and p[1] == "d" and t0 <= float(p[0]) < (t1 or 1e18):
            c[p[2] if p[2] in ("ok", "-") or p[2].startswith("rcode") else "ok"] += 1
            if p[2] == "ok" or not (p[2] == "-" or p[2].startswith("rcode")):
                hole, last = max(hole, float(p[0]) - last), float(p[0])
    return dict(c), round(max(hole, (t1 or time.time()) - last), 1)


def yholes(ds, t0, t1=None):
    return {d.tag: ynames(d, t0, t1) for d in ds}


def yst():
    d = (api("GET", "server", quiet=True, tries=3) or {}).get("panel_dns_state") or {}
    return {k: v for k, v in d.items() if k in ("state", "error", "servers", "dns_last", "unanswered", "upstream_error", "direct_down", "closed") and v}


def ydns(servers=None, enc="plain", **kw):
    return api("PUT", "server", {"client_dns": servers or [DNS], "panel_dns": True, "panel_dns_enc": enc, "confirm": True, **kw})


def yserve(ip, name, ns=None):
    log = f"{W}/{name}.log"
    open(log, "w").close()
    cmd = [sys.executable, "-I", "-c", YSRV, log, ip]
    if ns:
        spawn(ns, *cmd, log=f"{W}/{name}.err")
    else:
        procs.append(subprocess.Popen(cmd, stdout=open(f"{W}/{name}.err", "a"), stderr=subprocess.STDOUT))
    time.sleep(1)
    return log


def yheard(log, t0, t1=None):
    c = collections.Counter()
    for x in open(log):
        t, a, n = x.split(" ", 2)
        if float(t) >= t0 and (t1 is None or float(t) < t1):
            m = re.match(r"(?:n\d+|x\d+)-([a-z0-9]+)", n)
            c[(m.group(1) if m else "другое" if n.strip() != "." else "проверка"), NAMES.get(a, "10.*" if a.startswith("10.") else "172.17.*" if a.startswith("172.17.") else a)] += 1
    return {f"{k[0]}←{k[1]}": v for k, v in sorted(c.items())}


def yask(d, secs, ev=0.25, tail="q.t.test"):
    return subprocess.Popen(["ip", "netns", "exec", d.ns, sys.executable, "-I", "-c", YASK, dns_of(d.conf), d.tag, str(ev), str(secs), tail], stdout=subprocess.PIPE, text=True)


def ygot(p):
    rows = [x.split() for x in p.communicate(timeout=300)[0].strip().split("\n") if x]
    c = collections.Counter(r[2] for r in rows)
    ms = sorted(int(r[3]) for r in rows if r[2] == "ok")
    return dict(c), (ms[len(ms) // 2], ms[-1]) if ms else None, rows


def dgap():
    """Ф2.5: панель перезапущена — сколько секунд нет имён и нет ли в это время имени мимо; то же с занятым процессором."""
    all_ = T.iv + T.gl + T.pe
    for what, hogs in (("the processor is free", 0), ("the processor is busy", 3 * (os.cpu_count() or 1))):
        h = [subprocess.Popen([sys.executable, "-c", "while 1: pass"]) for _ in range(hogs)]
        t0 = time.time()
        sh("docker", "restart", "-t", "15", "awg-router", timeout=120)
        settle(T.iv, E1, 150)
        time.sleep(8)
        for x in h:
            x.kill()
        v = [e for e in bad(T.iv, E1, t0) + bad(T.bo, NONE, t0) if e[2] == "d"]
        res(not v, f"the panel restarted, {what}: no name past", f"{tally(v)[:200]}; without names, s: { {k: x[1] for k, x in yholes(yvpn(all_), t0).items()} }; events {evc(t0)}; {yst().get('state')}")


def dkill():
    """Ф2.5: программа DNS убита, зависла, убита дважды подряд: мимо — ничего; сколько без имён; что говорит панель."""
    all_ = yvpn(T.iv + T.gl + T.pe)
    n = int(os.environ.get("N", "8")) // 2
    time.sleep(12)
    for what, sig, every in (("killed", signal.SIGKILL, 13), ("frozen", signal.SIGSTOP, 40), ("killed again within 10 s", signal.SIGKILL, 80)):
        t0, g, said = time.time(), [], []
        for _ in range(n if every < 20 else 1):
            t = time.time()
            for p in YPROG():
                os.kill(p, sig)
            if every == 80:
                for _ in range(60):
                    time.sleep(0.2)
                    if YPROG() and time.time() - t > 0.8:
                        break
                time.sleep(2)
                for p in YPROG():
                    os.kill(p, sig)
                time.sleep(3)
                said.append(yst())
            time.sleep(max(0, t + every - time.time()))
            g.append(max(x[1] for x in yholes(all_, t).values()))
        v = [e for e in bad(T.iv, E1, t0) + bad(T.bo, NONE, t0) if e[2] == "d"]
        res(not v, f"the DNS program {what}: no name past", f"past {len(v)} {tally(v)[:200]}; without names, s: {g}; the panel: {said or yst().get('state')}; events {evc(t0)}")


def dpriv():
    """Г3: свой сервер DNS (AdGuard Home) на этом же сервере: на адресе моста Docker и в контейнере. У сервера выхода — свой docker0 с тем же адресом, как у людей."""
    img = sh("docker", "inspect", "-f", "{{.Config.Image}}", "awg-router").stdout.strip()
    nx("de", "ip", "addr", "add", "172.17.0.1/16", "dev", "lo", check=False)
    bridge = "172.17.0.1"
    logs = {bridge: yserve(bridge, "ypriv")}
    open(f"{W}/yctr.py", "w").write(YSRV)
    open(f"{W}/yctr.log", "w").close()
    os.chmod(W, 0o755)
    sh("docker", "run", "-d", "--name", "ydns", "-v", f"{W}:/w", "--entrypoint", "python3", img, "-I", "/w/yctr.py", "/w/yctr.log", "0.0.0.0")
    ctr = sh("docker", "inspect", "-f", "{{.NetworkSettings.Networks.bridge.IPAddress}}", "ydns").stdout.strip()
    logs[ctr] = f"{W}/yctr.log"
    sh("iptables", "-w", "-I", "INPUT", "-d", bridge, "-p", "udp", "--dport", "53", "-j", "ACCEPT")
    try:
        for ip, where in ((bridge, "on the Docker bridge address"), (ctr, "in a container")):
            for ups, what in (([ip], "alone"), ([ip, DNS], "first, a public one second")):
                r = ydns(ups, enc="plain", confirm=False)
                time.sleep(20)
                for _ in range(6):
                    yst()
                    time.sleep(1.5)
                t0 = time.time()
                time.sleep(12)
                note(f"own DNS server {where} {what}: saving asked {json.dumps({k: v for k, v in r.items() if k.startswith('dns_') and v}, ensure_ascii=False)}; names by device "
                     f"{ {k: v[0] for k, v in yholes(yvpn(T.iv + T.gl + T.pe), t0).items()} }; the server heard {yheard(logs[ip], t0)}; the panel: {mask(json.dumps(yst(), ensure_ascii=False))[:700]}")
        api("PUT", f"clients/{q(T.boris)}", {"outbound": "block", "rules_mode": "custom", "rules": [{"lists": [T.lip], "outbound": "direct", "enabled": True}]})
        ydns([ctr])
        time.sleep(6)
        t0 = time.time()
        time.sleep(8)
        note(f"…and a client «Block» with one allowing rule, the server in a container: { {k: v[0] for k, v in yholes(T.bo, t0).items()} }")
        nets = [("172.17.0.0/16", "direct")]
        lid = api("POST", "lists", {"kind": "manual", "source": "172.17.0.0/16", "name": "y-docker"})["id"]
        api("PUT", f"clients/{q(T.ivan)}", {"outbound": T.up1, "rules_mode": "custom", "rules": [{"lists": [lid], "outbound": "direct", "enabled": True}]})
        time.sleep(6)
        t0 = time.time()
        time.sleep(8)
        note(f"…and a client with an exit and a rule by address «{nets[0][0]} — Direct»: { {k: v[0] for k, v in yholes(yvpn(T.iv), t0).items()} }")
    finally:
        api("PUT", f"clients/{q(T.boris)}", {"outbound": "block"})
        api("PUT", f"clients/{q(T.ivan)}", {"outbound": T.up1})
        ydns()
        sh("iptables", "-w", "-D", "INPUT", "-d", bridge, "-p", "udp", "--dport", "53", "-j", "ACCEPT", check=False)
        sh("docker", "rm", "-f", "ydns", check=False)
        nx("de", "ip", "addr", "del", "172.17.0.1/16", "dev", "lo", check=False)
        os.chmod(W, 0o700)
    settle(T.iv, E1, 60)


def dname():
    """Г12: свой DNS правила по имени, правило через выход: сохранение спрашивает 1.1.1.1 и 8.8.8.8 этим выходом, а не вписанные серверы DNS."""
    d = T.gl[0]

    def put(e):
        return api("PUT", f"clients/{q(T.gleb)}", {"outbound": T.up1, "rules_mode": "custom", "rules": [{"lists": [T.ldom], "outbound": T.up2, "enabled": True, "dns": [e]}, T.rules[0]]})
    cap = subprocess.Popen(["ip", "netns", "exec", "de", "timeout", "60", "tcpdump", "-nn", "-l", "-i", "any", "port", "53", "and", "(", "host", "1.1.1.1", "or", "host", "8.8.8.8", ")"], stdout=open(f"{W}/ycap", "w"), stderr=subprocess.DEVNULL) if shutil.which("tcpdump") else None
    time.sleep(1)
    for what, how in (("1.1.1.1 and 8.8.8.8 give no address through this exit, the panel's own DNS servers do", None),):
        t = time.time()
        try:
            r = put("tls://dns2.t.test")
            said = f"saved {json.dumps(r)[:120]}"
        except RuntimeError as e:
            said = str(e)[-160:]
        note(f"a rule's own DNS by name, {what}: {said} in {time.time() - t:.1f}s; the same name asked by a device: {ygot(yask(d, 1, 1, 't.test'))[0]}")
    if cap:
        cap.terminate()
        cap.wait()
        x = open(f"{W}/ycap").read()
        note(f"questions seen at the exit server in plain DNS while the rule was saved: {len(re.findall('A[?] dns2', x))}, to {sorted(set(re.findall(r'> ((?:1|8)[.](?:1|8)[.](?:1|8)[.](?:1|8))[.]53', x)))}")
    api("PUT", f"clients/{q(T.gleb)}", {"outbound": T.up1, "rules_mode": "custom", "rules": T.rules})
    settle(T.gl, GL, 60)


def drule():
    """Ф2.7: свой DNS правила: имена сайта из правила — только у него и только дорогой правила, пока правило меняют под нагрузкой."""
    ip2 = "198.51.100.54"
    nx("ds", "ip", "addr", "add", f"{ip2}/24", "dev", "eth0", check=False)
    log = yserve(ip2, "yown", "ds")
    ld = api("POST", "lists", {"kind": "domains", "source": "own.t.test", "name": "y-own"})["id"]
    d, sets = T.gl[0], [(T.up2, "E2"), (T.up1, "E1"), ("direct", "D"), ("block", None)]

    def put(o, dns=(ip2,)):
        return api("PUT", f"clients/{q(T.gleb)}", {"outbound": T.up1, "rules_mode": "custom", "rules": [{"lists": [ld], "outbound": o, "enabled": True, **({"dns": list(dns)} if dns else {})}, *T.rules]})
    try:
        for o, lab in sets:
            put(o)
            time.sleep(4)
            t0 = time.time()
            c, ms, _ = ygot(yask(d, 5, tail="own.t.test"))
            h = yheard(log, t0)
            want = {f"{d.tag}←{lab}"} if lab else set()
            res(set(k for k in h if k.startswith(d.tag)) == want, f"a rule's own DNS, the rule leads to {lab or 'Block'}: asked only there and only by that road", f"answers {c}; heard {h}")
        t0, n, prev, wrong = time.time(), 0, None, []
        p = yask(d, 60, 0.1, "own.t.test")
        marks = []
        while time.time() - t0 < 58:
            o, lab = random.choice(sets[:3])
            t = time.time()
            put(o)
            marks.append((t, time.time(), lab))
            n += 1
            time.sleep(random.uniform(0.3, 2.5))
        c, ms, _ = ygot(p)
        for x in open(log):
            t, a, name = x.split(" ", 2)
            if float(t) < marks[0][1] or not name.startswith("x"):
                continue
            k = max(i for i, m in enumerate(marks) if m[0] <= float(t))
            ok = {marks[k][2], marks[k - 1][2] if k else None} if float(t) < marks[k][1] + 3 else {marks[k][2]}
            if NAMES.get(a, "D" if a.startswith("10.") else a) not in ok:
                wrong.append((round(float(t) - t0, 1), NAMES.get(a), marks[k][2]))
        res(not wrong, f"the rule changed {n} times under load: every name by the old or the new road", f"answers {c}, median/worst ms {ms}; wrong {wrong[:5]}")
        T.e2.link(False)
        put(T.up2)
        t = time.time()
        time.sleep(1)
        note("the rule's exit is down (its reserve is Block)")
        for _ in range(200):
            if not next(u.get("health") or {} for u in state()["upstreams"] if u["id"] == T.e2.uid).get("healthy"):
                break
            time.sleep(1)
        time.sleep(3)
        t1 = time.time()
        c, _, _ = ygot(yask(d, 6, tail="own.t.test"))
        h = {k: v for k, v in yheard(log, t1).items() if k.startswith(d.tag)}
        res(not h, "the rule's exit is down for the panel too: its names go nowhere", f"after {t1 - t:.0f}s; answers {c}, heard {h}")
    finally:
        T.e2.link(True)
        api("PUT", f"clients/{q(T.gleb)}", {"outbound": T.up1, "rules_mode": "custom", "rules": T.rules})
        api("DELETE", f"lists/{ld}", quiet=True)
    settle(T.gl, GL, 150)


def dclean():
    """Г13: что и как часто заставляет программу DNS перечитать настройки целиком (соединения к серверам — заново)."""
    root = sh("docker", "inspect", "-f", "{{.State.Pid}}", "awg-router").stdout.strip()
    f = f"/proc/{root}/root/run/awgr/dns.json"
    sys.path.insert(0, os.path.abspath(f"{HERE}/../../app"))
    import dnsproxy as dp

    def watch(secs, act=None):
        old, n, keys, t0 = json.load(open(f)), collections.Counter(), collections.Counter(), time.time()
        if act:
            threading.Thread(target=act, daemon=True).start()
        while time.time() - t0 < secs:
            time.sleep(0.1)
            try:
                new = json.load(open(f))
            except (OSError, ValueError):
                continue
            if new != old:
                n["light" if dp.listen_only(old, new) else "whole"] += 1
                keys.update(k for k in set(old) | set(new) if old.get(k) != new.get(k))
                old = new
        return f"{dict(n) or 'none'}; changed {dict(keys)}"
    note(f"nothing happens, 60 s: {watch(60)}")

    def flap():
        T.e2.link(False)
        time.sleep(100)
        T.e2.link(True)
    if not SMALL:
        note(f"an exit in balancing falls and comes back, 240 s: {watch(240, flap)}")
        ks = []

        def many():
            for i in range(8):
                ks.append(api("POST", "users", {"name": f"yb{i}", "proto": "awg"})["public_key"])
                time.sleep(2)
        api("PUT", "routing", {"default": "block", "rules": [], "balance": {"on": True, "skip": []}})
        time.sleep(6)
        note(f"«Default» balances, eight new clients one after another, 30 s: {watch(30, many)}")
        note(f"…they are quiet, 60 s: {watch(60)}")
        for k in ks:
            api("DELETE", f"users/{q(k)}", quiet=True)
        api("PUT", "routing", {"default": "direct", "rules": [], "balance": {"on": False}})
    note(f"a client renamed: {watch(12, lambda: api('PATCH', f'users/{q(T.pe[0].key)}', {'name': 'Petya2'}, quiet=True))}")
    note(f"a rule by address added to the general ones: {watch(12, lambda: api('PUT', 'routing', {'default': 'direct', 'rules': [{'lists': [T.lip], 'outbound': T.up2, 'enabled': True}]}))}")
    api("PUT", "routing", {"default": "direct", "rules": []})


def dview():
    """Ф2.12: сервер DNS замолчал, отказывает, вернулся: что и через сколько говорит «Сервер»."""
    ip2 = "198.51.100.54"
    nx("ds", "ip", "addr", "add", f"{ip2}/24", "dev", "eth0", check=False)
    log = yserve(ip2, "yview", "ds")
    say_ = lambda: {**{x["server"]: "нет ответа" if x.get("down") and not x.get("refuses") else "отказывает" if x.get("refuses") else x.get("ms") for x in yst().get("servers") or []}, **{k: v for k, v in yst().items() if k not in ("servers", "state")}}  # noqa: E731
    try:
        for ups in ([ip2], [ip2, DNS]):
            ydns(ups)
            time.sleep(10)
            for _ in range(4):
                say_()
                time.sleep(2)
            note(f"servers {ups}: {json.dumps(say_(), ensure_ascii=False)[:300]}")
            for what in ("mute", "refuse"):
                open(f"{log}.{what}", "w").close()
                t, rows, last = time.time(), [], None
                while time.time() - t < 95:
                    v = json.dumps(say_(), ensure_ascii=False)
                    v = re.sub(r"\d+(\.\d+)?(?=[,}])", "N", v)
                    if v != last:
                        rows.append(f"+{time.time() - t:.0f}s {v[:330]}")
                        last = v
                    time.sleep(1.5)
                note(f"{ups}, the first is {what}: names {yholes(yvpn(T.iv + T.pe), t)}; the page: " + " | ".join(rows))
                os.unlink(f"{log}.{what}")
                t, rows, last = time.time(), [], None
                while time.time() - t < 50:
                    v = re.sub(r"\d+(\.\d+)?(?=[,}])", "N", json.dumps(say_(), ensure_ascii=False))
                    if v != last:
                        rows.append(f"+{time.time() - t:.0f}s {v[:330]}")
                        last = v
                    time.sleep(1.5)
                note(f"{ups}, the first is back: " + " | ".join(rows))
    finally:
        ydns()
    settle(T.iv, E1, 60)


def dbusy():
    """Г9: порт 53 занят своей программой DNS, а процессор занят: что говорит панель."""
    if CONT:
        return note("dbusy: host mode only")
    keep = open("/etc/resolv.conf").read()
    sh("systemctl", "stop", "systemd-resolved", check=False)
    if os.path.islink("/etc/resolv.conf"):
        os.unlink("/etc/resolv.conf")
    open("/etc/resolv.conf", "w").write("nameserver 8.8.8.8\n")
    p = None
    try:
        for hogs in (0, 2, 6):
            sh("docker", "stop", "-t", "15", "awg-router", timeout=60)
            p = subprocess.Popen([sys.executable, "-I", "-c", "import socket,time; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('0.0.0.0',53)); t=socket.create_server(('0.0.0.0',53)); time.sleep(900)"])
            time.sleep(1)
            h = [subprocess.Popen([sys.executable, "-c", "while 1: pass"]) for _ in range(hogs)]
            t0, rows, last = time.time(), [], None
            sh("docker", "start", "awg-router")
            while time.time() - t0 < 150:
                s = yst()
                v = json.dumps(s.get("error") or s.get("state"), ensure_ascii=False)
                k = re.sub(r'"s": \d+', '"s": N', v)
                if k != last:
                    rows.append(f"+{time.time() - t0:.0f}s {mask(v)[:230]}")
                    last = k
                time.sleep(1)
            note(f"port 53 taken, busy processes {hogs}: the panel says " + " | ".join(rows) + f"; events {evc(t0)}; names {yholes(yvpn(T.iv), t0)}")
            for x in h:
                x.kill()
            p.kill()
            p.wait()
            t = time.time()
            ok = settle(T.iv, E1, 150)
            res(ok is not None, "the port is free: names are back by themselves", f"{time.time() - t:.0f}s")
    finally:
        if p:
            p.kill()
        open("/etc/resolv.conf", "w").write(keep)
        sh("systemctl", "start", "systemd-resolved", check=False)


def dswitch():
    """Ф2.5: выключатели протоколов под непрерывными именами чужого клиента."""
    pairs = [("wg", T.iv[0]), ("socks", T.iv[0]), ("awg", T.iv[1])]
    for off, d in pairs:
        p = yask(d, 45, 0.1)
        t0 = time.time()
        time.sleep(4)
        setp(off, False)
        time.sleep(16)
        setp(off, True)
        c, ms, rows = ygot(p)
        lost = [round(float(r[0]) - t0, 1) for r in rows if r[2] != "ok"]
        res(not lost, f"{off} off and on: the other protocol's names", f"{c}, median/worst ms {ms}, lost at {lost[:8]}")
        settle(T.iv, E1, 90)


def dshort():
    """Ф2.10: DNS мимо: DoT и DoQ — сколько ждёт отказ; чужой сервер, частный адрес, TCP."""
    code = r"""
import socket, struct, sys, time
q = struct.pack("!6H", 5, 256, 1, 0, 0, 0) + b"\1w\1q\1t\4test\0\0\1\0\1"
for ip in sys.argv[1:]:
    for how in ("udp53", "tcp53", "dot", "doq"):
        t = time.time()
        try:
            if how == "udp53":
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(4); s.connect((ip, 53)); s.send(q); r = "answer %d" % (s.recv(500)[3] & 15)
            elif how == "doq":
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(4); s.connect((ip, 853)); s.send(b"x" * 1200); s.recv(9); r = "?"
            else:
                s = socket.create_connection((ip, 53 if how == "tcp53" else 853), 4); s.settimeout(4)
                if how == "tcp53": s.sendall(struct.pack("!H", len(q)) + q); r = "answer %d" % (s.recv(500)[5] & 15)
                else: r = "OPEN"
        except OSError as e: r = type(e).__name__
        print(ip, how, r, "%.2fs" % (time.time() - t))
"""
    for d in yvpn(T.iv[:2] + T.bo[:1] + T.pe):
        r = nx(d.ns, sys.executable, "-I", "-c", code, "8.8.8.8", "10.9.9.9", dns_of(d.conf), check=False, timeout=90)
        note(f"{d.tag}: " + "; ".join(r.stdout.strip().split("\n")) + mask(r.stderr[-200:]))
