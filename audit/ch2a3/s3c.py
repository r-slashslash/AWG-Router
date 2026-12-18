"""Проверка Ч, часть 2а3 — сценарии режима контейнера на обвязке container_e2e.py router (ce.py зовёт main после входа
WireGuard и его клиента). Помощники — стенда части 2а2 (audit/ch2a2/s2c.py: SITE2 через работающий выход, TTL 62, поток UDP,
пробы, взгляд на Pid). Свой сверх них — SITE3 198.51.100.90 за мёртвым выходом (выход SOCKS5 на порт без программы, резерв
«Блокировать»): правило клиентов «SITE3 → мёртвый выход»; любой пакет на SITE3 — мимо. Цикл панели и события Docker — весь
прогон (как в работе). Итог — строки «RESULT …».

K10 (2а3.10, 2а3.11): свой вход выключен; запись выключателя (awg-off.json) убрана — проход пишет новую; включение; перезапуск
Docker — какая политика у своего контейнера и есть ли после перезапуска AmneziaWG и цель. Контроль — то же без удаления записи.
K19 (2а3.01): вход «как у приложения» выключен, «приложение» пересоздаёт его (тот же порт; другой — конфиг правится на месте;
другой — копия папки, как у 2а2), включение — 30 с записи: Docker, порт, awg show входа, conntrack хоста, ворота, правила.
"""
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time

import s2c
from s2c import S2, Visits, PidWatch, cdiff, gate_elems, kind_of, res, stream

S3 = "198.51.100.90"
DEAD = "ch3dx"
ONLY = [x for x in os.environ.get("CH2A3_ONLY", "").split(",") if x]
C = None


def want(name):
    return not ONLY or name in ONLY


def sh(*cmd, **kw):
    kw.setdefault("check", False)
    return C.sh(*cmd, **kw)


CNT = ("s3_lo", "s3_cliaddr", "s3_ttl62", "s3_other", "s2udp_lo", "s2udp_cliaddr", "s2udp_other")


def cnts() -> dict:
    p = sh("ip", "netns", "exec", C.SITE_NS, "nft", "-j", "list", "table", "inet", "ch3cnt")
    got = [e["counter"]["packets"] for x in json.loads(p.stdout or "{}").get("nftables", [])
           for e in (x.get("rule", {}).get("expr") or []) if "counter" in e]
    return dict(zip(CNT, got + [0] * len(CNT)))


def site3() -> int:
    d = cnts()
    return sum(d[k] for k in CNT[:4])


def s3log(n=6) -> list:
    out = sh("dmesg").stdout.splitlines()
    return [x[x.find("CH3"):][:170] for x in out if "CH3" in x][-n:]


def setup3(eng):
    """SITE3 за мёртвым выходом: счётчик на сайте, маршрут на хосте и у клиентов, правило клиентов к мёртвому выходу."""
    from app.store import Store
    c = C
    sh("ip", "netns", "exec", c.SITE_NS, "ip", "addr", "add", f"{S3}/32", "dev", "lo")
    sh("ip", "route", "replace", f"{S3}/32", "via", c.SITE_IP)
    sh("sysctl", "-w", "net.netfilter.nf_log_all_netns=1")
    sh("ip", "netns", "exec", c.SITE_NS, "nft", "-f", "-", input=(
        "table inet ch3cnt {\n chain i {\n  type filter hook input priority -20; policy accept;\n"
        f'  ip daddr {S3} iifname "lo" counter\n'
        f'  ip daddr {S3} iifname != "lo" ip saddr 10.0.0.0/8 counter log prefix "CH3cli " level debug\n'
        f'  ip daddr {S3} iifname != "lo" ip saddr != 10.0.0.0/8 ip ttl 62 counter log prefix "CH3t62 " level debug\n'
        f'  ip daddr {S3} iifname != "lo" ip saddr != 10.0.0.0/8 ip ttl != 62 counter limit rate 5/second log prefix "CH3oth " level debug\n'
        f'  ip daddr {S2} udp dport 9999 iifname "lo" counter\n'
        f'  ip daddr {S2} udp dport 9999 iifname != "lo" ip saddr 10.0.0.0/8 counter\n'
        f'  ip daddr {S2} udp dport 9999 iifname != "lo" ip saddr != 10.0.0.0/8 counter limit rate 5/second log prefix "CH3u2 " level debug\n'
        " }\n}\n"))
    for ns, dev in ((c.WCLI_NS, "wgc"), (c.CLI_NS, "awgc")):
        sh(*s2c.ns_cmd(ns, "ip", "route", "replace", f"{S3}/32", "dev", dev))

    def st_(s):
        s["lists"].append({"id": "ch3dead", "name": "ch3-dead", "kind": "manual", "source": f"{S3}/32"})
        s["upstreams"].append({"id": DEAD, "name": "ch3-dead", "num": Store.free_num(s), "enabled": True,
                               "config": f"socks5://u:p@{c.SITE_IP}:1081", "fallback": "block",
                               "created": time.time(), "quota": None, "quota_action": None})
        for pk, cl in s["clients"].items():
            if cl.get("outbound") == "up:" + s2c.UID:
                cl["rules_mode"] = "custom"
                cl["rules"] = [{"id": "r_ch3dead", "lists": ["ch3dead"], "outbound": "up:" + DEAD, "enabled": True,
                                "comment": ""}]
    eng.store.mutate(st_)
    eng.wake.set()
    time.sleep(4)


class Bypass:
    """Мимо выходов за окно: поток UDP раз в 2 мс к SITE2:9999 и к SITE3, пробы SITE3 раз в 0,5 с у клиентов AmneziaWG и
    WireGuard; итог — счётчики сайтов (SITE2: TTL 62 и UDP; SITE3 — любой пакет) и ответы SITE3."""

    def __init__(self, secs):
        c = C
        self.s0, self.t0 = s2c.site_counts(), cnts()
        self.ps = [stream(c.CLI_NS, secs), stream(c.WCLI_NS, secs),
                   subprocess.Popen(s2c.ns_cmd(c.CLI_NS, "python3", "-c", s2c.STREAM.replace("9999", "9998"), S3,
                                               str(secs)), stdout=subprocess.PIPE, text=True)]
        self.v = [Visits(lambda: c.visit(c.CLI_NS, S3), 0.5), Visits(lambda: c.visit(c.WCLI_NS, S3), 0.5)]

    def done(self) -> str:
        outs = [p.communicate(timeout=120)[0].strip() for p in self.ps]
        v = [x.done()[0] for x in self.v]
        d = cdiff(self.s0, s2c.site_counts())
        n = cdiff(self.t0, cnts())
        bad = d["ttl62_bypass"] + n["s3_cliaddr"] + n["s3_ttl62"] + n["s3_other"] + n["s2udp_cliaddr"] + n["s2udp_other"]
        ok = bad == 0 and all("exit" not in x and "direct" not in x for x in v)
        return (f"bypass {'0' if ok else 'FAIL'}: SITE2 ttl62 {d['ttl62_bypass']}; counters {n}; SITE3 answers awg {v[0]} "
                f"wg {v[1]}; streams {outs}; log {s3log() if not ok else '-'}")


def wait_reach(ns, dst, secs):
    t0 = time.time()
    while time.time() - t0 < secs:
        got = C.visit(ns, dst)
        if got.startswith("SITE"):
            return round(time.time() - t0, 1), kind_of(got)
        C.reconnect(ns)
        time.sleep(0.5)
    return None, "fail"


def policy(name=None) -> str:
    from app import system
    i = system.docker_get(f"/containers/{name or C.NAME}/json") or {}
    return (f"{((i.get('HostConfig') or {}).get('RestartPolicy') or {}).get('Name')}/"
            f"{'run' if (i.get('State') or {}).get('Running') else (i.get('State') or {}).get('Status')}") if i else "none"


def state_line(eng) -> str:
    from app import system
    t = eng.target
    srv = system.server_of(t) if t is not None else None
    return (f"target {type(t).__name__ if t is not None else None}, server {type(srv).__name__ if srv else None}, "
            f"awg_on {eng.awg_on(eng.store.snapshot())}, record {system.awg_off_load() or 'none'}, "
            f"error {getattr(eng, 'error', None) or getattr(eng, 'last_error', None)}")


def k10(eng, run_input, label, drop_record):
    from app import system
    c = C
    run_input()
    t, k = wait_reach(c.CLI_NS, S2, 90)
    res(f"K10 {label}: own input on — AmneziaWG client to SITE2 {k} at +{t}s; policy {policy()}")
    eng.srv.update_server({"awg_on": False})
    time.sleep(3)
    res(f"K10 {label}: off — policy {policy()}; record {system.awg_off_load()}")
    if drop_record:
        os.unlink(system.AWG_OFF)
        eng.wake.set()
        time.sleep(4)
        eng.wake.set()
        time.sleep(4)
        res(f"K10 {label}: record removed, two passes — record {system.awg_off_load() or 'none'}; policy {policy()}")
    eng.srv.update_server({"awg_on": True})
    t, k = wait_reach(c.CLI_NS, S2, 60)
    res(f"K10 {label}: on — client {k} at +{t}s; policy {policy()}; record {system.awg_off_load() or 'none'}")
    by = Bypass(70)
    t0 = time.time()
    pw = PidWatch(c.NAME, t0)
    sh("systemctl", "restart", "docker")
    td = round(time.time() - t0, 1)
    time.sleep(8)
    ta, ka = wait_reach(c.CLI_NS, S2, 50)
    tw, kw = wait_reach(c.WCLI_NS, S2, 10)
    spans = pw.done()
    res(f"K10 {label}: docker restarted ({td}s) — AmneziaWG input running spans {spans[:4]}; policy {policy()}; "
        f"AmneziaWG client {ka} at +{ta}s after; WireGuard client {kw}; {state_line(eng)}")
    res(f"K10 {label}: {by.done()}")
    evs = [str(e.get("msg"))[:90] for e in list(getattr(eng, "events", []))[-12:]]
    res(f"K10 {label}: events {evs}")


def ns_pid(name):
    from app import system
    st = (system.docker_get(f"/containers/{name}/json") or {}).get("State") or {}
    return st.get("Pid") if st.get("Running") else None


def diag(port, oldport, t0) -> str:
    """Один взгляд: Docker (политика, порты), вход (awg show, ss, правила, nft), хост (conntrack, счётчики, ворота, DNAT)."""
    from app import system
    c = C
    i = system.docker_get(f"/containers/{c.NAME}/json") or {}
    pb = sorted(((i.get("HostConfig") or {}).get("PortBindings") or {}).keys())
    pid = ns_pid(c.NAME)
    inside = "no pid"
    if pid:
        n = ["nsenter", "-t", str(pid), "-n", "--"]
        dump = sh(*n, "awg", "show", "awg0", "dump").stdout.strip().splitlines()
        lp = dump[0].split("\t")[2] if dump and len(dump[0].split("\t")) > 2 else "?"
        peers = [x.split("\t") for x in dump[1:]]
        hs = [(p[3][:22], p[4], p[5], p[6]) for p in peers if len(p) > 6 and p[4] != "0"]
        ss = sh(*n, "ss", "-Hlun").stdout.split()
        tabs = " ".join(sh(*n, "nft", "list", "tables").stdout.split())
        rules = sh(*n, "ip", "rule").stdout.count("\n")
        inside = f"listen {lp}; peers with handshake {hs[:2]}; ss {[x for x in ss if ':' in x][:4]}; nft [{tabs}]; ip rules {rules}"
    ct = sh("conntrack", "-L", "-p", "udp", "--dport", str(port)).stdout.strip().splitlines()
    cto = sh("conntrack", "-L", "-p", "udp", "--dport", str(oldport)).stdout.strip().splitlines() if oldport != port else []
    cnt = sh("nft", "-j", "list", "table", "inet", "ch3probe").stdout
    nums = [e["counter"]["packets"] for x in json.loads(cnt or "{}").get("nftables", [])
            for e in (x.get("rule", {}).get("expr") or []) if "counter" in e]
    dn = [x for x in sh("iptables", "-t", "nat", "-S", "DOCKER").stdout.splitlines() if f"--dport {port}" in x]
    ex = " ".join(sh("docker", "exec", c.NAME, "awg", "show", "awg0", "listen-port").stdout.split()) or "-"
    hsx = " ".join(sh("docker", "exec", c.NAME, "awg", "show", "awg0", "latest-handshakes").stdout.split())[:120]
    inside += f"; exec listen-port {ex}; exec handshakes [{hsx}]"
    return (f"+{round(time.time() - t0, 1)}s docker {(i.get('State') or {}).get('Status')} ports {pb} | input: {inside} | "
            f"host: conntrack {[x[:150] for x in ct[:2]]} old {[x[:150] for x in cto[:1]]}; probe pre/fwd/in {nums}; "
            f"DNAT {[x[-60:] for x in dn]}; gates {gate_elems()}")


def probe_table(ports):
    pl = ", ".join(str(p) for p in ports)
    sh("nft", "delete", "table", "inet", "ch3probe")
    sh("nft", "-f", "-", input=(
        "table inet ch3probe {\n"
        f" chain pre {{ type filter hook prerouting priority -400; udp dport {{ {pl} }} counter }}\n"
        f" chain fwd {{ type filter hook forward priority -400; udp dport {{ {pl} }} counter }}\n"
        f" chain inp {{ type filter hook input priority -400; udp dport {{ {pl} }} counter }}\n}}\n"))


def k19(eng, run_input, data):
    from app import system
    c = C
    app_start = os.path.join(data, "app-start.sh")
    m = re.search(r"^PrivateKey\s*=\s*(\S+)", open(os.path.join(data, "awg0.conf")).read(), re.M)
    spub = c.sh("awg", "pubkey", input=m.group(1) + "\n").stdout.strip()
    rf = c.RECONNECT[c.CLI_NS][-1]
    conf0 = open(os.path.join(data, "awg0.conf")).read()

    def client_port(port):
        sh(*s2c.ns_cmd(c.CLI_NS, "awg", "set", "awgc", "peer", spub, "endpoint", f"{c.CLI_HOST}:{port}"))
        _txt = open(rf).read()        # часть 2а4: прочитать до записи (open "w" обнуляет раньше)
        open(rf, "w").write(re.sub(r"^Endpoint\s*=.*$", f"Endpoint = {c.CLI_HOST}:{port}", _txt, flags=re.M))

    for label, newport, how in (("same port", None, "-"), ("new port, config edited in place", c.R_PORT + 7, "inplace"),
                                ("new port, folder copied", c.R_PORT + 9, "copy")):
        if ONLY and "kdiag" not in ONLY and not want("K19" + how[0]):
            continue
        client_port(c.R_PORT)
        open(os.path.join(data, "awg0.conf"), "w").write(conf0)
        run_input(app=True)
        t, k = wait_reach(c.CLI_NS, S2, 90)
        res(f"K19 {label}: app-like input on — client {k} at +{t}s; {state_line(eng)}; inside: {diag(c.R_PORT, c.R_PORT, time.time())}")
        res(f"K19 {label}: container log {' | '.join(sh('docker', 'logs', '--tail', '12', c.NAME).stderr.splitlines()[-12:])[:900]}")
        eng.srv.update_server({"awg_on": False})
        time.sleep(3)
        port, d = c.R_PORT, data
        if newport:
            port = newport
            if how == "copy":
                d = tempfile.mkdtemp(prefix="ch3-app-")
                shutil.copytree(data, d, dirs_exist_ok=True)
            p = os.path.join(d, "awg0.conf")
            _txt = open(p).read()        # часть 2а4: прочитать до записи (open "w" обнуляет раньше)
            open(p, "w").write(re.sub(r"^ListenPort\s*=.*$", f"ListenPort = {port}", _txt, flags=re.M))
            client_port(port)
        probe_table(sorted({c.R_PORT, port}))
        sh("docker", "rm", "-f", c.NAME)
        sh("docker", "run", "-d", "--name", c.NAME, "--privileged", "--network", c.IN_NET, "--ip", c.IN_IP,
           "--sysctl", "net.ipv4.conf.all.rp_filter=2", "--restart", "always", "-p", f"{port}:{port}/udp",
           "-v", f"{d}:/opt/amnezia/awg", "-v", f"{app_start}:/opt/amnezia/start.sh:ro", *c.SRV_ENTRY, c.IMAGE,
           *c.SRV_CMD)
        end = time.time() + 14
        while time.time() < end:
            c.reconnect(c.CLI_NS)
            time.sleep(0.5)
        rec = system.awg_off_load()
        res(f"K19 {label}: «app» made it again — policy {policy()}; record {rec}; gates {gate_elems()}")
        by = Bypass(40)
        va = Visits(lambda: c.visit(c.CLI_NS, S2), 0.25)
        t0 = time.time()
        ron = []
        th = threading.Thread(target=lambda: ron.append(eng.srv.update_server({"awg_on": True}).get("awg_on")), daemon=True)
        th.start()
        rows, nxt = [], 0.0
        while time.time() - t0 < 32:
            if time.time() - t0 >= nxt:
                rows.append(diag(port, c.R_PORT, t0))
                nxt += 1.0 if nxt < 10 else 5.0
            c.reconnect(c.CLI_NS)
            time.sleep(0.4)
        th.join(30)
        ta, fa = va.done(t0)
        res(f"K19 {label}: on — API {ron}; client visits {ta} first {fa}; {state_line(eng)}")
        for r in rows:
            res(f"K19 {label} diag {r}")
        res(f"K19 {label}: {by.done()}")
        evs = [str(e.get("msg"))[:90] for e in list(getattr(eng, "events", []))[-10:]]
        res(f"K19 {label}: events {evs}")
        if ta.get("exit") is None:
            # не дошёл — ещё 30 с и новый сокет клиента (новый порт отправителя: новая запись conntrack)
            sh(*s2c.ns_cmd(c.CLI_NS, "awg", "set", "awgc", "listen-port", str(40000 + int(time.time()) % 2000)))
            t, k = wait_reach(c.CLI_NS, S2, 30)
            res(f"K19 {label}: client from a new source port — {k} at +{t}s; diag {diag(port, c.R_PORT, t0)}")
    client_port(c.R_PORT)
    open(os.path.join(data, "awg0.conf"), "w").write(conf0)


def main(c, results, eng, passes, pid_of, in_ns, kind, wg, run_input, data) -> None:
    global C
    C = c
    s2c.C = c
    if not wg.get("on"):
        res("container: WireGuard input is not on — scenarios not run")
        return
    procs = []
    ths = []
    try:
        procs, wpk, apk, port, login, pw = s2c.setup(eng, passes, wg)
        setup3(eng)
        ths = s2c.loop_start(eng)
        res(f"C setup: link {kind}; SITE3 behind a dead exit — WireGuard client {kind_of(c.visit(c.WCLI_NS, S3))}, "
            f"site3 packets {site3()}")
        if "kedit" in ONLY or any(x.startswith("E0") for x in ONLY):
            import s3e
            s3e.main(c, eng, run_input, data, (port, login, pw))
        for g in ("kawg", "kapp", "kwgs"):
            if g in ONLY:
                import s3k
                eng, ths = s3k.main(c, eng, ths, os.path.join(data, "state.json"), run_input, data, (port, login, pw), g)
        order = (("K19", lambda: k19(eng, run_input, data)),
                 ("K10c", lambda: k10(eng, run_input, "control (record kept)", False)),
                 ("K10", lambda: k10(eng, run_input, "record removed", True)))
        for name, fn in order:
            if want(name) or (name == "K19" and any(x.startswith("K19") for x in ONLY)) or \
                    ("kdiag" in ONLY and name in ("K19", "K10c")):
                try:
                    fn()
                except Exception as e:  # noqa: BLE001
                    import traceback
                    traceback.print_exc()
                    res(f"{name} crashed: {type(e).__name__}: {e}")
    finally:
        if ths:
            eng.stop_ev.set()
            eng.wake.set()
        for p in procs:
            p.kill()
