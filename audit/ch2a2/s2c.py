"""Проверка Ч, часть 2а2 — сценарии режима контейнера на обвязке container_e2e.py router (ce.py зовёт main после входа
WireGuard и его клиента; дальше обвязка не идёт — только её уборка). Маршрутизатор и входы — настоящий Docker, проход —
настоящий Engine; в живых сценариях (C16, C17, C19) — его цикл и события Docker, как в работе (RECONCILE_INTERVAL 10 с).

SITE2 198.51.100.80 — не частная сеть (личные правила к частным сетям не применяются), на lo в сети сайта: пришедшее с lo —
через выход SOCKS5 стенда (он в той же сети, SITE_IP:1080); с awgrsite1 и TTL 62 — прямо из входа мимо маршрутизатора; с
awgrsite1 и другим TTL — через маршрутизатор («Напрямую», его NAT). Поток UDP раз в 2 мс к SITE2:9999: через выход SOCKS5
UDP без галочки не идёт — любой дошедший пакет UDP идёт мимо выхода. Итог — строки «RESULT …».

C15 (2а.15): AmneziaWG выключен, его контейнер удалён руками — цель, выходы клиентов WireGuard и SOCKS5, их выключатели.
C17 (2а.17): падение входа SOCKS5 и WireGuard (docker kill) — сколько без него при работающем цикле панели.
C16 (2а.16): выключенные SOCKS5 и WireGuard, запущенные руками, — сколько живут, порт, пакеты.
C19 (2а.19): вход «как у приложения» выключен, «приложение» пересоздаёт его с --restart always (тот же порт и другой) —
сколько он работает, пакеты его клиента мимо; включение после этого — ворота.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

S2 = "198.51.100.80"
EU, EP = "chu", "chpw-2a2"
UID = "uch2a2"
C = None
ONLY = [x for x in os.environ.get("CH2A2_ONLY", "").split(",") if x]


def res(text):
    print("RESULT " + text, flush=True)


def want(name):
    return not ONLY or name in ONLY


STREAM = r"""
import socket, sys, time
dst, secs = sys.argv[1], float(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
end, n, err = time.time() + secs, 0, 0
while time.time() < end:
    try:
        s.sendto(b"u%d" % n, (dst, 9999)); n += 1
    except OSError:
        err += 1
    time.sleep(0.002)
print("sent", n, "errors", err)
"""


def ns_cmd(ns, *cmd):
    return ["nsenter", f"--net=/var/run/netns/{ns}", "--", *cmd]


def stream(ns, secs):
    return subprocess.Popen(ns_cmd(ns, sys.executable, "-c", STREAM, S2, str(secs)), stdout=subprocess.PIPE, text=True)


def site_counts() -> dict:
    p = C.sh("ip", "netns", "exec", C.SITE_NS, "nft", "-j", "list", "table", "inet", "ch2cnt", check=False)
    got = [e["counter"]["packets"] for x in json.loads(p.stdout or "{}").get("nftables", [])
           for e in (x.get("rule", {}).get("expr") or []) if "counter" in e]
    got = (got + [0, 0, 0, 0])[:4]
    return {"via_exit": got[0], "ttl62_bypass": got[1], "via_router": got[2], "udp": got[3]}


def cdiff(a, b):
    return {k: b[k] - a[k] for k in a}


def kind_of(got: str) -> str:
    if got.startswith("SITE2"):
        frm = got.split()[-1]
        return "exit" if frm in (S2, C.SITE_IP) else "direct"
    return "fail"


class Visits:
    """Раз в dt — проба: что ответил SITE2 (через выход, напрямую, нет) и когда."""

    def __init__(self, fn, dt=0.5):
        self.fn, self.dt, self.rows, self.stop = fn, dt, [], threading.Event()
        self.th = threading.Thread(target=self.run, daemon=True)
        self.th.start()

    def run(self):
        while not self.stop.is_set():
            t = time.time()
            self.rows.append((t, kind_of(self.fn())))
            time.sleep(max(0.0, self.dt - (time.time() - t)))

    def done(self, t0=0.0):
        self.stop.set()
        self.th.join(60)
        rows = [(round(t - t0, 2), k) for t, k in self.rows if t >= t0]
        tally = {}
        for _, k in rows:
            tally[k] = tally.get(k, 0) + 1
        first = {}
        for t, k in rows:
            first.setdefault(k, t)
        return tally, first


class PidWatch:
    """Раз в 20 мс — работает ли контейнер (Pid в Docker): интервалы «работал» от t0."""

    def __init__(self, name, t0):
        self.name, self.t0, self.rows, self.stop = name, t0, [], threading.Event()
        self.th = threading.Thread(target=self.run, daemon=True)
        self.th.start()

    def run(self):
        from app import system
        while not self.stop.is_set():
            try:
                st = (system.docker_get(f"/containers/{self.name}/json") or {}).get("State") or {}
                up = bool(st.get("Running"))
            except Exception:  # noqa: BLE001
                up = None
            self.rows.append((time.time() - self.t0, up))
            time.sleep(0.02)

    def done(self):
        self.stop.set()
        self.th.join(10)
        spans, start = [], None
        for t, up in self.rows:
            if up and start is None:
                start = t
            elif not up and up is not None and start is not None:
                spans.append((round(start, 2), round(t, 2)))
                start = None
        if start is not None:
            spans.append((round(start, 2), "end"))
        return spans


def listening(port) -> str:
    return C.sh("ss", "-Hltnu", f"sport = :{port}", check=False).stdout.strip().replace("\n", " | ")[:200]


def gate_elems() -> str:
    from app import system
    p = C.sh("nft", "list", "set", "inet", system.GATE_TABLE, "ports", check=False)
    import re
    m = re.search(r"elements\s*=\s*\{([^}]*)\}", p.stdout or "", re.S)
    return " ".join(m.group(1).split()) if m else "none"


def setup(eng, passes, wg):
    from app import checks, config, socksbox
    from app.store import Store
    c = C
    procs = []
    c.sh("ip", "netns", "exec", c.SITE_NS, "ip", "addr", "add", f"{S2}/32", "dev", "lo", check=False)
    # проверка выхода SOCKS5 (socks.check) идёт к 1.1.1.1:443 через выход — без ответа выход «подключается»: блок
    c.sh("ip", "netns", "exec", c.SITE_NS, "ip", "addr", "add", "1.1.1.1/32", "dev", "lo", check=False)
    c.sh("ip", "route", "replace", f"{S2}/32", "via", c.SITE_IP)
    c.sh("ip", "netns", "exec", c.SITE_NS, "nft", "-f", "-", input=(
        "table inet ch2cnt {\n chain i {\n  type filter hook input priority -10; policy accept;\n"
        f'  ip daddr {S2} iifname "lo" counter\n'
        f'  ip daddr {S2} iifname != "lo" ip ttl 62 counter\n'
        f'  ip daddr {S2} iifname != "lo" ip ttl != 62 counter\n'
        f"  ip daddr {S2} udp dport 9999 counter\n }}\n}}\n"))
    peers = tempfile.mktemp(prefix="awgr-ch2-peers-")
    srv = os.path.join(c.ROOT, "tests", "e2e_servers.py")
    for args, env in ((["http", "SITE2", S2, "1.1.1.1"], None),
                      (["socks", c.SITE_IP, "1080", EU, EP], {**os.environ, "AWGR_PEERS": peers})):
        procs.append(subprocess.Popen(["ip", "netns", "exec", c.SITE_NS, sys.executable, srv, *args], env=env))
    time.sleep(1)
    for ns, dev in ((c.WCLI_NS, "wgc"), (c.CLI_NS, "awgc")):
        c.sh(*ns_cmd(ns, "ip", "route", "replace", f"{S2}/32", "dev", dev), check=False)
    wpk = next((x["public_key"] for x in eng.clients if x.get("proto") == "wg"), None)
    apk = next((x["public_key"] for x in eng.clients if x.get("proto") == "awg"), None)

    def st_(s):
        s["upstreams"].append({"id": UID, "name": "ch2-socks", "num": Store.free_num(s), "enabled": True,
                               "config": f"socks5://{EU}:{EP}@{c.SITE_IP}:1080", "fallback": "block",
                               "created": time.time(), "quota": None, "quota_action": None})
        for pk, nm in ((wpk, "wg-e2e"), (apk, "awg-e2e")):
            if pk:
                s["clients"][pk] = {**checks.client_policy(s, {"outbound": "up:" + UID}), "name": nm}
        s["settings"]["socks"] = {"on": True}
    eng.store.mutate(st_)
    passes(2)
    hd = config.SOCKS_HOST_DIR
    spk = eng.srv.add_client("ch2-s", "socks")
    eng.store.mutate(lambda s: s["clients"].__setitem__(
        spk, {**checks.client_policy(s, {"outbound": "up:" + UID}), "name": "ch2-s"}))
    cc = eng.srv.client_config(spk)
    sc = socksbox.read_conf(hd)
    port = sc.port if sc else 0
    login, pw = cc["login"], cc["password"]
    end, gw, gs = time.time() + 120, "", ""
    while time.time() < end:
        passes(1)
        gw = c.visit(c.WCLI_NS, S2)
        gs = c.socks_get(port, login, pw, S2)
        if kind_of(gw) == "exit" and kind_of(gs) == "exit":
            break
        time.sleep(1)
    res(f"C setup: link kind, kernel {os.uname().release}, cpus {os.cpu_count()}; wg client {wpk is not None}, awg client "
        f"{apk is not None}; WireGuard to SITE2: {kind_of(gw)} ({gw}); SOCKS5 user to SITE2: {kind_of(gs)} ({gs}); "
        f"socks port {port}; site {site_counts()}")
    return procs, wpk, apk, port, login, pw


def c15(eng, passes, pid_of, run_input, port, login, pw, wg):
    """2а.15: AmneziaWG выключен, его контейнер удалён руками."""
    from app import config, system
    c = C
    r = eng.srv.update_server({"awg_on": False})
    passes(2)
    gw, gs = c.visit(c.WCLI_NS, S2), c.socks_get(port, login, pw, S2)
    res(f"C15 before: awg_on={r.get('awg_on')} target={type(eng.target).__name__} awg container running="
        f"{pid_of(c.NAME) is not None}; WireGuard {kind_of(gw)}, SOCKS5 {kind_of(gs)}; tunnels {sorted(eng.rt)}")
    s0 = site_counts()
    st = stream(c.WCLI_NS, 40)
    vw = Visits(lambda: c.visit(c.WCLI_NS, S2), 0.5)
    vs = Visits(lambda: c.socks_get(port, login, pw, S2), 1.0)
    t0 = time.time()
    c.sh("docker", "rm", "-f", c.NAME)
    rows = []
    for _ in range(8):
        passes(1)
        t = eng.target
        rows.append(f"+{time.time() - t0:.1f}s target={type(t).__name__ if t else None} err={eng.target_error} "
                    f"tunnels={sorted(eng.rt)} wg_up={pid_of(config.WG_NAME) is not None} "
                    f"socks_up={pid_of(config.SOCKS_NAME) is not None}")
    for x in rows:
        res("C15 after rm: " + x)
    try:
        st_ = eng.srv.server_view()
        wv = eng.srv.wg_view()
    except Exception as e:  # noqa: BLE001
        st_, wv = {"view": f"{type(e).__name__}: {e}"}, {}
    res(f"C15 «Сервер» after: {json.dumps({k: st_.get(k) for k in ('exists', 'awg_on', 'running', 'view')}, ensure_ascii=False)} "
        f"wg running={wv.get('running')}")
    # выключатели WireGuard и SOCKS5 при потерянной цели
    try:
        r = eng.srv.update_wg({"on": False})
        rw = f"ok on={r.get('wg', {}).get('on')}"
    except Exception as e:  # noqa: BLE001
        rw = f"error {type(e).__name__}: {e}"
    passes(2)
    gw2 = c.visit(c.WCLI_NS, S2)
    res(f"C15 WireGuard switched off while the target is lost: API {rw}; WireGuard input running="
        f"{pid_of(config.WG_NAME) is not None}; its client to SITE2: {kind_of(gw2)} ({gw2})")
    try:
        r = eng.srv.update_socks({"on": False})
        rs = f"ok on={r.get('socks', {}).get('on')}"
    except Exception as e:  # noqa: BLE001
        rs = f"error {type(e).__name__}: {e}"
    passes(2)
    gs2 = c.socks_get(port, login, pw, S2)
    res(f"C15 SOCKS5 switched off while the target is lost: API {rs}; SOCKS5 input running="
        f"{pid_of(config.SOCKS_NAME) is not None}; port listening: {listening(port) or 'no'}; user to SITE2: "
        f"{kind_of(gs2)} ({gs2})")
    priv = c.visit(c.WCLI_NS, c.SITE_IP)
    res(f"C15 the WireGuard client to the private site (Direct by the rules for private nets): {priv}")
    tw, fw = vw.done(t0)
    ts, fs = vs.done(t0)
    out = st.communicate(timeout=60)[0].strip()
    res(f"C15 after rm, WireGuard visits {tw} first {fw}; SOCKS5 visits {ts} first {fs}; UDP {out}; site "
        f"{cdiff(s0, site_counts())}")
    # назад: контейнер снова (свой, always), выключатели WireGuard и SOCKS5 — включены
    run_input()
    t1 = time.time()
    for x in (lambda: eng.srv.update_wg({"on": True}), lambda: eng.srv.update_socks({"on": True})):
        try:
            x()
        except Exception as e:  # noqa: BLE001
            res(f"C15 back: switch on failed: {type(e).__name__}: {e}")
    passes(3)
    t = eng.target
    res(f"C15 back (container made again, awg still off): +{time.time() - t1:.1f}s target={type(t).__name__ if t else None} "
        f"err={eng.target_error} awg running={pid_of(c.NAME) is not None} off record={system.awg_off_load().get('name')}")
    eng.srv.update_server({"awg_on": True})
    passes(3)
    got = c.wait_site(60)
    gw3 = c.wait_site(60, c.WCLI_NS)
    gs3 = c.wait_socks(port, login, pw, S2, 60)
    res(f"C15 back on: AmneziaWG client {got[:40]!r}, WireGuard client {gw3[:40]!r}, SOCKS5 {kind_of(gs3)}; tunnels "
        f"{sorted(eng.rt)}")


def recs() -> str:
    """Запись выключателя AmneziaWG без содержимого last (в нём ключ сервера): только порт «последнего рабочего»."""
    from app import system
    r = dict(system.awg_off_load())
    if "last" in r:
        m = re.search(r"^ListenPort\s*=\s*(\d+)", str(r["last"]), re.M)
        r["last"] = f"<config, port {m.group(1) if m else '?'}>"
    return str(r or "none")


def loop_start(eng):
    eng.stop_ev.clear()
    ths = [threading.Thread(target=eng._loop, name="ch2-loop", daemon=True),
           threading.Thread(target=eng._docker_events, name="ch2-events", daemon=True)]
    for th in ths:
        th.start()
    time.sleep(3)
    return ths


def loop_stop(eng, ths):
    eng.stop_ev.set()
    eng.wake.set()
    for th in ths:
        th.join(60)


def c17(eng, pid_of, port, login, pw):
    """2а.17: падение входа SOCKS5 и входа WireGuard при работающем цикле панели — сколько без связи."""
    from app import config
    c = C
    for i, how in enumerate(("docker kill", "crash", "docker kill", "crash")):
        c.wait_socks(port, login, pw, S2, 60)
        time.sleep(2 + i * 2)           # разные места цикла панели
        pid = pid_of(config.SOCKS_NAME)
        t0 = time.time()
        pw_ = PidWatch(config.SOCKS_NAME, t0)
        if how == "docker kill":
            c.sh("docker", "kill", config.SOCKS_NAME, check=False)
        elif pid:                       # «упала сама»: главный процесс входа умер — политика Docker (always) поднимает его
            c.sh("kill", "-9", str(pid), check=False)
        back, lst, end = None, None, time.time() + 40
        while time.time() < end:
            if lst is None and listening(port):
                lst = round(time.time() - t0, 2)
            if kind_of(c.socks_get(port, login, pw, S2)) == "exit":
                back = round(time.time() - t0, 2)
                break
            time.sleep(0.2)
        spans = pw_.done()
        res(f"C17 SOCKS5 {how} #{i + 1}: container running spans {spans[:4]}; port listening at +{lst}s; the user works "
            f"again at +{back}s")
    for i, how in enumerate(("docker kill", "crash")):
        c.wait_site(60, c.WCLI_NS)
        time.sleep(2 + i * 4)
        pid = pid_of(config.WG_NAME)
        t0 = time.time()
        pw_ = PidWatch(config.WG_NAME, t0)
        if how == "docker kill":
            c.sh("docker", "kill", config.WG_NAME, check=False)
        elif pid:
            c.sh("kill", "-9", str(pid), check=False)
        back, end = None, time.time() + 40
        while time.time() < end:
            c.reconnect(c.WCLI_NS)
            if c.visit(c.WCLI_NS, S2).startswith("SITE2"):
                back = round(time.time() - t0, 2)
                break
            time.sleep(0.2)
        spans = pw_.done()
        res(f"C17 WireGuard {how} #{i + 1}: container running spans {spans[:4]}; its client works again at +{back}s")


def c16(eng, pid_of, port, login, pw):
    """2а.16: выключенные SOCKS5 и WireGuard, запущенные руками (docker start) при работающем цикле панели."""
    from app import config
    c = C
    eng.srv.update_socks({"on": False})
    time.sleep(4)
    for i in range(2):
        time.sleep(1 + i * 4)
        s0 = site_counts()
        t0 = time.time()
        pw_ = PidWatch(config.SOCKS_NAME, t0)
        c.sh("docker", "start", config.SOCKS_NAME, check=False)
        lst, got, end = None, [], time.time() + 14
        while time.time() < end:
            if lst is None and listening(port):
                lst = round(time.time() - t0, 2)
            got.append(kind_of(c.socks_get(port, login, pw, S2)))
            time.sleep(0.3)
        spans = pw_.done()
        res(f"C16 SOCKS5 off, started by hand #{i + 1}: running spans {spans[:4]}; port listening at +{lst}s; user "
            f"probes {dict((k, got.count(k)) for k in set(got))}; site {cdiff(s0, site_counts())}")
    eng.srv.update_socks({"on": True})
    eng.srv.update_wg({"on": False})
    time.sleep(4)
    for i in range(2):
        time.sleep(1 + i * 4)
        s0 = site_counts()
        t0 = time.time()
        pw_ = PidWatch(config.WG_NAME, t0)
        c.sh("docker", "start", config.WG_NAME, check=False)
        hs, got, end = None, [], time.time() + 8
        while time.time() < end:
            c.reconnect(c.WCLI_NS)
            got.append(kind_of(c.visit(c.WCLI_NS, S2)))
            p = c.sh(*ns_cmd(c.WCLI_NS, "wg", "show", "wgc", "latest-handshakes"), check=False).stdout.split()
            if hs is None and len(p) >= 2 and p[1] != "0" and int(p[1]) >= int(t0):
                hs = round(time.time() - t0, 2)
            time.sleep(0.2)
        spans = pw_.done()
        res(f"C16 WireGuard off, started by hand #{i + 1}: running spans {spans[:4]}; handshake at +{hs}s; client "
            f"probes {dict((k, got.count(k)) for k in set(got))}; site {cdiff(s0, site_counts())}")
    eng.srv.update_wg({"on": True})


def app_run(c, d, port, app_start):
    c.sh("docker", "rm", "-f", c.NAME)
    c.sh("docker", "run", "-d", "--name", c.NAME, "--privileged", "--network", c.IN_NET, "--ip", c.IN_IP,
         "--sysctl", "net.ipv4.conf.all.rp_filter=2", "--restart", "always", "-p", f"{port}:{port}/udp",
         "-v", f"{d}:/opt/amnezia/awg", "-v", f"{app_start}:/opt/amnezia/start.sh:ro", *c.SRV_ENTRY, c.IMAGE, *c.SRV_CMD)


def window(c, label, secs, do):
    """Окно: поток UDP клиента AmneziaWG к SITE2, пробы раз в 0,25 с, переподключение всё окно, Pid входа раз в 20 мс."""
    s0, n0 = site_counts(), c._counts()
    st = stream(c.CLI_NS, secs + 2)
    va = Visits(lambda: c.visit(c.CLI_NS, S2), 0.25)
    t0 = time.time()
    pw_ = PidWatch(c.NAME, t0)
    out = do()
    end = time.time() + secs
    while time.time() < end:
        c.reconnect(c.CLI_NS)
        time.sleep(0.5)
    spans = pw_.done()
    ta, fa = va.done(t0)
    u = st.communicate(timeout=60)[0].strip()
    n1 = c._counts()
    res(f"{label}: {out}; input running spans {spans[:5]}; client visits {ta} first {fa}; UDP {u}; site "
        f"{cdiff(s0, site_counts())}; host counters to SITE (input net, router, client addr) "
        f"{[b - a for a, b in zip(n0, n1)]}; gates {gate_elems()}")


def c19(eng, pid_of, run_input, data):
    """2а.19: вход «как у приложения» выключен; «приложение» пересоздаёт его с --restart always (тот же порт; другой порт).
    Сначала — запись выключателя «свой» (own=True) у контейнера, который заменили чужим с тем же именем: включение по ней."""
    from app import system
    c = C
    app_start = os.path.join(data, "app-start.sh")
    # 0: свой вход выключен (запись own=True), «приложение» ставит под тем же именем свой контейнер (always), потом включение
    run_input()
    end = time.time() + 90
    while time.time() < end and not c.visit(c.CLI_NS, S2).startswith("SITE2"):
        c.reconnect(c.CLI_NS)
        time.sleep(1)
    eng.srv.update_server({"awg_on": False})
    time.sleep(3)
    rec = system.awg_off_load()
    res(f"C19 own off: record own={rec.get('own')} policy={rec.get('policy')} running={pid_of(c.NAME) is not None} gates "
        f"{gate_elems()}")
    window(c, "C19 own off, the app puts its container under the same name (always)", 12,
           lambda: app_run(c, data, c.R_PORT, app_start) or "made")
    rec = system.awg_off_load()
    res(f"C19 own stale record: own={rec.get('own')} policy={rec.get('policy')}")

    def on():
        try:
            return f"API {eng.srv.update_server({'awg_on': True}).get('awg_on')}"
        except Exception as e:  # noqa: BLE001
            return f"API error {type(e).__name__}: {e}"
    window(c, "C19 on by the stale own record (the app's container under the name)", 25, on)
    i = system.docker_get(f"/containers/{c.NAME}/json") or {}
    res(f"C19 after on: policy {((i.get('HostConfig') or {}).get('RestartPolicy') or {}).get('Name')}; record "
        f"{recs()}; app-autostart {system.app_autostart_load() if hasattr(system, 'app_autostart_load') else '?'}")
    run_input(app=True)
    end = time.time() + 90
    while time.time() < end and not c.visit(c.CLI_NS, c.SITE_IP).startswith("SITE"):
        c.reconnect(c.CLI_NS)
        time.sleep(1)
    got = c.visit(c.CLI_NS, S2)
    res(f"C19 app input: AmneziaWG client to SITE2 {kind_of(got)} ({got}); target {type(eng.target).__name__}")
    eng.srv.update_server({"awg_on": False})
    time.sleep(3)
    rec = system.awg_off_load()
    res(f"C19 off: record own={rec.get('own')} policy={rec.get('policy')} running={pid_of(c.NAME) is not None} gates "
        f"{gate_elems()}")
    import re
    m = re.search(r"^PrivateKey\s*=\s*(\S+)", open(os.path.join(data, "awg0.conf")).read(), re.M)
    spub = c.sh("awg", "pubkey", input=m.group(1) + "\n").stdout.strip()
    for label, newport in (("same port", None), ("new port", c.R_PORT + 7)):
        d = data
        port = c.R_PORT
        if newport:
            d = tempfile.mkdtemp(prefix="ch2-app-")
            shutil.copytree(data, d, dirs_exist_ok=True)
            txt = open(os.path.join(d, "awg0.conf")).read()
            txt = re.sub(r"^ListenPort\s*=.*$", f"ListenPort = {newport}", txt, flags=re.M)
            open(os.path.join(d, "awg0.conf"), "w").write(txt)
            port = newport
            c.sh(*ns_cmd(c.CLI_NS, "awg", "set", "awgc", "peer", spub, "endpoint", f"{c.CLI_HOST}:{port}"), check=False)
            rf = c.RECONNECT[c.CLI_NS][-1]             # переподключение — тоже на новый порт (иначе setconf вернёт прежний)
            _txt = open(rf).read()        # часть 2а4: прочитать до записи (open "w" обнуляет раньше)
            open(rf, "w").write(re.sub(r"^Endpoint\s*=.*$", f"Endpoint = {c.CLI_HOST}:{port}", _txt, flags=re.M))
        s0, n0 = site_counts(), c._counts()
        st = stream(c.CLI_NS, 20)
        va = Visits(lambda: c.visit(c.CLI_NS, S2), 0.25)
        t0 = time.time()
        pw_ = PidWatch(c.NAME, t0)
        c.sh("docker", "rm", "-f", c.NAME)
        c.sh("docker", "run", "-d", "--name", c.NAME, "--privileged", "--network", c.IN_NET, "--ip", c.IN_IP,
             "--sysctl", "net.ipv4.conf.all.rp_filter=2", "--restart", "always", "-p", f"{port}:{port}/udp",
             "-v", f"{d}:/opt/amnezia/awg", "-v", f"{app_start}:/opt/amnezia/start.sh:ro", *c.SRV_ENTRY, c.IMAGE,
             *c.SRV_CMD)
        ends = time.time() + 18
        while time.time() < ends:
            c.reconnect(c.CLI_NS)
            time.sleep(0.5)
        spans = pw_.done()
        ta, fa = va.done(t0)
        out = st.communicate(timeout=60)[0].strip()
        n1 = c._counts()
        i = system.docker_get(f"/containers/{c.NAME}/json") or {}
        res(f"C19 {label}: «app» made the container again with always — running spans {spans[:5]}; policy now "
            f"{((i.get('HostConfig') or {}).get('RestartPolicy') or {}).get('Name')}; client visits {ta} first {fa}; UDP "
            f"{out}; site {cdiff(s0, site_counts())}; host counters to SITE (input net, router, client addr) "
            f"{[b - a for a, b in zip(n0, n1)]}; gates {gate_elems()}")
    rec = system.awg_off_load()
    res(f"C19 record before on: name={rec.get('name')} own={rec.get('own')} policy={rec.get('policy')}")
    s0, n0 = site_counts(), c._counts()
    va = Visits(lambda: c.visit(c.CLI_NS, S2), 0.25)
    t0 = time.time()
    try:
        r = eng.srv.update_server({"awg_on": True})
        ron = r.get("awg_on")
    except Exception as e:  # noqa: BLE001
        ron = f"error {type(e).__name__}: {e}"
    end = time.time() + 30
    while time.time() < end:
        c.reconnect(c.CLI_NS)
        time.sleep(0.5)
    ta, fa = va.done(t0)
    n1 = c._counts()
    res(f"C19 on after the app made it again: API {ron}; client visits {ta} first {fa}; site {cdiff(s0, site_counts())}; "
        f"host counters {[b - a for a, b in zip(n0, n1)]}; gates now {gate_elems()} (the app container's port "
        f"{c.R_PORT + 7}, the old one {c.R_PORT})")


def main(c, results, eng, passes, pid_of, in_ns, kind, wg, run_input, data) -> None:
    global C
    C = c
    if not wg.get("on"):
        res("container: WireGuard input is not on — scenarios not run")
        return
    procs = []
    try:
        procs, wpk, apk, port, login, pw = setup(eng, passes, wg)
        res(f"C setup: link {kind}")
        if want("C15"):
            try:
                c15(eng, passes, pid_of, run_input, port, login, pw, wg)
            except Exception as e:  # noqa: BLE001
                import traceback
                traceback.print_exc()
                res(f"C15 crashed: {type(e).__name__}: {e}")
        ths = loop_start(eng)
        try:
            for name, fn in (("C17", lambda: c17(eng, pid_of, port, login, pw)),
                             ("C16", lambda: c16(eng, pid_of, port, login, pw)),
                             ("C19", lambda: c19(eng, pid_of, run_input, data))):
                if want(name):
                    try:
                        fn()
                    except Exception as e:  # noqa: BLE001
                        import traceback
                        traceback.print_exc()
                        res(f"{name} crashed: {type(e).__name__}: {e}")
        finally:
            loop_stop(eng, ths)
        res("C events: " + " | ".join(str(x)[:160] for x in list(getattr(eng, "events", []))[-25:]))
    finally:
        for p in procs:
            p.kill()
