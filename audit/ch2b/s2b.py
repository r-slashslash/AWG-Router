"""Проверка Ч, часть 2б — сценарии режима контейнера на обвязке container_e2e.py router (ce.py зовёт main после входа
WireGuard и его клиента). Помощники — стендов частей 2а2 (s2c: выход SOCKS5 стенда, SITE2, пользователь SOCKS5) и 2а3/2а4
(s3c: SITE3 за мёртвым выходом и прибор «мимо» Bypass; s4c.fix_site3 — список SITE3 собран и прибор ловит заведомое «Напрямую»).

Группы (слово «<группа>:» в сообщении коммита):
  spd  — 2б.03 и 2б.11: скорость по протоколам живой панелью (дерево связи маршрутизатора, ветка на протокол), SOCKS5 в
         дереве, один последний байт адреса, 1000 клиентов в ветках; миг пересборки раз в 50 мс;
  adr  — 2б.08: основной исходящий адрес у каждого протокола — что пишет «Сервер» и что видит сайт;
  dock — 2б.13 и 2б.14: «видят контейнеры Docker» у пользователя SOCKS5; между протоколами — никогда.
Итог — строки «RESULT …».
"""
import json
import os
import subprocess
import sys
import time

import s2c
import s3c
from s2c import res

C = None
ONLY = [x for x in os.environ.get("CH2B_ONLY", "").split(",") if x]
THS: list = []                # потоки цикла панели (s2c.loop_start)
TPUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tput.py")
TPORT = 5201
S4 = "198.51.100.81"          # сайт для «Напрямую»: не в частной сети (к частным сетям основной адрес не относится)


def sh(*cmd, **kw):
    kw.setdefault("check", False)
    return C.sh(*cmd, **kw)


def ns_py(ns, *args):
    return ["nsenter", f"--net=/var/run/netns/{ns}", "--", sys.executable, *args]


def tget(ns, mode, secs, socks=None, dst=None):
    args = [TPUT, "get", mode, str(secs), dst or C.SITE_IP, str(TPORT)] + [str(x) for x in (socks or [])]
    return subprocess.Popen(ns_py(ns, *args), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def collect(p):
    try:
        out, err = p.communicate(timeout=90)
        return json.loads(out.strip().splitlines()[-1])
    except Exception as e:  # noqa: BLE001
        return {"mbit": 0.0, "series": [], "err": f"{e} {(err if 'err' in dir() else '')}"[:200]}


def mbit_win(series, a, b):
    """Мбит/с в окне [a, b) секунд ряда по 50 мс."""
    i, j = int(a / 0.05), int(b / 0.05)
    part = series[i:j]
    return round(sum(part) * 8 / max(0.05, (j - i) * 0.05) / 1e6, 2) if part else 0.0


def measure(specs, secs=4.0):
    """specs: {имя: (сеть, D|U, socks|None)} — все сразу, каждый свой поток к SITE_IP. → {имя: Мбит/с} и ряды."""
    ps = {k: tget(ns, mode, secs, socks) for k, (ns, mode, socks) in specs.items()}
    got = {k: collect(p) for k, p in ps.items()}
    # среднее без первой и последней секунды: разгон TCP и хвост не мерим
    mid = {k: (mbit_win(v["series"], 1.0, secs - 0.5) if v["series"] else 0.0) for k, v in got.items()}
    errs = {k: v["err"] for k, v in got.items() if v.get("err")}
    return mid, got, errs


def near(v, want, lo=0.6, hi=1.2):
    return want * lo <= v <= want * hi


def tc_view(in_ns) -> str:
    from app import config
    out = []
    for dev in links_of(in_ns):
        p = in_ns(config.ROUTER_NAME, "tc", "class", "show", "dev", dev)
        out.append(f"{dev}: {len((p.stdout or '').splitlines()) if p else '?'} classes")
    return "; ".join(out)


def links_of(in_ns):
    from app import config
    p = in_ns(config.ROUTER_NAME, "tc", "qdisc", "show")
    devs = []
    for ln in (p.stdout or "").splitlines() if p else []:
        if " htb " in f" {ln} " or ln.startswith("qdisc htb"):
            parts = ln.split()
            if "dev" in parts:
                devs.append(parts[parts.index("dev") + 1])
    return sorted(set(devs))


def htb_handles(in_ns) -> str:
    from app import config
    p = in_ns(config.ROUTER_NAME, "tc", "-j", "qdisc", "show")
    try:
        return ",".join(f"{q.get('dev')}:{q.get('handle')}" for q in json.loads(p.stdout or "[]") if q.get("kind") == "htb")
    except ValueError:
        return "?"


def ips(eng, spk):
    from app import config, socksbox
    a = next((x.get("ip") for x in eng.clients if x.get("proto") == "awg"), None)
    w = next((x.get("ip") for x in eng.clients if x.get("proto") == "wg"), None)
    sc = socksbox.read_conf(config.SOCKS_HOST_DIR)
    s = sc.peer(spk).ip if sc and sc.peer(spk) else None
    return {"awg": a, "wg": w, "socks": str(s) if s else None}


def set_limits(eng, awg=None, wg=None, socks=None, per=None):
    """Общие лимиты протоколов — тем же путём, что «Сервер» (ServerManager), личные — запись limits (как окно клиента)."""
    eng.srv.update_server({"shaping": awg or {}})
    eng.srv.update_wg({"shaping": wg or {}})
    eng.srv.update_socks({"shaping": socks or {}})

    def f(s):
        for pk in list(s["limits"]):
            for k in ("rate_down", "rate_up"):
                s["limits"][pk].pop(k, None)
        for pk, v in (per or {}).items():
            s["limits"].setdefault(pk, {}).update(v)
    eng.store.mutate(f)
    eng.trigger()
    time.sleep(6)                                   # проход цикла панели (_sync_shaping)


# ------------------------------------------------------------------- spd: 2б.03 и 2б.11
def spd(eng, in_ns, socks, spk, wpk, apk):
    port, login, pw = socks
    sx = (C.CLI_HOST, port, login, pw)
    ip = ips(eng, spk)
    res(f"SPD ips {ip}; same last byte: "
        f"{[(a, b) for a in ip for b in ip if a < b and ip[a] and ip[b] and ip[a].rsplit('.', 1)[1] == ip[b].rsplit('.', 1)[1]]}")
    three = {"awg": (C.CLI_NS, "D", None), "wg": (C.WCLI_NS, "D", None), "socks": (C.CLI_NS, "D", sx)}
    rounds = [
        ("R0 no limits", {}, three, {}),
        ("R1 AmneziaWG shared down 8", {"awg": {"down": 8}}, three, {"awg": 8}),
        ("R2 SOCKS5 shared down 8", {"socks": {"down": 8}}, three, {"socks": 8}),
        ("R3 SOCKS5 user's own down 5", {"per": {spk: {"rate_down": 5}}}, three, {"socks": 5}),
        ("R4 WireGuard shared down 6 + SOCKS5 shared down 9", {"wg": {"down": 6}, "socks": {"down": 9}}, three,
         {"wg": 6, "socks": 9}),
        ("R5 upload: SOCKS5 shared up 6, WireGuard client's own up 4",
         {"socks": {"up": 6}, "per": {wpk: {"rate_up": 4}}},
         {"awg": (C.CLI_NS, "U", None), "wg": (C.WCLI_NS, "U", None), "socks": (C.CLI_NS, "U", sx)},
         {"socks": 6, "wg": 4}),
        ("R6 AmneziaWG client's own down 3 (others same last byte?)", {"per": {apk: {"rate_down": 3}}}, three,
         {"awg": 3}),
    ]
    base = {}
    for label, lim, specs, want in rounds:
        set_limits(eng, **lim)
        bp = s3c.Bypass(8)
        mid, got, errs = measure(specs, 4.0)
        by = bp.done()
        if label.startswith("R0"):
            base = mid
        verdict = []
        for k, v in mid.items():
            if k in want:
                verdict.append(f"{k} {v} (want ~{want[k]}: {'ok' if near(v, want[k]) else 'FAIL SPD-LIMIT'})")
            else:
                floor = max(15.0, max(want.values() or [0]) * 2)
                verdict.append(f"{k} {v} ({'free' if v >= floor else 'FAIL SPD-HELD'} — base {base.get(k)})")
        res(f"SPD {label}: {'; '.join(verdict)}; errors {errs or '-'}; tc {htb_handles(in_ns)}; {by}")
    set_limits(eng)
    # 2б.11: миг пересборки — клиент AmneziaWG качает 14 с под общим лимитом 8, пользователь SOCKS5 — под своим 5; в это
    # время меняются лимит WireGuard (3 с), WireGuard выключают (6,5 с) и включают (10 с)
    set_limits(eng, awg={"down": 8}, per={spk: {"rate_down": 5}})
    bp = s3c.Bypass(18)
    pa = tget(C.CLI_NS, "D", 14)
    ps = tget(C.CLI_NS, "D", 14, sx)
    t0 = time.monotonic()
    marks = []

    def at(sec, label, fn):
        time.sleep(max(0.0, sec - (time.monotonic() - t0)))
        marks.append((round(time.monotonic() - t0, 2), label, htb_handles(in_ns)))
        fn()
        marks.append((round(time.monotonic() - t0, 2), label + " done", htb_handles(in_ns)))
    at(3.0, "wg limit 30", lambda: (eng.srv.update_wg({"shaping": {"down": 30}}), eng.trigger()))
    at(6.5, "wg off", lambda: (eng.srv.update_wg({"on": False}), eng.trigger()))
    at(10.0, "wg on", lambda: (eng.srv.update_wg({"on": True}), eng.trigger()))
    ga, gs = collect(pa), collect(ps)
    by = bp.done()
    for name, g, lim in (("awg", ga, 8), ("socks", gs, 5)):
        ser = g.get("series") or []
        # окна по 250 мс: выше лимита в 1,5 раза — «без лимита»; ноль — стоял
        wins = [(round(i * 0.25, 2), mbit_win(ser, i * 0.25, i * 0.25 + 0.25)) for i in range(int(len(ser) * 0.05 / 0.25))]
        over = [w for w in wins if w[1] > lim * 1.5 and w[0] >= 1.0]
        zero = [w for w in wins if w[1] == 0 and 1.0 <= w[0] <= 13.0]
        res(f"SPD R7 rebuild window, {name} under {lim}: mean {g.get('mbit')} err {g.get('err')}; over 1.5x (250 ms): "
            f"{over[:12]} n={len(over)}; zero (250 ms): {zero[:12]} n={len(zero)} — "
            f"{'FAIL SPD-WINDOW' if len(over) > 4 or len(zero) > 4 else 'a moment'}")
    res(f"SPD R7 marks {marks}; {by}")
    passes_until_wg(eng)
    # 2б.03, 1000 клиентов в ветках на настоящем tc: подделка списка клиентов (600 AmneziaWG, 400 WireGuard) с лимитами,
    # настоящий _sync_shaping; живой клиент AmneziaWG под своим лимитом 3, клиент WireGuard свободен
    set_limits(eng, per={apk: {"rate_down": 3}})
    orig = type(eng).clients if isinstance(getattr(type(eng), "clients", None), property) else None
    real = list(eng.clients)
    fake, live_ips = [], {x.get("ip") for x in real}
    for i in range(600):
        fake.append({"public_key": f"fa{i:04d}", "ip": f"10.8.2.{2 + i % 250}" if i < 250 else f"10.8.3.{i % 250}",
                     "proto": "awg"})
    for i in range(400):
        fake.append({"public_key": f"fw{i:04d}", "ip": f"10.9.{i // 250}.{2 + i % 250}", "proto": "wg"})
    fake = [x for x in fake if x["ip"] not in live_ips]          # у живых клиентов — только их лимиты

    def lim_fake(s):
        for x in fake:
            s["limits"][x["public_key"]] = {"rate_down": 2, "rate_up": 2}
    eng.store.mutate(lim_fake)
    t = time.time()
    try:
        eng.clients = real + fake
    except AttributeError:
        res("SPD R8 1000 clients: clients is read-only here — skipped")
        return
    s2c.loop_stop(eng, THS)            # цикл панели вернул бы настоящий список клиентов
    eng._sync_shaping(eng.target, eng.store.snapshot())
    took = round(time.time() - t, 2)
    mid, got, errs = measure({"awg": three["awg"], "wg": three["wg"]}, 4.0)
    res(f"SPD R8 1000 clients in branches: _sync_shaping {took} s; {tc_view(in_ns)}; awg {mid.get('awg')} (want ~3: "
        f"{'ok' if near(mid.get('awg', 0), 3) else 'FAIL SPD-1000'}), wg {mid.get('wg')} "
        f"({'free' if mid.get('wg', 0) >= 15 else 'FAIL SPD-1000-HELD'}); errors {errs or '-'}; "
        f"state {getattr(eng, 'shape_state', None)}")
    eng.clients = real
    THS[:] = s2c.loop_start(eng)
    eng.store.mutate(lambda s: [s["limits"].pop(x["public_key"], None) for x in fake])
    _ = orig
    set_limits(eng)


def passes_until_wg(eng, secs=60):
    end = time.time() + secs
    got = ""
    while time.time() < end:
        got = C.visit(C.WCLI_NS)
        if got.startswith("SITE"):
            break
        C.reconnect(C.WCLI_NS)
        time.sleep(1)
    res(f"SPD WireGuard back after the window: {got[:40]}")


# ------------------------------------------------------------------- adr: 2б.08
def adr(eng, in_ns, socks, spk, wpk, apk):
    from app import nftgen  # noqa: F401
    port, login, pw = socks
    second = C.SECOND
    sh("ip", "netns", "exec", C.SITE_NS, "ip", "addr", "add", f"{S4}/32", "dev", "lo")
    sh("ip", "route", "replace", f"{S4}/32", "via", C.SITE_IP)
    for ns, dev in ((C.WCLI_NS, "wgc"), (C.CLI_NS, "awgc")):
        sh(*s2c.ns_cmd(ns, "ip", "route", "replace", f"{S4}/32", "dev", dev))
    p = subprocess.Popen(["ip", "netns", "exec", C.SITE_NS, sys.executable,
                          os.path.join(C.ROOT, "tests", "e2e_servers.py"), "http", "SITE4", S4])
    # второй адрес — на интерфейсе хоста к сайту, с меткой панели (как addr_net); проверку адреса (probe.py в интернет)
    # машине GitHub не пройти — её ответ подменён «работает, сайты видят этот же адрес»
    sh("ip", "addr", "add", f"{second}/32", "dev", "awgrsite0", "label", "awgrsite0:aw")
    eng._addr_probe = lambda ip, k=None: {"ok": True, "ip": ip, "cc": "ZZ", "latency_ms": 1}
    for x in (second,):
        eng.addr_rt()[x] = {"state": "ok", "seen": x, "cc": "ZZ", "at": time.time()}

    def direct(s):
        for pk in (apk, wpk, spk):
            if pk in s["clients"]:
                s["clients"][pk]["outbound"] = "direct"          # SITE3 — по-прежнему своим правилом к мёртвому выходу
    eng.store.mutate(direct)

    def view():
        v = eng.srv.server_view()
        a = eng.addrs_view(eng.store.snapshot())
        outs = {x["ip"]: (x.get("state"), x.get("seen")) for x in a.get("out") or []}
        sysv = (a.get("system") or {})
        line = {}
        for proto, sub in (("awg", v), ("wg", v.get("wg") or {}), ("socks", v.get("socks") or {})):
            m = sub.get("out_main") or ""
            # то, что пишет вкладка под полем: «Сайты видят …» — seen выбранного адреса или адреса системы (outMainSees)
            line[proto] = {"out_main": m or "system", "tab_sees": (outs.get(m) or ("?", "?"))[1] if m else sysv.get("seen"),
                           "out_hosts": sub.get("out_hosts")}
        return line

    def sees():
        a = C.visit(C.CLI_NS, S4)
        w = C.visit(C.WCLI_NS, S4)
        s = C.socks_get(port, login, pw, S4)
        return {"awg": a.split()[-1] if a.startswith("SITE4") else a[:40],
                "wg": w.split()[-1] if w.startswith("SITE4") else w[:40],
                "socks": s.split()[-1] if s.startswith("SITE4") else s[:40]}

    def case(label, awg, wg, sx):
        eng.srv.update_server({**awg, "confirm": True})
        eng.srv.update_wg({**wg, "confirm": True})
        eng.srv.update_socks({**sx, "confirm": True})
        eng.addr_rt()[second] = {"state": "ok", "seen": second, "cc": "ZZ", "at": time.time()}
        eng.applied_hash = None
        eng.trigger()
        time.sleep(10)
        bp = s3c.Bypass(6)
        got = {}
        for _ in range(3):
            got = sees()
            if all(x in (second, C.HOST_IP) for x in got.values()):
                break
            time.sleep(3)
        by = bp.done()
        v = view()
        bad = [p for p in ("awg", "wg", "socks") if got.get(p) != v[p]["out_main"].replace("system", C.HOST_IP)]
        res(f"ADR {label}: tab {v}; site sees {got} (system = {C.HOST_IP}) — "
            f"{'same' if not bad else 'FAIL ADR-TAB-LIES ' + ','.join(bad)}; {by}")
    try:
        case("A0 no extra addresses", {"out_hosts": [], "out_main": ""}, {"out_hosts": [], "out_main": ""},
             {"out_hosts": [], "out_main": ""})
        case("A1 WireGuard's main = second, AmneziaWG's = system", {"out_hosts": [second], "out_main": ""},
             {"out_hosts": [second], "out_main": second}, {"out_hosts": [], "out_main": ""})
        case("A2 AmneziaWG's main = second, WireGuard and SOCKS5 — system", {"out_hosts": [second], "out_main": second},
             {"out_hosts": [], "out_main": ""}, {"out_hosts": [], "out_main": ""})
        case("A3 SOCKS5's main = second, others system", {"out_hosts": [], "out_main": ""},
             {"out_hosts": [], "out_main": ""}, {"out_hosts": [second], "out_main": second})
        case("A4 back: no extra addresses", {"out_hosts": [], "out_main": ""}, {"out_hosts": [], "out_main": ""},
             {"out_hosts": [], "out_main": ""})
    finally:
        p.kill()


# ------------------------------------------------------------------- dock: 2б.13 и 2б.14
WEB = r"""
import http.server, socketserver, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = (sys.argv[2] + " from " + self.client_address[0]).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a):
        pass
socketserver.TCPServer.allow_reuse_address = True
socketserver.TCPServer((sys.argv[1], int(sys.argv[3])), H).serve_forever()
"""
SOCKS_ANY = r"""
import socket, struct, sys
host, port, login, pw, dst, dport = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5], int(sys.argv[6])
try:
    s = socket.create_connection((host, port), timeout=8)
    s.sendall(b"\x05\x01\x02"); assert s.recv(2) == b"\x05\x02"
    s.sendall(bytes([1, len(login)]) + login.encode() + bytes([len(pw)]) + pw.encode()); assert s.recv(2) == b"\x01\x00"
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(dst) + struct.pack(">H", dport))
    r = s.recv(10)
    if len(r) < 2 or r[1] != 0:
        print("REFUSED", r[1:2].hex()); sys.exit()
    s.sendall(b"GET / HTTP/1.0\r\n\r\n")
    s.settimeout(6)
    d = b""
    while True:
        x = s.recv(4096)
        if not x:
            break
        d += x
    print(d.split(b"\r\n\r\n", 1)[-1].decode()[:80] or "EMPTY")
except Exception as e:
    print("FAIL", type(e).__name__, e)
"""
TCPGET = r"""
import socket, sys
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=4)
    s.sendall(b"GET / HTTP/1.0\r\n\r\n"); d = b""
    while True:
        x = s.recv(4096)
        if not x:
            break
        d += x
    print(d.split(b"\r\n\r\n", 1)[-1].decode()[:80] or "EMPTY")
except Exception as e:
    print("FAIL", type(e).__name__, e)
"""


def dock(eng, in_ns, socks, spk, wpk, apk):
    port, login, pw = socks
    from app import config
    name = "ch2b-web"
    sh("docker", "rm", "-f", name)
    r = sh("docker", "run", "-d", "--name", name, "-p", "18088:8088", "--entrypoint", "python3", config.ROUTER_IMAGE, "-c",
           WEB, "0.0.0.0", "DOCKERWEB", "8088")
    time.sleep(2)
    cip = sh("docker", "inspect", "-f", "{{.NetworkSettings.IPAddress}}", name).stdout.strip()
    res(f"DOCK container {name}: {r.returncode} ip {cip}")
    ip = ips(eng, spk)
    # дорога в сетях клиентов: адреса Docker и подсеть клиентов другого протокола — в туннель (первый круг: без неё
    # «Network is unreachable» в самой сети клиента — проверка не доходила до сервера)
    import ipaddress
    anet = str(ipaddress.ip_interface(ip["awg"] + "/24").network)
    wnet = str(ipaddress.ip_interface(ip["wg"] + "/24").network)
    for ns, dev, other in ((C.CLI_NS, "awgc", wnet), (C.WCLI_NS, "wgc", anet)):
        for dst in ("172.17.0.0/16", other):
            sh(*s2c.ns_cmd(ns, "ip", "route", "replace", dst, "dev", dev))
    res(f"DOCK routes: awg net {anet} wg net {wnet}; CLI routes {sh(*s2c.ns_cmd(C.CLI_NS, 'ip', 'route')).stdout.split(chr(10))[:8]}")
    # слушатели на адресах клиентов в VPN: «видят друг друга» между протоколами — никогда
    lis = [subprocess.Popen(ns_py(C.CLI_NS, "-c", WEB, ip["awg"], "AWGCLI", "8099")),
           subprocess.Popen(ns_py(C.WCLI_NS, "-c", WEB, ip["wg"], "WGCLI", "8099"))]
    time.sleep(1)

    def tget_(ns, dst, dport):
        return sh(*ns_py(ns, "-c", TCPGET, dst, str(dport)), timeout=20).stdout.strip()

    def sget(dst, dport):
        return sh(*ns_py(C.CLI_NS, "-c", SOCKS_ANY, C.CLI_HOST, str(port), login, pw, dst, str(dport)),
                  timeout=30).stdout.strip()

    def look(label, awg, wg, sx):
        eng.srv.update_server({"docker_visible": awg})
        eng.srv.update_wg({"docker_visible": wg})
        eng.srv.update_socks({"docker_visible": sx})
        eng._dock = None
        eng.applied_hash = None
        eng.trigger()
        time.sleep(8)
        bp = s3c.Bypass(6)
        got = {"awg": tget_(C.CLI_NS, cip, 8088), "wg": tget_(C.WCLI_NS, cip, 8088), "socks": sget(cip, 8088),
               "awg_pub": tget_(C.CLI_NS, C.CLI_HOST, 18088), "socks_pub": sget(C.CLI_HOST, 18088)}
        by = bp.done()
        want = {"awg": awg, "wg": wg, "socks": sx}
        bad = [k for k, v in want.items() if got[k].startswith("DOCKERWEB") != v]
        res(f"DOCK {label}: ticks awg={awg} wg={wg} socks={sx}; got {got} — "
            f"{'as ticked' if not bad else 'FAIL DOCK-' + ','.join(bad)}; {by}")
    try:
        look("D0 none", False, False, False)
        look("D1 AmneziaWG only", True, False, False)
        look("D2 SOCKS5 only", False, False, True)
        look("D3 WireGuard and SOCKS5", False, True, True)
        look("D4 all", True, True, True)
        look("D5 none again", False, False, False)
        # 2б.14: «видят друг друга» у обоих — между протоколами никогда
        eng.srv.update_server({"client_to_client": True})
        eng.srv.update_wg({"client_to_client": True})
        eng.applied_hash = None
        eng.trigger()
        time.sleep(8)
        bp = s3c.Bypass(6)
        got = {"wg->awg": tget_(C.WCLI_NS, ip["awg"], 8099), "awg->wg": tget_(C.CLI_NS, ip["wg"], 8099),
               "socks->awg": sget(ip["awg"], 8099), "socks->wg": sget(ip["wg"], 8099),
               "awg->self": tget_(C.CLI_NS, ip["awg"], 8099)}
        by = bp.done()
        bad = [k for k in ("wg->awg", "awg->wg", "socks->awg", "socks->wg") if "CLI from" in got[k]]
        res(f"DOCK C1 clients see each other on both: {got} — "
            f"{'never across protocols' if not bad else 'FAIL C2C-ACROSS ' + ','.join(bad)}; {by}")
        eng.srv.update_server({"client_to_client": False})
        eng.srv.update_wg({"client_to_client": False})
    finally:
        for x in lis:
            x.kill()
        sh("docker", "rm", "-f", name)


# ------------------------------------------------------------------- up: отдача с ifb на связи (круг 2: на veth в круге 1
# всё встало при лимите отдачи) — что именно стоит и от чего
def router_sh(in_ns, *cmd):
    from app import config
    p = in_ns(config.ROUTER_NAME, *cmd)
    return ((p.stdout or "") + (p.stderr or "")).strip() if p else "no pid"


def quick(eng, socks):
    """Коротко: загрузка и отдача по 2 с каждому протоколу и проба сайта — работает ли связь вообще."""
    port, login, pw = socks
    sx = (C.CLI_HOST, port, login, pw)
    specs = {"awg_d": (C.CLI_NS, "D", None), "wg_d": (C.WCLI_NS, "D", None), "socks_d": (C.CLI_NS, "D", sx),
             "awg_u": (C.CLI_NS, "U", None), "wg_u": (C.WCLI_NS, "U", None), "socks_u": (C.CLI_NS, "U", sx)}
    out = {}
    for k, spec in specs.items():
        mid, got, errs = measure({k: spec}, 3.0)
        out[k] = mid[k] if not errs else "ERR " + str(errs[k])[:30]
    out["visit_awg"] = C.visit(C.CLI_NS)[:30]
    out["visit_wg"] = C.visit(C.WCLI_NS)[:30]
    return out


def up(eng, in_ns, socks, spk, wpk, apk):
    from app import config
    link = eng.target.iface
    res(f"UP link {link}; br-nf {router_sh(in_ns, 'sysctl', '-n', 'net.bridge.bridge-nf-call-iptables')}; "
        f"host br_netfilter {os.path.exists('/sys/module/br_netfilter')}")
    set_limits(eng)
    res(f"UP U0 no limits: {quick(eng, socks)}")
    set_limits(eng, awg={"up": 6})
    t0 = time.time()
    q = quick(eng, socks)
    res(f"UP U1 AmneziaWG shared up 6 (ifb awgq0 on {link}): {q}; {round(time.time() - t0, 1)} s")
    res(f"UP U1 tc ingress {link}: {router_sh(in_ns, 'tc', '-s', 'qdisc', 'show', 'dev', link)[-600:]}")
    res(f"UP U1 tc awgq0: {router_sh(in_ns, 'tc', '-s', 'qdisc', 'show', 'dev', 'awgq0')[-500:]}")
    res(f"UP U1 filters ingress: {router_sh(in_ns, 'tc', '-s', 'filter', 'show', 'dev', link, 'ingress')[-500:]}")
    res(f"UP U1 links: {router_sh(in_ns, 'ip', '-o', 'link', 'show')[-900:]}")
    res(f"UP U1 events {[str(e['msg']) for e in eng.events[-6:]]}; shape_state {getattr(eng, 'shape_state', None)}")
    # тот же лимит, но мост без br_netfilter в сети маршрутизатора (если sysctl есть)
    if link == "awlink0":
        r = router_sh(in_ns, "sysctl", "-w", "net.bridge.bridge-nf-call-iptables=0")
        q = quick(eng, socks)
        res(f"UP U2 same limit, bridge-nf-call-iptables=0 in the router ({r[-80:]}): {q}")
        router_sh(in_ns, "sysctl", "-w", "net.bridge.bridge-nf-call-iptables=1")
        # ingress руками прочь (ifb остаётся): связь вернулась — значит, дело в перенаправлении
        router_sh(in_ns, "tc", "qdisc", "del", "dev", link, "ingress")
        q = quick(eng, socks)
        res(f"UP U3 ingress on {link} removed by hand (until the next pass): {q}")
    set_limits(eng)
    res(f"UP U4 limits removed: {quick(eng, socks)}")
    set_limits(eng, socks={"up": 6})
    res(f"UP U5 SOCKS5 shared up 6: {quick(eng, socks)}")
    set_limits(eng, per={wpk: {"rate_up": 4}})
    res(f"UP U6 WireGuard client's own up 4: {quick(eng, socks)}")
    set_limits(eng)
    res(f"UP U7 limits removed: {quick(eng, socks)}")
    _ = config


# ------------------------------------------------------------------- tc1k: 1000 клиентов — сколько ставится дерево
def tc1k(eng, in_ns, socks, spk, wpk, apk):
    from app import shaping
    s2c.loop_stop(eng, THS)
    real = list(eng.clients)
    live_ips = {x.get("ip") for x in real}
    times = []
    orig = eng._tc_batch

    def timed(t, name, cmds):
        t0 = time.time()
        r = orig(t, name, cmds)
        times.append((name, len(cmds), round(time.time() - t0, 2), (r or "ok")[:80]))
        return r
    eng._tc_batch = timed

    def fake(n_awg, n_wg):
        out = []
        for i in range(n_awg):
            out.append({"public_key": f"fa{i:04d}", "ip": f"10.8.{2 + i // 250}.{2 + i % 250}", "proto": "awg"})
        for i in range(n_wg):
            out.append({"public_key": f"fw{i:04d}", "ip": f"10.9.{i // 250}.{2 + i % 250}", "proto": "wg"})
        return [x for x in out if x["ip"] not in live_ips]

    def run(label, clients, settings, per):
        times.clear()
        eng.clients = real + clients

        def f(s):
            s["limits"] = {k: v for k, v in s["limits"].items() if not k.startswith(("fa", "fw"))}
            for x in clients:
                if per:
                    s["limits"][x["public_key"]] = dict(per)
            s["settings"]["shaping"] = settings.get("awg") or {}
            s["settings"].setdefault("wg", {})["shaping"] = settings.get("wg") or {}
        eng.store.mutate(f)
        t0 = time.time()
        eng._sync_shaping(eng.target, eng.store.snapshot())
        took = round(time.time() - t0, 2)
        cls = router_sh(in_ns, "tc", "class", "show", "dev", eng.target.iface).count("\n") + 1
        res(f"TC1K {label}: {len(clients)} clients, _sync_shaping {took} s, batches {times}, classes on link {cls}, "
            f"state {getattr(eng, 'shape_state', None)}; {'FAIL TC-SLOW' if took > 20 else 'ok'}")
    try:
        run("K1 1000 AmneziaWG clients, shared down 100 (class each)", fake(1000, 0), {"awg": {"down": 100}}, None)
        run("K2 same again (nothing changed)", fake(1000, 0), {"awg": {"down": 100}}, None)
        run("K3 600+400, both shared down", fake(600, 400), {"awg": {"down": 100}, "wg": {"down": 50}}, None)
        run("K4 600+400, personal down only", fake(600, 400), {}, {"rate_down": 2})
        run("K5 300+200, shared down", fake(300, 200), {"awg": {"down": 100}, "wg": {"down": 50}}, None)
        run("K6 1000, shared down and up (ifb)", fake(1000, 0), {"awg": {"down": 100, "up": 50}}, None)
        # то же дерево, как его строил 1.26.0 (client_tree) — на пустом dummy в сети маршрутизатора
        router_sh(in_ns, "ip", "link", "add", "ch2bd0", "type", "dummy")
        caps = {x["ip"]: None for x in fake(1000, 0)}
        cmds = shaping.client_tree("ch2bd0", 100, caps, "dst")
        t0 = time.time()
        r = orig(eng.target, "ch2bd0", cmds)
        res(f"TC1K K7 1.26.0-shaped tree (client_tree), 1000 clients, one batch of {len(cmds)} lines on a dummy: "
            f"{round(time.time() - t0, 2)} s, {r or 'ok'}")
        router_sh(in_ns, "ip", "link", "del", "ch2bd0")
        run("K8 back to real clients only", [], {}, None)
    finally:
        eng._tc_batch = orig
        eng.clients = real
        THS[:] = s2c.loop_start(eng)


def main(c, results, eng, passes, pid_of, in_ns, kind, wg, run_input, data) -> None:
    global C
    import s4c
    C = c
    s2c.C = c
    s3c.C = c
    s4c.C = c
    if not wg.get("on"):
        res("container: WireGuard input is not on — scenarios not run")
        return
    procs = []
    try:
        procs, wpk, apk, port, login, pw = s2c.setup(eng, passes, wg)
        s3c.setup3(eng)
        THS[:] = s2c.loop_start(eng)
        procs += s4c.fix_site3(eng)
        procs.append(subprocess.Popen(["ip", "netns", "exec", c.SITE_NS, sys.executable, TPUT, "serve", c.SITE_IP,
                                       str(TPORT)]))
        time.sleep(1)
        spk = next((x["public_key"] for x in eng.clients if x.get("proto") == "socks"), None)
        socks = (port, login, pw)
        g = ONLY[0] if ONLY else ""
        res(f"C setup: link {kind}, kernel {os.uname().release}, cpus {os.cpu_count()}, group {g}; socks user {spk}")
        {"spd": spd, "adr": adr, "dock": dock, "up": up, "upk": up, "tc1k": tc1k}[g](eng, in_ns, socks, spk, wpk, apk)
        n0 = s3c.cnts()
        a = s4c.s3_answers(c.CLI_NS, 6)
        n1 = s3c.cnts()
        d = {k: n1[k] - n0[k] for k in n0}
        res(f"G END SITE3 still quiet: AmneziaWG {a}; counters {d} — "
            f"{'quiet' if a['answers'] == 0 and sum(d[k] for k in s3c.CNT[:4]) == 0 else 'FAIL S3-END'}")
    except Exception as e:  # noqa: BLE001
        import traceback
        res(f"FAIL STAND {type(e).__name__}: {e} {traceback.format_exc()[-1500:]}")
    finally:
        s2c.loop_stop(eng, THS)
        for p in procs:
            p.kill()
