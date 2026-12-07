"""Обсуждение #70, часть 2: настоящий маршрутизатор 1.27.0 (стенд, не тест выпуска).

Режим контейнера как у людей: вход AmneziaWG — контейнер сервера из образа awg-server в своей сети Docker, маршрутизатор и
вход WireGuard панель создаёт сама, проход — настоящий Engine.reconcile от root (как container_e2e.router_mode). Клиенты —
настоящий amneziawg-go и WireGuard ядра в своих сетях на хосте. Выходной сервер — пространство dexit за двумя veth хоста:

  хост: int0 10.0.0.2/24 ═══ внутренняя сеть ═══ n0 10.0.0.3   dexit: AmneziaWG :51820 на всех адресах,
        pub0 198.51.100.1/24 и второй адрес 198.51.100.7 ═══ p0 198.51.100.3 (его «интернет»), сайт XSITE 1.0.0.1 на lo
        (не частная сеть: правила к нему — по политике), служба внутренней сети 10.0.0.3:80, маршрут по умолчанию — хост.
  На хосте маршрут к XSITE — через pub0: «Напрямую» доходит до сайта мимо выхода, и счётчик dexit это видит.

Выход панели (AWG): Endpoint = 10.0.0.3:51820, «По умолчанию» — этот выход, резерв «Блокировать».
П1: a — без дополнительных исходящих адресов; b — основной исходящий 198.51.100.7; c — свой «Подключаться с адреса»
198.51.100.7; cf — c, а внутренняя сеть не пускает чужие адреса отправителя. Что видит выходной сервер, какими дорогами
шли пакеты туннеля, клиенты AmneziaWG и WireGuard до сайта, мимо выхода — 0.
П2: что панель пишет у выхода (как /api/state: _upstream_view) в первые 30 с и после, «Проверить» (Engine.probe, как
/api/probe) с резервом «Блокировать» и «Напрямую»; Н3 — внутренний адрес хоста (10.0.0.2 на int0, стоял до панели) в
«Дополнительных исходящих адресах»: настоящая проверка адреса (_addr_tick), событие, адрес на месте, выбор.
П4: клиенты к внутренней сети провайдера (10.0.0.3:80) через маршрутизатор; служебный адрес облака — отказ.
Код: D70_CODE (корень кода: ветка с исправлением или v1.27.0). Ожидание П1 b, c, cf — по коду: с исправлением
(Engine.exit_direct) работает, без него — нет.
Запуск: sudo env PATH=<bin>:$PATH D70_CODE=<корень> python3 audit/d70/d70_router.py
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="awgr-d70r-"))
CODE = os.path.abspath(os.environ.get("D70_CODE") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
sys.path[:0] = [os.path.join(CODE, "tests"), CODE]
import container_e2e as ce  # noqa: E402
from app import awgserver, config  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.engine import common as ecommon  # noqa: E402

INT_HOST, INT_EXIT, PUB_HOST, PUB_EXIT, SECOND = "10.0.0.2", "10.0.0.3", "198.51.100.1", "198.51.100.3", "198.51.100.7"
XSITE, TUN, META, DEAD = "1.0.0.1", "10.99.0.2", "169.254.169.254", 51999
FIX = hasattr(Engine, "exit_direct")
results, procs, KEYS = [], [], {}
SRV = r"""
import socket,sys
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((sys.argv[1],80)); s.listen(32)
while True:
    c,a=s.accept(); c.sendall(f"{sys.argv[2]} from {a[0]}".encode()); c.close()
"""
GET = r"""
import socket,sys
s=socket.socket(); s.settimeout(3)
try:
    s.connect((sys.argv[1], 80)); print(s.recv(100).decode())
except OSError as e: print("FAIL", type(e).__name__, e.errno)
"""
RU = {}


def ru(m) -> str:
    """Msg → русский текст из app/static/i18n.js (первое вхождение ключа — русский), параметры подставлены."""
    if not RU:
        txt = open(os.path.join(CODE, "app", "static", "i18n.js"), encoding="utf-8").read()
        for k, v in re.findall(r'"([a-z0-9_.]+)":\s*"((?:[^"\\]|\\.)*)"', txt):
            RU.setdefault(k, v)
    key, p = getattr(m, "key", None), getattr(m, "p", None)
    if key is None:
        return str(m)
    s = RU.get(key, key)
    for k, v in (p or {}).items():
        s = s.replace("{" + k + "}", ru(v) if hasattr(v, "key") else str(v))
    return s


def sh(*cmd, check=False, **kw):
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {p.stderr or p.stdout}")
    return p


def ex(*cmd, **kw):
    return sh("ip", "netns", "exec", "dexit", *cmd, **kw)


def check(label, ok, got=""):
    print(f"{'OK ' if ok else 'BAD'} {label:96} {got}", flush=True)
    results.append((label, bool(ok)))


def result(name, value):
    print(f"RESULT {name}: {json.dumps(value, ensure_ascii=False, default=str)}", flush=True)


def awg(*args, inp=None):
    return subprocess.run(["awg", *args], input=inp, capture_output=True, text=True, check=True).stdout.strip()


def nft_counters(run, fam, table) -> dict:
    p = run("nft", "-j", "list", "counters", "table", fam, table)
    out = {}
    for x in json.loads(p.stdout or "{}").get("nftables", []):
        if x.get("counter"):
            out[x["counter"]["name"]] = x["counter"]["packets"]
    return out


def reset():
    ex("nft", "reset", "counters", "table", "ip", "d70")
    sh("nft", "reset", "counters", "table", "inet", "d70h")


def counters() -> dict:
    return {**nft_counters(ex, "ip", "d70"), **nft_counters(sh, "inet", "d70h")}


# ------------------------------------------------------------------------------------------ выходной сервер и сети
def dexit_up():
    sh("ip", "netns", "add", "dexit")
    for a, b in (("int0", "n0"), ("pub0", "p0")):
        sh("ip", "link", "add", a, "type", "veth", "peer", "name", b, check=True)
        sh("ip", "link", "set", b, "netns", "dexit", check=True)
    for c in (["ip", "addr", "add", f"{INT_HOST}/24", "dev", "int0"], ["ip", "link", "set", "int0", "up"],
              ["ip", "addr", "add", f"{PUB_HOST}/24", "dev", "pub0"], ["ip", "link", "set", "pub0", "up"],
              ["ip", "addr", "add", f"{SECOND}/32", "dev", "pub0", "label", "pub0:aw"],
              ["ip", "route", "add", f"{XSITE}/32", "via", PUB_EXIT, "dev", "pub0"]):
        sh(*c, check=True)
    for c in (["ip", "addr", "add", f"{INT_EXIT}/24", "dev", "n0"], ["ip", "link", "set", "n0", "up"],
              ["ip", "addr", "add", f"{PUB_EXIT}/24", "dev", "p0"], ["ip", "link", "set", "p0", "up"],
              ["ip", "link", "set", "lo", "up"], ["ip", "addr", "add", f"{XSITE}/32", "dev", "lo"],
              ["ip", "route", "add", "default", "via", PUB_HOST]):
        ex(*c, check=True)
    ex("nft", "-f", "-", input=(
        "table ip d70 {\n counter in_int {}\n counter in_pub {}\n counter out_int {}\n counter out_pub {}\n"
        " counter site_tun {}\n counter site_past {}\n counter int_svc {}\n"
        " chain pre {\n  type filter hook prerouting priority -300;\n"
        '  iifname "n0" udp dport 51820 counter name in_int\n'
        '  iifname "p0" udp dport 51820 counter name in_pub\n'
        f'  iifname "awgs" ip daddr {XSITE} tcp dport 80 tcp flags syn counter name site_tun\n'
        f'  iifname != "awgs" ip daddr {XSITE} tcp dport 80 counter name site_past\n'
        f'  iifname "n0" ip daddr {INT_EXIT} tcp dport 80 tcp flags syn counter name int_svc\n }}\n'
        " chain out {\n  type filter hook output priority -300;\n"
        '  oifname "n0" udp sport 51820 counter name out_int\n'
        '  oifname "p0" udp sport 51820 counter name out_pub\n }\n}\n'), check=True)
    sh("nft", "-f", "-", input=(
        "table inet d70h {\n counter rep_in_pub {}\n counter rep_fwd {}\n counter req_int {}\n counter req_int_second {}\n"
        " counter meta_fwd {}\n"
        " chain pre {\n  type filter hook prerouting priority -400;\n"
        '  iifname "pub0" udp sport 51820 counter name rep_in_pub\n }\n'
        " chain fw {\n  type filter hook forward priority -400;\n"
        "  udp sport 51820 counter name rep_fwd\n"
        f"  ip daddr {META} counter name meta_fwd\n }}\n"
        " chain post {\n  type filter hook postrouting priority 400;\n"
        '  oifname "int0" udp dport 51820 counter name req_int\n'
        f'  oifname "int0" udp dport 51820 ip saddr {SECOND} counter name req_int_second\n'
        " }\n}\n"), check=True)
    procs.append(subprocess.Popen(["ip", "netns", "exec", "dexit", sys.executable, "-c", SRV, XSITE, "XSITE"]))
    procs.append(subprocess.Popen(["ip", "netns", "exec", "dexit", sys.executable, "-c", SRV, INT_EXIT, "INT"]))
    spriv, cpriv = awg("genkey"), awg("genkey")
    KEYS.update(spub=awg("pubkey", inp=spriv + "\n"), cpriv=cpriv, cpub=awg("pubkey", inp=cpriv + "\n"))
    sock = "/var/run/amneziawg/awgs.sock"
    if os.path.exists(sock):
        os.unlink(sock)
    procs.append(subprocess.Popen(["ip", "netns", "exec", "dexit", "amneziawg-go", "-f", "awgs"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    for _ in range(50):
        if os.path.exists(sock):
            break
        time.sleep(0.1)
    with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
        f.write(f"[Interface]\nPrivateKey = {spriv}\nListenPort = 51820\n\n"
                f"[Peer]\nPublicKey = {KEYS['cpub']}\nAllowedIPs = {TUN}/32\n")
    ex("awg", "setconf", "awgs", f.name, check=True)
    ex("ip", "addr", "add", "10.99.0.1/24", "dev", "awgs", check=True)
    ex("ip", "link", "set", "awgs", "up", check=True)


def exit_conf(port=51820) -> str:
    return (f"[Interface]\nPrivateKey = {KEYS['cpriv']}\nAddress = {TUN}/32\n\n[Peer]\nPublicKey = {KEYS['spub']}\n"
            f"Endpoint = {INT_EXIT}:{port}\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 5\n")


def spoof(on: bool):
    """Внутренняя сеть провайдера не пускает чужие адреса отправителя (так у многих)."""
    ex("nft", "delete", "table", "ip", "d70spoof")
    if on:
        ex("nft", "-f", "-", input=("table ip d70spoof {\n chain pre {\n  type filter hook prerouting priority -400;\n"
                                    '  iifname "n0" ip saddr != 10.0.0.0/24 drop\n }\n}\n'), check=True)


def visit(ns, ip) -> str:
    return sh("nsenter", f"--net=/var/run/netns/{ns}", "--", sys.executable, "-c", GET, ip, timeout=20).stdout.strip()


def add_routes(ns, dev):
    for ip in (XSITE, INT_EXIT, META):
        sh("nsenter", f"--net=/var/run/netns/{ns}", "--", "ip", "route", "replace", f"{ip}/32", "dev", dev)


# ------------------------------------------------------------------------------------------ сценарий
def main():
    import logging
    logging.basicConfig(level=logging.WARNING, format="  log %(name)s: %(message)s")
    config.AWG_MODE, config.AWG_CONTAINER, config.ROUTER_IMAGE = "container", ce.NAME, ce.IMAGE
    config.WG_HOST_DIR = tempfile.mkdtemp(prefix="awgr-wg-")
    os.makedirs(ecommon.RUN_DIR, exist_ok=True)
    from app import panel                                   # store и engine панели — те, что у /api/state и /api/probe
    from app.api import state as api_state
    eng, st = panel.engine, panel.store
    v = json.loads(sh("docker", "version", "--format", "{{json .Server}}").stdout or "{}")
    print("код:", CODE, "исправление:", FIX, "Docker", v.get("Version"), flush=True)
    print(sh("docker", "build", "-q", "-t", ce.IMAGE, os.path.join(CODE, "awg-server")).stdout.strip(), flush=True)
    data = tempfile.mkdtemp()
    sc_priv = awg("genkey")
    sc = awgserver.new_server(sc_priv, ce.R_PORT, "10.8.2.0/24", awgserver.generate_params(True), amnezia_style=True)
    cpriv = awg("genkey")
    cpub = awg("pubkey", inp=cpriv + "\n")
    sc.peers.append(awgserver.Peer(cpub, awg("genpsk"), f"{sc.next_ip()}/32"))
    with open(os.path.join(data, "awg0.conf"), "w") as f:
        f.write(sc.render())
    with open(os.path.join(data, "clientsTable"), "w") as f:
        f.write(ce.ROWS)

    def passes(n=1, gap=1.0):
        for _ in range(n):
            eng.reconcile()
            time.sleep(gap)

    def uview(uid="x70"):
        s = st.snapshot()
        u = next(x for x in s["upstreams"] if x["id"] == uid)
        v = api_state._upstream_view(s, u)
        h = v.get("health") or {}
        return {"state": h.get("state"), "healthy": h.get("healthy"), "error": ru(h["error"]) if h.get("error") else None,
                "effective": str(v.get("effective")), "fallback": v.get("fallback"), "bind": v.get("bind")}

    def probe(out):
        try:
            r = eng.probe(out)
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": f"{type(e).__name__}: {e}"}
        r = dict(r)
        for k in ("error", "warn"):
            if r.get(k) is not None:
                r[k] = ru(r[k])
        return r

    def in_router(*cmd):
        pid = ((ce.system.docker_get(f"/containers/{config.ROUTER_NAME}/json") or {}).get("State") or {}).get("Pid")
        return sh("nsenter", "-t", str(pid), "-n", "--", *cmd) if pid else None

    def set_exit(**kw):
        st.mutate(lambda s: next(x for x in s["upstreams"] if x["id"] == "x70").update(kw))

    def settings(out_hosts, out_main, state="ok"):
        st.mutate(lambda s: s["settings"].update(out_hosts=list(out_hosts), out_main=out_main))
        rt = eng.addr_rt()
        rt.clear()
        for ip in out_hosts:     # проверка адреса — отдельно (Н3 ниже — настоящая); failed — работал и перестал
            rt[ip] = {"state": state, "seen": ip, "at": time.time(), **({"fails": 3} if state == "failed" else {})}

    def handshake() -> bool:
        p = in_router("awg", "show", "awgr1", "latest-handshakes")
        hs = p.stdout.split() if p else []
        return len(hs) == 2 and hs[1] != "0"

    clients = []

    def go_clients(tag, want):
        """Клиенты AmneziaWG и WireGuard до сайта за выходом: 4 раза каждый."""
        got = {}
        for ns in clients:
            got[ns] = [visit(ns, XSITE) for _ in range(4 if want else 2)]
        result(f"{tag}_clients", got)
        return all(all(x == want for x in g) for g in got.values()) if want else \
            all(all(not x.startswith("XSITE") for x in g) for g in got.values())

    try:
        dexit_up()
        sh("docker", "network", "rm", ce.IN_NET)
        sh("docker", "network", "create", "--subnet", ce.IN_SUB, ce.IN_NET, check=True)
        sh("docker", "rm", "-f", ce.NAME)
        sh("docker", "run", "-d", "--name", ce.NAME, "--privileged", "--network", ce.IN_NET, "--ip", ce.IN_IP,
           "--sysctl", "net.ipv4.conf.all.rp_filter=2", "--restart", "always",
           "-p", f"{ce.R_PORT}:{ce.R_PORT}/udp", "-v", f"{data}:/opt/amnezia/awg", ce.IMAGE, check=True)
        check("вход AmneziaWG поднялся", ce.wait_awg0(), "")

        def prep(s):
            s["settings"].update(client_host=ce.WCLI_HOST, out_hosts=[], out_main="")
            s["upstreams"].append({"id": "x70", "name": "Internal", "num": 1, "config": exit_conf(), "enabled": True,
                                   "fallback": "block", "created": time.time()})
            s["routing"]["default"] = "up:x70"
            s["routing"]["rules"] = []
        st.mutate(prep)
        passes(3)
        t = eng.target
        check("цель панели — маршрутизатор 1.27.0, сервер — вход", getattr(t, "kind", None) == "router",
              (getattr(t, "kind", None), eng.target_error))
        srv_pub = awg("pubkey", inp=sc_priv + "\n")
        ce.client_up(sc, cpriv, sc.peer(cpub), srv_pub)
        add_routes(ce.CLI_NS, "awgc")
        clients.append(ce.CLI_NS)
        if getattr(t, "wg", None) is not None:
            pk = eng.srv.add_client("wg-d70", "wg")
            passes(2)
            ce.wg_client_up(eng.srv.client_config(pk)["conf"])
            add_routes(ce.WCLI_NS, "wgc")
            clients.append(ce.WCLI_NS)
        check("клиенты: AmneziaWG и WireGuard", len(clients) == 2, clients)

        # ------------------------------------------------------------------ П1
        cases = [("a", [], "", "", False, "ok", "без дополнительных исходящих адресов"),
                 ("b", [SECOND], SECOND, "", False, "ok", "основной исходящий адрес — 198.51.100.7"),
                 ("c", [SECOND], "", SECOND, False, "ok", "у выхода «Подключаться с адреса» — 198.51.100.7"),
                 ("cf", [SECOND], "", SECOND, True, "ok", "то же, а внутренняя сеть не пускает чужие адреса отправителя"),
                 ("d", [SECOND], "", SECOND, False, "failed", "«Подключаться с адреса» 198.51.100.7, а он перестал работать")]
        for tag, hosts, main_, bind, filt, astate, what in cases:
            print(f"\n== П1 {tag}: {what}", flush=True)
            spoof(filt)
            settings(hosts, main_, astate)
            set_exit(bind=bind, fallback="block", enabled=False)       # выход заново: новое рукопожатие с чистыми счётчиками
            passes(1)
            reset()
            set_exit(enabled=True)
            t0, ok, tl = time.time(), False, []
            while time.time() - t0 < (40 if tag != "a" else 25):
                passes(1, gap=1.5)
                v = uview()
                ok = handshake() and v["effective"] == "1"          # рукопожатие есть, и клиенты идут в выход
                tl.append((round(time.time() - t0, 1), v["state"], v["effective"]))
                if ok:
                    break
            fw = in_router("awg", "show", "awgr1", "fwmark")
            ep = ex("awg", "show", "awgs", "endpoints").stdout.split()
            seen = ep[1] if len(ep) == 2 else "-"
            result(f"p1{tag}", {"handshake": ok, "fwmark": fw.stdout.strip() if fw else None, "exit_sees": seen,
                                "timeline": tl, "view": uview(), **counters()})
            want_ok = tag == "a" or FIX
            check(f"П1 {tag}: выход подключается — {'да' if want_ok else 'нет'} ({what})", ok == want_ok, tl[-3:])
            if ok:
                check(f"П1 {tag}: выходной сервер видит внутренний адрес входного (10.0.0.2)",
                      seen.startswith(INT_HOST + ":"), seen)
            okc = go_clients(f"p1{tag}", f"XSITE from {TUN}" if ok else None)
            c = counters()
            result(f"p1{tag}_after", c)
            check(f"П1 {tag}: клиенты AmneziaWG и WireGuard — {'через выход до сайта' if ok else 'в блоке'}, "
                  f"мимо выхода — 0", okc and c.get("site_past", 0) == 0, c)
            if ok:
                check(f"П1 {tag}: туннель туда и обратно — только по внутренней сети (рукопожатие и клиенты)",
                      c.get("in_int", 0) > 0 and c.get("out_int", 0) > 0 and c.get("in_pub", 0) == 0
                      and c.get("out_pub", 0) == 0, c)
            reset()
            if tag == "a" and ok:
                # ---------------------------------------------------------- П4 при работающем выходе
                got = {ns: [visit(ns, INT_EXIT) for _ in range(3)] for ns in clients}
                result("p4_int", {"got": got, **counters()})
                check("П4: клиенты к внутренней сети провайдера (10.0.0.3) ходят, внутренняя сеть видит 10.0.0.2",
                      all(all(x == f"INT from {INT_HOST}" for x in g) for g in got.values()), got)
                reset()
                got = {ns: visit(ns, META) for ns in clients}
                c = counters()
                check("П4: служебный адрес облака — отказ, из маршрутизатора не вышло ни пакета",
                      all(x.startswith("FAIL") for x in got.values()) and c.get("meta_fwd", 0) == 0, (got, c))
            if tag in ("b", "c") and not ok:
                result(f"p1{tag}_route", in_router("ip", "route", "get", INT_EXIT, "mark", fw.stdout.strip())
                       .stdout.strip() if fw and fw.stdout.strip() not in ("", "off") else None)
            if tag == "c" and not ok:
                # ---------------------------------------------------------- П2 на самом случае #70: выход заново
                set_exit(enabled=False)
                passes(1)
                set_exit(enabled=True)
                p2("p2c", eng, st, uview, probe, set_exit, passes, time.time(), clients)
        spoof(False)

        # ------------------------------------------------------------------ П2: выход, чей сервер не отвечает (любой код)
        print("\n== П2 dead: выход, чей сервер не отвечает (порт 51999), без дополнительных адресов", flush=True)
        settings([], "")
        set_exit(bind="", fallback="block", config=exit_conf(DEAD))
        p2("p2dead", eng, st, uview, probe, set_exit, passes, time.time(), clients)
        set_exit(config=exit_conf(), fallback="block")

        # ------------------------------------------------------------------ Н3 настоящей панелью
        print("\n== Н3: внутренний адрес 10.0.0.2 (стоит на int0 до панели) в «Дополнительных исходящих адресах»", flush=True)
        st.mutate(lambda s: s["settings"].update(out_hosts=[INT_HOST], out_main=""))
        eng.addr_rt().clear()
        n_ev = len(eng.events)
        t0 = time.time()
        while time.time() - t0 < 120:
            eng._addr_tick(st.snapshot())
            passes(1)
            if (eng.addr_rt().get(INT_HOST) or {}).get("state") in ("bad", "ok"):
                break
        x = eng.addr_rt().get(INT_HOST) or {}
        evs = [(e["level"], ru(e["msg"])) for e in eng.events[n_ev:]]
        still = INT_HOST in sh("ip", "-4", "addr", "show", "int0").stdout
        view = eng.addrs_view(st.snapshot())
        offered = [a.get("ip") for a in (view.get("out") or []) if a.get("state") != "bad"]
        line = ru(type("M", (), {"key": "addr.st_bad", "p": {"ip": INT_HOST, "error": x.get("error") or "—"}})())
        result("n3", {"state": x.get("state"), "error": ru(x["error"]) if x.get("error") else None, "events": evs,
                      "still_on_int0": still, "ours": [a.get("ours") for a in view.get("out") or []],
                      "offered": offered, "server_line": line, "secs": round(time.time() - t0, 1)})
        check("Н3: адрес «не работает: не выходит в интернет», в выборе не предлагается",
              x.get("state") == "bad" and INT_HOST not in offered, (x.get("state"), offered))
        bad_ev = [m for lvl, m in evs if m.startswith(f"Адрес {INT_HOST} не работает")]
        check("Н3: событие говорит «Убран из системы сервера», а адрес на int0 остался (панель его не трогала)",
              bool(bad_ev) and bad_ev[0].endswith("Убран из системы сервера") and still, (bad_ev, still))
        passes(3)
        reset()
        okc = go_clients("n3", f"XSITE from {TUN}")
        check("Н3: выход к внутреннему адресу (без «Подключаться с адреса») при этом работает",
              okc and counters().get("site_past", 0) == 0, counters())
        n4(eng, st, passes)
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        check(f"стенд дошёл до конца ({type(e).__name__}: {e})", False)
    finally:
        for p in procs:
            p.kill()
        sh("pkill", "-f", "amneziawg-go")
        time.sleep(0.5)
        for f in os.listdir("/var/run/amneziawg") if os.path.isdir("/var/run/amneziawg") else []:
            if f.endswith(".sock"):
                os.unlink(os.path.join("/var/run/amneziawg", f))
        for n in (ce.NAME, config.ROUTER_NAME, config.WG_NAME):
            sh("docker", "rm", "-f", n)
        for ns in ("dexit", ce.CLI_NS, ce.WCLI_NS):
            sh("ip", "netns", "del", ns)
        for d in ("int0", "pub0", "awgrcli0", "awgrwcl0"):
            sh("ip", "link", "del", d)
        sh("nft", "delete", "table", "inet", "d70h")
    bad = [n for n, g in results if not g]
    print(f"\n{len(results) - len(bad)}/{len(results)} проверок пройдено", flush=True)
    for n in bad:
        print("FAIL", n)
    sys.exit(1 if bad else 0)


def n4(eng, st, passes):
    """Н4 (П3): выходной сервер сам на AWG Router 1.27.0 — здесь хост. Клиент AmneziaWG в dexit (выход «входного сервера»)
    с конфигом панели, где свой адрес клиента — внутренний адрес хоста 10.0.0.2 из «Дополнительных входящих адресов»:
    в конфиге Endpoint — он, рукопожатие по внутренней сети; что панель пишет у такого входящего адреса."""
    from app import awgconf
    print("\n== Н4: клиент из внутренней сети подключается к внутреннему адресу этого сервера (10.0.0.2)", flush=True)
    st.mutate(lambda s: s["settings"].update(out_hosts=[], out_main="", extra_hosts=[INT_HOST]))
    eng.addr_rt().clear()
    pk = eng.srv.add_client("d70-exit")
    st.mutate(lambda s: s.setdefault("chost", {}).__setitem__(pk, INT_HOST))
    passes(2)
    conf = eng.srv.client_config(pk)["conf"]
    ep = re.search(r"^Endpoint\s*=\s*(\S+)", conf, re.M)
    check("Н4: конфиг клиента со своим адресом 10.0.0.2 — Endpoint внутренний", bool(ep) and
          ep.group(1) == f"{INT_HOST}:{ce.R_PORT}", ep.group(1) if ep else conf[-200:])
    up = awgconf.parse_upstream(conf)
    sock = "/var/run/amneziawg/awgd.sock"
    if os.path.exists(sock):
        os.unlink(sock)
    procs.append(subprocess.Popen(["ip", "netns", "exec", "dexit", "amneziawg-go", "-f", "awgd"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    for _ in range(50):
        if os.path.exists(sock):
            break
        time.sleep(0.1)
    with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
        f.write(up.setconf)
    ex("awg", "setconf", "awgd", f.name, check=True)
    ex("ip", "addr", "add", f"{up.address}/32", "dev", "awgd", check=True)
    ex("ip", "link", "set", "awgd", "up", check=True)
    ex("ip", "route", "add", "192.0.2.99/32", "dev", "awgd")
    ok, t0 = False, time.time()
    while time.time() - t0 < 30 and not ok:
        ex("ping", "-c1", "-W1", "192.0.2.99")
        hs = ex("awg", "show", "awgd", "latest-handshakes").stdout.split()
        ok = len(hs) == 2 and hs[1] != "0"
    route = ex("ip", "route", "get", INT_HOST).stdout.strip()
    tr = ex("awg", "show", "awgd", "transfer").stdout.strip()
    result("n4_client", {"handshake": ok, "route": route, "transfer": tr,
                         "endpoint": ex("awg", "show", "awgd", "endpoints").stdout.strip()})
    check("Н4: клиент из внутренней сети подключился к 10.0.0.2 (маршрутизатор 1.27.0, порт на всех адресах)",
          ok and "dev n0" in route, (ok, route, tr))
    n_ev, t0 = len(eng.events), time.time()
    while time.time() - t0 < 120:
        eng._addr_tick(st.snapshot())
        passes(1)
        if (eng.addr_rt().get(INT_HOST) or {}).get("state") in ("bad", "ok", "failed"):
            break
    x = eng.addr_rt().get(INT_HOST) or {}
    evs = [(e["level"], ru(e["msg"])) for e in eng.events[n_ev:]]
    line = ru(type("M", (), {"key": "addr.st_in_bad", "p": {"ip": INT_HOST, "error": x.get("error") or "—"}})())
    conf2 = eng.srv.client_config(pk)["conf"]
    ep2 = re.search(r"^Endpoint\s*=\s*(\S+)", conf2, re.M)
    hs = ex("awg", "show", "awgd", "latest-handshakes").stdout.split()
    result("n4_addr", {"state": x.get("state"), "error": ru(x["error"]) if x.get("error") else None, "events": evs,
                       "server_line": line, "endpoint_after": ep2.group(1) if ep2 else None, "handshake": hs})
    check("Н4: панель называет внутренний входящий адрес неработающим («нет на сервере»), хотя клиент через него ходит",
          x.get("state") in ("bad", "failed") and ok, (x.get("state"), evs))
    check("Н4: конфиг клиента после этого — с тем же внутренним Endpoint",
          bool(ep2) and ep2.group(1) == f"{INT_HOST}:{ce.R_PORT}", ep2.group(1) if ep2 else None)


def p2(tag, eng, st, uview, probe, set_exit, passes, t0, clients):
    """Что панель пишет у выхода, который не подключается, и что показывает «Проверить» (как /api/probe): с резервом
    «Блокировать» в первые 30 с и после; затем резерв «Напрямую» — «Проверить» против «Проверить» у «Напрямую»."""
    tl, pr_early = [], None
    passes(1)
    while time.time() - t0 < 42:
        v = uview()
        tl.append((round(time.time() - t0, 1), v["state"], v["healthy"], v["effective"]))
        if pr_early is None and time.time() - t0 > 6:
            pr_early = probe("up:x70")
        passes(1, gap=2.0)
    v_late = uview()
    pr_late = probe("up:x70")
    early = [x for x in tl if x[0] < 28]
    result(f"{tag}_block", {"timeline": tl, "view_late": v_late, "probe_early": pr_early, "probe_late": pr_late})
    check(f"{tag}: первые 30 с — «подключается…», клиенты в блоке",
          bool(early) and all(x[1] == "connecting" and x[3] == "block" for x in early), early[-2:])
    check(f"{tag}: после 30 с — «нет связи», резерв «Блокировать» — блок", v_late["state"] in ("down", None) or
          not v_late["healthy"], v_late)
    check(f"{tag}: «Проверить» с «Блокировать» — «Этот выход сейчас блокирует трафик» (и в первые 30 с)",
          (pr_late.get("error") or "").startswith("Этот выход сейчас блокирует") and
          (pr_early or {}).get("error", "").startswith("Этот выход сейчас блокирует"), (pr_early, pr_late))
    set_exit(fallback="direct")
    passes(2)
    v_dir = uview()
    pr_dir, pr_sys = probe("up:x70"), probe("direct")
    got = {ns: visit(ns, XSITE) for ns in clients}
    result(f"{tag}_direct", {"view": v_dir, "probe_exit": pr_dir, "probe_direct": pr_sys, "clients": got})
    same = pr_dir.get("ok") and pr_sys.get("ok") and pr_dir.get("ip") == pr_sys.get("ip") and \
        pr_dir.get("cc") == pr_sys.get("cc")
    check(f"{tag}: резерв «Напрямую» — «Проверить» у выхода показывает адрес и страну самого сервера (как «Напрямую»)",
          bool(same), (pr_dir.get("ip"), pr_dir.get("cc"), pr_sys.get("ip"), pr_sys.get("cc"), v_dir["state"]))
    check(f"{tag}: с «Напрямую» клиенты открывают сайт мимо выхода (с адреса сервера)",
          all(x == f"XSITE from {PUB_HOST}" for x in got.values()), got)
    set_exit(fallback="block")
    passes(2)


if __name__ == "__main__":
    main()
