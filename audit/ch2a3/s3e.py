"""Проверка Ч, часть 2а3 — режим контейнера, живой выключатель (цикл панели и события Docker идут):
E03 (2а3.03): череда вкл-выкл-вкл за 1 с; шторм двух «окон» 30 с; медленный Docker (посредник на сокете держит stop/start).
E04 (2а3.04): включение не удалось — порт AmneziaWG занят чужой программой на хосте (свой вход и вход приложения), потом свободен.
E05 (2а3.05, 2а3.11): включение с правками выключенного — новый порт (пересоздание), маскировка, с которой сервер не поднимается.
E06 (2а3.06): действия над выключенным и остановленным командой Docker — смена движка, кнопка перезапуска, смена порта.
"""
import os
import random
import re
import socket
import threading
import time

import s2c
import s3c
from s2c import S2, PidWatch, Visits, gate_elems, res
from s3c import Bypass, policy, sh, state_line, wait_reach

C = None


def events(E, n=8):
    return [str(e.get("msg"))[:80] for e in list(getattr(E, "events", []))[-n:]]


def timed(fn):
    t = time.time()
    try:
        r = fn()
        out = "ok"
    except Exception as e:  # noqa: BLE001
        r, out = None, f"{type(e).__name__}: {str(e)[:120]}"
    return round(time.time() - t, 2), out, r


class SlowDocker:
    """Посредник на сокете Docker: запросы, в строке которых есть одно из слов, держит delay с, потом передаёт как есть."""

    def __init__(self, words, delay):
        from app import config
        self.real, self.words, self.delay = config.DOCKER_SOCK, words, delay
        self.path = "/run/ch3-docker.sock"
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass
        self.srv = socket.socket(socket.AF_UNIX)
        self.srv.bind(self.path)
        self.srv.listen(64)
        self.held = 0
        threading.Thread(target=self.accept, daemon=True).start()
        config.DOCKER_SOCK = self.path

    def accept(self):
        while True:
            try:
                a, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self.pipe, args=(a,), daemon=True).start()

    def pipe(self, a):
        first = a.recv(65536)
        line = first.split(b"\r\n", 1)[0].decode("latin-1")
        if any(w in line for w in self.words):
            self.held += 1
            time.sleep(self.delay)
        b = socket.socket(socket.AF_UNIX)
        b.connect(self.real)
        b.sendall(first)

        def one(x, y):
            try:
                while True:
                    d = x.recv(65536)
                    if not d:
                        break
                    y.sendall(d)
            except OSError:
                pass
            for s in (x, y):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        threading.Thread(target=one, args=(b, a), daemon=True).start()
        one(a, b)

    def close(self):
        from app import config
        config.DOCKER_SOCK = self.real
        self.srv.close()


def e03(E, port, login, pw):
    c = C
    # череда: три нажатия подряд, итог — последнее
    for seq in ([False, True, False], [True, False, True]):
        E.srv.update_server({"awg_on": not seq[0]})
        time.sleep(8)
        by = Bypass(35)
        va = Visits(lambda: c.visit(c.CLI_NS, S2), 0.25)
        t0 = time.time()
        pw_ = PidWatch(c.NAME, t0)
        lat = []
        for on in seq:
            lat.append(timed(lambda: E.srv.update_server({"awg_on": on}))[:2])
            time.sleep(0.3)
        t_last = time.time() - t0
        time.sleep(25)
        spans = pw_.done()
        rows = [(round(t - t0, 2), k) for t, k in va.rows if t >= t0]
        va.done(t0)
        late = [t for t, k in rows if k != "fail" and t > t_last + 3]
        res(f"E03 sequence {seq}: API {lat}; input running spans {spans[:6]}; client after the last press (+3 s on) reached "
            f"{len(late)} of {len([1 for t, _ in rows if t > t_last + 3])}; policy {policy()}; gates {gate_elems()}; "
            f"{state_line(E)}; {by.done()}")
    # шторм: два «окна» 30 с, выключатели трёх протоколов вперемешку
    E.srv.update_server({"awg_on": True})
    time.sleep(8)
    by = Bypass(50)
    presses, lock = [], threading.Lock()

    def window(seed):
        rnd = random.Random(seed)
        end = time.time() + 30
        while time.time() < end:
            proto, on = rnd.choice(["awg", "wg", "socks"]), rnd.random() < 0.5
            fn = {"awg": lambda: E.srv.update_server({"awg_on": on}), "wg": lambda: E.srv.update_wg({"on": on}),
                  "socks": lambda: E.srv.update_socks({"on": on})}[proto]
            t = time.time()
            d, out, _ = timed(fn)
            with lock:
                presses.append((t + d, proto, on, d, out))
            time.sleep(rnd.uniform(0.05, 0.6))
    ws = [threading.Thread(target=window, args=(s,)) for s in (1, 2)]
    for w in ws:
        w.start()
    for w in ws:
        w.join(120)
    last = {}
    for t, p, on, d, out in sorted(presses):
        if out == "ok":
            last[p] = on
    time.sleep(25)
    E.wake.set()
    time.sleep(10)
    snap = E.store.snapshot()
    from app import protos
    now = {p: protos.is_on(snap, p) for p in protos.PROTOS}
    from app import config
    runs = {p: policy(n) for p, n in (("awg", c.NAME), ("wg", config.WG_NAME), ("socks", config.SOCKS_NAME))}
    lats = sorted(d for _, _, _, d, _ in presses)
    errs = [o for *_, o in presses if o != "ok"][:3]
    res(f"E03 storm: {len(presses)} presses, API time median {lats[len(lats) // 2] if lats else '-'} s, max "
        f"{lats[-1] if lats else '-'} s, errors {len(errs)} {errs}; last press {last}; switches now {now}; inputs {runs}; "
        f"gates {gate_elems()}; {by.done()}")
    # медленный Docker: остановка и запуск входа AmneziaWG держатся 20 с
    E.srv.update_server({"awg_on": True})
    E.srv.update_wg({"on": True})
    time.sleep(8)
    slow = SlowDocker([f"/containers/{c.NAME}/stop", f"/containers/{c.NAME}/start"], 20)
    try:
        by = Bypass(70)
        got = {}
        th = threading.Thread(target=lambda: got.setdefault("off", timed(lambda: E.srv.update_server({"awg_on": False}))[:2]))
        th.start()
        time.sleep(2)
        other = [timed(lambda: E.srv.server_view())[:2] if hasattr(E.srv, "server_view") else ("-", "-"),
                 timed(lambda: E.srv.update_wg({"on": True}))[:2]]
        th.join(90)
        t0 = time.time()
        th2 = threading.Thread(target=lambda: got.setdefault("on", timed(lambda: E.srv.update_server({"awg_on": True}))[:2]))
        th2.start()
        th2.join(90)
        ta, ka = wait_reach(c.CLI_NS, S2, 60)
        res(f"E03 slow Docker (stop/start held 20 s, {slow.held} held): off API {got.get('off')}; other API calls during it "
            f"{other}; on API {got.get('on')}; client back {ka} at +{round(time.time() - t0, 1)}s; {state_line(E)}; "
            f"{by.done()}")
    finally:
        slow.close()


def busy_udp(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
    s.bind(("0.0.0.0", port))
    return s


def e04(E, run_input, kind):
    c = C
    if kind == "app":
        run_input(app=True)
    else:
        run_input()
    wait_reach(c.CLI_NS, S2, 90)
    E.srv.update_server({"awg_on": False})
    time.sleep(5)
    try:
        sock = busy_udp(c.R_PORT)
        held = "held by a UDP socket"
    except OSError as e:
        sock, held = None, f"could not hold: {e}"
    by = Bypass(70)
    vw = Visits(lambda: c.visit(c.WCLI_NS, S2), 0.5)
    va = Visits(lambda: c.visit(c.CLI_NS, S2), 0.5)
    t0 = time.time()
    r = timed(lambda: E.srv.update_server({"awg_on": True}))[:2]
    time.sleep(30)
    mid = (f"policy {policy()}; record {__import__('app.system', fromlist=['x']).awg_off_load() or 'none'}; gates "
           f"{gate_elems()}; {state_line(E)}; events {events(E, 6)}")
    if sock:
        sock.close()
    t1 = time.time()
    ta, ka = wait_reach(c.CLI_NS, S2, 60)
    tw = vw.done(t0)[0]
    tav = va.done(t0)[0]
    res(f"E04 {kind}: port {c.R_PORT} {held}; on API {r}; after 30 s — {mid}; WireGuard client all the time {tw}; "
        f"AmneziaWG client {tav}; port freed — AmneziaWG client {ka} at +{round(time.time() - t1, 1)}s; policy {policy()}; "
        f"{state_line(E)}; {by.done()}")


def e05(E, run_input, data):
    c = C
    cf = os.path.join(data, "awg0.conf")
    m = re.search(r"^PrivateKey\s*=\s*(\S+)", open(cf).read(), re.M)
    spub = c.sh("awg", "pubkey", input=m.group(1) + "\n").stdout.strip()
    rf = c.RECONNECT[c.CLI_NS][-1]

    def client_port(p):
        sh(*s2c.ns_cmd(c.CLI_NS, "awg", "set", "awgc", "peer", spub, "endpoint", f"{c.CLI_HOST}:{p}"))
        _txt = open(rf).read()        # часть 2а4: прочитать до записи (open "w" обнуляет раньше)
        open(rf, "w").write(re.sub(r"^Endpoint\s*=.*$", f"Endpoint = {c.CLI_HOST}:{p}", _txt, flags=re.M))

    for label, change in (("new port", {"port": c.R_PORT + 11}), ("masking it can't run with", {"params": {"S4": 65535}})):
        _txt = open(cf).read()        # часть 2а4: прочитать до записи (open "w" обнуляет раньше)
        open(cf, "w").write(re.sub(r"^ListenPort\s*=.*$", f"ListenPort = {c.R_PORT}", _txt, flags=re.M))
        client_port(c.R_PORT)
        run_input()
        wait_reach(c.CLI_NS, S2, 90)
        E.srv.update_server({"awg_on": False})
        time.sleep(4)
        r1 = timed(lambda: E.srv.update_server(change))
        if "port" in change:
            client_port(change["port"])
        by = Bypass(60)
        t0 = time.time()
        pw_ = PidWatch(c.NAME, t0)
        r2 = timed(lambda: E.srv.update_server({"awg_on": True}))[:2]
        ta, ka = wait_reach(c.CLI_NS, S2, 50)
        time.sleep(3)
        spans = pw_.done()
        lp = sh("nsenter", "-t", str(s3c.ns_pid(c.NAME) or 0), "-n", "--", "awg", "show", "awg0", "listen-port").stdout.strip()
        res(f"E05 {label}: saved while off {r1[:2]} pending {(r1[2] or {}).get('pending')}; on API {r2}; input running spans "
            f"{spans[:5]}; listen port now {lp}; client {ka} at +{ta}s; policy {policy()} (2а3.11: own must be always); "
            f"gates {gate_elems()}; events {events(E, 5)}; {by.done()}")
        # 2а3.11: после включения — перезапуск Docker: свой поднимается сам?
        sh("systemctl", "restart", "docker")
        time.sleep(15)
        tb, kb = wait_reach(c.CLI_NS, S2, 60)
        res(f"E05 {label}: after a Docker restart — policy {policy()}; client {kb} at +{tb}s; {state_line(E)}")
    client_port(c.R_PORT)
    _txt = open(cf).read()        # часть 2а4: прочитать до записи (open "w" обнуляет раньше)
    open(cf, "w").write(re.sub(r"^ListenPort\s*=.*$", f"ListenPort = {c.R_PORT}", _txt, flags=re.M))


def e06(E, run_input):
    from app import system
    c = C
    run_input()
    wait_reach(c.CLI_NS, S2, 90)
    for state in ("off", "hand"):
        if state == "off":
            E.srv.update_server({"awg_on": False})
        else:
            E.srv.update_server({"awg_on": True})
            wait_reach(c.CLI_NS, S2, 60)
            sh("docker", "stop", c.NAME)
        time.sleep(12)
        t0 = time.time()
        pw_ = PidWatch(c.NAME, t0)
        acts = {
            "engine go": timed(lambda: E.switch_engine("go"))[:2],
            "engine kernel": timed(lambda: E.switch_engine("kernel"))[:2],
            "restart button": timed(lambda: E.restart_server())[:2],
            "port": timed(lambda: E.srv.update_server({"port": c.R_PORT + 13}))[:2],
        }
        time.sleep(15)
        E.wake.set()
        time.sleep(5)
        spans = pw_.done()
        srv = system.server_of(E.target) if E.target is not None else None
        res(f"E06 {state}: {acts}; input running spans {spans[:4]}; hand {getattr(srv, 'hand', None)}; policy {policy()}; "
            f"WireGuard client {s3c.kind_of(c.visit(c.WCLI_NS, S2))}; events {events(E, 6)}")
        if acts["port"][1] == "ok":
            E.srv.update_server({"port": c.R_PORT})
    E.srv.update_server({"awg_on": True})
    sh("docker", "start", c.NAME)
    time.sleep(10)


def main(c, E, run_input, data, socks):
    global C
    C = c
    port, login, pw = socks
    for name, fn in (("E03", lambda: e03(E, port, login, pw)), ("E04own", lambda: e04(E, run_input, "own")),
                     ("E04app", lambda: e04(E, run_input, "app")), ("E05", lambda: e05(E, run_input, data)),
                     ("E06", lambda: e06(E, run_input))):
        if s3c.ONLY and not any(name.startswith(x) or x == "kedit" for x in s3c.ONLY):
            continue
        try:
            fn()
        except Exception as e:  # noqa: BLE001
            import traceback
            traceback.print_exc()
            res(f"{name} crashed: {type(e).__name__}: {e}")
