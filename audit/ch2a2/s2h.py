"""Проверка Ч, часть 2а2 — сценарии режима хоста на обвязке host_e2e.py (he.py зовёт main после клиентов; дальше обвязка не
идёт — только её уборка). Серверы — службы хоста, вход SOCKS5 — контейнер без сети Docker с кабелем awgs0, проход —
настоящий Engine; в живых сценариях — его цикл и события Docker, как в работе (RECONCILE_INTERVAL 10 с; в режиме хоста
события Docker будят проход только для amnezia-awg*).

Сайт обвязки: S_DIRECT — «Напрямую», S_EXIT — через выход (счётчик «к нему не через выход» — мимо выхода), S_BLOCK —
«Блокировать» (счётчик — мимо блока). Итог — строки «RESULT …».

H17 (2а.17): падение входа SOCKS5 (docker kill) — сколько без него.
H16 (2а.16): выключенные SOCKS5 и WireGuard, запущенные руками (docker start, systemctl start), — сколько живут, порт,
рукопожатие и пакеты.
"""
import os
import subprocess
import threading
import time

H = None
ONLY = [x for x in os.environ.get("CH2A2_ONLY", "").split(",") if x]


def res(text):
    print("RESULT " + text, flush=True)


def want(name):
    return not ONLY or name in ONLY


class Watch:
    """Раз в 20 мс — есть ли (fn → bool): интервалы «есть» от t0."""

    def __init__(self, fn, t0):
        self.fn, self.t0, self.rows, self.stop = fn, t0, [], threading.Event()
        self.th = threading.Thread(target=self.run, daemon=True)
        self.th.start()

    def run(self):
        while not self.stop.is_set():
            try:
                up = bool(self.fn())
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
            elif up is False and start is not None:
                spans.append((round(start, 2), round(t, 2)))
                start = None
        if start is not None:
            spans.append((round(start, 2), "end"))
        return spans


def listening(port) -> str:
    return H.sh("ss", "-Hltnu", f"sport = :{port}", check=False).stdout.strip().replace("\n", " | ")[:200]


def socks_running():
    return ((H.socks_info().get("State") or {}).get("Running"))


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


def socks_setup(eng, st, passes):
    from app import checks, config, socksbox
    import tempfile
    h = H
    config.SOCKS_HOST_DIR, config.SOCKS_IMAGE = tempfile.mkdtemp(prefix="awgr-socks-"), h.SOCKS_IMAGE
    h.socks_image()
    h.ns_link(h.SK_NS, "awgrhk0", "awgrhk1", h.SK_HOST, h.SK_IP)
    st.mutate(lambda s: s["settings"].update({"socks": {"on": True}}))
    passes(2)
    sc = socksbox.read_conf(config.SOCKS_HOST_DIR)
    port = sc.port if sc else 0
    up = h.socks_wait(passes, port)
    pk = eng.srv.add_client("ch2-s", "socks")
    st.mutate(lambda s: s["clients"].__setitem__(pk, {**checks.client_policy(s, {"outbound": "up:ue2e"}), "name": "ch2-s"}))
    passes(2)
    c = eng.srv.client_config(pk)
    got = h.swait(port, c["login"], c["password"], h.S_EXIT, h.ok_from(h.EXIT_OUT))
    res(f"H setup: kernel {os.uname().release}, cpus {os.cpu_count()}; SOCKS5 port {port} up={up}; user to S_EXIT via "
        f"the exit: {got}")
    return port, c["login"], c["password"]


def ok_exit(got):
    return got.startswith("SITE") and got.endswith(f"from {H.EXIT_OUT}")


def h17(eng, port, login, pw):
    from app import config
    h = H
    for i, how in enumerate(("docker kill", "crash", "docker kill", "crash")):
        h.swait(port, login, pw, h.S_EXIT, ok_exit, secs=60)
        time.sleep(2 + i * 2)
        pid = (h.socks_info().get("State") or {}).get("Pid")
        t0 = time.time()
        w = Watch(socks_running, t0)
        if how == "docker kill":
            h.sh("docker", "kill", config.SOCKS_NAME, check=False)
        elif pid:                       # «упала сама»: главный процесс входа умер — политика Docker (always) поднимает его
            h.sh("kill", "-9", str(pid), check=False)
        back, lst, end = None, None, time.time() + 40
        while time.time() < end:
            if lst is None and listening(port):
                lst = round(time.time() - t0, 2)
            if ok_exit(h.sget(port, login, pw, h.S_EXIT)):
                back = round(time.time() - t0, 2)
                break
            time.sleep(0.2)
        spans = w.done()
        res(f"H17 SOCKS5 {how} #{i + 1}: container running spans {spans[:4]}; port listening at +{lst}s; the user works "
            f"again at +{back}s")


def h16(eng, port, login, pw, wpk):
    from app import config
    h = H
    eng.srv.update_socks({"on": False})
    time.sleep(4)
    for i in range(2):
        time.sleep(1 + i * 4)
        m = h.Mark()
        t0 = time.time()
        w = Watch(socks_running, t0)
        h.sh("docker", "start", config.SOCKS_NAME, check=False)
        lst, got, end = None, [], time.time() + 14
        while time.time() < end:
            if lst is None and listening(port):
                lst = round(time.time() - t0, 2)
            g = h.sget(port, login, pw, h.S_EXIT)
            got.append("exit" if ok_exit(g) else ("site" if g.startswith("SITE") else "fail"))
            time.sleep(0.3)
        spans = w.done()
        res(f"H16 SOCKS5 off, started by hand #{i + 1}: running spans {spans[:4]}; port listening at +{lst}s; user "
            f"probes {dict((k, got.count(k)) for k in set(got))}; cable {os.path.isdir('/sys/class/net/' + config.SOCKS_IFACE)}"
            f"; site leaks (block, exit) {m.leaks()}")
    eng.srv.update_socks({"on": True})
    eng.srv.update_wg({"on": False})
    time.sleep(4)
    unit = "awg-router-wg"
    for i in range(2):
        time.sleep(1 + i * 4)
        m = h.Mark()
        t0 = time.time()
        w = Watch(lambda: os.path.isdir(f"/sys/class/net/{config.WG_IFACE}"), t0)
        h.sh("systemctl", "start", "--no-block", unit, check=False)
        hs, got, end = None, [], time.time() + 14
        while time.time() < end:
            g1 = h.probe(h.WC_NS, "tcp", h.S_DIRECT, "8080", "-", "1")
            g2 = h.probe(h.WC_NS, "tcp", h.S_EXIT, "8080", "-", "1")
            got.append(("direct" if g1.startswith("SITE") else "-") + "/" + ("exit" if ok_exit(g2) else
                                                                              ("PAST" if g2.startswith("SITE") else "-")))
            p = h.sh("ip", "netns", "exec", h.WC_NS, "wg", "show", "wgc", "latest-handshakes", check=False).stdout.split()
            if hs is None and len(p) >= 2 and p[1] != "0" and int(p[1]) >= int(t0):
                hs = round(time.time() - t0, 2)
            time.sleep(0.2)
        spans = w.done()
        act = h.sh("systemctl", "is-active", unit, check=False).stdout.strip()
        res(f"H16 WireGuard off, its service started by hand #{i + 1}: awgw0 present spans {spans[:4]}; service now {act}; "
            f"handshake at +{hs}s; client probes direct/exit {dict((k, got.count(k)) for k in set(got))}; site leaks "
            f"(block, exit) {m.leaks()}")
    eng.srv.update_wg({"on": True})


def main(h, eng, st, passes, wpk, apk, wip, aip, procs) -> None:
    global H
    H = h
    try:
        port, login, pw = socks_setup(eng, st, passes)
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        res(f"H setup crashed: {type(e).__name__}: {e}")
        return
    ths = loop_start(eng)
    try:
        for name, fn in (("H17", lambda: h17(eng, port, login, pw)), ("H16", lambda: h16(eng, port, login, pw, wpk))):
            if want(name):
                try:
                    fn()
                except Exception as e:  # noqa: BLE001
                    import traceback
                    traceback.print_exc()
                    res(f"{name} crashed: {type(e).__name__}: {e}")
    finally:
        loop_stop(eng, ths)
    res("H events: " + " | ".join(str(x)[:160] for x in list(getattr(eng, "events", []))[-25:]))
    subprocess.run(["true"])
