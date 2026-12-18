"""Проверка Ч, часть 1б — сценарии режима контейнера на обвязке container_e2e.py router (ce.py зовёт main перед своими
сценариями DNS; вход WireGuard уже включён). Маршрутизатор и входы — настоящий Docker, проход — настоящий Engine.

D1 — первый из «Серверов DNS» (172.31.250.61: *.q.test и сигнал Firefox → 203.0.113.31), D2 — DNS, вписанный в устройство
(172.31.250.62 → 203.0.113.32). Пробы dq.py — как в s1b.py (новый сокет и один сокет), поток UDP раз в 2 мс одним сокетом к
сайту — счётчики хоста: мимо маршрутизатора и с адресом клиента (Н13). Строки итога — «RESULT …».

A (1б.01, 1б.02, 1б.15, 1б.17, 1б.23): остановка с «Вернуть всё напрямую» и запуск панели под пробами;
D (1б.23): время остановки под проходом и под нагрузкой процессора, по частям."""
import os
import subprocess
import sys
import threading
import time

import s1b

HERE = os.path.dirname(os.path.abspath(__file__))
D1, D2, A1, A2 = "172.31.250.61", "172.31.250.62", "203.0.113.31", "203.0.113.32"
LOGS = os.environ.get("CH1B_LOGS", "/tmp/ch1b")
C = None


def res(text):
    print("RESULT " + text, flush=True)


class RWatch:
    """Раз в 50 мс — таблица маршрутизатора: правила панели (c_forward), «напрямую» (c_away), нет таблицы."""

    def __init__(self, in_ns):
        self.in_ns, self.rows, self.stop = in_ns, [], threading.Event()
        self.th = threading.Thread(target=self.run, daemon=True)
        self.th.start()

    def run(self):
        from app import config
        while not self.stop.is_set():
            p = self.in_ns(config.ROUTER_NAME, "nft", "list", "chains", "ip", "awgr")
            out = (p.stdout if p is not None and p.returncode == 0 else "") or ""
            self.rows.append((time.time(), "c_forward" in out, "c_away" in out, bool(out)))
            time.sleep(0.05)

    def done(self, t0, label):
        self.stop.set()
        self.th.join()
        gone = next((t - t0 for t, f, _, _ in self.rows if t >= t0 and not f), None)
        away = next((t - t0 for t, _, a, _ in self.rows if t >= t0 and a), None)
        none = sum(1 for t, _, _, x in self.rows if t >= t0 and not x)
        res(f"{label}: panel chains gone at +{gone if gone is None else round(gone, 2)}s, c_away at "
            f"+{away if away is None else round(away, 2)}s, polls without the table={none}")


def shutdown_timed(e, in_ns, label, before=None) -> float:
    parts: dict = {}
    w = RWatch(in_ns)
    t0 = time.time()
    s1b.timed(e, t0, parts)
    for name in ("_save_router_hold",):
        orig = getattr(e, name)

        def wrap(*a, _o=orig, _n=name, **kw):
            s = time.time()
            try:
                return _o(*a, **kw)
            finally:
                parts.setdefault(_n, []).append((round(s - t0, 2), round(time.time() - s, 2)))
        setattr(e, name, wrap)
    if before:
        before()
    e.shutdown()
    dur = time.time() - t0
    time.sleep(1.0)
    w.done(t0, label)
    res(f"{label}: shutdown took {dur:.2f}s; parts (start, seconds): " + "; ".join(f"{k}={v}" for k, v in parts.items()))
    for name in ("_stop_all", "_stop_sni", "_stop_dns", "_clear_shaping", "_drop_hold", "_away_host_on", "_input_rule",
                 "_save_router_hold"):
        e.__dict__.pop(name, None)
    return dur


def counts_now():
    return C._counts()


def cdelta(a, b):
    return f"from_input_net={b[0] - a[0]} from_router={b[1] - a[1]} with_client_addr={b[2] - a[2]}"


def main(c, results, eng, passes, pid_of, in_ns, kind, wg) -> None:
    global C
    C = c
    s1b.H = c       # s1b.window/flows/timed — общие
    os.makedirs(LOGS, exist_ok=True)
    if not wg.get("on"):
        res("container: WireGuard input is not on — scenarios not run")
        return
    srvs = []
    for ip, ans in ((D1, A1), (D2, A2)):
        c.sh("ip", "netns", "exec", c.SITE_NS, "ip", "addr", "add", f"{ip}/24", "dev", "awgrsite1", check=False)
        srvs.append(subprocess.Popen(["ip", "netns", "exec", c.SITE_NS, sys.executable,
                                      os.path.join(c.ROOT, "tests", "e2e_servers.py"), "dns", ip, f"*.q.test={ans}",
                                      f"{c.CANARY}={ans}"]))
    os.environ["DQ_MAP"] = f"{A1}=D,{A2}=X"
    try:
        eng.srv.update_server({"panel_dns": True, "panel_dns_enc": "plain", "client_dns": D1})
        eng.store.mutate(lambda s: s["settings"].__setitem__("on_stop", "restore"))
        passes(3)
        aaddr, waddr = eng.srv.server_view()["panel_dns_addr"], eng.srv.wg_view()["panel_dns_addr"]
        for ns, dev, a in ((c.CLI_NS, "awgc", aaddr), (c.WCLI_NS, "wgc", waddr)):
            for x in (a, D2):
                c._via_tunnel(ns, dev, x)
        res(f"container setup: link {kind}, awg addr {aaddr}, wg addr {waddr}, kernel {os.uname().release}, "
            f"cpus {os.cpu_count()}")
        for who, ns, a in (("awg", c.CLI_NS, aaddr), ("wg", c.WCLI_NS, waddr)):
            res(f"container setup {who}: server {c.wait_ask(ns, f'DNS 0 {A1}', server=a, name='first.q.test')}; "
                f"device DNS {c.ask(ns, server=D2, name='dev.q.test')} (program {A1}, D2 itself {A2})")
        from app import config, routernet
        hold = c.sh("docker", "exec", config.ROUTER_NAME, "cat", routernet.ROUTER_HOLD, check=False).stdout
        res(f"container setup: router hold file has c_away={'c_away' in hold} masquerade={'masquerade' in hold}")

        only = [x for x in os.environ.get("CH1B_ONLY", "").split(",") if x]
        if only:
            if "A2" in only:
                def back():
                    eng.stop_ev.clear()
                    passes(4)
                    return eng
                eng.store.mutate(lambda s: s)
                s1b.phase_a2(eng, eng.store, passes, aaddr, waddr, back, cnt=lambda: {}, label="A2 container",
                             nss=(c.CLI_NS, c.WCLI_NS), d2=D2)
            return
        # ------------------------------------------------------------ A: остановка и запуск под пробами
        L = {k: os.path.join(LOGS, f"c-{k}.log") for k in ("awg-fresh", "awg-one", "wg-fresh", "wg-one", "flow-udp")}
        for p in L.values():
            open(p, "w").close()
        dq, fl = os.path.join(HERE, "dq.py"), os.path.join(HERE, "flow.py")
        run = [s1b.start(c.CLI_NS, dq, "fresh", aaddr, D2, "0.1", "150", L["awg-fresh"]),
               s1b.start(c.CLI_NS, dq, "one", aaddr, D2, "0.2", "150", L["awg-one"]),
               s1b.start(c.WCLI_NS, dq, "fresh", waddr, D2, "0.1", "150", L["wg-fresh"]),
               s1b.start(c.WCLI_NS, dq, "one", waddr, D2, "0.2", "150", L["wg-one"]),
               s1b.start(c.CLI_NS, fl, "udp", c.SITE_IP, "7", "150", L["flow-udp"])]
        k0 = counts_now()
        t_pre = time.time()
        time.sleep(10)
        t_sd, k1 = time.time(), counts_now()
        shutdown_timed(eng, in_ns, "1b.23 A container shutdown, idle")
        time.sleep(25)
        t_up, k2 = time.time(), counts_now()
        eng.stop_ev.clear()
        passes(4)
        res(f"A container: panel started, 4 passes took {time.time() - t_up:.1f}s")
        time.sleep(30)
        t_b1, k3 = time.time(), counts_now()
        time.sleep(30)
        t_b2, k4 = time.time(), counts_now()
        for p in run:
            p.wait(timeout=120)
        for tag in ("awg-fresh", "awg-one", "wg-fresh", "wg-one"):
            s1b.window(L[tag], t_pre + 1, t_sd, f"A container {tag} panel running")
            s1b.window(L[tag], t_sd, t_up, f"A container {tag} stopped with Send everything direct")
            s1b.window(L[tag], t_up, t_b1, f"A container {tag} panel back, first 30 s")
            s1b.window(L[tag], t_b1, t_b2, f"A container {tag} panel back, 30-60 s")
        for lab, a, b, ka, kb in (("panel running", t_pre + 1, t_sd, k0, k1), ("stopped", t_sd, t_up, k1, k2),
                                  ("back 0-30 s", t_up, t_b1, k2, k3), ("back 30-60 s", t_b1, t_b2, k3, k4)):
            s1b.flows(L["flow-udp"], a, b, f"A container flow {lab}")
            res(f"A container host counters {lab}: {cdelta(ka, kb)}")

        # ------------------------------------------------------------ D: время остановки
        def busy_pass():
            th = threading.Thread(target=eng.reconcile)
            th.start()
            time.sleep(0.05)
        shutdown_timed(eng, in_ns, "1b.23 D container shutdown during a pass", before=busy_pass)
        eng.stop_ev.clear()
        passes(4)
        n = (os.cpu_count() or 2) * 2
        stress = [subprocess.Popen([sys.executable, "-c", "while True: pass"]) for _ in range(n)]
        try:
            time.sleep(2)
            shutdown_timed(eng, in_ns, f"1b.23 D container shutdown under CPU load ({n} busy processes)")
        finally:
            for p in stress:
                p.kill()
        eng.stop_ev.clear()
        passes(4)
    finally:
        eng.stop_ev.clear()
        eng.store.mutate(lambda s: s["settings"].pop("on_stop", None))
        eng.srv.update_server({"panel_dns": False})
        passes(2)
        for p in srvs:
            p.kill()
