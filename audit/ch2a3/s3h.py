"""Проверка Ч, часть 2а3 — режим хоста на обвязке host_e2e.py (he.py зовёт main после клиентов). Помощники — стенда 2а2
(audit/ch2a2/s2h.py: Watch, loop_start, socks_setup). Сайт обвязки: S_DIRECT — «Напрямую», S_EXIT — через выход, S_BLOCK —
«Блокировать»; Mark().leaks() — пакеты мимо блока и мимо выхода. Итог — строки «RESULT …».

H32 (2а3.05 = 2а.32): AmneziaWG выключен, порт сменили на диске, новый порт держит свой сокет UDP (гонка amneziawg-go —
случайный порт) — включение: ни мига на случайном порту, прежние настройки и ev.awg_on_back.
H20 (2а3.04): AmneziaWG выключен, его порт держит чужой сокет — включение не удалось: событие один раз, WireGuard работает;
порт освободили — AmneziaWG поднимается сам.
H02 (2а3.02): обрыв панели на шагах выключателя AmneziaWG хоста (запись; `systemctl disable --now`; `enable --now`) — новый
Engine на тех же файлах.
"""
import os
import socket
import sys
import threading
import time

import s2h
from s2h import Watch, res

H = None
ONLY = [x for x in os.environ.get("CH2A3_ONLY", "").split(",") if x]


def want(name):
    return not ONLY or name in ONLY


def lport():
    p = H.sh("awg", "show", "awg0", "listen-port", check=False)
    return p.stdout.strip() if p.returncode == 0 else "-"


class Ports:
    """Раз в 20 мс — порт awg0 (или «-»): какие были и сколько секунд каждый."""

    def __init__(self):
        self.rows, self.stop = [], threading.Event()
        self.th = threading.Thread(target=self.run, daemon=True)
        self.th.start()

    def run(self):
        while not self.stop.is_set():
            self.rows.append((time.time(), lport()))
            time.sleep(0.02)

    def done(self):
        self.stop.set()
        self.th.join(10)
        seen = {}
        for (t, p), (t2, _) in zip(self.rows, self.rows[1:]):
            seen[p] = round(seen.get(p, 0) + t2 - t, 2)
        return seen


def awg_probe():
    return H.probe(H.AC_NS, "tcp", H.S_DIRECT, "8080", "-", "1")


def reach(secs):
    t0 = time.time()
    while time.time() - t0 < secs:
        if awg_probe().startswith("SITE"):
            return round(time.time() - t0, 1)
        H.nx(H.AC_NS, "awg", "set", "awgc", "listen-port", str(41000 + int(time.time() * 10) % 3000), check=False)
        time.sleep(0.5)
    return None


def recs() -> str:
    """Запись выключателя AmneziaWG без содержимого last (в нём ключ сервера)."""
    import re
    from app import system
    r = dict(system.awg_off_load())
    if "last" in r:
        m = re.search(r"^ListenPort\s*=\s*(\d+)", str(r["last"]), re.M)
        r["last"] = f"<config, port {m.group(1) if m else '?'}>"
    return str(r or "none")


def evs(E, n=6):
    return [str(e.get("msg"))[:80] for e in list(getattr(E, "events", []))[-n:]]


def hold_udp(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", port))
    return s


def h32(E):
    h = H
    from app import system
    E.srv.update_server({"awg_on": True})
    t = reach(60)
    E.srv.update_server({"awg_on": False})
    time.sleep(5)
    newp = h.AWG_PORT + 5
    r = E.srv.update_server({"port": newp})
    s = hold_udp(newp)
    m = h.Mark()
    ports = Ports()
    t0 = time.time()
    E.srv.update_server({"awg_on": True})
    time.sleep(30)
    seen = ports.done()
    back = reach(30)
    s.close()
    res(f"H32: client before {t}s; port {newp} saved while off (pending {r.get('pending')}) and held by own UDP socket; on — "
        f"listen ports seen {seen}; now {lport()}; config port {recs()}; client on the old port "
        f"at +{back}s; events {evs(E)}; leaks (block, exit) {m.leaks()}; +{round(time.time() - t0, 1)}s")


def h20(E):
    h = H
    E.srv.update_server({"awg_on": False})
    time.sleep(5)
    s = hold_udp(h.AWG_PORT)
    m = h.Mark()
    ports = Ports()
    t0 = time.time()
    E.srv.update_server({"awg_on": True})
    wg = []
    end = time.time() + 40
    while time.time() < end:
        wg.append(s2h.ok_exit(h.probe(h.WC_NS, "tcp", h.S_EXIT, "8080", "-", "1")))
        time.sleep(1)
    mid = (f"listen ports seen {ports.done()}; service {h.sh('systemctl', 'is-active', 'awg-quick@awg0', check=False).stdout.strip()}"
           f"; events {evs(E, 8)}")
    s.close()
    t1 = time.time()
    back = reach(90)
    res(f"H20: port {h.AWG_PORT} held by a foreign UDP socket; on — after 40 s: {mid}; WireGuard client via exit "
        f"{sum(wg)}/{len(wg)}; port freed — AmneziaWG client at +{back}s (from +{round(t1 - t0, 1)}s); events {evs(E, 4)}; "
        f"leaks {m.leaks()}")


def svc(unit) -> str:
    h = H
    return (h.sh("systemctl", "is-active", unit, check=False).stdout.strip() + "/"
            + h.sh("systemctl", "is-enabled", unit, check=False).stdout.strip())


def ipt(net=None) -> dict:
    """Правила iptables серверов на хосте: сколько с awg0 и awgw0 и сколько MASQUERADE."""
    h = H
    f = h.sh("iptables", "-S", "FORWARD", check=False).stdout
    n = h.sh("iptables", "-t", "nat", "-S", "POSTROUTING", check=False).stdout
    return {"awg0": f.count(" awg0 "), "awgw0": f.count(" awgw0 "), "masq": sum("-s 10." in x and "MASQ" in x for x in n.splitlines())}


def wg_exit():
    return s2h.ok_exit(H.probe(H.WC_NS, "tcp", H.S_EXIT, "8080", "-", "1"))


def h40(E):
    """Ч2а5.03: остановка службы висит без срока (ExecStop спит раньше своей остановки, TimeoutStopSec=infinity) — выключатель
    отвечает за ~10 с, интерфейс и правила прочь, остальное в это время работает, включить снова можно."""
    h = H
    for name, unit, ifc, off, on in (
            ("WireGuard", "awg-router-wg", "awgw0", lambda: E.srv.update_wg({"on": False}), lambda: E.srv.update_wg({"on": True})),
            ("AmneziaWG", "awg-quick@awg0", "awg0", lambda: E.srv.update_server({"awg_on": False}),
             lambda: E.srv.update_server({"awg_on": True}))):
        on()
        E.wake.set()
        up0 = reach(60) if ifc == "awg0" else next((i for i in range(40) if wg_exit() or time.sleep(1)), None)
        cat = h.sh("systemctl", "cat", unit, check=False).stdout
        orig = [x for x in cat.splitlines() if x.startswith("ExecStop=") and x != "ExecStop="]
        dd = f"/etc/systemd/system/{unit}.service.d"
        os.makedirs(dd, exist_ok=True)
        with open(dd + "/zz-hang.conf", "w") as f:
            f.write("[Service]\nExecStop=\nExecStop=/bin/sleep 100003\n" + "\n".join(orig) + "\nTimeoutStopSec=infinity\n")
        h.sh("systemctl", "daemon-reload")
        r0, m = ipt(), h.Mark()
        t0 = time.time()
        try:
            off()
            err = "off"
        except Exception as e:  # noqa: BLE001
            err = f"{type(e).__name__}: {getattr(e, 'msg', e)}"[:200]
        dt = round(time.time() - t0, 1)
        gone = None
        while time.time() - t0 < 40:
            if not os.path.isdir(f"/sys/class/net/{ifc}"):
                gone = round(time.time() - t0, 1)
                break
            time.sleep(0.2)
        time.sleep(1)
        r1, s1 = ipt(), svc(unit)
        hits = sum((awg_probe().startswith("SITE") if ifc == "awg0" else wg_exit()) for _ in range(5))
        other = sum((wg_exit() if ifc == "awg0" else awg_probe().startswith("SITE")) for _ in range(5))
        time.sleep(15)
        os.unlink(dd + "/zz-hang.conf")
        h.sh("systemctl", "daemon-reload")
        ev = evs(E, 6)
        on()
        E.wake.set()
        back = reach(60) if ifc == "awg0" else next((i for i in range(60) if wg_exit() or time.sleep(1)), None)
        time.sleep(8)
        r2 = ipt()
        ok = (up0 is not None and err == "off" and dt < 15 and gone is not None and gone < 20 and r1[ifc] == 0 and hits == 0
              and other > 0 and back is not None and r2 == r0 and m.leaks() == (0, 0))
        res(f"H40 {name}: client before at +{up0}; the stop hangs (own ExecStop after it: {len(orig)}); the switch answered in {dt}s "
            f"({err}); {ifc} gone at +{gone}s; service {s1}; rules before {r0}, off {r1}, on again {r2}; its client reached while off "
            f"{hits}/5, the other server's client {other}/5; on again — client at +{back}s, service {svc(unit)}; leaks {m.leaks()}; "
            f"events {ev} — {'ok' if ok else 'FAIL HANG'}")


def h41(E):
    """Ч6.05 на хосте: сервер выключен и на другом порту — порт из копии ждёт включения, клиент со старым конфигом подключается."""
    from app.api import backup
    h = H
    backup.engine, backup.store = E, E.store

    class Req:
        def __init__(self, body):
            self.body = body

        def json(self, limit=None):
            return self.body
    E.srv.update_server({"awg_on": True})
    E.wake.set()
    was = reach(60)
    b = backup.make_backup()
    for label, on_in_backup in (("on in the backup", True), ("off in the backup", False)):
        E.srv.update_server({"port": h.AWG_PORT + 9})
        time.sleep(6)
        E.srv.update_server({"awg_on": False})
        time.sleep(4)
        b["state"]["settings"]["awg_on"] = on_in_backup
        t0 = time.time()
        try:
            out = backup.restore_backup(Req({"backup": b, "server": True, "server_wg": False, "server_socks": False}))
        except Exception as e:  # noqa: BLE001
            out = {"error": f"{type(e).__name__}: {getattr(e, 'msg', e)}"[:200]}
        dt, mid = round(time.time() - t0, 1), recs()
        if not on_in_backup:
            time.sleep(6)
            off_ok = awg_probe().startswith("SITE") is False
            E.srv.update_server({"awg_on": True})
        else:
            off_ok = True
        E.wake.set()
        t = reach(60)
        time.sleep(3)
        ok = out.get("ok") and "ports" not in out and off_ok and t is not None and lport() == str(h.AWG_PORT) and recs() == "none"
        res(f"H41 {label}: client before {was}; restored in {dt}s { {k: out[k] for k in ('ok', 'restarted', 'ports', 'notes', 'error') if k in out} }; "
            f"record right after {mid}; client with the old config at +{t}s; listen port {lport()}; record {recs()}; events {evs(E, 5)} — "
            f"{'ok' if ok else 'FAIL PORT'}")


def h02(E, ths, path):
    """Обрыв на шагах выключателя AmneziaWG хоста; → (панель, потоки) в конце."""
    from app import system
    from app.engine import Engine
    from app.store import Store
    h = H
    pts = [("off:record", "off", "awg_off_save", None), ("off:disable", "off", None, "disable"),
           ("on:enable", "on", None, "enable")]
    for name, action, fn, word in pts:
        E.srv.update_server({"awg_on": action == "off"})
        E.wake.set()
        time.sleep(12)
        reach(30) if action == "off" else None
        m = h.Mark()
        t0 = time.time()
        w = Watch(lambda: os.path.isdir("/sys/class/net/awg0"), t0)
        got = []
        stop_probe = threading.Event()

        def probes():
            while not stop_probe.is_set():
                got.append((round(time.time() - t0, 2), awg_probe().startswith("SITE")))
                time.sleep(0.3)
        pt = threading.Thread(target=probes, daemon=True)
        pt.start()
        s2h.loop_stop(E, ths)
        sys.stdout.flush()
        pid = os.fork()
        if pid == 0:
            try:
                if fn:
                    orig = getattr(system, fn)
                    setattr(system, fn, lambda *a, **k: (orig(*a, **k), sys.stdout.flush(), os._exit(137)))
                if word:
                    orig_n = system.HostTarget.native

                    def nat(self, cmd, *a, **k):
                        r = orig_n(self, cmd, *a, **k)
                        if word in cmd:
                            sys.stdout.flush()
                            os._exit(137)
                        return r
                    system.HostTarget.native = nat
                E.srv.update_server({"awg_on": action == "on"})
                if action == "on":
                    E.reconcile()
                    E.reconcile()
            except BaseException as e:  # noqa: BLE001
                print(f"child error {e}", flush=True)
                os._exit(3)
            os._exit(0)
        _, st = os.waitpid(pid, 0)
        code = os.waitstatus_to_exitcode(st)
        tk = round(time.time() - t0, 2)
        svc = h.sh("systemctl", "is-enabled", "awg-quick@awg0", check=False).stdout.strip()
        time.sleep(2)
        E = Engine(Store(path))
        ths = s2h.loop_start(E)
        time.sleep(25)
        stop_probe.set()
        pt.join(10)
        spans = w.done()
        import json
        sw = (json.load(open(path)).get("settings") or {}).get("awg_on", True)
        open_hits = [t for t, ok in got if ok and t > tk] if sw is False else []
        res(f"H02 {name}: child exit {code} ({'hit' if code == 137 else 'NOT hit'}) at +{tk}s; service enabled after the "
            f"cut {svc}; switch {sw}; awg0 present spans {spans[:4]}; client reached after the cut while off {len(open_hits)} "
            f"{open_hits[:3]}; now awg0 {os.path.isdir('/sys/class/net/awg0')}, service "
            f"{h.sh('systemctl', 'is-enabled', 'awg-quick@awg0', check=False).stdout.strip()}, record "
            f"{recs()}; leaks {m.leaks()}; events {evs(E, 5)}")
    return E, ths


def main(h, eng, st, passes, wpk, apk, wip, aip, procs) -> None:
    global H
    H = h
    s2h.H = h
    try:
        s2h.socks_setup(eng, st, passes)
    except Exception as e:  # noqa: BLE001
        res(f"H setup crashed: {type(e).__name__}: {e}")
    ths = s2h.loop_start(eng)
    E = eng
    try:
        for name, fn in (("H32", lambda: h32(E)), ("H20", lambda: h20(E)), ("H40", lambda: h40(E)),
                         ("H41", lambda: h41(E))):
            if want(name) or "khost" in ONLY:
                try:
                    fn()
                except Exception as e:  # noqa: BLE001
                    import traceback
                    traceback.print_exc()
                    res(f"{name} crashed: {type(e).__name__}: {e}")
        if want("H02") or "khost" in ONLY:
            try:
                E, ths = h02(E, ths, st.path)
            except Exception as e:  # noqa: BLE001
                import traceback
                traceback.print_exc()
                res(f"H02 crashed: {type(e).__name__}: {e}")
    finally:
        E.stop_ev.set()
        E.wake.set()
