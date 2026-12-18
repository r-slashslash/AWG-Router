"""Проверка Ч, часть 2а4 — копии (2а.08, 2а.21, 2а.22) на настоящей панели стенда (s4c зовёт main): настоящий
api/backup.restore_backup в процессе панели (backup.engine и backup.store — панель стенда), цикл панели и события Docker идут.

g05 (2а4.05): копия 1.27.0 «все выключены» (с файлами серверов) на работающий сервер — сколько после ответа работают AmneziaWG,
WireGuard, SOCKS5 (взгляд на Pid раз в 20 мс), доходят ли их клиенты, мимо выходов.
g06 (2а4.06): копия «как у 1.26.0» (без выключателей, без server_wg и server_socks, без отметок 1.27.0) на сервер, где все
выключены, как после новой установки — какие выключатели после неё, что работает, что сказала панель.
g07 (2а4.07): копия наполовину — обрыв панели (дочерний процесс, os._exit) после состояния, после файлов AmneziaWG, после
WireGuard, после SOCKS5; у копии свой ключ сервера (ключ клиента стенда), у сервера перед восстановлением — другой. Потом новая
панель: что осталось, доходит ли клиент, сказала ли панель; повтор восстановления. Ещё: диск полон на файлах WireGuard (tmpfs
поверх папки сервера), и восстановление одновременно с выключателем AmneziaWG из второго потока.
"""
import copy
import os
import re
import sys
import threading
import time

import s2c
import s3c
import s3k
from s2c import S2, PidWatch, Visits, res

C = None


class Req:
    def __init__(self, body):
        self.body = body

    def json(self, limit=None):
        return self.body


def bind(eng):
    from app.api import backup
    backup.engine, backup.store = eng, eng.store
    return backup


def ev_tail(eng, n=8):
    return [str(e.get("msg"))[:90] for e in list(getattr(eng, "events", []))[-n:]]


def switches(eng):
    st = eng.store.snapshot()
    s = st["settings"]
    return {"awg": s.get("awg_on"), "wg": (s.get("wg") or {}).get("on"), "socks": (s.get("socks") or {}).get("on")}


def all_on(eng, run_input):
    from app import config
    if s3c.policy().startswith("none"):
        run_input()
    for proto in ("awg", "wg", "socks"):
        s3k.settle(eng, proto, True, 60)
    time.sleep(5)
    t, k = s3c.wait_reach(C.CLI_NS, S2, 60)
    res(f"B all on: AmneziaWG client {k} at +{t}s; switches {switches(eng)}; WireGuard {s3c.policy(config.WG_NAME)}, "
        f"SOCKS5 {s3c.policy(config.SOCKS_NAME)}")


def restore(eng, b, server=True, wg=True, sx=True):
    backup = bind(eng)
    body = {"backup": b, "server": server, "server_wg": wg, "server_socks": sx}
    t0 = time.time()
    try:
        out = backup.restore_backup(Req(body))
    except Exception as e:  # noqa: BLE001
        from app.i18n import msg_of
        out = {"error": f"{type(e).__name__}: {msg_of(e) if hasattr(e, 'msg') else e}"[:200]}
    return out, round(time.time() - t0, 2)


def g05(eng, run_input, socks):
    from app import config
    c = C
    port, login, pw = socks
    all_on(eng, run_input)
    b = bind(eng).make_backup()
    s = b["state"]["settings"]
    s["awg_on"] = False
    s.setdefault("wg", {})["on"] = False
    s.setdefault("socks", {})["on"] = False
    by = s3c.Bypass(60)
    t0 = time.time()
    pws = {n: PidWatch(n, t0) for n in (c.NAME, config.WG_NAME, config.SOCKS_NAME)}
    va = Visits(lambda: c.visit(c.CLI_NS, S2), 0.25)
    vw = Visits(lambda: c.visit(c.WCLI_NS, S2), 0.25)
    vs = Visits(lambda: c.socks_get(port, login, pw, S2), 0.25)
    time.sleep(2)
    tr = time.time() - t0
    out, dt = restore(eng, b)
    ta = time.time() - t0
    time.sleep(35)
    spans = {n: w.done() for n, w in pws.items()}
    after = {}
    for nm, v in (("awg", va), ("wg", vw), ("socks", vs)):
        v.stop.set()
        v.th.join(30)
        ok = [round(t - t0, 2) for t, k in v.rows if t - t0 >= ta and k != "fail"]
        after[nm] = f"{len(ok)} answers after the reply, last at +{ok[-1] if ok else '-'}s"
    res(f"B05 all-off backup onto a running server: restore called at +{tr:.2f}s, answered at +{ta:.2f}s ({dt}s): "
        f"{ {k: out[k] for k in out if k in ('ok', 'restarted', 'ports', 'error')} }")
    res(f"B05 running spans from t0: AmneziaWG {spans[c.NAME][:4]}, WireGuard {spans[config.WG_NAME][:4]}, SOCKS5 "
        f"{spans[config.SOCKS_NAME][:4]}; clients {after}")
    res(f"B05 now: switches {switches(eng)}; AmneziaWG {s3c.policy()}, WireGuard {s3c.policy(config.WG_NAME)}, SOCKS5 "
        f"{s3c.policy(config.SOCKS_NAME)}; SOCKS5 port listening [{s2c.listening(port)}]; {s3c.state_line(eng)}")
    res(f"B05 {by.done()}")
    res(f"B05 events {ev_tail(eng)}")


def g06(eng, run_input, socks):
    from app import config
    from app import store as S
    c = C
    all_on(eng, run_input)
    b = bind(eng).make_backup()
    for proto in ("awg", "wg", "socks"):
        s3k.settle(eng, proto, False, 30)
    time.sleep(5)
    res(f"B06 before: switches {switches(eng)} (as after a new install); AmneziaWG {s3c.policy()}, WireGuard "
        f"{s3c.policy(config.WG_NAME)}, SOCKS5 {s3c.policy(config.SOCKS_NAME)}")
    st = b["state"]
    s = st["settings"]
    for k in ("awg_on", "wg", "socks"):
        s.pop(k, None)
    st["upgraded"] = [x for x in st.get("upgraded") or [] if x not in (S.WG_SETTINGS, S.DNS_GONE, S.DNS_SHARED)]
    b.pop("server_wg", None)
    b.pop("server_socks", None)
    b["panel_version"] = "1.26.0"
    out, dt = restore(eng, b, True, False, False)
    t0 = time.time()
    va = Visits(lambda: c.visit(c.CLI_NS, S2), 0.5)
    vw = Visits(lambda: c.visit(c.WCLI_NS, S2), 0.5)
    time.sleep(40)
    ta, fa = va.done(t0)
    tw, fw = vw.done(t0)
    res(f"B06 a 1.26.0-like backup onto all-off: answer ({dt}s) { {k: out[k] for k in out if k in ('ok', 'restarted', 'error')} }; "
        f"switches now {switches(eng)}; AmneziaWG {s3c.policy()}, WireGuard {s3c.policy(config.WG_NAME)}, SOCKS5 "
        f"{s3c.policy(config.SOCKS_NAME)}; clients AmneziaWG {ta} first {fa}, WireGuard {tw} first {fw}")
    res(f"B06 events {ev_tail(eng)}")


def cuts(eng) -> int:
    return sum("ev.restore_cut" in str(getattr(e.get("msg"), "key", e.get("msg"))) for e in list(getattr(eng, "events", [])))


def rotate_key(data, run_input):
    """Ключ сервера — другой (как у другого сервера): клиент стенда (ключ копии) не подключится."""
    c = C
    cf = os.path.join(data, "awg0.conf")
    k2 = c.sh("awg", "genkey").stdout.strip()
    _txt = open(cf).read()        # часть 2а4: прочитать до записи (open "w" обнуляет раньше)
    open(cf, "w").write(re.sub(r"^PrivateKey\s*=.*$", f"PrivateKey = {k2}", _txt, count=1, flags=re.M))
    s3c.sh("docker", "restart", "-t", "2", c.NAME)
    time.sleep(6)
    t, k = s3c.wait_reach(c.CLI_NS, S2, 15)
    return k


def key_now(data):
    m = re.search(r"^PrivateKey\s*=\s*(\S+)", open(os.path.join(data, "awg0.conf")).read(), re.M)
    return C.sh("awg", "pubkey", input=m.group(1) + "\n").stdout.strip()[:8]


def g07(eng, ths, data, run_input, socks):
    from app import config
    c = C
    path = os.path.join(data, "state.json")
    all_on(eng, run_input)
    b = bind(eng).make_backup()
    k1 = key_now(data)
    points = (("after-state", "traffic"), ("after-awg", "ev.restored_server"), ("after-wg", "ev.restored_wg"),
              ("after-socks", "ev.restored_socks"))
    E = eng
    for label, where in points:
        got = rotate_key(data, run_input)
        k2 = key_now(data)
        res(f"B07 {label}: before — server key {k2} (backup's {k1}); the stand's client {got} (must be fail)")
        s3k.stop(E, ths)
        sys.stdout.flush()
        pid = os.fork()
        if pid == 0:
            try:
                backup = bind(E)
                if where == "traffic":
                    orig = E.traffic.replace

                    def tr(*a, **k):
                        sys.stdout.flush()
                        os._exit(137)
                    E.traffic.replace = tr
                    _ = orig
                else:
                    orig_ev = E.event

                    def ev(level, msg, *a, **k):
                        if where in str(getattr(msg, "key", msg)):
                            sys.stdout.flush()
                            os._exit(137)
                        return orig_ev(level, msg, *a, **k)
                    E.event = ev
                backup.restore_backup(Req({"backup": copy.deepcopy(b), "server": True, "server_wg": True,
                                           "server_socks": True}))
                sys.stdout.flush()
                os._exit(0)
            except BaseException as e:  # noqa: BLE001
                print(f"  child error {type(e).__name__}: {e}")
                sys.stdout.flush()
                os._exit(3)
        _, status = os.waitpid(pid, 0)
        code = os.waitstatus_to_exitcode(status)
        E, ths = s3k.new_engine(path)
        time.sleep(30)
        t, k = s3c.wait_reach(c.CLI_NS, S2, 30)
        res(f"B07 {label}: child exit {code} ({'cut' if code == 137 else 'NOT cut'}); new panel — server key {key_now(data)}; "
            f"client {k} at +{t}s; switches {switches(E)}; AmneziaWG {s3c.policy()}, WireGuard "
            f"{s3c.policy(config.WG_NAME)}, SOCKS5 {s3c.policy(config.SOCKS_NAME)}; events {ev_tail(E, 6)}")
        n = cuts(E)
        E.restore_cut()             # второй запуск панели: повторять нечего
        res(f"B07 {label}: said about the cut {n} times, a second start says {cuts(E) - n}; the mark is "
            f"{'left' if E.store.restore_left() else 'gone'} — {'ok' if n == 1 and cuts(E) == 1 else 'FAIL CUT-SAID'}")
        out, dt = restore(E, copy.deepcopy(b))
        time.sleep(8)
        t, k = s3c.wait_reach(c.CLI_NS, S2, 40)
        res(f"B07 {label}: restore again ({dt}s) { {x: out[x] for x in out if x in ('ok', 'restarted', 'error')} } — key "
            f"{key_now(data)}; client {k} at +{t}s")
    # диск полон на файлах WireGuard: tmpfs поверх его папки (вход держит свою — смонтирована раньше)
    hd = config.WG_HOST_DIR
    rotate_key(data, run_input)
    s3c.sh("mount", "-t", "tmpfs", "-o", "size=4k", "tmpfs", hd)
    s3c.sh("dd", "if=/dev/zero", f"of={hd}/fill", "bs=4096", "count=2")
    out, dt = restore(E, copy.deepcopy(b))
    time.sleep(5)
    s3c.sh("umount", hd)
    time.sleep(20)
    t, k = s3c.wait_reach(c.CLI_NS, S2, 30)
    tw, kw = s3c.wait_reach(c.WCLI_NS, S2, 20)
    res(f"B07 disk full on WireGuard's files: answer ({dt}s) {out}; key now {key_now(data)}; AmneziaWG client {k}; "
        f"WireGuard client {kw}; switches {switches(E)}; events {ev_tail(E, 6)}")
    res(f"B07 disk full: the mark is {'left' if E.store.restore_left() else 'gone'}; leftovers in WireGuard's folder "
        f"{[x for x in os.listdir(hd) if 'tmp' in x or 'new' in x]}; restore_cut said {cuts(E)} times in all")
    out, dt = restore(E, copy.deepcopy(b))
    time.sleep(10)
    t, k = s3c.wait_reach(c.CLI_NS, S2, 30)
    tw, kw = s3c.wait_reach(c.WCLI_NS, S2, 20)
    res(f"B07 disk full — restore again: { {x: out[x] for x in out if x in ('ok', 'error')} }; AmneziaWG {k}, WireGuard {kw}")
    # восстановление и выключатель AmneziaWG одновременно (копия — «включён», выключатель — «выключить»)
    r = {}
    th = threading.Thread(target=lambda: r.__setitem__("restore", restore(E, copy.deepcopy(b))[0]), daemon=True)
    th.start()
    time.sleep(0.05)
    try:
        r["switch"] = E.srv.update_server({"awg_on": False}).get("awg_on")
    except Exception as e:  # noqa: BLE001
        r["switch"] = f"{type(e).__name__}: {e}"[:120]
    th.join(120)
    E.wake.set()
    time.sleep(15)
    sw = switches(E)
    run = s3c.policy()
    ok = (sw["awg"] is False) == ("run" not in run)
    res(f"B07 restore and the AmneziaWG switch at once: restore { {x: (r.get('restore') or {}).get(x) for x in ('ok', 'error')} }, "
        f"switch answer {r.get('switch')}; now switch {sw['awg']}, input {run} — "
        f"{'consistent' if ok else 'FAIL B-RACE the switch and the server disagree'}; record "
        f"{s2c.recs()}")
    return E, ths


def conts() -> str:
    """Контейнеры входа: имя, состояние, политика, порт."""
    from app import system
    out = []
    for n in sorted(x for x in system.docker_containers() if x.startswith(C.NAME)):
        i = system.docker_get(f"/containers/{n}/json") or {}
        out.append(f"{n}:{(i.get('State') or {}).get('Status')}/"
                   f"{((i.get('HostConfig') or {}).get('RestartPolicy') or {}).get('Name')}/{sorted(system._udp_ports(i))}")
    return " ".join(out) or "none"


def conf_port(data) -> int:
    m = re.search(r"^ListenPort\s*=\s*(\d+)", open(os.path.join(data, "awg0.conf")).read(), re.M)
    return int(m.group(1)) if m else 0


def client_port(data, p):
    """Клиент стенда — на порт p (его файл и живой туннель)."""
    c = C
    m = re.search(r"^PrivateKey\s*=\s*(\S+)", open(os.path.join(data, "awg0.conf")).read(), re.M)
    spub = c.sh("awg", "pubkey", input=m.group(1) + "\n").stdout.strip()
    rf = c.RECONNECT[c.CLI_NS][-1]
    _txt = open(rf).read()
    open(rf, "w").write(re.sub(r"^Endpoint\s*=.*$", f"Endpoint = {c.CLI_HOST}:{p}", _txt, flags=re.M))
    s3c.sh(*s2c.ns_cmd(c.CLI_NS, "awg", "set", "awgc", "peer", spub, "endpoint", f"{c.CLI_HOST}:{p}"))


def g09(eng, ths, data, run_input, socks):
    """Исправления, часть 8 (Ч6.05): порт из копии у своего контейнера — работающего, выключенного, занятый порт, остановленный
    командой Docker. Клиент — со старым конфигом (порт копии)."""
    c = C
    p0, p1 = c.R_PORT, c.R_PORT + 7
    all_on(eng, run_input)
    b = bind(eng).make_backup()
    b["state"]["settings"]["awg_on"] = True
    off = copy.deepcopy(b)
    off["state"]["settings"]["awg_on"] = False

    def moved(on=True):
        if conf_port(data) != p1:
            eng.srv.update_server({"port": p1})
            time.sleep(6)
        client_port(data, p1)
        s3k.settle(eng, "awg", on, 40)
        client_port(data, p0)
        t, k = s3c.wait_reach(c.CLI_NS, S2, 10)
        return k

    def say(label, out, dt, ok, extra=""):
        res(f"B09 {label}: answer ({dt}s) { {x: out[x] for x in ('ok', 'restarted', 'ports', 'notes', 'error') if x in out} }; "
            f"config port {conf_port(data)}; containers {conts()}; record {s2c.recs()}; {extra}; events {ev_tail(eng, 4)} — "
            f"{'ok' if ok else 'FAIL PORT'}")

    was = moved()
    out, dt = restore(eng, copy.deepcopy(b), True, False, False)
    t, k = s3c.wait_reach(c.CLI_NS, S2, 40)
    say("running, another port", out, dt, was == "fail" and k != "fail" and conf_port(data) == p0 and "ports" not in out
        and "notes" not in out, f"old config before {was}, after {k} at +{t}s")

    was = moved(False)
    out, dt = restore(eng, copy.deepcopy(b), True, False, False)
    t, k = s3c.wait_reach(c.CLI_NS, S2, 60)
    time.sleep(5)
    say("switched off here, on in the backup", out, dt, was == "fail" and k != "fail" and conf_port(data) == p0
        and "ports" not in out, f"old config before {was}, after {k} at +{t}s")

    was = moved(False)
    out, dt = restore(eng, copy.deepcopy(off), True, False, False)
    time.sleep(8)
    t, k = s3c.wait_reach(c.CLI_NS, S2, 8)
    say("switched off here and in the backup", out, dt, k == "fail" and conf_port(data) == p0 and "run" not in s3c.policy()
        and "ports" not in out, f"client while off {k}")
    s3k.settle(eng, "awg", True, 60)
    t, k = s3c.wait_reach(c.CLI_NS, S2, 60)
    time.sleep(5)
    say("then switched on", {}, 0, k != "fail" and conf_port(data) == p0, f"old config {k} at +{t}s")

    # включение не выходит: порт копии занял кто-то уже после восстановления — сервер из копии на прежнем порту
    import socket
    was = moved(False)
    out, dt = restore(eng, copy.deepcopy(off), True, False, False)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", p0))
    client_port(data, p1)
    s3k.settle(eng, "awg", True, 60)
    t, k = s3c.wait_reach(c.CLI_NS, S2, 40)
    time.sleep(5)
    say("off in both, the port taken before the switch-on", out, dt, k != "fail" and conf_port(data) == p1,
        f"client on the old port of this server {k} at +{t}s")

    # занят до восстановления — нынешний порт и слова в ответе
    was = moved()
    out, dt = restore(eng, copy.deepcopy(b), True, False, False)
    client_port(data, p1)
    t, k = s3c.wait_reach(c.CLI_NS, S2, 40)
    say("the port is taken here", out, dt, k != "fail" and conf_port(data) == p1 and len(out.get("notes") or []) == 1
        and not (out.get("ports") or [{}])[0].get("kept"), f"client on {p1} {k} at +{t}s")
    s.close()

    # остановлен командой Docker: сам не запускается, порт не взят — словами; `docker start` — сервер из копии на прежнем порту
    moved()
    s3c.sh("docker", "stop", "-t", "2", c.NAME)
    time.sleep(12)
    out, dt = restore(eng, copy.deepcopy(b), True, False, False)
    s3c.sh("docker", "start", c.NAME)
    client_port(data, p1)
    t, k = s3c.wait_reach(c.CLI_NS, S2, 40)
    say("stopped by a Docker command", out, dt, k != "fail" and conf_port(data) == p1
        and (out.get("ports") or [{}])[0].get("kept") is True, f"client after docker start {k} at +{t}s")
    return eng, ths


def g10(eng, ths, data, run_input):
    """Проверка Ш, часть 3: ворота порта без срока — кто их снимает на каждом запуске контейнера НЕ панелью и когда Docker не ответил панели на её
    собственный запуск. Итог каждого случая — через сколько клиент снова ходит, что в воротах через 45 с; мимо выходов — Bypass."""
    from app import system
    c = C
    orig = system.docker_api

    def case(kind, label, do, secs=45, want_back=True):
        bp = s3c.Bypass(secs + 8)
        t0 = time.time()
        ev0 = len(getattr(eng, "events", []))
        do()
        td = round(time.time() - t0, 1)
        t, k = s3c.wait_reach(c.CLI_NS, S2, secs)
        left = max(0, secs - (time.time() - t0))
        time.sleep(left)
        g = s2c.gate_elems()
        run = s3c.policy(c.NAME)
        bad = (not str(k).startswith(("SITE", "up", "ttl")) and k == "fail" or k in (None, "-")) and want_back
        res(f"G10 {kind}: {label}: took {td}s; the AmneziaWG client {k} at +{t}s after it; gates at the end [{g}]; container {run}; events "
            f"{[str(e.get('msg'))[:70] for e in list(eng.events)[ev0:]][-4:]}; {bp.done()} {'FAIL G10-NOT-BACK' if bad else ''}")

    def again(kind):
        """Прошлый случай оставил контейнер остановленным (docker kill — «остановлен командой Docker»: панель его не поднимает): запустить и дождаться."""
        if "run" not in str(s3c.policy(c.NAME)):
            sh_("docker", "start", c.NAME)
        t, k = s3c.wait_reach(c.CLI_NS, S2, 60)
        time.sleep(12)
        res(f"G10 {kind}: before the next case: client {k} at +{t}s; {s3c.policy(c.NAME)}; gates [{s2c.gate_elems()}]")

    def crash():
        """Настоящее падение: главный процесс контейнера убит с хоста, Docker об этом не просили."""
        import os
        import signal
        pid = int(sh_("docker", "inspect", "-f", "{{.State.Pid}}", c.NAME).stdout.strip() or 0)
        if pid > 1:
            os.kill(pid, signal.SIGKILL)

    def docker(*a):
        return lambda: sh_(*a)

    def sh_(*a):
        return s3c.sh(*a)

    def restart_dockerd():
        sh_("systemctl", "restart", "docker")

    def lost_answer(after):
        """Docker не ответил на «start» панели: after — запуск всё же случился (ответ потерян), иначе — не случился."""
        def w(method, path, *a, **k):
            if method == "POST" and path.endswith("/start") and c.NAME in path:
                if after:
                    orig(method, path, *a, **k)
                system.docker_api = orig
                raise TimeoutError("timed out")
            return orig(method, path, *a, **k)
        return w

    def off_on(after):
        s3k.settle(eng, "awg", False)
        time.sleep(3)
        system.docker_api = lost_answer(after)
        try:
            eng.srv.update_server({"awg_on": True})
        except Exception as e:  # noqa: BLE001
            res(f"G10 the switch answered: {type(e).__name__}: {str(e)[:160]}")
        eng.wake.set()
        time.sleep(1)
    for kind in ("own", "app"):
        run_input(app=True) if kind == "app" else run_input()
        s3k.settle(eng, "awg", True)
        time.sleep(5)
        t, k = s3c.wait_reach(c.CLI_NS, S2, 60)
        res(f"G10 {kind}: ready: client {k} at +{t}s; gates [{s2c.gate_elems()}]; {s3c.policy(c.NAME)}")
        case(kind, "a real crash (the main process killed from the host)", crash, secs=75)
        again(kind)
        case(kind, "docker pause 25 s, unpause", lambda: (sh_("docker", "pause", c.NAME), time.sleep(25), sh_("docker", "unpause", c.NAME)), secs=60)
        again(kind)
        case(kind, "systemctl restart docker while it runs", restart_dockerd, secs=100)
        again(kind)
        case(kind, "docker kill, then docker start 8 s later", lambda: (sh_("docker", "kill", c.NAME), time.sleep(8), sh_("docker", "start", c.NAME)), secs=60)
        again(kind)
        system.docker_api = orig
        # выключен, и кто-то запустил его руками; потом порт занимает чужая программа; потом включают
        s3k.settle(eng, "awg", False)
        time.sleep(12)
        res(f"G10 {kind}: switched off: gates [{s2c.gate_elems()}]")
        bp = s3c.Bypass(40)
        sh_("docker", "start", c.NAME)
        t, k = s3c.wait_reach(c.CLI_NS, S2, 15)
        time.sleep(20)
        res(f"G10 {kind}: switched off, started by hand: the client {k}; gates [{s2c.gate_elems()}]; {s3c.policy(c.NAME)}; {bp.done()}")
        import socket
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            u.bind(("0.0.0.0", c.R_PORT))
            eng.wake.set()
            time.sleep(15)
            res(f"G10 {kind}: the port of the switched-off server is taken by another program: gates [{s2c.gate_elems()}]")
        except OSError as e:
            res(f"G10 {kind}: the port can't be taken: {e}")
        u.close()
        eng.wake.set()
        time.sleep(14)
        res(f"G10 {kind}: the other program is gone: gates [{s2c.gate_elems()}]")
        case(kind, "switched on again", lambda: s3k.settle(eng, "awg", True), secs=60)
        s2c.loop_stop(eng, ths)
        ths[:] = s2c.loop_start(eng)
    return eng, ths


def g11(eng, ths, data, run_input):
    """Проверка Ш, часть 3: контейнер AmneziaWG включён, но не запускается (его порт занят после перезапуска Docker), — что у клиентов WireGuard и SOCKS5
    через выход, что говорит панель, и возвращается ли всё само, когда порт освободился."""
    import socket
    c = C

    def look(label, secs, every=8):
        t0, seen = time.time(), []
        ev0 = len(eng.events)
        while time.time() - t0 < secs:
            w = c.visit(c.WCLI_NS, S2)
            a = c.visit(c.CLI_NS, S2)
            t = eng.target
            seen.append(f"+{time.time() - t0:.0f}s AmneziaWG {s3c.policy(c.NAME)} client {s3c.kind_of(a)} | WireGuard client {s3c.kind_of(w)} | target "
                        f"{type(t).__name__ if t else None} error {str(eng.target_error)[:60]} exits {[r.state for r in eng.rt.values()]} servers {getattr(eng, 'servers', None)}")
            c.reconnect(c.WCLI_NS)
            time.sleep(max(0, every - 2))
        for s in seen:
            res(f"G11 {label}: {s}")
        res(f"G11 {label}: events {[str(e.get('msg'))[:90] for e in list(eng.events)[ev0:]]}; gates [{s2c.gate_elems()}]")
    run_input()
    s3k.settle(eng, "awg", True)
    time.sleep(8)
    look("before", 8)
    s3c.sh("systemctl", "stop", "docker.socket", "docker.service")
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for _ in range(40):
        try:
            u.bind(("0.0.0.0", c.R_PORT))
            break
        except OSError:
            time.sleep(0.25)
    res(f"G11 the port {c.R_PORT} is held by another program: {u.getsockname()}")
    s3c.sh("systemctl", "start", "docker.socket", "docker.service")
    bp = s3c.Bypass(112)
    look("Docker is back, the port is taken", 100)
    res(f"G11 the port is taken: {bp.done()}")
    u.close()
    look("the port is free again", 100)
    s3c.sh("docker", "start", c.NAME)
    look("docker start by hand", 24)
    return eng, ths


def main(c, eng, ths, data, run_input, socks, group):
    global C
    C = c
    s3k.C = c
    if group == "g05":
        g05(eng, run_input, socks)
    elif group == "g06":
        g06(eng, run_input, socks)
    elif group == "g07":
        eng, ths = g07(eng, ths, data, run_input, socks)
    elif group == "g10":
        eng, ths = g10(eng, ths, data, run_input)
    elif group == "g11":
        eng, ths = g11(eng, ths, data, run_input)
    elif group == "g09":
        eng, ths = g09(eng, ths, data, run_input, socks)
    return eng, ths
