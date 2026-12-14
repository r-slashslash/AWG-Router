"""Проверка Ч, часть 2а3 — 2а3.02 (2а.04 и возврат оборванной смены порта из 2а.12): обрыв панели на каждом шаге выключателя.

Обрыв настоящий: шаг идёт в дочернем процессе (os.fork при остановленном цикле панели), крючок на нужном шаге зовёт
os._exit(137) — ни finally, ни снятия замков, ни ответа API. Потом «панель запустилась снова» — новый Engine на тех же файлах
(state.json, awg-off.json, data/) со своим циклом и событиями Docker. Вид «docker» — между обрывом и новой панелью
`systemctl restart docker` и 20 с без панели (как перезагрузка без неё); вид «long» — панели нет 40 с (срок ворот — 30 с).

Что считается: выключенный (по выключателю в state.json после обрыва) не принял клиента ни разу — пробы его клиента к SITE2
(через выход) с момента, когда новая панель увидела выключатель; Pid входа раз в 20 мс; мимо выходов — SITE2 TTL 62 и UDP,
SITE3 за мёртвым выходом; итог сходится к выключателю за проход новой панели; включённый — его клиент доходит.
"""
import os
import sys
import time

import s2c
import s3c
from s2c import S2, PidWatch, Visits, gate_elems, res
from s3c import Bypass, policy, sh, state_line, wait_reach

C = None
NEWP_OFF = 7
NEWP_APP = 9


def _api_hook(substr, name, after):
    from app import system
    orig = system.docker_api

    def w(method, path, *a, **k):
        hit = substr in path and (name is None or name in path)
        if hit and not after:
            sys.stdout.flush()
            os._exit(137)
        r = orig(method, path, *a, **k)
        if hit:
            sys.stdout.flush()
            os._exit(137)
        return r
    system.docker_api = w


def _fn_hook(fname, after):
    from app import system
    orig = getattr(system, fname)

    def w(*a, **k):
        if not after:
            sys.stdout.flush()
            os._exit(137)
        r = orig(*a, **k)
        sys.stdout.flush()
        os._exit(137)
        return r
    setattr(system, fname, w)


def child(eng, action, hook):
    """Дочерний процесс: крючок, действие, конец. Код выхода: 137 — оборвали на шаге, 0 — шаг не встретился, 3 — ошибка."""
    try:
        kind = hook[0]
        if kind in ("before_api", "after_api"):
            _api_hook(hook[1], hook[2] if len(hook) > 2 else C.NAME, kind == "after_api")
        elif kind in ("before_fn", "after_fn"):
            _fn_hook(hook[1], kind == "after_fn")
        elif kind == "before_eng":
            setattr(eng, hook[1], lambda *a, **k: (sys.stdout.flush(), os._exit(137)))
        if action == "off":
            eng.srv.update_server({"awg_on": False})
        elif action == "on":
            eng.srv.update_server({"awg_on": True})
            eng.reconcile()
        elif action == "apport":            # проверка Ч, часть 2а5 (остаток 2а.12): смена порта включённого входа приложения
            eng.srv.update_server({"port": C.R_PORT + NEWP_APP, "confirm": True})
            eng.reconcile()
        elif action == "onport":
            eng.srv.update_server({"awg_on": True})
            eng.reconcile()
        elif action == "wgoff":
            eng.srv.update_wg({"on": False})
        elif action == "wgon":
            eng.srv.update_wg({"on": True})
            eng.reconcile()
        elif action == "soff":
            eng.srv.update_socks({"on": False})
        elif action == "son":
            eng.srv.update_socks({"on": True})
            eng.reconcile()
            eng.reconcile()
    except BaseException as e:  # noqa: BLE001
        print(f"child error {type(e).__name__}: {e}", flush=True)
        os._exit(3)
    sys.stdout.flush()
    os._exit(0)


def new_engine(path):
    from app.engine import Engine
    from app.store import Store
    e = Engine(Store(path))
    return e, s2c.loop_start(e)


def stop(eng, ths):
    eng.stop_ev.set()
    eng.wake.set()
    for i, th in enumerate(ths):
        th.join(15 if i == 0 else 0.2)          # поток событий ждёт чтения из Docker — он будит только wake


def settle(E, proto, on, secs=60):
    """Довести выключатель proto до on на работающей панели E и дождаться, что его клиент ходит (или нет)."""
    if proto == "awg":
        E.srv.update_server({"awg_on": on})
    elif proto == "wg":
        E.srv.update_wg({"on": on})
    else:
        E.srv.update_socks({"on": on})
    E.wake.set()
    if on and proto in ("awg", "wg"):
        return wait_reach(C.CLI_NS if proto == "awg" else C.WCLI_NS, S2, secs)
    time.sleep(5)
    return None, "-"


def sw_now(path):
    import json
    st = json.load(open(path))
    s = st.get("settings") or {}
    return {"awg": s.get("awg_on", True) is not False,
            "wg": (s.get("wg") or {}).get("on", True) is not False,
            "socks": (s.get("socks") or {}).get("on", False) is True}


def run_point(E, ths, path, run_input, point, action, hook, pre, variant, watch_name, socks):
    """Одна точка: подготовка на живой панели, обрыв в дочернем процессе, (перезапуск Docker), новая панель, итог."""
    from app import system
    c = C
    port, login, pw = socks
    pre()
    s0 = sw_now(path)
    by = Bypass(75 if variant != "plain" else 55)
    va = Visits(lambda: c.visit(c.CLI_NS, S2), 0.25)
    vw = Visits(lambda: c.visit(c.WCLI_NS, S2), 0.5)
    vs = Visits(lambda: c.socks_get(port, login, pw, S2), 0.5) if port else None
    t0 = time.time()
    pwatch = PidWatch(watch_name, t0)
    stop(E, ths)
    sys.stdout.flush()
    pid = os.fork()
    if pid == 0:
        child(E, action, hook)
    _, status = os.waitpid(pid, 0)
    code = os.waitstatus_to_exitcode(status)
    tk = round(time.time() - t0, 2)
    s1 = sw_now(path)
    rec = system.awg_off_load()
    pol = policy(c.NAME)
    if variant == "docker":
        sh("systemctl", "restart", "docker")
        time.sleep(20)
    elif variant == "long":
        time.sleep(40)
    else:
        time.sleep(2)
    tn = round(time.time() - t0, 2)
    gates_before = gate_elems()
    E2, ths2 = new_engine(path)
    time.sleep(25)
    E2.wake.set()
    time.sleep(10)
    spans = pwatch.done()
    ta, fa = va.done(t0)
    tw, fw = vw.done(t0)
    tsx = vs.done(t0)[0] if vs else {}
    rows = [(round(t - t0, 2), k) for t, k in va.rows if t >= t0]
    s2 = sw_now(path)
    # клиент выключенного протокола (по выключателю после обрыва) — его пробы «через выход» после обрыва
    awg_off_hits = [t for t, k in rows if k != "fail" and t > tk] if not s1["awg"] else []
    res(f"K02 {point} [{variant}]: child exit {code} at +{tk}s ({'hit' if code == 137 else 'NOT hit'}); switches before "
        f"{s0} after the cut {s1}; record after the cut {rec or 'none'}; policy {pol}; new panel at +{tn}s")
    res(f"K02 {point} [{variant}]: {watch_name} running spans {spans[:5]}; AmneziaWG client {ta} first {fa}; "
        f"AmneziaWG client reached while its switch was off {len(awg_off_hits)} times {awg_off_hits[:3]}; WireGuard client "
        f"{tw}; SOCKS5 user {tsx}; gates before the new panel {gates_before}, now {gate_elems()}")
    res(f"K02 {point} [{variant}]: converged — switches {s2}; policy {policy(c.NAME)}; record "
        f"{system.awg_off_load() or 'none'}; {state_line(E2)}")
    res(f"K02 {point} [{variant}]: {by.done()}")
    evs = [str(e.get("msg"))[:80] for e in list(getattr(E2, "events", []))[-8:]]
    res(f"K02 {point} [{variant}]: events {evs}")
    return E2, ths2


def main(c, eng, ths, path, run_input, data, socks, group):
    """eng — работающая панель (цикл и события идут); → панель, которая работает в конце."""
    from app import config
    global C
    C = c
    s3c.C = c
    E = eng
    newp = c.R_PORT + NEWP_OFF

    def own_on():
        if (s3c.policy().startswith("none")) or "own" != open(os.path.join(data, ".ch3kind")).read():
            run_input()
            open(os.path.join(data, ".ch3kind"), "w").write("own")
        settle(E, "awg", True)

    def own_off():
        own_on()
        settle(E, "awg", False)

    import re
    m = re.search(r"^PrivateKey\s*=\s*(\S+)", open(os.path.join(data, "awg0.conf")).read(), re.M)
    spub = c.sh("awg", "pubkey", input=m.group(1) + "\n").stdout.strip()
    rf = c.RECONNECT[c.CLI_NS][-1]

    def client_port(p):
        sh(*s2c.ns_cmd(c.CLI_NS, "awg", "set", "awgc", "peer", spub, "endpoint", f"{c.CLI_HOST}:{p}"))
        _txt = open(rf).read()        # часть 2а4: прочитать до записи (open "w" обнуляет раньше)
        open(rf, "w").write(re.sub(r"^Endpoint\s*=.*$", f"Endpoint = {c.CLI_HOST}:{p}", _txt, flags=re.M))

    def own_off_newport():
        # каждый раз с порта стенда: конфиг на диске — прежний порт, свой вход заново, клиент — на прежний
        cf = os.path.join(data, "awg0.conf")
        _txt = open(cf).read()        # часть 2а4: прочитать до записи (open "w" обнуляет раньше)
        open(cf, "w").write(re.sub(r"^ListenPort\s*=.*$", f"ListenPort = {c.R_PORT}", _txt, flags=re.M))
        client_port(c.R_PORT)
        run_input()
        open(os.path.join(data, ".ch3kind"), "w").write("own")
        settle(E, "awg", True)
        settle(E, "awg", False)
        E.srv.update_server({"port": newp})       # выключенному — на диск; включение пересоздаст контейнер
        client_port(newp)
        E.wake.set()
        time.sleep(3)

    def app_on():
        if "app" not in open(os.path.join(data, ".ch3kind")).read():
            run_input(app=True)
            open(os.path.join(data, ".ch3kind"), "w").write("app")
        settle(E, "awg", True)

    def app_off():
        app_on()
        settle(E, "awg", False)

    def app_on_newp():                  # 2а5: вход приложения включён на порту стенда, клиент — уже на новом порту
        app_on()
        client_port(c.R_PORT + NEWP_APP)
        time.sleep(2)

    def wg_on():
        settle(E, "wg", True)

    def wg_off():
        settle(E, "wg", False)

    def s_on():
        settle(E, "socks", True)

    def s_off():
        settle(E, "socks", False)

    open(os.path.join(data, ".ch3kind"), "w").write("own")
    WG, SK = config.WG_NAME, config.SOCKS_NAME
    pts = {
        "kawg": [
            ("off-own:state", "off", ("before_fn", "awg_switch_off_container"), own_on, ["plain"]),
            ("off-own:record", "off", ("after_fn", "awg_off_save"), own_on, ["plain"]),
            ("off-own:guard", "off", ("before_api", "/update"), own_on, ["plain", "docker"]),
            ("off-own:policy", "off", ("after_api", "/update"), own_on, ["plain", "docker"]),
            ("off-own:stop", "off", ("after_api", "/stop"), own_on, ["plain"]),
            ("on-own:policy", "on", ("after_api", "/update"), own_off, ["plain", "docker"]),
            ("on-own:start", "on", ("after_api", "/start"), own_off, ["plain"]),
            ("on-own:drop", "on", ("after_fn", "awg_off_drop"), own_off, ["plain"]),
            ("port-own:rename", "onport", ("after_api", "/rename"), own_off_newport, ["plain", "docker"]),
            ("port-own:create", "onport", ("after_api", "/containers/create"), own_off_newport, ["plain", "docker"]),
            ("port-own:start", "onport", ("after_api", "/start"), own_off_newport, ["plain"]),
        ],
        "kapp": [
            ("off-app:record", "off", ("after_fn", "awg_off_save"), app_on, ["plain"]),
            ("off-app:autostart", "off", ("after_fn", "app_autostart_off"), app_on, ["plain", "docker"]),
            ("off-app:stop", "off", ("after_api", "/stop"), app_on, ["plain", "docker"]),
            ("on-app:gate", "on", ("after_fn", "gate_close"), app_off, ["plain", "docker"]),
            ("on-app:start", "on", ("after_api", "/start"), app_off, ["plain", "long"]),
        ],
        "kport": [
            ("port-app:start", "apport", ("after_api", "/start"), app_on_newp, ["long"]),
        ],
        "kwgs": [
            ("wg-off:state", "wgoff", ("before_eng", "_sync_wg_input"), wg_on, ["plain", "docker"]),
            ("wg-off:stop", "wgoff", ("after_api", "/stop", WG), wg_on, ["plain", "docker"]),
            ("wg-on:start", "wgon", ("after_api", "/start", WG), wg_off, ["plain", "long"]),
            ("socks-off:state", "soff", ("before_eng", "_sync_socks_input"), s_on, ["plain", "docker"]),
            ("socks-off:stop", "soff", ("after_api", "/stop", SK), s_on, ["plain"]),
            ("socks-on:start", "son", ("after_api", "/start", SK), s_off, ["plain", "long"]),
        ],
    }[group]
    for point, action, hook, pre, variants in pts:
        for v in variants:
            if s3c.ONLY and not any(point.startswith(x) or x == group for x in s3c.ONLY):
                continue
            watch = WG if action.startswith("wg") else SK if action[0] == "s" else c.NAME
            try:
                E, ths = run_point(E, ths, path, run_input, point, action, hook, pre, v, watch, socks)
            except Exception as e:  # noqa: BLE001
                import traceback
                traceback.print_exc()
                res(f"K02 {point} [{v}] crashed: {type(e).__name__}: {e}")
                try:
                    E2, ths2 = new_engine(path)
                    E, ths = E2, ths2
                except Exception as e2:  # noqa: BLE001
                    res(f"K02 new panel failed: {e2}")
                    return E, ths
    return E, ths
