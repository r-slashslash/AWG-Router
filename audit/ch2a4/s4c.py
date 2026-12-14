"""Проверка Ч, часть 2а4 — сценарии режима контейнера на обвязке container_e2e.py router (ce.py зовёт main после входа
WireGuard и его клиента). Помощники — стендов частей 2а2 (s2c: SITE2 через работающий выход, TTL 62, поток UDP, пробы,
взгляд на Pid) и 2а3 (s3c: SITE3 и его счётчики по пути, K19; s3k: настоящий обрыв панели дочерним процессом).

2а4.01 (в начале каждого задания): у стенда 2а3 правило «SITE3 → мёртвый выход» не действовало — список собирает цикл
списков. Здесь список — refresh_lists, проверка, что адрес SITE3 в правилах маршрутизатора, и что SITE3 молчит; контроль
прибора — резерв мёртвого выхода «Напрямую» (так задумано: лежащий выход — резерв): ответы SITE3 и счётчик «не через выход»
должны появиться, после «Блокировать» — снова ноль.
g02 (2а4.02): точка on-app:start [long] части 2а3 (Ч2а3.03) с записью пути раз в 0,5 с — почему на veth окна нет.
g03a/b/c (2а4.03): C19 на чистой машине (тот же порт / другой порт, конфиг на месте / другой порт, копия папки) с видом
клиента (awg show, ip route get, живость amneziawg-go) и конфигом входа в миг guard_closed.
g08: E05 и E06 части 2а3 заново (у неё стенд обнулял конфиг входа).
g04 (2а4.04): обрыв включения с новым портом (rename, create, start) и панели нет 75 с (RECOVER_AFTER = 60 с), с
перезапуском Docker — тоже; потом клиент на новом и на прежнем порту.
Итог — строки «RESULT …».
"""
import os
import re
import subprocess
import sys
import threading
import time

import s2c
import s3c
from s2c import S2, gate_elems, res

ONLY = [x for x in os.environ.get("CH2A4_ONLY", "").split(",") if x]
C = None
S3 = s3c.S3


def sh(*cmd, **kw):
    kw.setdefault("check", False)
    return C.sh(*cmd, **kw)


def s3_answers(ns, secs, dt=0.5) -> dict:
    """Пробы SITE3 (у него свой http) из сети клиента: сколько ответов за secs."""
    n = ok = 0
    end = time.time() + secs
    while time.time() < end:
        n += 1
        ok += C.visit(ns, S3).startswith("SITE3")
        time.sleep(dt)
    return {"tries": n, "answers": ok}


def router_has_s3() -> int:
    from app import config
    p = sh("docker", "exec", config.ROUTER_NAME, "nft", "list", "ruleset")
    return (p.stdout or "").count(S3)


def fix_site3(eng):
    """2а4.01: список SITE3 собран, правило действует, прибор ловит заведомое «Напрямую»."""
    from app.engine import tunnels
    procs = [subprocess.Popen(["ip", "netns", "exec", C.SITE_NS, sys.executable,
                               os.path.join(C.ROOT, "tests", "e2e_servers.py"), "http", "SITE3", S3])]
    time.sleep(1)
    before = router_has_s3()
    eng.refresh_lists(False, ["ch3dead"])
    eng.applied_hash = None
    eng.wake.set()
    time.sleep(8)
    has = router_has_s3()
    n0 = s3c.cnts()
    a = s3_answers(C.CLI_NS, 12)
    w = s3_answers(C.WCLI_NS, 6)
    n1 = s3c.cnts()
    d = {k: n1[k] - n0[k] for k in n0}
    quiet = has > 0 and a["answers"] == 0 and w["answers"] == 0 and sum(d[k] for k in s3c.CNT[:4]) == 0
    res(f"G01 SITE3 list: in the router's rules {before} -> {has} times; with the dead exit (Block) — AmneziaWG {a}, "
        f"WireGuard {w}; site counters {d} — {'quiet (as it must)' if quiet else 'FAIL S3-NOT-QUIET'}")
    # контроль прибора: резерв «Напрямую» у лежащего выхода — так задумано; ответы и счётчик «не через выход» должны быть
    eng.store.mutate(lambda s: [u.__setitem__("fallback", "direct") for u in s["upstreams"] if u["id"] == s3c.DEAD])
    eng.applied_hash = None
    eng.wake.set()
    time.sleep(max(8, tunnels.CONNECTING_SECS - 20))
    n0 = s3c.cnts()
    a = s3_answers(C.CLI_NS, 25)
    n1 = s3c.cnts()
    dd = {k: n1[k] - n0[k] for k in n0}
    caught = a["answers"] > 0 and (dd["s3_other"] + dd["s3_ttl62"] + dd["s3_cliaddr"]) > 0
    res(f"G01 control (dead exit's fallback Direct): AmneziaWG {a}; site counters {dd} — "
        f"{'the instrument catches it' if caught else 'FAIL S3-CONTROL the instrument does not see Direct'}")
    eng.store.mutate(lambda s: [u.__setitem__("fallback", "block") for u in s["upstreams"] if u["id"] == s3c.DEAD])
    eng.applied_hash = None
    eng.wake.set()
    time.sleep(8)
    n0 = s3c.cnts()
    a = s3_answers(C.CLI_NS, 10)
    n1 = s3c.cnts()
    d = {k: n1[k] - n0[k] for k in n0}
    ok = a["answers"] == 0 and sum(d[k] for k in s3c.CNT[:4]) == 0
    res(f"G01 back to Block: AmneziaWG {a}; site counters {d} — {'quiet again' if ok else 'FAIL S3-NOT-QUIET-AGAIN'}")
    return procs


def client_ip(data) -> str:
    m = re.search(r"^AllowedIPs\s*=\s*([0-9.]+)", open(os.path.join(data, "awg0.conf")).read(), re.M)
    return m.group(1) if m else "10.8.2.1"


class Rec:
    """Раз в dt: ворота, путь в сети входа (маршрут клиента к SITE2, правила, NAT приложения), conntrack хоста, счётчики."""

    def __init__(self, label, data, secs, dt=0.5):
        self.label, self.cip, self.secs, self.dt = label, client_ip(data), secs, dt
        self.rows, self.stop = [], threading.Event()
        self.t0 = time.time()
        self.th = threading.Thread(target=self.run, daemon=True)
        self.th.start()

    def one(self):
        from app import system
        st = (system.docker_get(f"/containers/{C.NAME}/json") or {}).get("State") or {}
        pid = st.get("Pid") if st.get("Running") else None
        inside = "-"
        if pid:
            n = ["nsenter", "-t", str(pid), "-n", "--"]
            rg = " ".join(sh(*n, "ip", "route", "get", S2, "from", self.cip, "iif", "awg0").stdout.split())[:90]
            rules = sh(*n, "ip", "rule").stdout.count("\n")
            nat = [x for x in sh(*n, "iptables", "-t", "nat", "-S", "POSTROUTING").stdout.splitlines() if "MASQ" in x]
            tabs = " ".join(sh(*n, "nft", "list", "tables").stdout.split())
            dfl = " ".join(sh(*n, "ip", "route", "show", "default").stdout.split())[:60]
            inside = f"route [{rg}] default [{dfl}] rules {rules} masq {len(nat)} nft [{tabs}]"
        ct = sh("conntrack", "-L", "-p", "udp", "-d", S2, "--dport", "9999").stdout.strip().splitlines()
        sc = s2c.site_counts()
        return (f"+{time.time() - self.t0:.1f}s pid {pid} gates [{gate_elems()}] | {inside} | host ct S2:9999 "
                f"{[x[:110] for x in ct[:1]]} n={len(ct)} | site ttl62 {sc['ttl62_bypass']} udp {sc['udp']}")

    def run(self):
        nxt = 0.0
        while not self.stop.is_set() and time.time() - self.t0 < self.secs:
            if time.time() - self.t0 >= nxt:
                try:
                    self.rows.append(self.one())
                except Exception as e:  # noqa: BLE001
                    self.rows.append(f"+{time.time() - self.t0:.1f}s rec error {e}")
                nxt += self.dt
            time.sleep(0.05)

    def done(self, keep=None):
        self.stop.set()
        self.th.join(30)
        rows = self.rows
        if keep:
            rows = [r for i, r in enumerate(rows) if keep(i, r)]
        for r in rows:
            res(f"{self.label} rec {r}")


def g02(eng, ths, data, run_input, socks):
    """Ч2а3.03 ещё раз — on-app:start [long] (и [plain]) с записью пути."""
    import s3k
    s3c.ONLY[:] = ["on-app:start"]
    rec = Rec("G02", data, 260)
    eng, ths = s3k.main(C, eng, ths, os.path.join(data, "state.json"), run_input, data, socks, "kapp")
    # всё за окно — раз в 0,5 с — много: печатаем каждую строку при смене ворот, маршрута или счётчика, и раз в 5 с
    last = {}

    def keep(i, r):
        k = re.sub(r"^\+[0-9.]+s ", "", re.sub(r"ct S2:9999 \[[^]]*\]", "", r))
        ch = k != last.get("k")
        last["k"] = k
        return ch or i % 10 == 0
    rec.done(keep)
    return eng, ths


def g09(eng, ths, data, run_input, socks):
    """2а5.03: ворота со сроком у запуска входа приложения панелью при смене порта (recreate_with_port(gate=True)) — обрыв
    сразу после запуска нового контейнера, 40 с без панели; запись пути раз в 0,5 с (ворота со сроком, маршрут, счётчики)."""
    import s3k
    s3c.ONLY[:] = ["port-app:start"]
    rec = Rec("G09", data, 260)
    eng, ths = s3k.main(C, eng, ths, os.path.join(data, "state.json"), run_input, data, socks, "kport")
    last = {}

    def keep(i, r):
        k = re.sub(r"^\+[0-9.]+s ", "", re.sub(r"ct S2:9999 \[[^]]*\]", "", r))
        ch = k != last.get("k")
        last["k"] = k
        return ch or i % 10 == 0
    rec.done(keep)
    return eng, ths


def diag4(port, oldport, t0) -> str:
    """s3c.diag и вид клиента: awg show клиента, маршрут к хосту, живость amneziawg-go."""
    c = C
    base = ORIG_DIAG(port, oldport, t0)
    ns = s2c.ns_cmd(c.CLI_NS)
    dump = sh(*ns, "awg", "show", "awgc", "dump").stdout.strip().splitlines()
    peer = dump[1].split("\t") if len(dump) > 1 else []
    me = dump[0].split("\t") if dump else []
    cli = (f"client listen {me[2] if len(me) > 2 else '?'}; endpoint {peer[2] if len(peer) > 2 else '?'}; hs "
           f"{peer[4] if len(peer) > 4 else '?'}; rx/tx {peer[5:7] if len(peer) > 6 else '?'}")
    rg = " ".join(sh(*ns, "ip", "route", "get", c.CLI_HOST).stdout.split())[:80]
    alive = sh("pgrep", "-af", "amneziawg-go").stdout.count("awgc")
    return f"{base} | client: {cli}; route to host [{rg}]; amneziawg-go awgc alive {alive}"


ORIG_DIAG = None


def g03(eng, data, run_input, case):
    """C19 на чистой машине: только один случай за задание."""
    global ORIG_DIAG
    ORIG_DIAG = s3c.diag
    s3c.diag = diag4
    orig_ev = eng.event

    def ev(level, msg, *a, **k):
        if "guard_closed" in str(msg):
            p = sh("docker", "exec", C.NAME, "sh", "-c", "head -c 400 /opt/amnezia/awg/awg0.conf")
            heads = [x for x in (p.stdout or "").splitlines() if x.split("=")[0].strip() in ("Address", "ListenPort")]
            disk = [x for x in open(os.path.join(data, "awg0.conf")).read().splitlines()
                    if x.split("=")[0].strip() in ("Address", "ListenPort")]
            res(f"G03 guard_closed — {str(msg)[:120]}; the input's awg0.conf {heads} rc {p.returncode}; on disk {disk}")
        return orig_ev(level, msg, *a, **k)
    eng.event = ev
    s3c.ONLY[:] = ["K19" + case]
    s3c.k19(eng, run_input, data)


def g04(eng, ths, data, run_input, socks):
    """Обрыв включения с новым портом и панели нет 75 с (без перезапуска Docker и с ним)."""
    import s3k
    orig_sleep = s3k.time.sleep

    class T:                       # s3k видит своё time: 40 с «long» и 2 с «plain» — здесь 75 с (RECOVER_AFTER = 60 с)
        def __getattr__(self, k):
            return getattr(time, k)

        @staticmethod
        def sleep(s):
            if s in (2, 20):        # после обрыва: «plain» — 2 с, «docker» — 20 с после перезапуска
                rec_names(75 if s == 2 else 75)
                return None
            return orig_sleep(s)
    s3k.time = T()
    s3c.ONLY[:] = ["port-own:rename"] if (ONLY and ONLY[0] == "g04r") else ["port-own:"]
    eng, ths = s3k.main(C, eng, ths, os.path.join(data, "state.json"), run_input, data, socks, "kawg")
    s3k.time = time
    return eng, ths


def rec_names(secs):
    """Окно без панели: раз в 1 с — какие контейнеры входа есть (имя, состояние, политика, порт)."""
    from app import system
    t0 = time.time()
    seen = []
    while time.time() - t0 < secs:
        names = [n for n in system.docker_containers() if n.startswith(C.NAME)]
        row = []
        for n in sorted(names):
            i = system.docker_get(f"/containers/{n}/json") or {}
            row.append(f"{n}:{(i.get('State') or {}).get('Status')}/"
                       f"{((i.get('HostConfig') or {}).get('RestartPolicy') or {}).get('Name')}/{system._udp_ports(i)}")
        line = " ".join(row) or "none"
        if not seen or seen[-1][1] != line:
            seen.append((round(time.time() - t0, 1), line))
        time.sleep(1)
    res(f"G04 window without the panel ({secs}s): {' | '.join(f'+{t}s {x}' for t, x in seen)[:900]}")


def g04_clients(eng, data):
    """После новой панели: клиент на новом и на прежнем порту."""
    c = C
    m = re.search(r"^PrivateKey\s*=\s*(\S+)", open(os.path.join(data, "awg0.conf")).read(), re.M)
    spub = c.sh("awg", "pubkey", input=m.group(1) + "\n").stdout.strip()
    rf = c.RECONNECT[c.CLI_NS][-1]
    out = []
    for p in (c.R_PORT + 7, c.R_PORT):
        sh(*s2c.ns_cmd(c.CLI_NS, "awg", "set", "awgc", "peer", spub, "endpoint", f"{c.CLI_HOST}:{p}"))
        _txt = open(rf).read()        # часть 2а4: прочитать до записи (open "w" обнуляет раньше)
        open(rf, "w").write(re.sub(r"^Endpoint\s*=.*$", f"Endpoint = {c.CLI_HOST}:{p}", _txt, flags=re.M))
        t, k = s3c.wait_reach(c.CLI_NS, S2, 25)
        out.append(f"port {'new' if p != c.R_PORT else 'old'} {p}: {k} at +{t}s")
    cf = open(os.path.join(data, "awg0.conf")).read()
    lp = re.search(r"^ListenPort\s*=\s*(\d+)", cf, re.M)
    res(f"G04 after the new panel: clients {out}; config ListenPort {lp.group(1) if lp else '?'}; {s3c.state_line(eng)}")


def main(c, results, eng, passes, pid_of, in_ns, kind, wg, run_input, data) -> None:
    global C
    C = c
    s2c.C = c
    s3c.C = c
    if not wg.get("on"):
        res("container: WireGuard input is not on — scenarios not run")
        return
    procs, ths = [], []
    try:
        procs, wpk, apk, port, login, pw = s2c.setup(eng, passes, wg)
        s3c.setup3(eng)
        ths = s2c.loop_start(eng)
        procs += fix_site3(eng)
        socks = (port, login, pw)
        g = ONLY[0] if ONLY else ""
        res(f"C setup: link {kind}, kernel {os.uname().release}, group {g}")
        if g == "g02":
            eng, ths = g02(eng, ths, data, run_input, socks)
        elif g == "g09":                       # проверка Ч, часть 2а5 (остаток 2а.12): смена порта входа приложения, обрыв после запуска
            eng, ths = g09(eng, ths, data, run_input, socks)
        elif g.startswith("g03"):
            g03(eng, data, run_input, {"g03a": "-", "g03b": "i", "g03c": "c"}[g])
        elif g in ("g04", "g04r"):
            import s3k
            orig_rp = s3k.run_point

            def rp(E, ths_, path, run_input_, point, action, hook, pre, variant, watch_name, socks_):
                E2, t2 = orig_rp(E, ths_, path, run_input_, point, action, hook, pre, variant, watch_name, socks_)
                g04_clients(E2, data)
                return E2, t2
            s3k.run_point = rp
            eng, ths = g04(eng, ths, data, run_input, socks)
        elif g == "g08":                       # E05 и E06 части 2а3 заново: у неё стенд обнулял конфиг (2а4.03)
            import s3e
            s3c.ONLY[:] = ["E05", "E06"]
            s3e.main(c, eng, run_input, data, socks)
        elif g.startswith("g0"):
            import s4b
            eng, ths = s4b.main(c, eng, ths, data, run_input, socks, g)
        # снова SITE3 в конце: правило действует и после сценариев
        n0 = s3c.cnts()
        a = s3_answers(c.CLI_NS, 6)
        n1 = s3c.cnts()
        res(f"G01 at the end: in the router's rules {router_has_s3()} times; AmneziaWG {a}; site counters "
            f"{ {k: n1[k] - n0[k] for k in n0} }")
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        res(f"main crashed: {type(e).__name__}: {e}")
    finally:
        if ths:
            eng.stop_ev.set()
            eng.wake.set()
        for p in procs:
            p.kill()
