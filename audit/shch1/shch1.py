"""ВРЕМЕННЫЙ стенд проверки Щ, часть 1 (ветка audit-tmp-shch-1-net; код панели — 38b8460). Зовётся крючком из tests/container_e2e.py
(режим контейнера: macvlan или пара veth) и tests/host_e2e.py (режим хоста), когда машина готова: вход, маршрутизатор, клиенты.

SHCH=dial — сценарий 1.10: сторона B «устройство сменило адрес» (exit_srv.dial_clients) SHCH_N раз подряд с прибором: раз в секунду —
куда звонит сервер (ядро: awg show dump), что у устройства (dump, адреса), записи conntrack хоста; tcpdump UDP 51940/51941 на хосте,
во входе WireGuard и в маршрутизаторе; метки шагов теста (move, both, only_first), записи конфига сервера, разбор имени. Итог —
сколько раз каждая проверка красная."""
import contextlib
import json
import os
import re
import subprocess
import sys
import threading
import time

from app import awgconf, config, system, users

import exit_srv

T0 = time.time()
LOCK = threading.Lock()


def say(*a):
    with LOCK:
        print(f"[{time.time() - T0:8.2f}]", *a, flush=True)


def run(cmd, timeout=5):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except Exception as e:  # noqa: BLE001
        return f"ERR {e}"


def pid_of(name):
    try:
        return ((system.docker_get(f"/containers/{name}/json") or {}).get("State") or {}).get("Pid") or 0
    except Exception:  # noqa: BLE001
        return 0


class Taps:
    """tcpdump UDP 51940/51941 в нескольких сетях; строки — в вывод с меткой."""

    def __init__(self, where):
        self.procs = []
        for label, pre, *filt in where:
            cmd = pre + ["tcpdump", "-l", "-n", "-tt", "-i", "any", filt[0] if filt else "udp and (port 51940 or port 51941)"]
            try:
                p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            except OSError as e:
                say("TAP", label, "no tcpdump:", e)
                continue
            self.procs.append(p)
            threading.Thread(target=self._read, args=(label, p), daemon=True).start()

    @staticmethod
    def _read(label, p):
        for ln in p.stdout:
            say("TD", label, ln.rstrip()[:200])

    def stop(self):
        for p in self.procs:
            p.kill()


class Watch:
    """Раз в секунду: сервер (ядро), устройства, conntrack хоста. Печатает только то, что изменилось."""

    def __init__(self, eng):
        self.eng, self.stop_ev, self.last = eng, threading.Event(), {}
        self.th = threading.Thread(target=self.loop, daemon=True)
        self.th.start()

    def put(self, key, text):
        if self.last.get(key) != text:
            self.last[key] = text
            say("W", key, text)

    def loop(self):
        while not self.stop_ev.wait(1):
            try:
                self.one()
            except Exception as e:  # noqa: BLE001
                self.put("err", repr(e)[:200])

    def one(self):
        now = int(time.time())
        try:
            srv = users.server_of(self.eng.target, "wg")
            out = srv.native([srv.awg_bin, "show", srv.iface, "dump"], check=False, timeout=5).stdout
        except Exception as e:  # noqa: BLE001
            out = f"ERR {e}"
        rows = []
        for ln in out.splitlines()[1:]:
            f = ln.split("\t")
            if len(f) >= 8 and f[7] != "off":
                hs = int(f[4]) if f[4].isdigit() else 0
                rows.append(f"{f[0][:6]} ep={f[2]} hs={now - hs if hs else '-'}s rx={f[5]} tx={f[6]} ka={f[7]}")
        self.put("srv", " | ".join(rows) or out[:120])
        for n, tool in ((10, "wg"), (9, "awg")):
            ns = f"awgrxd{n}"
            if not os.path.exists(f"/var/run/netns/{ns}"):
                self.put(f"dev{n}", "-")
                continue
            d = run(["ip", "netns", "exec", ns, tool, "show", f"awgrdev{n}", "dump"]).splitlines()
            f = d[1].split("\t") if len(d) > 1 else []
            hs = int(f[4]) if len(f) > 4 and f[4].isdigit() else 0
            peer = f"ep={f[2]} hs={now - hs if hs else '-'}s rx={f[5]} tx={f[6]}" if len(f) >= 7 else "?"
            addrs = " ".join(re.findall(r"inet (\S+)", run(["ip", "netns", "exec", ns, "ip", "-4", "-o", "addr", "show", "dev", "eth0"])))
            self.put(f"dev{n}", f"{peer} addrs={addrs}")
        sni = getattr(self.eng, "sni", None)
        st = self.eng.store.snapshot()
        self.put("sni", f"domain handler {'runs pid ' + str(sni.proc.pid) if sni and sni.proc.poll() is None else 'NONE'}; "
                        f"general rules {[r.get('id') for r in st['routing'].get('rules') or []]}")
        ct = [ln for ln in run(["conntrack", "-L", "-p", "udp"]).splitlines() if "5194" in ln]
        self.put("ct-host", " || ".join(" ".join(x for x in ln.split() if x.startswith(("src=", "dst=", "sport=", "dport=", "["))
                                                  ) for ln in sorted(ct)) or "-")

    def stop(self):
        self.stop_ev.set()


def marks():
    """Метки шагов теста и того, что делает панель (запись конфига сервера, разбор имени)."""
    for name in ("move", "both", "only_first", "up", "down"):
        f = getattr(exit_srv.Device, name)

        def wrap(self, *a, _f=f, _n=name, **kw):
            say("MARK", f"dev{self.n}.{_n}")
            return _f(self, *a, **kw)
        setattr(exit_srv.Device, name, wrap)
    w = users.ServerManager._write

    def write(self, t, sc, *a, **kw):
        eps = [f"{p.public_key[:6]}:{dict(p.extra).get('Endpoint', '-')}" for p in sc.peers if dict(p.extra).get("Endpoint")]
        say("MARK", f"server conf written ({getattr(t, 'proto', '?')}):", " ".join(eps))
        return w(self, t, sc, *a, **kw)
    users.ServerManager._write = write
    r = awgconf.resolve_host

    def resolve(host, *a, **kw):
        ip = r(host, *a, **kw)
        say("MARK", f"resolve {host} -> {ip}")
        return ip
    awgconf.resolve_host = resolve


def clean():
    """Хвосты прошлого круга (стенд, не панель): amneziawg-go, убитый kill, оставляет свой сокет — следующий up() видит его сразу и
    зовёт setconf раньше, чем интерфейс есть; упавший up() не доходит до down()."""
    for n in (9, 10):
        for f in (f"/var/run/amneziawg/awgrdev{n}.sock", f"/var/run/wireguard/awgrdev{n}.sock"):
            if os.path.exists(f):
                os.unlink(f)
                say("CLEAN", f)
        if os.path.exists(f"/var/run/netns/awgrxd{n}"):
            run(["ip", "netns", "del", f"awgrxd{n}"])
            say("CLEAN", f"netns awgrxd{n}")
        run(["ip", "link", "del", f"awgrxdh{n}"])
    time.sleep(1)


def dial(check, eng, passes, site_ns, site_gw, taps_where):
    n, cap = int(os.environ.get("SHCH_N", "20")), float(os.environ.get("SHCH_SECS", "2100"))
    marks()
    tally = {}
    taps, watch = Taps(taps_where), Watch(eng)
    try:
        for i in range(1, n + 1):
            if time.time() - T0 > cap:
                say("SHCH", f"time is up after {i - 1} rounds")
                break
            say("SHCH", f"===== dial round {i}")
            clean()

            def chk(name, good, detail="", _i=i):
                tally.setdefault(name, [0, 0])[0 if good else 1] += 1
                say("CHECK", "OK  " if good else "FAIL", f"#{_i}", name, "" if good else detail)
                check(f"dial#{_i}: {name}", good, detail)
            try:
                exit_srv.dial_clients(chk, eng, passes, site_ns, site_gw)
            except Exception as e:  # noqa: BLE001
                import traceback
                traceback.print_exc()
                chk("round ran to the end", False, repr(e))
    finally:
        watch.stop()
        taps.stop()
    say("SHCH", "summary (ok, fail):")
    for name, (ok, bad) in tally.items():
        say("SHCH", f"  {ok:3d} {bad:3d}  {name}")


# ======================================================================= SHCH=fall: выход по-настоящему упал и вернулся (1.03, 1.16)
SITE_TAP = "/tmp/shch-site.txt"


class SiteTap:
    """tcpdump в сети сайта: кто пришёл к X_SITE мимо выходов (у каждого выхода X_SITE — свой, внутри). Строка — время и адрес
    отправителя; итог — по отправителям за отрезок времени."""

    def __init__(self, site_ns):
        self.f = open(SITE_TAP, "w")
        self.p = subprocess.Popen(["ip", "netns", "exec", site_ns, "tcpdump", "-l", "-n", "-tt", "-i", "any", "-Q", "in",
                                   f"dst host {exit_srv.X_SITE}"], stdout=self.f, stderr=subprocess.DEVNULL)

    def between(self, t0, t1):
        got = {}
        with open(SITE_TAP) as f:
            for ln in f:
                m = re.match(r"(\d+\.\d+) \S+\s+\S+\s+IP (\d+\.\d+\.\d+\.\d+)\.\d+ > (\S+?): (.*)", ln)
                if m and t0 <= float(m.group(1)) < t1:
                    kind = "UDP" if "UDP" in m.group(4) else "TCP"
                    got[(m.group(2), kind)] = got.get((m.group(2), kind), 0) + 1
        return got

    def stop(self):
        self.p.kill()
        self.f.close()


def fall(check, eng, passes, site_ns, site_gw, clients, legit):
    """Выход WireGuard ядра (ux6) и AmneziaWG на amneziawg-go (ux7), клиенты обоих протоколов на них; выход падает по-настоящему
    (сервер выхода перестал получать UDP: в его сети drop), панель узнаёт по возрасту рукопожатия (порог — limit, как у тестов
    этапа 3.1, но туннель и правда мёртв), потом сервер снова отвечает. Резерв «Напрямую» и «Блокировать». Смотрит сайт: кто к нему
    пришёл мимо выхода и с каким адресом отправителя — частный адрес (клиент, туннель, сеть Docker) — пакет без подмены."""
    from app import protos
    from app.store import Store
    sx = exit_srv
    was, said = eng.store.snapshot(), list(eng.events)
    procs, exits, talks = [], [], []
    tap = None

    def limit(uid, rekey):
        u = next(u for u in eng.store.snapshot()["upstreams"] if u["id"] == uid)
        eng.parsed(u).rekey_after = rekey

    def state_of(uid, want, secs=60):
        end = time.time() + secs
        while time.time() < end:
            passes(1)
            if (eng.health.get(uid) or {}).get("state") == want:
                return "ok"
        return str(eng.health.get(uid))
    try:
        sx.nx(site_ns, "ip", "addr", "add", f"{sx.X_SITE}/32", "dev", "lo", check=False)
        sx.sh("ip", "route", "replace", f"{sx.X_SITE}/32", "via", site_gw)
        for ns, dev in clients.values():
            sx.nx(ns, "ip", "route", "replace", f"{sx.X_SITE}/32", "dev", dev)
        w, a = sx.Exit(6, "WGR", False), sx.Exit(7, "AWGR", True)
        exits += [w.up(), a.up()]
        for ns, name in ((site_ns, "PAST"), (w.ns, w.name), (a.ns, a.name)):
            procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{ns}", "--", sys.executable, "-c", sx.ECHO, name, sx.X_SITE]))

        def add(s):
            for uid, name, conf in (("ux6", "X fall WireGuard", w.conf()), ("ux7", "X fall AmneziaWG", a.conf())):
                s["upstreams"].append({"id": uid, "name": name, "num": Store.free_num(s), "config": conf, "enabled": True,
                                       "fallback": "direct", "created": time.time()})
            s["routing"].update(default="up:ux7", rules=[])
            protos.set_route(s, "wg", "up:ux6")
        eng.store.mutate(add)
        passes(3)
        got = re.search(r"\bsrc (\S+)", run(["ip", "route", "get", sx.X_SITE]))
        legit = sorted(set(legit) | ({got.group(1)} if got else set()))
        say("SHCH", f"fall: the server's own address towards the site: {legit}")
        tap = SiteTap(site_ns)
        for fb in ("direct", "block"):
            for who, uid, x, own in (("wg", "ux6", w, "WGR"), ("awg", "ux7", a, "AWGR")):
                eng.store.mutate(lambda s, _u=uid, _f=fb: [u.update(fallback=_f) for u in s["upstreams"] if u["id"] == _u])
                passes(1)
                up = state_of(uid, "up")
                mine = sx.Talk(clients[who][0])
                talks.append(mine)
                ok = mine.wait(own, 30)
                tag = f"{who} exit, fallback {fb}"
                check(f"fall: {tag} — the call and the long TCP go through the exit", up == "ok" and ok,
                      (up, mine.got("U")[-3:], mine.got("T")[-3:]))
                t0 = time.time()
                sx.nx(x.ns, "nft", "-f", "-", input=("table ip shch_fall {\n chain c {\n  type filter hook prerouting priority -300;\n"
                                                     f"  iifname eth0 udp dport {x.port} counter drop\n }}\n}}\n"))
                say("MARK", f"{tag}: the exit server hears nothing now")
                time.sleep(12)                  # туннель и правда мёртв дольше 10 с: последнее рукопожатие старше порога ниже
                limit(uid, -60)
                fell = state_of(uid, "stale")
                t1 = time.time()
                say("MARK", f"{tag}: the panel sees it fell ({fell})")
                time.sleep(15)
                after = mine.got("U")[-5:], mine.got("T")[-5:]
                t2 = time.time()
                sx.nx(x.ns, "nft", "delete", "table", "ip", "shch_fall")
                limit(uid, 120)
                say("MARK", f"{tag}: the exit server hears again")
                back = state_of(uid, "up")
                t3 = time.time()
                say("MARK", f"{tag}: the panel sees it back ({back})")
                ok = mine.wait(own, 30)
                time.sleep(5)
                t4 = time.time()
                phases = {"dead, not seen": tap.between(t0, t1), "fallen": tap.between(t1, t2), "returning": tap.between(t2, t3),
                          "back": tap.between(t3, t4)}
                say("SITE", tag, json.dumps({k: {f"{s}/{p}": n for (s, p), n in v.items()} for k, v in phases.items()}))
                bad = {k: {f"{s}/{p}": n for (s, p), n in v.items() if s not in legit} for k, v in phases.items()}
                bad = {k: v for k, v in bad.items() if v}
                check(f"fall: {tag} — nothing reached the site with another source than the server's own {legit} (no NAT)", not bad, bad)
                if fb == "block":
                    past = {k: sum(v.values()) for k, v in phases.items() if v}
                    check(f"fall: {tag} — nothing reached the site past the exit at all", not past, past)
                else:
                    check(f"fall: {tag} — fallen: the call goes on by the fallback", "PAST" in after[0], after)
                check(f"fall: {tag} — back: through the exit again", back == "ok" and ok, (back, mine.got("U")[-3:], mine.got("T")[-3:]))
                mine.stop()
    finally:
        if tap:
            tap.stop()
        for x in talks:
            if x.p.poll() is None:
                x.stop()
        eng.store.mutate(lambda s: s.update(routing=was["routing"], upstreams=was["upstreams"], settings=was["settings"]))
        passes(3)
        eng.events[:] = said
        for p in procs:
            p.kill()
        for x in exits:
            x.down()


# ======================================================================= SHCH=sox: программа выходов SOCKS5 упала, зависла, не встаёт (1.05)
def sox(check, eng, passes, site_ns, site_gw, clients):
    """Выход SOCKS5 (своя программа socksout.py) у клиентов обоих протоколов, резерв — «Напрямую» (так видно, когда клиентов уводят мимо
    выхода). Под звонком (один сокет UDP) и долгим TCP: kill -9 программы, SIGSTOP (пульс стоит), программа падает снова и снова дольше
    SOX_GRACE. Смотрит сайт за хостом (кто пришёл мимо выхода и с каким адресом) и сами соединения клиента: обрыв — обрывом, а не тишиной;
    до SOX_GRACE — отказ, не резерв."""
    import signal

    from app import protos
    from app.engine import sox as esox
    from app.store import Store
    sx = exit_srv
    was, said = eng.store.snapshot(), list(eng.events)
    ns, host, ip, user, pw = "shchpx", "192.0.8.49", "192.0.8.50", "px", "p-shch"
    procs, talks, tap = [], [], None
    srv = os.path.join(sx.HERE, "e2e_servers.py")
    pid = lambda: eng.sox.proc.pid if eng.sox and eng.sox.proc.poll() is None else 0  # noqa: E731

    def state():
        return (eng.health.get("ux12") or {}).get("state")

    def spin(secs, every=1.0):
        end = time.time() + secs
        while time.time() < end:
            passes(1)
            time.sleep(max(0.0, every - 1))
    try:
        sx.sh("ip", "netns", "add", ns)
        sx.sh("ip", "link", "add", "shchpxh", "type", "veth", "peer", "name", "eth0", "netns", ns)
        sx.sh("ip", "addr", "add", f"{host}/30", "dev", "shchpxh")
        sx.sh("ip", "link", "set", "shchpxh", "up")
        for c in (["addr", "add", f"{ip}/30", "dev", "eth0"], ["link", "set", "eth0", "up"], ["link", "set", "lo", "up"],
                  ["route", "add", "default", "via", host], ["addr", "add", f"{sx.X_SITE}/32", "dev", "lo"],
                  ["addr", "add", "1.1.1.1/32", "dev", "lo"], ["addr", "add", "8.8.8.8/32", "dev", "lo"]):
            sx.nx(ns, "ip", *c)
        for cmd in ([srv, "http", "CHECK", "1.1.1.1", "8.8.8.8"], ["-c", sx.ECHO, "SOX", sx.X_SITE], [srv, "socks", ip, "1080", user, pw]):
            procs.append(subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, *cmd]))
        sx.nx(site_ns, "ip", "addr", "add", f"{sx.X_SITE}/32", "dev", "lo", check=False)
        sx.sh("ip", "route", "replace", f"{sx.X_SITE}/32", "via", site_gw)
        procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{site_ns}", "--", sys.executable, "-c", sx.ECHO, "PAST", sx.X_SITE]))
        for cns, dev in clients.values():
            sx.nx(cns, "ip", "route", "replace", f"{sx.X_SITE}/32", "dev", dev)
        got = re.search(r"\bsrc (\S+)", run(["ip", "route", "get", sx.X_SITE]))
        legit = [got.group(1)] if got else []
        if os.environ.get("SHCH_KIND") == "host":
            legit += [c.get("ip") for c in (eng.clients or []) if c.get("ip")]       # сайт за отдельным интерфейсом: без NAT (host_e2e.py)

        def add(s):
            s["upstreams"].append({"id": "ux12", "name": "X sox", "num": Store.free_num(s), "enabled": True, "fallback": "direct",
                                   "config": f"socks5://{user}:{pw}@{ip}:1080", "created": time.time()})
            s["routing"].update(default="up:ux12", rules=[])
            protos.set_route(s, "wg", "up:ux12")
        eng.store.mutate(add)
        end = time.time() + 90
        while time.time() < end and state() != "up":
            passes(1)
        tap = SiteTap(site_ns)
        if os.environ.get("SHCH_WATCH"):
            # поток присмотра, как у работающей панели (Engine.start): зависшую программу убивает он, а не проход (net-tests его не запускают)
            threading.Thread(target=eng._watch_sni, name="sni-watch", daemon=True).start()
            say("SHCH", "sox: the watcher thread of the panel runs")
        mine = sx.Talk(clients["wg"][0])
        talks.append(mine)
        ok = mine.wait("SOX", 40)
        check("sox: the exit works — the call and the long TCP go through the proxy", ok and state() == "up",
              (state(), mine.got("U")[-3:], mine.got("T")[-3:], eng.sox_error))

        def phase(label, act, secs, expect_back=True):
            mine.mark()
            p0, t0 = pid(), time.time()
            act(p0)
            say("MARK", f"sox: {label} (pid {p0})")
            spin(secs)
            t1 = time.time()
            u, tt = mine.got("U"), mine.got("T")
            seen = tap.between(t0, t1)
            say("SITE", f"sox: {label}", json.dumps({f"{s}/{k}": n for (s, k), n in seen.items()}))
            back = mine.wait("SOX", 40) if expect_back else None
            spin(12)                    # проходы после возвращения: «программы нет с …» снят, следующий шаг — с чистого листа
            silent = max([len(x) for x in "".join("-" if v == "-" else "+" for v in u).split("+")] or [0])
            first = next((i for i, v in enumerate(u) if v != "-"), None)
            say("SHCH", f"sox: {label}: no answer for ~{round(first * 0.7, 1) if first is not None else '?'} s; "
                f"U {''.join('S' if v == 'SOX' else 'P' if v == 'PAST' else '-' for v in u)}",
                f"T {[v for v in tt if v != 'SOX'][:12]} pid {p0}->{pid()} state {state()}")
            return u, tt, seen, back, silent, p0

        # kill -9: следующий проход поднимает программу; соединениям — отказ, не резерв; долгое TCP — оборвано, а не молчит
        u, tt, seen, back, silent, p0 = phase("kill -9", lambda p: os.kill(p, signal.SIGKILL), 8)
        check("sox: kill -9 — nothing past the exit, the program is back, the call goes on through the proxy",
              not seen and back and pid() not in (0, p0), (seen, back, pid(), p0))
        check("sox: kill -9 — the long TCP ended at once (a reset), not a silence", any(x.startswith("END") for x in tt)
              and max([len(x) for x in "".join("-" if v == "-" else "+" for v in tt).split("+")] or [0]) <= 4, tt[:20])
        # SIGSTOP: пульс стоит SOX_HANG — перезапуск; до SOX_GRACE клиенты не уходят на резерв
        u, tt, seen, back, silent, p0 = phase("SIGSTOP", lambda p: os.kill(p, signal.SIGSTOP), esox.SOX_HANG + 8)
        check("sox: SIGSTOP — nothing past the exit while it hangs, the panel restarts it", not seen and back and pid() not in (0, p0),
              (seen, back, pid(), p0))
        with contextlib.suppress(OSError):
            os.kill(p0, signal.SIGKILL)
        # падает снова и снова дольше SOX_GRACE: до него — отказ, после — резерв «Напрямую» (выбор человека) и только с адреса сервера
        stop = threading.Event()

        def killer():
            while not stop.wait(0.3):
                if (q := pid()):
                    with contextlib.suppress(OSError):
                        os.kill(q, signal.SIGKILL)
        th = threading.Thread(target=killer, daemon=True)
        mine.mark()
        t0 = time.time()
        th.start()
        say("MARK", "sox: the program dies again and again")
        spin(esox.SOX_GRACE - 3)
        t1 = time.time()
        early = tap.between(t0, t1)
        spin(20)
        t2 = time.time()
        late = tap.between(t1, t2)
        stop.set()
        th.join(2)
        say("SITE", "sox: dies again and again", json.dumps({"before grace": {f"{s}/{k}": n for (s, k), n in early.items()},
                                                             "after": {f"{s}/{k}": n for (s, k), n in late.items()}}), "state", state())
        check(f"sox: dies again and again — before SOX_GRACE ({esox.SOX_GRACE} s) nothing past the exit (a refusal, not the fallback)",
              not early, early)
        odd = {f"{s}/{k}": n for (s, k), n in late.items() if s not in legit}
        check(f"sox: …after it — the fallback «Direct» only from the server's own address {legit}", not odd, (odd, state()))
        back = None
        end = time.time() + 60
        while time.time() < end and not back:
            passes(1)
            back = mine.wait("SOX", 3)
        check("sox: …the program lives again — the exit is back, the call goes through the proxy", back and state() == "up",
              (state(), mine.got("U")[-3:], mine.got("T")[-3:]))
    finally:
        if tap:
            tap.stop()
        for x in talks:
            if x.p.poll() is None:
                x.stop()
        eng.store.mutate(lambda s: s.update(routing=was["routing"], upstreams=was["upstreams"], settings=was["settings"]))
        passes(3)
        eng.events[:] = said
        for p in procs:
            p.kill()
        sx.sh("ip", "netns", "del", ns, check=False)
        sx.sh("ip", "link", "del", "shchpxh", check=False)


def run_container(results, eng, passes, site_ns, site_gw, clients, kind, wg, second):
    check = lambda name, good, detail="": results.append((f"shch: {name}", bool(good), detail))  # noqa: E731
    say("SHCH", f"container mode, link {kind}, WireGuard input on: {wg.get('on')}")
    if not wg.get("on"):
        check("the WireGuard input works before the case", False, wg)
        return
    case = os.environ["SHCH"]
    if case == "dial":
        rt, wi = pid_of(config.ROUTER_NAME), pid_of(config.WG_NAME)
        where = [("host", [])]
        if wi:
            where.append(("in", ["nsenter", "-t", str(wi), "-n", "--"]))
        if rt:
            where.append(("rt", ["nsenter", "-t", str(rt), "-n", "--"]))
        dial(check, eng, passes, site_ns, site_gw, where)
    elif case == "fall":
        fall(check, eng, passes, site_ns, site_gw, clients, os.environ.get("SHCH_LEGIT", "").split())
    elif case == "sox":
        sox(check, eng, passes, site_ns, site_gw, clients)
    elif case in ("matrix", "spare", "bal", "rev", "udpcut", "mainaddr", "width", "dialoff"):
        import shch1a

        def loud(name, good, detail=""):
            say("CHECK", "OK  " if good else "FAIL", name, "" if good else detail)
            check(name, good, detail)
        shch1a.main(loud, eng, passes, site_ns, site_gw, clients)
    else:
        check(f"case {case} is known", False)


def run_host(check, eng, passes, site_ns, site_gw, clients, host2):
    say("SHCH", "host mode")
    case = os.environ["SHCH"]
    if case == "dial":
        dial(check, eng, passes, site_ns, site_gw, [("host", []), ("site", [], f"host {exit_srv.X_SITE}")])
    elif case == "fall":
        fall(check, eng, passes, site_ns, site_gw, clients, os.environ.get("SHCH_LEGIT", "").split())
    elif case == "sox":
        sox(check, eng, passes, site_ns, site_gw, clients)
    elif case in ("matrix", "spare", "bal", "rev", "udpcut", "mainaddr", "width", "dialoff"):
        import shch1a

        def loud(name, good, detail=""):
            say("CHECK", "OK  " if good else "FAIL", name, "" if good else detail)
            check(name, good, detail)
        shch1a.main(loud, eng, passes, site_ns, site_gw, clients)
    else:
        check(f"case {case} is known", False)


if __name__ == "__main__":
    sys.exit("called from tests/container_e2e.py or tests/host_e2e.py (audit/shch1/patch.py)")
