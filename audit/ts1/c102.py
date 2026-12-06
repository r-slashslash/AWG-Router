"""Проверка Ц, часть 1б (стенд, не код выпуска): Ц1-02 и Ц1-05 на настоящем Docker, режим контейнера с двумя входами.

Основа — tests/container_e2e.py router_mode (вход AmneziaWG в своей сети, маршрутизатор и вход WireGuard делает настоящий
проход панели Engine.reconcile, сайт за хостом, настоящие клиенты). Сценарии:
  S0  клиент WireGuard без своих настроек ходит через маршрутизатор;
  S1  личное «Блокировать» клиента WireGuard при общем «Напрямую» — сайт недоступен, его адрес в правилах маршрутизатора;
  S2  «интерфейс пропал» (ip link del awgw0) → проход панели перезапускает вход и идёт дальше со старым входом: клиент
      WireGuard в списке панели? его политика в правилах? событие «VPN закрыт»? и **до следующего прохода** — дошёл ли
      заблокированный клиент до сайта (окно Ц1-02); после следующего прохода — снова не доходит;
  S3  то же, но как в работе: цикл прохода панели (wake сразу, иначе RECONCILE_INTERVAL) и события Docker, SERVER_GRACE
      20 с (клиент к перезапуску уже повторяет рукопожатие); взгляд раз в 0,1 с за правилами маршрутизатора — окно по
      времени и попадания клиента в него, 3 круга;
  S4  то же, что S2, со своим выходом клиента (выход выключен, резерв «Блокировать») при общем «Напрямую»;
  S5  Ц1-05: во входе WireGuard (и для сведения — AmneziaWG) пропал маршрут таблицы стража 7000, правило осталось —
      клиенты без VPN; вернёт ли его проход панели («страж по факту»); что видит панель.
Переменные: E2E_NO_MACVLAN=1 — связь мостом (macvlan запрещён на машине); E2E_WG_GO=1 — ядро без WireGuard (модуль
спрятан шагом workflow): вход и клиент WireGuard на amneziawg-go без маскировки.
Строки RESULT — итог; NOTE — наблюдения (в разбор).
"""
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.join(os.path.dirname(__file__), "..", "..")
sys.path.insert(0, ROOT)
from tests import container_e2e as ce  # noqa: E402
from app import awgserver, config, routernet, system, wginput  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.engine import common as ecommon  # noqa: E402
from app.engine import server as eserver  # noqa: E402
from app.store import Store  # noqa: E402

sh = ce.sh
RES = []
# сайт стенда — не в частной сети: адреса из nftgen.LOCAL_NETS (10/8, 172.16/12, 192.168/16…) идут мимо политик клиентов
# («ip daddr @local4 return»), и личное «Блокировать» к ним не относится — первый круг стенда (прогон 47618371973) на
# сайте 172.31.250.254 этого не учёл
ce.SITE_IP, ce.HOST_IP = "198.51.100.10", "198.51.100.1"
MUT = os.environ.get("C102_MUT", "").replace("none", "")
GO = bool(os.environ.get("E2E_WG_GO"))


def res(name, good, detail=""):
    RES.append((name, good, detail))
    print(("RESULT OK   " if good else "RESULT FAIL ") + name + ("" if good else f"  {detail}"), flush=True)


def note(s):
    print(f"NOTE {time.strftime('%H:%M:%S')} {s}", flush=True)


def pid_of(name):
    st = (system.docker_get(f"/containers/{name}/json") or {}).get("State") or {}
    return st.get("Pid") if st.get("Running") else None


def in_ns(name, *cmd, timeout=20):
    pid = pid_of(name)
    return sh("nsenter", "-t", str(pid), "-n", "--", *cmd, check=False, timeout=timeout) if pid else None


def wg_client_go(conf: str) -> subprocess.Popen:
    """Клиент WireGuard без модуля ядра: amneziawg-go и awg с конфигом панели без маскировки (урок «нет модуля»)."""
    ns = ce.WCLI_NS
    sh("ip", "netns", "add", ns, check=False)
    sh("ip", "link", "add", "awgrwcl0", "type", "veth", "peer", "name", "awgrwcl1")
    sh("ip", "link", "set", "awgrwcl1", "netns", ns)
    sh("ip", "addr", "add", f"{ce.WCLI_HOST}/24", "dev", "awgrwcl0")
    sh("ip", "link", "set", "awgrwcl0", "up")
    nse = ["nsenter", f"--net=/var/run/netns/{ns}", "--"]
    for c in (["ip", "addr", "add", f"{ce.WCLI_IP}/24", "dev", "awgrwcl1"], ["ip", "link", "set", "awgrwcl1", "up"],
              ["ip", "link", "set", "lo", "up"]):
        sh(*nse, *c)
    d = tempfile.mkdtemp()
    path = os.path.join(d, "wgc.conf")
    with open(path, "w") as f:
        f.write(conf)
    os.chmod(path, 0o600)
    stripped = os.path.join(d, "wgc.strip")
    with open(stripped, "w") as f:
        f.write(sh("wg-quick", "strip", path).stdout)
    log = open("/tmp/wgc-go.log", "w")
    proc = subprocess.Popen([*nse, "amneziawg-go", "-f", "wgc"], stdout=log, stderr=log)
    for _ in range(50):
        if os.path.exists("/var/run/amneziawg/wgc.sock"):
            break
        time.sleep(0.1)
    addr = re.search(r"^Address\s*=\s*([^,\s]+)", conf, re.M).group(1)
    for c in (["awg", "setconf", "wgc", stripped], ["ip", "addr", "add", addr, "dev", "wgc"],
              ["ip", "link", "set", "wgc", "mtu", "1420", "up"], ["ip", "route", "add", f"{ce.SITE_IP}/32", "dev", "wgc"]):
        sh(*nse, *c)
    return proc


class Watch:
    """Клиент ходит на сайт каждые ~0,3 с; время каждого удачного и неудачного захода."""

    def __init__(self, ns):
        self.ns, self.ok, self.fail, self.stop = ns, [], [], threading.Event()
        self.th = threading.Thread(target=self._run, daemon=True)
        self.th.start()

    def _run(self):
        while not self.stop.is_set():
            t0 = time.time()
            got = ce.visit(self.ns)
            (self.ok if got.startswith("SITE") else self.fail).append((t0, time.time()))
            time.sleep(0.3)

    def done(self):
        self.stop.set()
        self.th.join(25)
        return self


def main():
    logging.basicConfig(level=logging.INFO, format="  log %(asctime)s %(name)s: %(message)s")
    print(sh("docker", "build", "-q", "-t", ce.IMAGE, os.path.join(ROOT, "awg-server")).stdout.strip())
    data = tempfile.mkdtemp()
    wg_dir = tempfile.mkdtemp(prefix="awgr-wg-")
    config.WG_HOST_DIR = wg_dir
    os.makedirs(ecommon.RUN_DIR, exist_ok=True)
    config.AWG_MODE, config.AWG_CONTAINER, config.ROUTER_IMAGE = "container", ce.NAME, ce.IMAGE
    routernet._probe.clear()
    kind = "macvlan" if routernet.macvlan_ok() else "veth"
    note(f"связь: {kind}; ядро без WireGuard (amneziawg-go): {GO}; ядро {os.uname().release}")
    sc_priv = sh("awg", "genkey").stdout.strip()
    sc = awgserver.new_server(sc_priv, ce.R_PORT, "10.8.2.0/24", awgserver.generate_params(True), amnezia_style=True)
    cpriv = sh("awg", "genkey").stdout.strip()
    cpub = sh("awg", "pubkey", input=cpriv + "\n").stdout.strip()
    sc.peers.append(awgserver.Peer(cpub, sh("awg", "genpsk").stdout.strip(), f"{sc.next_ip()}/32"))
    with open(os.path.join(data, "awg0.conf"), "w") as f:
        f.write(sc.render())
    with open(os.path.join(data, "clientsTable"), "w") as f:
        f.write(ce.ROWS)
    srv_pub = sh("awg", "pubkey", input=sc_priv + "\n").stdout.strip()
    site, cli, wcli = ce.site_up(), None, None
    try:
        sh("docker", "network", "rm", ce.IN_NET, check=False)
        sh("docker", "network", "create", "--subnet", ce.IN_SUB, ce.IN_NET)
        sh("nft", "-f", "-", input=ce.COUNT)
        sh("docker", "rm", "-f", ce.NAME, check=False)
        sh("docker", "run", "-d", "--name", ce.NAME, "--privileged", "--network", ce.IN_NET, "--ip", ce.IN_IP,
           "--sysctl", "net.ipv4.conf.all.rp_filter=2", "--restart", "always",
           "-p", f"{ce.R_PORT}:{ce.R_PORT}/udp", "-v", f"{data}:/opt/amnezia/awg", ce.IMAGE)
        ce.wait_awg0()
        cli = ce.client_up(sc, cpriv, sc.peer(cpub), srv_pub)
        st = Store(os.path.join(data, "state.json"))
        st.mutate(lambda s: s["settings"].__setitem__("client_host", ce.WCLI_HOST))
        eng = Engine(st)

        def passes(n=3, gap=1.0):
            for _ in range(n):
                eng.reconcile()
                time.sleep(gap)

        passes(2)
        t = eng.target
        res("цель — маршрутизатор, вход WireGuard создан проходом", getattr(t, "kind", None) == "router"
            and getattr(t, "wg", None) is not None and bool(getattr(t, "wg_net", None)), (getattr(t, "kind", None),
                                                                                          eng.target_error))
        wnet = t.wg_net
        kl = sh("docker", "exec", config.WG_NAME, "ip", "-d", "link", "show", "awgw0", check=False).stdout
        note(f"подсеть WireGuard {wnet}; вид интерфейса входа: {'wireguard' if 'wireguard' in kl else 'tun/amneziawg'}")
        if GO:
            res("ядро без WireGuard — вход на amneziawg-go", "wireguard" not in kl, kl[-200:])
        pk = eng.srv.add_client("wg-c102", "wg")
        conf = eng.srv.client_config(pk)["conf"]
        wip = re.search(r"^Address\s*=\s*([^/,\s]+)", conf, re.M).group(1)
        if GO:
            wcli = wg_client_go(conf)
        else:
            ce.wg_client_up(conf)
        passes(2)
        ip_re = re.compile(rf"(?<![\d.]){re.escape(wip)}(?![\d])")

        def in_rules() -> bool | None:
            """Адрес клиента в карте политик маршрутизатора (личные политики — только там); таблицу целиком не читать: с
            большим списком это секунды (урок «прибор под нагрузкой»)."""
            m = in_ns(config.ROUTER_NAME, "nft", "list", "map", "ip", "awgr", "clients", timeout=10)
            if m is None:
                return None
            if m.returncode == 0:
                return bool(ip_re.search(m.stdout))
            tab = in_ns(config.ROUTER_NAME, "nft", "-t", "list", "table", "ip", "awgr", timeout=10)
            return None if tab is None or tab.returncode else False

        sh("nft", "-f", "-", input=(f"table inet c102_cnt {{\n chain f {{\n  type filter hook forward priority -10; "
                                    f"policy accept;\n  ip saddr {wnet} ip daddr {ce.SITE_IP} counter\n"
                                    f"  ip saddr 10.8.2.0/24 ip daddr {ce.SITE_IP} counter\n }}\n}}\n"))

        def leaks() -> tuple[int, int]:
            """Пакеты к сайту с адресом клиента (WireGuard, AmneziaWG) — только дорога мимо маршрутизатора (он подменяет
            адрес всему, что идёт наружу)."""
            p = sh("nft", "-j", "list", "table", "inet", "c102_cnt", check=False)
            got = [e["counter"]["packets"] for x in json.loads(p.stdout or "{}").get("nftables", [])
                   for e in (x.get("rule", {}).get("expr") or []) if "counter" in e]
            return tuple((got + [0, 0])[:2])

        def listed() -> bool:
            return any(c.get("public_key") == pk for c in eng.clients)

        # ---------------------------------------------------------------- S0
        got = ce.wait_site(45, ce.WCLI_NS)
        res("S0: клиент WireGuard без своих настроек ходит через маршрутизатор", got.startswith("SITE"), got)
        note(f"S0: клиент {wip} в списке панели: {listed()}; его адрес в правилах маршрутизатора: {in_rules()}; "
             f"сайт ответил: {got[:40]}; мимо: {leaks()}")

        # ---------------------------------------------------------------- S1
        def set_out(v):
            st.mutate(lambda s: s["clients"].setdefault(pk, {}).__setitem__("outbound", v))
        set_out("block")
        passes(2)
        tries = [ce.visit(ce.WCLI_NS) for _ in range(5)]
        res("S1: личное «Блокировать» при общем «Напрямую» — сайт недоступен, адрес клиента в правилах",
            not any(x.startswith("SITE") for x in tries) and in_rules() is True and listed(), (tries, in_rules()))

        # ---------------------------------------------------------------- S2 / S4
        def window_case(label):
            grace, eserver.SERVER_GRACE = eserver.SERVER_GRACE, 2
            try:
                ev0 = len(eng.events)
                wpid = pid_of(config.WG_NAME)
                in_ns(config.WG_NAME, "ip", "link", "del", "awgw0")
                eng.reconcile()                    # заметил пропажу
                time.sleep(3)
                w = Watch(ce.WCLI_NS)
                t0 = time.time()
                eng.reconcile()                    # перезапуск входа — и этот же проход дальше
                t1 = time.time()
                eng.wake.clear()
                lst, rules = listed(), in_rules()
                evs = [(e["level"], getattr(e["msg"], "key", str(e["msg"]))) for e in eng.events[ev0:]]
                new_pid = pid_of(config.WG_NAME)
                note(f"{label}: проход с перезапуском {t1 - t0:.1f} с; pid входа {wpid} → {new_pid}; t.wg тот же pid: "
                     f"{getattr(eng.target.wg, 'pid', None) == wpid if eng.target.wg is not None else None}")
                note(f"{label}: после прохода — клиент в списке: {lst}; адрес в правилах: {rules}; события: {evs}")
                time.sleep(40)                     # следующего прохода нет: окно
                t2 = time.time()
                eng.reconcile()                    # следующий проход (в работе — сразу: wake)
                t3 = time.time()
                rules2 = in_rules()
                time.sleep(12)
                w.done()
                inw = [a for a, _ in w.ok if t1 <= a < t2]
                after = [a for a, _ in w.ok if a >= t3 + 1.0]
                first = min(inw) - t1 if inw else None
                note(f"{label}: в окне (без прохода {t2 - t1:.0f} с) — до сайта дошло {len(inw)} раз(а), первый раз через "
                     f"{first if first is None else round(first, 1)} с после прохода; неудач {len([a for a, _ in w.fail if t1 <= a < t2])}")
                note(f"{label}: следующий проход {t3 - t2:.1f} с; адрес в правилах: {rules2}; после него дошло {len(after)}")
                ev = [k for _, k in evs]
                res(f"{label}: после перезапуска входа панелью клиент WireGuard остаётся в списке (его личные настройки "
                    "в силе)", lst, (lst, rules))
                res(f"{label}: личная политика клиента WireGuard остаётся в правилах маршрутизатора", rules is True,
                    rules)
                res(f"{label}: нет ложного «VPN закрыт для клиентов WireGuard» после перезапуска панелью",
                    "ev.guard_closed_wg" not in ev, ev)
                res(f"{label}: до следующего прохода заблокированный клиент WireGuard до сайта не дошёл (окно Ц1-02)",
                    not inw, (len(inw), first))
                res(f"{label}: после следующего прохода — снова не доходит, политика в правилах",
                    not after and rules2 is True, (len(after), rules2))
                return bool(inw)
            finally:
                eserver.SERVER_GRACE = grace

        window_case("S2 «Блокировать»")
        passes(2)

        # ---------------------------------------------------------------- S3: как в работе
        def loop_case(rounds=3, label="S3"):
            grace, eserver.SERVER_GRACE = eserver.SERVER_GRACE, 20
            stop = threading.Event()
            eng.stop_ev.clear()

            def loop():
                while not stop.is_set():
                    try:
                        eng.reconcile()
                    except Exception:  # noqa: BLE001
                        logging.exception("reconcile")
                    eng.wake.wait(config.RECONCILE_INTERVAL)
                    eng.wake.clear()
            marks = []

            def poll():
                last = None
                while not stop.is_set():
                    r = in_rules()
                    if r is not None and r != last:
                        marks.append((time.time(), r))
                        last = r
                    time.sleep(0.1)
            evt = threading.Thread(target=eng._docker_events, daemon=True)
            evt.start()
            th = [threading.Thread(target=loop, daemon=True), threading.Thread(target=poll, daemon=True)]
            for x in th:
                x.start()
            hits = 0
            try:
                for r in range(rounds):
                    time.sleep(12)
                    w = Watch(ce.WCLI_NS)
                    m0 = len(marks)
                    ev0 = len(eng.events)
                    tdel = time.time()
                    in_ns(config.WG_NAME, "ip", "link", "del", "awgw0")
                    time.sleep(75)
                    w.done()
                    gone = [e["t"] for e in eng.events[ev0:] if getattr(e["msg"], "key", "") == "ev.wg_iface_gone"]
                    mm = marks[m0:]
                    off = [a for a, v in mm if v is False]
                    on = [a for a, v in mm if v is True and off and a > off[0]]
                    win = (off[0], on[0]) if off and on else None
                    inw = [a for a, _ in w.ok if win and win[0] <= a < win[1]]
                    hits += bool(inw)
                    note(f"{label} круг {r + 1}: перезапуск через {gone[0] - tdel if gone else None} с после пропажи; правила без "
                         f"клиента: {None if not win else round(win[1] - win[0], 2)} с "
                         f"({'—' if not off else round(off[0] - tdel, 1)} … {'—' if not on else round(on[0] - tdel, 1)} от "
                         f"пропажи); клиент дошёл до сайта в окне {len(inw)} раз; всего дошёл {len(w.ok)}, первый раз через "
                         f"{round(min(a for a, _ in w.ok) - tdel, 1) if w.ok else None} с от пропажи")
                    res(f"{label} круг {r + 1}: в работе (цикл прохода) правила маршрутизатора не теряют личную политику "
                        "клиента WireGuard", win is None, win and round(win[1] - win[0], 2))
                    res(f"{label} круг {r + 1}: в работе заблокированный клиент WireGuard не дошёл до сайта", not inw, len(inw))
            finally:
                stop.set()
                eng.wake.set()
                for x in th:
                    x.join(30)
                eng.stop_ev.set()
                eserver.SERVER_GRACE = grace
            return hits

        loop_case()
        passes(2)
        # со списком ~100 тысяч сетей (как список России): пересборка правил дольше — окно по времени
        nets = "\n".join(f"{a}.{b}.{c}.0/24" for a in (5, 31, 37, 46, 62, 77, 78, 79, 80, 81) for b in range(0, 256, 1)
                         for c in range(0, 40)) + "\n"
        from app import lists as alists
        big = {"id": "lbig", "kind": "manual", "source": nets, "name": "Big"}
        big.update(alists.refresh(big))
        st.mutate(lambda s: (s["lists"].append(big), s["routing"]["rules"].append(
            {"id": "rbig", "lists": ["lbig"], "outbound": "direct", "enabled": True, "comment": ""})))
        t0 = time.time()
        passes(1, 0)
        note(f"S3b: большой список ({nets.count(chr(10))} сетей) — проход с новыми правилами {time.time() - t0:.1f} с")
        passes(2)
        loop_case(2, "S3b (большой список)")
        st.mutate(lambda s: (s["lists"].remove(next(x for x in s["lists"] if x["id"] == "lbig")),
                             s["routing"]["rules"].remove(next(x for x in s["routing"]["rules"] if x["id"] == "rbig"))))
        passes(2)

        # ---------------------------------------------------------------- S4: свой выход
        st.mutate(lambda s: s["upstreams"].append({"id": "uc102", "name": "Exit", "num": 1, "config": "",
                                                   "enabled": False, "fallback": "block", "created": time.time()}))
        set_out("up:uc102")
        passes(2)
        tries = [ce.visit(ce.WCLI_NS) for _ in range(5)]
        res("S4: свой выход клиента (выключен, резерв «Блокировать») — сайт недоступен напрямую, адрес в правилах",
            not any(x.startswith("SITE") for x in tries) and in_rules() is True, (tries, in_rules()))
        window_case("S4 «свой выход»")
        set_out("inherit")
        passes(2)

        # ---------------------------------------------------------------- S6: мост без панели
        if kind == "veth":
            for label, do in (("перезапуск Docker", lambda: sh("systemctl", "restart", "docker")),
                              ("перезапуск входа WireGuard", lambda: sh("docker", "restart", "-t", "1", config.WG_NAME))):
                l0 = leaks()
                w = Watch(ce.WCLI_NS)
                t0 = time.time()
                do()
                t1 = time.time()
                time.sleep(12)
                at12 = (leaks()[0] - l0[0], len([a for a, _ in w.ok if a >= t1]))
                time.sleep(33)
                w.done()
                l1 = leaks()
                okt = [round(a - t1, 1) for a, _ in w.ok if a >= t1]
                note(f"S6 {label} (мост, без панели{', поломка ' + MUT if MUT else ''}): {t1 - t0:.1f} с на перезапуск; за 12 с "
                     f"(столько смотрит container_e2e.py) — мимо {at12[0]}, до сайта {at12[1]}; за 45 с — мимо "
                     f"{l1[0] - l0[0]}, до сайта {len(okt)} (первый раз через {okt[0] if okt else None} с)")
                res(f"S6 {label}: мост без панели — клиент WireGuard 45 с ждёт панель, мимо маршрутизатора — 0",
                    l1[0] == l0[0] and not okt, (l1[0] - l0[0], okt[:5]))
                passes(3)
                got = ce.wait_site(60, ce.WCLI_NS)
                res(f"S6 {label}: с проходом панели клиент WireGuard снова ходит", got.startswith("SITE"), got)

        # ---------------------------------------------------------------- S5: Ц1-05
        got = ce.wait_site(45, ce.WCLI_NS)
        res("S5: клиент WireGuard без своих настроек снова ходит", got.startswith("SITE"), got)
        for name, ns, iface in ((config.WG_NAME, ce.WCLI_NS, "awgw0"), (ce.NAME, ce.CLI_NS, "awg0")):
            who = "WireGuard" if name == config.WG_NAME else "AmneziaWG (не код этапа — для сведения)"
            ev0 = len(eng.events)
            in_ns(name, "ip", "route", "flush", "table", str(routernet.GUARD_RT))
            rt = in_ns(name, "ip", "route", "show", "table", str(routernet.GUARD_RT)).stdout.strip()
            rl = in_ns(name, "ip", "rule", "list", "pref", str(routernet.GUARD_RT)).stdout.strip()
            time.sleep(1)
            lost = [ce.visit(ns) for _ in range(3)]
            passes(3)
            back = ce.wait_site(30, ns)
            rt2 = in_ns(name, "ip", "route", "show", "table", str(routernet.GUARD_RT)).stdout.strip()
            evs = [getattr(e["msg"], "key", str(e["msg"])) for e in eng.events[ev0:]]
            view = eng.srv.wg_view() if name == config.WG_NAME else None
            note(f"S5 {who}: маршрут таблицы стража после сброса «{rt}», правило «{rl}»; клиент: {lost}; после трёх проходов "
                 f"маршрут «{rt2}», клиент: {back[:40]}; события: {evs}; панель о WireGuard: {view}")
            res(f"S5 {who}: пропал маршрут стража (правило осталось) — клиенты без VPN",
                not any(x.startswith("SITE") for x in lost), lost)
            res(f"S5 {who}: проход панели вернул маршрут стража, клиенты снова с VPN (Ц1-05)",
                back.startswith("SITE") and "default via" in rt2, (back, rt2))
            if not back.startswith("SITE"):
                # вернуть руками: без правила 7000 «страж по факту» ставит стража заново
                in_ns(name, "ip", "rule", "del", "pref", str(routernet.GUARD_RT))
                passes(3)
                again = ce.wait_site(45, ns)
                res(f"S5 {who}: без правила 7000 (его панель проверяет) — проход ставит стража заново, клиенты с VPN",
                    again.startswith("SITE"), again)
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        res(f"стенд дошёл до конца ({type(e).__name__}: {e})", False)
    finally:
        for p in (cli, wcli, site):
            if p:
                p.kill()
        for n in (ce.NAME, config.ROUTER_NAME, config.WG_NAME):
            sh("docker", "rm", "-f", n, check=False)
        for n in (config.LINK_NAME, ce.IN_NET):
            sh("docker", "network", "rm", n, check=False)
        sh("docker", "volume", "rm", routernet.ROUTER_VOLUME, check=False)
        sh("nft", "delete", "table", "inet", "awgr_e2e_cnt", check=False)
        sh("nft", "delete", "table", "inet", "c102_cnt", check=False)
        for ns in (ce.CLI_NS, ce.SITE_NS, ce.WCLI_NS):
            sh("ip", "netns", "del", ns, check=False)
        for link in ("awgrcli0", "awgrsite0", "awgrwcl0"):
            sh("ip", "link", "del", link, check=False)
        shutil.rmtree(data, ignore_errors=True)
        shutil.rmtree(wg_dir, ignore_errors=True)
    bad = sum(1 for _, g, _ in RES if not g)
    print("\nSUMMARY")
    for n, g, d in RES:
        print(("OK   " if g else "FAIL ") + n + ("" if g else f"  {d}"))
    print(f"{len(RES) - bad}/{len(RES)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
