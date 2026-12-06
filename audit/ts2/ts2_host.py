"""Проверка Ц, часть 2 — стенд режима хоста на настоящей сети (основа — tests/host_e2e.py: те же сайт, выход, клиенты).

G1 — личные правила клиентов WireGuard в проходе, который запускает службу WireGuard (S4 плана): клиент WireGuard со «своим
     выходом» при общем «Напрямую» и клиент WireGuard со своим «Блокировать». Служба остановлена руками → один проход
     панели (она запускает службу) → клиент ходит до следующего прохода: видит ли сайт его собственный адрес (мимо своего
     выхода; «Блокировать» пропустил). Потом — настоящий цикл движка (поток `_loop`, RECONCILE_INTERVAL 10 с): остановка
     службы руками и выключатель «выкл → вкл», клиенты стучатся раз в 0,25 с — сколько ответов сайта мимо.
G2 — DNS клиентов WireGuard, пока интерфейса AmneziaWG нет (S2): DNS в их конфиге — адрес сервера AmneziaWG (10.8.1.1);
     перезапуск службы AmneziaWG и `ip link del awg0` (до SERVER_GRACE 30 с) — сколько пакетов к 10.8.1.0/24 ушло из хоста
     не в awg0 (счётчик в postrouting), и что отвечает DNS; то же для соединения, которое правило по доменам ведёт в
     посредник (DNAT на 10.8.1.1).
Только на одноразовой машине. Запуск: sudo env PATH=<bin>:$PATH PYTHONPATH=. python3 audit/ts2/ts2_host.py
Итог — строки RESULT; FAIL — проблема (не ошибка стенда), «STAND» — сам стенд не смог."""
import json
import os
import re
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "tests"))
sys.path.insert(0, os.path.join(HERE, "..", ".."))
import host_e2e as H  # noqa: E402
from app import config, system  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.engine import common as ecommon  # noqa: E402
from app.store import Store  # noqa: E402


def say(*a):
    print(*a, flush=True)


def result(name, good, detail=""):
    say(f"RESULT {'PASS' if good else 'FAIL'} {name} :: {detail}")
    H.results.append((name, bool(good), detail))


def src_of(g):
    m = re.search(r"from (\S+)$", g or "")
    return m.group(1) if (g or "").startswith("SITE") and m else None


class Prober:
    """Клиент стучится на сайт раз в `gap` с: время и что увидел сайт (адрес отправителя) или отказ."""

    def __init__(self, ns, label, gap=0.25, args=("tcp", H.S_DIRECT, "8080")):
        self.ns, self.label, self.gap, self.args = ns, label, gap, args
        self.log, self.stop = [], threading.Event()
        self.th = threading.Thread(target=self._run, daemon=True)
        self.th.start()

    def _run(self):
        while not self.stop.is_set():
            t = time.time()
            g = H.probe(self.ns, *self.args, timeout=8)
            self.log.append((t, g))
            time.sleep(self.gap)

    def done(self):
        self.stop.set()
        self.th.join(30)
        return self.log


def counts(log, since=0.0):
    out = {}
    for t, g in log:
        if t < since:
            continue
        k = src_of(g) or ("FAIL" if not g.startswith(("SITE", "DNS")) else g[:30])
        out[k] = out.get(k, 0) + 1
    return out


def vmap_has(ip) -> bool:
    p = H.sh("nft", "list", "map", "ip", config.NFT_TABLE, "clients", check=False)
    return f"{ip} :" in (p.stdout or "")


def wg_hold() -> str:
    try:
        with open(os.path.join(H.WG_DIR, system.HOLD_NAME.format(iface=config.WG_IFACE))) as f:
            return f.read()
    except OSError:
        return ""


def setup():
    config.AWG_MODE = "host"
    config.AWG_INIT_PORT, config.AWG_INIT_SUBNET = H.AWG_PORT, "10.8.1.0/24"
    config.WG_HOST_DIR = H.WG_DIR
    config.RECONCILE_INTERVAL = 10
    os.makedirs(ecommon.RUN_DIR, exist_ok=True)
    procs = H.site_up()
    exit_conf = H.exit_up()
    st = Store(os.path.join(H.DATA, "state.json"))

    def prep(s):
        s["settings"].update({"client_host": H.WC_HOST, "panel_dns": True, "panel_dns_enc": "plain",
                              "client_dns": [H.S_DNS]})
        s["upstreams"].append({"id": "ue2e", "name": "Exit", "num": 1, "config": exit_conf, "enabled": True,
                               "fallback": "block", "created": time.time()})
        s["routing"]["rules"] = [
            {"id": "r_dom", "lists": ["ldom"], "outbound": "up:ue2e", "enabled": True, "comment": ""}]
        s["routing"]["default"] = "direct"
    H.add_list(st, "ldom", "domains", "dom.test\n", "Dom")
    # список побольше (как у правил страны, но меньше России — взгляд стенда читает @clients раз в 0,02 с)
    import ipaddress
    big = int(os.environ.get("TS2_BIG", "5000"))
    nets = "\n".join(str(ipaddress.ip_network((int(ipaddress.IPv4Address("11.0.0.0")) + i * 512, 23))) for i in range(big))
    H.add_list(st, "lbig", "manual", nets + "\n", "Big")
    st.mutate(prep)
    st.mutate(lambda s: s["routing"]["rules"].append(
        {"id": "r_big", "lists": ["lbig"], "outbound": "direct", "enabled": True, "comment": ""}))
    eng = Engine(st)
    return procs, st, eng


def passes(eng, n=3, gap=1.5):
    for _ in range(n):
        eng.reconcile()
        time.sleep(gap)


def g1(eng, st):
    say("=== G1: личные правила клиентов WireGuard в проходе, который запускает службу")
    wpk = eng.srv.add_client("wg-own-exit", "wg")
    bpk = eng.srv.add_client("wg-own-block", "wg")

    def own(s):
        s["clients"][wpk] = {"outbound": "up:ue2e"}
        s["clients"][bpk] = {"outbound": "block"}
    st.mutate(own)
    passes(eng, 3)
    wip = H.wg_client(H.WC_NS, "awgrhw0", "awgrhw1", H.WC_HOST, H.WC_IP, eng.srv.client_config(wpk)["conf"])
    bip = H.wg_client(H.WC2_NS, "awgrhv0", "awgrhv1", H.WC2_HOST, H.WC2_IP, eng.srv.client_config(bpk)["conf"], dev="wgc2")
    say(f"клиенты WireGuard: свой выход {wip}, свой «Блокировать» {bip}")
    got = H.wait_probe(H.WC_NS, H.ok_from(H.EXIT_OUT), "tcp", H.S_DIRECT, "8080", secs=60)
    result("G1.0 до остановки: клиент со своим выходом — через выход", H.ok_from(H.EXIT_OUT)(got), got)
    got_b = H.probe(H.WC2_NS, "tcp", H.S_DIRECT, "8080")
    result("G1.0 до остановки: клиент со своим «Блокировать» — отказ", H.failed(got_b), got_b)
    result("G1.0 до остановки: оба клиента WireGuard в @clients", vmap_has(wip) and vmap_has(bip),
           (vmap_has(wip), vmap_has(bip)))
    hold0 = wg_hold()
    say(f"файл «до панели» WireGuard: клиент со своим выходом в нём — {wip in hold0}, со своим блоком — {bip in hold0}")

    # --- детерминированно: один проход после остановки службы руками
    H.sh("systemctl", "stop", system.WG_UNIT)
    time.sleep(1)
    eng.reconcile()                 # служба запускается этим проходом
    act = H.sh("systemctl", "is-active", system.WG_UNIT, check=False).stdout.strip()
    say(f"после одного прохода служба: {act}; в @clients: свой выход {vmap_has(wip)}, свой блок {vmap_has(bip)}")
    hold1 = wg_hold()
    say(f"файл «до панели» WireGuard после прохода: клиент со своим выходом в нём — {wip in hold1}, со своим блоком — {bip in hold1}")
    got = H.wait_probe(H.WC_NS, lambda g: g.startswith("SITE"), "tcp", H.S_DIRECT, "8080", secs=25)
    got_b = H.wait_probe(H.WC2_NS, lambda g: g.startswith("SITE"), "tcp", H.S_DIRECT, "8080", secs=40)
    result("G1.1 первый проход после остановки службы: клиент со своим выходом — через выход (не мимо)",
           not src_of(got) or src_of(got) == H.EXIT_OUT, got)
    result("G1.1 первый проход после остановки службы: клиент со своим «Блокировать» — отказ", H.failed(got_b), got_b)
    eng.reconcile()
    got = H.wait_probe(H.WC_NS, H.ok_from(H.EXIT_OUT), "tcp", H.S_DIRECT, "8080", secs=20)
    got_b = H.probe(H.WC2_NS, "tcp", H.S_DIRECT, "8080")
    result("G1.2 следующий проход: снова через свой выход и «Блокировать»", H.ok_from(H.EXIT_OUT)(got) and H.failed(got_b),
           (got, got_b))

    # --- настоящий цикл движка
    th = threading.Thread(target=eng._loop, daemon=True)
    th.start()
    time.sleep(12)
    for name, act in (("остановка службы руками", lambda: H.sh("systemctl", "stop", system.WG_UNIT)),
                      ("выключатель выкл → вкл", lambda: (eng.srv.update_wg({"on": False}), time.sleep(15),
                                                         eng.srv.update_wg({"on": True})))):
        pa, pb = Prober(H.WC_NS, "own"), Prober(H.WC2_NS, "block")
        time.sleep(3)
        t0 = time.time()
        act()
        time.sleep(40)
        la, lb = pa.done(), pb.done()
        ca, cb = counts(la, t0), counts(lb, t0)
        leak_a = ca.get(wip, 0) + ca.get(H.HOST_SITE, 0)
        leak_b = sum(v for k, v in cb.items() if k not in ("FAIL",))
        first = [round(t - t0, 2) for t, g in la if t >= t0 and src_of(g) in (wip, H.HOST_SITE)][:5]
        say(f"G1 цикл, {name}: свой выход — {ca}; свой блок — {cb}; первые ответы мимо (с от начала): {first}")
        result(f"G1.3 цикл движка, {name}: клиент со своим выходом — ни одного ответа сайта мимо выхода", leak_a == 0,
               f"мимо {leak_a}: {ca}")
        result(f"G1.3 цикл движка, {name}: клиент со своим «Блокировать» — ни одного ответа сайта", leak_b == 0,
               f"прошло {leak_b}: {cb}")
    window_runs(eng, wpk, wip)
    eng.stop_ev.set()
    eng.wake.set()
    th.join(60)
    eng.stop_ev.clear()
    return wip


class Look:
    """Взгляд раз в 0,02 с: есть ли awgw0 и есть ли клиент в @clients (по netlink — через nft list map, быстро без списков)."""

    def __init__(self, ip):
        self.ip, self.log, self.stop = ip, [], threading.Event()
        self.th = threading.Thread(target=self._run, daemon=True)
        self.th.start()

    def _run(self):
        while not self.stop.is_set():
            t = time.time()
            up = os.path.exists(f"/sys/class/net/{config.WG_IFACE}")
            self.log.append((t, up, vmap_has(self.ip)))
            time.sleep(0.02)

    def done(self):
        self.stop.set()
        self.th.join(10)
        return self.log


def client_reset(ns, dev, conf):
    """Клиент «как телефон, который переподключается»: сессии нет — первый же пакет начинает рукопожатие, дальше повтор
    раз в 5 с, пока сервер не ответит."""
    import tempfile
    d = tempfile.mkdtemp()
    path = os.path.join(d, f"{dev}.conf")
    with open(path, "w") as f:
        f.write(conf)
    os.chmod(path, 0o600)
    stripped = H.sh("wg-quick", "strip", path).stdout
    with open(path, "w") as f:
        f.write(stripped)
    pub = re.search(r"^PublicKey\s*=\s*(\S+)", stripped, re.M).group(1)
    H.nx(ns, "wg", "set", dev, "peer", pub, "remove")
    H.nx(ns, "wg", "setconf", dev, path)


def window_runs(eng, wpk, wip, rounds=8):
    """Служба остановлена руками, клиент сброшен (переподключается сам, как телефон), панель в цикле запускает службу:
    окно — от появления awgw0 до клиента снова в @clients; сколько ответов сайта клиенту мимо его выхода."""
    conf = eng.srv.client_config(wpk)["conf"]
    wins, leaks_total = [], 0
    for k in range(rounds):
        look = Look(wip)
        H.sh("systemctl", "stop", system.WG_UNIT)
        client_reset(H.WC_NS, "wgc", conf)
        pa = Prober(H.WC_NS, "own", gap=0.1)
        t0 = time.time()
        # ждём: служба снова поднята и клиент 3 с подряд ходит через выход (не дольше 60 с)
        end = t0 + 60
        while time.time() < end:
            time.sleep(0.5)
            last = [g for t, g in pa.log[-6:]]
            if last and all(src_of(g) == H.EXIT_OUT for g in last):
                break
        la, lg = pa.done(), look.done()
        up_at = next((t for t, up, _ in lg if t > t0 + 0.2 and up), None)
        back_at = next((t for t, up, has in lg if up_at and t >= up_at and has), None)
        win = round(back_at - up_at, 2) if up_at and back_at else None
        ca = counts(la, t0)
        leak = ca.get(wip, 0)
        first = [round(t - (up_at or t0), 2) for t, g in la if src_of(g) == wip][:3]
        wins.append(win)
        leaks_total += leak
        say(f"G1 окно, круг {k + 1}: awgw0 поднят через {round((up_at or t0) - t0, 2)} с; клиента нет в @clients ещё "
            f"{win} с после этого; ответы — {ca}; мимо выхода (с от подъёма awgw0): {first}")
    result("G1.4 переподключающийся клиент со своим выходом: ни одного ответа сайта мимо выхода после запуска службы панелью",
           leaks_total == 0, f"мимо — {leaks_total} ответов за {rounds} кругов; окна, с: {wins}")


def g2(eng):
    say("=== G2: DNS клиентов WireGuard, пока интерфейса AmneziaWG нет")
    H.sh("nft", "-f", "-", input=(
        "table ip ts2 {\n chain post {\n  type filter hook postrouting priority 300; policy accept;\n"
        '  ip daddr 10.8.1.0/24 oifname != "awg0" counter\n'
        '  ip daddr 10.8.1.0/24 oifname != "awg0" log prefix "TS2OUT " level debug\n }\n'
        " chain fw2 {\n  type filter hook forward priority -300; policy accept;\n"
        '  ip daddr 10.8.1.0/24 iifname "awgw0" counter\n }\n}\n'))

    def out_count():
        p = H.sh("nft", "-j", "list", "table", "ip", "ts2", check=False)
        got = [e["counter"]["packets"] for x in json.loads(p.stdout or "{}").get("nftables", [])
               for e in (x.get("rule", {}).get("expr") or []) if "counter" in e]
        return (got + [0, 0])[:2]

    wconf = ""
    for pk in [c["public_key"] for c in eng.clients if c.get("proto") == "wg"][:1]:
        wconf = eng.srv.client_config(pk)["conf"]
    dns_line = re.search(r"^DNS\s*=\s*(.+)$", wconf, re.M)
    dns1 = dns_line.group(1).split(",")[0].strip() if dns_line else "10.8.1.1"
    say(f"DNS в конфиге клиента WireGuard: {dns_line.group(1) if dns_line else '?'}")
    got = H.probe(H.WC_NS, "dns", dns1, "plain.test")
    result("G2.0 DNS клиента WireGuard через DNS на сервере отвечает", got.startswith("DNS rcode=0"), got)
    base = out_count()
    for name, act, wait in (
            ("перезапуск службы AmneziaWG", lambda: H.sh("systemctl", "restart", "awg-quick@awg0"), 8),
            ("интерфейс AmneziaWG пропал (ip link del awg0), панель ждёт SERVER_GRACE", lambda: H.sh("ip", "link", "del", "awg0"), 45)):
        pd = Prober(H.WC_NS, "dns", gap=0.1, args=("dns", dns1, "plain.test"))
        pt = Prober(H.WC_NS, "sni", gap=0.5, args=("tcp", H.S_DIRECT, "80", "dom.test"))
        time.sleep(1)
        b0 = out_count()
        t0 = time.time()
        act()
        end = t0 + wait
        while time.time() < end:            # проходы панели, как цикл: раз в 3 с
            try:
                eng.reconcile()
            except Exception as e:  # noqa: BLE001
                say(f"проход: {e}")
            time.sleep(3)
        b1 = out_count()
        ld, lt = pd.done(), pt.done()
        cd, ct = counts(ld, t0), counts(lt, t0)
        say(f"G2 {name}: DNS ответы — {cd}; правило по доменам — {ct}; наружу к 10.8.1.0/24 не в awg0: "
            f"{b1[0] - b0[0]} пакетов, пересылка с awgw0 к 10.8.1.0/24: {b1[1] - b0[1]}")
        result(f"G2.1 {name}: пакеты клиента WireGuard к адресу DNS на сервере не уходят из хоста мимо awg0",
               b1[0] - b0[0] == 0, f"{b1[0] - b0[0]} пакетов (пересылка с awgw0 — {b1[1] - b0[1]})")
        up = H.wait_probe(H.WC_NS, lambda g: g.startswith("DNS rcode=0"), "dns", dns1, "plain.test", secs=60)
        say(f"после: DNS — {up}")
    jr = H.sh("journalctl", "-k", "--no-pager", "-g", "TS2OUT", "-n", "6", check=False).stdout
    say("журнал ядра (TS2OUT, последние):\n" + jr[-1500:])
    say(f"итого наружу к 10.8.1.0/24: {out_count()[0] - base[0]}")


def g4(eng):
    """Частичный сброс по одной части при настоящем цикле движка: что возвращается и через сколько."""
    say("=== G4: частичный сброс по одной части")
    wpk = eng.srv.add_client("wg-g4", "wg")
    passes(eng, 2)
    wip = H.wg_client(H.WC_NS, "awgrhw0", "awgrhw1", H.WC_HOST, H.WC_IP, eng.srv.client_config(wpk)["conf"])
    got = H.wait_probe(H.WC_NS, H.ok_from(wip), "tcp", H.S_DIRECT, "8080", secs=60)
    result("G4.0 клиент WireGuard ходит «Напрямую»", H.ok_from(wip)(got), got)
    wan = H.sh("ip", "-4", "route", "show", "default").stdout.split(" dev ")[1].split()[0]
    th = threading.Thread(target=eng._loop, daemon=True)
    th.start()
    time.sleep(5)

    def back(check, secs):
        t0 = time.time()
        while time.time() - t0 < secs:
            if check():
                return round(time.time() - t0, 1)
            time.sleep(0.5)
        return None
    steps = [
        ("таблица IPv6 панели (awgr6)", ["nft", "delete", "table", "ip6", "awgr6"],
         lambda: H.sh("nft", "list", "table", "ip6", "awgr6", check=False).returncode == 0 and "awgw0" in
         H.sh("nft", "list", "table", "ip6", "awgr6", check=False).stdout, 40),
        ("учёт по выходам (awgr_acct)", ["nft", "delete", "table", "ip", "awgr_acct"],
         lambda: "awgw0" in H.sh("nft", "list", "table", "ip", "awgr_acct", check=False).stdout, 40),
        ("пересылка WireGuard (FORWARD -i awgw0)", ["iptables", "-D", "FORWARD", "-i", "awgw0", "-j", "ACCEPT"],
         lambda: H.sh("iptables", "-C", "FORWARD", "-i", "awgw0", "-j", "ACCEPT", check=False).returncode == 0, 90),
        ("NAT WireGuard (MASQUERADE подсети WireGuard)",
         ["iptables", "-t", "nat", "-D", "POSTROUTING", "-s", "10.8.2.0/24", "-o", wan, "-j", "MASQUERADE"],
         lambda: H.sh("iptables", "-t", "nat", "-C", "POSTROUTING", "-s", "10.8.2.0/24", "-o", wan, "-j", "MASQUERADE",
                      check=False).returncode == 0, 90),
        ("rp_filter awgw0 (сброс в 1)", ["sysctl", "-qw", "net.ipv4.conf.awgw0.rp_filter=1"],
         lambda: open("/proc/sys/net/ipv4/conf/awgw0/rp_filter").read().strip() == "2", 40),
    ]
    for name, cmd, check, secs in steps:
        H.sh(*cmd, check=False)
        took = back(check, secs)
        say(f"G4 {name}: вернулось через {took} с")
        result(f"G4.1 {name}: панель вернула сама", took is not None, f"{took} с")
    eng.stop_ev.set()
    eng.wake.set()
    th.join(60)
    eng.stop_ev.clear()


def main() -> int:
    if os.path.exists(f"{config.HOST_AWG_DIR}/awg0.conf"):
        say("STAND: машина не чистая")
        return 2
    import logging
    logging.basicConfig(level=logging.INFO, format="  log %(name)s: %(message)s")
    procs = []
    try:
        procs, st, eng = setup()
        passes(eng, 4)
        act = H.sh("systemctl", "is-active", system.WG_UNIT, check=False).stdout.strip()
        if act != "active":
            say(f"STAND: служба WireGuard не поднялась ({act}); события {eng.events[-6:]}")
            return 2
        which = os.environ.get("TS2_ONLY", "g1,g2").split(",")
        if "g1" in which:
            g1(eng, st)
        if "g2" in which:
            g2(eng)
        if "g4" in which:
            g4(eng)
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        say(f"STAND: сценарий не дошёл до конца: {type(e).__name__}: {e}")
    finally:
        for p in procs:
            p.kill()
    bad = [n for n, g, _ in H.results if not g]
    say(f"\nRESULTS {len(H.results) - len(bad)}/{len(H.results)}; FAIL: {bad}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
