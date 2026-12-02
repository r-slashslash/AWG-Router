"""Настоящий туннель AmneziaWG: сервер и клиент в разных сетевых пространствах.

Проверяет, что панель генерирует рабочие серверный и клиентский конфиги:
  * новый сервер (параметры AWG 3.1 с защитой заголовков и «старые» AWG 1.5/2);
  * добавление клиента на лету через `awg syncconf` (как делает панель);
  * клиентский .conf и ссылка vpn:// после разбора дают рабочее подключение;
  * отключённый клиент перестаёт подключаться, включённый — снова работает.

Нужны root, /dev/net/tun, amneziawg-go и awg в PATH.
Запуск: PATH=<bin>:$PATH python3 tests/awg_real_e2e.py
Модуль ядра: AWGT_ENGINE=kernel — обе стороны на модуле amneziawg, mixed — сервер на модуле, клиент на
amneziawg-go (так работает панель с модулем: сервер берёт ядро, у клиентов — свои программы).
"""
import os
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app import awgconf, awgserver  # noqa: E402

NS = ["awgt_srv", "awgt_cli"]
ENGINE = os.environ.get("AWGT_ENGINE", "go")


def sh(*cmd, ns=None, check=True, **kw):
    if ns:
        cmd = ("ip", "netns", "exec", ns) + cmd if _has_ip() else ("nsenter", f"--net=/var/run/netns/{ns}") + cmd
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {p.stderr or p.stdout}")
    return p


def _has_ip():
    return subprocess.run(["sh", "-c", "command -v ip"], capture_output=True).returncode == 0


def awg(*args, inp=None):
    return subprocess.run(["awg", *args], input=inp, capture_output=True, text=True, check=True).stdout.strip()


def keypair():
    priv = awg("genkey")
    return priv, awg("pubkey", inp=priv + "\n")


class Net:
    """Сетевые пространства через pyroute2 (в песочнице нет iproute2)."""

    def __init__(self):
        from pyroute2 import IPRoute, NetNS, netns
        self.IPRoute, self.NetNS, self.netns = IPRoute, NetNS, netns
        for n in NS:
            if n in netns.listnetns():
                netns.remove(n)
            netns.create(n)
        with IPRoute() as ip:
            ip.link("add", ifname="t_s0", kind="veth", peer="t_c0")
            ip.link("set", index=ip.link_lookup(ifname="t_s0")[0], net_ns_fd=NS[0])
            ip.link("set", index=ip.link_lookup(ifname="t_c0")[0], net_ns_fd=NS[1])
        for ns, ifn, addr in ((NS[0], "t_s0", "192.0.2.1"), (NS[1], "t_c0", "192.0.2.2")):
            with NetNS(ns) as ip:
                for name in ("lo", ifn):
                    ip.link("set", index=ip.link_lookup(ifname=name)[0], state="up")
                ip.addr("add", index=ip.link_lookup(ifname=ifn)[0], address=addr, prefixlen=24)
        self.procs = []

    def nsrun(self, ns, *cmd, check=True, timeout=20, inp=None):
        p = subprocess.run(["nsenter", f"--net=/var/run/netns/{ns}", "--", *cmd], input=inp,
                           capture_output=True, text=True, timeout=timeout)
        if check and p.returncode != 0:
            raise RuntimeError(f"{ns} {' '.join(cmd)}: {p.stderr or p.stdout}")
        return p

    def up_awg(self, ns, ifn, setconf_text, addr, prefix, mtu=1376):
        kernel = ENGINE == "kernel" or (ENGINE == "mixed" and ns == NS[0])
        if kernel:
            self.nsrun(ns, "ip", "link", "add", ifn, "type", "amneziawg")
        else:
            log = open(f"/tmp/{ifn}.log", "w")
            self.procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{ns}", "--",
                                                "amneziawg-go", "-f", ifn], stdout=log, stderr=log))
            for _ in range(50):
                if os.path.exists(f"/var/run/amneziawg/{ifn}.sock"):
                    break
                time.sleep(0.1)
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
            f.write(setconf_text)
        self.nsrun(ns, "awg", "setconf", ifn, f.name)
        with self.NetNS(ns) as ip:
            idx = ip.link_lookup(ifname=ifn)[0]
            ip.addr("add", index=idx, address=addr, prefixlen=prefix)
            ip.link("set", index=idx, mtu=mtu, state="up")
            if prefix == 32:
                ip.route("add", dst="10.8.1.0/24", oif=idx)

    def down_awg(self, ns, ifn):
        with self.NetNS(ns) as ip:
            idx = ip.link_lookup(ifname=ifn)
            if idx:
                ip.link("del", index=idx[0])
        time.sleep(0.3)

    def ping(self, ns, dst):
        """TCP-«пинг» через туннель: ICMP в песочнице может быть недоступен."""
        code = ("import socket,sys\ns=socket.socket();s.settimeout(3)\n"
                "try:\n s.connect((sys.argv[1],7));print('OK')\n"
                "except ConnectionRefusedError: print('OK')\n"
                "except OSError as e: print('FAIL',e)")
        return self.nsrun(ns, sys.executable, "-c", code, dst, check=False).stdout.strip()

    def close(self):
        for p in self.procs:
            p.kill()
        for n in NS:
            try:
                self.netns.remove(n)
            except Exception:  # noqa: BLE001
                pass


def handshake_ok(net, ifn, ns):
    out = net.nsrun(ns, "awg", "show", ifn, "latest-handshakes").stdout.split()
    return len(out) >= 2 and out[1] != "0"


def scenario(net, label, params, use_link, amnezia_style=False):
    results = []
    srv_priv, _ = keypair()
    sc = awgserver.new_server(srv_priv, 51000, "10.8.1.0/24", params, wan_masq=False,
                              amnezia_style=amnezia_style)
    srv_ip = str(sc.network.ip)            # 10.8.1.1, а в стиле Amnezia — 10.8.1.0
    net.up_awg(NS[0], "awg0", sc.stripped(), srv_ip, 24)

    # клиент добавляется в конфиг и применяется «на лету», как в панели
    cpriv, cpub = keypair()
    psk = awg("genpsk")
    ip = sc.next_ip()
    sc.peers.append(awgserver.Peer(cpub, psk, f"{ip}/32"))
    with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
        f.write(awgserver.parse(sc.render()).stripped())   # через запись/чтение файла
    net.nsrun(NS[0], "awg", "syncconf", "awg0", f.name)

    prof = awgserver.ClientProfile(host="192.0.2.1", port=51000, server_pub=awg("pubkey", inp=srv_priv + "\n"),
                                   dns=["1.1.1.1"], mtu=1376, keepalive=awgserver.default_keepalive(sc.params()))
    peer = sc.peer(cpub)
    conf = awgserver.client_conf(sc, prof, peer, cpriv)
    source = awgserver.vpn_link(sc, prof, peer, cpriv, conf, "test") if use_link else conf
    up = awgconf.parse_upstream(source)       # тот же разбор, что и для выходов панели
    net.up_awg(NS[1], "awgc", up.setconf, up.address, 32, up.mtu)

    r = net.ping(NS[1], srv_ip)
    ok = r == "OK" and handshake_ok(net, "awgc", NS[1])
    results.append((f"{label}: клиент {ip} подключается ({'vpn://' if use_link else '.conf'})", ok, r))
    results.append(all_dump_check(net, label))

    # отключение: пир закомментирован, syncconf убирает его с интерфейса
    peer.enabled = False
    reparsed = awgserver.parse(sc.render())
    with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
        f.write(reparsed.stripped())
    net.nsrun(NS[0], "awg", "syncconf", "awg0", f.name)
    peers_now = net.nsrun(NS[0], "awg", "show", "awg0", "peers").stdout.split()
    results.append((f"{label}: отключённый клиент убран с сервера", cpub not in peers_now
                    and reparsed.peer(cpub) and not reparsed.peer(cpub).enabled, peers_now))
    r2 = net.ping(NS[1], srv_ip)
    results.append((f"{label}: отключённый клиент не проходит", r2.startswith("FAIL"), r2))

    reparsed.peer(cpub).enabled = True
    with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
        f.write(awgserver.parse(reparsed.render()).stripped())
    net.nsrun(NS[0], "awg", "syncconf", "awg0", f.name)
    # клиент держит старую сессию; новое рукопожатие — по его собственным таймаутам
    t0 = time.time()
    r3 = ""
    while time.time() - t0 < 45:
        r3 = net.ping(NS[1], srv_ip)
        if r3 == "OK":
            break
    results.append((f"{label}: снова включённый клиент работает (через {time.time() - t0:.0f} с)",
                    r3 == "OK", r3))

    net.down_awg(NS[1], "awgc")
    net.down_awg(NS[0], "awg0")
    return results


def all_dump_check(net, label):
    """Панель читает состояние всех туннелей одним `awg show all dump` (system.parse_all_dump): разбор должен
    совпасть с ответом каждого интерфейса отдельно — у настоящего awg, на модуле и на amneziawg-go."""
    from app import system
    bad = []
    for ns, ifn in ((NS[0], "awg0"), (NS[1], "awgc")):
        alld = system.parse_all_dump(net.nsrun(ns, "awg", "show", "all", "dump").stdout).get(ifn)
        one = system._parse_dump(net.nsrun(ns, "awg", "show", ifn, "dump").stdout)
        strip = lambda d: {k: (v["endpoint"], v["allowed_ips"], bool(v["handshake"])) for k, v in (d or {}).items()}
        if alld is None or strip(alld) != strip(one):
            bad.append((ifn, alld, one))
    return (f"{label}: awg show all dump разбирается так же, как ответ интерфейса", not bad, bad)


def rules_check(net):
    """ip rule и маршруты таблиц выходов одной командой ip -batch (Engine._sync_rules) — на настоящем ip."""
    os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
    from app import config, engine as eng_mod
    with net.NetNS(NS[1]) as ip:
        ip.link("add", ifname="awgr1", kind="dummy")
        ip.link("set", index=ip.link_lookup(ifname="awgr1")[0], state="up")
    calls = []

    class T:
        key = "e2e"

        def ns(self, cmd, check=True, input=None, **kw):
            calls.append(cmd)
            return net.nsrun(NS[1], *cmd, check=check, inp=input)

    e = eng_mod.Engine.__new__(eng_mod.Engine)
    e.rt = {"u1": eng_mod.UpRT(1, "h", "e2e")}
    t = T()
    table = str(config.TABLE_BASE + 1)

    def state():
        rules = net.nsrun(NS[1], "ip", "rule", "show").stdout
        routes = net.nsrun(NS[1], "ip", "route", "show", "table", table).stdout
        return (f"lookup {table}" in rules and "fwmark" in rules, "default dev awgr1" in routes,
                "unreachable default" in routes)

    out = []
    e._sync_rules(t)
    out.append(("ip -batch: правило и оба маршрута выхода на месте", state() == (True, True, True), state()))
    calls.clear()
    e._sync_rules(t)
    out.append(("второй проход без изменений — без ip -batch", not any("-batch" in c for c in calls), calls))
    with net.NetNS(NS[1]) as ip:                   # туннель перезапущен: маршрут через него пропал
        ip.link("del", index=ip.link_lookup(ifname="awgr1")[0])
        ip.link("add", ifname="awgr1", kind="dummy")
        ip.link("set", index=ip.link_lookup(ifname="awgr1")[0], state="up")
    e.rt["u1"] = eng_mod.UpRT(1, "h", "e2e")
    e.rt["u1"].started += 1
    e._sync_rules(t)
    out.append(("после перезапуска туннеля маршрут поставлен снова", state() == (True, True, True), state()))
    e.rt = {}
    e._sync_rules(t)
    st = state()
    out.append(("выход убран — правило и маршруты убраны", not st[0] and not st[1], st))
    return out


def reverse_exit_check(net):
    """Вход ждёт рукопожатия на заданном порту, в том числе после пересоздания туннеля."""
    entry_priv, entry_pub = keypair()
    exit_priv, exit_pub = keypair()
    psk = awg("genpsk")
    sc = awgserver.new_server(entry_priv, 51111, "10.8.1.0/24", awgserver.generate_params(True), wan_masq=False)
    exit_ip = sc.next_ip()
    peer = awgserver.Peer(exit_pub, psk, f"{exit_ip}/32")
    sc.peers.append(peer)
    entry = awgconf.parse_upstream(sc.render())
    prof = awgserver.ClientProfile(host="192.0.2.1", port=51111, server_pub=entry_pub,
                                   dns=[], mtu=1376, keepalive=25)
    initiator = awgconf.parse_upstream(awgserver.client_conf(sc, prof, peer, exit_priv))

    out = []
    for label in ("первый запуск", "после пересоздания"):
        net.up_awg(NS[0], "awgr3", entry.setconf, entry.address, 24, entry.mtu)
        waiting = not handshake_ok(net, "awgr3", NS[0])
        net.up_awg(NS[1], "awgc_rev", initiator.setconf, initiator.address, 32, initiator.mtu)
        reply = net.ping(NS[1], entry.address)
        port = net.nsrun(NS[0], "awg", "show", "awgr3", "listen-port").stdout.strip()
        ok = waiting and port == "51111" and reply == "OK" and handshake_ok(net, "awgr3", NS[0])
        out.append((f"Обратный выход AWG 3.1: {label}", ok, [waiting, port, reply]))
        net.down_awg(NS[1], "awgc_rev")
        net.down_awg(NS[0], "awgr3")
    return out


def main():
    net = Net()
    results = []
    print(f"движок: {ENGINE}")
    try:
        results += rules_check(net)
        results += scenario(net, "AWG 3.1", awgserver.generate_params(True), use_link=False)
        results += scenario(net, "AWG 3.1", awgserver.generate_params(True), use_link=True)
        results += scenario(net, "AWG 1.5/2", awgserver.generate_params(False), use_link=False)
        results += scenario(net, "Формат AmneziaVPN (10.8.1.0/24)", awgserver.generate_params(True),
                            use_link=True, amnezia_style=True)
        results += reverse_exit_check(net)
    finally:
        net.close()
    for name, ok, detail in results:
        print(f"{'OK ' if ok else 'BAD'} {name}" + ("" if ok else f"  → {detail}"))
    print(f"\n{sum(1 for _, ok, _ in results if ok)}/{len(results)} проверок пройдено")
    sys.exit(0 if all(ok for _, ok, _ in results) else 1)


if __name__ == "__main__":
    main()
