"""Перезапуск сервера AWG по-настоящему (1.21.0): правила панели «до панели» и события Docker.

Собирает образ панели — один образ на всё (этап 2.5: из него и свой контейнер сервера AWG с явной точкой входа, как у
установщика), кладёт в папку сервера конфиг и файл правил
`awgr-hold-awg0.nft` (как Engine._save_hold) и запускает контейнер:
  * start.sh ставит правила до подъёма awg0 — таблица панели есть сразу, без панели;
  * без файла правил таблицы нет (значит, она именно из файла);
  * панель узнаёт о запуске контейнера из потока событий Docker (system.docker_events);
  * панель видит, что этот контейнер сам ставит правила (метка в /opt/amnezia/start.sh);
  * смена порта (1.22.0, system.recreate_with_port): свой контейнер (папка на диске хоста), контейнер «как у
    AmneziaVPN» (файлы внутри, вторая сеть) и возврат прежнего, когда новый порт занят;
  * исходящий адрес (1.25.0): сеть Docker с com.docker.network.host_ipv4 подключается к контейнеру без перезапуска,
    маршрут по умолчанию контейнера не меняется, «Напрямую — адрес» уходит с этого адреса, сеть убрали — блок.

Только на одноразовой машине (машина GitHub Actions): нужны root, Docker, awg в PATH (для ключей).
Запуск: sudo env PATH=<bin>:$PATH python3 tests/container_e2e.py
"""
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

# своя папка данных панели: без неё отметка смены порта (data/port-change.json) не пишется, а без отметки смены порта
# нет (Л0.01) — тест смены порта шёл бы мимо неё
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="awgr-data-"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app import awgconf, awgserver, nftgen, socksbox, system, users, wginput  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.store import Store  # noqa: E402

import exit_srv  # noqa: E402
import in_srv  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
IMAGE, NAME = "awgr-e2e", "amnezia-awg-e2e"
# один образ на всё (этап 2.5): своей точки входа у образа нет (CMD — панель), контейнер сервера называет свою — как установщик;
# проверку здоровья выключает сам (второй слой: образ её не несёт, но Docker унаследовал бы её от образа, где она есть)
SRV_ENTRY, SRV_CMD = ("--entrypoint", "dumb-init", "--no-healthcheck"), ("/opt/amnezia/start.sh",)


def sh(*cmd, check=True, **kw):
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {p.stderr or p.stdout}")
    return p


def hold_rules() -> str:
    """Правила «до панели», как их собирает панель (build_ruleset(hold=True)): выход 1 ещё без туннеля → блок; правило
    по доменам — 80/443 и QUIC в блок (З2): строки должен принять nft образа сервера."""
    return nftgen.generate("awg0", {}, [], {"rules": [], "default": 1, "domain": [(["yt"], "direct")]}, {}, None,
                           sni_wait=True)


def run_container(data: str) -> None:
    sh("docker", "rm", "-f", NAME, check=False)
    sh("docker", "run", "-d", "--name", NAME, "--privileged", "--cap-add=NET_ADMIN",
       "-v", f"{data}:/opt/amnezia/awg", *SRV_ENTRY, IMAGE, *SRV_CMD)


def wait_awg0(timeout=30) -> bool:
    t0 = time.time()
    while time.time() - t0 < timeout:
        if sh("docker", "exec", NAME, "ip", "link", "show", "awg0", check=False).returncode == 0:
            return True
        time.sleep(0.5)
    return False


NET = "awgr-e2e-net"
ROWS = '[{"clientId": "e2e", "userData": {"clientName": "phone"}}]'


def listen_port() -> str:
    return sh("docker", "exec", NAME, "awg", "show", "awg0", "listen-port", check=False).stdout.strip()


def bound(port: int) -> bool:
    """Порт опубликован Docker'ом (docker port) для UDP."""
    return f"{port}/udp" in sh("docker", "port", NAME, check=False).stdout


def leftovers() -> list[str]:
    return sh("docker", "ps", "-a", "--format", "{{.Names}}", "--filter", f"name={NAME}-old-",
              check=False).stdout.split()


def port_change(results, data, sc) -> None:
    """Смена порта контейнера: как её делает панель (новый ListenPort в конфиге, потом recreate_with_port)."""
    conf_dir = "/opt/amnezia/awg"
    # 1) свой контейнер панели: папка сервера на диске хоста, без снимка образа
    sh("docker", "rm", "-f", NAME, check=False)
    with open(os.path.join(data, "clientsTable"), "w") as f:
        f.write(ROWS)
    sh("docker", "run", "-d", "--name", NAME, "--privileged", "--cap-add=NET_ADMIN", "--restart", "always",
       "-p", "47321:47321/udp", "-v", f"{data}:{conf_dir}", *SRV_ENTRY, IMAGE, *SRV_CMD)
    wait_awg0()
    old_conf = open(os.path.join(data, "awg0.conf")).read()
    sc.set("ListenPort", "47999")
    with open(os.path.join(data, "awg0.conf"), "w") as f:
        f.write(sc.render())
    err = ""
    try:
        system.recreate_with_port(NAME, conf_dir, "awg0", 47321, 47999, old_conf)
    except Exception as e:  # noqa: BLE001
        err = str(e)
    pol = sh("docker", "inspect", "-f", "{{.HostConfig.RestartPolicy.Name}}", NAME, check=False).stdout.strip()
    results.append(("свой контейнер: новый порт опубликован и слушается, папка та же, старого нет",
                    not err and bound(47999) and not bound(47321) and listen_port() == "47999"
                    and not leftovers() and pol == "always",
                    [err, listen_port(), leftovers(), pol, sh("docker", "port", NAME, check=False).stdout]))

    # 2) контейнер «как у AmneziaVPN»: файлы внутри контейнера, вторая сеть с постоянным адресом
    sh("docker", "rm", "-f", NAME, check=False)
    sh("docker", "network", "rm", NET, check=False)
    sh("docker", "network", "create", "--subnet", "172.29.99.0/24", NET)
    sc.set("ListenPort", "47321")
    inside = tempfile.mkdtemp()
    with open(os.path.join(inside, "awg0.conf"), "w") as f:
        f.write(sc.render())
    with open(os.path.join(inside, "clientsTable"), "w") as f:
        f.write(ROWS)
    sh("docker", "create", "--name", NAME, "--privileged", "--cap-add=NET_ADMIN", "--restart", "always",
       "-p", "47321:47321/udp", *SRV_ENTRY, IMAGE, *SRV_CMD)
    sh("docker", "network", "connect", "--ip", "172.29.99.7", NET, NAME)
    sh("docker", "cp", f"{inside}/.", f"{NAME}:{conf_dir}/")
    sh("docker", "start", NAME)
    wait_awg0()
    old_conf = sc.render()
    sc.set("ListenPort", "48111")
    with open(os.path.join(inside, "awg0.conf"), "w") as f:
        f.write(sc.render())
    sh("docker", "cp", os.path.join(inside, "awg0.conf"), f"{NAME}:{conf_dir}/awg0.conf")   # как write_file панели
    shutil.rmtree(inside, ignore_errors=True)
    err = ""
    try:
        system.recreate_with_port(NAME, conf_dir, "awg0", 47321, 48111, old_conf)
    except Exception as e:  # noqa: BLE001
        err = str(e)
    rows = sh("docker", "exec", NAME, "cat", f"{conf_dir}/clientsTable", check=False).stdout
    ip = sh("docker", "inspect", "-f", "{{(index .NetworkSettings.Networks \"" + NET + "\").IPAddress}}", NAME,
            check=False).stdout.strip()
    image = sh("docker", "inspect", "-f", "{{.Config.Image}}", NAME, check=False).stdout.strip()
    results.append(("контейнер AmneziaVPN: новый порт, файлы внутри и вторая сеть с адресом на месте",
                    not err and bound(48111) and listen_port() == "48111" and rows == ROWS
                    and ip == "172.29.99.7" and image.startswith(system.PORT_IMAGE + ":") and not leftovers(),
                    [err, listen_port(), rows, ip, image, leftovers()]))

    # 3) новый порт занят на хосте: Docker не запускает контейнер — прежний возвращается с прежним конфигом
    import socket
    busy = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    busy.bind(("0.0.0.0", 48222))
    try:
        old_conf = sc.render()
        sc.set("ListenPort", "48222")
        sh("docker", "exec", NAME, "sh", "-c", f"cat > {conf_dir}/awg0.conf", input=sc.render())
        err = ""
        try:
            system.recreate_with_port(NAME, conf_dir, "awg0", 48111, 48222, old_conf)
        except system.SysError as e:
            err = str(e)
        wait_awg0()
        conf = sh("docker", "exec", NAME, "cat", f"{conf_dir}/awg0.conf", check=False).stdout
        results.append(("новый порт занят: ошибка, работает прежний контейнер с прежним портом и конфигом",
                        bool(err) and bound(48111) and listen_port() == "48111" and "ListenPort = 48111" in conf
                        and not leftovers(), [err, listen_port(), leftovers()]))
    finally:
        busy.close()


SITE_NS, SITE_IP, HOST_IP, SECOND = "awgrsite", "172.31.250.254", "172.31.250.1", "172.31.250.7"
MARKED = r"""
import socket,sys
s=socket.socket(); s.settimeout(4)
if int(sys.argv[2]): s.setsockopt(socket.SOL_SOCKET, 36, int(sys.argv[2]))
try:
    s.connect((sys.argv[1], 80)); print(s.recv(100).decode())
except OSError as e: print("FAIL", e)
"""


def addr_net(results) -> None:
    """Исходящий адрес в режиме контейнера (1.25.0): «сайт» в своей сети за вторым адресом хоста."""
    sh("ip", "netns", "add", SITE_NS, check=False)
    sh("ip", "link", "add", "awgrsite0", "type", "veth", "peer", "name", "awgrsite1")
    sh("ip", "link", "set", "awgrsite1", "netns", SITE_NS)
    sh("ip", "addr", "add", f"{HOST_IP}/24", "dev", "awgrsite0")
    sh("ip", "addr", "add", f"{SECOND}/32", "dev", "awgrsite0", "label", "awgrsite0:aw")   # «добавлен панелью»
    sh("ip", "link", "set", "awgrsite0", "up")
    for c in (["ip", "addr", "add", f"{SITE_IP}/24", "dev", "awgrsite1"], ["ip", "link", "set", "awgrsite1", "up"],
              ["ip", "link", "set", "lo", "up"], ["ip", "route", "add", "default", "via", HOST_IP]):
        sh("ip", "netns", "exec", SITE_NS, *c)
    site = subprocess.Popen(["ip", "netns", "exec", SITE_NS, sys.executable,
                             os.path.join(ROOT, "tests", "e2e_servers.py"), "http", "SITE", SITE_IP])
    time.sleep(0.5)
    d = tempfile.mkdtemp()
    try:
        st = Store(os.path.join(d, "state.json"))
        st.mutate(lambda s: s["settings"].update(out_hosts=[SECOND]))
        eng = Engine(st)
        eng.addr_rt()[SECOND] = {"state": "ok", "seen": SECOND}      # проверка адреса — отдельно (юнит-тесты)
        t = system._container_target(NAME)
        before = eng._ct_default(t)
        eng._addr_pass(t, st.snapshot())
        k = eng._addr_rec()["slots"].get(SECOND)
        net = system.docker_get(f"/networks/zz-awgr-out-{k}") or {}
        results.append(("сеть Docker адреса создана с host_ipv4",
                         (net.get("Options") or {}).get("com.docker.network.host_ipv4") == SECOND, net.get("Options")))
        attached = (system.docker_get(f"/containers/{NAME}/json") or {})["NetworkSettings"]["Networks"]
        results.append(("сеть подключена к контейнеру сервера без перезапуска", f"zz-awgr-out-{k}" in attached,
                        list(attached)))
        results.append(("маршрут по умолчанию контейнера не поменялся", eng._ct_default(t) == before,
                        (before, eng._ct_default(t))))
        live = getattr(eng, "_addr_live", {})
        results.append(("путь адреса встал (интерфейс сети внутри контейнера)", bool(live.get(k)), live))
        path = os.path.join(d, "r.nft")
        with open(path, "w") as f:
            f.write(nftgen.generate("awg0", {}, [], {"rules": [], "default": "direct", "domain": []}, {}, None,
                                    addrs=live))
        r = t.ns(["nft", "-f", path], check=False)
        results.append(("правила с путём адреса встали в контейнере", r.returncode == 0, r.stderr))

        def get(mark):
            return t.ns([sys.executable, "-c", MARKED, SITE_IP, str(mark)], check=False, timeout=15).stdout.strip()
        got = get(nftgen.addr_mark(k))
        results.append(("«Напрямую — адрес» из контейнера: сайт видит второй адрес", got == f"SITE from {SECOND}", got))
        got = get(0)
        results.append(("«Напрямую» из контейнера: адрес хоста, как раньше", got == f"SITE from {HOST_IP}", got))
        eng._net_drop(t, f"zz-awgr-out-{k}", True)          # сеть пропала (сброс Docker, руками) — до прохода панели
        got = get(nftgen.addr_mark(k))
        results.append(("сеть адреса пропала: метка адреса — никуда, не с адреса хоста", got.startswith("FAIL"), got))
        eng._addr_routes = eng._addr_nets = None
        eng._addr_pass(t, st.snapshot())
        with open(path, "w") as f:          # проход ставит и правила nftables (интерфейс сети мог смениться)
            f.write(nftgen.generate("awg0", {}, [], {"rules": [], "default": "direct", "domain": []}, {}, None,
                                    addrs=getattr(eng, "_addr_live", {})))
        t.ns(["nft", "-f", path], check=False)
        got = get(nftgen.addr_mark(k))
        results.append(("проход панели подключил сеть снова: опять со второго адреса", got == f"SITE from {SECOND}", got))
        eng.remove_own_addrs()
    finally:
        site.kill()
        sh("ip", "netns", "del", SITE_NS, check=False)
        sh("ip", "link", "del", "awgrsite0", check=False)
        shutil.rmtree(d, ignore_errors=True)


# ------------------------------------------------------------------- 1.27.0: маршрутизатор и вход на настоящем Docker
IN_NET, IN_SUB, IN_IP = "awgr-e2e-in", "172.29.98.0/24", "172.29.98.2"     # своя сеть входа, как amnezia-dns-net
THIEF = "awgr-e2e-thief"        # чужой контейнер на адресе входа в связи
CLI_NS, CLI_HOST, CLI_IP, R_PORT = "awgrcli", "172.31.251.1", "172.31.251.2", 47331
# клиент обычного WireGuard (этап 2.2): WireGuard ядра в своей сети на хосте, конфиг — тот, что выдаёт панель
WCLI_NS, WCLI_HOST, WCLI_IP = "awgrwcl", "172.31.252.1", "172.31.252.2"
# «как у приложения»: свой start.sh без стража и правил панели — NAT клиентов в любой интерфейс (eth0, eth1 — и в связь)
APP_START = """#!/bin/bash
awg-quick down /opt/amnezia/awg/awg0.conf 2>/dev/null
awg-quick up /opt/amnezia/awg/awg0.conf
iptables -A FORWARD -i awg0 -j ACCEPT
iptables -A FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT
iptables -t nat -A POSTROUTING -s 10.8.2.0/24 -j MASQUERADE
tail -f /dev/null
"""
PROBE = r"""
import socket,sys
s=socket.socket(); s.settimeout(2)
try:
    s.connect((sys.argv[1], 80)); print(s.recv(100).decode())
except OSError as e: print("FAIL", e)
"""


def cli_sh(*cmd, check=False, timeout=20):
    return sh("nsenter", f"--net=/var/run/netns/{CLI_NS}", "--", *cmd, check=check, timeout=timeout)


def site_up():
    """«Сайт» в своей сети за хостом (как в addr_net): клиенты маршрутизатора выходят к нему через NAT Docker хоста."""
    sh("ip", "netns", "add", SITE_NS, check=False)
    sh("ip", "link", "add", "awgrsite0", "type", "veth", "peer", "name", "awgrsite1")
    sh("ip", "link", "set", "awgrsite1", "netns", SITE_NS)
    sh("ip", "addr", "add", f"{HOST_IP}/24", "dev", "awgrsite0")
    sh("ip", "link", "set", "awgrsite0", "up")
    for c in (["ip", "addr", "add", f"{SITE_IP}/24", "dev", "awgrsite1"], ["ip", "link", "set", "awgrsite1", "up"],
              ["ip", "link", "set", "lo", "up"], ["ip", "route", "add", "default", "via", HOST_IP]):
        sh("ip", "netns", "exec", SITE_NS, *c)
    return subprocess.Popen(["ip", "netns", "exec", SITE_NS, sys.executable,
                             os.path.join(ROOT, "tests", "e2e_servers.py"), "http", "SITE", SITE_IP])


# сеть клиента → команда, которая заново кладёт его пиров (reconnect): новое рукопожатие сразу, без прежних ключей сессии
RECONNECT: dict[str, list[str]] = {}


def reconnect(ns: str) -> None:
    """Клиент сразу шлёт новое рукопожатие: `setconf` кладёт его пиров заново. После перезапуска сервера клиент «слеп» ~15 с
    (шлёт старыми ключами, новое рукопожатие — только после 15 с без ответа): проверка моста «без панели мимо — 0» за 12 с
    видела 0 при любом поведении входа — и при входе без закрытого стража (проверка Ц, Ц1-08: за 45 с — 26 и 30 пакетов)."""
    if ns in RECONNECT:
        sh("nsenter", f"--net=/var/run/netns/{ns}", "--", *RECONNECT[ns], check=False)


def client_up(sc, cpriv, peer, srv_pub):
    """Настоящий клиент AmneziaWG (amneziawg-go) в своей сети на хосте: в туннель — только адрес сайта."""
    sh("ip", "netns", "add", CLI_NS, check=False)
    sh("ip", "link", "add", "awgrcli0", "type", "veth", "peer", "name", "awgrcli1")
    sh("ip", "link", "set", "awgrcli1", "netns", CLI_NS)
    sh("ip", "addr", "add", f"{CLI_HOST}/24", "dev", "awgrcli0")
    sh("ip", "link", "set", "awgrcli0", "up")
    for c in (["ip", "addr", "add", f"{CLI_IP}/24", "dev", "awgrcli1"], ["ip", "link", "set", "awgrcli1", "up"],
              ["ip", "link", "set", "lo", "up"]):
        cli_sh(*c, check=True)
    prof = awgserver.ClientProfile(host=CLI_HOST, port=R_PORT, server_pub=srv_pub, dns=["1.1.1.1"], mtu=1376,
                                   keepalive="5")
    up = awgconf.parse_upstream(awgserver.client_conf(sc, prof, peer, cpriv))
    log = open("/tmp/awgc.log", "w")
    proc = subprocess.Popen(["nsenter", f"--net=/var/run/netns/{CLI_NS}", "--", "amneziawg-go", "-f", "awgc"],
                            stdout=log, stderr=log)
    for _ in range(50):
        if os.path.exists("/var/run/amneziawg/awgc.sock"):
            break
        time.sleep(0.1)
    with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
        f.write(up.setconf)
    cli_sh("awg", "setconf", "awgc", f.name, check=True)
    RECONNECT[CLI_NS] = ["awg", "setconf", "awgc", f.name]
    cli_sh("ip", "addr", "add", f"{up.address}/32", "dev", "awgc", check=True)
    cli_sh("ip", "link", "set", "awgc", "mtu", "1376", "up", check=True)
    cli_sh("ip", "route", "add", f"{SITE_IP}/32", "dev", "awgc", check=True)
    return proc


def wg_client_up(conf: str) -> None:
    """Настоящий клиент обычного WireGuard (WireGuard ядра) в своей сети на хосте с конфигом, который выдала панель:
    `wg-quick strip` берёт из него то, что понимает `wg setconf` (как wg-quick up), в туннель — только адрес сайта."""
    sh("ip", "netns", "add", WCLI_NS, check=False)
    sh("ip", "link", "add", "awgrwcl0", "type", "veth", "peer", "name", "awgrwcl1")
    sh("ip", "link", "set", "awgrwcl1", "netns", WCLI_NS)
    sh("ip", "addr", "add", f"{WCLI_HOST}/24", "dev", "awgrwcl0")
    sh("ip", "link", "set", "awgrwcl0", "up")
    for c in (["ip", "addr", "add", f"{WCLI_IP}/24", "dev", "awgrwcl1"], ["ip", "link", "set", "awgrwcl1", "up"],
              ["ip", "link", "set", "lo", "up"]):
        sh("nsenter", f"--net=/var/run/netns/{WCLI_NS}", "--", *c)
    d = tempfile.mkdtemp()
    path = os.path.join(d, "wgc.conf")
    with open(path, "w") as f:
        f.write(conf)
    os.chmod(path, 0o600)
    stripped = os.path.join(d, "wgc.strip")
    with open(stripped, "w") as f:
        f.write(sh("wg-quick", "strip", path).stdout)
    addr = re.search(r"^Address\s*=\s*([^,\s]+)", conf, re.M).group(1)
    for c in (["ip", "link", "add", "wgc", "type", "wireguard"], ["wg", "setconf", "wgc", stripped],
              ["ip", "addr", "add", addr, "dev", "wgc"], ["ip", "link", "set", "wgc", "mtu", "1420", "up"],
              ["ip", "route", "add", f"{SITE_IP}/32", "dev", "wgc"]):
        sh("nsenter", f"--net=/var/run/netns/{WCLI_NS}", "--", *c)
    os.unlink(path)                                     # с ключом клиента; без адреса и DNS — для reconnect
    RECONNECT[WCLI_NS] = ["wg", "setconf", "wgc", stripped]


def visit(ns=CLI_NS, ip=SITE_IP) -> str:
    return sh("nsenter", f"--net=/var/run/netns/{ns}", "--", sys.executable, "-c", PROBE, ip,
              check=False, timeout=20).stdout.strip()


def wait_site(secs=45, ns=CLI_NS) -> str:
    end, got = time.time() + secs, ""
    while time.time() < end:
        got = visit(ns)
        if got.startswith("SITE"):
            return got
        time.sleep(0.5)
    return got


# третий счётчик — адрес самого клиента AmneziaWG (подсеть сервера входа в router_mode, 10.8.2.0/24): так к сайту приходит
# только пакет мимо маршрутизатора без подмены (вход без стража; его отбросит таблица хоста awgr_out — считать до неё)
COUNT = (f"table inet awgr_e2e_cnt {{\n chain f {{\n  type filter hook forward priority -10; policy accept;\n"
         f"  ip saddr {IN_SUB} ip daddr {SITE_IP} counter\n"
         f"  ip saddr 172.17.0.0/16 ip daddr {SITE_IP} counter\n"
         f"  ip saddr 10.8.2.0/24 ip daddr {SITE_IP} counter\n }}\n}}\n")


_BASE = [0, 0, 0]


def _counts() -> list[int]:
    p = sh("nft", "-j", "list", "table", "inet", "awgr_e2e_cnt", check=False)
    got = [e["counter"]["packets"] for x in json.loads(p.stdout or "{}").get("nftables", [])
           for e in (x.get("rule", {}).get("expr") or []) if "counter" in e]
    return (got + [0, 0, 0])[:3]


def counts() -> tuple[int, int, int]:
    """Пакеты к сайту на хосте с прошлого reset_counts: (из сети входа — мимо маршрутизатора, от маршрутизатора, с адресом
    клиента AmneziaWG — мимо маршрутизатора без подмены)."""
    a, b, c = _counts()
    return a - _BASE[0], b - _BASE[1], c - _BASE[2]


def clean(n=None) -> bool:
    """«Мимо — 0»: ни через NAT входа, ни с адресом самого клиента. У входа со стражем своего NAT нет, и пакет мимо маршрутизатора
    уходит именно с адресом клиента: по одному первому счётчику эта утечка была бы не видна (Я13б.10)."""
    n = n or counts()
    return n[0] == 0 and n[2] == 0


def reset_counts():
    # «nft reset counters» сбрасывает только именованные счётчики, а здесь — счётчики правил: считать от отметки
    _BASE[:] = _counts()


class Watch:
    """Клиент ходит на сайт каждые 0,3 с, пока идёт перезапуск: сколько раз прошёл."""

    def __init__(self, ns=CLI_NS):
        self.ns = ns
        self.ok, self.fail, self.stop = 0, 0, threading.Event()
        self.th = threading.Thread(target=self._run, daemon=True)
        self.th.start()

    def _run(self):
        while not self.stop.is_set():
            if visit(self.ns).startswith("SITE"):
                self.ok += 1
            else:
                self.fail += 1
            time.sleep(0.3)

    def done(self):
        self.stop.set()
        self.th.join(10)
        return self.ok, self.fail


def router_mode(results, sc_priv) -> None:
    """1.27.0, этап 2.1: режим контейнера на настоящем Docker. Вход — контейнер сервера из одного образа (этап 2.5; своя точка
    входа — start.sh) в своей сети (как у приложения), маршрутизатор панель создаёт сама (system.router_target: связь,
    контейнер из того же образа с router.sh), проход панели — настоящий Engine.reconcile. Клиент — настоящий amneziawg-go в своей сети на хосте, «сайт» —
    за хостом; счётчики хоста видят, откуда к сайту пришли пакеты: из сети входа (мимо маршрутизатора) или от
    маршрутизатора. Перезапуски: маршрутизатора, входа, всего Docker; вход «как у приложения» — страж ставит панель, запуск
    панелью — через ворота. Связь — macvlan; где ядро не умеет macvlan (E2E_NO_MACVLAN: модуль запрещён) — пара veth от
    панели: тогда после перезапуска без панели клиенты ждут её (0 пакетов мимо), с ней — работают. Переход macvlan → veth →
    macvlan при работающих клиентах — тоже без пакетов мимо."""
    import logging
    from app import config, routernet
    from app.engine import common as ecommon
    logging.basicConfig(level=logging.INFO, format="  log %(name)s: %(message)s")
    data = tempfile.mkdtemp()
    # вход обычного WireGuard (этап 2.2): его создаёт и ведёт проход панели; папка сервера — на диске хоста
    wg_dir = tempfile.mkdtemp(prefix="awgr-wg-")
    config.WG_HOST_DIR = wg_dir
    wg = {"on": False, "net": None}
    os.makedirs(ecommon.RUN_DIR, exist_ok=True)
    config.AWG_MODE, config.AWG_CONTAINER, config.ROUTER_IMAGE = "container", NAME, IMAGE
    # вход SOCKS5 (этап 2.4, часть 3б): его папка — на диске хоста, образ — тот же один образ (этап 2.5)
    config.SOCKS_HOST_DIR, config.SOCKS_IMAGE = tempfile.mkdtemp(prefix="awgr-socks-"), SOCKS_IMAGE
    vols0 = dangling()
    routernet._probe.clear()
    kind = "macvlan" if routernet.macvlan_ok() else "veth"
    print(f"  связь на этой машине: {kind}")
    if os.environ.get("E2E_NO_MACVLAN"):
        results.append(("1.27.0: macvlan запрещён — панель это видит (запасной способ)", kind == "veth", kind))
    sc = awgserver.new_server(sc_priv, R_PORT, "10.8.2.0/24", awgserver.generate_params(True), amnezia_style=True)
    cpriv = sh("awg", "genkey").stdout.strip()
    cpub = sh("awg", "pubkey", input=cpriv + "\n").stdout.strip()
    sc.peers.append(awgserver.Peer(cpub, sh("awg", "genpsk").stdout.strip(), f"{sc.next_ip()}/32"))
    with open(os.path.join(data, "awg0.conf"), "w") as f:
        f.write(sc.render())
    with open(os.path.join(data, "clientsTable"), "w") as f:
        f.write(ROWS)
    app_start = os.path.join(data, "app-start.sh")
    with open(app_start, "w") as f:
        f.write(APP_START)
    os.chmod(app_start, 0o755)
    srv_pub = sh("awg", "pubkey", input=sc_priv + "\n").stdout.strip()
    site, cli = site_up(), None
    seen = []
    threading.Thread(target=lambda: system.docker_events(seen.append), daemon=True).start()

    def run_input(app=False):
        sh("docker", "rm", "-f", NAME, check=False)
        extra = ["-v", f"{app_start}:/opt/amnezia/start.sh:ro"] if app else []
        sh("docker", "run", "-d", "--name", NAME, "--privileged", "--network", IN_NET, "--ip", IN_IP,
           "--sysctl", "net.ipv4.conf.all.rp_filter=2", "--restart", "no" if app else "always",
           "-p", f"{R_PORT}:{R_PORT}/udp", "-v", f"{data}:/opt/amnezia/awg", *extra, *SRV_ENTRY, IMAGE, *SRV_CMD)
        return wait_awg0()

    def router_info():
        return system.docker_get(f"/containers/{config.ROUTER_NAME}/json") or {}

    def pid_of(name):
        st = (system.docker_get(f"/containers/{name}/json") or {}).get("State") or {}
        return st.get("Pid") if st.get("Running") else None

    def in_ns(name, *cmd, **kw):
        pid = pid_of(name)
        return sh("nsenter", "-t", str(pid), "-n", "--", *cmd, check=False, **kw) if pid else None

    def wleaks() -> int:
        """Пакеты к сайту на хосте с адресом клиента WireGuard (у входа WireGuard своего NAT нет: так выглядит только путь
        мимо маршрутизатора) с прошлого wreset."""
        if not wg["net"]:
            return 0
        p = sh("nft", "-j", "list", "table", "inet", "awgr_e2e_wg", check=False)
        got = sum(e["counter"]["packets"] for x in json.loads(p.stdout or "{}").get("nftables", [])
                  for e in (x.get("rule", {}).get("expr") or []) if "counter" in e)
        return got - wg.get("base", 0)

    def wreset():
        wg["base"] = 0
        wg["base"] = wleaks() if wg["net"] else 0

    def wg_link(lay, want):
        """Вход WireGuard в связи того вида, что want: macvlan — сеть Docker с его постоянным адресом; veth — его пара к
        мосту маршрутизатора (решение владельца 2026-12-06: мост, по паре от каждого входа)."""
        wi = system.docker_get(f"/containers/{config.WG_NAME}/json") or {}
        wa = in_ns(config.WG_NAME, "ip", "-4", "addr")
        wa = wa.stdout if wa else ""
        if want == "macvlan":
            return routernet.link_ip_of(wi) == lay["wg"] and routernet.VETH_NAME not in wa, (routernet.link_ip_of(wi), wa)
        rl = in_ns(config.ROUTER_NAME, "ip", "-d", "-j", "link", "show")
        ports = {x["ifname"] for x in json.loads(rl.stdout or "[]") if x.get("master") == routernet.VETH_NAME} if rl else set()
        return f"{lay['wg']}/" in wa and routernet.VETH_NAME in wa and ports >= {"awlpawg", "awlpwg"}, (wa[-200:], ports)

    def link_state(lay, want):
        """Связь того вида, что want: macvlan — сеть Docker; veth — пара от панели (сети Docker нет)."""
        net = system.docker_get(f"/networks/{config.LINK_NAME}")
        ra, ia = in_ns(config.ROUTER_NAME, "ip", "-4", "addr"), in_ns(NAME, "ip", "-4", "addr")
        ra, ia = (ra.stdout if ra else ""), (ia.stdout if ia else "")
        if want == "macvlan":
            return bool(net) and net.get("Driver") == "macvlan" and net.get("Internal") is True and any(
                (c.get("AuxiliaryAddresses") or {}).get("ready") for c in (net.get("IPAM") or {}).get("Config") or []) \
                and routernet.VETH_NAME not in ra + ia, (net and net.get("Driver"), ra[-200:], ia[-200:])
        return not net and f"{lay['router']}/" in ra and routernet.VETH_NAME in ra and f"{lay['awg']}/" in ia \
            and routernet.VETH_NAME in ia and routernet.link_mark().get("kind") == "veth", (net, ra[-200:], ia[-200:])

    def restart_case(label, do, secs, nss=None, others=()):
        """Перезапуск без прохода панели: macvlan — клиенты снова ходят сами (router.sh, start.sh); veth — ждут панель.
        Мимо маршрутизатора — 0 всё время; с проходом панели — ходят. nss — чьих клиентов смотреть: по умолчанию клиент
        AmneziaWG и (если вход WireGuard работает) клиент WireGuard; others — клиенты, которые не должны заметить ничего
        (перезапуск одного входа: пара другого к мосту и его связь остаются)."""
        nss = nss or [CLI_NS, *([WCLI_NS] if wg["on"] else [])]
        calm = {ns: Watch(ns) for ns in others}
        reset_counts()
        wreset()
        w = Watch(nss[0])
        do()
        if kind == "macvlan":
            got = {ns: wait_site(secs, ns) for ns in nss}
        else:
            # без панели связи нет: клиент ждёт её, мимо — 0. Клиенты переподключаются сразу и раз в 3 с (сервер входа
            # поднимается не мгновенно), иначе «слепой» клиент проспал бы всё окно и вход без закрытого стража не был бы виден
            # (Ц1-08)
            end = time.time() + 15
            while time.time() < end:
                for ns in nss:
                    reconnect(ns)
                time.sleep(3)
            got = {ns: visit(ns) for ns in nss}
        ok, fail = w.done()
        n, wn = counts(), wleaks()
        for ns, cw in calm.items():
            cok, cfail = cw.done()
            who = "клиенты WireGuard" if ns == WCLI_NS else "клиенты AmneziaWG"
            results.append((f"1.27.0: {label} — {who} не заметили ничего", cok > 0 and cfail == 0, (cok, cfail)))
        for ns in nss:
            who = "клиент WireGuard" if ns == WCLI_NS else "клиент"
            if kind == "macvlan":
                results.append((f"1.27.0: {label} — без панели {who} снова через маршрутизатор, мимо — 0",
                                got[ns].startswith("SITE") and clean(n) and wn == 0, (got[ns], n, wn, ok, fail)))
            else:
                results.append((f"1.27.0: {label} — без панели связи нет, {who} ждёт её, мимо — 0",
                                not got[ns].startswith("SITE") and clean(n) and wn == 0,
                                (got[ns], n, wn, ok, fail)))
        reset_counts()
        wreset()
        passes()
        for ns in nss:
            who = "клиент WireGuard" if ns == WCLI_NS else "клиент"
            got = wait_site(60, ns)
            n, wn = counts(), wleaks()
            results.append((f"1.27.0: {label} — с проходом панели {who} работает, мимо — 0",
                            got.startswith("SITE") and clean(n) and wn == 0, (got, n, wn)))

    try:
        sh("docker", "network", "rm", IN_NET, check=False)
        sh("docker", "network", "create", "--subnet", IN_SUB, IN_NET)
        sh("nft", "-f", "-", input=COUNT)
        results.append(("1.27.0: вход поднялся (свой контейнер, своя сеть)", run_input(), ""))
        cli = client_up(sc, cpriv, sc.peer(cpub), srv_pub)
        reset_counts()
        got = wait_site()
        n = counts()
        results.append(("1.27.0: до панели 1.27.0 клиент ходит через NAT входа (тест видит дорогу мимо маршрутизатора)",
                        got.startswith("SITE") and n[0] > 0, (got, n)))

        st = Store(os.path.join(data, "state.json"))
        eng = Engine(st)

        def passes(n=3):
            """Проходы панели, как в работе (события Docker и RECONCILE_INTERVAL будят их один за другим)."""
            for _ in range(n):
                eng.reconcile()
                time.sleep(1)
        passes(1)
        t = eng.target
        results.append(("1.27.0: цель панели — маршрутизатор, сервер — вход",
                        getattr(t, "kind", None) == "router" and system.server_of(t).name == NAME,
                        (getattr(t, "kind", None), eng.target_error)))
        lay = dict(t.link) if getattr(t, "kind", None) == "router" else routernet.layout("10.255.255.240/28")
        good, detail = link_state(lay, kind)
        results.append((f"1.27.0: связь — {kind}", good, detail))
        ri = router_info()
        results.append(("1.27.0: маршрутизатор — из образа сервера, запущен, автозапуск always",
                        (ri.get("State") or {}).get("Running") and ri.get("Config", {}).get("Image") == IMAGE
                        and (ri.get("HostConfig") or {}).get("RestartPolicy", {}).get("Name") == "always",
                        (ri.get("State"), ri.get("Config", {}).get("Image"))))
        tab = in_ns(config.ROUTER_NAME, "nft", "list", "table", "ip", "awgr")
        addrs = in_ns(config.ROUTER_NAME, "ip", "-4", "addr").stdout
        results.append(("1.27.0: в маршрутизаторе правила панели (c_link) и адрес готовности",
                        tab is not None and "chain c_link" in tab.stdout and f"{lay['ready']}/" in addrs, addrs))
        g = sh("docker", "exec", NAME, "nft", "list", "table", "ip", routernet.GUARD_TABLE, check=False)
        results.append(("1.27.0: во входе страж (только на адрес готовности)",
                        f"rt ip nexthop {lay['ready']}" in g.stdout, g.stderr or g.stdout[-300:]))
        results.append(("1.27.0: свой вход — файл стража рядом с конфигом (его поставит start.sh после перезагрузки)",
                        os.path.exists(os.path.join(data, routernet.GUARD_NAME.format(iface="awg0"))), os.listdir(data)))
        def roads():
            """Маршруты маршрутизатора к клиентам и какими они должны быть: с размером туннеля каждого входа (Я1а.10)."""
            r = in_ns(config.ROUTER_NAME, "ip", "-4", "route")
            want = [f"via {lay[p]} dev \\S+ mtu lock {sh('docker', 'exec', c, 'cat', f'/sys/class/net/{w}/mtu').stdout.strip()}"
                    for p, c, w in (("awg", NAME, "awg0"), ("wg", config.WG_NAME, "awgw0"))]
            return all(re.search(x, r.stdout if r else "") for x in want), (want, r and r.stdout)      # имена eth* меняются (П34)
        results.append(("Я1а.10: маршруты к клиентам — с размером туннеля их входа", *roads()))
        hold = f"/proc/{(ri.get('State') or {}).get('Pid')}/root{routernet.ROUTER_HOLD}"
        results.append(("1.27.0: у маршрутизатора файл правил «до панели»", os.path.exists(hold), hold))
        reset_counts()
        got = wait_site(30)
        n = counts()
        results.append(("1.27.0: клиент через маршрутизатор («Напрямую» — его NAT), мимо — 0 пакетов",
                        got.startswith("SITE") and clean(n) and n[1] > 0, (got, n)))

        # ---- вход обычного WireGuard (этап 2.2): его создал этот же проход панели (С21), рядом с AmneziaWG
        wi = system.docker_get(f"/containers/{config.WG_NAME}/json") or {}
        wg["net"] = getattr(t, "wg_net", None)
        results.append(("2.2: вход WireGuard создан проходом панели: работает, образ сервера, автозапуск always",
                        (wi.get("State") or {}).get("Running") and wi.get("Config", {}).get("Image") == IMAGE
                        and (wi.get("HostConfig") or {}).get("RestartPolicy", {}).get("Name") == "always"
                        and getattr(t, "wg", None) is not None and bool(wg["net"]),
                        (wi.get("State"), wg["net"], eng.target_error)))
        good, detail = wg_link(lay, kind)
        results.append((f"2.2: вход WireGuard в связи ({kind}) со своим постоянным адресом", good, detail))
        g = sh("docker", "exec", config.WG_NAME, "nft", "list", "table", "ip", routernet.GUARD_TABLE, check=False)
        results.append(("2.2: во входе WireGuard страж (только на адрес готовности)",
                        f"rt ip nexthop {lay['ready']}" in g.stdout and 'iifname "awgw0"' in g.stdout,
                        g.stderr or g.stdout[-300:]))
        results.append(("2.2: файл стража входа WireGuard — на диске хоста рядом с его конфигом",
                        os.path.exists(os.path.join(wg_dir, routernet.GUARD_NAME.format(iface="awgw0"))),
                        os.listdir(wg_dir)))
        kl = sh("docker", "exec", config.WG_NAME, "ip", "-d", "link", "show", "awgw0", check=False)
        results.append(("2.2, С4: сервер WireGuard — на WireGuard ядра", "wireguard" in kl.stdout,
                        kl.stderr or kl.stdout[-200:]))
        if wg["net"]:
            sh("nft", "-f", "-", input=(f"table inet awgr_e2e_wg {{\n chain f {{\n  type filter hook forward priority -10;"
                                        f" policy accept;\n  ip saddr {wg['net']} ip daddr {SITE_IP} counter\n }}\n}}\n"))
            st.mutate(lambda s: s["settings"].__setitem__("client_host", WCLI_HOST))
            pk = eng.srv.add_client("wg-e2e", "wg")
            wconf = eng.srv.client_config(pk)["conf"]
            port = (wginput.read_conf() or awgserver.ServerConf()).port
            results.append(("2.2: конфиг клиента WireGuard — обычный WireGuard: без маскировки, MTU 1420, адрес и порт входа",
                            not re.search(r"^(Jc|Jmin|S1|H1|I1)\s*=", wconf, re.M) and "MTU = 1420" in wconf
                            and f"Endpoint = {WCLI_HOST}:{port}" in wconf, wconf))
            wg_client_up(wconf)
            reset_counts()
            wreset()
            got = wait_site(45, WCLI_NS)
            n, wn = counts(), wleaks()
            wg["on"] = got.startswith("SITE")
            results.append(("2.2: клиент WireGuard (ядро) через маршрутизатор, мимо — 0",
                            wg["on"] and clean(n) and n[1] > 0 and wn == 0, (got, n, wn)))
            # без стража у входа WireGuard дорога мимо маршрутизатора — с адресом клиента: счётчик её видит
            sh("docker", "exec", config.WG_NAME, "nft", "delete", "table", "ip", routernet.GUARD_TABLE, check=False)
            sh("docker", "exec", config.WG_NAME, "ip", "rule", "del", "pref", str(routernet.GUARD_RT), check=False)
            for _ in range(3):
                visit(WCLI_NS)
            seen_way = wleaks()
            results.append(("2.2: без стража клиент WireGuard ушёл бы мимо маршрутизатора (тест видит дорогу)",
                            seen_way > 0, seen_way))
            passes()                                    # страж по факту (Ф1-05): проход ставит его снова
            g = sh("docker", "exec", config.WG_NAME, "nft", "list", "table", "ip", routernet.GUARD_TABLE, check=False)
            wreset()
            got = wait_site(45, WCLI_NS)
            results.append(("2.2: проход панели вернул стража входа WireGuard, клиент снова через маршрутизатор",
                            g.returncode == 0 and got.startswith("SITE") and wleaks() == 0, (got, wleaks())))

        # проверка Ф, Ф1-02: маршрутизатор пересылает без своих правил (Docker до 28 после его перезапуска даёт прежний адрес
        # оборудования, и вход шлёт ему трафик клиентов ещё до router.sh) — пакеты с адресом клиента не уходят с сервера:
        # их отбрасывает таблица хоста; без неё сайт их получил бы (тест видит окно)
        sh("ip", "netns", "exec", SITE_NS, "nft", "-f", "-", input=(
            "table inet awgr_e2e_site {\n chain p {\n  type filter hook prerouting priority -300; policy accept;\n"
            "  ip saddr 10.8.2.0/24 counter\n }\n}\n"))

        def site_from_clients():
            p = sh("ip", "netns", "exec", SITE_NS, "nft", "-j", "list", "table", "inet", "awgr_e2e_site", check=False)
            return sum(e["counter"]["packets"] for x in json.loads(p.stdout or "{}").get("nftables", [])
                       for e in (x.get("rule", {}).get("expr") or []) if "counter" in e)
        out_tab = sh("nft", "list", "table", "inet", routernet.OUT_TABLE, check=False)

        def covered(text, *nets):
            """Подсети клиентов закрыты таблицей хоста (nft сливает соседние: 10.8.2.0/24 и 10.8.3.0/24 — 10.8.2.0/23)."""
            m = re.search(r"ip saddr \{([^}]*)\}", text) or re.search(r"ip saddr (\S+)", text)
            got = [ipaddress.ip_network(x.strip()) for x in (m.group(1).split(",") if m else []) if x.strip()]
            return all(any(ipaddress.ip_network(n).subnet_of(g) for g in got) for n in nets if n)
        results.append(("Ф1-02: на хосте таблица «адрес клиента из сетей маршрутизатора наружу — отказ» (и подсеть WireGuard)",
                        out_tab.returncode == 0 and covered(out_tab.stdout, "10.8.2.0/24", wg["net"]),
                        out_tab.stdout[-300:]))
        in_ns(config.ROUTER_NAME, "nft", "flush", "ruleset")
        reset_counts()
        s0 = site_from_clients()
        for _ in range(3):
            visit()
        s1 = site_from_clients()
        n = counts()
        results.append(("Я13б.10: пакет с адресом клиента счётчик «мимо» видит (без этого «мимо — 0» ничего не значит)",
                        n[2] > 0 and not clean(n), n))
        results.append(("Ф1-02: маршрутизатор без правил — к сайту с адресом клиента не пришло ни одного пакета",
                        s1 == s0, (s0, s1)))
        sh("nft", "delete", "table", "inet", routernet.OUT_TABLE, check=False)
        for _ in range(3):
            visit()
        s2 = site_from_clients()
        results.append(("Ф1-02: без таблицы хоста те же пакеты дошли бы до сайта (окно видно)", s2 > s1, (s1, s2)))
        passes()
        got = wait_site(30)
        out_tab = sh("nft", "list", "table", "inet", routernet.OUT_TABLE, check=False)
        results.append(("Ф1-02: проход панели вернул правила маршрутизатора и таблицу хоста",
                        got.startswith("SITE") and out_tab.returncode == 0, (got, out_tab.returncode)))

        seen.clear()
        restart_case("перезапуск маршрутизатора", lambda: sh("docker", "restart", "-t", "1", config.ROUTER_NAME), 40)
        results.append(("1.27.0: панель узнаёт о запуске маршрутизатора из событий Docker", config.ROUTER_NAME in seen,
                        seen))
        if kind == "macvlan":
            tab = in_ns(config.ROUTER_NAME, "nft", "list", "table", "ip", "awgr")
            results.append(("1.27.0: router.sh после перезапуска: правила «до панели» стоят",
                            tab is not None and "chain c_link" in tab.stdout, ""))
            sh("docker", "restart", "-t", "1", config.ROUTER_NAME)              # без проходов: маршруты кладёт сам router.sh
            for _ in range(20):
                time.sleep(0.5)
                if (good := roads())[0]:
                    break
            results.append(("Я1а.10: router.sh после перезапуска: размер туннелей — из файла", *good))
        # перезапуск одного входа: его клиенты возвращаются (macvlan — сами, veth — с панелью), клиенты другого входа не
        # замечают ничего (у каждого своя пара к мосту маршрутизатора)
        restart_case("перезапуск входа", lambda: sh("docker", "restart", "-t", "1", NAME), 60, nss=[CLI_NS],
                     others=[WCLI_NS] if wg["on"] else ())
        # чужие руки в сетях контейнеров (Я1б.06, Я1б.09): ответы настоящего Docker — в юнит-тестах он подделан
        reset_counts()
        wreset()
        pid = pid_of(config.ROUTER_NAME)
        sh("docker", "network", "disconnect", "-f", "bridge", config.ROUTER_NAME)
        cut = visit()
        passes(1)
        got, n = wait_site(30), counts()
        results.append(("Я1б.06: маршрутизатор отключили от bridge — проход подключил его снова, контейнер тот же, мимо — 0",
                        not cut.startswith("SITE") and got.startswith("SITE") and pid_of(config.ROUTER_NAME) == pid and clean(n) and wleaks() == 0,
                        (cut, got, pid, n, in_ns(config.ROUTER_NAME, "ip", "route", "show", "default").stdout)))
        if kind == "macvlan" and wg["on"]:
            since = time.time()
            sh("docker", "network", "disconnect", "-f", config.LINK_NAME, NAME)
            sh("docker", "run", "-d", "--name", THIEF, "--network", config.LINK_NAME, "--ip", lay["awg"], "--entrypoint", "sleep", IMAGE, "600")
            passes()
            cut, got, why = visit(), wait_site(20, WCLI_NS), eng.target.link_refused if eng.target else None
            said = [e["msg"].key for e in eng.events if e["t"] >= since and e["level"] in ("warn", "error")]
            results.append(("Я1б.09: адрес входа AmneziaWG в связи занят — клиенты WireGuard работают, причина сказана один раз, мимо — 0",
                            got.startswith("SITE") and not cut.startswith("SITE") and bool(why) and said == ["ev.guard_closed"] and clean(counts())
                            and wleaks() == 0, (cut, got, str(why), said, counts(), eng.target_error)))
            sh("docker", "rm", "-f", THIEF)
            passes(1)
            got, n = wait_site(60), counts()
            results.append(("Я1б.09: адрес освободился — следующий проход вернул вход в связь, мимо — 0",
                            got.startswith("SITE") and eng.target.link_refused is None and clean(n), (got, eng.target.link_refused, n)))
        if wg["on"]:
            restart_case("перезапуск входа WireGuard", lambda: sh("docker", "restart", "-t", "1", config.WG_NAME), 60,
                         nss=[WCLI_NS], others=[CLI_NS])
        restart_case("перезапуск Docker", lambda: sh("systemctl", "restart", "docker"), 90)

        # маршрутизатор остановлен: трафику некуда идти
        sh("docker", "stop", "-t", "1", config.ROUTER_NAME)
        reset_counts()
        time.sleep(1)
        got = visit()
        n = counts()
        results.append(("1.27.0: маршрутизатор остановлен — клиенту некуда идти, мимо — 0",
                        not got.startswith("SITE") and clean(n), (got, n)))
        passes()                                        # панель запускает его сама (routernet.ensure_router)
        got = wait_site(40)
        results.append(("1.27.0: маршрутизатор остановлен — панель запустила его, работает",
                        got.startswith("SITE") and pid_of(config.ROUTER_NAME), got))

        if kind == "veth":
            # оборванная укладка пары (вход упал между двумя переносами; стенд части 2б — быстрая череда падений): конец с
            # рабочим именем остался в маршрутизаторе — новая пара с тем же именем туда не переносилась («File exists»),
            # и связи не было до перезапуска маршрутизатора
            rp, ip_ = pid_of(config.ROUTER_NAME), pid_of(NAME)
            in_ns(config.ROUTER_NAME, "ip", "link", "del", "awlpawg")
            sh("nsenter", "-t", str(rp), "-n", "--", "ip", "link", "add", f"awlr{ip_ % 100000}", "type", "veth", "peer",
               "name", "awli1")
            reset_counts()
            passes()
            got = wait_site(60)
            n = counts()
            good, detail = link_state(lay, "veth")
            left = in_ns(config.ROUTER_NAME, "ip", "-o", "link")
            left = left.stdout if left is not None else "?"
            results.append(("1.27.0: недоделанная пара от оборванной укладки убрана, связь легла заново, мимо — 0",
                            good and got.startswith("SITE") and clean(n) and not re.search(r"awl[ri]\d", left),
                            (detail, got, n, left[-300:])))

        if wg["on"]:
            # С9, Р6: смена порта WireGuard из панели (users.update_wg — то, что зовёт PUT /api/server с «wg»). Занятый порт
            # (порт AmneziaWG) — ошибка у поля, вход не тронут; свободный — пересоздаётся только вход WireGuard, клиенты
            # AmneziaWG не замечают ничего
            wid = (system.docker_get(f"/containers/{config.WG_NAME}/json") or {}).get("Id")
            try:
                eng.srv.update_wg({"port": R_PORT})
                busy = None
            except users.UserError as e:
                busy = e.msg.key
            wi = system.docker_get(f"/containers/{config.WG_NAME}/json") or {}
            results.append(("2.2, Р6: занятый порт WireGuard (порт AmneziaWG) — ошибка у поля, вход не пересоздан",
                            busy == "srv.port_busy" and wi.get("Id") == wid, (busy, wid, wi.get("Id"))))
            sc = wginput.read_conf()
            newp = wginput.pick_port(avoid=[R_PORT, sc.port, config.PANEL_PORT])
            reset_counts()
            wreset()
            aw = Watch()
            try:
                res = eng.srv.update_wg({"port": newp})
            except users.UserError as e:
                res = {"error": e.msg.key}
            passes()
            ok, fail = aw.done()
            wi = system.docker_get(f"/containers/{config.WG_NAME}/json") or {}
            results.append(("2.2, С9: новый порт из панели — пересоздан только вход WireGuard (новый контейнер, новый порт)",
                            wi.get("Id") != wid and newp in system._udp_ports(wi) and res.get("configs") is True,
                            (wid, wi.get("Id"), newp, res)))
            results.append(("2.2, С9: смену порта WireGuard клиенты AmneziaWG не заметили", ok > 0 and fail == 0,
                            (ok, fail)))
            wpub = re.search(r"^PublicKey\s*=\s*(\S+)", wconf, re.M).group(1)
            sh("nsenter", f"--net=/var/run/netns/{WCLI_NS}", "--", "wg", "set", "wgc", "peer", wpub, "endpoint",
               f"{WCLI_HOST}:{newp}")
            # и в файле переподключения (reconnect): иначе он вернул бы клиенту прежний порт
            stripped = RECONNECT[WCLI_NS][-1]
            with open(stripped) as f:
                text = re.sub(r"^(Endpoint\s*=\s*\S+):\d+$", rf"\g<1>:{newp}", f.read(), flags=re.M)
            with open(stripped, "w") as f:
                f.write(text)
            got = wait_site(60, WCLI_NS)
            n, wn = counts(), wleaks()
            results.append(("2.2, С9: клиент WireGuard на новом порту работает, мимо — 0",
                            got.startswith("SITE") and clean(n) and wn == 0, (got, n, wn)))

            # «интерфейс пропал» у входа WireGuard (как у AmneziaWG): контейнер работает, а awgw0 нет — панель перезапускает
            # вход после SERVER_GRACE (здесь 2 с); клиент WireGuard снова работает, клиенты AmneziaWG не замечают ничего
            from app.engine import server as eserver
            grace, eserver.SERVER_GRACE = eserver.SERVER_GRACE, 2
            try:
                wpid = pid_of(config.WG_NAME)
                reset_counts()
                wreset()
                aw = Watch()
                in_ns(config.WG_NAME, "ip", "link", "del", "awgw0")
                lost = visit(WCLI_NS)
                passes(1)
                time.sleep(3)
                passes()
                got = wait_site(60, WCLI_NS)
                ok, fail = aw.done()
                n, wn = counts(), wleaks()
                results.append(("2.2: интерфейс WireGuard пропал — панель перезапустила вход, его клиент снова работает, "
                                "мимо — 0", not lost.startswith("SITE") and pid_of(config.WG_NAME) not in (None, wpid)
                                and got.startswith("SITE") and clean(n) and wn == 0, (lost, wpid, got, n, wn)))
                results.append(("2.2: пропажу интерфейса WireGuard клиенты AmneziaWG не заметили", ok > 0 and fail == 0,
                                (ok, fail)))
            finally:
                eserver.SERVER_GRACE = grace

            # С7: выключатель. Выключен — контейнер входа остановлен и без автозапуска, его клиенты не проходят никуда;
            # проход панели его не запускает, а запущенный руками останавливает снова (и пока он работал — его подсети нет в
            # правилах маршрутизатора); клиенты AmneziaWG не замечают ничего. Включили — тот же вход, клиент работает
            reset_counts()
            wreset()
            aw = Watch()
            res = eng.srv.update_wg({"on": False})
            wi = system.docker_get(f"/containers/{config.WG_NAME}/json") or {}
            time.sleep(1)
            got = visit(WCLI_NS)
            results.append(("2.2, С7: выключен — вход остановлен, автозапуск «no», его клиент не проходит, мимо — 0",
                            not (wi.get("State") or {}).get("Running") and res["wg"]["on"] is False
                            and (wi.get("HostConfig") or {}).get("RestartPolicy", {}).get("Name") == "no"
                            and not got.startswith("SITE") and wleaks() == 0, (wi.get("State"), res, got, wleaks())))
            passes(2)
            results.append(("2.2, С7: выключенный проход панели не запускает", pid_of(config.WG_NAME) is None, ""))
            sh("docker", "start", config.WG_NAME)
            by_hand, end = "", time.time() + 15            # переподключать всё окно (Ц1-08): «слепой» клиент не видит дорогу
            while time.time() < end and not by_hand.startswith("SITE"):
                reconnect(WCLI_NS)
                by_hand = visit(WCLI_NS)
                time.sleep(1)
            passes(2)
            results.append(("2.2, С7: запущенный руками выключенный вход — его клиент не проходит, проход останавливает его "
                            "снова, мимо — 0", not by_hand.startswith("SITE") and pid_of(config.WG_NAME) is None
                            and wleaks() == 0 and clean(), (by_hand, pid_of(config.WG_NAME), wleaks(), counts())))
            ok, fail = aw.done()
            results.append(("2.2, С7: выключение WireGuard клиенты AmneziaWG не заметили", ok > 0 and fail == 0, (ok, fail)))
            res = eng.srv.update_wg({"on": True})
            passes()
            wi = system.docker_get(f"/containers/{config.WG_NAME}/json") or {}
            got = wait_site(60, WCLI_NS)
            results.append(("2.2, С7: включили — тот же вход (порт и ключ), автозапуск always, клиент работает, мимо — 0",
                            (wi.get("State") or {}).get("Running") and newp in system._udp_ports(wi)
                            and (wi.get("HostConfig") or {}).get("RestartPolicy", {}).get("Name") == "always"
                            and got.startswith("SITE") and wleaks() == 0 and clean(),
                            (wi.get("State"), got, wleaks(), counts())))

        def cli_reconf():
            """Клиент AmneziaWG — с конфигом нынешнего сервера (порт и маскировка — с диска), ключ тот же."""
            with open(os.path.join(data, "awg0.conf")) as f:
                sc2 = awgserver.parse(f.read())
            prof = awgserver.ClientProfile(host=CLI_HOST, port=sc2.port, server_pub=srv_pub, dns=["1.1.1.1"], mtu=1376,
                                           keepalive="5")
            up = awgconf.parse_upstream(awgserver.client_conf(sc2, prof, sc2.peer(cpub), cpriv))
            with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
                f.write(up.setconf)
            cli_sh("awg", "setconf", "awgc", f.name, check=True)
            RECONNECT[CLI_NS] = ["awg", "setconf", "awgc", f.name]

        if wg["on"]:
            by_proto_router(results, eng, passes, in_ns, wleaks, wreset)
            # выходы WireGuard (на WireGuard ядра) и AmneziaWG рядом в маршрутизаторе (этап 3.1, часть 4)
            exit_srv.side_by_side(lambda name, good, detail="": results.append((f"3.1: {name}", good, detail)), eng, passes,
                                  SITE_NS, SITE_IP, {"awg": (CLI_NS, "awgc"), "wg": (WCLI_NS, "wgc")})
            exit_srv.road_changes(lambda name, good, detail="": results.append((f"3.1: {name}", good, detail)), eng, passes,
                                  SITE_NS, SITE_IP, {"awg": (CLI_NS, "awgc"), "wg": (WCLI_NS, "wgc")}, SECOND, "awgrsite0")
            exit_srv.reverse_exits(lambda name, good, detail="": results.append((f"3.1: {name}", good, detail)), eng, passes,
                                   SITE_NS, SITE_IP, {"awg": (CLI_NS, "awgc"), "wg": (WCLI_NS, "wgc")})
            exit_srv.dial_clients(lambda name, good, detail="": results.append((f"3.1: {name}", good, detail)), eng, passes,
                                  SITE_NS, SITE_IP)
            exit_srv.devices(lambda name, good, detail="": results.append((f"3.2: {name}", good, detail)), eng, passes,
                             SITE_NS, SITE_IP, {"awg": (CLI_NS, "awgc"), "wg": (WCLI_NS, "wgc")}, SECOND, "awgrsite0")
            exit_srv.new_devices(lambda name, good, detail="": results.append((f"3.2: {name}", good, detail)), eng, passes, SITE_NS, SITE_IP,
                                 lambda: reconnect(CLI_NS))
            in_srv.own_ports(lambda name, good, detail="": results.append((f"4: {name}", good, detail)), eng, passes, SITE_NS, SITE_IP,
                             lambda: [reconnect(n) for n in list(RECONNECT)])
            dns_by_proto(results, eng, passes, pid_of, in_ns, wleaks, wreset)
            awg_switch(results, eng, passes, pid_of, in_ns, wleaks, wreset, wg)
            awg_off_changes(results, eng, passes, pid_of, wleaks, wreset, cli_reconf)
            awg_refused(results, eng, passes)
            awg_hand_stop(results, eng, passes, pid_of, wleaks, wreset)
            wg_subnet(results, eng, passes, pid_of, in_ns, wleaks, wreset, wg)
            wg_backup(results, eng, passes, in_ns, wleaks, wreset, wg)
            no_names_restore(results, eng, passes, in_ns, kind)
        amnezia_dns(results, eng, passes, pid_of, data, kind)
        image_view(results, "после входов и AmneziaDNS", wg["on"])
        socks_input(results, eng, passes, pid_of, in_ns, lay, kind, wg)

        if kind == "macvlan":
            # переход на запасной способ и обратно при работающих клиентах (ядро «разучилось» macvlan: проверка — в
            # юнит-тестах, здесь — её ответ): сеть Docker прочь, мост и пары veth; потом снова macvlan. Мимо — ни пакета.
            # Вход WireGuard идёт следом: его пара к мосту, потом снова сеть Docker
            for want, probe in (("veth", False), ("macvlan", True)):
                reset_counts()
                wreset()
                w = Watch()
                routernet._probe["ok"] = probe
                passes()
                got = wait_site(60)
                ok, fail = w.done()
                n = counts()
                good, detail = link_state(lay, want)
                results.append((f"1.27.0: переход на {want} при работающих клиентах — связь {want}, работает, мимо — 0",
                                good and got.startswith("SITE") and clean(n), (detail, got, n, ok, fail)))
                if wg["on"]:
                    wgot = wait_site(60, WCLI_NS)
                    good, detail = wg_link(lay, want)
                    results.append((f"2.2: переход на {want} — вход WireGuard в связи, его клиент работает, мимо — 0",
                                    good and wgot.startswith("SITE") and wleaks() == 0, (detail, wgot, wleaks())))

        # вход «как у приложения»: свой NAT, стража не ставит — его ставит панель; запуск панелью — через ворота
        try:
            os.unlink(os.path.join(data, routernet.GUARD_NAME.format(iface="awg0")))
        except FileNotFoundError:
            pass                                    # его и не было (проверка выше уже красная)
        run_input(app=True)
        passes()                                     # к связи его подключает панель (router_target), страж — тоже
        reset_counts()
        got = wait_site(60)
        n = counts()
        results.append(("1.27.0: вход «как у приложения»: страж от панели, клиент через маршрутизатор, мимо — 0",
                        got.startswith("SITE") and clean(n) and n[1] > 0, (got, n)))
        results.append(("1.27.0: вход «как у приложения»: файл стража панель туда не пишет",
                        not os.path.exists(os.path.join(data, routernet.GUARD_NAME.format(iface="awg0"))), ""))
        reset_counts()
        w = Watch()
        srv = system.server_of(eng.target)
        srv._docker("restart")                         # кнопка, настройки сервера, копия — запуск панелью (У7)
        gate = sh("nft", "list", "table", "inet", system.GATE_TABLE, check=False).returncode == 0
        passes()
        got = wait_site(60)
        ok, fail = w.done()
        n = counts()
        results.append(("1.27.0: перезапуск «как у приложения» панелью: ворота закрыты до стража, мимо — 0",
                        gate and got.startswith("SITE") and clean(n), (gate, got, n, ok, fail)))
        # nft не ответил (перегруженный сервер): за открытым портом не запускать (Я1б.12)
        since = sh("docker", "inspect", "-f", "{{.State.StartedAt}}", NAME, check=False).stdout
        put, said = system._gate_put, None
        system._gate_put = lambda ports: (_ for _ in ()).throw(subprocess.TimeoutExpired("nft", 10))
        try:
            srv._docker("restart")
        except system.SysError as e:
            said = getattr(e.msg, "key", str(e))
        finally:
            system._gate_put = put
        now = sh("docker", "inspect", "-f", "{{.State.StartedAt}}", NAME, check=False).stdout
        results.append(("1.27.0: порт не закрылся — перезапуска «как у приложения» нет, контейнер работает как работал",
                        said == "sys.gate_failed" and since and now == since and wait_site(10).startswith("SITE"), (said, since, now)))
        results.append(("1.27.0: ворота открыты после стража",
                        sh("nft", "list", "table", "inet", system.GATE_TABLE, check=False).returncode != 0, ""))
        # этап 2.4, часть 3в: откат с включённым входом SOCKS5 (настоящий app.leave) и снова вперёд — устройство снимается
        socks_vols()
        socks_leave(results, eng, passes)
        kept = sorted(v for v in SOCKS_VOLS if sh("docker", "volume", "inspect", v, check=False).returncode == 0)
        results.append(("2.5 (Н31): безымянные тома входа SOCKS5 ушли вместе с ним (v=1)", not kept, (kept, len(SOCKS_VOLS))))
        left = sorted(dangling() - vols0)
        results.append(("2.5 (Н31): пересоздания и уход входа SOCKS5 и других контейнеров — ни одного нового безымянного тома",
                        not left, left))
        # этап 2.4, часть 2д: свой вход, оставленный удалением панели, — последним: устройство снимается
        no_names_kept(results, eng, passes, run_input, data)
    finally:
        if cli:
            cli.kill()
        site.kill()
        for n in (NAME, config.ROUTER_NAME, config.WG_NAME, config.SOCKS_NAME, THIEF):
            sh("docker", "rm", "-f", n, check=False)
        sh("nft", "delete", "table", "inet", "awgr_e2e_wg", check=False)
        sh("nft", "delete", "table", "inet", system.GATE_TABLE, check=False)     # ворота выключенного (этап 2.3, 1б)
        system.awg_off_drop()
        for n in (config.LINK_NAME, IN_NET):
            sh("docker", "network", "rm", n, check=False)
        sh("docker", "volume", "rm", routernet.ROUTER_VOLUME, check=False)
        sh("nft", "delete", "table", "inet", "awgr_e2e_cnt", check=False)
        for ns in (CLI_NS, SITE_NS, WCLI_NS):
            sh("ip", "netns", "del", ns, check=False)
        for link in ("awgrcli0", "awgrsite0", "awgrwcl0"):
            sh("ip", "link", "del", link, check=False)
        config.AWG_MODE, config.AWG_CONTAINER, config.WG_HOST_DIR = "auto", "", ""
        shutil.rmtree(data, ignore_errors=True)
        shutil.rmtree(wg_dir, ignore_errors=True)


DNS_Q = r"""
import random,socket,struct,sys
q=struct.pack(">HHHHHH",random.randint(0,65535),0x0100,1,0,0,0)
q+=b"".join(bytes([len(p)])+p.encode() for p in sys.argv[2].split("."))+b"\0"+struct.pack(">HH",1,1)
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(4)
try:
    s.sendto(q,(sys.argv[1],53)); r=s.recvfrom(4096)[0]
    print("DNS", r[3]&15, socket.inet_ntoa(r[-4:]) if struct.unpack(">H",r[6:8])[0] else "-")
except OSError as e: print("FAIL", e)
"""
# «интернет» для DNS: на SITE_IP — сам по себе (так ответит не перехваченный запрос), D_AWG и D_WG — серверы DNS протоколов
D_AWG, D_WG = "172.31.250.53", "172.31.250.54"
CANARY = "use-application-dns.net"      # сигнал Firefox (этап 2.4, часть 2г): у «интернета» стенда у имени есть адрес
NEW_UDP = r"""
import socket, sys, time
end, n = time.time() + float(sys.argv[2]), 0
while time.time() < end:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)       # каждый пакет — новое соединение (новый порт отправителя)
    try:
        s.sendto(b"x", (sys.argv[1], 9))
        n += 1
    except OSError:
        pass
    s.close()
    time.sleep(0.001)
print(n)
"""
A_SELF, A_AWG, A_WG = "203.0.113.10", "203.0.113.11", "203.0.113.12"


# ------------------------------------------------------------------- этап 2.4, часть 3б: вход SOCKS5 в режиме контейнера
SOCKS_IMAGE = IMAGE                     # этап 2.5: один образ на всё
# клиент SOCKS5 (RFC 1928/1929): логин, CONNECT к адресу или имени, первая строка «сайта» — или почему нет
SOCKS_PROBE = r"""
import socket, struct, sys
host, port, login, pw, dst = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
try:
    s = socket.create_connection((host, port), timeout=8)
    s.sendall(b"\x05\x01\x02")
    if s.recv(2) != b"\x05\x02":
        print("NOAUTH"); sys.exit()
    s.sendall(bytes([1, len(login)]) + login.encode() + bytes([len(pw)]) + pw.encode())
    if s.recv(2) != b"\x01\x00":
        print("AUTHFAIL"); sys.exit()
    try:
        req = b"\x05\x01\x00\x01" + socket.inet_aton(dst)
    except OSError:
        req = b"\x05\x01\x00\x03" + bytes([len(dst)]) + dst.encode()
    s.sendall(req + struct.pack(">H", 80))
    r = b""
    while len(r) < 10:
        part = s.recv(10 - len(r))
        if not part:
            break
        r += part
    if len(r) < 2 or r[1] != 0:
        print("REFUSED", r[1:2].hex()); sys.exit()
    print(s.recv(100).decode())
except OSError as e:
    print("FAIL", e)
"""


SOCKS_VOLS = set()          # безымянные тома, которые были у входа SOCKS5 (слой «v=1»: уходят вместе с ним, Н31)


def socks_vols() -> None:
    from app import config, routernet
    i = system.docker_get(f"/containers/{config.SOCKS_NAME}/json") or {}
    SOCKS_VOLS.update(m.get("Name") for m in i.get("Mounts") or []
                      if m.get("Type") == "volume" and m.get("Name") != routernet.ROUTER_VOLUME)


def dangling() -> set:
    """Безымянные тома, которыми не пользуется ни один контейнер (`docker volume ls -qf dangling=true`)."""
    return set(sh("docker", "volume", "ls", "-qf", "dangling=true", check=False).stdout.split())


def image_view(results, where, wg_on, socks=False) -> None:
    """Один образ на всё (этап 2.5): у каждого контейнера — своя точка входа (первый процесс — dumb-init со своим скриптом,
    у входа SOCKS5 — socksstart), панели внутри нет, проверки здоровья нет (у тел панели — Healthcheck NONE), безымянных томов
    нет (у маршрутизатора — только свой именованный том)."""
    from app import config, routernet
    want = {config.ROUTER_NAME: ["dumb-init", "/opt/amnezia/router.sh"], NAME: ["dumb-init", "/opt/amnezia/start.sh"]}
    if wg_on:
        want[config.WG_NAME] = ["dumb-init", "/opt/amnezia/start.sh"]
    if socks:
        want[config.SOCKS_NAME] = ["python3", "-m", "app.socksstart"]
        socks_vols()
    for name, start in want.items():
        i = system.docker_get(f"/containers/{name}/json") or {}
        cfg, st = i.get("Config") or {}, i.get("State") or {}
        entry = list(cfg.get("Entrypoint") or []) + list(cfg.get("Cmd") or [])
        try:
            with open(f"/proc/{st.get('Pid') or 0}/cmdline", "rb") as f:
                first = [x.decode() for x in f.read().split(b"\0") if x]
        except OSError:
            first = []
        top = sh("docker", "top", name, "-eo", "args", check=False).stdout
        anon = [m.get("Name") for m in i.get("Mounts") or [] if m.get("Type") == "volume"
                and m.get("Name") != routernet.ROUTER_VOLUME]
        # выключенная проверка — Test NONE (у образа с проверкой Docker дописывает к ней её сроки) и нет состояния здоровья
        health = cfg.get("Healthcheck") or {}
        good = (st.get("Running") and entry == start and "app.main" not in top and not anon and "Health" not in st
                and health.get("Test") == ["NONE"] and (name == config.SOCKS_NAME or first[:2] == start))
        results.append((f"2.5: {name} ({where}): точка входа своя, панели внутри нет, без проверки здоровья и тома",
                        good, (entry, first[:3], health, st.get("Health"), anon, top[-200:] if "app.main" in top else "")))


def socks_get(port, login, pw, dst=SITE_IP, ns=CLI_NS, host=CLI_HOST) -> str:
    return sh("nsenter", f"--net=/var/run/netns/{ns}", "--", sys.executable, "-c", SOCKS_PROBE, host, str(port), login,
              pw, dst, check=False, timeout=30).stdout.strip()


# отдача: клиент шлёт 3 с (прямо или через вход SOCKS5), сайт отвечает, сколько принял за какое время → Мбит/с
UP_PORT = 8097
UP_SINK = r"""
import socket, sys, threading, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], int(sys.argv[2]))); s.listen(8)
def take(c):
    n, t = 0, None
    with c:
        c.settimeout(15)
        try:
            while True:
                b = c.recv(65536)
                if not b: break
                t = t or time.monotonic(); n += len(b)
            c.sendall(b"%.2f" % (n * 8 / 1e6 / max(time.monotonic() - (t or 0), 0.1)))
        except OSError: pass
while True:
    threading.Thread(target=take, args=(s.accept()[0],), daemon=True).start()
"""
UP_SEND = r"""
import socket, struct, sys, time
dst, port = sys.argv[1], int(sys.argv[2])
try:
    if len(sys.argv) > 3:
        host, sp, login, pw = sys.argv[3], int(sys.argv[4]), sys.argv[5].encode(), sys.argv[6].encode()
        s = socket.create_connection((host, sp), timeout=5)
        s.sendall(b"\x05\x01\x02"); s.recv(2)
        s.sendall(bytes([1, len(login)]) + login + bytes([len(pw)]) + pw); s.recv(2)
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(dst) + struct.pack(">H", port))
        r = s.recv(10)
        if r[1:2] != b"\0": print("FAIL refused", r[:2].hex()); sys.exit()
    else:
        s = socket.create_connection((dst, port), timeout=5)
    s.settimeout(45)                # у SOCKS5 программа входа принимает быстрее, чем пускает лимит: хвост уходит до полуминуты
    end = time.monotonic() + 3
    while time.monotonic() < end: s.sendall(b"x" * 16384)
    s.shutdown(socket.SHUT_WR)
    print(s.recv(32).decode() or "EMPTY")
except OSError as e: print("FAIL", type(e).__name__)
"""


def up_limits(results, eng, passes, port, login, pw, wg) -> None:
    """Лимит отдачи у каждого протокола (проверка Ч, Ч2б.04): он держится, а связь есть у всех клиентов. На мосту связи
    (macvlan нет) с br_netfilter пакет, который лимит вернул из ifb на мост, маршрутизатор не пропускал — VPN не было ни у
    кого ни по одному протоколу, а панель показывала «работает»."""
    sink = subprocess.Popen(["ip", "netns", "exec", SITE_NS, sys.executable, "-c", UP_SINK, SITE_IP, str(UP_PORT)])
    who = {"awg": [CLI_NS], "socks": [CLI_NS, CLI_HOST, str(port), login, pw]}
    if wg["on"]:
        who["wg"] = [WCLI_NS]

    def up(p):
        ns, *via = who[p]
        got = sh("nsenter", f"--net=/var/run/netns/{ns}", "--", sys.executable, "-c", UP_SEND, SITE_IP, str(UP_PORT), *via,
                 check=False, timeout=70).stdout.strip()
        try:
            return float(got)
        except ValueError:
            return got or "EMPTY"

    def limit(p, mbit):
        def put(s):
            sec = s["settings"] if p == "awg" else s["settings"].setdefault(p, {})
            sec["shaping"] = {"up": mbit} if mbit else {}
        eng.store.mutate(put)
        passes(2)
    try:
        time.sleep(0.5)
        free = {p: up(p) for p in who}
        results.append(("Ч2б.04: без лимитов отдача идёт у всех протоколов",
                        all(isinstance(v, float) and v > 12 for v in free.values()), free))
        for p in who:
            limit(p, 6)
            got = {x: up(x) for x in who}
            results.append((f"Ч2б.04: лимит отдачи 6 у {p} — держится, связь есть у всех, остальные не ограничены",
                            all(isinstance(v, float) for v in got.values()) and 3 < got[p] < 9
                            and all(v > 12 for x, v in got.items() if x != p), (got, eng.shape_state)))
            limit(p, None)
    finally:
        sink.kill()


def wait_socks(port, login, pw, dst=SITE_IP, secs=40) -> str:
    end, got = time.time() + secs, ""
    while time.time() < end:
        got = socks_get(port, login, pw, dst)
        if got.startswith("SITE"):
            return got
        time.sleep(1)
    return got


def socks_input(results, eng, passes, pid_of, in_ns, lay, kind, wg) -> None:
    """Вход SOCKS5 (этап 2.4, часть 3б): по умолчанию выключен — ни контейнера, ни порта; включён — свой контейнер из
    образа панели в связи (macvlan +5 или пара veth), страж на его исходящем, программа не от root, порт открыт панелью в
    сети хоста только после стража. Настоящий клиент SOCKS5 из своей сети на хосте: сайт по адресу и по имени — через
    маршрутизатор («Напрямую» — его NAT), имена спрашиваются с адреса пользователя; ни пакета с адресом самого входа.
    Клиенты AmneziaWG и WireGuard ничего не замечают. Страж по факту, перезапуск входа (порт передаётся снова), выключатель
    (контейнер остановлен, порт закрыт)."""
    from app import config, routernet
    hd = config.SOCKS_HOST_DIR
    name = config.SOCKS_NAME
    info = lambda: system.docker_get(f"/containers/{name}/json") or {}  # noqa: E731
    passes(1)
    results.append(("2.4: SOCKS5 по умолчанию выключен — контейнера входа нет, файлов нет",
                    not info() and not os.path.exists(os.path.join(hd, socksbox.CONF_NAME)), info().get("State")))
    dnsp = subprocess.Popen(["ip", "netns", "exec", SITE_NS, sys.executable, os.path.join(ROOT, "tests", "e2e_servers.py"),
                             "dns", SITE_IP, f"site.e2e={SITE_IP}"])
    try:
        eng.store.mutate(lambda s: s["settings"].update({"socks": {"on": True}, "client_dns": [SITE_IP]}))
        w = Watch()
        passes()
        ok, fail = w.done()
        t = eng.target
        sc = socksbox.read_conf(hd)
        i = info()
        hc = i.get("HostConfig") or {}
        net = str(sc.network.network) if sc else None
        results.append(("2.4: включили — контейнер входа из образа панели, работает, без опубликованных портов Docker",
                        (i.get("State") or {}).get("Running") and i.get("Config", {}).get("Image") == SOCKS_IMAGE
                        and not hc.get("PortBindings") and getattr(t, "socks_net", None) == net and bool(net),
                        (i.get("State"), hc.get("PortBindings"), getattr(t, "socks_net", None), net, eng.target_error)))
        image_view(results, "вход SOCKS5 включили", wg["on"], socks=True)
        results.append((f"2.4: вход SOCKS5 в связи ({kind}): своей дороги наружу нет",
                        hc.get("NetworkMode") == ("none" if kind == "veth" else config.LINK_NAME), hc.get("NetworkMode")))
        g = in_ns(name, "nft", "list", "table", "inet", routernet.SOCKS_GUARD_TABLE)
        results.append(("2.4: во входе SOCKS5 страж (от пользователей — только на адрес готовности)",
                        g is not None and f"rt ip nexthop {lay['ready']}" in g.stdout and f"ip saddr {net}" in g.stdout,
                        (g.stderr or g.stdout[-300:]) if g else "no pid"))
        pid = pid_of(name)
        uid = ""
        try:
            with open(f"/proc/{pid}/status") as f:
                uid = next(x for x in f if x.startswith("Uid:")).split()[1]
        except (OSError, StopIteration, TypeError):
            pass
        results.append(("2.4: программа входа работает не от root (страж поставлен до неё)",
                        uid == str(config.SOCKS_UID), uid))
        port = sc.port if sc else 0
        ss = sh("ss", "-Hlntu", f"sport = :{port}", check=False).stdout
        results.append(("2.4: порт открыт панелью и передан программе — TCP и UDP",
                        "tcp" in ss and "udp" in ss, ss))
        results.append(("Я7.05: на порту прокси — BBR, настройка сервера прежняя", *in_srv.socks_bbr(port)))
        results.append(("2.4: включение SOCKS5 клиенты AmneziaWG не заметили", fail == 0 and ok > 0, (ok, fail)))
        # пользователь через API (часть 3б2): тот же путь, что у POST /api/users с "proto": "socks" (сеть стенда строит
        # свой Engine без app.panel — ServerManager напрямую, как в обработчике)
        uid_ = eng.srv.add_client("socks-e2e", "socks")
        cfg = eng.srv.client_config(uid_)
        login, pw = cfg["login"], cfg["password"]
        sc = socksbox.read_conf(hd)
        uip = sc.peer(uid_).ip
        try:
            with open(os.path.join(hd, socksbox.RUN, socksbox.INPUT_CONF)) as f:
                prog = f.read()
        except OSError as e:
            prog = str(e)
        results.append(("2.4: файл программы в контейнере — пользователь с хешем, пароля нет",
                        login in prog and pw not in prog and cfg["port"] == port, prog[:200]))
        in_ns(config.ROUTER_NAME, "nft", "-f", "-", input=(
            "table inet e2e_socks {\n chain p {\n  type filter hook prerouting priority -300; policy accept;\n"
            f"  ip saddr {uip} udp dport 53 counter\n  ip saddr {uip} tcp dport 80 counter\n"
            f"  ip saddr {net} ip saddr != {uip} counter\n  ip saddr {lay['socks']} counter\n }}\n}}\n"))

        def rc():
            p = in_ns(config.ROUTER_NAME, "nft", "-j", "list", "table", "inet", "e2e_socks")
            got = [e["counter"]["packets"] for x in json.loads((p.stdout if p else "") or "{}").get("nftables", [])
                   for e in (x.get("rule", {}).get("expr") or []) if "counter" in e]
            return (got + [0, 0, 0, 0])[:4]
        passes(2)
        reset_counts()
        got = wait_socks(port, login, pw)
        n = counts()
        # «через маршрутизатор» — по счётчику хоста (пакеты к сайту от маршрутизатора); сайт видит адрес хоста (его NAT)
        results.append(("2.4: настоящий клиент SOCKS5 — сайт по адресу через маршрутизатор, мимо — 0",
                        got.startswith("SITE") and clean(n) and n[1] > 0, (got, n)))
        got = wait_socks(port, login, pw, "site.e2e")
        c = rc()
        results.append(("2.4: сайт по имени; имя спрошено с адреса пользователя, его путём через маршрутизатор",
                        got.startswith("SITE") and c[0] > 0 and c[1] > 0, (got, c)))
        results.append(("2.4: с адреса самого входа и с чужих адресов подсети — ни пакета", c[2] == 0 and c[3] == 0, c))
        wrong = pw[:-1] + ("y" if pw.endswith("x") else "x")             # пароль случайный: кончился на «x» — «неверный» был верным
        got = socks_get(port, login, wrong)
        results.append(("2.4: неверный пароль — отказ", got == "AUTHFAIL", got))
        socks_users(results, eng, passes, in_ns, port)
        results.append(("2.4: SOCKS5 — клиенты AmneziaWG и WireGuard ходят, как ходили",
                        wait_site(30).startswith("SITE") and (not wg["on"] or wait_site(30, WCLI_NS).startswith("SITE")),
                        ""))
        # страж по факту (урок «частичный сброс»): стёрли таблицу — проход ставит снова
        in_ns(name, "nft", "delete", "table", "inet", routernet.SOCKS_GUARD_TABLE)
        passes(1)
        g = in_ns(name, "nft", "list", "table", "inet", routernet.SOCKS_GUARD_TABLE)
        results.append(("2.4: стёртый страж входа SOCKS5 проход ставит снова",
                        g is not None and g.returncode == 0 and wait_socks(port, login, pw).startswith("SITE"),
                        g.stderr if g else ""))
        # частичный сброс дороги (урок «частичный сброс»): правила 7000 нет, а в основной таблице входа — дорога на адрес
        # маршрутизатора в связи (не адрес готовности). Пакеты пользователя туда — только мимо стража: он их отбрасывает
        # (rt ip nexthop), маршрутизатор не видит ни одного; следующий проход ставит правило снова
        p = in_ns(name, "ip", "-j", "-4", "addr")
        lin = next((x.get("ifname") for x in json.loads((p.stdout if p else "") or "[]")
                    for a in x.get("addr_info") or [] if a.get("local") == lay["socks"]), None)
        in_ns(name, "ip", "rule", "del", "pref", "7000")
        in_ns(name, "ip", "route", "replace", "default", "via", lay["router"], "dev", lin or "eth0", "onlink")
        before = rc()
        got = socks_get(port, login, pw)
        after = rc()
        in_ns(name, "ip", "route", "del", "default")
        results.append(("2.4: дорога входа мимо адреса готовности — страж не пускает, маршрутизатор не видит ни пакета",
                        not got.startswith("SITE") and after[1] == before[1], (lin, got, before, after)))
        passes(1)
        got = wait_socks(port, login, pw)
        results.append(("2.4: правило дороги пользователей проход ставит снова", got.startswith("SITE"), got))
        # перезапуск входа: программа без порта, пока панель не передаст его после стража
        sh("docker", "restart", "-t", "1", name)
        passes()
        got = wait_socks(port, login, pw)
        results.append(("2.4: перезапуск входа SOCKS5 — порт снова передан после стража, работает",
                        got.startswith("SITE"), got))
        # страж панели не встал (nft отказал) — порт программе не передаётся, хотя программа запущена (её страж из файла)
        real = routernet.socks_guard_ruleset

        def broken(*a, **kw):
            return "table inet awgr_sguard {\n broken" if "link" in kw else real(*a, **kw)
        routernet.socks_guard_ruleset = broken
        try:
            sh("docker", "restart", "-t", "1", name)
            passes(2)
            ss = sh("ss", "-Hlntu", f"sport = :{port}", check=False).stdout
            prog_up = bool(pid_of(name))
        finally:
            routernet.socks_guard_ruleset = real
        results.append(("2.4: страж панели не встал — программа без порта (ни TCP, ни UDP)",
                        prog_up and not ss.strip(), (prog_up, ss)))
        passes()
        got = wait_socks(port, login, pw)
        results.append(("2.4: страж встал — порт передан, работает", got.startswith("SITE"), got))
        up_limits(results, eng, passes, port, login, pw, wg)
        port = socks_fields(results, eng, passes, in_ns, port, login, pw)
        port = socks_backup(results, eng, passes, in_ns, port, login, pw)
        net = socksbox.subnet(hd) or net
        # выключатель: контейнер остановлен и без автозапуска, порт закрыт
        eng.store.mutate(lambda s: s["settings"]["socks"].__setitem__("on", False))
        passes(1)
        i = info()
        got = socks_get(port, login, pw)
        ss = sh("ss", "-Hlntu", f"sport = :{port}", check=False).stdout
        results.append(("2.4: выключили — контейнер остановлен, без автозапуска, порт закрыт",
                        not (i.get("State") or {}).get("Running")
                        and ((i.get("HostConfig") or {}).get("RestartPolicy") or {}).get("Name") == "no"
                        and got.startswith("FAIL") and not ss.strip(), (i.get("State"), got, ss)))
        fw = fw_left()
        results.append(("2.4, часть 4: выключили — файрвол порта прочь (правил INPUT с пометкой и таблицы нет)",
                        not any(fw.values()), fw))
        results.append(("2.4: выключенного SOCKS5 нет среди подсетей маршрутизатора",
                        net not in [n for n, _ in system.input_nets(eng.target)], system.input_nets(eng.target)))
    finally:
        dnsp.kill()
        in_ns(config.ROUTER_NAME, "nft", "delete", "table", "inet", "e2e_socks")


# ------------------------------------------------------------------- этап 2.4, часть 4: поля сервера SOCKS5 и его файрвол
# клиент «из интернета» (С27): своя сеть на хосте с адресами не из частных сетей — документационные IPv4 и IPv6
OUT_NS, OUT_HOST, OUT_IP, OUT_HOST6, OUT_IP6 = "awgrout", "192.0.2.1", "192.0.2.2", "2001:db8:e2e::1", "2001:db8:e2e::2"


def fw_left() -> dict:
    """Что на хосте от файрвола порта SOCKS5: правила INPUT с пометкой (iptables, ip6tables) и таблица inet awgr_sport."""
    return {"v4": [x for x in sh("iptables", "-S", "INPUT", check=False).stdout.splitlines() if "awgr-socks-" in x],
            "v6": [x for x in sh("ip6tables", "-S", "INPUT", check=False).stdout.splitlines() if "awgr-socks-" in x],
            "table": sh("nft", "list", "table", "inet", "awgr_sport", check=False).returncode == 0}


def out_long(port, login, pw, dst, dport, secs, ns=OUT_NS, host=OUT_HOST) -> subprocess.Popen:
    return subprocess.Popen(["nsenter", f"--net=/var/run/netns/{ns}", "--", sys.executable, "-c", SOCKS_LONG, host,
                             str(port), login, pw, dst, str(dport), str(secs)],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def silent(got: str) -> bool:
    """Порт молчит (С27: «отброшено без ответа» — сканер не видит, что порт есть): соединение не дождалось ответа, а не
    «отказано» и не отказ программы."""
    return got.startswith("FAIL") and "timed out" in got


def socks_fields(results, eng, passes, in_ns, port, login, pw) -> int:
    """Поля сервера SOCKS5 и первый слой «Принимать подключения» (этап 2.4, часть 4) — на настоящем Docker и ядре: клиент
    «из интернета» (IPv4 и IPv6 — своя сеть на хосте с документационными адресами) и «из локальной сети» (клиент
    AmneziaWG-стенда, 172.31.x; сам хост — 127.0.0.1). Обе галочки — входят все; одна «Из локальной сети» — снаружи порт
    молчит (IPv4 и IPv6), долгое соединение снаружи оборвано сразу, свои входят; одна «Из интернета» — свои молчат,
    снаружи входят; правила INPUT и таблица — по галочкам. Смена порта через API — новый передан программе (TCP и UDP),
    прежний закрыт, его правила прочь, открытое до смены соединение живёт; смена подсети при пользователе — вход заново,
    пользователь входит с прежним логином. → порт после смены."""
    from app import config, routernet
    hd = config.SOCKS_HOST_DIR
    sh("ip", "netns", "add", OUT_NS, check=False)
    sh("ip", "link", "add", "awgro0", "type", "veth", "peer", "name", "awgro1", check=False)
    sh("ip", "link", "set", "awgro1", "netns", OUT_NS, check=False)
    sh("ip", "addr", "add", f"{OUT_HOST}/24", "dev", "awgro0", check=False)
    sh("ip", "-6", "addr", "add", f"{OUT_HOST6}/64", "dev", "awgro0", "nodad", check=False)
    sh("ip", "link", "set", "awgro0", "up", check=False)
    for cmd in (["ip", "addr", "add", f"{OUT_IP}/24", "dev", "awgro1"],
                ["ip", "-6", "addr", "add", f"{OUT_IP6}/64", "dev", "awgro1", "nodad"],
                ["ip", "link", "set", "awgro1", "up"], ["ip", "link", "set", "lo", "up"]):
        sh("ip", "netns", "exec", OUT_NS, *cmd, check=False)
    stream = subprocess.Popen(["ip", "netns", "exec", SITE_NS, sys.executable, os.path.join(ROOT, "tests", "e2e_servers.py"),
                               "stream", f"{SITE_IP}:5003"])
    time.sleep(1)

    def acc(**a):
        eng.srv.update_socks({"accept": {"internet": True, "local": True, **a}})
    try:
        out4 = lambda: socks_get(port, login, pw, ns=OUT_NS, host=OUT_HOST)       # noqa: E731
        out6 = lambda: socks_get(port, login, pw, ns=OUT_NS, host=OUT_HOST6)      # noqa: E731
        got4, got6 = out4(), out6()
        fw = fw_left()
        results.append(("2.4, часть 4: обе галочки — входят и «из интернета» (IPv4 и IPv6), правила INPUT — порт всем, "
                        "таблицы нет", got4.startswith("SITE") and got6.startswith("SITE") and not fw["table"]
                        and len([x for x in fw["v4"] if f"awgr-socks-{port}-all" in x]) == 2
                        and len([x for x in fw["v6"] if f"awgr-socks-{port}-all" in x]) == 2, (got4, got6, fw)))
        pl = out_long(port, login, pw, SITE_IP, 5003, 20)
        time.sleep(3)
        t0 = time.time()
        acc(internet=False)
        el = long_end(pl)
        got4, got6, loc = out4(), out6(), socks_get(port, login, pw)
        fw = fw_left()
        chain = sh("nft", "list", "chain", "inet", "awgr_sport", "input", check=False).stdout
        results.append(("2.4: одна «Из локальной сети» — запасные порты UDP закрыты той же таблицей, TCP этих номеров — нет",
                        f"udp dport {{ {port + 1}" in chain and f"{port + 8} }}" in chain
                        and f"{{ tcp, udp }} th dport {port} " in chain, chain))
        results.append(("2.4, часть 4: одна «Из локальной сети» — снаружи порт молчит (IPv4 и IPv6), свои входят",
                        silent(got4) and silent(got6) and loc.startswith("SITE"), (got4, got6, loc)))
        results.append(("2.4, часть 4: сняли «Из интернета» — долгое соединение снаружи оборвано сразу",
                        el[0] == "CLOSED" and el[1] - t0 < 6, (el, t0)))
        results.append(("2.4, часть 4: одна «Из локальной сети» — таблица и правила INPUT только для своих",
                        fw["table"] and not [x for x in fw["v4"] + fw["v6"] if "-all " in x + " "]
                        and all(" -s " in x or " -i lo " in x for x in fw["v4"] + fw["v6"]), fw))
        acc(local=False)
        loc, here, got4 = socks_get(port, login, pw), \
            sh(sys.executable, "-c", SOCKS_PROBE, "127.0.0.1", str(port), login, pw, SITE_IP, check=False,
               timeout=30).stdout.strip(), out4()
        results.append(("2.4, часть 4: одна «Из интернета» — свои молчат (частная сеть, сам сервер 127.0.0.1), снаружи "
                        "входят", silent(loc) and silent(here) and got4.startswith("SITE"), (loc, here, got4)))
        acc()
        results.append(("2.4, часть 4: снова обе — таблицы нет, свои входят",
                        not fw_left()["table"] and socks_get(port, login, pw).startswith("SITE"), fw_left()))
        # смена порта через API (поле «Порт (TCP и UDP)»): открытое до смены соединение живёт
        pl = socks_long(port, login, pw, SITE_IP, 5003, 12)
        time.sleep(3)
        new = next(p for p in range(port + 1, port + 200) if socksbox.port_free(p))
        eng.srv.update_socks({"port": new})
        passes(1)
        ss_new = sh("ss", "-Hlntu", f"sport = :{new}", check=False).stdout
        ss_old = sh("ss", "-Hlnt", f"sport = :{port}", check=False).stdout
        got = wait_socks(new, login, pw)
        fw = fw_left()
        el = long_end(pl)
        results.append(("2.4, часть 4: новый порт через API — передан программе (TCP и UDP), прежний не слушается, клиент "
                        "входит на новый", "tcp" in ss_new and "udp" in ss_new and not ss_old.strip()
                        and got.startswith("SITE"), (ss_new, ss_old, got)))
        results.append(("2.4, часть 4: новый порт — правила INPUT нового порта, прежнего нет",
                        fw["v4"] and all(f"awgr-socks-{new}-" in x for x in fw["v4"] + fw["v6"]), fw))
        results.append(("2.4, часть 4: соединение, открытое до смены порта, живёт (TCP прежнего порта не рвётся)",
                        el[0] == "OPEN", el))
        port = new
        # смена подсети при пользователе: адрес — с тем же номером в новой подсети, вход — заново, логин тот же
        old_net = socksbox.subnet(hd)
        free = next(f"10.8.{i}.0/24" for i in range(60, 250)
                    if not any(n and routernet_overlap(f"10.8.{i}.0/24", n) for n in
                               [old_net, *[x for x, _ in system.input_nets(eng.target)]]))
        eng.srv.update_socks({"address": free})
        passes(2)
        got = wait_socks(port, login, pw, secs=60)
        sc = socksbox.read_conf(hd)
        g = in_ns(config.SOCKS_NAME, "nft", "list", "table", "inet", routernet.SOCKS_GUARD_TABLE)
        results.append(("2.4, часть 4: новая подсеть при пользователе — его адрес в ней, страж новой подсети, вход тот же",
                        got.startswith("SITE") and sc is not None and str(sc.network.network) == free
                        and all(ipaddress.ip_address(p.ip) in ipaddress.ip_network(free) for p in sc.peers)
                        and g is not None and f"ip saddr {free}" in g.stdout, (got, free, g.stdout[-200:] if g else "")))
    finally:
        stream.kill()
        sh("ip", "link", "del", "awgro0", check=False)
        sh("ip", "netns", "del", OUT_NS, check=False)
    return port


def socks_backup(results, eng, passes, in_ns, port, login, pw) -> int:
    """Этап 2.4, часть 4в (С32) — на настоящем Docker: копия с пользователями SOCKS5 и одной «Из локальной сети». После копии —
    другие пользователи, порт, подсеть и одна «Из интернета»; восстановление с галочкой SOCKS5 (настоящий restore_backup): вход
    сделан заново (подсеть другая) на порту и подсети из копии, страж — подсети из копии, у маршрутизатора — она, а не та, что
    была после; «Принимать подключения» из копии — файрвол порта сразу, ещё до прохода (одна «локальная» на порту из копии);
    пользователь из копии со своим прежним логином и паролем ходит, мимо — 0; добавленный после — нет. Своя копия на этом же сервере (та же подсеть) — вход не делается заново: другие
    пользователи уходят (их долгое соединение — обрыв), пользователь из копии входит. Клиенты AmneziaWG — ничего не заметили.
    → порт после (из копии)."""
    from unittest import mock
    from app import config, routernet
    from app.api import backup
    R = lambda body: type("R", (), {"json": lambda self, *a: body})()  # noqa: E731
    hd = config.SOCKS_HOST_DIR
    name = config.SOCKS_NAME
    info = lambda: system.docker_get(f"/containers/{name}/json") or {}  # noqa: E731
    sc0 = socksbox.read_conf(hd)
    net0 = str(sc0.network.network)
    pid = next(p.public_key for p in sc0.peers if socksbox.login_of(p)[0] == login)
    patches = lambda: (mock.patch.multiple(backup, engine=eng, store=eng.store), mock.patch.multiple(backup.routing, engine=eng, store=eng.store),  # noqa: E731
                       mock.patch.object(eng, "refresh_lists"))
    eng.srv.update_socks({"accept": {"internet": False, "local": True}})       # в копии — одна «Из локальной сети»
    p1, p2, p3 = patches()
    with p1, p2, p3:
        b = backup.make_backup()
    ss = b.get("server_socks") or {}
    conf = (ss.get("files") or {}).get("socks.conf", "")
    results.append(("2.4, 4в: копия несёт вход SOCKS5 (файл панели: номер, логин и пароль пользователя; имена)",
                    pid in conf and f"Login = {login}" in conf and f"Password = {pw}" in conf
                    and "clientsTable" in (ss.get("files") or {}), sorted(ss)))
    # после копии: другие пользователи, порт и подсеть, только «Из интернета» (свои — клиент стенда 172.31.x — молчат)
    for c in [c for c in eng.srv.list_clients(eng.target) if c["proto"] == "socks"]:
        eng.srv.delete_client(c["public_key"])
    pk2 = eng.srv.add_client("socks-e2e-after", "socks")
    c2 = eng.srv.client_config(pk2)
    port1 = next(p for p in range(port + 300, port + 600) if socksbox.port_free(p))
    net1 = next(f"10.8.{i}.0/24" for i in range(120, 250)
                if not any(routernet_overlap(f"10.8.{i}.0/24", n) for n in [net0, *[x for x, _ in system.input_nets(eng.target)]]))
    eng.srv.update_socks({"port": port1, "address": net1, "accept": {"internet": True, "local": True}})
    passes(2)
    got_old, got_new = socks_get(port1, login, pw), wait_socks(port1, c2["login"], c2["password"], secs=60)
    results.append(("2.4, 4в: после копии пользователя из копии нет — не входит (тест видит дорогу), новый входит",
                    got_old == "AUTHFAIL" and got_new.startswith("SITE"), (got_old, got_new)))
    eng.srv.update_socks({"accept": {"internet": True, "local": False}})
    got = socks_get(port1, c2["login"], c2["password"])
    results.append(("2.4, 4в: после копии только «Из интернета» — свои молчат (тест видит дорогу)", silent(got), got))
    cid = info().get("Id")
    aw = Watch()
    p1, p2, p3 = patches()
    with p1, p2, p3:
        res = backup.restore_backup(R({"backup": b, "server": False, "server_wg": False, "server_socks": True}))
        tab_now = sh("nft", "list", "table", "inet", "awgr_sport", check=False).stdout     # до прохода
        passes(2)
    results.append(("2.4, 4в: «Принимать подключения» из копии — сразу, ещё до прохода: файрвол порта из копии — одна «Из "
                    "локальной сети»", f"awgr-socks-{port}-local" in tab_now and f"awgr-socks-{port1}-" not in tab_now,
                    tab_now[-300:]))
    sc = socksbox.read_conf(hd)
    i = info()
    g = in_ns(name, "nft", "list", "table", "inet", routernet.SOCKS_GUARD_TABLE)
    nets = [n for n, _ in system.input_nets(eng.target)]
    results.append(("2.4, 4в: восстановление — вход сделан заново на порту и подсети из копии, пользователи из копии, страж "
                    "и маршрутизатор — подсети из копии, не той, что была после",
                    res.get("restarted") is True and i.get("Id") != cid and (i.get("State") or {}).get("Running")
                    and sc.port == port and str(sc.network.network) == net0 and [p.public_key for p in sc.peers] == [pid]
                    and g is not None and f"ip saddr {net0}" in g.stdout and net0 in nets and net1 not in nets,
                    (res, sc.port, str(sc.network.network), nets, (g.stdout[-200:] if g else ""))))
    reset_counts()
    got = wait_socks(port, login, pw, secs=60)
    n = counts()
    fw = fw_left()
    results.append(("2.4, 4в: «Принимать подключения» из копии (одна «локальная») — свой клиент входит, правила INPUT только "
                    "для своих; пользователь из копии со своим прежним логином и паролем ходит через маршрутизатор, мимо — 0",
                    got.startswith("SITE") and clean(n) and n[1] > 0 and fw["table"]
                    and fw["v4"] and all(f"awgr-socks-{port}-local" in x for x in fw["v4"] + fw["v6"]), (got, n, fw)))
    ss1 = sh("ss", "-Hlnt", f"sport = :{port1}", check=False).stdout
    got = socks_get(port, c2["login"], c2["password"])
    results.append(("2.4, 4в: добавленный после копии не входит; порт, что был после копии, не слушается",
                    got == "AUTHFAIL" and not ss1.strip(), (got, ss1)))
    # своя копия на этом же сервере: подсеть та же — вход не делается заново; другие пользователи уходят сразу
    pk3 = eng.srv.add_client("socks-e2e-same", "socks")
    c3 = eng.srv.client_config(pk3)
    eng.srv.delete_client(pid)
    passes(1)
    stream = subprocess.Popen(["ip", "netns", "exec", SITE_NS, sys.executable,
                               os.path.join(ROOT, "tests", "e2e_servers.py"), "stream", f"{SITE_IP}:5003"])
    try:
        time.sleep(1)
        pl = socks_long(port, c3["login"], c3["password"], SITE_IP, 5003, 15)
        time.sleep(4)
        got = socks_get(port, login, pw)
        results.append(("2.4, 4в: та же подсеть, другой пользователь — пользователя из копии нет (тест видит дорогу)",
                        got == "AUTHFAIL", got))
        cid = info().get("Id")
        t0 = time.time()
        p1, p2, p3 = patches()
        with p1, p2, p3:
            res = backup.restore_backup(R({"backup": b, "server": False, "server_wg": False, "server_socks": True}))
            passes(1)
        el = long_end(pl)
        got = wait_socks(port, login, pw)
        results.append(("2.4, 4в: та же подсеть — вход тот же (не сделан заново), пользователь из копии входит, "
                        "добавленный после — оборван сразу и не входит",
                        res.get("restarted") is False and info().get("Id") == cid and got.startswith("SITE")
                        and el[0] == "CLOSED" and 0 <= el[1] - t0 < 4
                        and socks_get(port, c3["login"], c3["password"]) == "AUTHFAIL", (res, got, el, t0)))
    finally:
        stream.kill()
    ok, fail = aw.done()
    results.append(("2.4, 4в: восстановление входа SOCKS5 клиенты AmneziaWG не заметили", ok > 0 and fail == 0, (ok, fail)))
    eng.srv.update_socks({"accept": {"internet": True, "local": True}})       # дальше стенд — с обеими, как было
    return port


def routernet_overlap(a: str, b: str) -> bool:
    return ipaddress.ip_network(a, strict=False).overlaps(ipaddress.ip_network(b, strict=False))


SITE2_IP = "198.51.100.80"         # сайт не в частной сети: личные правила к частным сетям не применяются (LOCAL_NETS)
EXIT_USER, EXIT_PW = "exu", "expw-e2e"
# клиент SOCKS5 с одним долгим соединением (урок «долгое соединение клиента»): читает поток, пока его не оборвут
SOCKS_LONG = r"""
import socket, struct, sys, time
host, port, login, pw, dst, dport, secs = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5], \
    int(sys.argv[6]), float(sys.argv[7])
try:
    # маленький приёмный буфер: иначе конец соединения клиент видит только когда дочитает мегабайты, что уже пришли
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
    s.settimeout(8)
    s.connect((host, port))
    s.sendall(b"\x05\x01\x02")
    s.recv(2)
    s.sendall(bytes([1, len(login)]) + login.encode() + bytes([len(pw)]) + pw.encode())
    if s.recv(2) != b"\x01\x00":
        print("AUTHFAIL", time.time()); sys.exit()
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(dst) + struct.pack(">H", dport))
    r = s.recv(10)
    if len(r) < 2 or r[1] != 0:
        print("REFUSED", time.time()); sys.exit()
    print("UP", time.time(), flush=True)
    s.settimeout(0.5)
    t0 = time.time()
    while time.time() - t0 < secs:
        try:
            if not s.recv(65536):
                print("CLOSED", time.time()); sys.exit()
            time.sleep(0.05)
        except socket.timeout:
            continue
    print("OPEN", time.time())
except OSError as e:
    print("CLOSED", time.time(), e)
"""
# клиент SOCKS5 UDP ASSOCIATE (звонки): датаграмма к эху за хостом через вход и маршрутизатор
SOCKS_UDP = r"""
import socket, struct, sys
host, port, login, pw, dst, dport = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5], int(sys.argv[6])
try:
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("0.0.0.0", 0))
    u.settimeout(6)
    s = socket.create_connection((host, port), timeout=8)
    s.sendall(b"\x05\x01\x02")
    s.recv(2)
    s.sendall(bytes([1, len(login)]) + login.encode() + bytes([len(pw)]) + pw.encode())
    if s.recv(2) != b"\x01\x00":
        print("AUTHFAIL"); sys.exit()
    s.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("0.0.0.0") + struct.pack(">H", u.getsockname()[1]))
    r = s.recv(10)
    if len(r) < 10 or r[1] != 0:
        print("REFUSED", r[1:2].hex()); sys.exit()
    bnd = (socket.inet_ntoa(r[4:8]), struct.unpack(">H", r[8:10])[0])
    if bnd[0] == "0.0.0.0":
        bnd = (host, bnd[1])
    for _ in range(3):
        u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(dst) + struct.pack(">H", dport) + b"ping", bnd)
        try:
            data, _ = u.recvfrom(2048)
            print(data[10:].decode()); sys.exit()
        except socket.timeout:
            continue
    print("NOREPLY")
except OSError as e:
    print("FAIL", e)
"""

# два логина с одного адреса, оба «с любого порта» (решения Ш, Ш2.01): связки открыты вместе, первый ещё молчит; потом его связка
# закрыта, а датаграмма пришла. Печатает: порты UDP обоих, ответ второму, ответ первому (ждём «-»)
SOCKS_TWO = r"""
import socket, struct, sys
host, port, dst, dport = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
def assoc(login, pw):
    s = socket.create_connection((host, port), timeout=8)
    s.sendall(b"\x05\x01\x02" + bytes([1, len(login)]) + login.encode() + bytes([len(pw)]) + pw.encode())
    b = b""
    while len(b) < 4: b += s.recv(4 - len(b))
    s.sendall(b"\x05\x03\x00\x01" + bytes(6))
    r = b""
    while len(r) < 10: r += s.recv(10 - len(r))
    return s, struct.unpack(">H", r[8:10])[0]
def ask(p, n=1):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(1.5)
    for _ in range(n):
        u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(dst) + struct.pack(">H", dport) + b"ping", (host, p))
        try:
            return u.recvfrom(2048)[0][10:].decode()
        except socket.timeout:
            pass
    return "-"
try:
    a, pa = assoc(sys.argv[5], sys.argv[6])
    b, pb = assoc(sys.argv[7], sys.argv[8])
    a.close()
    late = ask(pa, 2)
    print(pa, pb, ask(pb, 3), late)
except OSError as e:
    print("FAIL", e)
"""


def socks_long(port, login, pw, dst, dport, secs) -> subprocess.Popen:
    return subprocess.Popen(["nsenter", f"--net=/var/run/netns/{CLI_NS}", "--", sys.executable, "-c", SOCKS_LONG,
                             CLI_HOST, str(port), login, pw, dst, str(dport), str(secs)],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def long_end(p: subprocess.Popen) -> tuple[str, float]:
    """Чем кончилось долгое соединение: ("CLOSED" | "OPEN" | "AUTHFAIL" | "REFUSED", когда) — по последней такой строке."""
    out = p.communicate(timeout=60)[0]
    for line in reversed(out.splitlines()):
        w = line.split()
        if w and w[0] in ("CLOSED", "OPEN", "AUTHFAIL", "REFUSED"):
            try:
                return w[0], float(w[1])
            except (IndexError, ValueError):
                return w[0], 0.0
    return out.strip()[:120], 0.0


def socks_users(results, eng, passes, in_ns, port) -> None:
    """Пользователи SOCKS5 через API (этап 2.4, часть 3б2): каждый — отдельный клиент маршрутизатора. Личное «Блокировать» к
    сайту не в частной сети — ни пакета дальше маршрутизатора; личный выход (выход SOCKS5 стенда) — сайт видит выход, мимо —
    0; остальные идут, как шли. UDP ASSOCIATE — через маршрутизатор к эху. Долгие соединения: выключенного и удалённого
    обрывает сразу, у остальных — ни разрыва; «Новый пароль» — обрыв только его, старый пароль не входит."""
    from app import checks, config
    procs = []
    peers = tempfile.mktemp(prefix="awgr-exit-peers-")
    sh("ip", "netns", "exec", SITE_NS, "ip", "addr", "add", f"{SITE2_IP}/32", "dev", "lo", check=False)
    sh("ip", "netns", "exec", SITE_NS, "ip", "addr", "add", "1.1.1.1/32", "dev", "lo", check=False)   # проверка выхода
    sh("ip", "route", "replace", f"{SITE2_IP}/32", "via", SITE_IP)
    sh("nft", "-f", "-", input=("table inet e2e_s2 {\n chain f {\n  type filter hook forward priority -10; policy accept;\n"
                                f"  ip daddr {SITE2_IP} counter\n }}\n}}\n"))
    srv = os.path.join(ROOT, "tests", "e2e_servers.py")
    for args, env in ((["http", "SITE2", SITE2_IP, "1.1.1.1"], None), (["echo", "ECHO", SITE_IP], None),
                      (["echo", "ECHO2", SITE2_IP], None), (["stream", f"{SITE_IP}:5001"], None),
                      (["socks", SITE_IP, "1080", EXIT_USER, EXIT_PW], {**os.environ, "AWGR_PEERS": peers})):
        procs.append(subprocess.Popen(["ip", "netns", "exec", SITE_NS, sys.executable, srv, *args], env=env))
    time.sleep(1)

    def s2():
        p = sh("nft", "-j", "list", "table", "inet", "e2e_s2", check=False)
        return sum(e["counter"]["packets"] for x in json.loads(p.stdout or "{}").get("nftables", [])
                   for e in (x.get("rule", {}).get("expr") or []) if "counter" in e)

    def creds(pk):
        c = eng.srv.client_config(pk)
        return c["login"], c["password"]
    uid = None
    users_ = []
    try:
        a, b, c = (eng.srv.add_client(n, "socks") for n in ("socks-a", "socks-b", "socks-c"))
        users_ = [a, b, c]
        (la, pa), (lb, pb), (lc, pc) = creds(a), creds(b), creds(c)
        ips = {k: socksbox.read_conf(config.SOCKS_HOST_DIR).peer(k).ip for k in users_}
        results.append(("2.4: три пользователя через API — у каждого свой адрес, логин и пароль",
                        len(set(ips.values())) == 3 and len({la, lb, lc}) == 3 and len({pa, pb, pc}) == 3, ips))

        def count_in_router():
            in_ns(config.ROUTER_NAME, "nft", "-f", "-", input=(
                "table inet e2e_socks2 {\n chain p {\n  type filter hook prerouting priority -300; policy accept;\n"
                f"  ip saddr {ips[a]} ip daddr {SITE2_IP} counter\n  ip saddr {ips[c]} udp dport 7 counter\n }}\n}}\n"))
        count_in_router()

        def rc2():
            p = in_ns(config.ROUTER_NAME, "nft", "-j", "list", "table", "inet", "e2e_socks2")
            got = [e["counter"]["packets"] for x in json.loads((p.stdout if p else "") or "{}").get("nftables", [])
                   for e in (x.get("rule", {}).get("expr") or []) if "counter" in e]
            return (got + [0, 0])[:2]
        # личные настройки — как PUT /api/clients/<номер> (checks.client_policy), выход SOCKS5 — как POST /api/upstreams
        uid = "ue2esocks"

        def setup(st):
            st["upstreams"].append({"id": uid, "name": "e2e-socks", "num": Store.free_num(st), "enabled": True,
                                    "config": f"socks5://{EXIT_USER}:{EXIT_PW}@{SITE_IP}:1080", "fallback": "block",
                                    "created": time.time(), "quota": None, "quota_action": None})
            st["clients"][a] = {**checks.client_policy(st, {"outbound": "block"}), "name": "socks-a"}
            st["clients"][b] = {**checks.client_policy(st, {"outbound": "up:" + uid}), "name": "socks-b"}
        eng.store.mutate(setup)
        end, got_b = time.time() + 90, ""
        while time.time() < end:
            passes(1)
            got_b = socks_get(port, lb, pb, SITE2_IP)
            if got_b.startswith("SITE2") and HOST_IP not in got_b:
                break
            time.sleep(2)
        # «в сети» (этап 3.2, часть 5): когда был подключён, говорит сама программа входа; кто ещё не входил — никогда
        passes(1)
        live = {x["public_key"]: (x.get("live") or {}).get("handshake") for x in eng.clients}
        results.append(("3.2: кто из пользователей SOCKS5 подключён — от самой программы входа: вошёл — сейчас, не входил — никогда",
                        bool(live.get(b)) and abs(time.time() - live[b]) < 90 and live.get(c) is None, {k: live.get(k) for k in users_}))
        n0, r0 = s2(), rc2()
        got_a = socks_get(port, la, pa, SITE2_IP)
        n1, r1 = s2(), rc2()
        results.append(("2.4: личное «Блокировать» пользователя SOCKS5 — к сайту ни пакета дальше маршрутизатора",
                        not got_a.startswith("SITE2") and r1[0] > r0[0] and n1 == n0, (got_a, r0, r1, n0, n1)))
        try:
            with open(peers) as f:
                pn0 = len(f.read().split())
        except OSError:
            pn0 = 0
        got_b = socks_get(port, lb, pb, SITE2_IP)
        n2 = s2()
        try:
            with open(peers) as f:
                pn1 = len(f.read().split())
        except OSError:
            pn1 = 0
        results.append(("2.4: личный выход пользователя SOCKS5 — сайт видит выход, мимо него ни пакета",
                        got_b.startswith("SITE2") and HOST_IP not in got_b and pn1 > pn0 and n2 == n1,
                        (got_b, pn0, pn1, n1, n2)))
        got_c = socks_get(port, lc, pc, SITE2_IP)
        results.append(("2.4: остальные пользователи SOCKS5 — как у всех («Напрямую»)",
                        got_c.startswith("SITE2") and HOST_IP in got_c and s2() > n2, got_c))
        # «По умолчанию» SOCKS5 — своё (этап 3.1, часть 2): пользователь без личных настроек — через выход, мимо него ни пакета; у
        # AmneziaWG — «Напрямую»; «Блокировать» — никуда; записи нет — снова туда же, куда AmneziaWG
        from app import protos
        eng.store.mutate(lambda s: protos.set_route(s, "socks", "up:" + uid))
        passes(2)
        n3 = s2()
        got_c = wait_socks(port, lc, pc, SITE2_IP)
        got_w = visit(CLI_NS)
        results.append(("3.1: «По умолчанию» SOCKS5 — выход: пользователь через него, мимо — 0, клиент AmneziaWG — «Напрямую»",
                        got_c.startswith("SITE2") and HOST_IP not in got_c and s2() == n3 and got_w == f"SITE from {HOST_IP}",
                        (got_c, got_w, n3, s2())))
        eng.store.mutate(lambda s: protos.set_route(s, "socks", "block"))
        passes(2)
        got_c = socks_get(port, lc, pc, SITE2_IP)
        results.append(("3.1: «По умолчанию» SOCKS5 — «Блокировать»: отказ, мимо — 0", not got_c.startswith("SITE2") and s2() == n3,
                        (got_c, n3, s2())))
        eng.store.mutate(lambda s: protos.drop_route(s, "socks"))
        passes(2)
        got_c = wait_socks(port, lc, pc, SITE2_IP)
        results.append(("3.1: своей записи у SOCKS5 нет — туда же, куда AmneziaWG", got_c.startswith("SITE2") and HOST_IP in got_c, got_c))
        own_exit_router(results, eng, passes, uid, s2, lambda *a: sh(
            "nsenter", f"--net=/var/run/netns/{CLI_NS}", "--", sys.executable, "-c", SOCKS_UDP, CLI_HOST, str(port), lb, pb, *a,
            check=False, timeout=40).stdout.strip(), lambda: socks_get(port, lb, pb, SITE2_IP))
        count_in_router()               # контейнер маршрутизатора перезапускали — сеть новая
        reset_counts()
        r0 = rc2()
        got = sh("nsenter", f"--net=/var/run/netns/{CLI_NS}", "--", sys.executable, "-c", SOCKS_UDP, CLI_HOST, str(port),
                 lc, pc, SITE_IP, "7", check=False, timeout=40).stdout.strip()
        n, r1 = counts(), rc2()
        results.append(("2.4: UDP ASSOCIATE (звонки) — через вход и маршрутизатор к эху, с адреса пользователя, мимо — 0",
                        got == "ECHO" and r1[1] > r0[1] and clean(n) and n[1] > 0, (got, r0, r1, n)))
        r0 = rc2()
        got = sh("nsenter", f"--net=/var/run/netns/{CLI_NS}", "--", sys.executable, "-c", SOCKS_TWO, CLI_HOST, str(port),
                 SITE_IP, "7", la, pa, lc, pc, check=False, timeout=60).stdout.split()
        r1 = rc2()
        results.append(("2.4: два логина с одного адреса — у второго свой порт UDP, датаграмма первого («Блокировать») с адреса второго "
                        "не ушла", len(got) == 4 and got[0] != got[1] and {int(x) for x in got[:2]} <= set(range(port, port + 9))
                        and got[2:] == ["ECHO", "-"] and r1[1] == r0[1] + 1, (got, r0, r1)))
        sport = sh("ss", "-Hlnu", check=False).stdout
        results.append(("2.4: запасные порты UDP прокси слушаются, правило INPUT — одно на все", sum(
            f":{p} " in sport for p in range(port, port + 9)) == 9 and any(f"--dport {port}:{port + 8} " in x for x in fw_left()["v4"]),
            (sport[-600:], fw_left()["v4"])))
        # долгие соединения: выключили одного, удалили другого — обрыв только их
        pa_, pb_, pc_ = (socks_long(port, lg, pw_, SITE_IP, 5001, 14) for lg, pw_ in ((la, pa), (lb, pb), (lc, pc)))
        time.sleep(4)
        t_off = time.time()
        eng.srv.update_client(a, enabled=False)
        time.sleep(4)
        t_del = time.time()
        eng.srv.delete_client(b)
        users_.remove(b)
        ea, eb, ec = long_end(pa_), long_end(pb_), long_end(pc_)
        results.append(("2.4: выключенный пользователь SOCKS5 — его открытое соединение оборвано сразу",
                        ea[0] == "CLOSED" and 0 <= ea[1] - t_off < 3, (ea, t_off)))
        results.append(("2.4: удалённый пользователь SOCKS5 — его открытое соединение оборвано сразу",
                        eb[0] == "CLOSED" and 0 <= eb[1] - t_del < 3, (eb, t_del)))
        results.append(("2.4: остальные пользователи SOCKS5 обрывов не заметили", ec[0] == "OPEN", ec))
        results.append(("2.4: выключенный и удалённый больше не входят",
                        socks_get(port, la, pa) == "AUTHFAIL" and socks_get(port, lb, pb) == "AUTHFAIL", ""))
        # «Новый пароль»: обрыв его соединения, прежний пароль не входит, новый — входит
        pc2 = socks_long(port, lc, pc, SITE_IP, 5001, 10)
        time.sleep(3)
        t_pw = time.time()
        new = eng.srv.socks_password(c)
        ec2 = long_end(pc2)
        results.append(("2.4: новый пароль — соединение по прежнему оборвано, прежний не входит, новый входит",
                        ec2[0] == "CLOSED" and 0 <= ec2[1] - t_pw < 3 and socks_get(port, lc, pc) == "AUTHFAIL"
                        and wait_socks(port, lc, new["password"]).startswith("SITE"), (ec2, t_pw)))
        eng.srv.update_client(a, enabled=True)
        results.append(("2.4: включили снова — входит", wait_socks(port, la, pa).startswith("SITE"), ""))
    finally:
        for k in users_:
            try:
                eng.srv.delete_client(k)
            except Exception as e:  # noqa: BLE001
                print("  cleanup:", e)
        if uid:
            eng.store.mutate(lambda st: st.__setitem__("upstreams", [u for u in st["upstreams"] if u.get("id") != uid]))
            passes(1)
        for p in procs:
            p.kill()
        in_ns(config.ROUTER_NAME, "nft", "delete", "table", "inet", "e2e_socks2")
        sh("nft", "delete", "table", "inet", "e2e_s2", check=False)
        sh("ip", "route", "del", f"{SITE2_IP}/32", check=False)
        for ip in (SITE2_IP, "1.1.1.1"):
            sh("ip", "netns", "exec", SITE_NS, "ip", "addr", "del", f"{ip}/32", "dev", "lo", check=False)


def own_exit_router(results, eng, passes, uid, past, udp_b, tcp_b) -> None:
    """Выход SOCKS5 своей программой (socksout.py; этап 3.1, часть 3б) в маршрутизаторе на настоящем Docker: пользователь входа
    SOCKS5 и клиент AmneziaWG — TCP и UDP через прокси; программа упала — отказ, а не мимо, проход её поднимает; перезапуск
    контейнера маршрутизатора — тоже; мимо прокси за всё это — ни пакета (past — к сайту через машину)."""
    from app import config
    good = lambda g: g.startswith("SITE2") and HOST_IP not in g  # noqa: E731
    awg = lambda: visit(CLI_NS, SITE2_IP)  # noqa: E731
    pid = lambda: eng.sox.proc.pid if eng.sox else 0  # noqa: E731

    def both(secs) -> tuple[str, str]:
        end = time.time() + secs
        while True:
            got = tcp_b(), awg()
            if all(map(good, got)) or time.time() > end:
                return got
            time.sleep(1)
    was = eng.store.snapshot()["routing"]["default"]
    sh("nsenter", f"--net=/var/run/netns/{CLI_NS}", "--", "ip", "route", "replace", f"{SITE2_IP}/32", "dev", "awgc")
    try:
        eng.store.mutate(lambda s: s["routing"].__setitem__("default", "up:" + uid))
        passes(2)
        n0, got = past(), both(30)
        results.append(("3.1: выход SOCKS5 своей программой — пользователь SOCKS5 и клиент AmneziaWG через прокси", all(map(good, got)), got))
        got = udp_b(SITE2_IP, "7")
        results.append(("3.1: UDP пользователя SOCKS5 — через прокси", got == "ECHO2", got))
        p0 = pid()
        os.kill(p0, 9)
        time.sleep(0.5)
        got = tcp_b(), awg()
        results.append(("3.1: программа выходов упала — отказ, а не мимо", not any(g.startswith("SITE2") for g in got) and past() == n0,
                        (got, n0, past())))
        passes(1)
        got = both(30)
        results.append(("3.1: …следующий проход поднял её", all(map(good, got)) and pid() not in (0, p0), (got, p0, pid())))
        p0 = pid()
        sh("docker", "restart", "-t", "1", config.ROUTER_NAME, timeout=60, check=False)
        t0 = time.time()
        while time.time() - t0 < 90:
            passes(1)
            got = both(1)
            if all(map(good, got)):
                break
        results.append(("3.1: контейнер маршрутизатора перезапущен — выход снова работает, прежняя программа остановлена",
                        all(map(good, got)) and pid() not in (0, p0) and not os.path.exists(f"/proc/{p0}/ns"),
                        (got, p0, pid(), round(time.time() - t0), eng.events[-4:])))
        results.append(("3.1: мимо прокси за всё это время — ни пакета", past() == n0, (n0, past())))
    finally:
        eng.store.mutate(lambda s: s["routing"].__setitem__("default", was))
        passes(2)
        sh("nsenter", f"--net=/var/run/netns/{CLI_NS}", "--", "ip", "route", "del", f"{SITE2_IP}/32", "dev", "awgc", check=False)


def by_proto_router(results, eng, passes, in_ns, wleaks, wreset) -> None:
    """Этап 3.1, часть 2 (Р14, Р16, Ч2б.03) в маршрутизаторе на настоящем Docker: «По умолчанию» WireGuard и AmneziaWG — своё у
    каждого, у клиентов без личных настроек — по подсети протокола (так идёт и клиент, о котором панель ещё не знает);
    «Напрямую» WireGuard — со своего основного исходящего адреса (своя сеть Docker адреса), AmneziaWG — с адреса системы.
    Сайт — не в частной сети (SITE2_IP): к частным клиенты идут напрямую с сервера при любом «По умолчанию» (@local4)."""
    from app import config, protos
    was = eng.store.snapshot()
    sh("ip", "netns", "exec", SITE_NS, "ip", "addr", "add", f"{SITE2_IP}/32", "dev", "lo", check=False)
    sh("ip", "route", "replace", f"{SITE2_IP}/32", "via", SITE_IP)
    for ns, dev in ((CLI_NS, "awgc"), (WCLI_NS, "wgc")):
        sh("nsenter", f"--net=/var/run/netns/{ns}", "--", "ip", "route", "replace", f"{SITE2_IP}/32", "dev", dev)
    site2 = subprocess.Popen(["ip", "netns", "exec", SITE_NS, sys.executable, os.path.join(ROOT, "tests", "e2e_servers.py"),
                              "http", "SITE2", SITE2_IP])
    # мимо маршрутизатора: из сети входа AmneziaWG (его NAT) или с адресом самого клиента
    own = ", ".join(sorted({IN_SUB, "10.8.2.0/24", eng.target.wg_net}))
    sh("nft", "-f", "-", input=("table inet e2e_31 {\n chain f {\n  type filter hook forward priority -10; policy accept;\n"
                                f"  ip saddr {{ {own} }} ip daddr {SITE2_IP} counter\n }}\n}}\n"))

    def past() -> int:
        p = sh("nft", "-j", "list", "table", "inet", "e2e_31", check=False)
        return sum(e["counter"]["packets"] for x in json.loads(p.stdout or "{}").get("nftables", [])
                   for e in (x.get("rule", {}).get("expr") or []) if "counter" in e)

    def route(awg, wg, n=2):
        def fn(s):
            s["routing"]["default"] = awg
            protos.set_route(s, "wg", wg)
        eng.store.mutate(fn)
        passes(n)

    def see(ns, want, secs=30) -> str:
        """Ответ сайта клиенту: want — с какого адреса ждём, None — не доходит."""
        end = time.time() + secs
        while True:
            got = visit(ns, SITE2_IP)
            if (got == f"SITE2 from {want}") if want else not got.startswith("SITE"):
                return "ok"
            if time.time() > end:
                return got or "?"
            time.sleep(0.5)
    reset_counts()
    wreset()
    for what, awg, wgd, a, w in (("AmneziaWG — «Напрямую», WireGuard — «Блокировать»", "direct", "block", HOST_IP, None),
                                 ("AmneziaWG — «Блокировать», WireGuard — «Напрямую»", "block", "direct", None, HOST_IP)):
        route(awg, wgd)
        got = see(CLI_NS, a), see(WCLI_NS, w)
        results.append((f"3.1: «По умолчанию» по протоколам: {what}", got == ("ok", "ok"), got))
    tab = in_ns(config.ROUTER_NAME, "nft", "list", "chain", "ip", "awgr", "c_prerouting")
    wnet = eng.target.wg_net
    results.append(("3.1: в маршрутизаторе клиенты WireGuard — по своей подсети, после личных политик",
                    tab is not None and f"ip saddr {wnet} goto p_" in tab.stdout
                    and tab.stdout.index("@clients") < tab.stdout.index(f"ip saddr {wnet} goto p_"), tab and tab.stdout[-500:]))

    # «Напрямую» WireGuard — со второго адреса хоста; проверку адреса настоящим интернетом заменяет ответ «работает»
    sh("ip", "addr", "add", f"{SECOND}/32", "dev", "awgrsite0", "label", "awgrsite0:aw")
    pr, eng._addr_probe = eng._addr_probe, lambda ip, k=None: {"ok": True, "ip": ip, "cc": "ZZ", "latency_ms": 1}
    fine = lambda: eng.addr_rt().__setitem__(SECOND, {"state": "ok", "seen": SECOND, "cc": "ZZ", "at": time.time()})  # noqa: E731
    try:
        eng.store.mutate(lambda s: protos.edit(s, "wg").update(out_hosts=[SECOND], out_main=SECOND))
        fine()
        route("direct", "direct")
        fine()
        passes(2)
        got = see(CLI_NS, HOST_IP), see(WCLI_NS, SECOND)
        results.append(("3.1: у WireGuard свой основной исходящий адрес — сайт видит его, у AmneziaWG — адрес системы",
                        got == ("ok", "ok"), (got, eng.addr_rt().get(SECOND), getattr(eng, "_addr_live", None))))
        eng.store.mutate(lambda s: (s["settings"].update(out_hosts=[SECOND], out_main=SECOND),
                                    protos.edit(s, "wg").pop("out_main")))
        fine()
        passes(3)
        got = see(CLI_NS, SECOND), see(WCLI_NS, HOST_IP)
        results.append(("3.1: и наоборот: основной — у AmneziaWG, WireGuard — с адреса системы", got == ("ok", "ok"), got))
    finally:
        eng._addr_probe = pr
        eng.store.mutate(lambda s: s.update(routing=was["routing"], settings=was["settings"]))
        passes(3)
        sh("ip", "addr", "del", f"{SECOND}/32", "dev", "awgrsite0", check=False)
    got = see(CLI_NS, HOST_IP), see(WCLI_NS, HOST_IP)
    n, wn, pn = counts(), wleaks(), past()
    results.append(("3.1: вернули — оба «Напрямую»; за всё время мимо маршрутизатора — 0",
                    got == ("ok", "ok") and clean(n) and wn == 0 and pn == 0, (got, n, wn, pn)))
    ready_rules_router(results, eng, passes)
    site2.kill()
    sh("nft", "delete", "table", "inet", "e2e_31", check=False)
    sh("ip", "route", "del", f"{SITE2_IP}/32", check=False)
    sh("ip", "netns", "exec", SITE_NS, "ip", "addr", "del", f"{SITE2_IP}/32", "dev", "lo", check=False)


HOST_GET = r"""
import socket, sys
try:
    s = socket.create_connection((sys.argv[1], 80), timeout=5)
    s.sendall(f"GET / HTTP/1.1\r\nHost: {sys.argv[2]}\r\n\r\n".encode())
    print(s.recv(200).decode() or "EMPTY")
except OSError as e:
    print("FAIL", type(e).__name__)
"""


def ready_rules_router(results, eng, passes) -> None:
    """«Готовые правила» (этап 5.1, часть 2) в маршрутизаторе: их делает настоящий обработчик панели. «По умолчанию» — «Блокировать» (выхода
    в этом стенде нет): сайт .ru открывается по правилу страны, 2ip.ru — нет, хотя он тоже .ru, остальные — по «По умолчанию».
    Каскад с выходом — в режиме хоста (host_e2e.ready_rules_host)."""
    from unittest import mock
    from app import lists, protos
    from app.api import routing
    was = eng.store.snapshot()
    had = {x["id"] for x in was["lists"]}
    files = {"category-ip-geo-detect": "2ip.ru @ru\ninclude:ipip\n", "ipip": "ipip.test @cn\n"}
    req = lambda **b: type("R", (), {"json": lambda self, *a: b})()  # noqa: E731

    def see(name, want, secs=30) -> list[str]:
        end = time.time() + secs
        while True:
            got = [sh("nsenter", f"--net=/var/run/netns/{ns}", "--", sys.executable, "-c", HOST_GET, SITE2_IP, name, check=False, timeout=20).stdout.strip()
                   for ns in (CLI_NS, WCLI_NS)]
            if all(g.startswith("SITE2") == want for g in got) or time.time() > end:
                return got
            time.sleep(1)
    try:
        eng.store.mutate(lambda s: (s["routing"].update(default="direct", rules=[]), protos.set_route(s, "wg", "direct")))
        passes(2)
        got = see("2ip.ru", True)
        results.append(("5.1: без правил 2ip.ru открывается (тест видит дорогу)", all(g.startswith("SITE2") for g in got), got))
        eng.store.mutate(lambda s: (s["routing"].update(default="block"), protos.set_route(s, "wg", "block")))
        with mock.patch.object(lists, "_fetch", side_effect=lambda url, *a, **kw: files[url.rsplit("/", 1)[-1]] if "domain-list" in url else "192.0.2.0/24\n"), \
                mock.patch.multiple(routing, engine=eng, store=eng.store):
            said = [routing.country_preset(req(cc=c, name="IP checkers", confirm=False)) for c in ("ru", "ip")]
            end = time.time() + 30
            while time.time() < end and not all(x.get("count") for x in eng.store.snapshot()["lists"] if x["id"] not in had):
                time.sleep(0.3)
        passes(4)
        got = {n: see(n, w) for n, w in (("shop.ru", True), ("2ip.ru", False), ("ipip.test", False), ("other.test", False))}
        results.append(("5.1: «Готовые правила» в маршрутизаторе: сайт .ru открывается, 2ip.ru и остальные — нет",
                        [all(g.startswith("SITE2") for g in v) for v in got.values()] == [True, False, False, False]
                        and not any(g.startswith("SITE2") for n, v in got.items() if n != "shop.ru" for g in v), (got, said)))
        eng.store.mutate(lambda s: (s["routing"].update(default="direct"), protos.set_route(s, "wg", "direct")))
        passes(2)
        got = {n: see(n, w) for n, w in (("other.test", True), ("2ip.ru", False), ("ipip.test", False))}
        results.append(("5.1: «По умолчанию» — «Напрямую»: сайты проверки IP не открываются, остальные — да",
                        [[g.startswith("SITE2") for g in v] for v in got.values()] == [[True, True], [False, False], [False, False]], got))
    finally:
        eng.store.mutate(lambda s: s.update(routing=was["routing"], lists=was["lists"], settings=was["settings"]))
        passes(3)


def ask(ns, server=SITE_IP, name="plain.test") -> str:
    return sh("nsenter", f"--net=/var/run/netns/{ns}", "--", sys.executable, "-c", DNS_Q, server, name,
              check=False, timeout=20).stdout.strip()


def wait_ask(ns, want, secs=40, server=SITE_IP, name="plain.test") -> str:
    end, got = time.time() + secs, ""
    while time.time() < end:
        got = ask(ns, server, name)
        if got == want:
            return got
        time.sleep(1)
    return got


def dns_by_proto(results, eng, passes, pid_of, in_ns, wleaks, wreset) -> None:
    """Этап 2.4, часть 2б (владелец 2026-12-10 12:29): DNS один на все протоколы — одна программа в маршрутизаторе на 53 с
    общими серверами, страж каждого входа ведёт порт 53 своих клиентов к ней. Клиенты спрашивают SITE_IP: перехваченный запрос
    отвечает общими серверами (D_AWG — A_AWG), не перехваченный — сам SITE_IP (A_SELF). В конфигах — адрес сервера протокола в
    VPN; поля DNS в блоке WireGuard ничего не значат; «DNS на сервере» выключили — программы нет, оба клиента не перехвачены,
    стражи без перехвата. Мимо маршрутизатора — 0. Выключатель WireGuard под непрерывными запросами — wg_switch_dns (часть
    2в)."""
    from app import config, routernet
    from app.engine import dns as dns_mod
    servers = []
    for ip, ans in ((SITE_IP, A_SELF), (D_AWG, A_AWG)):
        if ip != SITE_IP:
            sh("ip", "netns", "exec", SITE_NS, "ip", "addr", "add", f"{ip}/24", "dev", "awgrsite1", check=False)
        servers.append(subprocess.Popen(["ip", "netns", "exec", SITE_NS, sys.executable,
                                         os.path.join(ROOT, "tests", "e2e_servers.py"), "dns", ip, f"plain.test={ans}",
                                         f"{CANARY}={ans}"]))
    wgf = os.path.join(config.WG_HOST_DIR, routernet.GUARD_NAME.format(iface=config.WG_IFACE))
    try:
        time.sleep(1)
        reset_counts()
        wreset()
        got = ask(CLI_NS)
        results.append(("2.4, 2б: без «DNS на сервере» клиент спрашивает сам сервер DNS (тест видит дорогу)",
                        got == f"DNS 0 {A_SELF}", got))
        got = ask(CLI_NS, name=CANARY)
        results.append((f"2.4, 2г: без «DNS на сервере» {CANARY} отвечает «интернет» адресом (тест видит дорогу)",
                        got == f"DNS 0 {A_SELF}", got))
        eng.srv.update_server({"panel_dns": True, "panel_dns_enc": "plain", "client_dns": D_AWG})
        eng.srv.update_wg({"panel_dns": False, "client_dns": SITE_IP})      # блок WireGuard DNS не пишет
        passes(3)
        lay = dict(eng.target.link)
        ss = (in_ns(config.ROUTER_NAME, "ss", "-Hlnu") or subprocess.CompletedProcess([], 1, "", "")).stdout
        progs = {n: d.proc.pid for n, d in eng.dns_procs.items()}
        results.append(("2.4, 2б: одна программа DNS в маршрутизаторе — на 53",
                        list(progs) == [dns_mod.NAME] and f"{lay['router']}:53 " in ss and ":10053 " not in ss,
                        (progs, ss)))
        gtext = open(wgf).read() if os.path.exists(wgf) else "?"
        results.append((f"2.4, 2б: страж WireGuard ведёт порт 53 к ней ({lay['router']}:53)",
                        f"dnat to {lay['router']}:53" in gtext, gtext[-300:]))
        got_a, got_w = wait_ask(CLI_NS, f"DNS 0 {A_AWG}"), wait_ask(WCLI_NS, f"DNS 0 {A_AWG}")
        results.append(("2.4, 2б: клиентам обоих протоколов отвечает она — общими серверами (поля блока WireGuard не "
                        "действуют)", got_a == f"DNS 0 {A_AWG}" and got_w == f"DNS 0 {A_AWG}", (got_a, got_w)))
        # Firefox (этап 2.4, часть 2г): «нет такого имени» — сама программа (серверы «в интернете» дали бы адрес)
        got_a, got_w = ask(CLI_NS, name=CANARY), ask(WCLI_NS, name=CANARY)
        results.append((f"2.4, 2г: {CANARY} клиентам обоих протоколов — «нет такого имени» от DNS на сервере (сигнал "
                        "Firefox)", got_a == "DNS 3 -" and got_w == "DNS 3 -", (got_a, got_w)))
        wv, sv = eng.srv.wg_view(), eng.srv.server_view()
        results.append(("2.4, 2б: DNS в конфигах — адрес сервера протокола в VPN (не адрес маршрутизатора)",
                        sv["panel_dns_addr"] != lay["router"] and wv["panel_dns_addr"] != lay["router"]
                        and sv["panel_dns_addr"] != wv["panel_dns_addr"]
                        and sorted(sv.get("panel_dns_addrs") or []) == sorted([sv["panel_dns_addr"], wv["panel_dns_addr"]]),
                        (sv["panel_dns_addr"], wv["panel_dns_addr"], sv.get("panel_dns_addrs"))))
        wg_switch_dns(results, eng, passes, servers)
        eng.srv.update_server({"panel_dns": False})
        passes(3)
        got_w, got_a = wait_ask(WCLI_NS, f"DNS 0 {A_SELF}"), wait_ask(CLI_NS, f"DNS 0 {A_SELF}")
        results.append(("2.4, 2б: «DNS на сервере» выключен — программы нет, клиенты обоих протоколов не перехвачены",
                        eng.dns_procs == {} and got_w == f"DNS 0 {A_SELF}" and got_a == f"DNS 0 {A_SELF}",
                        (list(eng.dns_procs), got_w, got_a)))
        gtext = open(wgf).read() if os.path.exists(wgf) else "?"
        results.append(("2.4, 2б: страж WireGuard без перехвата DNS", gtext != "?" and "dnat to" not in gtext,
                        gtext[-300:]))
        n = counts()
        results.append(("2.4, 2б: мимо маршрутизатора — 0", clean(n) and wleaks() == 0, (n, wleaks())))
    finally:
        eng.srv.update_server({"panel_dns": False})
        passes(2)
        for p in servers:
            p.kill()


def _dns_servers() -> list:
    """«Интернет» для DNS: первый сервер из «Серверов DNS» (D_AWG — A_AWG) и сам SITE_IP (A_SELF)."""
    sh("ip", "netns", "exec", SITE_NS, "ip", "addr", "add", f"{D_AWG}/24", "dev", "awgrsite1", check=False)
    out = [subprocess.Popen(["ip", "netns", "exec", SITE_NS, sys.executable, os.path.join(ROOT, "tests", "e2e_servers.py"),
                             "dns", ip, f"plain.test={ans}"]) for ip, ans in ((D_AWG, A_AWG), (SITE_IP, A_SELF))]
    time.sleep(1)
    return out


def _via_tunnel(ns: str, dev: str, addr: str) -> None:
    """Клиенты стенда ведут в туннель только адрес сайта: адрес сервера в VPN (его пишут конфиги) — тоже."""
    if addr:
        sh("nsenter", f"--net=/var/run/netns/{ns}", "--", "ip", "route", "replace", f"{addr}/32", "dev", dev, check=False)


# сколько запросов DNS дошло до «интернета» стенда — в его сети: к любому адресу, порт 53
ASKED = ("table inet awgr_e2e_q {\n chain i {\n  type filter hook input priority -10; policy accept;\n"
         "  meta l4proto { udp, tcp } th dport 53 counter\n }\n}\n")


def _asked() -> int:
    p = sh("ip", "netns", "exec", SITE_NS, "nft", "-j", "list", "table", "inet", "awgr_e2e_q", check=False)
    return sum(e["counter"]["packets"] for x in json.loads(p.stdout or "{}").get("nftables", [])
               for e in (x.get("rule") or {}).get("expr", []) if "counter" in e)


def _no_names(results, when, ns, dev, a, who, own=None) -> None:
    """Этап 3.2, часть 7 (владелец 2026-12-23: «ничего мимо правил никогда не уходит»): панели нет, клиент спрашивает адрес сервера
    из своего конфига — не отвечает никто, и до «интернета» не доходит ни один запрос (раньше их получал первый сервер DNS без
    шифрования). own — адрес DNS, который отвечает устройству, вписавшему его само (оставленный удалением сервер: трафик идёт
    напрямую, тест видит дорогу); у остановленной панели порт 53 к любому адресу ведёт к маршрутизатору страж входа."""
    if own:
        _via_tunnel(ns, dev, own)
        got = wait_ask(ns, f"DNS 0 {A_AWG}", server=own, secs=60)
        results.append((f"3.2, 7: {when} — {who}: DNS, вписанный в устройство, отвечает (тест видит дорогу)",
                        got == f"DNS 0 {A_AWG}" and _asked() > 0, (got, _asked())))
    n = _asked()
    got = [ask(ns, server=a, name=f"n{i}.plain.test") for i in range(3)] + [ask(ns, server=a)]
    results.append((f"3.2, 7: {when} — {who}: на адрес сервера ({a}) не отвечает никто, в «интернет» — ни одного запроса",
                    not any(g.startswith("DNS") for g in got) and _asked() == n, (got, _asked() - n)))


def no_names_restore(results, eng, passes, in_ns, kind) -> None:
    """«Вернуть всё напрямую» и «DNS на сервере», панель остановлена: трафик клиентов идёт напрямую, а имён нет — и запросы никуда не
    уходят (этап 3.2, часть 7). Маршрутизатор перезапущен без панели (macvlan) — файл «до панели» на месте: то же (до части 2д
    этапа 2.4 остановка стирала этот файл — клиенты ждали панель). Панель снова — DNS у её программы."""
    from app import config, routernet
    servers = _dns_servers()
    want = f"DNS 0 {A_AWG}"
    try:
        eng.srv.update_server({"panel_dns": True, "panel_dns_enc": "plain", "client_dns": D_AWG})
        eng.store.mutate(lambda s: s["settings"].__setitem__("on_stop", "restore"))
        passes(3)
        addrs = [(CLI_NS, "awgc", eng.srv.server_view()["panel_dns_addr"], "AmneziaWG"),
                 (WCLI_NS, "wgc", eng.srv.wg_view()["panel_dns_addr"], "WireGuard")]
        for ns, dev, a, _ in addrs:
            _via_tunnel(ns, dev, a)
        sh("ip", "netns", "exec", SITE_NS, "nft", "-f", "-", input=ASKED)
        got = [wait_ask(ns, want, server=a) for ns, _, a, _ in addrs]
        results.append(("3.2, 7: панель работает — адрес сервера отвечает обоим клиентам, запросы дошли до сервера DNS (тест видит дорогу)",
                        got == [want, want] and _asked() > 0, (got, _asked())))
        hold = sh("docker", "exec", config.ROUTER_NAME, "cat", routernet.ROUTER_HOLD, check=False).stdout
        results.append(("3.2, 7: «Вернуть всё напрямую» — файл «до панели» маршрутизатора: только подмена адреса",
                        "masquerade" in hold and "dnat" not in hold and D_AWG not in hold, hold[-400:]))
        # этап 2.4, часть 2д2 (стенд audit-tmp-24e2): клиент открывает новое соединение UDP каждую миллисекунду всё время
        # остановки — таблица «напрямую» должна сменить таблицу панели одной транзакцией: до части 2д2 таблицу панели удаляли
        # отдельной командой, и в этот миг маршрутизатор выпускал клиентов без подмены адреса (запись conntrack «без подмены»
        # оставалась и потом; пакет с адресом клиента ловит счётчик хоста раньше таблицы awgr_out, которая его отбрасывает)
        reset_counts()
        flood = subprocess.Popen(["nsenter", f"--net=/var/run/netns/{CLI_NS}", "--", sys.executable, "-c", NEW_UDP,
                                  SITE_IP, "8"], stdout=subprocess.PIPE, text=True)
        time.sleep(1.5)
        eng.shutdown()
        sent = flood.communicate(timeout=60)[0].strip()
        n = counts()
        results.append(("2.4, 2д2: остановка с «Вернуть всё напрямую» под потоком новых соединений клиента — ни одного пакета "
                        "с адресом клиента из маршрутизатора", n[2] == 0 and n[1] > 0, (sent, n)))
        rt = (in_ns(config.ROUTER_NAME, "nft", "list", "table", "ip", "awgr") or
              subprocess.CompletedProcess([], 1, "", "")).stdout
        results.append(("3.2, 7: панель остановлена — в маршрутизаторе только подмена адреса",
                        "dnat" not in rt and "masquerade" in rt and "c_forward" not in rt, rt[-400:]))
        got = wait_site(30)
        results.append(("2.4, 2д: панели нет — «Вернуть всё напрямую»: клиент ходит", got.startswith("SITE"), got))
        for ns, dev, a, who in addrs:
            _no_names(results, "«Вернуть всё напрямую», панель остановлена", ns, dev, a, who)
        if kind == "macvlan":
            sh("docker", "restart", config.ROUTER_NAME, timeout=60, check=False)
            reconnect(CLI_NS)
            got = wait_site(60)
            results.append(("2.4, 2д: маршрутизатор перезапущен без панели — его файл «до панели» на месте: клиент ходит",
                            got.startswith("SITE"), got))
            _no_names(results, "маршрутизатор перезапущен без панели", *addrs[0])
        else:
            print("  мост (veth): после перезапуска маршрутизатора без панели связи нет — клиенты ждут её (так задумано)")
        eng.stop_ev.clear()
        eng.store.mutate(lambda s: s["settings"].pop("on_stop", None))
        passes(4)
        rt = (in_ns(config.ROUTER_NAME, "nft", "list", "table", "ip", "awgr") or
              subprocess.CompletedProcess([], 1, "", "")).stdout
        reconnect(CLI_NS)
        got = wait_ask(CLI_NS, want, secs=60)
        results.append(("3.2, 7: панель снова — DNS (и к чужому адресу) отвечает её программа",
                        "c_forward" in rt and got == want, (got, rt[:200])))
    except Exception as e:  # noqa: BLE001 — сценарий не дошёл: строкой FAIL, а не обрывом всего отчёта
        import traceback
        traceback.print_exc()
        results.append(("3.2, 7: «Вернуть всё напрямую» — сценарий дошёл до конца", False, repr(e)))
    finally:
        eng.stop_ev.clear()
        eng.store.mutate(lambda s: s["settings"].pop("on_stop", None))
        eng.srv.update_server({"panel_dns": False})
        passes(2)
        sh("ip", "netns", "exec", SITE_NS, "nft", "delete", "table", "inet", "awgr_e2e_q", check=False)
        for p in servers:
            p.kill()


def socks_leave(results, eng, passes) -> None:
    """Этап 2.4, часть 3в: откат ниже 1.27.0 — настоящий app.leave (как его зовёт установщик) — с включённым входом SOCKS5:
    его контейнер уходит первым (раньше входа WireGuard и маршрутизатора), порт закрыт (TCP и UDP), долгое соединение
    пользователя оборвано, пользователи и порт остаются в папке входа, файл стража — прочь. Снова вперёд (проходы панели) —
    тот же вход: тот же порт, тот же логин входит. Второй круг — вход выключен (контейнер остановлен): откат убирает и его
    (урок «остановленный — тоже»)."""
    import contextlib
    import io
    import signal
    from app import config, leave
    hd, name = config.SOCKS_HOST_DIR, config.SOCKS_NAME
    info = lambda: system.docker_get(f"/containers/{name}/json") or {}  # noqa: E731
    router = lambda: system.docker_get(f"/containers/{config.ROUTER_NAME}/json") or {}  # noqa: E731
    procs = [subprocess.Popen(["ip", "netns", "exec", SITE_NS, sys.executable, os.path.join(ROOT, "tests", "e2e_servers.py"),
                               "stream", f"{SITE_IP}:5001"])]
    hup = signal.getsignal(signal.SIGHUP)

    def rollback():
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                rc = leave.main([])
        finally:
            signal.signal(signal.SIGHUP, hup)          # app.leave ставит SIGHUP в «пропускать» на весь процесс
        print("  app.leave: " + out.getvalue().replace("\n", "\n  app.leave: "))
        return rc, out.getvalue().splitlines()
    try:
        eng.store.mutate(lambda s: s["settings"].setdefault("socks", {}).__setitem__("on", True))
        passes()
        uid = eng.srv.add_client("socks-leave", "socks")
        c = eng.srv.client_config(uid)
        login, pw, port = c["login"], c["password"], c["port"]
        passes(1)
        got = wait_socks(port, login, pw)
        results.append(("2.4, 3в: SOCKS5 включён — пользователь входит", got.startswith("SITE"), got))
        results.append(("2.4, часть 4: перед откатом правила INPUT порта на месте (проверка ниже видит дорогу)",
                        bool(fw_left()["v4"]), fw_left()))
        lp = socks_long(port, login, pw, SITE_IP, 5001, 30)
        time.sleep(4)
        t0 = time.time()
        rc, lines = rollback()
        e = long_end(lp)
        ss = sh("ss", "-Hlntu", f"sport = :{port}", check=False).stdout
        first = next((x for x in lines if "is removed" in x), "")
        results.append(("2.4, 3в: откат (app.leave) — контейнер входа SOCKS5 убран первым, маршрутизатор — тоже",
                        rc == 0 and not info() and not router() and "SOCKS5 input" in first, (rc, lines[:4])))
        results.append(("2.4, 3в: откат — порт входа закрыт (TCP и UDP), пользователь не входит",
                        not ss.strip() and not socks_get(port, login, pw).startswith(("SITE", "AUTHFAIL")),
                        (ss, socks_get(port, login, pw))))
        results.append(("2.4, 3в: откат — долгое соединение пользователя оборвано сразу",
                        e[0] == "CLOSED" and 0 <= e[1] - t0 < 8, (e, t0)))
        sc = socksbox.read_conf(hd)
        fw = fw_left()
        results.append(("2.4, часть 4: откат — файрвол порта SOCKS5 прочь (прежняя версия о нём не знает)",
                        not any(fw.values()), fw))
        results.append(("2.4, 3в: откат — пользователи и порт остаются в папке входа, файла стража нет",
                        bool(sc) and sc.port == port and sc.peer(uid) is not None
                        and not os.path.exists(socksbox.guard_path(hd)), (sc and sc.port, os.listdir(hd))))
        # снова вперёд: проходы панели делают тот же вход из той же папки
        passes(4)
        got = wait_socks(port, login, pw, secs=60)
        results.append(("2.4, 3в: снова вперёд — тот же вход: тот же порт, тот же логин входит",
                        got.startswith("SITE") and (info().get("State") or {}).get("Running"), got))
        # второй круг: вход выключен (остановлен, без автозапуска) — откат убирает и остановленный
        eng.store.mutate(lambda s: s["settings"]["socks"].__setitem__("on", False))
        passes(1)
        stopped = not (info().get("State") or {}).get("Running") and bool(info())
        rc, lines = rollback()
        results.append(("2.4, 3в: откат убирает и остановленный вход SOCKS5", stopped and rc == 0 and not info(),
                        (stopped, rc, lines[:3])))
        passes(4)
        results.append(("2.4, 3в: снова вперёд с выключенным SOCKS5 — входа нет, порт закрыт",
                        not info() and not sh("ss", "-Hlntu", f"sport = :{port}", check=False).stdout.strip()
                        and bool(router()), ""))
        try:
            eng.srv.delete_client(uid)
        except Exception as e:  # noqa: BLE001 — выключенный вход: пользователь остаётся в его файле
            print("  cleanup:", e)
    except Exception as e:  # noqa: BLE001 — сценарий не дошёл: строкой FAIL, а не обрывом всего отчёта
        import traceback
        traceback.print_exc()
        results.append(("2.4, 3в: откат с входом SOCKS5 — сценарий дошёл до конца", False, repr(e)))
    finally:
        signal.signal(signal.SIGHUP, hup)
        for p in procs:
            p.kill()


def no_names_kept(results, eng, passes, run_input, data) -> None:
    """Свой вход, оставленный удалением панели (routernet.dismantle, как app.uninstall): на адрес сервера из конфигов клиентов не
    отвечает никто, и запросы никуда не уходят — и после перезапуска входа без панели (этап 3.2, часть 7)."""
    from app import awgserver, routernet, users
    servers = _dns_servers()
    try:
        run_input()
        passes(4)                   # панель снова ведёт свой вход: цель, страж, маршрутизатор
        eng.srv.update_server({"panel_dns": True, "panel_dns_enc": "plain", "client_dns": D_AWG})
        passes(2)
        with open(os.path.join(data, "awg0.conf")) as f:
            addr = users.panel_dns_addr(awgserver.parse(f.read()))
        _via_tunnel(CLI_NS, "awgc", addr)
        sh("ip", "netns", "exec", SITE_NS, "nft", "-f", "-", input=ASKED)
        srv = system.server_of(eng.target)
        done = routernet.dismantle(srv.name, srv)
        print("  " + "\n  ".join(done))
        wait_awg0()
        reconnect(CLI_NS)
        _no_names(results, "панель удалена, свой контейнер оставлен", CLI_NS, "awgc", addr, "AmneziaWG", own=D_AWG)
        sh("docker", "restart", "-t", "3", NAME, timeout=60, check=False)
        wait_awg0()
        reconnect(CLI_NS)
        _no_names(results, "оставленный контейнер перезапущен (как после перезагрузки)", CLI_NS, "awgc", addr, "AmneziaWG", own=D_AWG)
    except Exception as e:  # noqa: BLE001 — сценарий не дошёл: строкой FAIL, а не обрывом всего отчёта
        import traceback
        traceback.print_exc()
        results.append(("3.2, 7: свой вход, оставленный удалением, — сценарий дошёл до конца", False, repr(e)))
    finally:
        sh("ip", "netns", "exec", SITE_NS, "nft", "delete", "table", "inet", "awgr_e2e_q", check=False)
        for p in servers:
            p.kill()


def _test_cert(d: str, ip: str) -> tuple[str, str]:
    """Сертификат тестового сервера DoT на адрес ip (программа DNS сверяет его по адресу, как у настоящего сервера)."""
    crt, key = os.path.join(d, "dot.crt"), os.path.join(d, "dot.key")
    sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
       "-subj", "/CN=dns-e2e", "-addext", f"subjectAltName=IP:{ip}", "-keyout", key, "-out", crt)
    return crt, key


# новые соединения программы DNS с сервером DoT (SYN без ACK) — в сети «интернета»
DOT_SYN = (f"table inet awgr_e2e_dot {{\n chain i {{\n  type filter hook input priority -10; policy accept;\n"
           f"  ip daddr {D_AWG} tcp dport 853 tcp flags & (syn | ack) == syn counter\n }}\n}}\n")


def _dot_syns() -> int:
    p = sh("ip", "netns", "exec", SITE_NS, "nft", "-j", "list", "table", "inet", "awgr_e2e_dot", check=False)
    return sum(e["counter"]["packets"] for x in json.loads(p.stdout or "{}").get("nftables", [])
               for e in (x.get("rule", {}).get("expr") or []) if "counter" in e)


class DnsWatch:
    """Клиент спрашивает DNS без перерыва, пока идёт действие: каждый раз новое имя «*.slow.test», сервер DNS отвечает на
    него через 1 с — запрос почти всё время «в пути» у программы DNS на сервере (перечитала она настройки посреди — ответ
    должен дойти). Сколько раз ответили, сколько нет."""

    def __init__(self, ns, want):
        self.ns, self.want = ns, want
        self.ok, self.fail, self.bad, self.stop = 0, 0, [], threading.Event()
        self.th = threading.Thread(target=self._run, daemon=True)
        self.th.start()

    def _run(self):
        while not self.stop.is_set():
            got = ask(self.ns, SITE_IP, f"n{os.urandom(5).hex()}.slow.test")
            if got == self.want:
                self.ok += 1
            else:
                self.fail += 1
                self.bad.append(got)
            time.sleep(0.05)

    def done(self):
        self.stop.set()
        self.th.join(30)
        return self.ok, self.fail


def wg_switch_dns(results, eng, passes, servers) -> None:
    """Этап 2.4, часть 2в (владелец 2026-12-10 12:29: выключатель одного протокола — без сброса запросов клиентов другого):
    режим контейнера, выключатель WireGuard под непрерывными запросами клиента AmneziaWG (режим хоста — выключатель AmneziaWG,
    host_e2e.own_dns_host). Общий сервер DNS — по DoT (D_AWG:853, тестовый сертификат): так видны и соединения программы с
    ним. Два наблюдателя спрашивают новые имена, на которые сервер отвечает через 1 с, — запросы всё время «в пути».
    WireGuard выключили и включили дважды: ни одного потерянного ответа (адрес, где слушает программа, она не трогала),
    та же программа (без перезапуска) и ни одного нового соединения с сервером DNS (лёгкое перечитывание: полное закрыло бы
    соединения программы, и следующие имена ждали бы нового рукопожатия TLS); включили — клиенту WireGuard снова отвечает
    она."""
    d = tempfile.mkdtemp(prefix="awgr-dot-")
    crt, key = _test_cert(d, D_AWG)
    servers.append(subprocess.Popen(["ip", "netns", "exec", SITE_NS, sys.executable,
                                     os.path.join(ROOT, "tests", "e2e_servers.py"), "dot", D_AWG, crt, key,
                                     f"plain.test={A_AWG}", f"*.slow.test={A_AWG}~1.0"]))
    sh("ip", "netns", "exec", SITE_NS, "nft", "-f", "-", input=DOT_SYN)
    real = eng._run_dns
    # сертификат тестового сервера — программе DNS (поле ca_file читает только она и только в тестах, как в netns_e2e)
    eng._run_dns = lambda t, cfg, mt, state: real(t, {**cfg, "ca_file": crt}, mt, state)
    want, watches = f"DNS 0 {A_AWG}", []
    try:
        eng.srv.update_server({"panel_dns_enc": "dot"})
        passes(2)
        got = wait_ask(CLI_NS, want, name=f"n{os.urandom(5).hex()}.slow.test")
        results.append(("2.4, 2в: «DNS на сервере» по DoT — клиенту AmneziaWG отвечает программа через сервер DoT",
                        got == want, got))
        pid = eng.dns.proc.pid if eng.dns else None
        watches = [DnsWatch(CLI_NS, want) for _ in range(2)]
        time.sleep(4)                                   # соединения программы с сервером DoT уже открыты
        syn0 = _dot_syns()
        for _ in range(2):
            eng.srv.update_wg({"on": False})
            passes(3)
            eng.srv.update_wg({"on": True})
            passes(3)
        time.sleep(3)
        got = [w.done() for w in watches]
        syn1 = _dot_syns()
        ok, fail = sum(x[0] for x in got), sum(x[1] for x in got)
        results.append(("2.4, 2в: WireGuard выключили и включили дважды под непрерывными запросами клиента AmneziaWG — "
                        "ни одного потерянного ответа", ok > 10 and fail == 0,
                        (ok, fail, [b for w in watches for b in w.bad][:3])))
        results.append(("2.4, 2в: …та же программа DNS (без перезапуска)",
                        pid is not None and eng.dns is not None and eng.dns.proc.pid == pid,
                        (pid, eng.dns and eng.dns.proc.pid)))
        results.append(("2.4, 2в: …ни одного нового соединения с сервером DNS (лёгкое перечитывание: соединения остались)",
                        syn0 > 0 and syn1 == syn0, (syn0, syn1)))
        end, got = time.time() + 60, ""
        while time.time() < end and got != want:
            reconnect(WCLI_NS)                          # клиент WireGuard после перезапуска входа «слеп» до 15 с
            got = ask(WCLI_NS)
            time.sleep(1)
        results.append(("2.4, 2в: …включили — клиенту WireGuard снова отвечает она",
                        got == want and eng.dns is not None and eng.dns.proc.pid == pid, got))
    finally:
        for w in watches:
            w.done()
        del eng._run_dns
        eng.srv.update_server({"panel_dns_enc": "plain"})
        if eng.srv.wg_view().get("on") is False:      # прервались между выключением и включением
            eng.srv.update_wg({"on": True})
        passes(2)
        sh("ip", "netns", "exec", SITE_NS, "nft", "delete", "table", "inet", "awgr_e2e_dot", check=False)
        shutil.rmtree(d, ignore_errors=True)


def awg_switch(results, eng, passes, pid_of, in_ns, wleaks, wreset, wg) -> None:
    """Этап 2.3, часть 1б: выключатель AmneziaWG (Р3, С7) на настоящем Docker. Выключен — его вход (свой контейнер) остановлен
    до ответа API, автозапуск «no» (прежний — в записи выключателя), файл стража закрыт, порт закрыт воротами без срока; его
    клиент не проходит никуда, клиент WireGuard работает и ничего не замечает; проход его не запускает, подсети его нет в
    правилах маршрутизатора; запущенный руками — его клиент не проходит, проход останавливает снова; перезапуск Docker — он
    стоит, WireGuard работает. Включили — тот же вход, автозапуск always, ворота сняты, его клиент работает. Мимо — 0."""
    from app import config, routernet
    lay = dict(eng.target.link)
    reset_counts()
    wreset()
    ww = Watch(WCLI_NS)
    res = eng.srv.update_server({"awg_on": False})
    ai = system.docker_get(f"/containers/{NAME}/json") or {}
    rec = system.awg_off_load()
    guard = os.path.join(routernet.input_dir(NAME) or "/nonexistent", routernet.GUARD_NAME.format(iface="awg0"))
    gtext = open(guard).read() if os.path.exists(guard) else "?"
    time.sleep(1)
    got = visit()
    results.append(("2.3, Р3: AmneziaWG выключен — вход остановлен до ответа, автозапуск «no» (прежний — в записи), файл "
                    "стража закрыт, порт — воротами без срока, его клиент не проходит, мимо — 0",
                    res.get("awg_on") is False and not (ai.get("State") or {}).get("Running")
                    and (ai.get("HostConfig") or {}).get("RestartPolicy", {}).get("Name") == "no"
                    and rec.get("policy") == "always" and rec.get("own") is True and "input=" not in gtext
                    and system.gate_has([R_PORT]) and not got.startswith("SITE") and clean(),
                    (res, ai.get("State"), rec, gtext[:80], system.gate_has([R_PORT]), got, counts())))
    passes(2)
    tab = in_ns(config.ROUTER_NAME, "nft", "list", "chain", "ip", "awgr", "c_link")
    tab = tab.stdout if tab else ""
    routes = in_ns(config.ROUTER_NAME, "ip", "-4", "route")
    routes = routes.stdout if routes else ""
    results.append(("2.3: выключенный — проход его не запускает, его подсети нет в правилах и маршрутах маршрутизатора, "
                    "подсеть WireGuard — есть", pid_of(NAME) is None and "10.8.2.0/24" not in tab
                    and str(wg["net"]) in tab and "10.8.2.0/24" not in routes and str(wg["net"]) in routes,
                    (pid_of(NAME), tab[-300:], routes)))
    got = wait_site(30, WCLI_NS)
    results.append(("2.3: AmneziaWG выключен — клиент WireGuard работает, мимо — 0",
                    got.startswith("SITE") and wleaks() == 0, (got, wleaks())))
    st_ = eng.srv.server_view()
    results.append(("2.3: «Сервер» — AmneziaWG выключен, файлы на месте (порт, подсеть, клиенты читаются)",
                    st_.get("awg_on") is False and st_.get("running") is False and st_.get("port") == R_PORT
                    and st_.get("address") == "10.8.2.0/24", {k: st_.get(k) for k in ("awg_on", "running", "port")}))
    sh("docker", "start", NAME)
    # клиент после перезапуска сервера «слеп» до 15 с — переподключать сразу и всё окно (урок Ц1-08: иначе проверка не видит
    # дорогу и при открытом входе)
    by_hand, end = "", time.time() + 15
    while time.time() < end and not by_hand.startswith("SITE"):
        reconnect(CLI_NS)
        by_hand = visit()
        time.sleep(1)
    by_pid = pid_of(NAME)
    passes(2)
    results.append(("2.3: запущенный руками выключенный — его клиент не проходит (закрытый страж и ворота), проход "
                    "останавливает снова, мимо — 0", by_pid and not by_hand.startswith("SITE") and pid_of(NAME) is None
                    and clean(), (by_pid, by_hand, pid_of(NAME), counts())))
    ok, fail = ww.done()
    results.append(("2.3: выключение AmneziaWG клиенты WireGuard не заметили", ok > 0 and fail == 0, (ok, fail)))
    reset_counts()
    wreset()
    sh("systemctl", "restart", "docker")
    time.sleep(5)
    passes(3)
    got = wait_site(60, WCLI_NS)
    results.append(("2.3: перезапуск Docker — выключенный AmneziaWG стоит, WireGuard снова работает, мимо — 0",
                    pid_of(NAME) is None and got.startswith("SITE") and clean() and wleaks() == 0,
                    (pid_of(NAME), got, counts(), wleaks())))
    reset_counts()
    wreset()
    ww = Watch(WCLI_NS)
    res = eng.srv.update_server({"awg_on": True})
    passes()
    ai = system.docker_get(f"/containers/{NAME}/json") or {}
    end = time.time() + 60
    got = ""
    while time.time() < end and not got.startswith("SITE"):
        reconnect(CLI_NS)
        got = wait_site(5)
    passes(1)
    ok, fail = ww.done()
    gtext = open(guard).read() if os.path.exists(guard) else "?"
    results.append(("2.3: включили — тот же вход, автозапуск always, запись убрана, файл стража настоящий, ворота сняты, "
                    "его клиент работает, мимо — 0",
                    res.get("awg_on") is True and (ai.get("State") or {}).get("Running")
                    and (ai.get("HostConfig") or {}).get("RestartPolicy", {}).get("Name") == "always"
                    and system.awg_off_load() == {} and f"input={lay['awg']}" in gtext and not system.gate_has([R_PORT])
                    and got.startswith("SITE") and clean(),
                    (res, ai.get("State"), system.awg_off_load(), gtext[:120], got, counts())))
    results.append(("2.3: включение AmneziaWG клиенты WireGuard не заметили", ok > 0 and fail == 0, (ok, fail)))


def _new_s1(eng) -> str:
    """Другое S1 (маскировка на стороне сервера), которое проверка панели принимает."""
    s1 = int(eng.srv.server_view()["params"].get("S1") or 0)
    for d in (8, 16, 24, 32):
        try:
            awgserver.validate_params({**eng.srv.server_view()["params"], "S1": str(s1 + d)})
            return str(s1 + d)
        except Exception:  # noqa: BLE001
            continue
    return str(s1 + 8)


def _client_back(ns=CLI_NS, secs=60) -> str:
    """Клиент после пересоздания сервера «слеп» до 15 с — переподключать всё окно (урок Ц1-08)."""
    got, end = "", time.time() + secs
    while time.time() < end and not got.startswith("SITE"):
        reconnect(ns)
        got = wait_site(5, ns)
    return got


def awg_off_changes(results, eng, passes, pid_of, wleaks, wreset, cli_reconf) -> None:
    """Этап 2.3, часть 1г («3. дорогой вариант» владельца 2026-12-07 08:38) — на настоящем Docker: выключенному AmneziaWG
    порт и маскировку можно менять — на диск, контейнер стоит, Docker публикует прежний порт; включили — остановленный
    контейнер пересоздан с новым портом (ворота выключенного на прежнем порту сняты), его клиент с новым конфигом работает,
    мимо — 0, клиенты WireGuard не заметили. Включение с новым портом, который к этому времени занят (другой контейнер его
    публикует), — прежний контейнер с прежними настройками обратно, событие, клиент с прежним конфигом работает, мимо — 0."""
    old_port = eng.srv.server_view()["port"]
    newp, busyp = old_port + 11, old_port + 13
    reset_counts()
    wreset()
    ww = Watch(WCLI_NS)
    eng.srv.update_server({"awg_on": False})
    passes(2)
    s1 = _new_s1(eng)
    res = eng.srv.update_server({"port": newp, "params": {"S1": s1}})
    ai = system.docker_get(f"/containers/{NAME}/json") or {}
    results.append(("2.3, 1г: выключенному — новый порт и маскировка на диск, контейнер стоит, в Docker прежний порт, "
                    "в записи — «последний рабочий»",
                    res.get("pending") is True and not (ai.get("State") or {}).get("Running")
                    and system._bound_udp(ai) == [old_port] and (system.awg_off_last() or awgserver.ServerConf()).port
                    == old_port and eng.srv.server_view()["port"] == newp,
                    (res, system._bound_udp(ai), eng.srv.server_view().get("port"))))
    reset_counts()
    res = eng.srv.update_server({"awg_on": True})
    passes()
    ai = system.docker_get(f"/containers/{NAME}/json") or {}
    cli_reconf()
    got = _client_back()
    passes(1)
    keys = [getattr(e["msg"], "key", "") for e in eng.events[-8:]]
    results.append(("2.3, 1г: включили — контейнер пересоздан с новым портом, автозапуск always, запись убрана, ворота "
                    "прежнего порта сняты, клиент с новым конфигом работает, мимо — 0",
                    (ai.get("State") or {}).get("Running") and system._bound_udp(ai) == [newp]
                    and (ai.get("HostConfig") or {}).get("RestartPolicy", {}).get("Name") == "always"
                    and system.awg_off_load() == {} and not system.gate_has([old_port]) and got.startswith("SITE")
                    and clean() and "ev.awg_on" in keys and "ev.awg_on_back" not in keys,
                    (ai.get("State"), system._bound_udp(ai), system.awg_off_load(), got, counts(), keys)))
    ok, fail = ww.done()
    results.append(("2.3, 1г: новый порт выключенному клиенты WireGuard не заметили", ok > 0 and fail == 0, (ok, fail)))
    # новый порт, который ко включению занят: прежнее обратно
    ww = Watch(WCLI_NS)
    eng.srv.update_server({"awg_on": False})
    passes(2)
    res = eng.srv.update_server({"port": busyp, "params": {"S1": _new_s1(eng)}})
    blocker = "awgr-e2e-blocker"
    sh("docker", "rm", "-f", blocker, check=False)
    sh("docker", "run", "-d", "--name", blocker, "-p", f"{busyp}:{busyp}/udp", "--entrypoint", "sleep", IMAGE, "600")
    try:
        reset_counts()
        eng.srv.update_server({"awg_on": True})
        passes()
        ai = system.docker_get(f"/containers/{NAME}/json") or {}
        on_disk = eng.srv.server_view()
        got = _client_back()
        passes(1)
        keys = [getattr(e["msg"], "key", "") for e in eng.events[-8:]]
        results.append(("2.3, 1г: включили с занятым портом — прежний контейнер с прежними портом и маскировкой обратно, "
                        "событие «вернула прежние», запись убрана, клиент с прежним конфигом работает, мимо — 0",
                        res.get("pending") is True and (ai.get("State") or {}).get("Running")
                        and system._bound_udp(ai) == [newp] and on_disk["port"] == newp
                        and on_disk["params"].get("S1") == s1 and system.awg_off_load() == {}
                        and "ev.awg_on_back" in keys and got.startswith("SITE") and clean()
                        and counts()[2] == 0,
                        (ai.get("State"), system._bound_udp(ai), on_disk.get("port"), keys, got, counts())))
        names = [n.lstrip("/") for c in system.docker_get("/containers/json?all=1") or [] for n in c.get("Names", [])]
        results.append(("2.3, 1г: после возврата не осталось ни нового, ни переименованного контейнера",
                        not any(n.startswith(NAME + "-old-") for n in names), names))
    finally:
        sh("docker", "rm", "-f", blocker, check=False)
    ok, fail = ww.done()
    results.append(("2.3, 1г: неудачное включение клиенты WireGuard не заметили", ok > 0 and fail == 0, (ok, fail)))
    # прежний порт стенда — включённому (обычная смена порта): дальше по стенду вход публикует его
    try:
        eng.srv.update_server({"port": old_port})
    except users.UserError as e:
        results.append(("2.3, 1г: прежний порт стенда вернули включённому", False, e.msg))
        return
    passes()
    cli_reconf()
    got = _client_back()
    results.append(("2.3, 1г: прежний порт стенда вернули включённому — клиент работает",
                    got.startswith("SITE") and system._bound_udp(system.docker_get(f"/containers/{NAME}/json") or {})
                    == [old_port], got))


REFUSES = """#!/bin/bash
[ "$1" = up ] && grep -q '^S4 = 1500' "$2" && { echo "Invalid argument"; exit 1; }
exec /usr/bin/awg-quick.e2e "$@"
"""


def awg_refused(results, eng, passes) -> None:
    """Я6а.04 — на настоящем Docker: AmneziaWG не взял новую маскировку (awg-quick в контейнере отказывает S4 = 1500) — «вернула прежние»
    и вправду вернула: перезапущенный контейнер — другой процесс, и по прежнему пути файл не писался. Клиент работает со своим прежним
    конфигом, мимо — 0, клиенты WireGuard не заметили. Потом — клиентское значение у сервера, которого нет: вкладка его поднимает (Я6а.01)."""
    q = "/usr/bin/awg-quick"
    with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as f:
        f.write(REFUSES)
    os.chmod(f.name, 0o755)
    sh("docker", "exec", NAME, "mv", q, q + ".e2e")
    sh("docker", "cp", f.name, f"{NAME}:{q}")
    was = eng.srv.server_view()["params"]
    reset_counts()
    ww = Watch(WCLI_NS)
    said = None
    try:
        eng.srv.update_server({"params": {"S4": "1500"}})
    except users.UserError as e:
        said = e.msg.key
    passes()
    got = _client_back()
    now = eng.srv.server_view()["params"]
    results.append(("Я6а.04: сервер не взял маскировку — прежняя вернулась, клиент с прежним конфигом работает, мимо — 0",
                    said == "srv.restart_failed" and now == was and got.startswith("SITE") and clean(), (said, now.get("S4"), was.get("S4"), got, counts())))
    pid = (system.docker_get(f"/containers/{NAME}/json") or {}).get("State", {}).get("Pid")
    sh("nsenter", "-t", str(pid), "-n", "ip", "link", "del", "awg0")
    try:
        res = eng.srv.update_server({"params": {"Jc": "7"}})
    except Exception as e:  # noqa: BLE001
        res = {"error": str(e)}
    passes()
    got = _client_back()
    results.append(("Я6а.01: сервера нет, на вкладке поменяли клиентское значение — запущен с ним, клиент работает",
                    res.get("restarted") is True and eng.srv.server_view()["params"].get("Jc") == "7" and got.startswith("SITE") and clean(), (res, got, counts())))
    ok, fail = ww.done()
    results.append(("Я6а.04: клиенты WireGuard не заметили", ok > 0 and fail == 0, (ok, fail)))
    sh("docker", "exec", NAME, "mv", q + ".e2e", q)
    os.unlink(f.name)
    eng.srv.update_server({"params": {"Jc": was.get("Jc", "")}})


def awg_hand_stop(results, eng, passes, pid_of, wleaks, wreset) -> None:
    """Этап 2.3, часть 1г («предложение — да» владельца 08:38) — на настоящем Docker: контейнер AmneziaWG остановлен
    командой Docker (`docker stop`) при включённом выключателе — панель не теряет цель (маршрутизатор, сервер WireGuard
    работают дальше, ошибки цели нет), событие один раз, клиента WireGuard можно добавить, клиент WireGuard работает, мимо — 0;
    проход его не запускает; `docker start` — снова обычный вход, его клиент работает."""
    reset_counts()
    wreset()
    ww = Watch(WCLI_NS)
    sh("docker", "stop", "-t", "3", NAME)
    passes(3)
    t = eng.target
    srv = system.server_of(t) if t is not None else None
    keys = [getattr(e["msg"], "key", "") for e in eng.events[-10:]]
    pk = None
    try:
        pk = eng.srv.add_client("wg-e2e-hand", "wg")
    except Exception as e:  # noqa: BLE001
        pk = f"error: {e}"
    results.append(("2.3, 1г: docker stop входа AmneziaWG при включённом — цель на месте (маршрутизатор), ошибки цели нет, "
                    "событие один раз, клиента WireGuard можно добавить, проход вход не запускает",
                    getattr(t, "kind", None) == "router" and isinstance(srv, system.AwgOff) and srv.hand
                    and eng.target_error is None and keys.count("ev.awg_hand_stopped") == 1
                    and "ev.target_lost" not in keys and isinstance(pk, str) and not pk.startswith("error")
                    and pid_of(NAME) is None,
                    (getattr(t, "kind", None), type(srv).__name__, eng.target_error, keys, pk, pid_of(NAME))))
    got = wait_site(30, WCLI_NS)
    got_a = visit()
    results.append(("2.3, 1г: остановлен руками — клиент WireGuard работает, клиенту AmneziaWG никуда, мимо — 0",
                    got.startswith("SITE") and not got_a.startswith("SITE") and wleaks() == 0 and clean(),
                    (got, got_a, wleaks(), counts())))
    if isinstance(pk, str) and not pk.startswith("error"):
        eng.srv.delete_client(pk)
    reset_counts()
    sh("docker", "start", NAME)
    passes()
    got = _client_back()
    passes(1)
    results.append(("2.3, 1г: docker start — снова обычный вход, его клиент работает, мимо — 0",
                    not system.awg_is_off(eng.target) and got.startswith("SITE") and clean()
                    and counts()[2] == 0, (got, counts())))
    ok, fail = ww.done()
    results.append(("2.3, 1г: остановку руками клиенты WireGuard не заметили", ok > 0 and fail == 0, (ok, fail)))


def wg_subnet(results, eng, passes, pid_of, in_ns, wleaks, wreset, wg) -> None:
    """Этап 2.3, часть 1а — на настоящем Docker: подсеть WireGuard из панели (пока у него нет клиентов). Новый вход с новой
    подсетью, страж и файл стража новой подсети, правила маршрутизатора — с ней, клиент WireGuard с новым конфигом работает,
    клиенты AmneziaWG не заметили ничего. Подсеть, занятая AmneziaWG, — ошибка у поля."""
    from app import config, routernet
    old = wg["net"]
    for c in [c for c in eng.srv.list_clients(eng.target) if c["proto"] == "wg"]:
        eng.srv.delete_client(c["public_key"])
    try:
        eng.srv.update_wg({"address": "10.8.2.0/24"})
        busy = None
    except users.UserError as e:
        busy = e.msg.key
    results.append(("2.3, 1а: подсеть WireGuard на подсеть AmneziaWG — ошибка у поля", busy == "srv.subnet_proto", busy))
    wid = (system.docker_get(f"/containers/{config.WG_NAME}/json") or {}).get("Id")
    aw = Watch()
    new = "10.8.7.0/24"
    res = eng.srv.update_wg({"address": new})
    passes()
    wi = system.docker_get(f"/containers/{config.WG_NAME}/json") or {}
    g = sh("docker", "exec", config.WG_NAME, "nft", "list", "table", "ip", routernet.GUARD_TABLE, check=False)
    gfile = os.path.join(config.WG_HOST_DIR, routernet.GUARD_NAME.format(iface="awgw0"))
    gtext = open(gfile).read() if os.path.exists(gfile) else ""
    tab = in_ns(config.ROUTER_NAME, "nft", "list", "chain", "ip", "awgr", "c_link")
    tab = tab.stdout if tab else ""
    results.append(("2.3, 1а: новая подсеть WireGuard из панели — новый вход, страж и файл стража новой подсети, "
                    "правила маршрутизатора — с ней, без прежней",
                    wi.get("Id") != wid and (wi.get("State") or {}).get("Running") and res.get("configs") is True
                    and new in g.stdout and f"subnet={new}" in gtext and new in tab and str(old) not in tab,
                    (wid, wi.get("Id"), res, g.stdout[-200:], gtext[:120], tab[-300:])))
    wg["net"] = new
    sh("nft", "delete", "table", "inet", "awgr_e2e_wg", check=False)
    sh("nft", "-f", "-", input=(f"table inet awgr_e2e_wg {{\n chain f {{\n  type filter hook forward priority -10;"
                                f" policy accept;\n  ip saddr {new} ip daddr {SITE_IP} counter\n }}\n}}\n"))
    wg["base"] = 0
    pk = eng.srv.add_client("wg-e2e-new", "wg")
    conf = eng.srv.client_config(pk)["conf"]
    ip = re.search(r"^Address\s*=\s*([^/\s]+)", conf, re.M).group(1)
    wg_client_reconf(conf)
    reset_counts()
    got = wait_site(60, WCLI_NS)
    ok, fail = aw.done()
    results.append(("2.3, 1а: клиент WireGuard с новым конфигом (новая подсеть) работает, мимо — 0",
                    ip.startswith("10.8.7.") and got.startswith("SITE") and clean() and wleaks() == 0,
                    (ip, got, counts(), wleaks())))
    results.append(("2.3, 1а: смену подсети WireGuard клиенты AmneziaWG не заметили", ok > 0 and fail == 0, (ok, fail)))


def wg_backup(results, eng, passes, in_ns, wleaks, wreset, wg) -> None:
    """Этап 2.3, часть 1д (С16) — на настоящем Docker: копия с сервером WireGuard. После копии у сервера WireGuard другие
    подсеть, порт и клиенты; восстановление с галочкой WireGuard (настоящий restore_backup) — вход пересоздан на порту из
    копии, страж и файл стража — подсети из копии, правила маршрутизатора — с ней; клиент из копии со своим прежним конфигом
    ходит, мимо — 0; клиент, добавленный после копии, — нет; клиенты AmneziaWG не заметили ничего."""
    from unittest import mock
    from app import config, routernet
    from app.api import backup
    R = lambda body: type("R", (), {"json": lambda self, *a: body})()
    net0 = wg["net"]
    pk = next(c["public_key"] for c in eng.srv.list_clients(eng.target) if c["proto"] == "wg")
    conf = eng.srv.client_config(pk)["conf"]
    port0 = wginput.read_conf().port
    with mock.patch.multiple(backup, engine=eng, store=eng.store), mock.patch.multiple(backup.routing, engine=eng, store=eng.store), \
            mock.patch.object(eng, "refresh_lists"):
        b = backup.make_backup()
        sw = b.get("server_wg") or {}
        results.append(("2.3, 1д: копия несёт сервер WireGuard (раздел server_wg: конфиг с ключом и клиентами, имена)",
                        pk in (sw.get("files") or {}).get("awgw0.conf", "") and "clientsTable" in (sw.get("files") or {}),
                        sorted(sw)))
        # после копии: другие клиенты, подсеть и порт
        for c in [c for c in eng.srv.list_clients(eng.target) if c["proto"] == "wg"]:
            eng.srv.delete_client(c["public_key"])
        port1 = wginput.pick_port(avoid=[R_PORT, port0])
        eng.srv.update_wg({"address": "10.8.9.0/24", "port": port1})
        passes()
        pk2 = eng.srv.add_client("wg-e2e-after", "wg")
        conf2 = eng.srv.client_config(pk2)["conf"]
        wg_client_reconf(conf)
        got = visit(WCLI_NS)
        results.append(("2.3, 1д: после копии клиента из копии на сервере нет — не ходит (тест видит дорогу)",
                        not got.startswith("SITE"), got))
        wid = (system.docker_get(f"/containers/{config.WG_NAME}/json") or {}).get("Id")
        aw = Watch()
        res = backup.restore_backup(R({"backup": b, "server": False, "server_wg": True}))
        passes()
    wi = system.docker_get(f"/containers/{config.WG_NAME}/json") or {}
    sc = wginput.read_conf()
    g = sh("docker", "exec", config.WG_NAME, "nft", "list", "table", "ip", routernet.GUARD_TABLE, check=False)
    gfile = os.path.join(config.WG_HOST_DIR, routernet.GUARD_NAME.format(iface="awgw0"))
    gtext = open(gfile).read() if os.path.exists(gfile) else ""
    tab = in_ns(config.ROUTER_NAME, "nft", "list", "chain", "ip", "awgr", "c_link")
    tab = tab.stdout if tab else ""
    results.append(("2.3, 1д: восстановление — вход пересоздан на порту из копии, клиенты из копии, страж и файл стража "
                    "подсети из копии, правила маршрутизатора — с ней, без подсети, что была после копии",
                    res.get("restarted") is True and wi.get("Id") != wid and (wi.get("State") or {}).get("Running")
                    and port0 in wginput._published(wi) and sc.port == port0 and str(sc.network.network) == net0
                    and [p.public_key for p in sc.peers] == [pk] and net0 in g.stdout and f"subnet={net0}" in gtext
                    and net0 in tab and "10.8.9." not in tab,
                    (res, wid, wi.get("Id"), sc.port, [p.public_key[:8] for p in sc.peers], gtext[:100], tab[-300:])))
    wreset()
    reset_counts()
    wg_client_reconf(conf)
    got = wait_site(60, WCLI_NS)
    results.append(("2.3, 1д: клиент из копии со своим прежним конфигом ходит, мимо — 0",
                    got.startswith("SITE") and clean() and wleaks() == 0, (got, counts(), wleaks())))
    wg_client_reconf(conf2)
    got = wait_site(8, WCLI_NS)
    results.append(("2.3, 1д: клиент, добавленный после копии, после восстановления не ходит", not got.startswith("SITE"),
                    got))
    wg_client_reconf(conf)
    # обычный случай — своя копия на этом же сервере: порт и подсеть те же, другие клиенты. Пересоздание входа нужно и тут —
    # проход сам его не пересоздал бы (порт тот же), а работающий сервер держит в памяти прежних клиентов
    for c in [c for c in eng.srv.list_clients(eng.target) if c["proto"] == "wg"]:
        eng.srv.delete_client(c["public_key"])
    pk3 = eng.srv.add_client("wg-e2e-same", "wg")
    conf3 = eng.srv.client_config(pk3)["conf"]
    passes()
    got = visit(WCLI_NS)
    results.append(("2.3, 1д: тот же порт, другие клиенты — клиента из копии нет, не ходит (тест видит дорогу)",
                    not got.startswith("SITE") and wginput.read_conf().port == port0, got))
    with mock.patch.multiple(backup, engine=eng, store=eng.store), mock.patch.multiple(backup.routing, engine=eng, store=eng.store), \
            mock.patch.object(eng, "refresh_lists"):
        res = backup.restore_backup(R({"backup": b, "server": False, "server_wg": True}))
        passes()
    wreset()
    reset_counts()
    wg_client_reconf(conf)
    got = wait_site(60, WCLI_NS)
    results.append(("2.3, 1д: тот же порт — после восстановления клиент из копии ходит (вход пересоздан), мимо — 0",
                    res.get("restarted") is True and got.startswith("SITE") and clean() and wleaks() == 0,
                    (res, got, counts(), wleaks())))
    wg_client_reconf(conf3)
    got = wait_site(8, WCLI_NS)
    results.append(("2.3, 1д: тот же порт — клиент, добавленный после копии, не ходит", not got.startswith("SITE"), got))
    wg_client_reconf(conf)                  # дальше стенд ходит клиентом из копии
    ok, fail = aw.done()
    results.append(("2.3, 1д: восстановление сервера WireGuard клиенты AmneziaWG не заметили", ok > 0 and fail == 0,
                    (ok, fail)))


# ------------------------------------------------------------------- этап 2.3, часть 5б: DNS приложения перенесённым клиентам
APPDNS_NAME, APPDNS_IP, A_APP = "amnezia-dns-e2e", "172.29.98.254", "203.0.113.21"
OTHER_NAME, OTHER_IP, A_OTHER = "awgr-e2e-other", "172.29.98.253", "203.0.113.22"
OVER_NET, OVER_NAME, OVER_IP = "awgr-e2e-over", "amnezia-dns-e2e2", "10.8.2.250"
# счётчики в сети AmneziaDNS: запросы DNS с адреса входа в её сети (прямо из входа, своя подмена), с любого другого и пакеты
# на её порт 80 (защита в два слоя: исключение стража только для порта 53 — и подмена только для него; без счётчика пакет к
# порту 80 с адресом клиента терял бы ответ, и «закрыт» сеть видела бы и при сломанном исключении)
APPDNS_CNT = (f"table inet awgr_e2e_dns {{\n chain i {{\n  type filter hook input priority -10; policy accept;\n"
              f"  ip saddr {IN_IP} meta l4proto {{ tcp, udp }} th dport 53 counter\n"
              f"  ip saddr != {IN_IP} meta l4proto {{ tcp, udp }} th dport 53 counter\n"
              f"  tcp dport 80 counter\n }}\n}}\n")


def amnezia_dns(results, eng, passes, pid_of, data, kind) -> None:
    """Этап 2.3, часть 5б (установщик части 5а, move_app): свой вход, в который установщик перенёс сервер контейнера
    приложения, — в сети его AmneziaDNS (контейнер «amnezia-dns…»: её адрес — DNS в конфигах клиентов приложения, а
    маршрутизатор не в этой сети). Страж своего входа выпускает клиентов к её адресу на порт 53 прямо из входа, со своей
    подменой адреса (nat_direct: start.sh своего NAT не ставит), правилом ip rule к её адресу — по основной таблице входа.
    Проверка: ответ приходит, запрос — с адреса входа в её сети; другой порт того же адреса и DNS к другому адресу той сети
    клиенту закрыты (из самого входа порт открыт — тест видит дорогу); адрес AmneziaDNS, до которого вход своими сетями не
    достаёт (в сети с подсетью клиентов — за awg0), в страж не попадает; перезапуск входа без панели (macvlan) — DNS
    отвечает: страж и правило к её адресу кладёт start.sh."""
    from app import routernet
    procs, made = [], []
    gpath = os.path.join(data, routernet.GUARD_NAME.format(iface="awg0"))

    def gtext():
        try:
            with open(gpath) as f:
                return f.read()
        except OSError:
            return ""

    def dns_counts():
        p = sh("nsenter", "-t", str(pid_of(APPDNS_NAME)), "-n", "--", "nft", "-j", "list", "table", "inet",
               "awgr_e2e_dns", check=False)
        got = [e["counter"]["packets"] for x in json.loads(p.stdout or "{}").get("nftables", [])
               for e in (x.get("rule", {}).get("expr") or []) if "counter" in e]
        return (got + [0, 0, 0])[:3]

    try:
        eng.srv.update_server({"panel_dns": False})      # с «DNS на сервере» страж ведёт 53 в маршрутизатор — исключения нет
        for name, ip, ans in ((APPDNS_NAME, APPDNS_IP, A_APP), (OTHER_NAME, OTHER_IP, A_OTHER)):
            sh("docker", "rm", "-f", name, check=False)
            sh("docker", "run", "-d", "--name", name, "--network", IN_NET, "--ip", ip, "--entrypoint", "sleep",
               IMAGE, "infinity")
            made.append(name)
            pid = str(pid_of(name))
            for args in (["dns", ip, f"app.test={ans}"], ["http", "APPWEB", ip]):
                procs.append(subprocess.Popen(["nsenter", "-t", pid, "-n", "--", sys.executable,
                                               os.path.join(ROOT, "tests", "e2e_servers.py"), *args]))
        sh("nsenter", "-t", str(pid_of(APPDNS_NAME)), "-n", "--", "nft", "-f", "-", input=APPDNS_CNT)
        sh("docker", "network", "rm", OVER_NET, check=False)
        sh("docker", "network", "create", "--internal", "--subnet", "10.8.2.0/24", OVER_NET)
        sh("docker", "create", "--name", OVER_NAME, "--network", OVER_NET, "--ip", OVER_IP, "--entrypoint", "sleep",
           IMAGE, "infinity")
        made.append(OVER_NAME)
        eng._dock = None                                  # список сетей и AmneziaDNS — сейчас, не через минуту
        passes(3)
        g = gtext()
        hdr = g.splitlines()[0].split() if g else []
        results.append(("2.3, 5б: свой вход в сети AmneziaDNS — страж выпускает DNS только к её адресу в сетях входа "
                        "(не к адресу за awg0), со своей подменой адреса",
                        f"direct={APPDNS_IP}" in hdr and f"ip daddr {{ {APPDNS_IP} }}" in g and "masquerade" in g
                        and OVER_IP not in g, g[:700]))
        # сеть с подсетью клиентов — только для заголовка стража: её MASQUERADE Docker (не --internal) спрятал бы пакеты
        # с адресом клиента от счётчиков ниже
        sh("docker", "rm", "-f", OVER_NAME, check=False)
        sh("docker", "network", "rm", OVER_NET, check=False)
        made.remove(OVER_NAME)
        eng._dock = None
        passes(2)
        for ip in (APPDNS_IP, OTHER_IP):
            cli_sh("ip", "route", "replace", f"{ip}/32", "dev", "awgc")
        reset_counts()
        c0 = dns_counts()
        got = wait_ask(CLI_NS, f"DNS 0 {A_APP}", server=APPDNS_IP, name="app.test")
        c1 = dns_counts()
        results.append(("2.3, 5б: клиент спрашивает AmneziaDNS — ответ; запрос пришёл с адреса входа в её сети (прямо из "
                        "входа, своя подмена), ни с какого другого",
                        got == f"DNS 0 {A_APP}" and c1[0] > c0[0] and c1[1] == c0[1], (got, c0, c1)))
        web = visit(CLI_NS, APPDNS_IP)
        other = ask(CLI_NS, OTHER_IP, "app.test")
        c2 = dns_counts()
        ctl = sh("nsenter", "-t", str(pid_of(NAME)), "-n", "--", sys.executable, "-c", PROBE, APPDNS_IP,
                 check=False, timeout=20).stdout.strip()
        c3 = dns_counts()
        results.append(("2.3, 5б: другой порт адреса AmneziaDNS и DNS к другому адресу её сети клиенту закрыты — ни пакета к её "
                        "порту 80 (из самого входа порт открыт — тест видит дорогу)",
                        not web.startswith("APPWEB") and ctl.startswith("APPWEB") and not other.startswith("DNS")
                        and c2[1] == c1[1] and c2[2] == c1[2] and c3[2] > c2[2], (web, ctl, other, c1, c2, c3)))
        n = counts()
        results.append(("2.3, 5б: DNS приложения — мимо маршрутизатора к сайту 0", clean(n), n))
        if kind == "macvlan":
            # перезапуск входа без панели: страж и правило к адресу AmneziaDNS кладёт сам start.sh (заголовок файла стража,
            # direct=) — до первого прохода панели
            sh("docker", "restart", NAME)
            wait_awg0()
            c0 = dns_counts()
            end, got = time.time() + 45, ""
            while time.time() < end:
                reconnect(CLI_NS)
                got = ask(CLI_NS, APPDNS_IP, "app.test")
                if got == f"DNS 0 {A_APP}":
                    break
                time.sleep(2)
            c1 = dns_counts()
            rules = sh("nsenter", "-t", str(pid_of(NAME)), "-n", "--", "ip", "rule", check=False).stdout
            results.append(("2.3, 5б: перезапуск входа без панели — DNS приложения отвечает (start.sh: страж и ip rule к её "
                            "адресу), запрос — с адреса входа",
                            got == f"DNS 0 {A_APP}" and c1[0] > c0[0] and c1[1] == c0[1]
                            and f"to {APPDNS_IP} iif awg0 lookup main" in rules, (got, c0, c1, rules[-400:])))
            n = counts()
            results.append(("2.3, 5б: перезапуск без панели — мимо маршрутизатора к сайту 0", clean(n), n))
            passes()
    finally:
        for p in procs:
            p.kill()
        for name in made:
            sh("docker", "rm", "-f", name, check=False)
        sh("docker", "network", "rm", OVER_NET, check=False)
        for ip in (APPDNS_IP, OTHER_IP):
            cli_sh("ip", "route", "del", f"{ip}/32")
        eng._dock = None
        passes(2)


def wg_client_reconf(conf: str) -> None:
    """Тот же клиент WireGuard в своей сети — с новым конфигом (новые ключ, адрес, подсеть)."""
    d = tempfile.mkdtemp()
    path = os.path.join(d, "wgc.conf")
    with open(path, "w") as f:
        f.write(conf)
    os.chmod(path, 0o600)
    stripped = os.path.join(d, "wgc.strip")
    with open(stripped, "w") as f:
        f.write(sh("wg-quick", "strip", path).stdout)
    addr = re.search(r"^Address\s*=\s*([^,\s]+)", conf, re.M).group(1)
    for c in (["ip", "link", "del", "wgc"], ["ip", "link", "add", "wgc", "type", "wireguard"], ["wg", "setconf", "wgc", stripped],
              ["ip", "addr", "add", addr, "dev", "wgc"], ["ip", "link", "set", "wgc", "mtu", "1420", "up"],
              ["ip", "route", "add", f"{SITE_IP}/32", "dev", "wgc"]):
        sh("nsenter", f"--net=/var/run/netns/{WCLI_NS}", "--", *c, check=c[:3] != ["ip", "link", "del"])
    os.unlink(path)
    RECONNECT[WCLI_NS] = ["wg", "setconf", "wgc", stripped]


def main():
    results = []
    if sys.argv[1:] == ["router"]:                     # только новое устройство (1.27.0): стенд без macvlan
        print(sh("docker", "build", "-q", "-t", IMAGE, ROOT).stdout.strip())
        router_mode(results, sh("awg", "genkey").stdout.strip())
        return report(results)
    data = tempfile.mkdtemp()
    os.chmod(data, 0o700)
    priv = sh("awg", "genkey").stdout.strip()
    sc = awgserver.new_server(priv, 47321, "10.8.1.0/24", awgserver.generate_params(True), amnezia_style=True)
    with open(os.path.join(data, "awg0.conf"), "w") as f:
        f.write(sc.render())
    hold = os.path.join(data, system.HOLD_NAME.format(iface="awg0"))
    with open(hold, "w") as f:
        f.write(hold_rules())
    try:
        print(sh("docker", "build", "-q", "-t", IMAGE, ROOT).stdout.strip())

        seen = []
        threading.Thread(target=lambda: system.docker_events(seen.append), daemon=True).start()
        time.sleep(1)                                   # поток событий открыт до запуска

        run_container(data)
        up = wait_awg0()
        results.append(("сервер AWG в контейнере поднялся (awg0)", up, sh("docker", "logs", NAME, check=False).stdout[-300:]))
        table = sh("docker", "exec", NAME, "nft", "list", "table", "ip", "awgr", check=False)
        results.append(("правила панели есть без панели (start.sh поставил их до awg-quick up)",
                        table.returncode == 0 and "chain c_prerouting" in table.stdout and "o_block" in table.stdout,
                        (table.stderr or table.stdout)[-300:]))
        results.append(("в правилах выход без туннеля — блок", "meta mark set" in table.stdout and "reject" in table.stdout,
                        table.stdout[-300:]))
        results.append(("в правилах «до панели» 80/443 клиентов с правилами по доменам — блок (З2)",
                        "tcp dport { 80, 443 } goto o_block" in table.stdout, table.stdout[-300:]))
        t0 = time.time()
        while NAME not in seen and time.time() - t0 < 10:
            time.sleep(0.2)
        results.append(("панель узнала о запуске из событий Docker", NAME in seen, seen))
        script = sh("docker", "exec", NAME, "cat", "/opt/amnezia/start.sh").stdout
        results.append(("контейнер сам ставит правила (метка для Engine._hold_path)", "awgr-hold" in script, ""))

        os.unlink(hold)
        run_container(data)
        up = wait_awg0()
        table = sh("docker", "exec", NAME, "nft", "list", "table", "ip", "awgr", check=False)
        results.append(("без файла правил таблицы нет (она именно из файла), сервер работает",
                        up and table.returncode != 0, table.stdout[-200:]))

        port_change(results, data, sc)
        run_container(data)
        wait_awg0()
        addr_net(results)
        router_mode(results, priv)
    finally:
        sh("docker", "rm", "-f", NAME, check=False)
        for n in sh("docker", "ps", "-aq", "--filter", f"name={NAME}-old-", check=False).stdout.split():
            sh("docker", "rm", "-f", n, check=False)
        sh("docker", "network", "rm", NET, check=False)
        shutil.rmtree(data, ignore_errors=True)

    return report(results)


def report(results) -> int:
    bad = 0
    for name, good, detail in results:
        print(("OK   " if good else "FAIL ") + name + ("" if good else f"  {detail}"))
        bad += not good
    print(f"{len(results) - bad}/{len(results)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
