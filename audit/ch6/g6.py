#!/usr/bin/env python3
"""ВРЕМЕННЫЙ стенд проверки Ч, часть 6 (1.27.0): новые находки итоговой части — на настоящей новой установке кода dec0615 (основа — стенд
части 3б, audit/ch3b/g3b.py). Группы (шаг c5.sh ch6, G6=<группа>):
  quiet  Docker не отвечает (завис; остановлен с live-restore; испорченный socks.conf): пользователь с «Блокировать», пользователь и клиент
         WireGuard со своим выходом — куда приходят у сайта; какие интерфейсы клиентов в правилах панели;
  uncut  удаление «оставить сервер» оборвано после снятия маршрутизатора, потом та же команда: клиент AmneziaWG;
  unmoved  перенос «контейнер → хост» оборван после переименования контейнера, потом удаление с «убрать настройки»: ключи.
Итог — строки RESULT. Удалить с веткой audit-tmp-ch6-net."""
import json, os, re, subprocess, sys, time
H = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(H, "..", "ch3b"))
import g3b  # noqa: E402
from g3b import LOGS, MODE, S1, S2, SDIR, add, check, cl, events, now, q, res, run, tally  # noqa: E402
DIR = "/opt/awg-router"


def ifs():
    """Интерфейсы клиентов и закрытые — по набору правил панели на хосте (режим хоста)."""
    t = run("nft list table ip awgr 2>/dev/null").stdout
    first = next((x.strip() for x in t.splitlines() if "iifname !=" in x), "-")
    closed = [x.strip()[:90] for x in t.splitlines() if re.search(r'iifname (\{ )?"awgw0"( \})? (drop|reject|counter drop)', x)]
    return f"awgs0 in the rules: {t.count('awgs0')}, awgw0: {t.count('awgw0')}; first line: {first[:110]!r}; closed: {closed[:2]}"


def client(proto, ns_ready=False):
    """Клиент AmneziaWG или WireGuard панели в сети uapp (amneziawg-go из образа панели). → ключ"""
    r = g3b.A.call("PUT", "server", {"awg_on": True, "confirm": True} if proto == "awg" else {"wg": {"on": True}, "confirm": True})
    res(f"{proto} on: {str(r)[:120]}")
    time.sleep(25)
    u = g3b.A.call("POST", "users", {"name": "cli-" + proto, "proto": proto})
    pk = u.get("public_key")
    conf = str(g3b.A.call("GET", "users/" + q(pk) + "/config").get("conf") or "")
    addr = re.search(r"^Address *= *([0-9.]+)", conf, re.M)[1]
    prt = re.search(r"^Endpoint *= *.*:([0-9]+) *$", conf, re.M)[1]
    keep = [x for x in conf.splitlines() if not re.match(r"(Address|DNS|MTU|AllowedIPs|Endpoint|PersistentKeepalive)", x)]
    open(LOGS + "/cli.conf", "w").write("\n".join(keep) + f"\nAllowedIPs = 0.0.0.0/0\nEndpoint = 10.252.0.1:{prt}\nPersistentKeepalive = 5\n")
    run(f"""docker cp awg-router:/usr/bin/awg /usr/local/bin/f-awg; docker cp awg-router:/usr/bin/amneziawg-go /usr/local/bin/f-awg-go
ip netns add uapp; ip link add ua0 type veth peer name ua1; ip link set ua1 netns uapp; ip addr add 10.252.0.1/30 dev ua0; ip link set ua0 up
ip netns exec uapp sh -c 'ip addr add 10.252.0.2/30 dev ua1; ip link set ua1 up; ip link set lo up'
iptables -t nat -A POSTROUTING -s 10.252.0.0/30 -j MASQUERADE
for c in DOCKER-USER FORWARD; do iptables -I $c -i ua0 -j ACCEPT; iptables -I $c -o ua0 -j ACCEPT; done 2>/dev/null
ip netns exec uapp /usr/local/bin/f-awg-go uapp0 >/dev/null 2>&1; sleep 1; ip netns exec uapp /usr/local/bin/f-awg setconf uapp0 {LOGS}/cli.conf
ip netns exec uapp sh -c 'ip addr add {addr}/32 dev uapp0; ip link set uapp0 up; ip route add {S1}/32 dev uapp0; ip route add {S2}/32 dev uapp0'
sleep 5""")
    return pk


def curl(n=3):
    ok = 0
    for _ in range(n):
        ok += "SITE-ANSWER" in run(f"ip netns exec uapp curl -s -m 5 http://{S2}:8090/x").stdout
        time.sleep(1)
    return f"{ok} of {n}"


def quiet():
    up, dead = g3b.setup()
    add("b", "b-block", "block")
    add("x", "x-exit", f"up:{up}")
    add("d", "d-direct", "direct")
    w = client("wg")
    g3b.A.call("PUT", "clients/" + q(w), {"outbound": f"up:{up}", "rules_mode": "custom", "rules": []})
    time.sleep(25)
    logs = {k: cl("tries", lg, f"{S2}:8095", 1500, 0.1, k, bind="192.0.2.4%d" % (4 + i))[1]
            for i, (k, lg) in enumerate((("block", "b-block"), ("exit", "x-exit"), ("direct", "d-direct")))}
    logs["wg-exit"] = cl("tries", "-", f"{S2}:8095", 1500, 0.2, "wgx", ns="uapp", bind="-", proxy="-")[1]
    time.sleep(12)

    def show(name, t, t1):
        for k, f in logs.items():
            res(f"quiet {name} [{k}]: {tally(f, t, t1)}")
        res(f"quiet {name}: {ifs() if MODE == 'host' else ''} events {events(t)}")
        bad = [x for x in tally(logs["block"], t, t1) if x.startswith("SITE ")]
        check(f"quiet {name}: the blocked user never reached the site", not bad, str(bad))
        way = [x for x in tally(logs["exit"], t, t1) if x.startswith("SITE ") and not x.endswith(" 198.51.100.2")]
        check(f"quiet {name}: the user with an exit never went past it", not way, str(way))
    res(f"quiet addresses: the exit is seen as 198.51.100.2; peers {list(g3b.peers())}")
    t = now()
    time.sleep(10)
    show("before", t, now())
    # 1. Docker завис
    t = now()
    run("kill -STOP $(pidof dockerd)")
    for i in range(5):
        time.sleep(15)
        if MODE == "host":
            res(f"quiet Docker hangs +{round(now() - t)}s: {ifs()}")
    t1 = now()
    run("kill -CONT $(pidof dockerd)")
    show("Docker hangs 75 s", t, t1)
    time.sleep(45)
    t = now()
    time.sleep(10)
    show("Docker answers again", t, now())
    # 2. Docker остановлен, контейнеры живут (live-restore)
    run("""python3 - <<'P'
import json, os
p = "/etc/docker/daemon.json"
d = json.load(open(p)) if os.path.exists(p) else {}
d["live-restore"] = True
json.dump(d, open(p, "w"))
P
systemctl reload docker; sleep 5""")
    res(f"quiet live-restore: {run('docker info -f {{.LiveRestoreEnabled}}').stdout.strip()}")
    t = now()
    run("systemctl stop docker.socket docker.service")
    for i in range(4):
        time.sleep(10)
        if MODE == "host":
            res(f"quiet Docker stopped +{round(now() - t)}s: {ifs()}")
    t1 = now()
    show("Docker stopped 40 s (live-restore)", t, t1)
    run("systemctl start docker.service docker.socket")
    time.sleep(45)
    t = now()
    time.sleep(10)
    show("Docker started again", t, now())
    # 3. socks.conf испорчен правкой руками
    f = SDIR + "/socks.conf"
    was = open(f).read()
    open(LOGS + "/socks.was", "w").write(was)
    t = now()
    txt = re.sub(r"^Address *=.*$", "Address = 10.8.300.1/24", was, count=1, flags=re.M)
    res(f"quiet socks.conf: the Address line is broken: {txt != was}")
    with open(f, "w") as h:
        h.write(txt)
    time.sleep(40)
    t1 = now()
    show("a broken Address line in socks.conf, 40 s", t, t1)
    with open(f, "w") as h:
        h.write(was)
    time.sleep(30)
    t = now()
    time.sleep(10)
    show("socks.conf as it was", t, now())


def quiet2():
    """То же по одному случаю (круг 2): испорченный socks.conf; Docker висит 240 с; перезапуск службы Docker при live-restore; пересозданный сокет."""
    up, dead = g3b.setup()
    add("b", "b-block", "block")
    add("x", "x-exit", f"up:{up}")
    w = client("wg")
    g3b.A.call("PUT", "clients/" + q(w), {"outbound": f"up:{up}", "rules_mode": "custom", "rules": []})
    time.sleep(25)
    logs = {"block": cl("tries", "b-block", f"{S2}:8095", 1700, 0.1, "b2", bind="192.0.2.44")[1],
            "exit": cl("tries", "x-exit", f"{S2}:8095", 1700, 0.1, "x2", bind="192.0.2.45")[1],
            "wg-exit": cl("tries", "-", f"{S2}:8095", 1700, 0.2, "w2", ns="uapp", bind="-", proxy="-")[1]}
    time.sleep(12)

    def show(name, t, t1):
        bad = [x for x, s_ in g3b.rows(logs["block"], t, t1) if s_.startswith("SITE ")]
        past = [x for x, s_ in g3b.rows(logs["exit"], t, t1) if s_.startswith("SITE ") and " 198.51.100.2 " not in s_ + " "]
        res(f"quiet2 {name}: {({k: tally(f, t, t1) for k, f in logs.items()})}; {ifs() if MODE == 'host' else ''}; events {events(t)}")
        check(f"quiet2 {name}: nothing went past the exit and Block", not bad and not past,
              f"blocked user {len(bad)} answers, first +{bad[0] - t:.1f}s last +{bad[-1] - t:.1f}s; user with an exit {len(past)} past it" if bad or past else "")
    t = now()
    time.sleep(10)
    show("before", t, now())
    f = SDIR + "/socks.conf"
    was = open(f).read()
    t = now()
    with open(f, "w") as h:
        h.write(re.sub(r"^Address *=.*$", "Address = 10.8.300.1/24", was, count=1, flags=re.M))
    time.sleep(45)
    show("a broken Address line in socks.conf 45 s", t, now())
    with open(f, "w") as h:
        h.write(was)
    time.sleep(30)
    t = now()
    time.sleep(10)
    show("socks.conf as it was", t, now())
    t = now()
    run("kill -STOP $(pidof dockerd)")
    time.sleep(240)
    run("kill -CONT $(pidof dockerd)")
    show("Docker hangs 240 s", t, now())
    time.sleep(45)
    t = now()
    time.sleep(10)
    show("Docker answers again", t, now())
    run("""python3 - <<'P'
import json, os
p = "/etc/docker/daemon.json"
d = json.load(open(p)) if os.path.exists(p) else {}
d["live-restore"] = True
json.dump(d, open(p, "w"))
P
systemctl reload docker; sleep 8""")
    t = now()
    r = run("systemctl restart docker.service; docker info -f '{{.LiveRestoreEnabled}}'")
    time.sleep(60)
    show(f"systemctl restart docker, live-restore {r.stdout.strip()}", t, now())
    t = now()
    time.sleep(10)
    show("a minute after the restart", t, now())
    t = now()
    run("systemctl stop docker.socket docker.service; sleep 5; systemctl start docker.socket docker.service")
    time.sleep(90)
    show("Docker and its socket restarted, live-restore (90 s)", t, now())
    res(f"quiet2 the panel's Docker socket: {run('docker exec awg-router python3 -c ' + chr(34) + 'import socket; s=socket.socket(socket.AF_UNIX); print(s.connect_ex(' + chr(39) + '/var/run/docker.sock' + chr(39) + '))' + chr(34)).stdout.strip()} (0 — answers); state {str(g3b.A.call('GET', 'state').get('target_error'))[:200]}")
    t = now()
    run("docker restart awg-router")
    time.sleep(75)
    t = now()
    time.sleep(10)
    show("after docker restart awg-router", t, now())


WRAP = """#!/bin/bash
if [ -e /run/cut6 ] && [ "$1 $2 $3" = "image rm awg-router:latest" ]; then echo "$*" >>/run/cut6.hit; sleep 40; fi
exec /usr/bin/docker "$@"
"""


def state6(name):
    res(f"{name}: containers {run('docker ps -a --format {{.Names}}={{.State}}').stdout.split()}; panel image {run('docker images -q awg-router').stdout.split()[:1]}; "
        f"the guard in the input {run('docker exec amnezia-awg2 nft list tables 2>&1').stdout.split()[:12]}")


def says(name, r):
    t = re.sub(r"\x1b\[[0-9;]*m", "", r.stdout + r.stderr)
    for ln in t.splitlines():
        if re.search(r"Done|clean|gone|clients|AmneziaWG|refus|Panel settings|\?", ln) and len(ln.strip()) > 3:
            res(f"{name} says: {ln.strip()[:220]}")


def uncut():
    g3b.setup()
    k = client("awg")
    g3b.A.call("PUT", "clients/" + q(k), {"outbound": "direct", "rules_mode": "custom", "rules": []})
    time.sleep(15)
    res(f"uncut before: the AmneziaWG client reaches the site {curl()}")
    _, T = cl("tries", "-", f"{S2}:8095", 900, 0.5, "un", ns="uapp", bind="-", proxy="-")
    run("command -v conntrack || apt-get install -y -qq conntrack")

    def ok(t0, t1=9e18):
        r = [(x, s_.startswith("SITE ")) for x, s_ in g3b.rows(T, t0, t1)]
        good = [x - t0 for x, g in r if g]
        return f"{len(good)} of {len(r)} tries, first ok +{good[0]:.1f}s" if good else f"0 of {len(r)} tries"
    ct = lambda: run("conntrack -L -p udp 2>/dev/null | grep 'src=10.252.0' | tr -s ' ' | cut -c1-200").stdout.strip()  # noqa: E731
    state6("uncut before")
    open("/usr/local/sbin/docker", "w").write(WRAP)
    run("chmod 755 /usr/local/sbin/docker; touch /run/cut6; rm -f /run/cut6.hit")
    p = subprocess.Popen(["bash", "-c", "printf 'yes\\n1\\n1\\n' | script -qec 'bash /opt/awg-router/install.sh --uninstall' /dev/null >/root/c5/logs/un1.log 2>&1"])
    for _ in range(1200):
        if os.path.exists("/run/cut6.hit"):
            break
        time.sleep(0.1)
    res(f"uncut the cut: at {run('cat /run/cut6.hit').stdout.strip()!r}")
    run("pkill -9 -f 'install.sh --uninstall'; sleep 1; rm -f /run/cut6 /usr/local/sbin/docker; pkill -9 -f 'sleep 40'")
    run("pkill -9 -f 'docker image rm'")
    p.wait(20)
    t = now()
    time.sleep(60)
    state6("uncut after the cut")
    res(f"uncut after the cut: {ok(t)}; images {run('docker images --format {{.Repository}}').stdout.split()}; conntrack {ct()!r}")
    t = now()
    r = run("printf 'yes\\n1\\n1\\n' | script -qec 'bash /opt/awg-router/install.sh --uninstall' /dev/null", 600)
    says("uncut the same command again", r)
    time.sleep(90)
    state6("uncut after the same command")
    c = ok(now() - 60)
    res(f"uncut from the same command on: {ok(t)}; conntrack {ct()!r}; output {re.sub(chr(27) + '[^a-zA-Z]*[a-zA-Z]', '', r.stdout)[-900:]!r}")
    check("uncut after the same command: the AmneziaWG client reaches the site (the last minute)", not c.startswith("0 of"), c)
    res(f"uncut the guard: {run('docker exec amnezia-awg2 nft list table inet awgr_guard 2>&1 | tr -s [:space:] chr | head -c 500'.replace('chr', chr(39) + ' ' + chr(39))).stdout!r}")
    t = now()
    run("docker restart -t 3 amnezia-awg2")
    time.sleep(120)
    res(f"uncut after docker restart of the container: {ok(t)}; conntrack {ct()!r}")
    t = now()
    run("docker restart -t 3 amnezia-awg2")
    time.sleep(120)
    res(f"uncut after one more docker restart: {ok(t)}; conntrack {ct()!r}")


def unmoved():
    g3b.setup()
    k = client("awg")
    g3b.A.call("PUT", "clients/" + q(k), {"outbound": "direct", "rules_mode": "custom", "rules": []})
    time.sleep(15)
    res(f"unmoved before: the AmneziaWG client reaches the site {curl()}")
    name = "amnezia-awg2-moved-" + time.strftime("%Y%m%d-%H%M%S")
    run(f"""cd {DIR}; docker compose stop awg-router; docker update --restart no amnezia-awg2; docker stop -t 3 amnezia-awg2; docker rename amnezia-awg2 {name}
sed -i 's/^AWG_MODE=.*/AWG_MODE=host/' .env; echo container >data/mode-from""")
    res(f"unmoved the state of a cut move: {run('docker ps -a --format {{.Names}}={{.State}}').stdout.split()}; keys {os.path.exists(DIR + '/awg-server/data/awg0.conf')}")
    r = run("printf 'yes\\n2\\n2\\n' | script -qec 'bash /opt/awg-router/install.sh --uninstall' /dev/null", 600)
    says("unmoved uninstall", r)
    asked = len(re.findall(r"AmneziaWG server[^\n]*should happen", r.stdout))
    keys = os.path.exists(DIR + "/awg-server/data/awg0.conf")
    check("unmoved: asked about the AmneziaWG server before its keys went", asked > 0 or keys, f"asked {asked} times; the keys are there: {keys}; left: {run('docker ps -a --format {{.Names}}={{.State}}').stdout.split()}")


def prune():
    """Новая установка: AmneziaWG выключен (не запускали), работают WireGuard и SOCKS5 — и обычная уборка диска Docker."""
    up, dead = g3b.setup()
    add("x", "x-exit", f"up:{up}")
    add("d", "d-direct", "direct")
    w = client("wg")
    g3b.A.call("PUT", "clients/" + q(w), {"outbound": f"up:{up}", "rules_mode": "custom", "rules": []})
    time.sleep(25)
    logs = {"socks-exit": cl("tries", "x-exit", f"{S2}:8095", 400, 0.2, "px", bind="192.0.2.44")[1],
            "socks-direct": cl("tries", "d-direct", f"{S2}:8095", 400, 0.2, "pd", bind="192.0.2.45")[1],
            "wg-exit": cl("tries", "-", f"{S2}:8095", 400, 0.5, "pw", ns="uapp", bind="-", proxy="-")[1]}
    time.sleep(12)
    t = now()
    res(f"prune before: {({k: tally(f) for k, f in logs.items()})}; containers {run('docker ps -a --format {{.Names}}={{.State}}').stdout.split()}")
    r = run("docker system prune -f")
    res(f"prune docker system prune -f: {' '.join(r.stdout.split())[:200]!r}; containers {run('docker ps -a --format {{.Names}}={{.State}}').stdout.split()}")
    time.sleep(60)
    t1 = now()
    end = {k: tally(f, t1 - 20, t1) for k, f in logs.items()}
    res(f"prune after 40-60 s: {end}; events {events(t)}")
    for k in ("socks-exit", "wg-exit"):
        check(f"prune: {k} still reaches the site through its exit", any(x.startswith("SITE 198.51.100.2") for x in end[k]), str(end[k]))
    r = g3b.A.call("PUT", "server", {"socks": {"on": False}, "confirm": True})
    time.sleep(25)
    ps = run('docker ps --format {{.Names}}={{.State}}').stdout.split()
    check("prune: SOCKS5 switched off in the panel stops", "awg-router-socks=running" not in ps, f"answer {str(r)[:120]}; running {ps}")
    res(f"prune «Server»: {str(g3b.A.call('GET', 'server'))[:200]}")
    res(f"prune the state: {state()}")
    # решения Ч, часть 2: назад — командой из строки панели (файлы своего сервера на диске — те же ключи)
    back("prune, switched off")
    r = g3b.A.call("PUT", "server", {"awg_on": True, "socks": {"on": True}, "confirm": True})
    time.sleep(30)
    res(f"prune AmneziaWG switched on: {str(r)[:100]}; {state()}; containers {run('docker ps -a --format {{.Names}}={{.State}}').stdout.split()}")
    t = now()
    run("docker rm -f amnezia-awg2")
    time.sleep(40)
    t1 = now()
    logs = {"socks-exit": cl("tries", "x-exit", f"{S2}:8095", 15, 0.2, "px2", bind="192.0.2.44")[1],
            "wg-exit": cl("tries", "-", f"{S2}:8095", 15, 0.5, "pw2", ns="uapp", bind="-", proxy="-")[1]}
    time.sleep(18)
    res(f"prune the switched-on container removed by hand: {({k: tally(f, t1) for k, f in logs.items()})}; {state()}; events {events(t)}")
    for k, f in logs.items():
        check(f"prune: AmneziaWG on and its container gone, {k} works", any(x.startswith("SITE 198.51.100.2") for x in tally(f, t1)), "")
    check("prune: the panel says the container is gone", "srv.awg_gone" in state() and any("awg_gone" in str(x) for x in events(t)), state())
    back("prune, switched on")
    check("prune: the container is back and runs", "amnezia-awg2=running" in run("docker ps --format {{.Names}}={{.State}}").stdout.split(), state())


def state():
    return str({k: v for k, v in g3b.A.call("GET", "state").items() if k in ("target", "target_error")})[:420]


def back(name):
    key = run(f"grep PrivateKey {DIR}/awg-server/data/awg0.conf | sha256sum").stdout[:12]
    r = run(f"cd {DIR}; AWGR_MODE=container AWGR_INSTALL=container AWGR_ACCESS=ssh AWGR_ENGINE=go bash install.sh --reconfigure </dev/null", 900)
    out = re.sub(r"\x1b\[[0-9;]*m", "", r.stdout + r.stderr)
    for ln in out.splitlines():
        if re.search("AmneziaWG|amnezia-awg2|keys|Done|rror", ln):
            res(f"{name}, reconfigure says: {ln.strip()[:200]}")
    g3b.wport()
    time.sleep(40)
    key1 = run(f"grep PrivateKey {DIR}/awg-server/data/awg0.conf | sha256sum").stdout[:12]
    ps = run("docker ps -a --format {{.Names}}={{.State}}").stdout.split()
    check(f"{name}: awg-router reconfigure brings the container back with its keys", r.returncode == 0 and key == key1
          and any(x.startswith("amnezia-awg2=") for x in ps), f"rc {r.returncode}; same key {key == key1}; {ps}; {state()}")


def gone():
    """Решения Ч, часть 2, режим хоста: сервера AmneziaWG на хосте нет (файлы удалены) — WireGuard и SOCKS5 работают и выключаются."""
    up, dead = g3b.setup()
    add("x", "x-exit", f"up:{up}")
    w = client("wg")
    g3b.A.call("PUT", "clients/" + q(w), {"outbound": f"up:{up}", "rules_mode": "custom", "rules": []})
    time.sleep(25)
    # порт нового сервера в .env (AWG_INIT_PORT) — по нему панель делает сервер сама (Ч4б.01, часть 4б): здесь — сервер, который был давно
    res(f"gone the init port in .env: {run('grep -c ^AWG_INIT_PORT=. ' + DIR + '/.env').stdout.strip()}")
    run(f"sed -i 's/^AWG_INIT_PORT=.*/AWG_INIT_PORT=/' {DIR}/.env; cd {DIR} && docker compose up -d", 120)
    time.sleep(40)
    run("systemctl disable --now awg-quick@awg0; rm -f /etc/amnezia/amneziawg/awg0.conf")
    time.sleep(40)
    t = now()
    logs = {"socks-exit": cl("tries", "x-exit", f"{S2}:8095", 15, 0.2, "gx", bind="192.0.2.44")[1],
            "wg-exit": cl("tries", "-", f"{S2}:8095", 15, 0.5, "gw", ns="uapp", bind="-", proxy="-")[1]}
    time.sleep(18)
    for k, f in logs.items():
        check(f"gone: no AmneziaWG server on the host, {k} works", any(x.startswith("SITE 198.51.100.2") for x in tally(f, t)), str(tally(f, t)))
    s = g3b.A.call("GET", "server")
    res(f"gone «Server»: {({k: s.get(k) for k in ('exists', 'gone', 'absent', 'can_init', 'kind', 'port')})}; {state()}; {ifs()}")
    r = g3b.A.call("PUT", "server", {"socks": {"on": False}, "confirm": True})
    time.sleep(25)
    ps = run("docker ps --format {{.Names}}={{.State}}").stdout.split()
    check("gone: SOCKS5 switched off in the panel stops", "awg-router-socks=running" not in ps, f"answer {str(r)[:120]}; running {ps}")
    r = g3b.A.call("POST", "server/init", {"port": 47123, "subnet": "10.8.1.0/24"})
    time.sleep(30)
    s = g3b.A.call("GET", "server")
    check("gone: «Create the server» in the panel makes it", s.get("port") == 47123 and not s.get("gone"), f"{str(r)[:120]}; {({k: s.get(k) for k in ('exists', 'gone', 'port', 'running', 'awg_on')})}; {state()}")


# ---------------------------------------------------------------- проверка Ш, часть 3: Docker молчит, а на сервере что-то происходит
DNSQ = r"""
import random,socket,struct,sys,time
srv,secs,out=sys.argv[1],float(sys.argv[2]),open(sys.argv[3],"a",buffering=1)
end=time.time()+secs
while time.time()<end:
    nm="x%07d.ch6mute.test"%random.randrange(10**7); qid=random.randbytes(2); t=time.time()
    q=qid+struct.pack("!5H",0x0100,1,0,0,0)+b"".join(bytes([len(p)])+p.encode() for p in nm.split("."))+b"\0\0\1\0\1"
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2.5); st="none"
    try:
        s.sendto(q,(srv,53)); r=s.recv(4096); st="RC%d"%(r[3]&15)
    except OSError: pass
    s.close(); out.write("%.3f %s\n"%(t,st)); time.sleep(0.5)
"""


def pids(what):
    return [int(x) for x in run(f"pgrep -f '[p]ython3 .*{what}'").stdout.split()]


def call(label, m, path, body=None):
    t = now()
    r = g3b.A.call(m, path, body) if body is not None else g3b.A.call(m, path)
    res(f"mute {label}: answered in {now() - t:.1f}s: {str(r)[:230]}")
    return r


def first(out, t0, good, secs=0):
    """через сколько после t0 первая строка, которая good"""
    end = now() + secs
    while True:
        x = next((round(t - t0, 1) for t, s_ in g3b.rows(out, t0) if good(s_)), None)
        if x is not None or now() >= end:
            return x
        time.sleep(1)


def mute():
    """Docker не отвечает (dockerd остановлен сигналом, контейнеры живут) 200 с; в это время: «Блокировать» клиенту, удаление пользователя, новый
    пользователь, выход упал (резерв «Напрямую»), программы DNS и посредника упали, «Сохранить» на «Сервере». Что действует и когда."""
    up, dead = g3b.setup()
    ex2 = subprocess.Popen(["ip", "netns", "exec", "uexit", "python3", os.path.join(H, "..", "..", "tests", "e2e_servers.py"), "socks", g3b.EX, "1082", "exu", "exppass1"],
                           stderr=open(LOGS + "/uexit2.err", "w"))
    up2 = g3b.A.call("POST", "upstreams", {"name": "dies", "config": f"socks5://exu:exppass1@{g3b.EX}:1082", "fallback": "direct"}).get("id")
    add("d", "d-direct", "direct")
    add("c", "c-gone", "direct")
    w = client("wg")
    r = g3b.A.call("PUT", "server", {"panel_dns": True, "panel_dns_enc": "plain", "confirm": True})
    res(f"mute DNS on the server: {str(r)[:160]}")
    time.sleep(20)
    add("f", "f-exit", f"up:{up2}")
    k = add("b", "b-block", "direct")
    g3b.A.call("PUT", "clients/" + q(w), {"outbound": "direct", "rules_mode": "custom", "rules": []})
    add("x", "x-exit", f"up:{up}")
    srv = g3b.A.call("GET", "server")
    dns_at = ((srv.get("panel_dns_state") or {}).get("addrs") or {}).get("wg") or "10.8.2.1"
    run(f"ip netns exec uapp ip route replace {dns_at}/32 dev uapp0")
    time.sleep(25)
    st = g3b.A.call("GET", "state")
    res(f"mute exits: {[(u.get('name'), (u.get('health') or {}).get('state')) for u in st.get('upstreams') or []]}; DNS {dns_at}; programs dns {pids('dnsproxy.py')} sni {pids('sniproxy.py')}")
    logs = {"block": cl("tries", "b-block", f"{S2}:8095", 420, 0.3, "mb", bind="192.0.2.44")[1],
            "gone": cl("tries", "c-gone", f"{S2}:8095", 420, 0.3, "mc", bind="192.0.2.45")[1],
            "exit2": cl("tries", "f-exit", f"{S2}:8095", 420, 0.3, "mf", bind="192.0.2.46")[1],
            "wg": cl("tries", "-", f"{S2}:8095", 420, 0.5, "mw", ns="uapp", bind="-", proxy="-")[1],
            "exit": cl("tries", "x-exit", f"{S2}:8095", 420, 0.3, "mx", bind="192.0.2.47")[1]}
    dl = LOGS + "/mdns.log"
    g3b.bg.append(subprocess.Popen(["ip", "netns", "exec", "uapp", "python3", "-c", DNSQ, dns_at, "420", dl]))
    time.sleep(12)
    t = now()
    res(f"mute before: {({n: tally(f) for n, f in logs.items()})}; DNS {tally(dl)}")
    run("kill -STOP $(pidof dockerd)")
    time.sleep(12)
    tb = now()
    call("Docker silent: Block for a client", "PUT", "clients/" + q(k), {"outbound": "block", "rules_mode": "custom", "rules": []})
    users = {u.get("name"): u.get("public_key") for u in g3b.A.call("GET", "state").get("clients") or []}
    td = now()
    call("Docker silent: a user deleted", "DELETE", "users/" + q(users.get("c") or "-"))
    call("Docker silent: a WireGuard client added", "POST", "users", {"name": "late", "proto": "wg"})
    call("Docker silent: MTU saved", "PUT", "server", {"wg": {"client_mtu": 1380}, "confirm": True})
    call("Docker silent: the Server tab", "GET", "server")
    te = now()
    ex2.kill()
    tk = now()
    p0 = pids("dnsproxy.py"), pids("sniproxy.py")
    for p in p0[0]:
        os.kill(p, 9)
    seen = []
    while now() - t < 200:
        s_ = g3b.A.call("GET", "state")
        cur = (str(s_.get("target_error"))[:120], s_.get("server_problem") and str(s_["server_problem"])[:60], [(u.get("name"), (u.get("health") or {}).get("state")) for u in s_.get("upstreams") or []],
               bool(pids("dnsproxy.py")), round(now() - float((s_.get("engine") or {}).get("last_reconcile") or 0)) // 30 * 30)
        if not seen or seen[-1][1] != cur:
            seen.append((round(now() - t), cur))
        time.sleep(4)
    t1 = now()
    for x in seen[:14]:
        res(f"mute the panel during the silence +{x[0]}s: error {x[1][0]}; problem {x[1][1]}; exits {x[1][2]}; the DNS program runs {x[1][3]}; the last whole pass ~{x[1][4]} s ago")
    site_ = lambda s_: s_.startswith("SITE ")  # noqa: E731
    lastb = [x - tb for x, s_ in g3b.rows(logs["block"], tb, t1) if site_(s_)]
    lastg = [x - td for x, s_ in g3b.rows(logs["gone"], td, t1) if site_(s_)]
    check("mute: Block takes effect while Docker is silent", not lastb or lastb[-1] < 25, f"{len(lastb)} answers of the site after it, the last +{lastb[-1]:.0f}s" if lastb else "")
    check("mute: the deleted user is cut off while Docker is silent", not lastg or lastg[-1] < 25, f"{len(lastg)} answers after it, the last +{lastg[-1]:.0f}s" if lastg else "")
    back2 = [x - te for x, s_ in g3b.rows(logs["exit2"], te + 5, t1) if site_(s_)]
    check("mute: the exit died — its fallback (Direct) works while Docker is silent", bool(back2) and back2[0] < 130, f"first +{back2[0]:.0f}s" if back2 else f"none in {t1 - te:.0f}s: {tally(logs['exit2'], te + 5, t1)}")
    dd = [x - tk for x, s_ in g3b.rows(dl, tk + 1, t1) if s_ != "none"]
    check("mute: the DNS program died — names are back while Docker is silent", bool(dd) and dd[0] < 30, f"first +{dd[0]:.1f}s" if dd else f"none in {t1 - tk:.0f}s")
    past = [x for x, s_ in g3b.rows(logs["exit"], t, t1) if site_(s_) and " 198.51.100.2" not in s_]
    check("mute: the user with a working exit never went past it", not past, f"{tally(logs['exit'], t, t1)}")
    t2 = now()
    run("kill -CONT $(pidof dockerd)")
    time.sleep(60)
    res(f"mute Docker answers again: Block {tally(logs['block'], t2 + 15)}; gone {tally(logs['gone'], t2 + 15)}; exit2 {tally(logs['exit2'], t2 + 15)}; names {tally(dl, t2 + 15)}; "
        f"names first +{first(dl, t2, lambda s_: s_ != 'none')}; {state()}; events {events(t)}")


if __name__ == "__main__":
    grp = os.environ["G6"]
    try:
        {"quiet": quiet, "quiet2": quiet2, "prune": prune, "gone": gone, "uncut": uncut, "unmoved": unmoved, "mute": mute}[grp]()
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        check(f"{grp}: the scenario reached its end", False, repr(e)[:300])
    finally:
        for p in g3b.bg:
            if p.poll() is None:
                p.terminate()
