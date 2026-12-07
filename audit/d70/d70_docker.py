"""Обсуждение #70, режим контейнера на настоящем Docker (стенд, не тест выпуска).

Выход панели живёт в сети контейнера (сервер AWG в 1.26.0, маршрутизатор в 1.27.0 — дорога туннеля выхода у них одна:
сеть контейнера → хост, исходящий адрес — своя сеть Docker с host_ipv4, Engine._sync_addr_nets). Здесь контейнер —
заглушка (alpine, sleep), туннель выхода — amneziawg-go в его сети через nsenter, как Engine (t.ns).

  контейнер ─(bridge)─ хост ─ int0 10.0.0.2/24 ═══ внутренняя сеть ═══ n0 10.0.0.3   dexit («выходной сервер»)
                            └ pub0 198.51.100.1/24 и второй адрес 198.51.100.7 ═══ p0 198.51.100.3 (его «интернет»)
  dexit: AmneziaWG :51820 на всех адресах, сайт XSITE 1.0.0.1 на lo, маршрут по умолчанию — 198.51.100.1.
Сценарии: d1 — метка 0 (выход без исходящего адреса); d2 — метка адреса (сеть Docker адреса, host_ipv4): что видит
выходной сервер и какой дорогой идут ответы; d2s — то же, а внутренняя сеть не пускает чужие адреса отправителя (как у
многих провайдеров); d6 — метка от Engine.exit_mark кода (с исправлением — 0).
Запуск: sudo env PATH=<bin>:$PATH D70_CODE=<корень кода> python3 audit/d70/d70_docker.py
"""
import json
import os
import subprocess
import sys
import tempfile
import time

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="awgr-d70-"))
CODE = os.environ.get("D70_CODE") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
sys.path.insert(0, CODE)
from app import nftgen, system  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.store import Store  # noqa: E402

NAME, IMAGE = "d70-ct", "e2e-awg-go"      # стадия Dockerfile, которую задание уже собрало (есть sleep)
INT_HOST, INT_EXIT, PUB_HOST, PUB_EXIT, SECOND = "10.0.0.2", "10.0.0.3", "198.51.100.1", "198.51.100.3", "198.51.100.7"
XSITE, TUN = "1.0.0.1", "10.99.0.2"
results, procs, KEYS = [], [], {}
SITE_SRV = r"""
import socket,sys
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((sys.argv[1],80)); s.listen(16)
while True:
    c,a=s.accept(); c.sendall(f"XSITE from {a[0]}".encode()); c.close()
"""
CLIENT = r"""
import socket,sys
s=socket.socket(); s.settimeout(3); s.setsockopt(socket.SOL_SOCKET, 36, int(sys.argv[2], 0))
try:
    s.connect((sys.argv[1],80)); print(s.recv(100).decode())
except OSError as e: print("FAIL", type(e).__name__, e.errno)
"""


def sh(*cmd, check=False, **kw):
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {p.stderr or p.stdout}")
    return p


def ex(*cmd, **kw):
    return sh("ip", "netns", "exec", "dexit", *cmd, **kw)


def ct(*cmd, **kw):
    pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", NAME, check=True).stdout.strip()
    return sh("nsenter", "-t", pid, "-n", "--", *cmd, **kw)


def check(label, ok, got=""):
    print(f"{'OK ' if ok else 'BAD'} {label:78} {got}", flush=True)
    results.append(bool(ok))


def result(name, value):
    print(f"RESULT {name}: {value}", flush=True)


def awg(*args, inp=None):
    return subprocess.run(["awg", *args], input=inp, capture_output=True, text=True, check=True).stdout.strip()


def counters():
    p = ex("nft", "-j", "list", "counters", "table", "ip", "d70")
    out = {}
    for x in json.loads(p.stdout or "{}").get("nftables", []):
        if x.get("counter"):
            out[x["counter"]["name"]] = x["counter"]["packets"]
    return out


def setup(conf_dir):
    sh("ip", "netns", "add", "dexit")
    for a, b in (("int0", "n0"), ("pub0", "p0")):
        sh("ip", "link", "add", a, "type", "veth", "peer", "name", b, check=True)
        sh("ip", "link", "set", b, "netns", "dexit", check=True)
    for c in (["ip", "addr", "add", f"{INT_HOST}/24", "dev", "int0"], ["ip", "link", "set", "int0", "up"],
              ["ip", "addr", "add", f"{PUB_HOST}/24", "dev", "pub0"], ["ip", "link", "set", "pub0", "up"],
              ["ip", "addr", "add", f"{SECOND}/32", "dev", "pub0", "label", "pub0:aw"]):
        sh(*c, check=True)
    for c in (["ip", "addr", "add", f"{INT_EXIT}/24", "dev", "n0"], ["ip", "link", "set", "n0", "up"],
              ["ip", "addr", "add", f"{PUB_EXIT}/24", "dev", "p0"], ["ip", "link", "set", "p0", "up"],
              ["ip", "link", "set", "lo", "up"], ["ip", "addr", "add", f"{XSITE}/32", "dev", "lo"],
              ["ip", "route", "add", "default", "via", PUB_HOST]):
        ex(*c, check=True)
    with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
        f.write("table ip d70 {\n counter in_int {}\n counter in_pub {}\n counter out_int {}\n counter out_pub {}\n"
                " chain pre {\n  type filter hook prerouting priority -300;\n"
                '  iifname "n0" udp dport 51820 counter name in_int\n'
                '  iifname "p0" udp dport 51820 counter name in_pub\n }\n'
                " chain out {\n  type filter hook output priority -300;\n"
                '  oifname "n0" udp sport 51820 counter name out_int\n'
                '  oifname "p0" udp sport 51820 counter name out_pub\n }\n}\n')
    ex("nft", "-f", f.name, check=True)
    with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
        f.write("table inet d70h {\n counter rep_in_pub {}\n counter rep_fwd {}\n counter req_int {}\n"
                " counter req_int_second {}\n"
                " chain pre {\n  type filter hook prerouting priority -400;\n"
                '  iifname "pub0" udp sport 51820 counter name rep_in_pub\n }\n'
                " chain fwd {\n  type filter hook forward priority -400;\n"
                "  udp sport 51820 counter name rep_fwd\n }\n"
                " chain post {\n  type filter hook postrouting priority 400;\n"
                '  oifname "int0" udp dport 51820 counter name req_int\n'
                f'  oifname "int0" udp dport 51820 ip saddr {SECOND} counter name req_int_second\n'
                " }\n}\n")
    sh("nft", "-f", f.name, check=True)
    procs.append(subprocess.Popen(["ip", "netns", "exec", "dexit", sys.executable, "-c", SITE_SRV, XSITE]))
    spriv, cpriv = awg("genkey"), awg("genkey")
    KEYS.update(spub=awg("pubkey", inp=spriv + "\n"), cpriv=cpriv, cpub=awg("pubkey", inp=cpriv + "\n"))
    go("dexit", "awgs", f"[Interface]\nPrivateKey = {spriv}\nListenPort = 51820\n\n"
                        f"[Peer]\nPublicKey = {KEYS['cpub']}\nAllowedIPs = {TUN}/32\n", "10.99.0.1/24")
    with open(os.path.join(conf_dir, "awg0.conf"), "w") as f:      # Engine ищет конфиг сервера в контейнере
        f.write("[Interface]\nListenPort = 47998\n")
    sh("docker", "rm", "-f", NAME)
    sh("docker", "run", "-d", "--name", NAME, "--cap-add", "NET_ADMIN", "-v", f"{conf_dir}:/opt/amnezia/awg",
       "--entrypoint", "sleep", IMAGE, "3600", check=True)
    ct("sysctl", "-qw", "net.ipv4.conf.all.src_valid_mark=1")
    with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
        f.write("table ip d70c {\n counter rep_in_ct {}\n chain pre {\n  type filter hook prerouting priority -400;\n"
                "  udp sport 51820 counter name rep_in_ct\n }\n}\n")
    ct("nft", "-f", f.name, check=True)
    result("ct_rp_filter", ct("sysctl", "-n", "net.ipv4.conf.all.rp_filter", "net.ipv4.conf.default.rp_filter").stdout.split())


def go(where, ifn, conf, addr):
    """amneziawg-go в сети dexit или контейнера (where = "ct"), awg setconf, адрес, подъём."""
    run = (lambda *c, **kw: ct(*c, **kw)) if where == "ct" else (lambda *c, **kw: ex(*c, **kw))
    sock = f"/var/run/amneziawg/{ifn}.sock"
    if os.path.exists(sock):
        os.unlink(sock)
    if where == "ct":
        pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", NAME, check=True).stdout.strip()
        cmd = ["nsenter", "-t", pid, "-n", "--", "amneziawg-go", "-f", ifn]
    else:
        cmd = ["ip", "netns", "exec", "dexit", "amneziawg-go", "-f", ifn]
    procs.append(subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    for _ in range(50):
        if os.path.exists(sock):
            break
        time.sleep(0.1)
    with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
        f.write(conf)
    run("awg", "setconf", ifn, f.name, check=True)
    run("ip", "addr", "add", addr, "dev", ifn, check=True)
    run("ip", "link", "set", ifn, "up", check=True)


def tunnel(mark):
    """Туннель выхода awgr1 в сети контейнера: Endpoint — внутренний адрес выходного сервера, FwMark — mark."""
    down()
    ex("nft", "reset", "counters", "table", "ip", "d70")
    sh("nft", "reset", "counters", "table", "inet", "d70h")
    ct("nft", "reset", "counters", "table", "ip", "d70c")
    fw = f"FwMark = {mark:#x}\n" if mark else ""
    go("ct", "awgr1", f"[Interface]\nPrivateKey = {KEYS['cpriv']}\n{fw}\n[Peer]\nPublicKey = {KEYS['spub']}\n"
                      f"Endpoint = {INT_EXIT}:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n", f"{TUN}/32")
    m = nftgen.mark_for(1)
    ct("ip", "rule", "add", "fwmark", hex(m), "lookup", "2001", "priority", "20001")
    ct("ip", "route", "replace", "default", "dev", "awgr1", "table", "2001")


def down():
    ct("ip", "link", "del", "awgr1")
    for p in list(procs):
        if p.args[-2:] == ["-f", "awgr1"]:
            p.terminate()
            try:
                p.wait(3)
            except subprocess.TimeoutExpired:
                p.kill()
            procs.remove(p)
    if os.path.exists("/var/run/amneziawg/awgr1.sock"):
        os.unlink("/var/run/amneziawg/awgr1.sock")


def outcome(tag):
    """Рукопожатие, сайт за выходом, что видит выходной сервер, какими дорогами шли пакеты туннеля."""
    ok = False
    for _ in range(32):
        hs = ct("awg", "show", "awgr1", "latest-handshakes").stdout.split()
        ok = len(hs) == 2 and hs[1] != "0"
        if ok:
            break
        time.sleep(0.25)
    got = ct(sys.executable, "-c", CLIENT, XSITE, hex(nftgen.mark_for(1)), timeout=10).stdout.strip() if ok else "-"
    ep = ex("awg", "show", "awgs", "endpoints").stdout.split()
    seen = ep[1] if len(ep) == 2 and ok else "-"
    c = counters()
    host = {}
    for ns_cmd, tbl in ((sh, ("inet", "d70h")), (ct, ("ip", "d70c"))):
        for x in json.loads(ns_cmd("nft", "-j", "list", "counters", "table", *tbl).stdout or "{}").get("nftables", []):
            if x.get("counter"):
                host[x["counter"]["name"]] = x["counter"]["packets"]
    rpf = {i: sh("sysctl", "-n", f"net.ipv4.conf.{i}.rp_filter").stdout.strip() for i in ("pub0", "int0")}
    result(tag, {"handshake": ok, "site": got, "exit_sees": seen, **c, **host, "host_rp": rpf})
    return ok, got, seen, c


def addr_path(eng, st, t):
    """Как проход панели: сеть Docker адреса (host_ipv4), ip rule и таблица адреса в сети контейнера, правила nftables."""
    eng._addr_routes = eng._addr_nets = None
    eng._addr_pass(t, st.snapshot())
    live = getattr(eng, "_addr_live", {}) or {}
    with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
        f.write(nftgen.generate("awg0", {}, [{"num": 1, "snat": TUN, "mtu": 1280}],
                                {"rules": [], "default": 1, "domain": []}, {}, None, addrs=live))
    r = t.ns(["nft", "-f", f.name], check=False)
    return live, r.returncode == 0


def main():
    d = tempfile.mkdtemp()
    os.chmod(d, 0o755)
    v = json.loads(sh("docker", "version", "--format", "{{json .Server}}").stdout or "{}")
    print("код:", os.path.abspath(CODE), "исправление:", hasattr(Engine, "exit_direct"), "Docker", v.get("Version"))
    try:
        setup(d)
        st = Store(os.path.join(d, "state.json"))
        conf = (f"[Interface]\nPrivateKey = {KEYS['cpriv']}\nAddress = {TUN}/32\n\n[Peer]\nPublicKey = {KEYS['spub']}\n"
                f"Endpoint = {INT_EXIT}:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n")
        st.mutate(lambda s: s["settings"].update(out_hosts=[SECOND], out_main=SECOND))
        eng = Engine(st)
        eng.addr_rt()[SECOND] = {"state": "ok", "seen": SECOND}
        t = system._container_target(NAME)
        live, ok_nft = addr_path(eng, st, t)
        k = eng._addr_rec()["slots"].get(SECOND)
        check("путь адреса в контейнере встал (сеть Docker с host_ipv4), правила панели приняты", bool(live.get(k))
              and ok_nft, live)

        print("\n== Н1 (контейнер): метка 0", flush=True)
        tunnel(0)
        ok, got, seen, c = outcome("d1")
        check("Н1к: выход подключается, сайт за выходом открывается", ok and got == f"XSITE from {TUN}", got)
        check("Н1к: выходной сервер видит внутренний адрес хоста (MASQUERADE Docker)", seen.startswith(INT_HOST + ":"),
              seen)
        check("Н1к: туда и обратно — только по внутренней сети", c.get("in_int", 0) > 0 and c.get("out_int", 0) > 0 and
              c.get("in_pub", 0) == 0 and c.get("out_pub", 0) == 0, c)

        print("\n== Н2 (контейнер): метка второго адреса (сеть Docker адреса)", flush=True)
        tunnel(nftgen.addr_mark(k))
        ok, got, seen, c = outcome("d2")
        result("d2_route", ct("ip", "route", "get", INT_EXIT, "mark", hex(nftgen.addr_mark(k))).stdout.strip())
        check("Н2к: выходной сервер видит публичный второй адрес (подмена Docker host_ipv4), не внутренний",
              not seen.startswith(INT_HOST + ":"), seen)
        check("Н2к: туда — по внутренней сети, обратно — через «интернет» (несимметрично)",
              c.get("in_int", 0) > 0 and c.get("out_int", 0) == 0, c)
        result("d2_works_asymmetric", ok and got == f"XSITE from {TUN}" and c.get("out_pub", 0) > 0)

        print("\n== Н2 (контейнер): внутренняя сеть не пускает чужие адреса отправителя", flush=True)
        ex("nft", "add", "table", "ip", "d70spoof")
        ex("nft", "add", "chain", "ip", "d70spoof", "pre", "{ type filter hook prerouting priority -400; }")
        ex("nft", "add", "rule", "ip", "d70spoof", "pre", "iifname", "n0", "ip", "saddr", "!=", "10.0.0.0/24", "drop")
        tunnel(nftgen.addr_mark(k))
        ok, got, seen, c = outcome("d2s")
        check("Н2к: с фильтром адресов во внутренней сети выход не подключается", not ok, c)

        print("\n== Н6 (контейнер): метка от Engine.exit_mark этого кода, фильтр адресов включён", flush=True)
        u = {"id": "x1", "num": 1, "name": "exit", "config": conf, "bind": SECOND, "enabled": True}
        mark = eng.exit_mark(st.snapshot(), u)
        result("d6_mark", hex(mark))
        tunnel(mark)
        ok, got, seen, c = outcome("d6")
        check("Н6к: выход к внутреннему адресу с «Подключаться с адреса» — по внутренней сети, туда и обратно",
              ok and got == f"XSITE from {TUN}" and seen.startswith(INT_HOST + ":") and c.get("out_pub", 0) == 0,
              f"mark={mark:#x} видит {seen}")
        ex("nft", "delete", "table", "ip", "d70spoof")
        down()
        eng.remove_own_addrs()
    finally:
        for p in procs:
            p.kill()
        time.sleep(0.5)
        for ifn in ("awgs", "awgr1"):
            if os.path.exists(f"/var/run/amneziawg/{ifn}.sock"):
                os.unlink(f"/var/run/amneziawg/{ifn}.sock")
        sh("docker", "rm", "-f", NAME)
        for n in sh("docker", "network", "ls", "-q", "--filter", "name=zz-awgr-out-").stdout.split():
            sh("docker", "network", "rm", n)
        sh("ip", "netns", "del", "dexit")
        sh("ip", "link", "del", "int0")
        sh("ip", "link", "del", "pub0")
        sh("nft", "delete", "table", "inet", "d70h")
    print(f"\n{sum(results)}/{len(results)} проверок пройдено", flush=True)
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
