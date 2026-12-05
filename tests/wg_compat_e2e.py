"""Совместимость сервера обычного WireGuard (1.27.0, этап 2.2, решение С4) — на настоящих программах, нужен root.

Сервер WireGuard панели — на WireGuard ядра Linux (wg-quick); где ядро его не умеет (OpenVZ, LXC) — awg-quick на
amneziawg-go без параметров маскировки (awg-server/start.sh, AWGR_PROTO=wg). По документации AmneziaWG без маскировки он
совместим с обычным WireGuard — здесь это проверяется по-настоящему в обе стороны и ядро ↔ ядро:

   wsb (клиент) ──(cb0 192.0.2.2 | sa0 192.0.2.1)── wsa (сервер, туннель 10.8.3.1, «сайт» на нём :80)

Конфиги — те же, что делает панель: сервер — awgserver.new_server, как wginput.new_server (его start.sh отдаёт wg-quick
или awg-quick как есть), клиент — awgserver.client_conf с профилем WireGuard (MTU и keepalive панели), как выдаёт
ServerManager.client_config. Настоящий wg-quick (и awg-quick) читает их без правок: resolvconf (строка DNS клиента) — пустая
заглушка в PATH, в своей сети на машине CI подменять системный DNS незачем.

Проверка сама себя: сервер amneziawg-go с одним параметром маскировки (S1) с обычным клиентом WireGuard не говорит —
рукопожатия нет, сайт не отвечает (иначе «работает» ничего не значило бы).

Запуск: sudo env PATH=<wg, wg-quick, awg, awg-quick, amneziawg-go>:$PATH python3 tests/wg_compat_e2e.py
"""
import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="awgr-wgc-data-"))
from app import awgserver, users  # noqa: E402

TMP = tempfile.mkdtemp(prefix="awgr-wgc-")
SRV, CLI = "wsa", "wsb"
PORT = 4242
NET = "10.8.3.0/24"
SITE = r"""
import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("10.8.3.1",80)); s.listen(8)
while True:
    c,a=s.accept(); c.sendall(("WG-SITE from "+a[0]).encode()); c.close()
"""
PROBE = r"""
import socket
s=socket.socket(); s.settimeout(3)
try:
    s.connect(("10.8.3.1",80)); print(s.recv(100).decode())
except OSError as e: print("FAIL", type(e).__name__)
"""
RESULTS = []


def run(*cmd, check=True, **kw):
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {(p.stderr or p.stdout).strip()}")
    return p


def sh(ns, *cmd, check=False, **kw):
    return run("nsenter", f"--net=/var/run/netns/{ns}", "--", *cmd, check=check, **kw)


def check(label, ok, detail=""):
    RESULTS.append(bool(ok))
    print(f"{'OK ' if ok else 'BAD'} {label}" + ("" if ok else f"   [{detail}]"))
    return ok


def keypair():
    priv = run("wg", "genkey").stdout.strip()
    return priv, run("wg", "pubkey", input=priv + "\n").stdout.strip()


def configs(masking: dict | None = None) -> tuple[str, str]:
    """(конфиг сервера, конфиг клиента) — как их делает панель: сервер без PostUp (подмену делает маршрутизатор), клиент
    с MTU и keepalive WireGuard (users.WG_MTU, WG_KEEPALIVE), без маскировки и без vpn://. masking — параметры маскировки
    только серверу (проверка самой проверки): клиент — обычный WireGuard, как его выдаёт панель."""
    spriv, spub = keypair()
    cpriv, cpub = keypair()
    sc = awgserver.new_server(spriv, PORT, NET, {}, wan_masq=False)
    peer = awgserver.Peer(cpub, run("wg", "genpsk").stdout.strip(), f"{sc.next_ip()}/32")
    sc.peers.append(peer)
    prof = awgserver.ClientProfile(host="192.0.2.1", port=PORT, server_pub=spub, dns=["10.8.3.1"],
                                   mtu=users.WG_MTU, keepalive=users.WG_KEEPALIVE)
    client = awgserver.client_conf(sc, prof, peer, cpriv, None)
    for k, v in (masking or {}).items():
        sc.set(k, v)
    return sc.render(), client


def setup():
    for n in (SRV, CLI):
        run("ip", "netns", "del", n, check=False)
        run("ip", "netns", "add", n)
        sh(n, "ip", "link", "set", "lo", "up", check=True)
    run("ip", "link", "del", "t_sa0", check=False)
    run("ip", "link", "add", "t_sa0", "type", "veth", "peer", "name", "t_cb0")
    for ifn, ns, name, a in (("t_sa0", SRV, "sa0", "192.0.2.1/24"), ("t_cb0", CLI, "cb0", "192.0.2.2/24")):
        run("ip", "link", "set", ifn, "netns", ns)
        sh(ns, "ip", "link", "set", ifn, "name", name, check=True)
        sh(ns, "ip", "addr", "add", a, "dev", name, check=True)
        sh(ns, "ip", "link", "set", name, "up", check=True)
    fake = os.path.join(TMP, "fakebin")
    os.makedirs(fake, exist_ok=True)
    with open(os.path.join(fake, "resolvconf"), "w") as f:
        f.write("#!/bin/sh\ncat >/dev/null\nexit 0\n")
    os.chmod(os.path.join(fake, "resolvconf"), 0o755)
    return {**os.environ, "PATH": f"{fake}:{os.environ.get('PATH', '')}"}


def up(ns, tool, name, text, env):
    path = os.path.join(TMP, f"{name}.conf")
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, 0o600)
    return sh(ns, tool, "up", path, env=env, timeout=60), path


def down(ns, tool, path, env):
    sh(ns, tool, "down", path, env=env, timeout=60)


def kind_of(ns, iface):
    p = sh(ns, "ip", "-d", "link", "show", iface)
    return "wireguard" if " wireguard " in p.stdout else ("tun" if " tun " in p.stdout else p.stdout.strip()[-80:])


def case(label, srv_tool, cli_tool, env, masking=None, expect_ok=True):
    """Сервер (srv_tool: wg-quick — ядро, awg-quick — amneziawg-go) и клиент (cli_tool) с конфигами панели."""
    print(f"\n----- {label}")
    stext, ctext = configs(masking)
    sp = cp = site = None
    try:
        r, sp = up(SRV, srv_tool, "awgw0", stext, env)
        check(f"{label}: сервер поднялся ({srv_tool} up с конфигом панели)", r.returncode == 0, r.stderr[-400:])
        # «сайт» — на адресе сервера в туннеле: после того как он есть (amneziawg-go поднимается дольше ядра)
        site = subprocess.Popen(["nsenter", f"--net=/var/run/netns/{SRV}", "--", sys.executable, "-c", SITE],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.5)
        r, cp = up(CLI, cli_tool, "wgc", ctext, env)
        check(f"{label}: клиент поднялся ({cli_tool} up с конфигом панели, без правок)", r.returncode == 0,
              r.stderr[-400:])
        want_s = "tun" if srv_tool == "awg-quick" else "wireguard"
        want_c = "tun" if cli_tool == "awg-quick" else "wireguard"
        check(f"{label}: движки — сервер {want_s}, клиент {want_c}",
              kind_of(SRV, "awgw0") == want_s and kind_of(CLI, "wgc") == want_c,
              (kind_of(SRV, "awgw0"), kind_of(CLI, "wgc")))
        got = ""
        for _ in range(8 if expect_ok else 4):
            got = sh(CLI, sys.executable, "-c", PROBE, timeout=15).stdout.strip()
            if got.startswith("WG-SITE"):
                break
            time.sleep(1)
        hs = sh(SRV, "awg" if srv_tool == "awg-quick" else "wg", "show", "awgw0", "latest-handshakes").stdout.split()
        shook = len(hs) >= 2 and hs[1] != "0"
        if expect_ok:
            check(f"{label}: рукопожатие есть, сайт за сервером отвечает клиенту → {got}",
                  shook and got == "WG-SITE from 10.8.3.2", (hs, got))
        else:
            check(f"{label}: рукопожатия нет, сайт не отвечает (тест видит несовместимость) → {got}",
                  not shook and not got.startswith("WG-SITE"), (hs, got))
    finally:
        if cp:
            down(CLI, cli_tool, cp, env)
        if sp:
            down(SRV, srv_tool, sp, env)
        if site:
            site.kill()
            site.wait()


def main():
    if os.geteuid() != 0:
        print("нужен root")
        return 2
    run("modprobe", "wireguard", check=False)
    for tool in ("wg", "wg-quick", "awg", "awg-quick", "amneziawg-go"):
        if not shutil.which(tool):
            print(f"нет {tool} в PATH")
            return 2
    env = setup()
    try:
        case("ядро ↔ ядро", "wg-quick", "wg-quick", env)
        case("сервер amneziawg-go без маскировки ↔ клиент WireGuard ядра", "awg-quick", "wg-quick", env)
        case("сервер WireGuard ядра ↔ клиент amneziawg-go без маскировки", "wg-quick", "awg-quick", env)
        case("сервер amneziawg-go с маскировкой (S1) ↔ клиент WireGuard ядра", "awg-quick", "wg-quick", env,
             masking={"S1": "15"}, expect_ok=False)
    finally:
        for n in (SRV, CLI):
            run("ip", "netns", "del", n, check=False)
        shutil.rmtree(TMP, ignore_errors=True)
    print(f"\n{sum(RESULTS)}/{len(RESULTS)} проверок пройдено")
    return 0 if all(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
