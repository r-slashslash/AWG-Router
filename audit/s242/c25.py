#!/usr/bin/env python3
"""С25: порт открывает «панель» в сети хоста и отдаёт слушающие сокеты входу (SCM_RIGHTS) — вход видит настоящий адрес
каждого клиента. Против: тот же сервер в контейнере с портом, который публикует Docker.

Вход (свой сервер) — в своём пространстве c25in (там же его «интернет» 127.0.0.2 и адреса пользователей 127.0.3.x).
Клиенты: сам хост 127.0.0.1 и ::1; соседнее пространство c25cli по IPv4 и IPv6 (ULA); контейнер Docker; итог —
адрес, который увидел вход (его журнал), и что прошли CONNECT по имени и UDP ASSOCIATE.
Потом «смена порта»: новые сокеты переданы заново — открытое соединение живёт, новый порт принимает, старый — нет.
Запуск — от root на одноразовой машине (ip, docker).
"""
import argparse
import json
import os
import re
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
W = "/tmp/c25"
P1, P2, P3 = 7346, 7347, 7348


def sh(*c, check=True):
    return subprocess.run(c, check=check, capture_output=True, text=True)


def out(tag, **kw):
    print("RESULT " + json.dumps({"prog": "c25", "scn": tag, **kw}), flush=True)


def setup():
    for ns in ("c25in", "c25cli"):
        sh("ip", "netns", "del", ns, check=False)
        sh("ip", "netns", "add", ns)
        sh("ip", "-n", ns, "link", "set", "lo", "up")
    sh("ip", "link", "del", "c25h", check=False)
    sh("ip", "link", "add", "c25h", "type", "veth", "peer", "name", "c25c", "netns", "c25cli")
    sh("ip", "addr", "add", "10.251.0.1/24", "dev", "c25h")
    sh("ip", "addr", "add", "fd25::1/64", "dev", "c25h", "nodad")
    sh("ip", "link", "set", "c25h", "up")
    sh("ip", "-n", "c25cli", "addr", "add", "10.251.0.2/24", "dev", "c25c")
    sh("ip", "-n", "c25cli", "addr", "add", "fd25::2/64", "dev", "c25c", "nodad")
    sh("ip", "-n", "c25cli", "link", "set", "c25c", "up")
    sh("ip", "-n", "c25cli", "route", "add", "default", "via", "10.251.0.1")
    sh("ip", "-n", "c25cli", "-6", "route", "add", "default", "via", "fd25::1")


def panel_sockets(port):
    """Как сделала бы панель (сеть хоста): TCP и UDP на [::]:port, двойной стек."""
    t = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    t.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    t.bind(("::", port))
    t.listen(1024)
    u = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    u.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    u.bind(("::", port))
    return t, u


def hand_over(path, t, u):
    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    for _ in range(100):
        try:
            c.connect(path)
            break
        except OSError:
            time.sleep(0.1)
    socket.send_fds(c, [b"listeners"], [t.fileno(), u.fileno()])
    r = c.recv(16)
    c.close()
    t.close()   # у панели — больше не нужны: держит вход
    u.close()
    return r


def load(ns, srv, mode="names", *extra, docker=None):
    base = [sys.executable, os.path.join(HERE, "load.py"), mode, "--users", f"{W}/users.json", "--srv", srv,
            "--dst", "127.0.0.2", "--n", "1"] + list(extra)
    if docker:
        base = ["docker", "run", "--rm", "--network", "bridge", "-v", f"{HERE}:{HERE}:ro", "-v", f"{W}:{W}:ro",
                docker, "python3"] + base[1:]
    elif ns:
        base = ["ip", "netns", "exec", ns] + base
    r = subprocess.run(base, capture_output=True, text=True, timeout=120)
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except (IndexError, ValueError):
        return {"error": r.stderr[-300:]}


def peers(logf, since):
    with open(logf) as f:
        lines = f.read().splitlines()[since:]
    return sorted({m.group(1) for ln in lines for m in [re.search(r"auth_ok peer=(\S+)", ln)] if m})


def nlines(logf):
    try:
        with open(logf) as f:
            return len(f.read().splitlines())
    except FileNotFoundError:
        return 0


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--image", required=True, help="образ Python (как у панели) — контейнер-клиент и сервер в Docker")
    a = p.parse_args()
    os.makedirs(W, exist_ok=True)
    subprocess.run([sys.executable, os.path.join(HERE, "mkusers.py"), "5", f"{W}/users.json", "127.0.3"], check=True)
    setup()
    gw = sh("docker", "network", "inspect", "bridge", "-f", "{{(index .IPAM.Config 0).Gateway}}").stdout.strip()
    logf = f"{W}/in.log"
    sink = subprocess.Popen(["ip", "netns", "exec", "c25in", sys.executable, os.path.join(HERE, "sink.py"),
                             "--workers", "1"])
    srv = subprocess.Popen(["ip", "netns", "exec", "c25in", sys.executable, os.path.join(HERE, "socksin.py"),
                            "--users", f"{W}/users.json", "--fd-sock", f"{W}/in.sock", "--log", logf,
                            "--dns", "127.0.0.2:53"])
    time.sleep(1)
    try:
        t, u = panel_sockets(P1)
        out("handover", answer=hand_over(f"{W}/in.sock", t, u).decode())
        cases = [("host 127.0.0.1", None, f"127.0.0.1:{P1}", None),
                 ("host ::1", None, f"[::1]:{P1}", None),
                 ("outside IPv4", "c25cli", f"10.251.0.1:{P1}", None),
                 ("outside IPv6", "c25cli", f"[fd25::1]:{P1}", None),
                 ("docker container", None, f"{gw}:{P1}", a.image)]
        for name, ns, srv_addr, img in cases:
            k = nlines(logf)
            r = load(ns, srv_addr, docker=img)
            out("seen", client=name, connect_by_name=r.get("ok"), udp_by_name=r.get("udp_name"),
                v6only_rep=r.get("v6only"), seen_by_input=peers(logf, k), err=r.get("errors") or r.get("error"))
        # «смена порта»: держим соединение на P1, отдаём новые сокеты на P2
        st = f"{W}/hold.json"
        h = subprocess.Popen(["ip", "netns", "exec", "c25cli", sys.executable, os.path.join(HERE, "load.py"), "hold",
                              "--users", f"{W}/users.json", "--srv", f"10.251.0.1:{P1}", "--dst", "127.0.0.2",
                              "--n", "1", "--status", st], stdout=subprocess.PIPE, text=True)
        for _ in range(100):
            if os.path.exists(st):
                break
            time.sleep(0.1)
        t, u = panel_sockets(P2)
        out("handover2", answer=hand_over(f"{W}/in.sock", t, u).decode())
        time.sleep(0.5)
        new = load("c25cli", f"10.251.0.1:{P2}")
        old = load("c25cli", f"10.251.0.1:{P1}")
        h.terminate()
        held = json.loads(h.communicate(timeout=30)[0].strip().splitlines()[-1])
        out("port_change", open_connection_alive=held.get("alive_at_end"), new_port_ok=new.get("ok"),
            old_port=old.get("error") or old.get("errors") or old.get("ok"))
    finally:
        srv.terminate()
        sink.terminate()
        srv.wait(10)
        sink.wait(10)
    # против: тот же сервер в контейнере, порт публикует Docker (docker-proxy для 127.0.0.1 и IPv6)
    sh("docker", "rm", "-f", "c25pub", check=False)
    logd = f"{W}/pub.log"
    open(logd, "w").close()
    os.chmod(logd, 0o666)
    sh("docker", "run", "-d", "--name", "c25pub", "-p", f"{P3}:{P3}/tcp", "-p", f"{P3}:{P3}/udp",
       "-v", f"{HERE}:{HERE}:ro", "-v", f"{W}:{W}", a.image, "sh", "-c",
       f"python3 {HERE}/sink.py --workers 1 & sleep 1; exec python3 {HERE}/socksin.py --users {W}/users.json "
       f"--listen 0.0.0.0:{P3} --log {logd} --dns 127.0.0.2:53")
    time.sleep(3)
    try:
        for name, ns, srv_addr in (("host 127.0.0.1", None, f"127.0.0.1:{P3}"),
                                   ("host ::1", None, f"[::1]:{P3}"),
                                   ("outside IPv4", "c25cli", f"10.251.0.1:{P3}"),
                                   ("outside IPv6", "c25cli", f"[fd25::1]:{P3}")):
            k = nlines(logd)
            r = load(ns, srv_addr)
            out("docker_publish", client=name, connect_by_name=r.get("ok"), udp_by_name=r.get("udp_name"),
                seen_by_input=peers(logd, k), err=r.get("errors") or r.get("error"))
    finally:
        sh("docker", "logs", "c25pub", check=False)
        sh("docker", "rm", "-f", "c25pub", check=False)
        for ns in ("c25in", "c25cli"):
            sh("ip", "netns", "del", ns, check=False)
        sh("ip", "link", "del", "c25h", check=False)


if __name__ == "__main__":
    main()
