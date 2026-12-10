#!/usr/bin/env python3
"""Конфиги и запуск трёх программ входа стенда: свой сервер (splice и копирование), hev-socks5-server, sing-box.

Все слушают TCP (и UDP) на одном адресе; у каждого пользователя свой адрес отправителя:
- свой сервер — bind к адресу пользователя;
- hev-socks5-server — метка на пользователя (файл auth) и таблица nftables «метка → адрес» (SNAT);
- sing-box — свой выход direct на пользователя (inet4_bind_address) и правило auth_user → выход; имена — свой сервер DNS
  на пользователя с тем же адресом (domain_resolver выхода).
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
MARK0 = 0x5000


def load(users_path):
    with open(users_path) as f:
        return json.load(f)


def own_cmd(work, users, listen, dns, copy=False, extra=()):
    c = ["python3", os.path.join(HERE, "socksin.py"), "--users", users, "--listen", listen, "--dns", dns,
         "--stats", os.path.join(work, "own-stats.json")]
    if copy:
        c.append("--copy")
    return c + list(extra)


def hev_conf(work, users_path, host, port, dns_host):
    d = load(users_path)
    lines = []
    for u, pw in d["plain"].items():
        lines.append(f"{u} {pw} {MARK0 + int(u[1:]):x}")
    # метки — по номеру пользователя (u<k>), на запас: пользователи, добавленные потом, — в той же таблице
    marks = [(MARK0 + k, f"127.0.{3 + (k - 1) // 250}.{(k - 1) % 250 + 1}") for k in range(1, 3001)]
    auth = os.path.join(work, "hev-auth.txt")
    with open(auth, "w") as f:
        f.write("\n".join(lines) + "\n")
    conf = os.path.join(work, "hev.yml")
    with open(conf, "w") as f:
        f.write(f"""main:
  workers: 1
  port: {port}
  listen-address: '{host}'
  udp-listen-address: '{host}'
  listen-ipv6-only: false
  domain-address-type: ipv4
auth:
  file: {auth}
misc:
  log-level: error
  limit-nofile: 65535
""")
    # SNAT по метке: адрес пользователя на проводе (у hev нет bind на пользователя)
    els = ", ".join(f"0x{m:x} : {a}" for m, a in marks)
    nft = os.path.join(work, "hev-snat.nft")
    with open(nft, "w") as f:
        f.write(f"""table ip s242hev {{
  map um {{ type mark : ipv4_addr; elements = {{ {els} }} }}
  chain post {{ type nat hook postrouting priority srcnat; policy accept;
    meta mark != 0 snat to meta mark map @um
  }}
}}
""")
    # имена hev спрашивает getaddrinfo: resolv.conf пространства
    return ["hev-socks5-server", conf], nft


def hev_auth_rewrite(work, users_path):
    d = load(users_path)
    lines = []
    for u, pw in d["plain"].items():
        lines.append(f"{u} {pw} {MARK0 + int(u[1:]):x}")
    auth = os.path.join(work, "hev-auth.txt")
    with open(auth + ".tmp", "w") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(auth + ".tmp", auth)


def sb_conf(work, users_path, host, port, dns_host, per_user_dns=True):
    d = load(users_path)
    users, outs, rules, servers = [], [], [], [{"type": "udp", "tag": "d0", "server": dns_host}]
    for u, pw in d["plain"].items():
        addr = d["users"][u]["addr"]
        users.append({"username": u, "password": pw})
        o = {"type": "direct", "tag": f"o-{u}", "inet4_bind_address": addr}
        if per_user_dns:
            servers.append({"type": "udp", "tag": f"d-{u}", "server": dns_host, "inet4_bind_address": addr})
            o["domain_resolver"] = {"server": f"d-{u}", "strategy": "ipv4_only"}
        else:
            o["domain_resolver"] = {"server": "d0", "strategy": "ipv4_only"}
        outs.append(o)
        rules.append({"auth_user": [u], "action": "route", "outbound": f"o-{u}"})
    outs.append({"type": "direct", "tag": "o-none", "domain_resolver": "d0"})
    conf = {
        "log": {"level": "error"},
        "dns": {"servers": servers, "final": "d0"},
        "inbounds": [{"type": "socks", "tag": "in", "listen": host, "listen_port": port, "users": users}],
        "outbounds": outs,
        "route": {"rules": rules, "final": "o-none", "default_domain_resolver": "d0"},
    }
    path = os.path.join(work, "sing-box.json")
    with open(path + ".tmp", "w") as f:
        json.dump(conf, f)
    os.replace(path + ".tmp", path)
    return ["sing-box", "run", "-c", path, "--disable-color"]
