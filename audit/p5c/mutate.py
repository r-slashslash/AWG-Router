#!/usr/bin/env python3
"""ВРЕМЕННЫЙ стенд части 5в: сетевые поломки входа SOCKS5 (замена строки, ровно одно место). mutate.py <имя> — в копии."""
import sys

F = "app/socksinput.py"
M = {
    "none": [],
    # предел перебора: IPv6 — по адресу, а не по /64 (соседний адрес той же /64 снова подбирает)
    "m-v6-128": [('str(ipaddress.ip_network(f"{a}/64", strict=False))', 'str(ipaddress.ip_network(f"{a}/128", strict=False))')],
    # нет общего предела /48
    "m-no48": [('"net:" + str(ipaddress.ip_network(f"{a}/48", strict=False)))', 'None)')],
    # предела перебора нет вовсе
    "m-nolimit": [("FAIL_MAX, FAIL_NET_MAX, FAIL_WINDOW = 8, 32, 600.0", "FAIL_MAX, FAIL_NET_MAX, FAIL_WINDOW = 10**9, 10**9, 600.0")],
    # соединений до логина с одного адреса — без предела
    "m-pre": [("PRE_PER_KEY = 32 ", "PRE_PER_KEY = 10**6 ")],
    # два логина с одного адреса «с любого порта» — первую датаграмму отдать первой ждущей связке
    "m-ambig": [("            if len({x.user.login for x in free}) > 1:\n", "            if False:\n")],
    # запросы имён — не с адреса пользователя (UDP), а с адреса входа
    "m-dns-input": [("            sk.bind((u.addr, 0))\n            sk.connect(srv)\n", "            sk.connect(srv)\n")],
}
name = sys.argv[1]
t = open(F).read()
for old, new in M[name]:
    n = t.count(old)
    if n != 1:
        sys.exit(f"mutation {name}: anchor found {n} times: {old!r}")
    t = t.replace(old, new)
open(F, "w").write(t)
print(f"mutation {name}: applied {len(M[name])} change(s)")
