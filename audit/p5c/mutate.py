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
    # часть 5в2. Н17: кончилась связка — уходит сопоставление, по которому датаграммы шли последними (а не дольше всех без дела)
    "m-n17": [("self._drop_bind(min(g.binds.values(), key=lambda b: b.seen))",
               "self._drop_bind(max(g.binds.values(), key=lambda b: b.seen))")],
    # Н18: адрес назначения датаграмм не спрашивается — ответ с адреса, который выберет ядро
    "m-n18": [("            _want_pktinfo(sk)\n", "")],
    # Н19: публичных адресов в ответе на UDP ASSOCIATE нет — нули
    "m-n19": [("bnd = bnd_for(lip, s.ip, self.conf.own, self.conf.public)", "bnd = bnd_for(lip, s.ip, self.conf.own)")],
    # Н20: всего полно — отказ новым (как до 5в2), и предела /48 нет
    "m-n20-evict": [("                    or (self.pre_total >= PRE_TOTAL and not self._evict())):",
                     "                    or self.pre_total >= PRE_TOTAL):")],
    "m-n20-48": [("                    or (net != key and len(self.pre_net.get(net, ())) >= PRE_PER_NET)\n", "")],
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
