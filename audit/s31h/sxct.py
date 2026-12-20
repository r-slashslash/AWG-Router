"""Записи conntrack этой сети с меткой выхода (0x20xx): «<вид>/<метка>/<nat|nonat>=сколько». Код разбора — app/ctflush.py ветки."""
import collections
import os
import socket
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "app"))
import ctflush  # noqa: E402

s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)
s.bind((0, 0))
c = collections.Counter()
for e in ctflush.dump(s):
    if e["mark"] & 0xFFFFFF00 == 0x2000:
        c[f"{ {6: 'tcp', 17: 'udp'}.get(e['proto'], e['proto']) }/{e['mark']:#x}/{'nonat' if e['rdst'] == e['src'] else 'nat'}"] += 1
print(" ".join(f"{k}={v}" for k, v in sorted(c.items())) or "none")
