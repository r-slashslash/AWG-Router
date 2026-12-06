"""Стенд части 4а: UDP на порт сервера AmneziaWG и на порт сервера WireGuard раз в 0,05 с (как рукопожатия клиентов) —
пакеты, дошедшие до входа, считает журнал ядра хоста. Порт WireGuard — из его конфига на диске, раз в секунду заново
(вход создаёт панель 1.27.0; порт меняется в сценарии).
    send.py <адрес хоста> <порт AmneziaWG> <секунд> [конфиг WireGuard]"""
import re
import socket
import sys
import time

host, port, dur = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
wgconf = sys.argv[4] if len(sys.argv) > 4 else "/opt/awg-router/awg-server/wg/awgw0.conf"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
end = time.time() + dur
n = w = 0
wp, at = None, 0.0
while time.time() < end:
    if time.time() - at > 1:
        at = time.time()
        try:
            m = re.search(r"^ListenPort\s*=\s*(\d+)", open(wgconf).read(), re.M)
            wp = int(m[1]) if m else None
        except OSError:
            wp = None
    for p in (port, wp):
        if not p:
            continue
        try:
            s.sendto(b"\x01" + bytes(147), (host, p))
            if p == port:
                n += 1
            else:
                w += 1
        except OSError:
            pass
    time.sleep(0.05)
print("sent", n, "wg", w)
