"""Стенд части 2б: UDP на порт сервера AmneziaWG раз в 0,05 с (как рукопожатия клиентов) — пакеты считает журнал ядра хоста."""
import socket
import sys
import time

host, port, dur = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
end = time.time() + dur
n = 0
while time.time() < end:
    try:
        s.sendto(b"\x01" + bytes(147), (host, port))
        n += 1
    except OSError:
        pass
    time.sleep(0.05)
print("sent", n)
