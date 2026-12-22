"""Стенд этапа 3.1, часть 6в: чужой в порт обратного выхода A — ни одного ответа.
    twjunk.py <адрес A> <порт> <H1 сервера B или ->
Шлёт с нового сокета (другой порт, ключа B нет): мусор, «начало рукопожатия» обычного WireGuard (148 байт с 01 00 00 00) и,
если дан H1, — такое же с первыми байтами AmneziaWG этого сервера; после каждого ждёт ответа 1,5 с.
Итог: «sent N replies R refused F» — отвечать не должен никто (refused — ICMP «порт закрыт»: на порту никого нет)."""
import os
import socket
import struct
import sys

host, port, h1 = sys.argv[1], int(sys.argv[2]), sys.argv[3]
packets = [os.urandom(64), os.urandom(200), b"\x01\x00\x00\x00" + os.urandom(144)]
if h1 != "-":
    packets.append(struct.pack("<I", int(h1) & 0xFFFFFFFF) + os.urandom(144))
sent = replies = refused = 0
for p in packets * 2:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.5)
    s.connect((host, port))
    try:
        s.send(p)
        sent += 1
        s.recv(2048)
        replies += 1
    except ConnectionRefusedError:
        refused += 1
    except socket.timeout:
        pass
    finally:
        s.close()
print(f"port {port}: sent {sent} replies {replies} refused {refused}")
