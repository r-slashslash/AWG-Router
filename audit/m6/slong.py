"""Стенд части 5 этапа 2.4: одно долгое соединение через вход SOCKS5 — вход, CONNECT к SITE2, дальше только ждать конца.
Печатает «UP <время>» и «CUT <время> <как>» (eof — закрыто, rst — сброс) или «FAIL <итог>».
    slong.py <адрес прокси> <порт> <логин> <пароль> <сайт> <порт сайта> <секунд>"""
import socket
import struct
import sys
import time

host, port, login, pw, dst, dport, secs = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5], \
    int(sys.argv[6]), float(sys.argv[7])
s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(5)
try:
    s.connect((host, port))
    s.sendall(b"\x05\x01\x02")
    assert s.recv(2) == b"\x05\x02"
    s.sendall(bytes([1, len(login)]) + login.encode() + bytes([len(pw)]) + pw.encode())
    assert s.recv(2) == b"\x01\x00"
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(dst) + struct.pack(">H", dport))
    r = s.recv(10)
    assert len(r) >= 2 and r[1] == 0, r
except (OSError, AssertionError) as e:
    print(f"FAIL {e!r}", flush=True)
    sys.exit(1)
print(f"UP {time.time():.2f}", flush=True)
s.settimeout(secs)
try:
    d = s.recv(1)
    print(f"CUT {time.time():.2f} {'eof' if not d else 'data'}", flush=True)
except ConnectionResetError:
    print(f"CUT {time.time():.2f} rst", flush=True)
except socket.timeout:
    print(f"ALIVE {time.time():.2f}", flush=True)
except OSError as e:
    print(f"CUT {time.time():.2f} err{e.errno}", flush=True)
