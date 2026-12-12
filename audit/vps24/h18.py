"""Стенд части 6 этапа 2.4: Н18 на настоящем сервере — ответ UDP через прокси должен прийти с того адреса, к которому клиент
подключился (у тестового VPS — основной IPv6, второй IPv6 из той же /64 «устаревшим», preferred_lft 0, и IPv4). Клиент — сеть
«интернет» стенда (uout: 192.0.2.2, 2001:db8:e2e::2): без Н18 ядро ответило бы с адреса своего интерфейса к нему
(192.0.2.1, 2001:db8:e2e::1), и hev, sing-box, Xray такой ответ отбрасывают. Адрес не печатается — только да/нет.
    h18.py <адрес прокси> <порт> <логин> <пароль> <метка> [раз]"""
import socket
import struct
import sys

HOST, PORT, LOGIN, PW, LABEL = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
N = int(sys.argv[6]) if len(sys.argv) > 6 else 6
S2, UPORT = "203.0.113.81", 17
FAM = socket.AF_INET6 if ":" in HOST else socket.AF_INET


def norm(a):
    return socket.inet_ntop(FAM, socket.inet_pton(FAM, a.split("%")[0]))


def recvn(s, n):
    b = b""
    while len(b) < n:
        part = s.recv(n - len(b))
        if not part:
            break
        b += part
    return b


s = socket.socket(FAM, socket.SOCK_STREAM)
s.settimeout(5)
out = []
try:
    s.connect((HOST, PORT))
    s.sendall(b"\x05\x01\x02")
    assert recvn(s, 2) == b"\x05\x02"
    s.sendall(bytes([1, len(LOGIN)]) + LOGIN.encode() + bytes([len(PW)]) + PW.encode())
    assert recvn(s, 2) == b"\x01\x00"
    s.sendall(b"\x05\x03\x00" + (b"\x04" + bytes(16) if FAM == socket.AF_INET6 else b"\x01" + bytes(4)) + b"\x00\x00")
    r = recvn(s, 4)
    assert len(r) == 4 and r[1] == 0, r
    al = {1: 4, 4: 16}[r[3]]
    rest = recvn(s, al + 2)
    baddr = socket.inet_ntop(socket.AF_INET if al == 4 else socket.AF_INET6, rest[:al])
    bport = struct.unpack(">H", rest[al:])[0]
    bnd_same = norm(baddr) == norm(HOST) if (":" in baddr) == (FAM == socket.AF_INET6) else False
    u = socket.socket(FAM, socket.SOCK_DGRAM)
    u.bind(("::" if FAM == socket.AF_INET6 else "0.0.0.0", 0))
    u.settimeout(2)
    got = same = other = 0
    for i in range(N):
        tag = f"h18-{LABEL}-{i}".encode()
        u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(S2) + struct.pack(">H", UPORT) + tag, (HOST, bport))
        try:
            while True:
                d, src = u.recvfrom(2048)
                if d.endswith(tag):
                    got += 1
                    if norm(src[0]) == norm(HOST):
                        same += 1
                    else:
                        other += 1
                    break
        except socket.timeout:
            pass
    ok = got == N and same == N
    print(f"RESULT h18 {LABEL}: {'PASS' if ok else 'FAIL'} BND is the address connected to: {'yes' if bnd_same else 'NO'}; "
          f"echoes {got}/{N}: from the address connected to {same}, from another address {other}", flush=True)
except Exception as e:  # noqa: BLE001 — стенд: любой сбой — строка итога
    print(f"RESULT h18 {LABEL}: FAIL {type(e).__name__} {e}", flush=True)
