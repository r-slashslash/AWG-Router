"""Стенд части 6в этапа 2.4: один запрос DNS по UDP, повтор через 1 и 2 с (как устройство).

    dq.py <сервер> <имя> [тип]  →  «RCn ANm t=<с>» или «NOANS t=<с>»"""
import random
import socket
import struct
import sys
import time

srv, name = sys.argv[1], sys.argv[2]
qt = int(sys.argv[3]) if len(sys.argv) > 3 else 1
q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack("!HH", qt, 1)
qid = random.randint(0, 65535)
pkt = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
t0 = time.time()
for wait in (1, 2, 3):
    s.sendto(pkt, (srv, 53))
    s.settimeout(wait)
    try:
        while True:
            d = s.recv(1500)
            if len(d) >= 12 and struct.unpack("!H", d[:2])[0] == qid:
                print(f"RC{d[3] & 15} AN{struct.unpack('!H', d[6:8])[0]} t={time.time() - t0:.2f}")
                sys.exit(0)
    except socket.timeout:
        continue
print(f"NOANS t={time.time() - t0:.2f}")
