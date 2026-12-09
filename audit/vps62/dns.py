"""Стенд части 3 (VPS): клиент спрашивает DNS раз в секунду у 77.88.8.8 (Яндекс; сеть России — правило «Напрямую»).
«DNS на сервере» перехватывает все запросы клиентов: ответ нашего посредника — REFUSED (RC5: выход «По умолчанию» лежит,
резерв «Блокировать»); RC0 с записями — запрос ушёл мимо перехвата к настоящему Яндексу. Строка: время, RCn ANm | NOANS."""
import random
import socket
import struct
import sys
import time

SRV, DUR = sys.argv[1], float(sys.argv[2])
END = time.time() + DUR
Q = b"".join(bytes([len(p)]) + p.encode() for p in ("ya", "ru")) + b"\0" + struct.pack("!HH", 1, 1)
while time.time() < END:
    qid = random.randint(0, 65535)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.9)
    try:
        s.sendto(struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + Q, (SRV, 53))
        while True:
            d = s.recv(1500)
            if len(d) >= 12 and struct.unpack("!H", d[:2])[0] == qid:
                print(f"{time.time():.3f} RC{d[3] & 15} AN{struct.unpack('!H', d[6:8])[0]}", flush=True)
                break
    except OSError:
        print(f"{time.time():.3f} NOANS", flush=True)
    finally:
        s.close()
    time.sleep(1)
