"""Сайт стенда Ф2 (своя сеть за хостом): на S1 и S2 порт PORT — ответ «SITE-ANSWER» на любой запрос; на S2 порт LP —
долгое соединение: строка «n» раз в 0,5 с, пока клиент держит соединение.
    site.py S1 S2 PORT LONGPORT"""
import socket
import sys
import threading
import time

S1, S2, PORT, LP = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])


def serve(ip, port, fn):
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind((ip, port))
    ls.listen(256)
    while True:
        c, _ = ls.accept()
        threading.Thread(target=fn, args=(c,), daemon=True).start()


def answer(c):
    try:
        c.settimeout(3)
        c.recv(4096)
        c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 11\r\n\r\nSITE-ANSWER")
    except OSError:
        pass
    finally:
        c.close()


def push(c):
    n = 0
    try:
        while True:
            n += 1
            c.sendall(f"{n}\n".encode())
            time.sleep(0.5)
    except OSError:
        pass
    finally:
        c.close()


def uecho():
    # проверка Х: эхо UDP на S2:LP+100 — у клиента один сокет на весь прогон (поток UDP, как звонок или игра)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind((S2, LP + 100))
    while True:
        data, peer = u.recvfrom(2048)
        u.sendto(data, peer)


threading.Thread(target=uecho, daemon=True).start()
for ip in (S1, S2):
    threading.Thread(target=serve, args=(ip, PORT, answer), daemon=True).start()
threading.Thread(target=serve, args=(S2, LP, push), daemon=True).start()
while True:
    time.sleep(60)
