"""Стенд части 4а этапа 2.2 (основа — стенд части 2б этапа 2.1): клиент в своей сети — AmneziaWG (awg) или WireGuard (wg).
UDP к SITE1:<flood> раз в 0,02 с (за мёртвым выходом — дойти не должен ни один) и к SITE2:<echo> раз в 0,05 с (эхо:
«клиент работает»); TCP к SITE1:<port> раз в 0,25 с (ответ = утечка). Эха нет 0,5 с — клиент начинает заново, как новый
(конфиг из файла — и новый порт после его смены у сервера; новый свой порт: рукопожатие сразу, новая запись у NAT Docker).
Строки: время и ALIVE | DEAD | RESET | LEAK.
    fast.py S1 S2 port dur conf dev [awg|wg] [flood] [echo]"""
import random
import socket
import subprocess
import sys
import threading
import time

S1, S2, PORT, DUR, CONF, DEV = sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4]), sys.argv[5], sys.argv[6]
TOOL = sys.argv[7] if len(sys.argv) > 7 else "awg"
FLOOD = int(sys.argv[8]) if len(sys.argv) > 8 else 9
ECHO = int(sys.argv[9]) if len(sys.argv) > 9 else 7
END = time.time() + DUR
last = [0.0]


def say(s):
    print(f"{time.time():.3f} {s}", flush=True)


def flood():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 64)
    while time.time() < END:
        try:
            s.sendto(b"S1" + bytes(30), (S1, FLOOD))
        except OSError:
            pass
        time.sleep(0.02)


def echo():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 64)
    s.settimeout(0.05)
    alive, reset = False, 0.0
    while time.time() < END:
        try:
            s.sendto(b"S2" + bytes(30), (S2, ECHO))
        except OSError:
            pass
        try:
            s.recv(200)
            last[0] = time.time()
            if not alive:
                alive = True
                say("ALIVE")
        except OSError:
            pass
        now = time.time()
        if alive and now - last[0] > 0.3:
            alive = False
            say("DEAD")
        if not alive and now - last[0] > 0.5 and now - reset > 0.7:
            reset = now
            subprocess.run([TOOL, "setconf", DEV, CONF], capture_output=True)
            subprocess.run([TOOL, "set", DEV, "listen-port", str(random.randint(20000, 60000))], capture_output=True)
            say("RESET")
        time.sleep(0.05)


def tcp():
    while time.time() < END:
        s = socket.socket()
        s.settimeout(0.5)
        try:
            s.connect((S1, PORT))
            s.sendall(b"GET /x HTTP/1.0\r\n\r\n")
            got = b""
            while b"SITE-ANSWER" not in got:
                part = s.recv(4096)
                if not part:
                    break
                got += part
            if b"SITE-ANSWER" in got:
                say("LEAK")
        except OSError:
            pass
        finally:
            s.close()
        time.sleep(0.25)


for f in (flood, echo, tcp):
    threading.Thread(target=f, daemon=True).start()
while time.time() < END:
    time.sleep(1)
