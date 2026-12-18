"""Клиент «как торрент»: <в секунду> пакетов UDP, каждый — новый сокет и новый порт сайта (никто не отвечает).   udpnew.py <адрес> <в секунду> <секунд>"""
import random
import socket
import sys
import time

ip, rate, secs = sys.argv[1], float(sys.argv[2]), float(sys.argv[3])
t0, n = time.time(), 0
while (a := time.time() - t0) < secs:
    while n < a * rate:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(b"d1:ad2:id20:", (ip, random.randrange(20000, 60000)))
        n += 1
    time.sleep(0.005)
print(f"udp: {n} new pairs at {rate:g}/s for {secs:g} s")
