"""Стенд части 4а: эхо UDP на SITE2:<порт> (в сети сайта; 7 — клиент AmneziaWG, 8 — клиент WireGuard)."""
import socket
import sys

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 7))
while True:
    d, a = s.recvfrom(500)
    s.sendto(d, a)
