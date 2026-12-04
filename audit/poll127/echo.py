"""Стенд части 2б: эхо UDP на SITE2:7 (в сети сайта)."""
import socket
import sys

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], 7))
while True:
    d, a = s.recvfrom(500)
    s.sendto(d, a)
