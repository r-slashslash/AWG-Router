#!/usr/bin/env python3
"""ВРЕМЕННЫЙ стенд части 5в этапа 2.4: потоки UDP через туннель клиента SOCKS5 (hev-socks5-tunnel, sing-box) к эху сайта.

    uflow.py <куда> <порт> <метка> <с> <коротких> [<начать в unix-время>]

Один долгий поток (свой сокет, датаграмма раз в 0,2 с всё время) и столько коротких (каждый — одна датаграмма в начале и
тишина: программа туннеля закрывает его связку по своему сроку UDP). Все сокеты открываются в один миг — связки у входа
ждут первой датаграммы одновременно (как всплеск запросов имён браузера). Итог: доля ответов долгому потоку до конца
коротких и после — «после» без ответов значит, что конец чужой связки унёс его UDP.
"""
import socket
import sys
import time

dst, port, tag, secs, nshort = sys.argv[1], int(sys.argv[2]), sys.argv[3], float(sys.argv[4]), int(sys.argv[5])
at = float(sys.argv[6]) if len(sys.argv) > 6 else 0
if at:
    time.sleep(max(0.0, at - time.time()))
fam = socket.AF_INET6 if ":" in dst else socket.AF_INET
longs = socket.socket(fam, socket.SOCK_DGRAM)
longs.setblocking(False)
shorts = [socket.socket(fam, socket.SOCK_DGRAM) for _ in range(nshort)]
t0 = time.monotonic()
for i, s in enumerate(shorts):
    s.setblocking(False)
    s.sendto(f"{tag}s{i} x".encode(), (dst, port))
seq, sent, got, last = 0, {}, {}, 0.0
short_got = 0
while time.monotonic() - t0 < secs:
    now = time.monotonic() - t0
    if now - last >= 0.2:
        longs.sendto(f"{tag}L{seq} x".encode(), (dst, port))
        sent[seq] = now
        seq += 1
        last = now
    for s in [longs] + shorts:
        while True:
            try:
                d = s.recv(2048)
            except BlockingIOError:
                break
            w = d.split()[0].decode("latin-1") if d.strip() else ""
            if w.startswith(f"{tag}L"):
                try:
                    got[int(w[len(tag) + 1:])] = now
                except ValueError:
                    pass
            elif w.startswith(f"{tag}s"):
                short_got += 1
    time.sleep(0.02)
split = 8.0          # короткие кончаются за срок UDP туннеля (стенд ставит 4 с) — дальше смотрим только долгий
pre = [k for k, t in sent.items() if t < split]
post = [k for k, t in sent.items() if t >= split]
gpre = sum(1 for k in pre if k in got)
gpost = sum(1 for k in post if k in got)
last_ok = max((sent[k] for k in got), default=-1)
print(f"UFLOW {tag} long_before={gpre}/{len(pre)} long_after={gpost}/{len(post)} last_answer_at={last_ok:.1f}s "
      f"short={short_got}/{nshort} verdict={'OK' if post and gpost >= len(post) * 0.8 else 'DEAD' if post and gpost == 0 else 'PART'}")
