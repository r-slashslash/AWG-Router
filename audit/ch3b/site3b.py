#!/usr/bin/env python3
"""ВРЕМЕННЫЙ стенд проверки Ч, часть 3б: сайт в сети usite. site3b.py <журнал> <ip>…  TCP 8095: клиент шлёт строку с меткой, сайт отвечает
«SRC <адрес>» и шлёт поток (метка BULK… — 1 МБ/с, иначе 40 байт раз в 20 мс); UDP 8096: ответ теми же байтами; журнал — по (сайт, метка,
адрес отправителя): первый и последний пакет, число. Удалить с веткой audit-tmp-ch3b-net."""
import json, os, socket, sys, threading, time
logp, ips = sys.argv[1], sys.argv[2:]
L, seen, lines = threading.Lock(), {}, open(logp, "a", buffering=1)


def note(kind, ip, tag, src, n=1):
    now = time.time()
    with L:
        r = seen.setdefault(f"{kind} {ip} {tag} {src}", [now, now, 0])
        r[1] = now
        r[2] += n


def one(c, a, ip):
    tag = "-"
    try:
        c.settimeout(10)
        b = b""
        while not b.endswith(b"\n") and len(b) < 100:
            x = c.recv(1)
            if not x:
                break
            b += x
        tag = (b.decode("latin-1").split() or ["-"])[0]
        note("conn", ip, tag, a[0])
        lines.write(f"{time.time():.3f} CONN {ip} {tag} {a[0]}\n")
        c.sendall(f"SRC {a[0]}\n".encode())
        if tag.startswith("try"):
            c.close()
            return
        buf = b"x" * (20480 if tag.startswith("BULK") else 40)
        while True:
            c.sendall(buf)
            note("tcp", ip, tag, a[0], len(buf))
            time.sleep(0.02)
    except OSError as e:
        lines.write(f"{time.time():.3f} END {ip} {tag} {a[0]} {type(e).__name__}\n")


def tcp(ip):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, 8095))
    s.listen(4096)
    while True:
        c, a = s.accept()
        threading.Thread(target=one, args=(c, a, ip), daemon=True).start()


def udp(ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 8096))
    while True:
        d, a = s.recvfrom(2048)
        note("udp", ip, d.split(b" ")[0].decode("latin-1")[:30], a[0])
        s.sendto(d, a)


for i in ips:
    threading.Thread(target=tcp, args=(i,), daemon=True).start()
    threading.Thread(target=udp, args=(i,), daemon=True).start()
while True:
    time.sleep(0.25)
    with L:
        t = json.dumps(seen)
    with open(logp + ".json.tmp", "w") as f:
        f.write(t)
    os.replace(logp + ".json.tmp", logp + ".json")
