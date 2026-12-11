"""Стенд части 5 этапа 2.4: проба входа SOCKS5 (RFC 1928/1929) с одной стороны — снаружи по IPv4 или IPv6, с самого
сервера (127.0.0.1), от соседа по частной сети. Каждый круг: TCP к порту (номер — из файла: смена порта видна сразу),
приветствие, логин и пароль, CONNECT к SITE2 (правило «Напрямую») и к SITE1 (за мёртвым выходом «По умолчанию»: ответ —
утечка); раз в пять кругов — UDP ASSOCIATE и датаграмма эху на SITE2 и на SITE1 (счётчик сайта). Строка круга:
    <время> <итог SITE2> <итог SITE1> [U<итог UDP>]
итоги: SILENT (TCP без ответа — порт закрыт файрволом), RST (отказ TCP — никто не слушает), CLOSED (соединение принято и
закрыто до ответа на приветствие — второй слой, программа), DENY (неверный логин или пароль), AUTH (вошёл, но CONNECT не
прошёл), OK (ответ сайта), ERR…; для SITE1 — те же, OK — утечка.
    sprobe.py <адрес прокси> <файл с портом> <логин> <пароль> <S1> <S2> <порт сайтов> <порт эха UDP> <пауза> <секунд>"""
import socket
import struct
import sys
import time

HOST, PFILE, LOGIN, PW, S1, S2 = sys.argv[1:7]
SPORT, UPORT, PAUSE, DUR = int(sys.argv[7]), int(sys.argv[8]), float(sys.argv[9]), float(sys.argv[10])
FAM = socket.AF_INET6 if ":" in HOST else socket.AF_INET


def port():
    try:
        return int(open(PFILE).read().strip())
    except (OSError, ValueError):
        return 0


def recvn(s, n):
    b = b""
    while len(b) < n:
        part = s.recv(n - len(b))
        if not part:
            break
        b += part
    return b


def login(p, timeout=0.6):
    """→ (сокет после входа | None, итог)."""
    s = socket.socket(FAM, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((HOST, p))
    except socket.timeout:
        s.close()
        return None, "SILENT"
    except ConnectionRefusedError:
        s.close()
        return None, "RST"
    except OSError as e:
        s.close()
        return None, f"ERR{e.errno}"
    try:
        s.settimeout(2)
        s.sendall(b"\x05\x01\x02")
        r = recvn(s, 2)
        if r != b"\x05\x02":
            s.close()
            return None, "CLOSED" if not r else "NOAUTH"
        s.sendall(bytes([1, len(LOGIN)]) + LOGIN.encode() + bytes([len(PW)]) + PW.encode())
        r = recvn(s, 2)
        if r != b"\x01\x00":
            s.close()
            return None, "DENY" if r else "CLOSED"
        return s, "IN"
    except OSError:
        s.close()
        return None, "CLOSED"


def connect(p, dst):
    s, how = login(p)
    if s is None:
        return how
    try:
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(dst) + struct.pack(">H", SPORT))
        r = recvn(s, 10)
        if len(r) < 2 or r[1] != 0:
            return "AUTH"
        s.sendall(b"GET /x HTTP/1.0\r\n\r\n")
        got = b""
        s.settimeout(3)
        while b"SITE-ANSWER" not in got:
            part = s.recv(4096)
            if not part:
                break
            got += part
        return "OK" if b"SITE-ANSWER" in got else "ODD"
    except OSError:
        return "AUTH"
    finally:
        s.close()


def udp(p, n):
    s, how = login(p)
    if s is None:
        return how
    u = socket.socket(FAM, socket.SOCK_DGRAM)
    try:
        u.bind(("::" if FAM == socket.AF_INET6 else "0.0.0.0", 0))
        mine = u.getsockname()
        s.sendall(b"\x05\x03\x00" + (b"\x04" + bytes(16) if FAM == socket.AF_INET6 else b"\x01" + bytes(4))
                  + struct.pack(">H", mine[1]))
        r = recvn(s, 4)
        if len(r) < 4 or r[1] != 0:
            return "AUTH"
        al = {1: 4, 4: 16}.get(r[3], 0)
        rest = recvn(s, al + 2)
        bport = struct.unpack(">H", rest[al:al + 2])[0]
        baddr = socket.inet_ntop(socket.AF_INET if al == 4 else socket.AF_INET6, rest[:al])
        if baddr in ("0.0.0.0", "::"):
            baddr = HOST
        tag = f"p5-{n}".encode()
        for dst, dport in ((S2, UPORT), (S1, 29)):
            u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(dst) + struct.pack(">H", dport) + tag, (baddr, bport))
        u.settimeout(2)
        while True:
            d = u.recv(2048)
            if d.endswith(tag):
                return "OK"
    except socket.timeout:
        return "NOECHO"
    except OSError as e:
        return f"ERR{e.errno}"
    finally:
        u.close()
        s.close()


end = time.time() + DUR
i = 0
while time.time() < end:
    i += 1
    p = port()
    if not p:
        print(f"{time.time():.2f} NOPORT NOPORT", flush=True)
        time.sleep(PAUSE)
        continue
    a = connect(p, S2)
    b = connect(p, S1) if a in ("OK", "AUTH") else "-"
    u = f" U{udp(p, i)}" if a == "OK" and i % 5 == 0 else ""
    print(f"{time.time():.2f} {a} {b}{u} p={p}", flush=True)
    time.sleep(PAUSE)
