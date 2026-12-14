"""Пользователь SOCKS5 стенда (проверка Ч, часть 2а5; своя сеть usx на хосте): раз в 0,2 с — новое соединение к порту входа
SOCKS5 на адресе хоста, приветствие (только логин и пароль), логин, CONNECT к SITE (S2 — «Напрямую»: ответ = пользователь
работает; S1 — за мёртвым выходом: ответ = утечка) и HTTP-запрос. Два потока: S1 и S2. Строка: время начала попытки, итог S1,
итог S2 («-» у чужой цели), стадия. Итог — OK (ответ сайта) или стадия, до которой дошло: SILENT (TCP без ответа — файрвол),
REJ (сброс — никто не слушает), CLOSED (соединение принято и закрыто без ответа на приветствие), GREET (ответ на приветствие не
«логин и пароль»), AUTHFAIL, AUTHTO, CONNFAIL<код>, CONNTO, EMPTY, ODD, ERR<errno>. Адрес, порт, логин и пароль — из файла JSON
(перечитывается каждую попытку: смена порта или пароля стендом)."""
import json
import socket
import struct
import sys
import threading
import time

CONF, S1, S2, SPORT, DUR = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), float(sys.argv[5])
LOCK = threading.Lock()


def conf():
    try:
        return json.load(open(CONF))
    except (OSError, ValueError):
        return None


def recvn(s, n):
    got = b""
    while len(got) < n:
        part = s.recv(n - len(got))
        if not part:
            break
        got += part
    return got


def attempt(target):
    c = conf()
    if not c:
        return "NOCONF"
    s = socket.socket()
    s.settimeout(1.0)
    try:
        try:
            s.connect((c["host"], int(c["port"])))
        except socket.timeout:
            return "SILENT"
        except ConnectionRefusedError:
            return "REJ"
        s.settimeout(1.5)
        try:
            s.sendall(b"\x05\x01\x02")
            g = recvn(s, 2)
        except socket.timeout:
            return "CLOSED-TO"
        except OSError:
            return "CLOSED"
        if len(g) < 2:
            return "CLOSED"
        if g != b"\x05\x02":
            return "GREET"
        u, p = c["login"].encode(), c["password"].encode()
        try:
            s.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
            a = recvn(s, 2)
        except socket.timeout:
            return "AUTHTO"
        if len(a) < 2 or a[1] != 0:
            return "AUTHFAIL"
        try:
            s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(target) + struct.pack("!H", SPORT))
            r = recvn(s, 10)
        except socket.timeout:
            return "CONNTO"
        if len(r) < 2:
            return "CONNEOF"
        if r[1] != 0:
            return f"CONNFAIL{r[1]}"
        try:
            s.sendall(b"GET /x HTTP/1.0\r\n\r\n")
            got = b""
            while b"SITE-ANSWER" not in got:
                part = s.recv(4096)
                if not part:
                    break
                got += part
        except socket.timeout:
            return "HTTPTO"
        return "OK" if b"SITE-ANSWER" in got else ("ODD" if got else "EMPTY")
    except OSError as e:
        return "ERR" + str(e.errno)
    finally:
        s.close()


def loop(target, first):
    end = time.time() + DUR
    while time.time() < end:
        t = time.time()
        r = attempt(target)
        line = f"{t:.2f} {r} - {r}" if first else f"{t:.2f} - {r} {r}"
        with LOCK:
            print(line, flush=True)
        time.sleep(0.2)


th = [threading.Thread(target=loop, args=(S1, True), daemon=True), threading.Thread(target=loop, args=(S2, False), daemon=True)]
for x in th:
    x.start()
for x in th:
    x.join()
