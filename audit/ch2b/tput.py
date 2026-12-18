"""Проверка Ч, часть 2б: замер скорости по TCP с рядом по 50 мс.

  tput.py serve IP PORT                       — «сайт»: на «D N» шлёт N секунд, на «U N» принимает и отвечает рядом
  tput.py get D|U SECS IP PORT [HOST SPORT LOGIN PW] — клиент (через SOCKS5, если задан вход); печатает JSON:
      {"mbit": среднее за SECS, "series": [байт за каждые 50 мс], "err": …}
Ряд считается от первого байта: «без лимита на миг» видно как всплеск в ряду, обрыв — как нули.
"""
import json
import socket
import struct
import sys
import threading
import time

STEP = 0.05
CHUNK = b"\0" * 65536


def series_add(ser, t0, n):
    i = int((time.monotonic() - t0) / STEP)
    while len(ser) <= i:
        ser.append(0)
    ser[i] += n


def handle(c):
    try:
        c.settimeout(30)
        head = b""
        while not head.endswith(b"\n") and len(head) < 32:
            b = c.recv(1)
            if not b:
                return
            head += b
        mode, secs = head.decode().split()
        secs = float(secs)
        if mode == "D":
            end = time.monotonic() + secs
            while time.monotonic() < end:
                c.sendall(CHUNK)
        else:
            ser, t0 = [], None
            c.settimeout(secs + 10)
            while True:
                b = c.recv(65536)
                if not b:
                    break
                if t0 is None:
                    t0 = time.monotonic()
                series_add(ser, t0, len(b))
            c.sendall((json.dumps({"series": ser}) + "\n").encode())
    except OSError:
        pass
    finally:
        c.close()


def serve(ip, port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, port))
    s.listen(64)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


def connect(ip, port, socks):
    if not socks:
        return socket.create_connection((ip, port), timeout=10)
    host, sport, login, pw = socks
    s = socket.create_connection((host, int(sport)), timeout=10)
    s.sendall(b"\x05\x01\x02")
    if s.recv(2) != b"\x05\x02":
        raise OSError("socks: no auth")
    s.sendall(bytes([1, len(login)]) + login.encode() + bytes([len(pw)]) + pw.encode())
    if s.recv(2) != b"\x01\x00":
        raise OSError("socks: auth failed")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(ip) + struct.pack(">H", port))
    r = b""
    while len(r) < 10:
        part = s.recv(10 - len(r))
        if not part:
            break
        r += part
    if len(r) < 2 or r[1] != 0:
        raise OSError(f"socks: refused {r[1:2].hex()}")
    return s


def get(mode, secs, ip, port, socks):
    out = {"mbit": 0.0, "series": [], "err": None}
    try:
        s = connect(ip, port, socks)
        s.settimeout(secs + 15)
        s.sendall(f"{mode} {secs}\n".encode())
        if mode == "D":
            ser, t0, total = [], None, 0
            while True:
                b = s.recv(65536)
                if not b:
                    break
                if t0 is None:
                    t0 = time.monotonic()
                total += len(b)
                series_add(ser, t0, len(b))
            out["series"] = ser
            out["mbit"] = round(total * 8 / secs / 1e6, 2)
        else:
            end = time.monotonic() + secs
            while time.monotonic() < end:
                s.sendall(CHUNK)
            s.shutdown(socket.SHUT_WR)
            buf = b""
            while not buf.endswith(b"\n"):
                b = s.recv(65536)
                if not b:
                    break
                buf += b
            ser = json.loads(buf.decode())["series"]
            out["series"] = ser
            out["mbit"] = round(sum(ser) * 8 / secs / 1e6, 2)
        s.close()
    except (OSError, ValueError) as e:
        out["err"] = str(e)
    print(json.dumps(out))


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve(sys.argv[2], int(sys.argv[3]))
    else:
        get(sys.argv[2], float(sys.argv[3]), sys.argv[4], int(sys.argv[5]), sys.argv[6:10])
