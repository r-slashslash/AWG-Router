"""Клиент стенда части 3г (в своей сети, туннель AmneziaWG): строки «время вид итог …» в stdout.
  T — раз в 0,3 с новое соединение к <адрес>:8088 (N — к :80 с именем сайта, путь — по правилу по сайтам);
  L — одно долгое соединение к :7200 на весь прогон: NEW <адрес, которым нас видит сайт>, потом как кончилось (RST, CLOSED) или
      SILENT — 20 с ни байта, хотя сайт шлёт каждые 0,5 с (зависло); NOCONN — не открылось; M — то же к :80 по имени сайта;
  U — один сокет UDP на весь прогон, эхо раз в 0,25 с: OK <адрес> | MISS <подряд>;
  B — закачка 20 Мбит/с: раз в 5 с — сколько Мбит/с; обрыв — снова.
    sxprobe.py <виды: TNLMUB> <адрес> <имя сайта или -> <секунд>"""
import socket
import sys
import threading
import time

KINDS, IP, NAME, DUR = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4])
END = time.time() + DUR
lock = threading.Lock()


def out(s):
    with lock:
        print(f"{time.time():.2f} {s}", flush=True)


def hit(port, name):
    s = socket.socket()
    s.settimeout(1.5)
    try:
        s.connect((IP, port))
        s.sendall(f"GET /x HTTP/1.1\r\nHost: {name}\r\n\r\n".encode())
        got = b""
        while b"END" not in got:
            part = s.recv(4096)
            if not part:
                break
            got += part
        return "OK " + got.split(b"PEER ")[1].split()[0].decode() if b"END" in got else "EMPTY -"
    except ConnectionRefusedError:
        return "REJ -"
    except ConnectionResetError:
        return "RST -"
    except socket.timeout:
        return "TIMEOUT -"
    except OSError as e:
        return f"ERR{e.errno} -"
    finally:
        s.close()


def short(kind, port, name):
    while time.time() < END:
        out(f"{kind} {hit(port, name)}")
        time.sleep(0.3)


def longconn(kind, port, hello):
    while time.time() < END:
        s = socket.socket()
        s.settimeout(5)
        buf = b""
        try:
            s.connect((IP, port))
            if hello:
                s.sendall(hello)
            while True:
                part = s.recv(4096)
                if not part:
                    out(f"{kind} {'CLOSED' if buf is None else 'NOCONN'}")
                    break
                if buf is not None:
                    buf += part
                    if b"\n" in buf:
                        out(f"{kind} NEW " + buf.split(b"\n")[0].decode().split()[-1])
                        buf = None
                        s.settimeout(20)
        except socket.timeout:
            out(f"{kind} {'SILENT' if buf is None else 'NOCONN'}")
        except ConnectionResetError:
            out(f"{kind} {'RST' if buf is None else 'NOCONN'}")
        except OSError as e:
            out(f"{kind} FAIL{e.errno}")
        finally:
            s.close()
        time.sleep(1)


def udp():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(0.25)
    miss, last = 0, None
    n = 0
    while time.time() < END:
        n += 1
        try:
            u.sendto(str(n).encode(), (IP, 7300))
            who = u.recvfrom(2048)[0].split(b"|")[1].decode()
            if miss or who != last or n % 40 == 0:
                out(f"U OK {who} after {miss}")
            miss, last = 0, who
        except OSError:
            miss += 1
            if miss in (1, 4, 20, 80, 240, 720) or miss % 1000 == 0:
                out(f"U MISS {miss}")
        time.sleep(0.25)


def bulk():
    while time.time() < END:
        s = socket.socket()
        s.settimeout(5)
        why = "CLOSED"
        try:
            s.connect((IP, 7201))
            t, got = time.time(), 0
            while True:
                d = s.recv(262144)
                if not d:
                    break
                got += len(d)
                if time.time() - t >= 5:
                    out(f"B {got * 8 / 1e6 / (time.time() - t):.1f}")
                    t, got = time.time(), 0
        except socket.timeout:
            why = "SILENT"
        except OSError as e:
            why = f"ERR{e.errno}"
        finally:
            s.close()
        out(f"B END {why}")
        time.sleep(1)


jobs = {"T": lambda: short("T", 8088, "x"), "N": lambda: short("N", 80, NAME), "L": lambda: longconn("L", 7200, b""), "M": lambda: longconn("M", 80, f"GET /push HTTP/1.1\r\nHost: {NAME}\r\n\r\n".encode()), "U": udp, "B": bulk}
for k in KINDS:
    threading.Thread(target=jobs[k], daemon=True).start()
while time.time() < END:
    time.sleep(1)
