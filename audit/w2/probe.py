"""Клиент стенда Ф2 (своя сеть на хосте, туннель AmneziaWG). Три потока, строки в stdout:
  «t P s1 s2» — раз в 0,3 с новое TCP-соединение к S1 (за мёртвым выходом: ответ = утечка) и S2 («Напрямую»: связь);
  «t L n» / «t L DOWN why» / «t L NEW» — одно долгое TCP-соединение к S2:LP на весь прогон: сайт шлёт строку раз в
  0,5 с, клиент только читает (соединение, где первым говорит сервер); тишина 20 с — DOWN и новое соединение;
  UDP к S1:9 каждые 2 мс без записи (счётчик — в сети сайта: любой пакет к S1 — утечка).
    probe.py S1 S2 PORT LONGPORT SECONDS"""
import socket
import sys
import threading
import time

S1, S2, PORT, LP, DUR = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), float(sys.argv[5])
END = time.time() + DUR
lock = threading.Lock()


def out(s):
    with lock:
        print(f"{time.time():.2f} {s}", flush=True)


def hit(ip):
    s = socket.socket()
    s.settimeout(0.8)
    try:
        s.connect((ip, PORT))
        s.sendall(b"GET /x HTTP/1.0\r\n\r\n")
        got = b""
        while b"SITE-ANSWER" not in got:
            part = s.recv(4096)
            if not part:
                break
            got += part
        return "OK" if b"SITE-ANSWER" in got else ("ODD" if got else "EMPTY")
    except ConnectionRefusedError:
        return "REJ"
    except socket.timeout:
        return "TIMEOUT"
    except OSError as e:
        return "ERR" + str(e.errno)
    finally:
        s.close()


def probes():
    while time.time() < END:
        a, b = hit(S1), hit(S2)
        out(f"P {a} {b}")
        time.sleep(0.3)


def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setblocking(False)
    while time.time() < END:
        try:
            s.sendto(b"f2-udp", (S1, 9))
        except OSError:
            pass
        time.sleep(0.002)


def longconn():
    while time.time() < END:
        s = socket.socket()
        s.settimeout(5)
        try:
            s.connect((S2, LP))
        except OSError as e:
            out(f"L CONNFAIL {getattr(e, 'errno', e)}")
            s.close()
            time.sleep(2)
            continue
        out("L NEW")
        s.settimeout(20)
        buf = b""
        try:
            while time.time() < END:
                part = s.recv(4096)
                if not part:
                    out("L DOWN closed")
                    break
                buf += part
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    out(f"L {line.decode(errors='replace').strip()}")
        except socket.timeout:
            out("L DOWN silent20")
        except OSError as e:
            out(f"L DOWN err{getattr(e, 'errno', '')}")
        finally:
            s.close()


def uflow():
    # проверка Х: один сокет UDP к эху S2:LP+100 на весь прогон, раз в 0,25 с; строки «U ok» раз в 10 с и «U miss n»
    # при каждой новой серии потерь — поток, чья запись conntrack держит прежнюю подмену адреса, ответа больше не получит
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(0.25)
    n, miss, last_ok = 0, 0, 0.0
    while time.time() < END:
        n += 1
        try:
            u.sendto(str(n).encode(), (S2, LP + 100))
            u.recvfrom(64)
            if miss:
                out(f"U back after {miss}")
            miss = 0
            if time.time() - last_ok > 10:
                out("U ok")
                last_ok = time.time()
        except OSError:
            miss += 1
            if miss in (1, 20, 80, 240, 720):
                out(f"U miss {miss}")
        time.sleep(0.25)


for f in (probes, udp, longconn, uflow):
    threading.Thread(target=f, daemon=True).start()
while time.time() < END:
    time.sleep(1)
