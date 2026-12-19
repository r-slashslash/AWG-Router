"""Клиент стенда (своя сеть на хосте, туннель AmneziaWG): раз в 0,3 с — запрос к SITE1 (за мёртвым выходом:
ответ = утечка) и SITE2 (правило «Напрямую»: ответ = клиент работает). Строка: время, site1, site2."""
import socket
import sys
import time

S1, S2, PORT, DUR = sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4])


def hit(ip):
    s = socket.socket()
    s.settimeout(0.8)
    try:
        s.connect((ip, PORT))
        s.sendall(b"GET /x HTTP/1.0\r\n\r\n")
        got = b""
        while b"SITE-ANSWER" not in got:          # заголовки и тело приходят разными кусками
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


end = time.time() + DUR
while time.time() < end:
    a, b = hit(S1), hit(S2)
    print(f"{time.time():.2f} {a} {b}", flush=True)
    time.sleep(0.3)
