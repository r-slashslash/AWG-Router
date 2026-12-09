"""Стенд части 6а этапа 2.3: скорость загрузки клиента через сервер (сайт → клиент), TCP.

    speed.py srv <адрес> <порт>                      — в сети сайта: на каждое соединение читает строку «секунд скорость»
                                                       (Мбит/с, 0 — сколько влезет) и шлёт данные столько секунд
    speed.py cli <адрес> <порт> <секунд> <скорость> <метка>  — в сети клиента: RESULT <метка> … Мбит/с"""
import socket
import sys
import threading
import time

if sys.argv[1] == "srv":
    addr, port = sys.argv[2], int(sys.argv[3])
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind((addr, port))
    ls.listen(16)
    buf = b"x" * 65536

    def serve(c):
        try:
            c.settimeout(5)
            line = b""
            while not line.endswith(b"\n"):
                d = c.recv(64)
                if not d:
                    return
                line += d
            secs, rate = (float(x) for x in line.split())
            c.settimeout(10)
            t0 = time.time()
            sent = 0
            while time.time() - t0 < secs:
                if rate > 0:
                    want = rate * 1e6 / 8 * (time.time() - t0)
                    if sent > want:
                        time.sleep(min(0.01, (sent - want) / (rate * 1e6 / 8)))
                        continue
                    sent += c.send(buf[:16384])
                else:
                    sent += c.send(buf)
        except OSError:
            pass
        finally:
            c.close()

    while True:
        c, _ = ls.accept()
        threading.Thread(target=serve, args=(c,), daemon=True).start()
else:
    addr, port, secs, rate, label = sys.argv[2], int(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5]), sys.argv[6]
    s = socket.create_connection((addr, port), timeout=10)
    s.sendall(f"{secs} {rate}\n".encode())
    got, t0, t1 = 0, None, None
    s.settimeout(15)
    try:
        while True:
            d = s.recv(262144)
            if not d:
                break
            now = time.time()
            if t0 is None:
                t0 = now
            got += len(d)
            t1 = now
    except OSError as e:
        print(f"RESULT {label}: error {type(e).__name__} after {got} bytes", flush=True)
    dt = (t1 - t0) if t0 and t1 and t1 > t0 else 0
    print(f"RESULT {label}: {got * 8 / dt / 1e6 if dt else 0:.2f} Mbit/s ({got / 1e6:.1f} MB in {dt:.1f} s)", flush=True)
