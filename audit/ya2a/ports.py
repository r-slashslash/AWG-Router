"""Через сколько соединений к одному адресу ядро снова выдаёт тот же порт (и нет ли его среди последних N секунд)."""
import socket, os, time
s = socket.create_server(("127.0.0.1", 0), backlog=512); d = s.getsockname(); seen = {}; first = None; gaps = []
for k in range(30000):
    c = socket.socket(); c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0"); c.connect(d); p = c.getsockname()[1]; a, _ = s.accept(); a.close(); c.close()
    if p in seen:
        gaps.append(k - seen[p]); first = first or k
    seen[p] = k
gaps.sort(); print(os.uname().release, "первый повтор на соединении", first, "| расстояние между повторами: наименьшее", gaps[0], "среднее", sum(gaps) // len(gaps), "| разных портов", len(seen))
