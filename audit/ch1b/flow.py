"""Проверка Ч, часть 1б: поток и SYN клиента (в его сети).

    flow.py udp <адрес> <порт> <секунд> <журнал>   — один сокет UDP весь прогон, пакет раз в 2 мс; раз в 0,5 с строка
                                                     «<время> U sent=<n> got=<n> from=<адрес:число,…>» (эхо сайта пишет,
                                                     с какого адреса пришёл пакет: адрес выхода, клиента или хоста)
    flow.py syn <адрес> <порт> <секунд> <журнал>   — новое соединение TCP раз в 50 мс (срок 0,3 с); строка на каждое
                                                     удавшееся: «<время> S ok <ответ сайта>», раз в 0,5 с — «<время> S n=<попыток>»"""
import socket
import sys
import time


def udp(dst, port, secs, log):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setblocking(False)
    end, nxt, mark = time.time() + secs, time.time(), time.time() + 0.5
    sent, got, frm = 0, 0, {}
    while time.time() < end:
        now = time.time()
        if now >= nxt:
            try:
                s.sendto(str(sent).encode(), (dst, port))
                sent += 1
            except OSError:
                pass
            nxt += 0.002
        while True:
            try:
                d = s.recv(2048).decode(errors="replace")
            except (BlockingIOError, OSError):
                break
            got += 1
            p = d.split()
            a = p[3] if len(p) > 3 and p[2] == "from" else "?"
            frm[a] = frm.get(a, 0) + 1
        if now >= mark:
            log.write(f"{now:.3f} U sent={sent} got={got} from=" + ",".join(f"{k}:{v}" for k, v in sorted(frm.items())) + "\n")
            sent, got, frm, mark = 0, 0, {}, mark + 0.5
        time.sleep(0.0005)


def syn(dst, port, secs, log):
    end, mark, n = time.time() + secs, time.time() + 0.5, 0
    while time.time() < end:
        t = time.time()
        n += 1
        c = socket.socket()
        c.settimeout(0.3)
        try:
            c.connect((dst, port))
            c.settimeout(0.5)
            log.write(f"{t:.3f} S ok {c.recv(200).decode(errors='replace')}\n")
        except OSError:
            pass
        finally:
            c.close()
        if time.time() >= mark:
            log.write(f"{time.time():.3f} S n={n}\n")
            n, mark = 0, mark + 0.5
        time.sleep(max(0.0, t + 0.05 - time.time()))


if __name__ == "__main__":
    kind, dst, port, secs, out = sys.argv[1:6]
    with open(out, "a", buffering=1) as f:
        (udp if kind == "udp" else syn)(dst, int(port), float(secs), f)
