"""Свой сервер DNS «в интернете» (часть 1а): DoT на 853 и обычный DNS на 53 (UDP) одного адреса, ответы разные — видно, кто ответил.
    dsrv.py <адрес> <crt> <key> <ответ DoT> <ответ 53> <файл режима> <журнал>
Режим (файл, читается на каждый запрос): «ok [мс]» — ответ через мс; «hang» — соединение есть, ответа нет; «sf» — SERVFAIL;
«reset» — обрыв вместо ответа; «notls» — TCP принят, TLS молчит (новые соединения). Строка журнала: время, dot|udp, адрес спросившего, имя.
Имя «*.slow.*» — ответ через 1 с; «*.dead.*» — никогда."""
import asyncio
import socket
import ssl
import struct
import sys
import time

IP, CRT, KEY, A1, A2, MODE, LOG = sys.argv[1:8]
log = open(LOG, "a", buffering=1)


def mode():
    try:
        p = open(MODE).read().split()
    except OSError:
        p = []
    return (p[0] if p else "ok", float(p[1]) / 1000 if len(p) > 1 else 0.0)


def name_of(q):
    out, i = [], 12
    while q[i]:
        out.append(q[i + 1:i + 1 + q[i]].decode("latin-1"))
        i += 1 + q[i]
    return ".".join(out).lower(), i + 5


def reply(q, a, rc=0):
    _, end = name_of(q)
    if rc or q[end - 4:end - 2] != b"\0\1":
        return q[:2] + struct.pack("!H", 0x8180 | rc) + struct.pack("!4H", 1, 0, 0, 0) + q[12:end]
    return q[:2] + b"\x81\x80" + struct.pack("!4H", 1, 1, 0, 0) + q[12:end] + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(a)


async def answer(q, a, kind, peer):
    n, _ = name_of(q)
    log.write(f"{time.time():.3f} {kind} {peer} {n or '.'}\n")
    m, d = mode()
    if m == "hang" or ".dead." in n:
        await asyncio.sleep(3600)
    if d or ".slow." in n:
        await asyncio.sleep(max(d, 1.0 if ".slow." in n else 0))
    if m == "reset":
        return None
    return reply(q, a, 2 if m == "sf" else 0)


async def dot(r, w):
    peer = w.get_extra_info("peername")[0]
    log.write(f"{time.time():.3f} conn {peer} -\n")
    try:
        while True:
            q = await r.readexactly(struct.unpack("!H", await r.readexactly(2))[0])
            m = await answer(q, A1, "dot", peer)
            if m is None:
                break
            w.write(struct.pack("!H", len(m)) + m)
            await w.drain()
    except (OSError, asyncio.IncompleteReadError):
        pass
    w.close()


class Udp(asyncio.DatagramProtocol):
    def connection_made(self, t):
        self.t = t

    def datagram_received(self, q, addr):
        async def go():
            m = await answer(q, A2, "udp", addr[0])
            if m:
                self.t.sendto(m, addr)
        asyncio.ensure_future(go())


async def front(r, w, inner):
    """Режим «notls»: соединение принято, рукопожатие TLS не начинается."""
    if mode()[0] == "notls":
        log.write(f"{time.time():.3f} conn-notls {w.get_extra_info('peername')[0]} -\n")
        await asyncio.sleep(3600)


async def main():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CRT, KEY)
    loop = asyncio.get_running_loop()

    async def accept():
        s = socket.create_server((IP, 853), backlog=512)
        s.setblocking(False)
        while True:
            c, a = await loop.sock_accept(s)
            c.setblocking(False)
            if mode()[0] == "notls":
                log.write(f"{time.time():.3f} conn-notls {a[0]} -\n")
                KEEP.append(c)
                continue

            async def serve(c=c):
                rd = asyncio.StreamReader()
                pr = asyncio.StreamReaderProtocol(rd)
                try:
                    t, _ = await loop.connect_accepted_socket(lambda: pr, c, ssl=ctx)
                except (OSError, ssl.SSLError):
                    return
                await dot(rd, asyncio.StreamWriter(t, pr, rd, loop))
            asyncio.ensure_future(serve())
    await loop.create_datagram_endpoint(Udp, local_addr=(IP, 53))

    async def tcp53(r, w):                  # обычный DNS по TCP (путь через выход SOCKS5 — только так)
        try:
            while True:
                q = await r.readexactly(struct.unpack("!H", await r.readexactly(2))[0])
                m = await answer(q, A2, "tcp", w.get_extra_info("peername")[0])
                if m is None:
                    break
                w.write(struct.pack("!H", len(m)) + m)
        except (OSError, asyncio.IncompleteReadError):
            pass
        w.close()
    await asyncio.start_server(tcp53, IP, 53)
    await accept()

KEEP = []
asyncio.run(main())
