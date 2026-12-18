"""Много открытых соединений, которые просто стоят (как у телефонов и приложений).   hold.py srv <адрес> <порт>  |  hold.py cli <адрес> <порт> <сколько> <в секунду> <держать до, с>"""
import collections
import errno
import select
import socket
import struct
import sys
import time

if sys.argv[1] == "srv":
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((sys.argv[2], int(sys.argv[3])))
    s.listen(4096)
    keep = []
    while True:
        keep.append(s.accept()[0])
        if len(keep) > 20000:
            del keep[:10000]
ip, port, n, rate, secs = sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), float(sys.argv[5]), float(sys.argv[6])
t0, ss, p = time.time(), {}, select.poll()
ok, bad, at = 0, collections.Counter(), []
while (a := time.time() - t0) < secs:
    while len(at) < min(n, a * rate):
        c = socket.socket()
        c.setblocking(False)
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        e = c.connect_ex((ip, port))
        at.append(a)
        if e not in (0, errno.EINPROGRESS):
            bad[errno.errorcode.get(e, e)] += 1
            continue
        ss[c.fileno()] = c
        p.register(c, select.POLLOUT)
    for fd, _ in p.poll(20):
        p.unregister(fd)
        e = ss[fd].getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        if e:
            bad[errno.errorcode.get(e, e)] += 1
            ss.pop(fd).close()
        else:
            ok += 1
print(f"asked to open {len(at)} and hold: opened {ok}, errors {dict(bad)}, still waiting {len(at) - ok - sum(bad.values())}")
for c in ss.values():
    c.close()
