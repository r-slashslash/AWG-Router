"""«DNS на сервере» стенда: отвечает на зону сам, остальное пересылает на настоящий 8.8.8.8; каждое имя — в журнал."""
import socket, struct, sys, threading

ip, log, zone = sys.argv[1], sys.argv[2], dict(a.split("=", 1) for a in sys.argv[3:])


def qname(q):
    out, i = [], 12
    while q[i]:
        out.append(q[i + 1:i + 1 + q[i]].decode(errors="replace")); i += q[i] + 1
    return ".".join(out).lower(), struct.unpack("!H", q[i + 1:i + 3])[0], i + 5


s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((ip, 53))


def handle(q, a):
    try:
        name, qt, end = qname(q)
        with open(log, "a") as f:
            f.write(f"{name} {qt}\n")
        if name in zone:
            ans = q[:2] + b"\x81\x80" + q[4:6] + (b"\x00\x01" if qt == 1 else b"\x00\x00") + b"\x00\x00\x00\x00" + q[12:end]
            if qt == 1:
                ans += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(zone[name])
            s.sendto(ans, a)
            return
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(4)
        u.sendto(q, ("8.8.8.8", 53)); s.sendto(u.recvfrom(4096)[0], a); u.close()
    except Exception as e:  # noqa: BLE001
        print("dnsfwd:", e, flush=True)


while True:
    q, a = s.recvfrom(4096)
    threading.Thread(target=handle, args=(q, a), daemon=True).start()
