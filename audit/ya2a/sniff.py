"""Молчащие соединения: слушает awg0 и для каждого TCP клиента на 443/80 пишет, сколько прошло от открытия до первых байтов клиента и какое в них имя. python3 sniff.py <интерфейс> <код>; итог — по SIGTERM."""
import json, signal, socket, struct, sys, time
sys.path.insert(0, sys.argv[2]); from app import sniproxy as S
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)); s.setsockopt(socket.SOL_SOCKET, 33, 64 << 20); s.bind((sys.argv[1], 0)); F = {}
def end(*_):
    out = []
    for (a, sp, d, dp), f in F.items():
        try: n = S.name_of(b"".join(f["d"][k] for k in sorted(f["d"])), dp) if f["d"] else None
        except S.Fragmented: n = "?"
        out.append({"dst": d, "port": dp, "sport": sp, "wait": round((f["t1"] or time.time()) - f["t0"], 2), "sent": bool(f["d"]), "sni": n if isinstance(n, str) else None, "at": round(f["t0"], 1)})
    print(json.dumps(out)); sys.stdout.flush(); sys.exit()
signal.signal(signal.SIGTERM, end)
while True:
    p, addr = s.recvfrom(65536)
    if len(p) < 54 or p[12:14] != b"\x08\x00" or p[23] != 6 or addr[2] == 4: continue
    ih = (p[14] & 15) * 4; t = 14 + ih; sp, dp, seq = struct.unpack("!HHI", p[t:t + 8]); a, d = socket.inet_ntoa(p[26:30]), socket.inet_ntoa(p[30:34]); fl = p[t + 13]; body = p[t + (p[t + 12] >> 4) * 4: 14 + struct.unpack("!H", p[16:18])[0]]
    if dp not in (80, 443) or not a.startswith("10.8.1."): continue
    k = (a, sp, d, dp)
    if fl & 2: F[k] = {"t0": time.time(), "t1": None, "d": {}, "isn": seq}
    elif body and k in F:
        f = F[k]
        if f["t1"] is None: f["t1"] = time.time()
        if len(f["d"]) < 6: f["d"][(seq - f["isn"]) & 0xFFFFFFFF] = body
