"""Каждый пакет к сайтам стенда не с адреса прокси — на всех интерфейсах хоста.  leakcap.py <секунд> <адрес прокси> <S3,S4,…>
Строка: время, интерфейс, направление, откуда → куда, вид, порты, флаги, длина данных, TTL (через маршрутизатор на один меньше, чем прямо из входа)."""
import collections, socket, struct, sys, time
end, px, sites = time.time() + float(sys.argv[1]), sys.argv[2], set(sys.argv[3].split(","))
s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0003))
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
s.settimeout(1)
ip = socket.inet_ntoa
def desc(p):
    ihl = (p[0] & 15) * 4; proto, ttl, src, dst = p[9], p[8], ip(p[12:16]), ip(p[16:20]); q = p[ihl:]
    if proto == 6 and len(q) >= 20:
        sp, dp = struct.unpack("!HH", q[:4]); f = q[13]; n = struct.unpack("!H", p[2:4])[0] - ihl - (q[12] >> 4) * 4
        return src, dst, f"TCP {sp}>{dp} {''.join(c for c, b in (('S', 2), ('F', 1), ('R', 4), ('P', 8), ('A', 16)) if f & b)} data={n} ttl={ttl}"
    if proto == 17 and len(q) >= 8:
        sp, dp, n, _ = struct.unpack("!HHHH", q[:8]); return src, dst, f"UDP {sp}>{dp} data={n - 8} ttl={ttl}"
    if proto == 1 and len(q) >= 28:
        i = q[8:]; return src, dst, f"ICMP {q[0]}/{q[1]} about {ip(i[12:16])}>{ip(i[16:20])} proto={i[9]} ttl={ttl}"
    return src, dst, f"proto={proto} ttl={ttl}"
last = collections.deque(maxlen=4000)      # что шло по другим интерфейсам: у пакета мимо выхода печатается и его дорога до сайта
while time.time() < end:
    try:
        p, a = s.recvfrom(2048)
    except socket.timeout:
        continue
    if len(p) < 20 or p[0] >> 4 != 4 or ip(p[16:20]) not in sites or ip(p[12:16]) == px:
        continue
    src, dst, d = desc(p)
    line = f"{time.time():.3f} {a[0]} {'out' if a[2] == 4 else 'in'} {src} > {dst} {d}"
    if a[0] != "usite0":      # дорога клиента до выхода (сеть awgr-link, awg0, awgrN) — не утечка
        last.append((dst, d.split()[1] if d[:3] in ("TCP", "UDP") else d, line)); continue
    if a[2] != 4:
        continue
    key = d.split()[1] if d[:3] in ("TCP", "UDP") else d
    for x in [x for x in last if x[0] == dst and (x[1] == key or x[1].split(">")[-1] == key.split(">")[-1])][-4:]:
        print("way " + x[2], flush=True)
    print("cap " + line, flush=True)
