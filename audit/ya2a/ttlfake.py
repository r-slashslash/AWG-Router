"""Подделка для TCP с коротким сроком жизни (nfqws --dpi-desync-ttl): после рукопожатия — поддельное приветствие с тем же номером и TTL 1, следом настоящее. ttlfake.py <адрес> <hex подделки> <hex настоящего> <ttl | 0 — без подделки>"""
import socket, struct, sys, time
ip, fake, real, ttl = sys.argv[1], bytes.fromhex(sys.argv[2]), bytes.fromhex(sys.argv[3]), int(sys.argv[4])
def csum(b):
    b += b"\0" * (len(b) & 1); n = sum(struct.unpack(f"!{len(b)//2}H", b)); n = (n >> 16) + (n & 0xFFFF); return ~(n + (n >> 16)) & 0xFFFF
sn = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3)); sn.settimeout(3)
s = socket.create_connection((ip, 443), timeout=5); sp = s.getsockname()[1]; src = s.getsockname()[0]; seq = ack = None
while seq is None:
    p = sn.recv(65535)
    if p[0] >> 4 != 4 or p[9] != 6: continue
    h = (p[0] & 15) * 4; a, b, q, k = struct.unpack("!HHII", p[h:h + 12]); fl = p[h + 13]
    if a == 443 and b == sp and fl & 0x12 == 0x12: seq, ack = k, (q + 1) & 0xFFFFFFFF
if ttl:
    fake = fake[:517]                                                       # столько же, сколько в готовых подделках nfqws
    t = struct.pack("!HHIIBBHHH", sp, 443, seq, ack, 5 << 4, 0x18, 512, 0, 0); ph = socket.inet_aton(src) + socket.inet_aton(ip) + struct.pack("!BBH", 0, 6, len(t) + len(fake))
    t = t[:16] + struct.pack("!H", csum(ph + t + fake)) + t[18:]
    i = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 0, 1, 0, ttl, 6, 0, socket.inet_aton(src), socket.inet_aton(ip))
    r = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW); r.sendto(i + t + fake, (ip, 0)); time.sleep(.05)
s.sendall(real); s.settimeout(4)
try: d = s.recv(65536); print((d.split(b" ")[0].decode("latin1") if d else "КОНЕЦ"), "| приветствие сайту дошло", "настоящее" if real[:200] in d else "ПОДДЕЛЬНОЕ" if fake[:200] in d else "?")
except OSError as e: print("ОБРЫВ", type(e).__name__)
