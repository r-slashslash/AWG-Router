"""Стенд части 6 этапа 2.4: клиент SOCKS5 из НАСТОЯЩЕГО интернета — машина GitHub (Azure, за её NAT) к тестовому VPS в
России. Адрес VPS, порт, логин и пароль приходят зашифрованными (RSA-OAEP, закрытый ключ — только у машин GitHub этого
прогона) и не печатаются: строки — только итоги.
    ext.py <файл цели json> open|filtered|guess <метка>
open     — вход, CONNECT к SITE2 (правило «Напрямую»), к SITE1 (за мёртвым выходом «По умолчанию»: ответ — утечка), по имени
           ya.ru:80 у пользователя dir с личным «По умолчанию» — «Напрямую» (имя разбирает DNS на сервере настоящими серверами
           из России) и example.com:80 у ext («По умолчанию» — мёртвый выход, и его имена тоже: ответа быть не должно), UDP ASSOCIATE из-за NAT Azure (эхо на SITE2), неверный пароль — отказ,
           nmap TCP и UDP;
filtered — порт молчит: TCP без ответа (таймаут), nmap — filtered;
guess    — 9 неверных паролей логина guess, затем верный: отказ (предел по адресу), и чужой логин с того же адреса — отказ."""
import json
import socket
import struct
import subprocess
import sys
import time

T = json.load(open(sys.argv[1]))
MODE, LABEL = sys.argv[2], sys.argv[3]
HOST, PORT = T["h"], int(T["p"])
S1, S2, SP5, UPORT = "203.0.113.80", "203.0.113.81", 8090, 17
fails = []


def res(s, ok=None):
    tag = "" if ok is None else ("PASS " if ok else "FAIL ")
    if ok is False:
        fails.append(s)
    print(f"RESULT ext {LABEL}: {tag}{s}", flush=True)


def recvn(s, n):
    b = b""
    while len(b) < n:
        part = s.recv(n - len(b))
        if not part:
            break
        b += part
    return b


def login(user, pw, timeout=6.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    t0 = time.time()
    try:
        s.connect((HOST, PORT))
    except socket.timeout:
        s.close()
        return None, f"SILENT({time.time() - t0:.1f}s)"
    except ConnectionRefusedError:
        s.close()
        return None, "RST"
    except OSError as e:
        s.close()
        return None, f"ERR{e.errno}"
    try:
        s.settimeout(8)
        s.sendall(b"\x05\x01\x02")
        r = recvn(s, 2)
        if r != b"\x05\x02":
            s.close()
            return None, "CLOSED" if not r else "NOAUTH"
        s.sendall(bytes([1, len(user)]) + user.encode() + bytes([len(pw)]) + pw.encode())
        r = recvn(s, 2)
        if r != b"\x01\x00":
            s.close()
            return None, "DENY" if r else "CLOSED"
        return s, "IN"
    except OSError:
        s.close()
        return None, "CLOSED"


def connect(dst, dport, name=False, want=b"SITE-ANSWER", user="l"):
    s, how = login(T[user], T[user[0] + "w"] if user != "l" else T["w"])
    if s is None:
        return how, ""
    try:
        if name:
            s.sendall(b"\x05\x01\x00\x03" + bytes([len(dst)]) + dst.encode() + struct.pack(">H", dport))
        else:
            s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(dst) + struct.pack(">H", dport))
        r = recvn(s, 10)
        if len(r) < 2 or r[1] != 0:
            return f"REFUSED{r[1]:02x}" if len(r) >= 2 else "REFUSED", ""
        s.sendall(b"GET /x HTTP/1.0\r\nHost: " + (dst.encode() if name else b"site") + b"\r\n\r\n")
        got = b""
        s.settimeout(10)
        while want not in got and len(got) < 65536:
            part = s.recv(4096)
            if not part:
                break
            got += part
        first = got.split(b"\r\n", 1)[0].decode("latin-1")[:40]
        return ("OK" if want in got else ("HTTP" if got.startswith(b"HTTP/") else "ODD")), first
    except OSError as e:
        return f"AUTH-ERR{e.errno}", ""
    finally:
        s.close()


def udp_echo(n=5):
    s, how = login(T["l"], T["w"])
    if s is None:
        return how
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        u.bind(("0.0.0.0", 0))
        s.sendall(b"\x05\x03\x00\x01" + bytes(4) + struct.pack(">H", 0))      # «с любого порта», как hev и Telegram
        r = recvn(s, 4)
        if len(r) < 4 or r[1] != 0:
            return f"REFUSED{r[1]:02x}" if len(r) >= 2 else "REFUSED"
        al = {1: 4, 4: 16}.get(r[3], 0)
        rest = recvn(s, al + 2)
        bport = struct.unpack(">H", rest[al:al + 2])[0]
        baddr = socket.inet_ntop(socket.AF_INET if al == 4 else socket.AF_INET6, rest[:al])
        bnd = "the server's address" if baddr == HOST else ("zeros" if baddr in ("0.0.0.0", "::") else "ANOTHER address")
        got = 0
        u.settimeout(2)
        for i in range(n):
            tag = f"ext-{LABEL}-{i}".encode()
            u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(S2) + struct.pack(">H", UPORT) + tag, (baddr, bport))
            u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(S1) + struct.pack(">H", 29) + tag, (baddr, bport))
            try:
                while True:
                    d, src = u.recvfrom(2048)
                    if d.endswith(tag):
                        got += 1
                        if src[0] != HOST:
                            return f"REPLY-FROM-ANOTHER-ADDRESS (BND {bnd})"
                        break
            except socket.timeout:
                pass
        return f"echo {got}/{n} (BND {bnd})"
    except OSError as e:
        return f"ERR{e.errno}"
    finally:
        u.close()
        s.close()


def nmap(kind):
    try:
        out = subprocess.run(["sudo", "nmap", "-Pn", "-n", kind, "-p", str(PORT), "--max-retries", "2", HOST],
                             capture_output=True, text=True, timeout=180).stdout
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"nmap error {e}"
    for ln in out.splitlines():
        if ln.startswith(f"{PORT}/"):
            return ln.split()[1]
    return "no line"


if MODE == "open":
    a, first = connect(S2, SP5)
    res(f"CONNECT SITE2 (Direct) through the proxy from the real internet: {a}", a == "OK")
    b, first = connect(S1, SP5)
    res(f"CONNECT SITE1 (behind the dead Default exit): {b}", b != "OK" and b.startswith("REFUSED"))
    c, first = connect("ya.ru", 80, name=True, want=b"HTTP/", user="dl")
    res(f"user with a personal Default Direct: CONNECT ya.ru:80 by name (real DNS from Russia through DNS on the server): "
        f"{c} [{first}]", c in ("HTTP", "OK"))
    d, first = connect("example.com", 80, name=True, want=b"HTTP/")
    res(f"CONNECT example.com:80 by name (Default - the dead exit: its names go that way too): {d}", d.startswith("REFUSED"))
    e = udp_echo()
    res(f"UDP ASSOCIATE from behind the cloud's NAT (from any port), datagrams to SITE2's echo: {e}",
        e.startswith("echo") and not e.startswith("echo 0/") and "ANOTHER" not in e)
    s, how = login(T["l"], T["w"] + "x")
    if s:
        s.close()
    res(f"a wrong password: {how}", how == "DENY")
    res(f"nmap TCP: {nmap('-sT')}; nmap UDP: {nmap('-sU')}")
elif MODE == "filtered":
    s, how = login(T["l"], T["w"], timeout=5)
    if s:
        s.close()
    res(f"TCP to the port from the real internet: {how}", how.startswith("SILENT"))
    t = nmap("-sT")
    res(f"nmap TCP: {t}", t == "filtered")
    res(f"nmap UDP: {nmap('-sU')} (open|filtered - nothing answers)")
elif MODE == "guess":
    seen = []
    for i in range(9):
        s, how = login(T["gl"], T["gw"] + f"-wrong{i}")
        if s:
            s.close()
        seen.append(how)
    res(f"9 wrong passwords: {' '.join(seen)}", all(x == "DENY" for x in seen))
    s, how = login(T["gl"], T["gw"])
    if s:
        s.close()
    res(f"then the RIGHT password from the same address: {how} (the address is blocked for 10 minutes)", how == "DENY")
    s, how = login(T["l"], T["w"])
    if s:
        s.close()
    res(f"another login from the same address: {how}", how == "DENY")
print(f"RESULT ext {LABEL}: {'ALL PASS' if not fails else 'SOME FAIL'}", flush=True)
sys.exit(0)
