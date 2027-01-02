"""Проверка выхода. Запускается внутри сети контейнера Amnezia:
    nsenter -t PID -n -- python3 probe.py <fwmark> [--udp] [--src=IP] [имя=IP ...]
Проверки, которые идут сами, — beyond (идёт ли трафик за туннелем выхода, Л3.11) и udp_only (проходит ли UDP через
выход SOCKS5, Л3.14) — панель зовёт у себя, в потоках (netns.inside); метка им — словом mark.
Помечает свои сокеты fwmark'ом, поэтому идёт тем же путём, что и трафик клиентов. --src (1.25.0) — сокеты
привязаны к этому адресу сервера: так проверяется добавленный адрес (выходит ли с него интернет).
Печатает JSON: внешний IP, страна, задержка, для --udp — проходит ли UDP (QUIC)."""
import ipaddress
import json
import os
import socket
import ssl
import struct
import sys
import time

SO_MARK = 36
MARK = 0          # аргументы — в main(): модуль импортируют и тесты
UDP = False
HOSTS: dict = {}  # адреса, которые панель разобрала сама: резолвера контейнера Amnezia может не быть
SRC = ""          # адрес отправителя (--src)
TARGETS = ("1.1.1.1", "8.8.8.8")
# за туннелем выхода — несколько известных адресов разных стран: у выхода в Китае или России часть закрыта (Л3.11)
BEYOND = ("1.1.1.1", "8.8.8.8", "77.88.8.8", "223.5.5.5")


def sock(host, port, timeout=6, kind=socket.SOCK_STREAM, mark=None):
    last, mark = None, MARK if mark is None else mark
    for fam, typ, proto, _, addr in socket.getaddrinfo(HOSTS.get(host, host), port, socket.AF_INET, kind):
        s = socket.socket(fam, typ, proto)
        if mark:
            s.setsockopt(socket.SOL_SOCKET, SO_MARK, mark)
        s.settimeout(timeout)
        try:
            if SRC:
                s.bind((SRC, 0))
            if kind == socket.SOCK_STREAM:
                s.connect(addr)
            return s, addr
        except OSError as e:
            last = e
            s.close()
    raise last or OSError("connect failed")


def client_hello() -> bytes:
    """Начало TLS 1.2 без имени сервера: сервер на 443 отвечает рукопожатием или ошибкой TLS."""
    ciphers = bytes.fromhex("c02bc02fc02cc030cca9cca8009c009d002f0035")
    exts = (struct.pack("!HH", 0x000A, 8) + struct.pack("!H", 6) + bytes.fromhex("001d00170018")
            + struct.pack("!HH", 0x000D, 8) + struct.pack("!H", 6) + bytes.fromhex("040308040401"))
    body = (b"\x03\x03" + os.urandom(32) + b"\x00" + struct.pack("!H", len(ciphers)) + ciphers
            + b"\x01\x00" + struct.pack("!H", len(exts)) + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def answer_ms(host, port=443, timeout=6, mark=None):
    """Время от отправки начала TLS до первого байта ответа. Время connect() не годится: у выхода
    SOCKS5 соединение принимает программа выходов на этом сервере (0 мс), а до прокси и цели
    она идёт уже потом. Первый байт ответа приходит только через весь путь."""
    s, _ = sock(host, port, timeout, mark=mark)
    try:
        t0 = time.monotonic()
        s.sendall(client_hello())
        if not s.recv(1):
            raise OSError("closed without an answer")
        return (time.monotonic() - t0) * 1000
    finally:
        s.close()


def http_get(host, path, tls=False):
    s, _ = sock(host, 443 if tls else 80)
    try:
        if tls:
            # без имени (адрес 1.1.1.1): у сертификата Cloudflare адрес есть среди имён
            ctx = ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2     # и так по умолчанию; явно — для проверки кода GitHub
            s = ctx.wrap_socket(s, server_hostname=host)
        s.sendall(f"GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: awg-router\r\n\r\n".encode())
        data = b""
        while len(data) < 65536:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    finally:
        s.close()
    head, _, body = data.partition(b"\r\n\r\n")
    if b" 200 " not in head.split(b"\r\n", 1)[0]:
        raise OSError(head.split(b"\r\n", 1)[0].decode(errors="replace") or "empty answer")
    return body.decode(errors="replace")


def ip_of(text) -> str:
    """Адрес из ответа сервиса — только сам IP. Ответ по HTTP можно подменить по дороге, а панель кладёт
    этот адрес во «Внешний адрес сервера» и в конфиги клиентов: строка с переводом строки дописала бы
    в каждый конфиг свои строки (например, PostUp, который awg-quick выполняет от root)."""
    s = str(text if text is not None else "").strip()
    return str(ipaddress.ip_address(s))         # ValueError — не адрес


def whoami(cf=True):
    """Внешний IP и страна — только по HTTPS (ответ по HTTP можно подменить по дороге, а адрес попадает в конфиги
    клиентов). Сначала 1.1.1.1 (без DNS и по 443: многие прокси пускают только 80/443; cf=False — уже промолчал), затем ipinfo.io
    (страна и провайдер) и ifconfig.me. Ответ, в котором не IP-адрес, не принимается."""
    errors = []
    try:
        kv = dict(ln.split("=", 1) for ln in http_get("1.1.1.1", "/cdn-cgi/trace", tls=True).splitlines() if "=" in ln) if cf else {}
        if kv.get("ip"):
            return {"ip": ip_of(kv["ip"]), "cc": kv.get("loc") if kv.get("loc") not in (None, "XX", "T1") else None}
    except Exception as e:  # noqa: BLE001
        errors.append(f"1.1.1.1: {e}")
    try:
        d = json.loads(http_get("ipinfo.io", "/json", tls=True))
        if d.get("ip"):
            cc = d.get("country")
            return {"ip": ip_of(d["ip"]), "cc": cc if isinstance(cc, str) and len(cc) == 2 else None,
                    "isp": str(d.get("org") or "")[:80] or None}
    except Exception as e:  # noqa: BLE001
        errors.append(f"ipinfo.io: {e}")
    try:
        return {"ip": ip_of(http_get("ifconfig.me", "/ip", tls=True))}
    except Exception as e:  # noqa: BLE001
        errors.append(f"ifconfig.me: {e}")
    raise OSError("; ".join(errors))


def quic_probe() -> bytes:
    """Пакет QUIC с версией для согласования (RFC 9000, 6: вид 0x?a?a?a?a): сервер QUIC обязан
    ответить пакетом Version Negotiation. Не меньше 1200 байт — иначе сервер промолчит."""
    dcid, scid = os.urandom(8), os.urandom(8)
    p = bytes([0xC0 | (os.urandom(1)[0] & 0x0F)]) + bytes.fromhex("1a2a3a4a") \
        + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid
    return p + b"\x00" * (1200 - len(p))


def udp_ok(timeout=3, mark=None):
    """Проходит ли UDP через выход: ответ на пакет QUIC от 1.1.1.1 или 8.8.8.8 (порт 443)."""
    for host in TARGETS:
        try:
            s, addr = sock(host, 443, timeout, socket.SOCK_DGRAM, mark)
        except OSError:
            continue
        try:
            for _ in range(2):
                s.sendto(quic_probe(), addr)
                try:
                    data, _ = s.recvfrom(2048)
                except socket.timeout:
                    continue
                if data and data[0] & 0x80 and data[1:5] == b"\x00\x00\x00\x00":
                    return True
        except OSError:
            pass
        finally:
            s.close()
    return False


def dns_ok(host, timeout=3, mark=None) -> bool:
    """Ответ на запрос DNS «. NS» по UDP (порт 53) — так ходят имена сайтов у клиентов без «DNS на сервере»."""
    qid = os.urandom(2)
    q = qid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"\x00" + struct.pack("!HH", 2, 1)
    s, addr = sock(host, 53, timeout, socket.SOCK_DGRAM, mark)
    try:
        for _ in range(2):
            s.sendto(q, addr)
            try:
                data, _ = s.recvfrom(4096)
            except socket.timeout:
                continue
            if data[:2] == qid:
                return True
    finally:
        s.close()
    return False


def udp_only(timeout=3, mark=None) -> dict:
    """UDP через выход SOCKS5 (UDP ASSOCIATE прокси): DNS к нескольким серверам сразу, в потоках; не ответил ни один —
    ещё QUIC к 443. Многие прокси UDP не умеют — у клиентов тогда не находились имена сайтов (Л3.14)."""
    import threading
    got = []

    def one(host):
        try:
            if dns_ok(host, timeout, mark):
                got.append(host)
        except OSError:
            pass
    ths = [threading.Thread(target=one, args=(h,), daemon=True) for h in BEYOND]
    for th in ths:
        th.start()
    end = time.monotonic() + 2 * timeout + 1
    for th in ths:
        th.join(max(0.0, end - time.monotonic()))
        if got:
            break
    return {"udp": bool(got) or udp_ok(timeout, mark)}


def beyond(timeout=5, mark=None, hosts=None):
    """Идёт ли трафик за туннелем: ответ на начало TLS любой из hosts (BEYOND) — все сразу, в потоках, до первого ответившего.
    Рукопожатие туннеля этого не говорит: программа на выходе жива, а интернета за ней нет — клиенты без связи, резерв не включался."""
    import queue
    import threading
    got, hosts = queue.SimpleQueue(), hosts or BEYOND

    def one(host):
        try:
            got.put((answer_ms(host, timeout=timeout, mark=mark), host))
        except OSError:
            got.put(None)
    for h in hosts:
        threading.Thread(target=one, args=(h,), daemon=True).start()
    end = time.monotonic() + timeout + 1
    for _ in hosts:
        try:
            x = got.get(timeout=max(0.0, end - time.monotonic()))
        except queue.Empty:
            break
        if x:
            return {"ok": True, "ms": round(x[0]), "host": x[1]}
    return {"ok": False}


def main():
    global MARK, UDP, HOSTS, SRC
    MARK = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    UDP = "--udp" in sys.argv[2:]
    SRC = next((a[6:] for a in sys.argv[2:] if a.startswith("--src=")), "")
    HOSTS = dict(a.split("=", 1) for a in sys.argv[2:] if "=" in a and not a.startswith("--"))
    res = {"ok": False}
    lat, err, host = [], None, BEYOND[0]
    try:
        lat.append(answer_ms(host, timeout=4))
    except OSError as e:
        # молчит 1.1.1.1 — остальные разом, как у проверки «за туннелем»: где закрыт он, бывает закрыт и 8.8.8.8, и рабочий выход был
        # «нет соединения», а второй адрес сервера панель снимала (Я4а.15, Я5.16)
        err, got = e, beyond(4, hosts=BEYOND[1:])
        if got["ok"]:
            host, lat = got["host"], [got["ms"]]
    for _ in range(2 if lat else 0):
        try:
            lat.append(answer_ms(host, timeout=4))
        except OSError:
            break
    if not lat:
        res.update(err="no_connection", detail=str(err or "?"))
        print(json.dumps(res, ensure_ascii=False))
        return
    res["latency_ms"] = round(min(lat))
    try:
        res.update(ok=True, **whoami(cf=host == BEYOND[0]))
    except Exception as e:  # noqa: BLE001
        res.update(ok=True, ip=None, warn="no_ip", detail=str(e)[:300])
    if UDP:
        res["udp"] = udp_only(2)["udp"]             # та же проверка, что у карточки: QUIC к одним 1.1.1.1 и 8.8.8.8 спорил бы с ней
    print(json.dumps(res, ensure_ascii=False))


if __name__ == "__main__":
    main()
