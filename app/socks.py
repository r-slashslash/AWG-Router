"""Выходы через прокси SOCKS5.

Трафик клиентов в SOCKS5 переводит программа панели (socksout.py, этап 3.1; движок — engine/sox.py): TCP — командой CONNECT,
UDP — через UDP ASSOCIATE. Здесь — адрес прокси и его проверка.

Здоровье выхода: раз в минуту панель подключается к прокси сама, проходит вход по логину,
просит соединение с 1.1.1.1:443 и посылает туда начало TLS-рукопожатия; не вышло — то же с тремя другими сайтами разом.
Выход работает, только если из-за прокси пришёл ответ. Ответа «соединение открыто» мало: прокси на
этом же сервере (Xray и подобные) отвечает так до того, как дозвонился дальше, и всегда успешно,
даже когда за ним ничего нет.
"""
from __future__ import annotations

import ipaddress
import os
import queue
import socket
import struct
import threading
import time

from . import netns
from .awgconf import ConfigError, resolve_host
from .i18n import Msg
from .probe import BEYOND

CHECK_TARGETS = tuple((ip, 443) for ip in BEYOND)     # первый — всегда, остальные — когда он не ответил
CHECK_EVERY = 60
CHECK_DOWN = 15             # с: лежащий прокси — чаще: снова доступен — выход возвращается сразу, а не до минуты спустя
CHECK_RETRY = 6             # с: неудачная проверка рабочего прокси повторяется; лежит — после двух неудач подряд (Л3.13)
CHECK_FRESH = 200           # результат проверки старше — выход считается неработающим

REPLY = {1: "general failure", 2: "not allowed by ruleset", 3: "network unreachable",
         4: "host unreachable", 5: "connection refused", 6: "TTL expired",
         7: "command not supported", 8: "address type not supported"}


def resolve(host: str, timeout: float | None = None) -> str:
    """Адрес прокси для программы выходов (имя она не разрешает): IPv4, если есть, иначе IPv6. С пределом
    времени (awgconf.resolve_host): разбор идёт в проходе движка под его блокировкой, и молчащий DNS
    держал бы десятки секунд и проход, и выдачу конфигов, и личные страницы клиентов."""
    try:
        return resolve_host(host, timeout)
    except ConfigError:
        raise SocksError(Msg("socks.resolve", host=host)) from None


class SocksError(Exception):
    """asked — прокси уже впустил (логин принят), и соединения с сайтом у него попросили: дальше беда может быть и за ним."""

    def __init__(self, msg: Msg, asked: bool = False):
        super().__init__(str(msg))
        self.msg, self.asked = msg, asked


def _recv(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise SocksError(Msg("socks.closed"))
        buf += chunk
    return buf


def _connect(host: str, port: int, timeout: float, mark: int = 0) -> socket.socket:
    """Соединение с прокси; mark — метка сокета (SO_MARK): тот же путь, что у программы выходов с этого исходящего адреса."""
    if not mark:
        return socket.create_connection((host, port), timeout=timeout)
    last = None
    for fam, typ, proto, _, addr in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        s = socket.socket(fam, typ, proto)
        try:
            s.setsockopt(socket.SOL_SOCKET, 36, int(mark))        # SO_MARK
            s.settimeout(timeout)
            s.connect(addr)
            return s
        except OSError as e:
            last = e
            s.close()
    raise last or OSError("connect failed")


def client_hello() -> bytes:
    """Начало TLS 1.2 (ClientHello без имени сервера): любой сервер на 443 отвечает на него
    рукопожатием или TLS-ошибкой, то есть байтами, которых от закрытого пути не бывает."""
    ciphers = bytes.fromhex("c02bc02fc02cc030cca9cca8009c009d002f0035")
    exts = (struct.pack("!HH", 0x000A, 8) + struct.pack("!H", 6) + bytes.fromhex("001d00170018")
            + struct.pack("!HH", 0x000D, 8) + struct.pack("!H", 6) + bytes.fromhex("040308040401"))
    body = (b"\x03\x03" + os.urandom(32) + b"\x00" + struct.pack("!H", len(ciphers)) + ciphers
            + b"\x01\x00" + struct.pack("!H", len(exts)) + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def connect_check(host: str, port: int, user: str = "", password: str = "",
                  target: tuple[str, int] = CHECK_TARGETS[0], timeout: float = 8,
                  data: bool = False, mark: int = 0) -> float:
    """Вход на прокси и CONNECT к target. Возвращает время в мс или бросает SocksError.
    data — после CONNECT послать начало TLS и дождаться ответа цели (`socks.no_data`, если из-за
    прокси ничего не пришло): так видно, что за прокси что-то есть. Время тогда — до первого ответа."""
    t0, asked = time.monotonic(), False
    try:
        s = _connect(host, port, timeout, mark)
    except OSError as e:
        raise SocksError(Msg("socks.unreachable", error=str(e)[:120])) from None
    try:
        s.settimeout(timeout)
        methods = b"\x00\x02" if user else b"\x00"
        s.sendall(b"\x05" + bytes([len(methods)]) + methods)
        ver, method = _recv(s, 2)
        if ver != 5:
            raise SocksError(Msg("socks.not_socks5"))
        if method == 0xFF:
            raise SocksError(Msg("socks.auth_required" if not user else "socks.auth_failed"))
        if method == 0x02:
            u, p = user.encode(), password.encode()
            s.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
            if _recv(s, 2)[1] != 0:
                raise SocksError(Msg("socks.auth_failed"))
        elif method != 0x00:
            raise SocksError(Msg("socks.not_socks5"))
        ip, tport = target
        asked = True
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(ip) + struct.pack("!H", tport))
        head = _recv(s, 4)
        if head[1] == 2:                # так 3proxy отвечает и на неверный логин: «принят», а отказ — уже в соединении (Я4б.16)
            raise SocksError(Msg("socks.refused"))
        if head[1] != 0:
            raise SocksError(Msg("socks.connect_failed", code=head[1], reason=REPLY.get(head[1], "?")))
        atyp = head[3]
        _recv(s, {1: 4, 4: 16}.get(atyp) or _recv(s, 1)[0])
        _recv(s, 2)
        if data:
            try:
                s.sendall(client_hello())
                if not s.recv(1):
                    raise SocksError(Msg("socks.no_data"))      # закрыли, ничего не ответив
            except (socket.timeout, OSError):
                raise SocksError(Msg("socks.no_data")) from None
        return round((time.monotonic() - t0) * 1000)
    except socket.timeout:
        raise SocksError(Msg("socks.timeout"), asked) from None
    except SocksError:
        raise
    except OSError as e:
        raise SocksError(Msg("socks.unreachable", error=str(e)[:120]), asked) from None
    finally:
        s.close()


BURST_WAIT = 2.5            # с: по шагам прокси уже ответил, а на пачку молчит столько (или втрое дольше прежнего) — не понимает


def burst_check(host: str, port: int, user: str = "", password: str = "", target: tuple[str, int] = CHECK_TARGETS[0],
                timeout: float = BURST_WAIT, mark: int = 0) -> bool | None:
    """Понимает ли прокси приветствие, логин и запрос одной отправкой (свои выходы, socksout.py: соединение открывается на две
    дороги до прокси быстрее; microsocks, например, не понимает). Отказ в самом запросе — тоже понял. None — не узнать:
    прокси не подключился или не сказал ни слова."""
    u, p = user.encode(), password.encode()
    data = (b"\x05\x01\x02\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p if user else b"\x05\x01\x00")
    data += b"\x05\x01\x00\x01" + socket.inet_aton(target[0]) + struct.pack("!H", target[1])
    need, got = (6 if user else 4), b""
    try:
        with _connect(host, port, timeout, mark) as s:
            end = time.monotonic() + timeout
            s.sendall(data)
            while len(got) < need:
                s.settimeout(max(0.01, end - time.monotonic()))
                part = s.recv(need - len(got))
                if not part:
                    break
                got += part
    except OSError:
        pass
    if len(got) < 2 or got[0] != 5:
        return None
    return len(got) == need and got[1] == (2 if user else 0) and (not user or got[3] == 0) and got[-2] == 5


def _first(ask, targets) -> tuple | None:
    """Сайты спрашиваются все разом: (кто ответил первым, за сколько мс) | None — никто."""
    box: queue.SimpleQueue = queue.SimpleQueue()

    def one(target):
        try:
            box.put((target, ask(target)))
        except Exception:  # noqa: BLE001 — не ответил, чем бы это ни было
            box.put(None)
    for target in targets:
        threading.Thread(target=one, args=(target,), daemon=True).start()
    return next((x for _ in targets if (x := box.get())), None)


def check(conf: dict) -> dict:
    """Проверка выхода: {"ok", "ms", "error", "at"}. Успех — если хоть одна цель ответила из-за
    прокси (не просто открыла соединение, см. `connect_check(data=True)`). conf["burst"] — узнать заодно, понимает ли прокси
    пачку: ответ — в "burst" (burst_check)."""
    who = (conf["host"], conf["port"], conf.get("user", ""), conf.get("password", ""))
    mark, more = int(conf.get("mark") or 0), {}

    def ask(target):
        return connect_check(*who, target, data=True, mark=mark)
    try:
        got, err = (CHECK_TARGETS[0], ask(CHECK_TARGETS[0])), None
    except SocksError as e:
        # прокси сам не пускает — до других сайтов дело не дойдёт. Впустил, а первый сайт молчит, отказал или оборван — спросить остальные:
        # из России 1.1.1.1 молчит в трети случаев, и рабочий прокси считался лежащим — клиенты уходили на резерв (Я4б.10). Разом, а не по
        # очереди: прокси, за которым и правда ничего нет, должен быть замечен за те же секунды, сколько бы сайтов ни было
        shut = not e.asked and e.msg.key in ("socks.unreachable", "socks.not_socks5", "socks.auth_failed", "socks.auth_required", "socks.timeout")
        got, err = None if shut else _first(ask, CHECK_TARGETS[1:]), e.msg
    if got is None:
        return {"ok": False, "ms": None, "error": err, "at": time.time()}
    target, ms = got
    if conf.get("burst"):
        more = {"burst": burst_check(*who, target, max(BURST_WAIT, 3 * ms / 1000), mark)}
    return {"ok": True, "ms": ms, "error": None, "at": time.time(), **more}


def check_in(t, conf: dict, ip: str, timeout: int = 30) -> dict:
    """check() из сети сервера AWG — оттуда, откуда к прокси ходит программа выходов (1.22.0). Из сети панели
    проверка ошибалась: прокси на 127.0.0.1 самого VPS «работал», хотя из контейнера сервера его не видно, и
    наоборот. Имя прокси разобрано заранее (ip): в чужой сети может не быть DNS. Своим потоком, а не программой на каждый прокси
    (Я4а.04). Общей очереди нет нарочно: мёртвые прокси держали бы её десятки секунд, а живые за ними вставали бы на резерв."""
    try:
        got = netns.inside(t.pid, lambda: check({**conf, "host": ip}), timeout)
    except Exception as e:  # noqa: BLE001  — нет сети сервера, прокси тянет ответ по байту: выход не работает
        got = {"ok": False, "ms": None, "error": Msg("socks.unreachable", error=str(e)[:120]), "at": time.time()}
    if not got["ok"] and t.kind == "router" and ipaddress.ip_address(ip).is_loopback:
        # режим контейнера: 127.0.0.1 — сам маршрутизатор, и прокси этого сервера там нет. Каким адресом сервер виден отсюда (Я4б.18)
        got["error"] = Msg("socks.loopback", ip=ip, addr=netns.gateway(t.pid) or "172.17.0.1", port=conf["port"])
    return got
