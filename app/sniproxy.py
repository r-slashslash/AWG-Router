"""Правила по доменам (на любой выход). Только стандартная библиотека, без импорта панели.

Запускается панелью в сети сервера AWG (как туннели выходов):
    nsenter -t PID -n -- python3 sniproxy.py /run/awgr/sni.json
Клиенты, у которых в правилах есть список доменов, отправляют сюда свои TCP-соединения на
порты 443 и 80 (nftables, redirect). Посредник читает начало соединения — имя сайта из TLS
ClientHello (SNI) или заголовок Host у HTTP — и решает:
  * имя есть в списке из правила → выход SOCKS5: соединение клиента целиком отдаётся программе
    выходов (socksout.py; Exits) вместе с именем сайта — она просит прокси по имени (адрес находит
    сам прокси, поэтому подменённый местным DNS адрес ничему не мешает), и дальше оно идёт мимо
    посредника; выход AWG и «напрямую» — к исходному адресу (тому, что клиент получил из своего
    DNS) с меткой этого выхода; «блок» — соединение закрывается;
  * иначе → соединение к исходному адресу с меткой «политика клиента N»: цепочка nftables
    type route (hook output) проверяет обычные правила по адресам и ставит метку нужного выхода
    (AWG, SOCKS5, напрямую или блок). Привели в выход SOCKS5 — клиента забирает его программа.
Если выход правила не работает, панель передаёт его резервный путь (метку, напрямую или блок).
QUIC (UDP 443, с 1.21.0): первые пакеты новых соединений QUIC таких клиентов приходят из очереди
ядра (NFQUEUE, nfqueue.py); имя сайта достаётся из Initial (quic.py), и пакет получает метку:
выход AWG — его туннель, «напрямую» — основная таблица, SOCKS5 и «блок» — отказ (браузер сразу
переходит на TCP, а там прокси получит имя), не из списка — «пропустить» к обычным правилам.
ClientHello, которое не собралось за QUIC_HOLD, и QUIC без Initial — отказ: иначе сайт из списка
ушёл бы мимо своего выхода. Остальные пакеты соединения берут метку из conntrack (цепочка c_quic).
Данные соединений пересылаются внутри ядра (splice), без копирования в Python: через посредника
идёт весь TCP 80/443 таких клиентов, а не только сайты из списков.
Сайт или клиент оборвал соединение — другой получает сначала всё пришедшее, потом тоже обрыв
(сброс), а не обычный конец: файл без указанной длины выглядел бы докачанным (Relay). Память ядра
под эти соединения — не больше общего потолка (tcpmem.py).
SIGHUP — перечитать настройки и списки (разбор идёт в потоке, соединения его не ждут; списки,
файлы которых не менялись, заново не разбираются).
Счётчики и байты по «клиент|выход» — в файл stats раз в 15 секунд и при остановке (по ним панель
считает трафик выходов).
"""
from __future__ import annotations

import asyncio
import bisect
import collections
import contextlib
import fcntl
import functools
import ipaddress
import json
import os
import resource
import signal
import socket
import struct
import sys
import termios
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

try:                                    # в панели и тестах — пакет app, у запущенного файла — файлы рядом
    from . import behind, nfqueue, quic, tcpmem
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import behind  # type: ignore[no-redef]  # noqa: E402
    import nfqueue  # type: ignore[no-redef]  # noqa: E402
    import quic  # type: ignore[no-redef]  # noqa: E402
    import tcpmem  # type: ignore[no-redef]  # noqa: E402

SO_MARK = 36
SO_ORIGINAL_DST = 80
# Служебные адреса облака (как nftgen.LINK_LOCAL и nftgen.CLOUD_ADDRS: правила их сюда не перенаправляют, Т1) — посредник
# сам с ними не соединяется: его соединение идёт от имени сервера, а агент Azure открывает WireServer процессам root
CLOUD_NETS = tuple(ipaddress.ip_network(n) for n in ("169.254.0.0/16", "100.100.100.200/32", "168.63.129.16/32"))
# Адреса самого сервера в сети посредника (на хосте — его адреса; в контейнере сервера внешний адрес хоста — не его):
# соединение к ним остаётся на сервере и идёт без выхода. С меткой выхода опубликованный порт Docker (DNAT в выводе)
# уходил в туннель выхода с адресом контейнера — служба на сервере не открывалась у клиентов через выход (У6)
OWN_EVERY = 30.0
_own: dict = {"at": -OWN_EVERY, "ips": frozenset()}


def own_addrs(path: str = "/proc/self/net/fib_trie") -> frozenset:
    """Адреса этой сети (строки «/32 host LOCAL» таблицы маршрутов ядра), раз в OWN_EVERY. Не прочитать — пусто: как
    раньше, по решению правил."""
    now = time.monotonic()
    if now - _own["at"] < OWN_EVERY:
        return _own["ips"]
    ips, last = set(), None
    try:
        with open(path) as f:
            for line in f:
                w = line.split()
                if len(w) == 2 and w[0] in ("|--", "+--"):
                    last = w[1]
                elif last and w[:3] == ["/32", "host", "LOCAL"]:
                    ips.add(last)
    except OSError:
        pass
    _own.update(at=now, ips=frozenset(ips))
    return _own["ips"]


QUIC_HOLD = 0.1             # с: первый пакет QUIC ждёт продолжения ClientHello (Chrome режет его на 2–3)
QUIC_FLOWS_MAX = 4096       # соединений QUIC, у которых ClientHello ещё собирается
QUIC_DONE_TTL = 60.0        # с: решение по соединению (адреса и порты) помнится для его повторных первых пакетов
QUIC_DONE_MAX = 16384
PEEK_TIMEOUT = 3.0          # сколько ждём первых данных клиента (ClientHello / запрос HTTP)
PEEK_MAX = 64 * 1024
# записей TLS без полного ClientHello: больше — соединение закрывается как недочитанное (Л2.03). Браузеры шлют ClientHello
# одной записью, программы обхода DPI — двумя-тремя; тысячи крошечных записей заставляли разбирать всё заново после каждой
TLS_RECORDS_MAX = 64
CONNECT_TIMEOUT = 10.0
BUF = 256 * 1024            # за раз через канал ядра у быстрой стороны
# неотправленного в сокете не больше (как у программы выходов): остальное ждёт у отправителя, а не в памяти сервера. Мало — с
# начала: ядро растит окно по тому, как быстро читаются первые порции; быстрой стороне (от FAST байт/с) — столько, чтобы не ждала
LOWAT, LOWAT_FAST, FAST = 65536, 262144, 6_000_000
TCP_NOTSENT_LOWAT = 25      # в модуле socket есть не у каждого Python
LINGER0, NO_LINGER = struct.pack("ii", 1, 0), struct.pack("ii", 0, 0)
TCP_CLOSE = 7               # состояние сокета в TCP_INFO: соединения больше нет
RST_WAIT, RST_POLL = 30.0, 0.5      # остаток после обрыва: столько ждём, пока он доходит, и как часто смотрим
HAND_MAX = 1024             # соединений в очереди к программе выходов: больше — она стоит, новым отказ
# splice без блокировки (ожидание готовности сокета остаётся за циклом событий); MOVE просит ядро
# переносить страницы, а не копировать. Запасные числа: модуль импортируется и там, где splice нет
# (тесты на macOS), сами вызовы splice там не выполняются.
SPLICE_FLAGS = getattr(os, "SPLICE_F_MOVE", 1) | getattr(os, "SPLICE_F_NONBLOCK", 2)
LOOK_EVERY = 60             # как часто смотреть, живо ли соединение, где ничего не происходит
IDLE_TIMEOUT = 900          # соединение без данных в обе стороны дольше — закрываем
KEEPALIVE = (120, 30, 4)    # TCP keepalive: пропавший без FIN сайт виден через ~4 мин
KEEPALIVE_CLIENT = (120, 30, 26)    # а клиента ждём 15 минут (владелец 2026-12-30; как socksinput.py), сколько и молчащее соединение
STATS_EVERY = 15
ACCEPT_LOG_EVERY = 10.0     # повторяющуюся ошибку приёма пишем в журнал не чаще, с
QUIC_ERR_LOG_EVERY = 60     # ошибка разбора QUIC в журнал — не чаще раза в столько секунд


# --------------------------------------------------------------- разбор имени
class Fragmented(ValueError):
    """ClientHello режут на слишком много записей (TLS_RECORDS_MAX): закрыть как недочитанное, не «имени нет»."""


def tls_sni(data: bytes) -> str | None | bool:
    """Имя из TLS ClientHello. None — это не TLS или имени нет; False — данных пока мало; Fragmented — записей больше
    TLS_RECORDS_MAX, а ClientHello всё не целый."""
    hs = bytearray()
    off = n = 0
    while True:
        if len(data) < off + 5:
            return False
        if data[off] != 0x16 or data[off + 1] != 0x03:
            return None
        rlen = struct.unpack("!H", data[off + 3:off + 5])[0]
        if rlen == 0:
            # пустая запись в TLS запрещена; поток таких записей не растит ClientHello, а разбор каждого куска
            # шёл бы заново по всему прочитанному
            return None
        if len(data) < off + 5 + rlen:
            return False
        hs += data[off + 5:off + 5 + rlen]
        off += 5 + rlen
        n += 1
        if len(hs) >= 4:
            if hs[0] != 0x01:
                return None
            need = 4 + int.from_bytes(hs[1:4], "big")
            if len(hs) >= need:
                return _client_hello_sni(bytes(hs[4:need]))
            if need > PEEK_MAX:
                return None
        if n >= TLS_RECORDS_MAX:
            raise Fragmented(f"{n} records")


def _client_hello_sni(b: bytes) -> str | None:
    try:
        p = 2 + 32                                   # версия, random
        p += 1 + b[p]                                # session id
        p += 2 + struct.unpack("!H", b[p:p + 2])[0]  # cipher suites
        p += 1 + b[p]                                # compression
        if p + 2 > len(b):
            return None
        end = p + 2 + struct.unpack("!H", b[p:p + 2])[0]
        p += 2
        while p + 4 <= min(end, len(b)):
            etype, elen = struct.unpack("!HH", b[p:p + 4])
            p += 4
            if etype == 0:
                q = p + 2
                while q + 3 <= p + elen:
                    ntype, nlen = b[q], struct.unpack("!H", b[q + 1:q + 3])[0]
                    q += 3
                    if ntype == 0:
                        if nlen > 253:
                            return None
                        return b[q:q + nlen].decode("ascii", "replace").lower().rstrip(".")
                    q += nlen
                return None
            p += elen
    except (IndexError, struct.error):
        return None
    return None


HTTP_HEAD_MAX = 16 * 1024   # дальше конца заголовков HTTP не ждём: Host ищется в уже полных строках
HTTP_METHODS = (b"GET ", b"POST", b"HEAD", b"PUT ", b"OPTI", b"DELE", b"PATC", b"CONN")


def http_host(data: bytes) -> str | None | bool:
    end = data.find(b"\r\n\r\n")
    if end < 0:
        if len(data) < HTTP_HEAD_MAX:
            return False
        # заголовки длиннее (большие cookie): Host обычно в начале — берём из полных строк; нет его там —
        # False (соединение закроется), а не «имени нет»: иначе сайт из списка ушёл бы по правилам адресов
        end = data.rfind(b"\r\n")
        if end < 0:
            return False
        lines = data[:end].decode("latin-1").split("\r\n")
        if len(lines[0].split(" ")) != 3:
            return None                 # не запрос HTTP
        return _host_line(lines) or False
    head = data[:end].decode("latin-1")
    return _host_line(head.split("\r\n"))


def _host_line(lines: list[str]) -> str | None:
    """Имя из строки Host запроса HTTP (первая строка — запрос). None — не запрос или Host нет."""
    if len(lines[0].split(" ")) != 3:
        return None
    for line in lines[1:]:
        k, _, v = line.partition(":")
        if k.strip().lower() == "host":
            v = v.strip().lower()
            if v.startswith("[") or len(v) > 260:
                return None
            return (v.rsplit(":", 1)[0] if ":" in v else v).rstrip(".")
    return None


def name_of(data: bytes, port: int) -> str | None | bool:
    if data[:1] == b"\x16":
        return tls_sni(data)
    if port == 80 or data[:4] in HTTP_METHODS:
        return http_host(data)
    if len(data) < 4 and any(m.startswith(data) for m in HTTP_METHODS):
        return False                    # первый кусок «GE» — начало запроса HTTP: ждём продолжения
    return None


def match(name: str, doms: set[str]) -> bool:
    if len(name) > 253:                 # не имя сайта; на нём перебор суффиксов занял бы секунды, а с ним — весь обработчик
        return False
    labels = name.split(".")
    return any(".".join(labels[i:]) in doms for i in range(len(labels)))


async def peek_name(sock: socket.socket, dport: int) -> tuple[bytes, str | None]:
    """Начало соединения клиента, пока из него не прочитается имя сайта (или PEEK_TIMEOUT, или
    PEEK_MAX байт). -> (прочитанное: его надо отправить сайту, имя; None — имени нет: клиент молчит, это не TLS и
    не HTTP или в ClientHello нет SNI; False — ClientHello или запрос начался, но не дошёл целиком)."""
    loop = asyncio.get_running_loop()
    data = b""
    name = False
    deadline = time.monotonic() + PEEK_TIMEOUT
    while name is False and len(data) < PEEK_MAX:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        try:
            chunk = await asyncio.wait_for(loop.sock_recv(sock, PEEK_MAX - len(data)), left)
        except asyncio.TimeoutError:
            break
        if not chunk:
            break
        data += chunk
        try:
            name = name_of(data, dport)
        except Fragmented:
            return data, False  # как недочитанное: закрыть, а не «имени нет» (сайт из списка ушёл бы по адресам)
    if name is False and data:
        return data, False      # начало ClientHello или запроса HTTP есть, а имени так и нет (связь оборвалась)
    return data, name or None


# --------------------------------------------------------------- соединения к сайту
async def send_all(sock: socket.socket, data: bytes) -> None:
    """Отправка с пределом времени: собеседник, который принял соединение, но не читает,
    иначе держал бы задачу и её сокеты бесконечно (IDLE_TIMEOUT сюда не доходит)."""
    await asyncio.wait_for(asyncio.get_running_loop().sock_sendall(sock, data), CONNECT_TIMEOUT)


async def direct_socket(ip: str, port: int, mark: int) -> socket.socket:
    """Соединение к исходному адресу; метка политики выбирает выход в цепочке type route."""
    loop = asyncio.get_running_loop()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if mark:
            s.setsockopt(socket.SOL_SOCKET, SO_MARK, mark)
        s.setblocking(False)
        await asyncio.wait_for(loop.sock_connect(s, (ip, port)), CONNECT_TIMEOUT)
    except BaseException:
        s.close()
        raise
    return s


def tune(sock: socket.socket, client: bool = False) -> None:
    """Мелкие порции (рукопожатие TLS, кадры HTTP/2) уходят сразу, а не ждут подтверждения предыдущих; пропавший собеседник (телефон
    ушёл из сети без FIN) не держит соединение вечно; неотправленного в очереди — LOWAT; закрытие — сбросом, пока соединение не
    кончилось само (Sniffer.client)."""
    opts = [(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1), (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1),
            (socket.IPPROTO_TCP, TCP_NOTSENT_LOWAT, LOWAT), (socket.SOL_SOCKET, socket.SO_LINGER, LINGER0)]
    opts += [(socket.IPPROTO_TCP, getattr(socket, o), v) for o, v in zip(("TCP_KEEPIDLE", "TCP_KEEPINTVL", "TCP_KEEPCNT"),
                                                                          KEEPALIVE_CLIENT if client else KEEPALIVE)
             if hasattr(socket, o)]
    for lev, opt, v in opts:
        with contextlib.suppress(OSError):
            sock.setsockopt(lev, opt, v)


def _lim(v) -> int:
    """Номер ограничения скорости правила из настроек → биты метки RULE_LIM_MASK (0x00FF0000); чужое — 0."""
    return v if isinstance(v, int) and not isinstance(v, bool) and v > 0 and not v & ~0x00FF0000 else 0


# config.RULE_LIM_TAG: метка сокета без своей (к клиенту, «напрямую»), когда у него номер ограничения скорости.
# nftables снимает номер (rl_lab) только с меток панели: на сервере «на хосте» те же биты у чужих программ (Tailscale)
LIM_TAG = 0xE1F0


def with_lim(mark: int, lim: int) -> int:
    """Метка сокета с номером ограничения скорости правила: у сокета без своей метки — ещё служебная LIM_TAG."""
    if not lim:
        return mark
    return mark | lim if mark else LIM_TAG | lim


async def _ready(fd: int, writable: bool) -> None:
    """Ждёт готовности сокета через цикл событий, не читая данные в Python."""
    loop = asyncio.get_running_loop()
    fut = loop.create_future()
    add, remove = (loop.add_writer, loop.remove_writer) if writable else (loop.add_reader, loop.remove_reader)
    add(fd, lambda: fut.done() or fut.set_result(None))
    try:
        await fut
    finally:
        remove(fd)


async def stop_all(tasks: list) -> None:
    """Отменить и дождаться: сокеты закрываются сразу за возвратом, а стороны ещё снимают свои дескрипторы с цикла событий —
    уцелевшая ждала бы на закрытом дескрипторе, который ядро уже выдало другому соединению. Повторная отмена (остановка
    посредника, смена пути) ожидания не прерывает."""
    for t in tasks:
        t.cancel()
    cancelled = False
    while not all(t.done() for t in tasks):
        try:
            await asyncio.wait(tasks)
        except asyncio.CancelledError:
            cancelled = True
    for t in tasks:
        if not t.cancelled():
            t.exception()                   # прочитана: иначе asyncio пишет в журнал «never retrieved»
    if cancelled:
        raise asyncio.CancelledError


class Broken(OSError):
    """Сторона side (0 — клиент, 1 — сайт) оборвала соединение: сброс, срок ядра."""

    def __init__(self, side: int, e: OSError):
        super().__init__(e.errno, e.strerror)
        self.side = side


class Relay:
    """Соединение, которое ведёт сам посредник: клиент (сторона 0) ↔ сайт (сторона 1). Данные идут внутри ядра, сокет → канал →
    сокет (splice): копирование в программу и обратно стоило большей части процессора. cnt — счётчики байт (учёт трафика
    выходов). socks, took, hot, closed и pace — для потолка памяти TCP (tcpmem.Ceiling)."""
    __slots__ = ("socks", "cnt", "ceil", "took", "hot", "closed", "fast", "done", "lost", "sent", "at")

    def __init__(self, cli: socket.socket, site: socket.socket, cnt: list | None, ceil: tcpmem.Ceiling):
        self.socks, self.cnt, self.ceil = (cli, site), cnt, ceil
        self.took, self.hot, self.closed, self.fast = [0, 0], False, False, [False, False]
        self.done = [False, False]          # обычный конец этой стороны отдан другой
        self.lost: int | None = None        # сторона, которая оборвала
        self.sent = 0                       # байт отдано дальше (движется ли остаток)
        self.at = time.monotonic()          # время последних данных

    def pace(self, i: int, rate: float) -> None:
        """Скорость стороны i за последний просмотр потолка: быстрой — порции и запас неотправленного больше."""
        fast = rate > (FAST / 4 if self.fast[i] else FAST)
        if fast != self.fast[i]:
            self.fast[i] = fast
            with contextlib.suppress(OSError):
                self.socks[1 - i].setsockopt(socket.IPPROTO_TCP, TCP_NOTSENT_LOWAT, LOWAT_FAST if fast else LOWAT)

    async def pipe(self, i: int) -> None:
        """От стороны i к другой, пока она не закончит. Обрыв любой — Broken."""
        src, dst = self.socks[i], self.socks[1 - i]
        rp, wp = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            with contextlib.suppress(OSError):              # лимит pipe-user-pages: остаётся размер по умолчанию
                fcntl.fcntl(wp, fcntl.F_SETPIPE_SZ, BUF)
            while True:
                try:
                    n = os.splice(src.fileno(), wp, BUF if self.fast[i] else LOWAT, flags=SPLICE_FLAGS)
                except BlockingIOError:
                    await _ready(src.fileno(), False)
                    continue
                except OSError as e:
                    raise Broken(i, e) from None            # пришедшее до обрыва ядро отдало раньше ошибки, и оно уже отдано дальше
                if not n:
                    break                                   # собеседник закрыл запись
                if self.cnt is not None:
                    self.cnt[i] += n
                self.took[i] += n
                if not self.hot:
                    self.ceil.add(self)
                self.at = time.monotonic()
                # Канал опустошается до следующего чтения: так EAGAIN при чтении означает только пустой сокет.
                miss = 0
                while n:
                    try:
                        k = os.splice(rp, dst.fileno(), n, flags=SPLICE_FLAGS)
                    except BlockingIOError:
                        miss += 1
                        if (pause := tcpmem.nap(miss)) is None:
                            await _ready(dst.fileno(), True)
                        else:
                            await asyncio.sleep(pause)
                        continue
                    except OSError as e:
                        raise Broken(1 - i, e) from None
                    n -= k
                    self.sent += k
                    miss = 0
        finally:
            os.close(rp)
            os.close(wp)
        if self.lost is None:                               # после обрыва конец — не конец: другой стороне — сброс (rest)
            self.done[i] = True
            with contextlib.suppress(OSError):
                dst.shutdown(socket.SHUT_WR)

    async def run(self) -> bool:
        """До конца обеих сторон; закончившая первой другую не останавливает. → False: обрыв или тишина дольше IDLE_TIMEOUT —
        закрывать сбросом."""
        tasks = [asyncio.ensure_future(self.pipe(i)) for i in (0, 1)]
        try:
            while True:
                done, pending = await asyncio.wait(tasks, timeout=min(LOOK_EVERY, IDLE_TIMEOUT), return_when=asyncio.FIRST_EXCEPTION)
                e = next((t.exception() for t in done if t.exception()), None)
                if isinstance(e, Broken):
                    return await self.rest(e.side, tasks)
                if e is not None:
                    raise e
                if not pending:
                    return True
                # приложение перестало читать, а сайт тем временем оборвал: его сокет не читается, пока не ушло прежнее, и обрыва
                # никто не видел бы
                dead = next((i for i in (0, 1) if not self.done[i] and self.gone(i)), None)
                if dead is not None:
                    return await self.rest(dead, tasks)
                if time.monotonic() - self.at > IDLE_TIMEOUT:
                    return False
        finally:
            await stop_all(tasks)

    def gone(self, i: int) -> bool:
        """Соединения с этой стороной больше нет."""
        try:
            return self.socks[i].getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0] == TCP_CLOSE
        except OSError:
            return True

    async def rest(self, dead: int, tasks: list) -> bool:
        """Сторона dead оборвала соединение. Пришедшее от неё до обрыва сначала доходит до другой (сброс выбросил бы очередь), слать
        ей уже некуда (владелец 2026-12-18; как socksinput.Session.broken). RST_WAIT секунд ничего не доходит — ждать нечего.
        → True: её обычный конец уже отдан, добавить нечего."""
        if self.done[dead]:
            return True
        self.lost = dead
        tasks[1 - dead].cancel()
        sk, seen, since, pause = self.socks[1 - dead], None, time.monotonic(), 0.02
        while True:
            try:
                n = struct.unpack("i", fcntl.ioctl(sk.fileno(), termios.TIOCOUTQ, bytes(4)))[0]
            except OSError:
                return False
            now = (tasks[dead].done(), self.sent, n)
            if self.gone(1 - dead) or now[0] and n <= 0:
                return False
            if now != seen:
                seen, since = now, time.monotonic()
            elif time.monotonic() - since >= RST_WAIT:
                return False
            await asyncio.sleep(pause)
            pause = min(RST_POLL, pause * 2)


class Live:
    """Открытое соединение клиента — чтобы закрыть его, когда сменится его путь (Sniffer.drop). out — выход (для учёта), stop — чем
    закрыть: отменить свою задачу или сказать программе выходов."""
    __slots__ = ("peer", "name", "ip", "out", "stop")

    def __init__(self, peer: str, name: str | None, ip: str, out: str | None, stop: Callable[[], object]):
        self.peer, self.name, self.ip, self.out, self.stop = peer, name, ip, out, stop


class Exits:
    """Программа выходов SOCKS5 (socksout.py; что кому говорится — её Link): посредник отдаёт ей соединения клиентов, чей путь —
    такой выход, и дальше в них не участвует: у выхода одно место, где считаются скорость, трафик и обрывы. Она упала или
    закрылась — их сбросила она сама; ушёл посредник — их сбросит она. Нет её — отказ сразу, другого пути у них нет."""

    def __init__(self, sni: "Sniffer"):
        self.sni, self.sk, self.n = sni, None, 0
        self.out: collections.deque = collections.deque()       # (сообщение, сокет клиента | None, закрыть ли его потом)
        self.waits = False
        self.live: dict[int, Live] = {}                         # отданные: номер → соединение
        self.asked: dict[int, asyncio.Future] = {}              # ждут ответа «взяла» (join)
        self.said = -ACCEPT_LOG_EVERY

    def open(self) -> bool:
        if self.sk is not None:
            return True
        sk = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_NONBLOCK)
        try:
            sk.connect((self.sni.cfg.get("sox") or {}).get("path") or "")
        except OSError as e:
            sk.close()
            if time.monotonic() - self.said >= ACCEPT_LOG_EVERY:
                self.said = time.monotonic()
                log(f"SOCKS5 exits: the program doesn't answer: {e}")
            return False
        self.sk = sk
        asyncio.get_running_loop().add_reader(sk.fileno(), self.on_read)
        return True

    def give(self, live: Live, sock: socket.socket, msg: dict, data: bytes, keep: bool = False) -> int | None:
        """Отдать соединение клиента с уже прочитанным началом. → его номер или None: отдать некому. keep — сокет остаётся и у
        посредника (он ещё не знает, взяла ли она: join)."""
        for _ in range(2):                                      # программу перезапустили, а конец прежней связи ещё не прочитан
            if len(self.out) >= HAND_MAX or not self.open():
                return None
            self.n += 1
            i, sk = self.n, self.sk
            item = self.put({"id": i, **msg}, data, sock)
            if self.sk is not sk:
                continue                                        # оборвалась на этой отправке: соединение ещё у нас
            self.live[i] = live
            if not keep:
                if self.out and self.out[-1] is item:
                    item[2] = True
                else:
                    sock.close()                                # только свой дескриптор: соединение уже у неё
            return i
        return None

    async def join(self, live: Live, sock: socket.socket, out: socket.socket, msg: dict, data: bytes) -> bool:
        """Соединение out правила привели в программу выходов: пусть дальше ведёт клиента сама, без посредника в середине (он
        перекладывал бы байты второй раз, и до клиента они шли бы без её BBR). → False: не взяла — ведём сами."""
        i = self.give(live, sock, {"of": out.getsockname()[:2], **msg}, data, True)
        if i is None:
            return False
        fut = self.asked[i] = asyncio.get_running_loop().create_future()
        try:
            ok = await asyncio.wait_for(fut, CONNECT_TIMEOUT)
        except BaseException:                                   # путь сменился или она стоит: взяла — пусть оборвёт
            self.asked.pop(i, None)
            self.live.pop(i, None)
            self.put({"cut": [i]})
            raise
        if ok:
            live.stop = functools.partial(self.cut, i)
        else:
            self.live.pop(i, None)
        return ok

    def cut(self, i: int) -> None:
        """Сменился путь. Номер остаётся в live, пока она не скажет, что соединение кончилось."""
        self.put({"cut": [i]})

    def put(self, msg: dict, data: bytes = b"", sock: socket.socket | None = None) -> list:
        item = [json.dumps(msg).encode() + b"\n" + data, sock, False]
        if self.sk is not None:
            self.out.append(item)
            if not self.waits:
                self.flush()
        return item

    def flush(self) -> None:
        while self.out:
            msg, sock, close = self.out[0]
            anc = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", sock.fileno()))] if sock is not None and sock.fileno() >= 0 else []
            try:
                self.sk.sendmsg([msg], anc)
            except BlockingIOError:
                if not self.waits:
                    self.waits = True
                    asyncio.get_running_loop().add_writer(self.sk.fileno(), self.flush)
                return
            except OSError as e:
                log(f"SOCKS5 exits: {e}")
                self.close()
                return
            self.out.popleft()
            if close:
                sock.close()
        if self.waits:
            self.waits = False
            asyncio.get_running_loop().remove_writer(self.sk.fileno())

    def on_read(self) -> None:
        while self.sk is not None:
            try:
                data = self.sk.recv(1 << 20)
            except BlockingIOError:
                return
            except OSError:
                data = b""
            if not data:
                self.close()
                return
            d = json.loads(data)
            for key, (up, down) in (d.get("sum") or {}).items():
                b = self.sni.bytes.setdefault(key, [0, 0])
                b[0] += up
                b[1] += down
            self.sni.stats["errors"] += d.get("bad") or 0
            for i in d.get("end") or ():
                self.ended(i)
            for word in ("ok", "no"):
                for i in d.get(word) or ():
                    fut = self.asked.pop(i, None)
                    if fut is not None and not fut.done():
                        fut.set_result(word == "ok")

    def ended(self, i: int) -> None:
        live = self.live.pop(i, None)
        if live is not None:
            self.sni.live.discard(live)
            self.sni.stats["active"] -= 1

    def close(self) -> None:
        """Программы больше нет: отданное она сбросила. Кто ждал ответа — ведёт свои сам: соединение с ней у них уже оборвано."""
        loop, sk, self.sk = asyncio.get_running_loop(), self.sk, None
        loop.remove_reader(sk.fileno())
        loop.remove_writer(sk.fileno())
        sk.close()
        self.waits, out = False, list(self.out)
        self.out.clear()
        for _, sock, close in out:
            if close:
                sock.close()                                    # не дошло: сбросом (LINGER0 — со слушающего сокета)
        for i, fut in list(self.asked.items()):
            self.live.pop(i, None)
            if not fut.done():
                fut.set_result(False)
        self.asked.clear()
        for i in list(self.live):
            self.ended(i)


def _ipv4_range(text: str) -> int | None:
    """'a.b.c.d/nn' или адрес -> первый адрес << 32 | последний; None: IPv6, мусор, пустая строка.
    Без модуля ipaddress: на больших списках он медленный, а inet_pton работает в C. Длина
    префикса проверяется как у ipaddress (только цифры, 0-32): учёт не должен расходиться с маршрутами."""
    addr, slash, bits = text.partition("/")
    if slash and not (bits.isascii() and bits.isdigit()):
        return None
    try:
        a = int.from_bytes(socket.inet_pton(socket.AF_INET, addr), "big")
    except (OSError, ValueError):                   # ValueError: нулевой байт в испорченной строке
        return None
    n = int(bits) if slash else 32
    if n > 32:
        return None
    host = (1 << (32 - n)) - 1                      # биты узла обнуляются, как ip_network(strict=False)
    return (a & ~host) << 32 | a | host


class Nets:
    """Адреса списка (файл CIDR панели) для поиска «в какой выход уйдёт соединение» —
    так же, как цепочка q_* в nftables, только для учёта трафика."""

    def __init__(self, src: str | Iterable[str]):
        """src: путь к файлу или его строки (уже открытый файл)."""
        if isinstance(src, str):
            with open(src) as f:
                self._build(f)
        else:
            self._build(src)

    def _build(self, lines: Iterable[str]) -> None:
        # Полоса хранится одним числом "начало << 32 | конец": сортировка держит GIL и на это время
        # останавливает цикл событий, а числа сортируются быстрее пар.
        ranges = []
        for line in lines:
            r = _ipv4_range(line.strip())
            if r is not None:
                ranges.append(r)
        ranges.sort()
        self.starts, self.ends = [], []
        for r in ranges:
            a, b = r >> 32, r & 0xFFFFFFFF
            if self.ends and a <= self.ends[-1] + 1:
                self.ends[-1] = max(self.ends[-1], b)
            else:
                self.starts.append(a)
                self.ends.append(b)

    def __contains__(self, ip: str) -> bool:
        x = int(ipaddress.IPv4Address(ip))
        i = bisect.bisect_right(self.starts, x) - 1
        return i >= 0 and self.ends[i] >= x


# --------------------------------------------------------------- настройки
@dataclass(frozen=True)
class Conf:
    """Разобранный sni.json со списками. Строится целиком до подмены: посредник видит либо старые
    настройки, либо новые, но не смесь."""
    cfg: dict
    lists: dict[str, set[str]]                      # домены списков из правил
    nets: dict[str, Nets]                           # адреса списков: учёт трафика без совпадения
    net: tuple                                      # подсети клиентов, которых посредник обслуживает (все входы)
    files: dict = field(default_factory=dict)       # разобранные списки для следующего load (_cached)
    lan: behind.Behind = field(default_factory=behind.Behind)       # сети за клиентами: чей это адрес


@functools.lru_cache(maxsize=64)
def _net(text: str):
    return ipaddress.ip_network(text, strict=False)


def _in_nets(ip: str, nets) -> bool:
    """Адрес — из подсетей клиентов (nets — кортеж; одна сеть — как раньше)."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in (nets if isinstance(nets, tuple) else (nets,)))


def _domains(f: Iterable[str]) -> set[str]:
    """Строки файла списка доменов -> множество имён."""
    return {x.strip() for x in f if x.strip()}


def _cached(kind: str, path: str, prev: dict, files: dict, parse: Callable[[Iterable[str]], object]):
    """Разобранный файл списка. Тот же файл (inode, размер, время изменения в нс) берётся из прошлого
    разбора: панель шлёт SIGHUP при каждом изменении настроек, а большие списки при этом обычно не
    меняются, и их повторный разбор держал бы GIL (а с ним цикл событий) впустую. Признаки берутся
    у уже открытого файла: подмена между проверкой и чтением не даст старый разбор под новым именем.
    prev — прошлый кэш (только читается: им ещё пользуется посредник), files — новый."""
    with open(path) as f:
        st = os.fstat(f.fileno())
        sig = (st.st_ino, st.st_size, st.st_mtime_ns)
        hit = prev.get((kind, path))
        value = hit[1] if hit is not None and hit[0] == sig else parse(f)
    files[(kind, path)] = (sig, value)
    return value


def load(path: str, prev: dict | None = None) -> Conf:
    """Читает и разбирает настройки, ничего не меняя в посреднике: так это можно делать в потоке,
    пока цикл событий обслуживает соединения (большие списки адресов разбираются заметное время).
    prev — Conf.files прошлого разбора: неизменённые списки берутся оттуда, не разбираются заново."""
    prev = prev or {}
    files: dict = {}
    with open(path) as f:
        cfg = json.load(f)
    lists = {}
    for lid, p in (cfg.get("lists") or {}).items():
        try:
            lists[lid] = _cached("lists", p, prev, files, _domains)
        except OSError as e:
            log(f"list {lid}: {e}")
    nets = {}
    for lid, p in (cfg.get("cidrs") or {}).items():
        try:
            nets[lid] = _cached("cidrs", p, prev, files, Nets)
        except OSError as e:
            log(f"cidrs {lid}: {e}")
    # подсети всех входов (1.27.0, этап 2.2: и клиенты WireGuard); нет поля — одна подсеть, как было
    net = tuple(ipaddress.ip_network(n, strict=False) for n in cfg.get("client_nets") or ()) or \
        (ipaddress.ip_network(cfg.get("clients") or "0.0.0.0/0", strict=False),)
    return Conf(cfg, lists, nets, net, files, behind.Behind(cfg.get("behind")))


# --------------------------------------------------------------- посредник
class Sniffer:
    lan = behind.Behind()

    def __init__(self, path: str):
        self.path = path
        self.stats = {"conns": 0, "active": 0, "matched": 0, "errors": 0, "no_name": 0,
                      "started": time.time(), "by_list": {}}
        # байты по «клиент|выход» с запуска процесса: панель добавляет их к трафику выходов
        # (соединения через посредника — не транзитные, таблица учёта nftables их не видит)
        self.bytes: dict[str, list[int]] = {}
        self.ceil = tcpmem.Ceiling(lambda *a: asyncio.get_running_loop().call_later(*a))    # память ядра под соединения
        self.exits = Exits(self)            # программа выходов SOCKS5
        self.hup_pending = False            # пришёл SIGHUP, который ещё не перечитан
        self.reload_task: asyncio.Task | None = None
        self.files: dict = {}               # разобранные списки прошлого перечитывания (Conf.files)
        self.queue: nfqueue.Queue | None = None
        self.qflows: dict[tuple, dict] = {}  # соединения QUIC, чей ClientHello ещё не собран
        # принятые решения: пока сервер не ответил, пакеты соединения остаются «новыми» для conntrack и
        # снова идут в очередь (повтор Initial — бывает и половиной ClientHello); «пропустить» не
        # записывается в conntrack, поэтому повтор получает то же решение отсюда
        self.qdone: dict[tuple, tuple[int, float]] = {}
        self._quic_logged = -1e9            # когда последний раз писали ошибку разбора QUIC в журнал
        # открытые соединения (1.25.0), свои и отданные программе выходов: их закрывает смена пути клиента (drop); drop_gen —
        # номер последней такой смены, которую уже сделали
        self.live: set[Live] = set()
        self.drop_gen = None
        # слушающие сокеты по адресу (этап 2.3, часть 1в: в режиме хоста — адрес каждого протокола): адрес → (сокет,
        # задача приёма); listen_err — последняя ошибка открытия (в журнал — один раз на ошибку)
        self.listeners: dict[str, tuple[socket.socket, asyncio.Future]] = {}
        self.listen_err: dict[str, str] = {}
        self.reload()

    def reload(self) -> None:
        """Перечитать настройки сразу, в вызывающем потоке (запуск посредника)."""
        self.apply(load(self.path, self.files))

    def apply(self, c: Conf) -> None:
        """Подменяет настройки."""
        old = (getattr(self, "lists", {}), getattr(self, "nets", {}))
        self.cfg, self.lists, self.nets, self.net, self.files, self.lan = c.cfg, c.lists, c.nets, c.net, c.files, c.lan
        self.ceil.set_low(c.cfg.get("tcp_mem"))
        self.drop(old)
        self.relist(old)

    def rule_path(self, pol: dict, maps: tuple, name: str | None, ip: str) -> str:
        """Путь соединения по пути настроек (drop): правила по доменам — по имени (они раньше), по адресам — по адресу
        сайта, иначе «По умолчанию». maps — (списки доменов, списки сетей) тех настроек, к которым относится pol."""
        doms, nets = maps
        if name:
            for lids, out in pol.get("drules") or []:
                if any(lid in doms and match(name, doms[lid]) for lid in lids):
                    return str(out)
        for lids, out in pol.get("rules") or []:
            try:
                if any(lid in nets and ip in nets[lid] for lid in lids):
                    return str(out)
            except ValueError:
                pass
        return str(pol.get("default"))

    def way(self, x: Live, maps: tuple) -> tuple:
        """Куда правила этих настроек ведут открытое соединение, если списки — maps (relist): (выход, у «Напрямую» — с какого адреса:
        метка, а у правила по адресам, где её здесь не видно, — номер правила)."""
        pol = self.policy(x.peer)
        rule, _ = self.name_rule(pol, x.name, maps[0])
        if rule is not None:
            to = rule.get("to") or {}
            out, how = to.get("acct"), to.get("mark") or None
        else:
            i, r = self.addr_rule(pol, x.ip, maps[1])
            out, how = (r[1], ("rule", i)) if r else ((pol.get("acct") or {}).get("default"), None)
        return out, how if out == "direct" else None

    def relist(self, old: tuple) -> int:
        """Содержимое списка сменилось (правка сайтов, автообновление; Щ4.10): соединения к сайтам, которые из-за этого идут теперь
        другим путём, закрыть, остальные не трогать. Считается по нынешним настройкам с прежними и новыми списками: сменился ли
        сам выбор выхода — дело панели (drop)."""
        new = (self.lists, self.nets)
        if not any(k in b and a[k] is not b[k] and a[k] != b[k] for a, b in zip(old, new) for k in a):
            return 0
        maps = tuple({**b, **{k: v for k, v in a.items() if k in b}} for a, b in zip(old, new))       # нового списка — как есть
        gone = [x for x in self.live if self.way(x, maps) != self.way(x, new)]
        for x in gone:
            self.live.discard(x)
            x.stop()
        self.qdone = {}                     # и решения QUIC, которые ещё не в conntrack, — заново
        if gone:
            log(f"closed {len(gone)} connections: their sites changed lists")
        return len(gone)

    def drop(self, old: tuple) -> int:
        """Смены пути от панели (настройки "drop": [{"gen", "clients", "exits"}, …] по порядку; 1.25.0): сменили руками выход или
        адрес, кончился месячный лимит. Открытые соединения клиентов, у которых путь стал другим, и все соединения через
        выходы "exits" закрываются — приложение откроет новое, и оно пойдёт новым путём. Соединения других правил остаются.
        Автоматические переносы (балансировка, резерв) сюда не попадают. Сделанные (номер не больше drop_gen) пропускаются;
        до какой дошли — в счётчиках: панель убирает их из настроек. → сколько закрыто."""
        n = 0
        for d in self.cfg.get("drop") or []:
            if self.drop_gen is None or d["gen"] > self.drop_gen:
                self.drop_gen = self.stats["drop"] = d["gen"]
                n += self.drop_one(d, old)
        return n

    def drop_one(self, d: dict, old: tuple) -> int:
        """Одна смена пути из drop."""
        clients, exits, n = d.get("clients") or {}, d.get("exits") or (), 0
        new = (self.lists, self.nets)
        for x in list(self.live):
            c = clients.get(x.peer)
            if x.out not in exits and (not c or self.rule_path(c["old"], old, x.name, x.ip)
                                       == self.rule_path(c["new"], new, x.name, x.ip)):
                continue
            self.live.discard(x)
            x.stop()                                    # сбросом: обычный конец выглядел бы докачанным файлом
            n += 1
        # решения QUIC, которые ещё не в conntrack (сервер не ответил): у этих клиентов — заново (у выхода с лимитом — все)
        self.qdone = {k: v for k, v in self.qdone.items()
                      if not exits and not (isinstance(k, tuple) and k and self.lan.client(k[0]) in clients)}
        if n:
            log(f"closed {n} connections with a new path")
        return n

    def policy(self, client: str) -> dict:
        """Политика клиента: его личная, иначе общая его протокола (net_policy: подсеть → политика; этап 3.1, часть 2), иначе общая
        AmneziaWG — в том же порядке, что c_prerouting в nftables."""
        pname = (self.cfg.get("client_policy") or {}).get(client)
        if pname is None:
            pname = next((n for net, n in (self.cfg.get("net_policy") or {}).items() if _in_nets(client, (_net(net),))), "p_global")
        return (self.cfg.get("policies") or {}).get(pname) or {}

    def decide(self, client: str, name: str | None) -> tuple[dict, str | None]:
        """→ (куда: {"exit"} | {"mark"} | {"block"}, список). Без совпадения — метка политики."""
        return self.decide_rule(client, name)[:2]

    def decide_rule(self, client: str, name: str | None) -> tuple[dict, str | None, int | None]:
        """decide и номер совпавшего правила в политике клиента (учёт трафика по правилам, 1.24.0; None — без него).
        Номер ограничения скорости правила — в to["lim"] (биты метки; нет ключа — без ограничения)."""
        pol = self.policy(client)
        if not pol:
            # клиента нет в настройках (панель только что их сменила, а nftables ещё прежние): его путь не
            # известен — закрыть, а не отпустить с меткой 0 по основной таблице мимо выхода
            return {"block": True}, None, None
        rule, lid = self.name_rule(pol, name)
        if rule is not None:
            return rule.get("to") or {"mark": 0}, lid, rule.get("slot")
        return {"mark": int(pol.get("mark") or 0)}, None, None

    def name_rule(self, pol: dict, name: str | None, lists: dict | None = None) -> tuple[dict | None, str | None]:
        """Первое правило по доменам политики, в чьём списке есть имя, и этот список (одно для TCP и QUIC)."""
        lists = self.lists if lists is None else lists
        if name:
            for rule in pol.get("rules") or []:
                for lid in rule.get("lists") or []:
                    if match(name, lists.get(lid, set())):
                        return rule, lid
        return None, None

    # ------------------------------------------------------------ QUIC (UDP 443) по имени
    def open_queue(self) -> None:
        """Очередь ядра для первых пакетов QUIC клиентов с правилами по доменам (правило nftables
        `queue … bypass` в цепочке c_quic). Нет модуля nfnetlink_queue (OpenVZ/LXC) — QUIC у них
        блокируется, как раньше: панель видит это по счётчикам (quic)."""
        q = self.cfg.get("quic") or {}
        if not q.get("queue"):
            self.stats["quic"] = "off"
            return
        try:
            self.queue = nfqueue.Queue(int(q["queue"]))
        except OSError as e:
            self.stats["quic"] = f"error: {e}"
            log(f"quic queue: {e}")
            return
        asyncio.get_running_loop().add_reader(self.queue.fileno(), self.on_queue)
        self.stats["quic"] = "on"

    def quic_mark(self, client: str, name: str | None) -> int:
        """Метка первого пакета QUIC: правило по доменам совпало — метка его выхода (qmark: выход
        AWG — туннель, «напрямую» — без туннеля, SOCKS5 и «блок» — отказ, браузер перейдёт на TCP);
        нет — «пропустить», дальше обычные правила политики."""
        q = self.cfg.get("quic") or {}
        pol = self.policy(client)
        if not pol:
            # клиента нет в настройках, как у TCP (decide_rule): путь не известен — блок, а не «пропустить»
            return int(q.get("block") or 0)
        rule, _ = self.name_rule(pol, name)
        if rule is not None:
            self.stats["quic_matched"] = self.stats.get("quic_matched", 0) + 1
            return int(rule.get("qmark") or q.get("block") or 0)
        return int(q.get("pass") or 0)

    def on_queue(self) -> None:
        q = self.cfg.get("quic") or {}
        block, passm = int(q.get("block") or 0), int(q.get("pass") or 0)
        try:
            packets = self.queue.read()
        except OSError as e:
            log(f"quic queue read: {e}")
            return
        for pid, pkt in packets:
            try:
                self.on_packet(pid, pkt, block, passm)
            except Exception as e:  # noqa: BLE001 — пакет не должен остаться в очереди навсегда
                self._quic_count("quic_errors")
                now = time.monotonic()
                if now - self._quic_logged >= QUIC_ERR_LOG_EVERY:   # ошибка на каждый пакет залила бы журнал
                    self._quic_logged = now
                    log(f"quic: {e!r}")
                self.queue.verdict(pid, True, block)

    def on_packet(self, pid: int, pkt: bytes, block: int, passm: int) -> None:
        u = nfqueue.udp_of(pkt)
        if not u:
            self.queue.verdict(pid, True, passm)
            return
        src, sport, dst, dport, data = u
        five = (src, sport, dst, dport)
        done = self.qdone.get(five)
        if done and done[1] > time.monotonic():
            self.queue.verdict(pid, True, done[0])
            return
        k = quic.kind(data)
        if k == "other":                          # не QUIC (DTLS, другой VPN) — обычные правила
            self.remember(five, passm)
            self.queue.verdict(pid, True, passm)
            return
        if k == "quic":                           # QUIC, но не Initial: имени не узнать — на TCP
            self._quic_count("quic_unknown")
            self.queue.verdict(pid, True, block)
            return
        try:
            dcid, crypto = quic.initial_frames(data)
        except quic.NotInitial:
            self._quic_count("quic_bad")
            self.queue.verdict(pid, True, block)
            return
        key = (src, sport, dst, dport, dcid)
        f = self.qflows.get(key)
        if f is None:
            if len(self.qflows) >= QUIC_FLOWS_MAX:
                self._quic_count("quic_busy")
                self.queue.verdict(pid, True, block)
                return
            f = self.qflows[key] = {"asm": quic.Assembler(), "ids": [], "timer": None}
            f["timer"] = asyncio.get_running_loop().call_later(QUIC_HOLD, self.quic_timeout, key, block)
        f["ids"].append(pid)
        f["asm"].add(crypto)
        try:
            hello = f["asm"].hello()
        except quic.NotInitial:
            self._quic_count("quic_bad")
            self.quic_finish(key, block)
            return
        if hello is not None:
            self.quic_finish(key, self.quic_mark(self.lan.client(src), _client_hello_sni(hello)))

    def quic_timeout(self, key: tuple, block: int) -> None:
        """ClientHello не собрался за QUIC_HOLD — отказ: браузер перейдёт на TCP, где имя видно. Пустить
        «как обычно» нельзя: сайт из списка ушёл бы мимо своего выхода."""
        if key in self.qflows:
            self._quic_count("quic_timeout")
            self.quic_finish(key, block)

    def remember(self, five: tuple, mark: int) -> None:
        if len(self.qdone) >= QUIC_DONE_MAX:
            now = time.monotonic()
            self.qdone = {k: v for k, v in self.qdone.items() if v[1] > now}
            while len(self.qdone) >= QUIC_DONE_MAX:
                self.qdone.pop(next(iter(self.qdone)))
        self.qdone[five] = (mark, time.monotonic() + QUIC_DONE_TTL)

    def quic_finish(self, key: tuple, mark: int) -> None:
        f = self.qflows.pop(key, None)
        if not f:
            return
        self.remember(key[:4], mark)
        if f["timer"]:
            f["timer"].cancel()
        for pid in f["ids"]:
            self.queue.verdict(pid, True, mark)

    def _quic_count(self, k: str) -> None:
        self.stats[k] = self.stats.get(k, 0) + 1

    def miss_out(self, client: str, ip: str) -> str | None:
        """Выход соединения без совпадения по домену (для учёта): правила политики по адресам,
        затем выход по умолчанию — как цепочка q_* в nftables. None — блок или неизвестно."""
        return self.miss(client, ip)[0]

    def miss(self, client: str, ip: str) -> tuple[str | None, int | None]:
        """miss_out и номер правила по адресам (или «По умолчанию»), если панель его дала (учёт по правилам)."""
        return self.miss_rule(client, ip)[:2]

    def miss_rule(self, client: str, ip: str) -> tuple[str | None, int | None, int]:
        """miss и номер ограничения скорости этого правила по адресам (биты метки, 0 — нет)."""
        pol = self.policy(client)
        try:
            _, r = self.addr_rule(pol, ip, self.nets)
            if r:
                return r[1], (r[2] if len(r) > 2 else None), _lim(r[3] if len(r) > 3 else 0)
        except (ValueError, TypeError, IndexError):
            return None, None, 0
        acct = pol.get("acct") or {}
        return acct.get("default"), acct.get("slot"), 0

    @staticmethod
    def addr_rule(pol: dict, ip: str, nets: dict) -> tuple[int | None, list | None]:
        """Первое правило по адресам политики, в чьём списке есть адрес сайта: (номер, строка «acct»)."""
        for i, r in enumerate((pol.get("acct") or {}).get("rules") or []):
            if any(ip in nets[lid] for lid in r[0] if lid in nets):
                return i, r
        return None, None

    @staticmethod
    def acct_key(client: str, out: str | None, slot: int | None = None) -> str | None:
        """Под чем считать байты: «клиент|выход» и (учёт по правилам) «клиент|выход|номер правила»."""
        if not out:
            return None
        return f"{client}|{out}" if not isinstance(slot, int) or isinstance(slot, bool) else f"{client}|{out}|{slot}"

    async def client(self, sock: socket.socket) -> None:
        """Одно перенаправленное соединение: имя сайта, выбор пути, пересылка (Relay) или передача программе выходов."""
        sock.setblocking(False)
        out = relay = live = None
        counted = cut = False       # cut — закрыть сбросом, а не обычным концом
        peer = "?"                  # для журнала, если клиент пропал раньше, чем узнали его адрес
        try:
            peer = sock.getpeername()[0]
            if (who := self.lan.owner(peer)):
                peer = who                  # компьютер за роутером-клиентом: правила, учёт и обрыв — как у самого роутера (Я14.10)
            elif not _in_nets(peer, self.net):
                return
            raw = sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
            dport = struct.unpack("!H", raw[2:4])[0]
            dip = socket.inet_ntoa(raw[4:8])
            if (dip, dport) == sock.getsockname()[:2]:
                # Исходный адрес — сам посредник: соединение не перенаправлял nftables, клиент открыл порт
                # напрямую. Без совпадения по домену посредник соединился бы с этим адресом, то есть сам
                # с собой, и так по кругу, пока не кончатся дескрипторы.
                self.stats["direct"] = self.stats.get("direct", 0) + 1
                return
            if any(ipaddress.ip_address(dip) in n for n in CLOUD_NETS):
                self.stats["cloud"] = self.stats.get("cloud", 0) + 1
                return
            self.stats["conns"] += 1
            self.stats["active"] += 1
            counted = True
            data, name = await peek_name(sock, dport)
            if name is False:
                # не дошёл за PEEK_TIMEOUT: имя могло быть из списка, а без него соединение пошло бы по правилам
                # по адресам, мимо выхода этого сайта. Закрыть, как QUIC без имени: браузер откроет заново
                self.stats["partial"] = self.stats.get("partial", 0) + 1
                return
            if name is None:
                self.stats["no_name"] += 1
            to, lid, slot = self.decide_rule(peer, name)
            if lid:
                self.stats["matched"] += 1
                self.stats["by_list"][lid] = self.stats["by_list"].get(lid, 0) + 1
            if to.get("block"):
                return
            own = dip in own_addrs()
            if own and (to.get("exit") or to.get("mark")):
                to = {**to, "exit": None, "mark": 0}            # сам этот сервер — без выхода (У6)
            if lid:
                via, lim = to.get("acct"), _lim(to.get("lim"))
            else:
                via, slot, lim = self.miss_rule(peer, dip)
            key = self.acct_key(peer, via, slot)
            cut = True                                          # дальше любой конец, кроме обычного, — обрыв
            site = {"ip": dip, "port": dport, "acct": key}
            # соединение в live и пока открывается: смена пути в этот миг иначе его не видела, и оно жило на прежнем
            live = Live(peer, name, dip, via, asyncio.current_task().cancel)
            self.live.add(live)
            if to.get("exit"):
                i = self.exits.give(live, sock, {"exit": to["exit"], "name": name, "lim": (lim >> 16) - 1 if lim else None, **site}, data)
                if i is None:
                    raise OSError("SOCKS5 exits: no program")
                live.stop = functools.partial(self.exits.cut, i)
                live = sock = None                              # дальше оно — её, до «кончилось» (Exits.ended)
                counted = False
                return
            # ограничение скорости правила: метка сокета даёт его номер соединению (к сайту — ответам сайта, к клиенту — тому, что
            # приходит от клиента), nftables ограничивает по нему
            out = await direct_socket(dip, dport, with_lim(int(to.get("mark") or 0), lim))
            tune(out)
            if not own and via in ((self.cfg.get("sox") or {}).get("exits") or ()) and await self.exits.join(live, sock, out, site, data):
                live = None                                     # сокет клиента — и у неё: здесь закрывается только свой дескриптор
                counted = False
                sock.close()
                sock = None
                return
            tune(sock, client=True)
            if lim:
                sock.setsockopt(socket.SOL_SOCKET, SO_MARK, with_lim(0, lim))
            cnt = self.bytes.setdefault(key, [0, 0]) if key else None
            if data:
                await send_all(out, data)
                if cnt is not None:
                    cnt[0] += len(data)
            self.ceil.open(out)
            relay = Relay(sock, out, cnt, self.ceil)
            cut = not await relay.run()
        except (OSError, asyncio.TimeoutError, ValueError) as e:
            self.stats["errors"] += 1
            if self.cfg.get("debug"):
                log(f"{peer}: {e!r}")
        finally:
            if live is not None:
                self.live.discard(live)
            if counted:
                self.stats["active"] -= 1
            if relay is not None:
                relay.closed = True
                self.ceil.forget(relay)
            for c in filter(None, (sock, out)):
                with contextlib.suppress(OSError):
                    if not cut:
                        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, NO_LINGER)
                    c.close()

    def write_stats(self) -> None:
        p = self.cfg.get("stats")
        if not p:
            return
        try:
            with open(p + ".tmp", "w") as f:
                json.dump({**self.stats, "bytes": self.bytes, "pid": os.getpid(), "at": time.time()}, f)
            os.replace(p + ".tmp", p)
        except OSError:
            pass

    async def serve(self) -> None:
        loop = asyncio.get_running_loop()
        port = int(self.cfg.get("port") or 10443)
        # обработчики — до listen: SIGTERM в первые миллисекунды после того, как порт открылся, иначе убивал процесс
        # сразу, без последних счётчиков в main (Л10.02); SIGHUP до них ловит main (EARLY_HUP)
        loop.add_signal_handler(signal.SIGHUP, self.on_hup)
        loop.add_signal_handler(signal.SIGTERM, loop.stop)
        if EARLY_HUP:
            # SIGHUP пришёл, пока разбирались списки (main): настройки могли смениться — перечитать
            EARLY_HUP.clear()
            self.on_hup()
        # при запуске — все адреса сразу, ошибка (порт занят) — выход: панель видит «не запустился» (Л1.09)
        for h in listen_addrs(self.cfg):
            self.listeners[h] = self.open_listener(h, port)
        log(f"listening on {', '.join(listen_addrs(self.cfg))}:{port}, {len(self.lists)} domain lists")
        self.open_queue()
        n = 0
        while True:
            if n % STATS_EVERY == 0:
                self.write_stats()
            self.beat()
            self.sync_listeners()
            n += 1
            await asyncio.sleep(1)

    def open_listener(self, host: str, port: int) -> tuple[socket.socket, asyncio.Future]:
        """Слушающий сокет на адресе и его цикл приёма. IP_FREEBIND (этап 2.3, часть 1в): адрес сервера в туннеле
        слушается и до того, как служба сервера его поднимет (панель даёт его из конфига), — первый клиент после запуска
        службы уже находит посредника; адрес, пропавший на перезапуск сервера, сокет не теряет."""
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.setsockopt(socket.SOL_IP, IP_FREEBIND, 1)
            # принятые наследуют: посредника убили — ядро закроет их сбросом, а не обычным концом недокачанного файла
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, LINGER0)
            listener.bind((host, port))
            listener.listen(1024)
            listener.setblocking(False)
        except OSError:
            listener.close()
            raise
        accepting = asyncio.ensure_future(self.accept_loop(listener))
        accepting.add_done_callback(self.accept_stopped)
        return listener, accepting

    def sync_listeners(self) -> None:
        """Адреса из настроек (SIGHUP, этап 2.3, часть 1в: выключили или включили сервер одного протокола) — без
        перезапуска: новые открываются, убранные закрываются, остальные не трогаются (их клиенты ничего не замечают).
        Не открылся — следующая попытка через секунду (раз в цикле serve), прежние работают."""
        want = listen_addrs(self.cfg)
        port = int(self.cfg.get("port") or 10443)
        for h in [h for h in self.listeners if h not in want]:
            sock, task = self.listeners.pop(h)
            task.cancel()
            sock.close()
            log(f"stopped listening on {h}:{port}")
        for h in want:
            if h in self.listeners:
                continue
            try:
                self.listeners[h] = self.open_listener(h, port)
                log(f"listening on {h}:{port}")
            except OSError as e:
                if self.listen_err.get(h) != str(e):
                    self.listen_err[h] = str(e)
                    log(f"listen {h}:{port}: {e}")
                continue
            self.listen_err.pop(h, None)
        self.stats["listen"] = sorted(self.listeners)

    def beat(self) -> None:
        """Пульс для панели: цикл событий жив (mtime файла). Остановился — панель перезапустит."""
        p = self.cfg.get("beat")
        if not p:
            return
        try:
            os.utime(p)
        except FileNotFoundError:
            try:
                open(p, "a").close()
            except OSError:
                pass
        except OSError:
            pass

    @staticmethod
    def accept_stopped(task: asyncio.Task) -> None:
        """Цикл приёма упал: без него посредник только писал бы счётчики, а соединения клиентов
        ждали бы в очереди. Остановка процесса видна панели, и она запускает посредника заново."""
        if task.cancelled():
            return
        log(f"accept loop stopped: {task.exception()!r}")
        asyncio.get_running_loop().stop()

    async def accept_loop(self, listener: socket.socket) -> None:
        """Свой приём вместо start_server: клиенту нужен сырой сокет, а не потоки asyncio."""
        loop = asyncio.get_running_loop()
        tasks: set[asyncio.Task] = set()      # цикл событий держит только слабые ссылки на задачи
        logged = None                         # когда последний раз писали об ошибке приёма
        while True:
            try:
                conn, _ = await loop.sock_accept(listener)
            except OSError as e:
                # например, исчерпаны дескрипторы: сокет остаётся готовым, и ошибка повторяется
                # на каждой попытке; не крутим цикл впустую и не заливаем журнал
                if logged is None or time.monotonic() - logged >= ACCEPT_LOG_EVERY:
                    logged = time.monotonic()
                    log(f"accept: {e}")
                await asyncio.sleep(0.1)
                continue
            task = asyncio.ensure_future(self.client(conn))
            tasks.add(task)
            task.add_done_callback(tasks.discard)

    def on_hup(self) -> None:
        """SIGHUP: перечитать настройки. Панель шлёт его при каждом изменении, и сигнал во время
        перечитывания не теряется: после текущего идёт ещё одно, уже с последним файлом."""
        self.hup_pending = True
        if self.reload_task is None or self.reload_task.done():
            self.reload_task = asyncio.ensure_future(self.reload_async())

    async def reload_async(self) -> None:
        """Чтение и разбор идут в потоке, подмена в цикле событий: соединения не ждут разбора."""
        loop = asyncio.get_running_loop()
        while self.hup_pending:
            self.hup_pending = False
            try:
                conf = await loop.run_in_executor(None, load, self.path, self.files)
            except Exception as e:  # noqa: BLE001
                log(f"reload: {e}")             # прежние настройки остаются
                continue
            try:
                self.apply(conf)
            except Exception as e:  # noqa: BLE001 — иначе задача молча умирает, и следующий SIGHUP её не разбудит
                log(f"apply: {e!r}")
                continue
            self.sync_listeners()               # адреса сменились — сразу, не ждать секунды serve


def log(text: str) -> None:
    print(time.strftime("%Y-%m-%d %H:%M:%S"), text, file=sys.stderr, flush=True)


IP_FREEBIND = getattr(socket, "IP_FREEBIND", 15)     # Linux; в модуле socket Python 3.13 его нет


def listen_addrs(cfg: dict) -> list[str]:
    """Адреса, которые слушает посредник: listen — строка (один адрес, как до 1.27.0) или список (режим хоста, адрес
    каждого протокола — этап 2.3, часть 1в)."""
    v = cfg.get("listen")
    out = []
    for h in [v] if isinstance(v, str) else v if isinstance(v, list) else []:
        if isinstance(h, str) and h and h not in out:
            out.append(h)
    return out


def raise_open_files_limit() -> None:
    """Соединение держит 6 дескрипторов (2 сокета и 2 канала splice), а мягкий предел, унаследованный
    от панели, бывает 1024: это около 170 соединений. Жёсткий предел процесс может взять себе сам."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft < hard:
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
        except (OSError, ValueError) as e:
            log(f"open files limit stays {soft}: {e}")


# SIGHUP до serve(): действие по умолчанию — завершить процесс, а панель шлёт его при любом изменении настроек,
# и упавшего посредника перезапускает только через минуту. Пока разбираются списки, сигнал только запоминается
EARLY_HUP: list[bool] = []


def serve_stopped(task: asyncio.Task) -> None:
    """serve() упал (порт занят и т. п.): без него процесс жив, но не принимает соединений и не даёт пульса — панель
    ждала бы минуту. Остановка видна панели сразу, и она запускает посредника заново."""
    if task.cancelled() or task.exception() is None:
        return
    log(f"serve stopped: {task.exception()!r}")
    asyncio.get_running_loop().stop()


def main() -> None:
    signal.signal(signal.SIGHUP, lambda *_: EARLY_HUP.append(True))
    raise_open_files_limit()
    s = Sniffer(sys.argv[1])
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    task = loop.create_task(s.serve())
    task.add_done_callback(serve_stopped)
    try:
        loop.run_forever()
    finally:
        task.cancel()
        s.write_stats()


if __name__ == "__main__":
    main()
