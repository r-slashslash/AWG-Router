"""Свои выходы SOCKS5 — одна программа на все такие выходы (1.27.0, этап 3.1, часть 3а; замер и устройство приняты владельцем
2026-12-19 — журнал заметок). Вместо hev-socks5-tunnel, у которого одно соединение держало в пути не больше 64 КБ.

Соединения клиентов собирает ядро: пакет с меткой выхода по своей таблице маршрутов (`local default dev lo`) может попасть
только на этот же сервер — наружу мимо выхода ему уйти некуда, работает программа или нет. Дальше tproxy в nftables отдаёт
его сокету этой программы (127.0.0.1:порт, IP_TRANSPARENT); адрес сайта — адрес самого принятого сокета. Правила и маршруты
ставит панель (часть 3б), программа сама в сети ничего не меняет и наружу открывает одно: соединения с прокси из настроек.

Запускается панелью в сети цели, из панели не импортирует ничего, только стандартная библиотека:
    nsenter -t PID -n -- python3 socksout.py --conf /run/awgr/out.json --ctl /run/awgr/out.sock --hand /run/awgr/in.sock

TCP — команда CONNECT и os.splice через общий запас каналов ядра: данные в программу не копируются. Сайт или прокси оборвали
соединение — приложение сначала получает всё пришедшее, потом видит обрыв (а не обычный конец: недокачанный файл выглядел бы
целым). Размер очередей подбирает ядро, вместе они не больше потолка (tcpmem.py).
**Рукопожатие** (решение 7): приветствие, логин и запрос — одной отправкой, если прокси это понимает ("burst": true — панель
узнаёт при проверке прокси); не ответил на них, а по шагам ответил — дальше по шагам; сбросил или не сказал ни слова — это
соединение по шагам, а остальные — после трёх раз подряд (Щ2.14). Первые байты приложения вместе с запросом
не шлются никогда: часть прокси их теряет.
**К клиенту — BBR** (решение 8): только у этих соединений, настройки сервера не меняются; ядро не умеет — как обычно.
UDP — свой поток: одна связка UDP ASSOCIATE на адрес и порт клиента (не на каждого собеседника), ответ — с адреса того, кто
ответил; пакеты — пачками (recvmmsg, sendmmsg); живому потоку «клиент ↔ сайт» — свой соединённый сокет.
**Предел скорости** (Fair) — выхода и правила: очередь по соединениям, порциями по 5 мс предела; соединение, которое молчало,
идёт раньше тех, что качают; UDP и TCP делят предел пополам, тихий поток UDP (звонок) проходит и тогда.
**Посредник правил по доменам** (sniproxy.py, часть 3в) сам с прокси не говорит: соединение клиента он отдаёт сюда готовым (Link,
сокет --hand) — с именем сайта и первыми байтами, прочитанными ради имени. Скорость, трафик и обрывы у выхода считает одно место.

Настройки (файл 0600: в нём пароли прокси; перечитать — {"op": "reload"} или SIGHUP, испорченный — остаются прежние):
  {"version": 1, "beat": путь файла-пульса, "tcp_mem": [три числа ядра, страниц], "cc": "bbr",
   "nets": [подсети клиентов: предел «на один адрес» — только для них, а не для соединений самого сервера],
   "exits": {id: {"ip", "port", "user", "password", "mark": метка сокетов к прокси, "burst": true|false,
                  "up": байт/с от клиентов, "down": к клиентам}},
   "limits": {номер: {"up", "down", "shared": true}} — предел правила, один на все выходы; shared — он же у ядра, для туннелей и
       «Напрямую»: программе — доля (parts), какая — решает панель (engine/share.py),
   "listen": [{"port", "exit": id, "lim": номер или null}]}
У выхода сменился прокси (адрес, логин, метка) или выхода нет — его соединения обрываются; остальные не замечают. Сменился
предел — соединения остаются.

Сокет управления (Unix, только root и свой пользователь), строка JSON в каждую сторону:
  {"op": "reload"} → {"ok": true, "cut": N, "failed": {порт: ошибка}} или {"ok": false, "error"};
  {"op": "stats"} → {"ok": true, "exits": {id: {"up", "down" — байт с запуска, "tcp", "udp" — открыто, "fails", "error",
      "error_age", "burst"}}, "ports": [порты], "conf": отпечаток файла, …};
  {"op": "lost"} → {"ok": true, "born", "lost": [[клиент, выход, номер правила | null, байт]]} — Program.losses;
  {"op": "shares", "table": таблица nftables} и {"op": "share", "set": {номер: {"u" | "d": доля}}} — предел, общий с ядром: Program.shares;
  {"op": "conns", "clients": [адрес], "behind": [[сеть, адрес], …], "after": строка} → {"ok": true, "conns": [[клиент, сайт, выход, 6 — TCP | 17 — UDP, порт
      сайта], …], "more": есть ли ещё} — по порядку, не больше CONNS_PART за раз; дальше — "after": последняя строка (Щ2.03); без
      соединений посредника: их путь решает имя сайта, и смену пути для них считает он сам (Link, "cut");
  {"op": "cut", "exits": [id], "clients": [адрес], "conns": [[клиент, сайт], …]} → {"ok": true, "cut": N, "udp": M} — оборвать:
      всё через эти выходы, всё этих клиентов, эти пары (из conns; большой список — частями). Ответ — когда закрыты и сокеты UDP
      (их M): с этого мига пакет клиента идёт только по правилам. **Смена пути без cut открытое не переводит** — ни TCP, ни UDP с
      соединённым сокетом: ядро отдаёт пакеты ему раньше, чем спрашивает маршрут.
"error" — последняя неудача любого соединения (и «сайт отказал»), а не здоровье выхода: его знает проверка прокси.
Пульс — файл beat, раз в секунду, пока живы оба потока: стоит — панель перезапускает программу."""
from __future__ import annotations

import array
import asyncio
import bisect
import collections
import contextlib
import ctypes
import errno
import fcntl
import gc
import hashlib
import ipaddress
import json
import mmap
import os
import platform
import resource
import select
import signal
import socket
import struct
import sys
import termios
import threading
import time
import traceback

try:                                    # в панели и тестах — пакет app, у запущенного файла — файлы рядом
    from . import behind, nftread, tcpmem
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import behind  # type: ignore[no-redef]  # noqa: E402
    import nftread  # type: ignore[no-redef]  # noqa: E402
    import tcpmem  # type: ignore[no-redef]  # noqa: E402

VERSION = 1
# --------------------------------------------------------------------------------- сроки и пределы
DIAL_SECS = 10.0                  # от приёма соединения клиента до ответа прокси «открыто»
BURST_SECS = 2.0                  # прокси выбрал вход по логину, а на сам логин молчит — пачку он не понял
BURST_SLOW = 3.0                  # без логина: ответа на запрос нет столько — сайт медленный или пачку не поняли; и столько прокси
                                  # может не сказать ни слова (кроме того, кто и способ входа называет только с ответом сайта)
BURST_TRUST = 600.0               # но не когда пачку этот прокси понимал только что
BURST_QUICK = 1.0                 # тот же запрос по шагам ответил быстрее — значит, не поняли
BURST_MISSES = 3                  # на пачку — сброс или ни слова: столько раз подряд — дальше по шагам. От одного раза — нет:
                                  # соединение могло оборваться и само (Щ2.14)
SESSIONS_MAX = 16_384             # соединений всего
CLIENT_MAX = 4096                 # и у одного адреса: один клиент не занимает все места
ACCEPT_PAUSE = 0.2                # дескрипторы кончились: столько ждём, прежде чем принимать снова
CTL_SPARE = 8                     # запасных дескрипторов: панель слышно и тогда
KEEPIDLE, KEEPINTVL, KEEPCNT = 120, 30, 4
KEEPCNT_CLIENT = 26               # пропавшего клиента ждём 15 минут (владелец 2026-12-30; как socksinput.py)
HALF_IDLE = 30                    # клиент своё закончил и ждёт ответа: спрашиваем с полуминуты тишины. Ядро помнит такое соединение минуту,
                                  # а потом и наш вопрос, и ответ сайта до клиента не доходят (nftgen, c_socks_out)
GONE_MS = 300_000                 # отправленное прокси не подтверждает столько — его нет
LOWAT, LOWAT_FAST = 65_536, 262_144  # неотправленного в сокете не больше: остальное ждёт у отправителя, а не в памяти
                                  # сервера. Мало — с начала: ядро растит окно по тому, как быстро мы читаем первые порции, и
                                  # медленному клиенту набирало мегабайты; быстрому — столько, чтобы не ждал нас
FAST = 6_000_000                  # быстрый — от стольких байт/с (и пока не стал вчетверо медленнее)
SLIM, SLIM_FAST = 16_384, 1_000_000  # открылось, когда на каждого меньше tcpmem.KEEP (полторы сотни соединений на 1 ГБ), — клиенту
                                  # неотправленного столько, пока он не забирает быстрее: триста нечитающих держали 37 МБ, теперь 11
PIPE = 262_144                    # байт за раз через канал ядра
PIPES_FREE = 64                   # пустых каналов в запасе
HELD_MAX = 16 << 20               # байт во всех каналах, чья другая сторона не читает: больше — читать мелко
COPY_MAX = 65_536                 # за раз, когда канала ядра не дали
LOOK_EVERY = 60.0                 # с: приложение не читает — как часто смотреть, цел ли сайт (как у посредника и входа SOCKS5)
RST_WAIT, RST_POLL = 30.0, 0.5    # остаток после обрыва: столько ждём, пока он доходит, и как часто смотрим
PORTION = 0.005                   # порция предела скорости, с
PORTION_MIN, PORTION_MAX = 4096, 65_536
UDP_FLOWS, UDP_CLIENT = 4096, 1024  # связок всего и у одного адреса; больше — уходит самая тихая
UDP_IDLE, UDP_SHORT = 120.0, 30.0   # молчит столько — закрыть; один вопрос и один ответ (DNS) — раньше
UDP_RETRY = 5.0                   # прокси связку не дал — столько не просить снова: иначе каждая датаграмма звонка открывала
                                  # бы новое соединение с ним
UDP_HELD = 8 << 20                # байт во всех очередях, которые ждут связку
UDP_WAIT = 512                    # пакетов в очереди одной (64 теряли начало)
UDP_LIVE = 16                     # с этого пакета у потока свой сокет
UDP_CONNS = 64                    # таких сокетов у одной связки
UDP_PEERS = 1024                  # собеседников, которых помнит связка
SPOOFS = 1024                     # сокетов с адресами сайтов для остальных ответов
UDP_BUF = 4 << 20
QUIET_SECS, QUIET_PART = 0.25, 8  # тихий поток UDP: за столько — не больше такой части предела
CTL_SECS, CTL_MAX = 5.0, 262_144
LOST_ASK = 2000                   # у скольких потоков за раз узнавать правило: у остальных — только выход
CONNS_PART = 4000                 # соединений в одном ответе "conns": ответ целиком не поместился бы у панели (Щ2.03)
HAND_MAX = 131_072                # сообщение посредника: строка JSON и первые байты клиента (до 64 КБ)
HAND_EVERY = 1.0                  # как часто говорить ему, сколько прошло и что кончилось
HAND_PART = 1000                  # ключей учёта и номеров в одном сообщении
JOIN_TRIES, JOIN_WAIT = 2, 0.005  # соединение посредника ещё не в очереди приёма: столько раз взглянуть снова, через столько
LOG_EVERY = 60.0                  # одна и та же беда выхода — в журнал не чаще
BEAT_STALE = 5.0                  # поток UDP стоит дольше — пульса нет

SO_MARK = 36
TCP_CLOSE = 7                     # tcp_info.tcpi_state
TCP_NOTSENT_LOWAT = 25            # в модуле socket есть не у каждого Python
IP_TRANSPARENT, IP_RECVORIGDSTADDR = 19, 20
IPV6_TRANSPARENT, IPV6_RECVORIGDSTADDR = 75, 74
IP_MTU_DISCOVER, IPV6_MTU_DISCOVER = 10, 23
MSG_CMSG_CLOEXEC = 0x40000000
SPLICE = getattr(os, "SPLICE_F_MOVE", 1) | getattr(os, "SPLICE_F_NONBLOCK", 2)
LINGER0, NO_LINGER = struct.pack("ii", 1, 0), struct.pack("ii", 0, 0)
FD_ERRORS = frozenset({errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM})
CMD_CONNECT, CMD_UDP = 1, 3
REPLY = {1: "general failure", 2: "not allowed by ruleset", 3: "network unreachable", 4: "host unreachable",
         5: "connection refused", 6: "TTL expired", 7: "command not supported", 8: "address type not supported"}
BAD = (OSError, ValueError, TypeError, LookupError, AttributeError)


def log(text: str) -> None:
    print(time.strftime("%Y-%m-%d %H:%M:%S"), text, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------------- адреса
def key_of(ip: str, port: int) -> bytes:
    """Адрес и порт, как их пишет SOCKS5: вид адреса, адрес, порт. Он же — ключ «куда»."""
    v6 = ":" in ip
    return ((b"\x04" + socket.inet_pton(socket.AF_INET6, ip)) if v6 else b"\x01" + socket.inet_aton(ip)) + struct.pack("!H", port)


def of_key(key: bytes) -> tuple[str, int]:
    if key[0] == 4:
        return socket.inet_ntop(socket.AF_INET6, key[1:17]), key[17] << 8 | key[18]
    return socket.inet_ntoa(key[1:5]), key[5] << 8 | key[6]


def name_key(name: str, port: int) -> bytes:
    """То же с именем сайта: адрес находит сам прокси."""
    b = name.encode("idna") if any(ord(c) > 127 for c in name) else name.encode()
    if not 0 < len(b) < 256:
        raise ValueError("bad name")
    return b"\x03" + bytes([len(b)]) + b + struct.pack("!H", port)


def relay_addr(ip: str, port: int, proxy: str) -> tuple[str, int]:
    """Куда слать датаграммы: адрес из ответа на UDP ASSOCIATE. Нули, петля, другой вид адреса или внутренний адрес не из той же сети, что
    прокси (он сам за NAT: 192.168.x у прокси из интернета, 100.64.x — у стоящего за общим адресом провайдера, Я4б.11), — адрес самого
    прокси: до такого отсюда не дойти, а 127.0.0.1 — это уже наш сервер."""
    try:
        a, p = ipaddress.ip_address(ip), ipaddress.ip_address(proxy)
    except ValueError:
        return proxy, port
    if a == p:
        return proxy, port
    # 100.64.0.0/10 — ни «частный», ни «из интернета»: сравниваются оба признака
    inner = not a.is_global and (a.is_private, a.is_global) != (p.is_private, p.is_global)
    if a.version != p.version or a.is_unspecified or a.is_loopback or a.is_multicast or a.is_link_local or inner:
        return proxy, port
    return ip, port


def transparent(s: socket.socket) -> None:
    """Сокет с адресом, которого на этом сервере нет (нужен CAP_NET_ADMIN)."""
    if s.family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, IPV6_TRANSPARENT, 1)
    else:
        s.setsockopt(socket.SOL_IP, IP_TRANSPARENT, 1)


def family(ip: str) -> int:
    return socket.AF_INET6 if ":" in ip else socket.AF_INET


def whole(s: socket.socket) -> None:
    """Датаграмма больше, чем проходит по дороге, делится, а не пропадает."""
    s.setsockopt(*((socket.IPPROTO_IPV6, IPV6_MTU_DISCOVER) if s.family == socket.AF_INET6 else (socket.SOL_IP, IP_MTU_DISCOVER)), 0)


def big(s: socket.socket) -> None:
    for way in (0, 1):
        for opt in (tcpmem.SO_FORCE[way], tcpmem.SO_PLAIN[way]):
            try:
                s.setsockopt(socket.SOL_SOCKET, opt, UDP_BUF // 2)
                break
            except OSError:
                continue


def keep(s: socket.socket, client: bool = False) -> None:
    """Пропавшая сторона не держит соединение вечно: прокси — минуты, клиент (закрытый ноутбук, телефон без сети) — 15. Мелкие порции
    уходят сразу. Срока на подтверждение (TCP_USER_TIMEOUT) у клиента нет: ядро применяет его и к тому, кто жив и отвечает, а просто
    не читает, — загрузка на паузе обрывалась через пять минут (Я4б.04). Пропавшего с неотправленным ядро и так закрывает само, тоже минут
    через 15."""
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    for opt, v in ((socket.TCP_KEEPIDLE, KEEPIDLE), (socket.TCP_KEEPINTVL, KEEPINTVL), (socket.TCP_KEEPCNT, KEEPCNT_CLIENT if client else KEEPCNT),
                   (socket.TCP_USER_TIMEOUT, 0 if client else GONE_MS), (TCP_NOTSENT_LOWAT, LOWAT)):
        s.setsockopt(socket.IPPROTO_TCP, opt, v)


def site_of(s: socket.socket) -> tuple[str, int]:
    """Куда шёл клиент: у соединения, которое отдал tproxy, это адрес самого принятого сокета."""
    return s.getsockname()[:2]


# --------------------------------------------------------------------------------- настройки
def _rate(v) -> float:
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0 else 0.0


def _port(v) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not 0 < v < 65536:
        raise ValueError(f"bad port {v!r}")
    return v


class Conf:
    """Разобранный файл настроек. Испорчен целиком или хоть одна запись — ValueError: выход без половины настроек хуже
    прежних."""

    def __init__(self, raw: bytes):
        d = json.loads(raw.decode("utf-8"))
        if not isinstance(d, dict) or d.get("version") != VERSION:
            raise ValueError("not a settings file of this version")
        self.sum = hashlib.sha256(raw).hexdigest()
        self.beat = d.get("beat") or ""
        self.tcp_mem = d.get("tcp_mem")
        self.cc = str(d.get("cc") or "")
        self.nets = [ipaddress.ip_network(n) for n in d.get("nets") or ()]
        self.exits, self.limits, self.listen, self.shared = {}, {}, {}, set()
        for uid, e in (d.get("exits") or {}).items():
            user, pw = str(e.get("user") or "").encode(), str(e.get("password") or "").encode()
            if len(user) > 255 or len(pw) > 255:
                raise ValueError(f"exit {uid}: login or password is too long")
            self.exits[uid] = {"ip": str(ipaddress.ip_address(str(e["ip"]))), "port": _port(e["port"]), "user": user, "password": pw,
                               "mark": int(e.get("mark") or 0), "burst": e.get("burst") is True,
                               "rates": (_rate(e.get("up")), _rate(e.get("down")))}
        for k, v in (d.get("limits") or {}).items():
            self.limits[str(k)] = (_rate(v.get("up")), _rate(v.get("down")))
            if v.get("shared") is True:
                self.shared.add(str(k))
        for x in d.get("listen") or []:
            lim = None if x.get("lim") is None else str(x["lim"])
            if x["exit"] not in self.exits or lim is not None and lim not in self.limits:
                raise ValueError(f"port {x['port']}: no such exit or limit")      # слушать и не знать, куда, нельзя
            self.listen[(str(x.get("host") or "127.0.0.1"), _port(x["port"]))] = (x["exit"], lim)

    @staticmethod
    def same_proxy(a: dict, b: dict) -> bool:
        return all(a[k] == b[k] for k in ("ip", "port", "user", "password", "mark"))


# --------------------------------------------------------------------------------- предел скорости
class Fair:
    """Предел скорости с очередью по соединениям (решение 3). Порции малы — 5 мс предела, соединения получают их по кругу; то,
    которое до этого молчало (щелчок в браузере), — раньше тех, кто качает. Так же устроен fq_codel ядра.

    У соединения бывает два предела — правила и выхода: сперва место в очереди первого, потом второго; взятое у первого
    заранее возвращается, если прошло меньше. UDP решает сразу, из своего потока (udp): ждать датаграмме негде."""

    def __init__(self, rate: float, loop=None):
        self.loop = loop or LOOP
        self.new, self.old, self.timer, self.running = collections.deque(), collections.deque(), None, False
        self.mu = threading.Lock()
        self.t = time.monotonic()
        self.half = 0.0
        self.got = self.lack = 0              # байт прошло и сколько раз не хватило (очередь, выброшенная датаграмма) — с начала
        self.who: set[str] = set()            # чьи — с прошлого вопроса панели (Program.shares)
        self.set_rate(rate)
        self.tokens = self.burst

    def set_rate(self, rate: float) -> None:
        self.rate = float(rate)
        self.q = int(min(PORTION_MAX, max(PORTION_MIN, self.rate * PORTION)))
        self.burst = max(self.rate * 2 * PORTION, 2.0 * self.q)
        self.slack = max(self.rate * 0.05, 16384.0)       # столько UDP может взять вперёд
        self.tokens = min(getattr(self, "tokens", self.burst), self.burst)

    def fill(self) -> None:
        now = time.monotonic()
        dt, self.t = now - self.t, now
        self.tokens = min(self.burst, self.tokens + dt * self.rate)
        self.half = min(self.slack, self.half + dt * self.rate / 2)

    def take(self, n: int) -> None:
        with self.mu:
            self.tokens -= n
            self.got += n

    def udp(self, n: int, quiet: bool) -> int:
        """Сколько из n байт UDP пропустить сейчас. Качает и TCP — им поровну (half): иначе UDP, который ни в чём не ждёт, забрал
        бы весь предел. quiet — поток тихий: звонку место есть всегда, пока вместе тихие не заняли лишнего."""
        with self.mu:
            self.fill()
            room = self.half if self.timer is not None else self.tokens + self.slack
            if quiet:
                room = max(room, self.tokens + 3 * self.slack)
            can = min(n, int(room)) if room > 0 else 0
            self.lack += can < n
            n = can
            self.tokens -= n
            self.got += n
            self.half = max(-self.slack, self.half - n)       # шёл один и брал весь предел — долга за это нет (Щ2.08)
            return n

    def back(self, n: int) -> None:
        """Взятое UDP вперёд и не пригодившееся: датаграмма целиком не влезла (Щ4.06) или её выбросил следующий предел (Щ2.13) —
        назад и пределу, и доле UDP. Без доли она таяла на выброшенном, и рядом с загрузкой UDP доставалась 1/7 вместо половины."""
        if n > 0:
            with self.mu:
                self.tokens = min(self.burst, self.tokens + n)
                self.got -= n
                self.half = min(self.slack, self.half + n)

    def enter(self, p: "Pump") -> None:
        (self.old if p.busy else self.new).append(p)
        if self.timer is None and not self.running:
            self.run()

    def run(self) -> None:
        self.timer, self.running = None, True
        try:
            with self.mu:
                self.fill()
            while self.tokens > 0 and (self.new or self.old):
                p = (self.new or self.old).popleft()
                if p.dead or p.step >= len(p.gates) or p.gates[p.step] is not self:
                    p.again()                         # закрыто, или пределы сменились, пока ждало
                elif p.step + 1 < len(p.gates):
                    self.take(self.q)
                    p.lent, p.step = (self, self.q), p.step + 1
                    p.gates[p.step].enter(p)
                else:
                    most = min(self.q, p.lent[1]) if p.lent else self.q
                    n = p.move(most)
                    self.take(n)
                    p.repay(n)
                    p.busy = n >= most
                    if p.busy and not (p.dead or p.blocked or p.eof):
                        p.step = 0
                        p.gates[0].enter(p)
                    else:
                        p.again()
        finally:
            self.running = False
        if (self.new or self.old) and self.timer is None:
            self.lack += 1
            self.timer = self.loop.call_later(max(0.001, -self.tokens / self.rate), self.run)

    def drop(self) -> None:
        """Предела больше нет: все, кто ждал, идут дальше."""
        if self.timer is not None:
            self.timer.cancel()
            self.timer = None
        for p in [*self.new, *self.old]:
            p.again()
        self.new.clear()
        self.old.clear()


# --------------------------------------------------------------------------------- TCP
class Pipes:
    """Запас каналов ядра для os.splice: канал у соединения — только пока через него идут байты (как Н27 у входа SOCKS5)."""

    def __init__(self):
        self.free: list = []
        self.made = 0

    def take(self) -> tuple:
        if self.free:
            return self.free.pop()
        r, w = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            cap = fcntl.fcntl(w, fcntl.F_SETPIPE_SZ, PIPE)
        except OSError:
            cap = COPY_MAX
        self.made += 1
        return r, w, cap

    def give(self, p: tuple, empty: bool) -> None:
        """Назад: пустой — в запас; с чужими байтами — никогда (Н27), он закрывается."""
        if empty and p[2] >= PIPE and len(self.free) < PIPES_FREE:
            self.free.append(p)
        else:
            os.close(p[0])
            os.close(p[1])
            self.made -= 1

    def close(self) -> None:
        while self.free:
            r, w, _ = self.free.pop()
            os.close(r)
            os.close(w)
            self.made -= 1


class Pump:
    """Одна сторона соединения: src → канал ядра → dst. Читает, только когда прежнее ушло."""
    __slots__ = ("s", "i", "src", "dst", "sfd", "dfd", "gates", "step", "lent", "pipe", "n", "eof", "blocked", "dead", "busy", "on",
                 "held", "done", "fast", "slim", "miss", "nap")

    def __init__(self, s: "Session", i: int, src: socket.socket, dst: socket.socket):
        self.s, self.i, self.src, self.dst = s, i, src, dst
        self.sfd, self.dfd = src.fileno(), dst.fileno()
        self.gates, self.step, self.lent, self.pipe, self.n = (), 0, None, None, 0
        self.eof = self.blocked = self.dead = self.busy = self.on = self.held = self.done = self.fast = self.slim = False
        self.miss, self.nap = 0, None         # сколько раз подряд «готов», а места нет, и таймер вместо готовности (tcpmem.nap)

    # --- очередь предела скорости ---
    def again(self) -> None:
        """Из очереди предела — снова ждать данных."""
        self.repay(0)
        self.step, self.held = 0, False
        self.listen()

    def repay(self, n: int) -> None:
        """Прошло n: взятое у первого предела вперёд — назад; и чьё это — каждому пределу."""
        if n:
            for g in self.gates:
                g.who.add(self.s.client)
        if self.lent:
            self.lent[0].take(n - self.lent[1])
            self.lent = None

    def listen(self) -> None:
        if not (self.dead or self.eof or self.on or self.blocked or self.held):
            self.on = True
            LOOP.add_reader(self.sfd, self.on_read)

    def deaf(self) -> None:
        if self.on:
            self.on = False
            LOOP.remove_reader(self.sfd)

    def on_read(self) -> None:
        if self.gates:
            self.held, self.step = True, 0
            self.deaf()
            self.gates[0].enter(self)
        else:
            self.move(PIPE)

    # --- передача ---
    def move(self, most: int) -> int:
        """Прочитать не больше most байт и отдать. → сколько прочитано."""
        if self.dead or self.blocked or self.eof:
            return 0
        prog = self.s.prog
        if not self.fast:
            most = min(most, SLIM if self.slim or prog.held >= HELD_MAX else LOWAT)
        if self.pipe is None:
            try:
                self.pipe = prog.pipes.take()
            except OSError:
                return self.copy(most)
        try:
            k = os.splice(self.sfd, self.pipe[1], min(most, self.pipe[2] - self.n), flags=SPLICE)
        except (BlockingIOError, InterruptedError):
            self.give()
            return 0
        except OSError:
            if not self.ended():
                return 0
            k = 0                             # пришедшее до обрыва ядро отдало раньше ошибки: это всё
        self.got(k)
        self.n += k
        self.flush()
        return k

    def got(self, k: int) -> None:
        if not k:
            self.eof = True
            self.deaf()
            if not self.i:
                with contextlib.suppress(OSError):
                    self.src.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, HALF_IDLE)
            return
        s = self.s
        s.ex.bytes[self.i] += k
        s.took[self.i] += k
        if s.link is not None:
            s.link.add(s.acct, self.i, k)
        if not s.hot:
            s.used = True
            s.prog.ceil.add(s)

    def ended(self) -> bool:
        """Ошибка чтения: другая сторона оборвала соединение. → ещё есть, кому отдать остаток."""
        if self.s.lost is None:
            self.s.broken(self.src)
        return not self.s.closed

    def give(self) -> None:
        if self.pipe is not None:
            self.s.prog.pipes.give(self.pipe, self.n == 0)
            self.pipe = None

    def push(self, data: bytes) -> None:
        """Байты клиента, которые посредник уже прочитал ради имени сайта, — раньше всего остального."""
        for g in self.gates:
            g.take(len(data))
        self.got(len(data))
        try:
            k = self.dst.send(data)
        except (BlockingIOError, InterruptedError):
            k = 0
        except OSError:
            self.s.broken(self.dst)
            return
        if k < len(data):                     # не влезли: остаток — в канал ядра, дальше как прочитанное
            try:
                self.pipe = self.s.prog.pipes.take()
                self.n = os.write(self.pipe[1], data[k:])
            except OSError:
                pass
            if self.n < len(data) - k:
                self.s.abort()                # начало потерять нельзя: лучше обрыв
                return
            self.flush()

    def copy(self, most: int) -> int:
        """Канала нет: дескрипторы кончились (Ш2.04). Через буфер программы: взгляд, отправка, потом чтение ровно
        отправленного — неотправленное остаётся в сокете."""
        buf = self.s.prog.buf
        try:
            n = self.src.recv_into(buf, min(most, COPY_MAX), socket.MSG_PEEK)
        except (BlockingIOError, InterruptedError):
            return 0
        except OSError:
            if not self.ended():
                return 0
            n = 0
        if not n:
            self.got(0)
            self.flush()
            return 0
        try:
            k = self.dst.send(buf[:n])
        except (BlockingIOError, InterruptedError):
            k = 0
        except OSError:
            self.s.broken(self.dst)
            return 0
        left = k
        while left:
            left -= self.src.recv_into(buf, left) or left
        if k:
            self.got(k)
        if k < n:
            self.miss = 0 if k else self.miss + 1
            self.block()
        return k

    def block(self) -> None:
        """Места в сокете нет — ждать его готовности, а если она обманывает — по часам."""
        if not self.blocked:
            self.blocked = True
            self.s.prog.held += self.n
            self.deaf()
        self.awake()
        pause = tcpmem.nap(self.miss)
        if pause is None:
            LOOP.add_writer(self.dfd, self.flush)
        else:
            self.nap = LOOP.call_later(pause, self.flush)

    def awake(self) -> None:
        if self.nap is not None:
            self.nap.cancel()
            self.nap = None
        LOOP.remove_writer(self.dfd)

    def flush(self) -> None:
        was = self.n
        while self.n:
            try:
                self.n -= os.splice(self.pipe[0], self.dfd, self.n, flags=SPLICE)
            except (BlockingIOError, InterruptedError):
                if self.blocked:
                    self.s.prog.held -= was - self.n
                self.miss = 0 if self.n < was else self.miss + 1
                self.block()
                return
            except OSError:
                if self.blocked:
                    self.s.prog.held -= was - self.n
                self.s.broken(self.dst)
                return
        self.give()
        if was:
            self.miss = 0
        if self.blocked:
            self.blocked = False
            self.s.prog.held -= was
            self.awake()
            self.listen()
        if self.eof and not self.done:
            self.done = True
            if self.s.lost is not None:
                self.s.last()
                return
            with contextlib.suppress(OSError):
                self.dst.shutdown(socket.SHUT_WR)
            self.s.half()

    def close(self) -> None:
        if self.dead:
            return
        self.dead = True
        self.repay(0)
        self.deaf()
        if self.blocked:
            self.blocked = False
            self.s.prog.held -= self.n
            self.awake()
        self.give()
        self.n = 0


class Session:
    """Соединение клиента: пока открывается прокси — Dial, потом две стороны. key — куда просить прокси (имя сайта или адрес). link —
    соединение отдал посредник правил по доменам: id и acct (ключ учёта) — его, first — уже прочитанное им начало. peer — откуда
    пришло соединение самого сервера (Program.local): посредник ещё может отдать сюда и клиента (join)."""
    __slots__ = ("prog", "ex", "lim", "cli", "px", "client", "site", "sport", "dial", "pumps", "halves", "lost", "timer", "closed", "hot",
                 "took", "used", "link", "id", "acct", "first", "peer")

    def __init__(self, prog: "Program", ex: "Exit", lim: str | None, cli: socket.socket, client: str, site: tuple, key: bytes | None = None,
                 peer: tuple | None = None, link: "Link | None" = None, uid: int = 0, acct: str = "", first: bytes = b""):
        self.prog, self.ex, self.lim, self.cli, self.client, (self.site, self.sport) = prog, ex, lim, cli, client, site
        self.px = self.dial = self.lost = self.timer = None
        self.pumps: tuple = ()
        self.halves, self.closed, self.hot, self.took, self.used = 0, False, False, [0, 0], False
        self.link, self.id, self.acct, self.first, self.peer = link, uid, acct, first, peer
        self.ex.sessions.add(self)
        prog.enter(self)
        if link is not None:
            link.live[uid] = self
        if peer is not None:
            prog.local[peer] = self
        self.dial = Dial(self.ex, CMD_CONNECT, key or key_of(*site), self.opened)
        self.dial.start()

    def join(self, cli: socket.socket, client: str, link: "Link", uid: int, acct: str, first: bytes) -> bool:
        """Посредник открыл соединение к сайту, чьё имя ни в каком списке, и правила по адресам привели его сюда: дальше — прямо с
        клиентом, без посредника в середине. Выход и предел правила уже выбрали правила nftables — по этому соединению. → False:
        через него уже что-то прошло или оно кончилось — посредник ведёт его сам, как и раньше."""
        if self.closed or self.used or self.halves or self.lost is not None or any(p.eof for p in self.pumps):
            return False
        try:
            self.prog.own(cli)
        except OSError:                       # клиента уже нет
            return False
        for p in self.pumps:
            p.close()
        old = self.cli
        self.prog.ceil.leave(old)
        self.prog.leave(self)
        self.prog.local.pop(self.peer, None)
        self.cli, self.client, self.peer = cli, client, None
        self.link, self.id, self.acct, self.first = link, uid, acct, first
        self.prog.enter(self)
        link.live[uid] = self
        old.close()
        if self.px is not None:
            self.run()
        return True

    @property
    def socks(self) -> tuple:
        return (self.cli, self.px) if self.px is not None else (self.cli,)

    def opened(self, sk: socket.socket | None, _bound=None) -> None:
        self.dial = None
        if sk is None:
            self.abort()                      # отказ сразу, а не молчание
            return
        self.px = sk
        sk.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, LINGER0)      # у принятого — от слушающего сокета (Port)
        self.prog.ceil.open(sk)
        self.run()

    def run(self) -> None:
        self.pumps = (Pump(self, 0, self.cli, self.px), Pump(self, 1, self.px, self.cli))
        self.set_gates()
        if self.prog.ceil.share() < tcpmem.KEEP:
            self.pumps[1].slim = True
            self.lowat(self.pumps[1], SLIM)
        first, self.first = self.first, b""
        if first:
            self.pumps[0].push(first)
        for p in self.pumps:
            p.listen()

    def set_gates(self) -> None:
        for p in self.pumps:
            p.gates = self.prog.gates(self.ex, self.lim, p.i)

    def pace(self, i: int, rate: float) -> None:
        """Скорость стороны i за последний просмотр (tcpmem): быстрой — порции и запас неотправленного больше."""
        if i < len(self.pumps):
            p = self.pumps[i]
            if p.dead:
                return
            if p.slim and rate > SLIM_FAST:
                p.slim = False
                self.lowat(p, LOWAT)
            if p.fast != (rate > (FAST / 4 if p.fast else FAST)):
                p.fast = not p.fast
                self.lowat(p, LOWAT_FAST if p.fast else LOWAT)

    @staticmethod
    def lowat(p: Pump, n: int) -> None:
        with contextlib.suppress(OSError):
            p.dst.setsockopt(socket.IPPROTO_TCP, TCP_NOTSENT_LOWAT, n)

    def half(self) -> None:
        self.halves += 1
        if self.halves >= 2:
            self.close()

    def broken(self, dead: socket.socket) -> None:
        """Сторона dead оборвала соединение — другая увидит обрыв, а не обычный конец, и сначала получит всё пришедшее (владелец
        2026-12-18; как socksinput.Session.broken)."""
        if self.lost is not None:             # и другая пропала: досылать некому
            self.abort()
            return
        for p in self.pumps:
            if p.src is dead:
                self.lost = p
            else:
                p.close()
        if self.lost is None or self.lost.done:
            self.close()
            return
        self.last()

    def last(self, seen: tuple = (), quiet: float = 0.0) -> None:
        """Остаток дошёл — сброс (раньше он выбросил бы очередь). RST_WAIT секунд ничего не доходит — ждать нечего."""
        if self.timer is not None:
            self.timer.cancel()
            self.timer = None
        p = self.lost
        try:
            n = struct.unpack("i", fcntl.ioctl(p.dfd, termios.TIOCOUTQ, bytes(4)))[0]
            dead = p.dst.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        except OSError:
            n, dead = 0, 1
        now = (p.done, p.n, n)
        quiet = quiet + RST_POLL if now == seen else 0.0
        if p.done and n <= 0 or dead or quiet >= RST_WAIT:
            self.abort()
            return
        self.timer = LOOP.call_later(RST_POLL, self.last, now, quiet)

    def abort(self) -> None:
        """Обрыв: сброс обеим сторонам, а не обычное закрытие. Так сокеты и стоят с начала: программу убили — сбросом закроет их и
        ядро, иначе недокачанный файл выглядел бы целым."""
        self.close(cut=True)

    def close(self, cut: bool = False) -> None:
        if self.closed:
            return
        self.closed = True
        if self.dial is not None:
            self.dial.stop()
            self.dial = None
        if self.timer is not None:
            self.timer.cancel()
            self.timer = None
        for p in self.pumps:
            p.close()
        self.prog.ceil.forget(self)
        self.ex.sessions.discard(self)
        self.prog.leave(self)
        if self.peer is not None:
            self.prog.local.pop(self.peer, None)
        if self.link is not None:
            self.link.over(self.id, self.px is None)
        for sk in self.socks:
            with contextlib.suppress(OSError):
                if not cut:                   # обычный конец: остаток ещё уходит
                    sk.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, NO_LINGER)
                sk.close()


class Dial:
    """Соединение с прокси до ответа «открыто» (CONNECT и UDP ASSOCIATE). done(сокет, (адрес, порт) из ответа) или done(None).
    Лишнего не читает: данные сайта, пришедшие сразу за ответом, остаются в сокете."""
    __slots__ = ("ex", "req", "done", "to", "user", "login", "sk", "fd", "buf", "need", "stage", "burst", "timer", "began", "end", "asked",
                 "doubt")

    def __init__(self, ex: "Exit", cmd: int, key: bytes, done):
        self.ex, self.req, self.done = ex, b"\x05" + bytes([cmd]) + b"\x00" + key, done
        # копии: сменится прокси выхода, пока мы подключаемся, — новый логин не должен уйти прежнему
        self.to, self.user, self.login = (ex.ip, ex.port), ex.user, ex.login
        self.began = LOOP.time()
        self.end = self.began + DIAL_SECS
        self.sk = self.timer = None
        self.burst, self.doubt = ex.burst, 0      # doubt: пачку прокси, похоже, не понял: 2 — выбрал способ входа и замолчал, 1 — ни слова

    def start(self) -> None:
        ex = self.ex
        self.buf, self.need, self.stage, self.fd, self.asked = b"", 0, "connect", -1, 0.0
        try:
            s = self.sk = socket.socket(family(self.to[0]), socket.SOCK_STREAM | socket.SOCK_NONBLOCK)
            if ex.mark:
                s.setsockopt(socket.SOL_SOCKET, SO_MARK, ex.mark)
            keep(s)
            e = s.connect_ex(self.to)
            if e not in (0, errno.EINPROGRESS):
                raise OSError(e, os.strerror(e))
        except OSError as e:
            self.fail(e.strerror or str(e))
            return
        self.fd = s.fileno()
        LOOP.add_writer(self.fd, self.on_open)
        self.arm(self.end - LOOP.time())

    def arm(self, secs: float) -> None:
        if self.timer is not None:
            self.timer.cancel()
        self.timer = LOOP.call_later(max(0.0, min(secs, self.end - LOOP.time())), self.late)

    def stop(self, shut: bool = True) -> None:
        if self.timer is not None:
            self.timer.cancel()
            self.timer = None
        if self.sk is not None:
            if self.fd >= 0:
                LOOP.remove_writer(self.fd)
                LOOP.remove_reader(self.fd)
            if shut:
                self.sk.close()
                self.sk = None

    def fail(self, why: str) -> None:
        self.stop()
        self.ex.note(("UDP: " if self.req[1] == CMD_UDP else "") + why)      # прокси без UDP для сайтов работает
        self.done(None, None)

    def late(self) -> None:
        self.timer = None
        if self.burst and LOOP.time() < self.end - 0.05:
            self.steps()
        else:
            self.fail("timed out")

    def steps(self) -> None:
        """Пачку прокси, похоже, не понял: то же по шагам, новым соединением, в оставшееся время."""
        self.stop()
        self.burst, self.doubt = False, 2 if len(self.buf) >= 2 else 1
        self.start()

    def on_open(self) -> None:
        LOOP.remove_writer(self.fd)
        e = self.sk.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        if e:
            self.fail(os.strerror(e))
            return
        if self.burst:
            # логин уходит сразу, поэтому предложить можно только вход по логину: выбери прокси «без пароля», он принял бы
            # логин за запрос
            data = (b"\x05\x01\x02" + self.login if self.user else b"\x05\x01\x00") + self.req
            self.need, self.stage = 8 if self.user else 6, "burst"
        else:
            data = b"\x05\x02\x00\x02" if self.user else b"\x05\x01\x00"
            self.need, self.stage = 2, "method"
        LOOP.add_reader(self.fd, self.on_data)
        if self.say(data) and self.burst and not self.ex.tardy:
            self.arm(BURST_SLOW)

    def say(self, data: bytes) -> bool:
        self.asked = LOOP.time()
        try:
            if self.sk.send(data) == len(data):
                return True
            why = "send"
        except OSError as e:
            why = e.strerror or str(e)
        self.fail(why)
        return False

    def on_data(self) -> None:
        try:
            b = self.sk.recv(self.need - len(self.buf))
        except (BlockingIOError, InterruptedError):
            return
        except OSError as e:
            self.gone(e.strerror or str(e))
            return
        if not b:
            self.gone("closed by the proxy")
            return
        was = len(self.buf)
        self.buf += b
        if self.stage == "burst" and not was:
            if LOOP.time() - self.asked > BURST_QUICK:
                self.ex.tardy = True          # отвечает на всё разом, когда ответит сайт: его молчание ничего не значит
            self.arm(DIAL_SECS)
        try:
            if len(self.buf) >= self.need:
                self.parse()
            elif self.stage == "burst":
                self.partly(was, len(self.buf))
        except OSError as e:
            self.fail(str(e))

    def partly(self, was: int, n: int) -> None:
        """Пачка отправлена, пришло начало ответа: способ входа выбран, а дальше тишина — пачку, похоже, проглотили."""
        if was < 2 <= n and self.method(self.buf):
            return
        if self.user and was < 4 <= n:
            if self.buf[3]:
                raise OSError("login rejected")
            self.arm(DIAL_SECS)               # вошли; дальше прокси ждёт сайт
        elif was < 2 <= n and (self.user or LOOP.time() - self.ex.proved > BURST_TRUST):
            self.arm(BURST_SECS if self.user else BURST_SLOW)

    def method(self, b: bytes) -> bool:
        """Способ входа, который выбрал прокси. → True: пачка не подошла, начали заново по шагам."""
        if b[0] != 5:
            raise OSError("not a SOCKS5 proxy")
        if b[1] in ((2,) if self.user and self.burst else (0, 2) if self.user else (0,)):
            return False
        if self.burst:
            self.steps()
            return True
        raise OSError("login rejected" if self.user else "the proxy wants a login")

    def gone(self, why: str) -> None:
        """Прокси закрыл соединение, не ответив до конца."""
        if self.stage == "burst":
            self.steps()
        else:
            self.fail(why)

    def parse(self) -> None:
        """Прочитано ровно need байт этой ступени."""
        b = self.buf
        if self.stage in ("burst", "method") and self.method(b):
            return
        if self.stage == "burst":
            if self.user and b[3]:
                raise OSError("login rejected")
            self.head(b[-4:])
        elif self.stage == "method" and b[1] == 2:
            self.next(self.login, 2, "login")
        elif self.stage == "login" and b[1]:
            raise OSError("login rejected")
        elif self.stage in ("method", "login"):
            self.next(self.req, 4, "head")
        elif self.stage == "head":
            self.head(b)
        elif self.stage == "name":
            self.buf, self.need, self.stage = b"", b[0] + 2, "tail3"
        else:
            self.ready(b)

    def next(self, data: bytes, need: int, stage: str) -> None:
        self.buf, self.need, self.stage = b"", need, stage
        self.say(data)

    def head(self, h: bytes) -> None:
        if h[0] != 5:
            raise OSError("not a SOCKS5 proxy")
        if h[1]:
            raise OSError(f"refused: {REPLY.get(h[1], h[1])}")
        n = {1: 6, 4: 18, 3: 1}.get(h[3])
        if n is None:
            raise OSError("bad reply of the proxy")
        self.buf, self.need, self.stage = b"", n, "name" if h[3] == 3 else f"tail{h[3]}"

    def ready(self, b: bytes) -> None:
        if self.doubt and LOOP.time() - self.asked < BURST_QUICK and self.ex.burst:
            if self.doubt > 1 or self.ex.missed(self.began):
                self.ex.burst = False         # пачка осталась без ответа, а по шагам ответил сразу
                log(f"exit {self.ex.uid}: the proxy doesn't take the request in one go, step by step from now on")
        elif self.burst:
            self.ex.proved, self.ex.misses = LOOP.time(), 0
        ip, port = self.to[0], struct.unpack("!H", b[-2:])[0]
        if self.stage == "tail1":
            ip = socket.inet_ntoa(b[:4])
        elif self.stage == "tail4":
            ip = socket.inet_ntop(socket.AF_INET6, b[:16])
        self.stop(shut=False)
        self.ex.error = None
        self.done(self.sk, (ip, port))


# --------------------------------------------------------------------------------- посредник правил по доменам
class Link:
    """Посредник правил по доменам (sniproxy.py), подключённый к сокету --hand (SOCK_SEQPACKET: сообщение доходит целиком). От него —
    строка JSON, за ней первые байты клиента, с ними сокет клиента (SCM_RIGHTS):
      {"id", "exit", "name", "ip", "port", "lim", "acct"} — соединение к сайту из правила: открыть через выход по имени сайта (адрес
          находит сам прокси); lim — номер ограничения правила или null, acct — ключ, под которым он считает трафик. Не открылось —
          клиенту сброс, отвечать ему не нужно;
      {"id", "of": [адрес, порт], "ip", "port", "acct"} — соединение, которое он открыл отсюда (of — его сторона) и которое правила
          привели в эту программу: дальше — прямо с клиентом (Session.join). Ответ — сразу: {"ok": [id]} или {"no": [id]};
      {"cut": [id, …]} — путь сменился, оборвать.
    Ему — раз в секунду, если есть что: {"sum": {acct: [от клиента, к клиенту] — байт с прошлого раза}, "end": [кончились], "bad":
    сколько из них не открылось}.
    Соединения — его: ушёл он (упал, правил по доменам больше нет) — им сброс, как если бы вёл их он сам: сменить им путь было бы
    уже некому."""

    def __init__(self, prog: "Program", sk: socket.socket):
        self.prog, self.sk, self.fd, self.closed = prog, sk, sk.fileno(), False
        self.live: dict[int, Session] = {}
        self.sums: dict[str, list] = {}
        self.ends: list[int] = []
        self.bad, self.out, self.waits = 0, collections.deque(), False
        LOOP.add_reader(self.fd, self.on_read)
        self.timer = LOOP.call_later(HAND_EVERY, self.tick)

    # --- от посредника ---
    def on_read(self) -> None:
        for _ in range(64):
            try:
                data, anc, _, _ = self.sk.recvmsg(HAND_MAX, socket.CMSG_SPACE(16), MSG_CMSG_CLOEXEC)
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                data, anc = b"", ()
            got = array.array("i")
            for lev, typ, d in anc:
                if (lev, typ) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                    got.frombytes(d[:len(d) - len(d) % got.itemsize])
            socks = [socket.socket(fileno=fd) for fd in got]
            if not data:
                self.close()
                return
            try:
                self.take(data, socks.pop() if socks else None)
            except BAD as e:
                self.prog.grumble(f"a connection of the domain rules is refused: {e!r}")
            for sk in socks:
                sk.close()

    def take(self, data: bytes, sk: socket.socket | None) -> None:
        head, _, first = data.partition(b"\n")
        d = None
        try:
            d = json.loads(head)
            for i in d.get("cut") or ():
                s = self.live.get(i)
                if s is not None:
                    self.prog.st["cut"] += 1
                    s.abort()
            if "id" not in d:
                return
            if sk is None:                    # дескрипторы кончились: ядро сокет не отдало
                raise OSError("no socket")
            if "of" in d:
                self.join(d, sk, first, JOIN_TRIES)
                sk = None
                return
            client, ex = sk.getpeername()[0], self.prog.exits.get(d["exit"])
            if ex is None or self.prog.full(client):
                self.prog.st["refused"] += 1
                self.over(d["id"], True)
                return
            self.prog.own(sk)
            key, lim = name_key(d["name"], d["port"]), d.get("lim")
            self.prog.st["taken"] += 1
            cli, sk = sk, None
            Session(self.prog, ex, None if lim is None else str(lim), cli, client, (d["ip"], d["port"]), key, link=self, uid=d["id"],
                    acct=d["acct"], first=first)
        except BAD:
            if isinstance(d, dict) and "id" in d:
                self.over(d["id"], True)
            raise
        finally:
            if sk is not None:
                reset(sk)

    def join(self, d: dict, cli: socket.socket, first: bytes, tries: int) -> None:
        key = (*d["of"], d["ip"], d["port"])
        s = self.prog.local.get(key)
        if s is None and not self.closed:     # сообщение обогнало приём
            for p in list(self.prog.ports.values()):
                self.prog.on_accept(p)
            s = self.prog.local.get(key)
            if s is None and tries:
                LOOP.call_later(JOIN_WAIT, self.join, d, cli, first, tries - 1)
                return
        ok = False
        if s is not None and not self.closed:
            with contextlib.suppress(*BAD):
                client = cli.getpeername()[0]
                if self.prog.full(client):
                    self.prog.st["refused"] += 1
                    s.abort()
                ok = s.join(cli, client, self, d["id"], d["acct"], first)
        if ok:
            self.prog.st["joined"] += 1
        else:
            cli.close()                       # свой дескриптор: у посредника остался его
        self.say({"ok" if ok else "no": [d["id"]]})

    # --- ему ---
    def add(self, acct: str, i: int, n: int) -> None:
        b = self.sums.get(acct)
        if b is None:
            b = self.sums[acct] = [0, 0]
        b[i] += n

    def over(self, uid: int, bad: bool) -> None:
        self.live.pop(uid, None)
        self.ends.append(uid)
        self.bad += bad

    def tick(self) -> None:
        self.timer = LOOP.call_later(HAND_EVERY, self.tick)
        if not self.out:                      # не читает — подождёт: байты складываются
            self.report()

    def report(self) -> None:
        while (self.sums or self.ends) and not self.closed:
            part = {k: self.sums.pop(k) for k in list(self.sums)[:HAND_PART]}
            ends, self.ends = self.ends[:HAND_PART], self.ends[HAND_PART:]
            bad, self.bad = self.bad, 0
            self.say({"sum": part, "end": ends, "bad": bad})

    def say(self, msg: dict) -> None:
        if not self.closed:
            self.out.append(json.dumps(msg).encode())
            self.flush()

    def flush(self) -> None:
        while self.out:
            try:
                self.sk.send(self.out[0])
            except (BlockingIOError, InterruptedError):
                if not self.waits:
                    self.waits = True
                    LOOP.add_writer(self.fd, self.flush)
                return
            except OSError:
                self.close()
                return
            self.out.popleft()
        if self.waits:
            self.waits = False
            LOOP.remove_writer(self.fd)

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        self.timer.cancel()
        LOOP.remove_reader(self.fd)
        LOOP.remove_writer(self.fd)
        self.sk.close()
        self.prog.links.discard(self)
        for s in list(self.live.values()):
            s.abort()


# --------------------------------------------------------------------------------- UDP
def _nr(name: str) -> int | None:
    return {"x86_64": {"recvmmsg": 299, "sendmmsg": 307}, "aarch64": {"recvmmsg": 243, "sendmmsg": 269}}.get(platform.machine(), {}).get(name)


def mmsg_calls() -> tuple:
    """recvmmsg и sendmmsg: (сокет, адрес таблицы, сколько) → сколько или -1 (ctypes.get_errno). Мимо libc, где номер вызова
    известен: musl (образ панели) вместо sendmmsg зовёт sendmsg по одному."""
    lib = ctypes.CDLL(None, use_errno=True)
    out = []
    for name, tail in (("recvmmsg", (0x40, None)), ("sendmmsg", (0x40,))):       # MSG_DONTWAIT
        nr = _nr(name)
        if nr is not None:
            f = lib["syscall"]
            f.restype = ctypes.c_long
            f.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_long, *([ctypes.c_void_p] if len(tail) == 2 else [])]
            out.append(lambda fd, tab, n, f=f, nr=nr, tail=tail: f(nr, fd, tab, n, *tail))
        else:
            f = lib[name]
            f.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, *([ctypes.c_void_p] if len(tail) == 2 else [])]
            out.append(lambda fd, tab, n, f=f, tail=tail: f(fd, tab, n, *tail))
    return tuple(out)


class Batch:
    """Пачки UDP: до N датаграмм за вызов. Место каждой — целая датаграмма, но память занимают только тронутые страницы. Вверх
    данные ложатся сразу после места под заголовок SOCKS5 (hl байт), вниз — заголовок срезается адресом: без склейки."""
    N, S = 64, 65_560

    def __init__(self, hl: int):
        self.hl = hl
        self.rx, self.tx = mmsg_calls()
        self.keep: list = []
        self.mm = mmap.mmap(-1, self.N * self.S)
        self.buf = memoryview(self.mm)
        base, most = self.addr(self.mm), 65_535
        self.up_r, self.up_len, _ = self.vec(base + hl, most)
        self.up_s, _, self.up_iov = self.vec(base, 0)
        self.dn_r, self.dn_len, _ = self.vec(base, most)
        self.dn_s, _, self.dn_iov = self.vec(base + hl, 0)

    def addr(self, b) -> int:
        c = (ctypes.c_char * len(b)).from_buffer(b)
        self.keep.append(c)
        return ctypes.addressof(c)

    def vec(self, base: int, n: int) -> tuple:
        """Таблица struct mmsghdr[N] и её iovec: (адрес, длины — слово 16·i + 14, iovec — длина в 2·i + 1)."""
        iov, msg = bytearray(16 * self.N), bytearray(64 * self.N)
        ia, ma = self.addr(iov), self.addr(msg)
        for i in range(self.N):
            struct.pack_into("=QQ", iov, 16 * i, base + i * self.S, n)
            struct.pack_into("=QIxxxxQQQQixxxxIxxxx", msg, 64 * i, 0, 0, ia + 16 * i, 1, 0, 0, 0, 0)
        return ma, memoryview(msg).cast("I"), memoryview(iov).cast("Q")

    def send(self, fd: int, tab: int, n: int) -> None:
        if n > 0 and self.tx(fd, tab, n) < 0 and ctypes.get_errno() == errno.ECONNREFUSED:
            self.tx(fd, tab, n)               # это был отложенный отказ на прежнюю отправку; сейчас — сама отправка

    def up(self, c: "Conn") -> None:
        """От клиента к прокси: пачка живого потока."""
        f, ln, iov, buf, hl = c.f, self.up_len, self.up_iov, self.buf, self.hl
        k = self.rx(c.fd, self.up_r, self.N)          # ошибку (ICMP «порт недоступен») ядро отдаёт один раз: читать дальше
        if k <= 0:
            return
        h, tot = c.head, 0
        for i in range(k):
            n = ln[16 * i + 14]
            buf[i * self.S:i * self.S + hl] = h
            iov[2 * i + 1] = n + hl
            tot += n
        if c.gates[0]:
            had, was = k, tot
            k, tot = f.cut(c.gates[0], 0, [ln[16 * i + 14] for i in range(k)], tot)
            if k < had:
                f.loop.lose(f, c.key, had - k, was - tot)
        self.send(f.fd, self.up_s, k)
        f.moved(0, tot, k)

    def down(self, f: "Flow") -> None:
        """От прокси к клиенту: ответы одного собеседника подряд — одним вызовом с его сокета."""
        S, buf, ln, iov, hl = self.S, self.buf, self.dn_len, self.dn_iov, self.hl
        k = self.rx(f.fd, self.dn_r, self.N)
        i = tot = cnt = 0
        while i < k:
            key, j = bytes(buf[i * S + 3:i * S + hl]), i
            while j < k and buf[j * S + 3:j * S + hl] == key:
                iov[2 * j + 1] = max(0, ln[16 * j + 14] - hl)
                j += 1
            m, n = j - i, sum(iov[2 * x + 1] for x in range(i, j))
            # заголовок короче, датаграмма — часть (FRAG) или адрес другого вида — чужое
            if ln[16 * i + 14] >= hl and not buf[i * S + 2] and key[0] == (1 if hl == 10 else 4):
                c = f.conns.get(key)
                gates = c.gates[1] if c else f.ex.gates_down(f, key)
                if gates:
                    m, n = f.cut(gates, 1, [iov[2 * x + 1] for x in range(i, j)], n)
                if c:
                    self.send(c.fd, self.dn_s + 64 * i, m)
                else:
                    f.loop.answer(key, f.src, [buf[x * S + hl:x * S + hl + iov[2 * x + 1]] for x in range(i, i + m)])
                tot += n
                cnt += m
            i = j
        if cnt:
            f.moved(1, tot, cnt)


class Flow:
    """UDP одного адреса и порта клиента: одна связка с прокси на всех его собеседников. Живёт в потоке UDP."""
    __slots__ = ("loop", "ex", "src", "ctl", "out", "fd", "wait", "at", "dead", "peers", "conns", "n", "win", "batch")

    def __init__(self, loop: "UdpLoop", ex: "Exit", src: tuple):
        self.loop, self.ex, self.src = loop, ex, src
        self.ctl = self.out = None
        self.fd, self.at, self.dead = -1, time.monotonic(), False
        self.wait: list | None = []           # датаграммы, пока связки нет
        self.peers: dict = {}                 # ключ собеседника → [пакетов от клиента, порт, на который пришли]
        self.conns: dict[bytes, Conn] = {}
        self.n = [0, 0]                       # пакетов от клиента и к нему
        self.win = [0.0, 0, 0.0, 0]           # окно тихого потока: начало и байт, в каждую сторону
        self.batch = loop.batch(22 if ":" in src[0] else 10)

    def moved(self, i: int, n: int, k: int) -> None:
        self.at = time.monotonic()
        self.n[i] += k
        self.ex.ubytes[i] += n

    def quiet(self, i: int, n: int, rate: float) -> bool:
        """Поток тихий (звонок, игра): за QUIET_SECS прошло не больше 1/QUIET_PART предела."""
        now, w = time.monotonic(), self.win
        if now - w[2 * i] > QUIET_SECS:
            w[2 * i], w[2 * i + 1] = now, 0
        w[2 * i + 1] += n
        return w[2 * i + 1] <= max(4096.0, rate * QUIET_SECS / QUIET_PART)

    def cut(self, gates: tuple, i: int, sizes: list, tot: int) -> tuple[int, int]:
        """Сколько датаграмм пачки проходит под пределами и сколько в них байт; остальные — выброшены: ждать им негде."""
        quiet, took = self.quiet(i, tot, min(g.rate for g in gates)), []
        for g in gates:
            can = g.udp(tot, quiet)
            g.who.add(self.src[0])
            took.append((g, can))
            while sizes and tot > can:
                tot -= sizes.pop()
        for g, can in took:                   # у каждого — ровно то, что прошло все
            g.back(can - tot)
        return len(sizes), tot

    # --- связка ---
    def opened(self, ctl: socket.socket | None, bound=None) -> None:
        if self.dead:
            if ctl is not None:
                ctl.close()
            return
        if ctl is None:
            self.drop()                       # остаётся на UDP_RETRY (stale): её датаграммы — прочь
            self.at = time.monotonic()
            return
        self.ctl = ctl
        try:
            ip, port = relay_addr(bound[0], bound[1], self.ex.ip)
            o = self.out = socket.socket(family(ip), socket.SOCK_DGRAM | socket.SOCK_NONBLOCK)
            if self.ex.mark:
                o.setsockopt(socket.SOL_SOCKET, SO_MARK, self.ex.mark)
            whole(o)                          # с заголовком SOCKS5 она длиннее, чем слал клиент
            big(o)
            o.connect((ip, port))
        except OSError as e:
            self.ex.note(f"UDP: {e.strerror or e}")
            self.close()
            return
        self.fd = o.fileno()
        self.loop.on(self.fd, lambda: self.batch.down(self))
        self.loop.on(ctl.fileno(), self.on_ctl)
        for p in self.wait:
            self.put(p)
        self.unwait()

    def drop(self) -> None:
        """Связки не будет (прокси не дал или поток закрывают): всё, что её ждало, — выброшено, а ядро это уже посчитало (Щ2.12, Э1.01)."""
        for p in self.wait or ():
            hl = 10 if p[3] == 1 else 22
            self.loop.lose(self, p[3:hl], 1, len(p) - hl)
        self.unwait()

    def unwait(self) -> None:
        for p in self.wait or ():
            self.loop.held -= len(p)
        self.wait = None

    def on_ctl(self) -> None:
        """Прокси закрыл связку (или прислал лишнее — не важно)."""
        try:
            if self.ctl.recv(256):
                return
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            pass
        self.close()

    def put(self, data) -> None:
        try:
            self.out.send(data)
        except ConnectionRefusedError:
            with contextlib.suppress(OSError):
                self.out.send(data)
        except OSError:
            pass

    def up(self, port: "Port", key: bytes, data: memoryview) -> None:
        """Датаграмма клиента с общего сокета: начало потока, редкие собеседники."""
        n = len(data)
        if self.wait is None and self.out is None:
            self.loop.lose(self, key, 1, n)
            return                            # прокси связку не дал
        gates = self.ex.prog.gates(port.ex, port.lim, 0)
        if gates and self.cut(gates, 0, [n], n)[0] < 1:
            self.loop.lose(self, key, 1, n)
            return
        p = self.peers.get(key)
        if p is None:
            if len(self.peers) >= UDP_PEERS:
                self.peers.clear()
            p = self.peers[key] = [0, port]
        p[0] += 1
        p[1] = port
        if self.wait is not None:
            if len(self.wait) < UDP_WAIT and self.loop.held + n < UDP_HELD:
                pkt = b"\0\0\0" + key + bytes(data)
                self.wait.append(pkt)
                self.loop.held += len(pkt)
            else:
                self.loop.lose(self, key, 1, n)
        else:
            self.put(b"\0\0\0" + key + bytes(data))
            if p[0] >= UDP_LIVE and key not in self.conns and len(self.conns) < UDP_CONNS:
                with contextlib.suppress(OSError):
                    self.conns[key] = Conn(self, port, key)
        self.moved(0, n, 1)

    def stale(self, now: float) -> bool:
        if self.wait is None and self.out is None:
            return now - self.at > UDP_RETRY
        return now - self.at > (UDP_SHORT if self.n[0] <= 2 and self.n[1] <= 2 else UDP_IDLE)

    def close(self) -> None:
        if self.dead:
            return
        self.dead = True
        self.drop()                           # связки так и не дождались
        self.loop.forget(self)
        for c in list(self.conns.values()):
            c.close()
        for s in (self.ctl, self.out):
            if s is not None:
                self.loop.off(s.fileno())
                s.close()


class Conn:
    """Живой поток «клиент ↔ собеседник»: соединённый сокет с адресом собеседника. Ядро отдаёт ему пакеты раньше общего сокета,
    без адресов в каждом, и их можно читать пачкой. Раньше и маршрута: сменился путь — закрыть (cut)."""
    __slots__ = ("f", "s", "fd", "head", "key", "port", "gates")

    def __init__(self, f: Flow, port: "Port", key: bytes):
        self.f, self.port, self.key, self.head = f, port, key, b"\0\0\0" + key
        self.set_gates()
        s = self.s = socket.socket(family(f.src[0]), socket.SOCK_DGRAM | socket.SOCK_NONBLOCK)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            transparent(s)
            whole(s)
            big(s)
            s.bind(of_key(key))
            s.connect(f.src)
        except OSError:
            s.close()
            raise
        self.fd = s.fileno()
        f.loop.on(self.fd, lambda: f.batch.up(self))

    def set_gates(self) -> None:
        self.gates = tuple(self.f.ex.prog.gates(self.port.ex, self.port.lim, i) for i in (0, 1))

    def close(self) -> None:
        self.f.conns.pop(self.key, None)
        self.f.peers.pop(self.key, None)
        self.f.loop.off(self.fd)
        self.s.close()


class UdpLoop(threading.Thread):
    """Весь UDP — в своём потоке с epoll: на пакет меньше работы Python, и загрузки TCP звонок не задерживают. Его сокеты и связки
    трогает только он: закрытый из другого потока дескриптор тут же достался бы новому соединению, и байты ушли бы чужому.
    Остальные зовут call()."""

    def __init__(self, prog: "Program"):
        super().__init__(name="udp", daemon=True)
        self.prog = prog
        self.ep, self.h, self.todo = select.epoll(), {}, collections.deque()
        self.wake = os.eventfd(0, os.EFD_NONBLOCK | os.EFD_CLOEXEC)
        self.flows: dict[tuple, Flow] = {}    # (выход, клиент) → связка
        self.per: dict[str, set] = {}         # адрес клиента → его связки
        self.spoofs: dict[bytes, socket.socket] = {}
        self.batches: dict[int, Batch] = {}
        self.held, self.alive, self.over = 0, time.monotonic(), False
        self.cuts = 0                         # сокетов живых потоков закрыто по просьбе панели
        self.mu = threading.Lock()
        self.lost: dict[tuple, int] = {}      # (выход, адрес и порт клиента, куда) → байт от клиента, которые дальше не пошли (lose)
        self.buf = memoryview(bytearray(65_536))
        self.on(self.wake, self.calls)

    def lose(self, f: "Flow", key: bytes, k: int, n: int) -> None:
        """k датаграмм клиента (n байт) выброшены — пределом или потому, что прокси связку не дал. Ядро их уже посчитало в его трафик,
        вместе с заголовками IP и UDP: панель вычтет (Щ2.12)."""
        x = (f.ex.uid, *f.src[:2], key)
        with self.mu:
            self.lost[x] = self.lost.get(x, 0) + n + k * (28 if key[0] == 1 else 48)

    def batch(self, hl: int) -> Batch:
        b = self.batches.get(hl)
        if b is None:
            b = self.batches[hl] = Batch(hl)
        return b

    def on(self, fd: int, cb) -> None:
        self.h[fd] = cb
        self.ep.register(fd, select.EPOLLIN)

    def off(self, fd: int) -> None:
        if self.h.pop(fd, None) is not None:
            with contextlib.suppress(OSError):
                self.ep.unregister(fd)

    def call(self, fn, *a) -> None:
        self.todo.append((fn, a))
        os.eventfd_write(self.wake, 1)

    def calls(self) -> None:
        with contextlib.suppress(OSError):
            os.eventfd_read(self.wake)
        while self.todo:
            fn, a = self.todo.popleft()
            try:
                fn(*a)
            except Exception:
                os.eventfd_write(self.wake, 1)        # остальные просьбы — не забыть
                raise

    def run(self) -> None:
        pruned = said = 0.0
        while not self.over:
            try:
                for fd, _ in self.ep.poll(1.0):
                    cb = self.h.get(fd)
                    if cb:
                        cb()
                now = self.alive = time.monotonic()
                if now - pruned >= 1:
                    pruned = now
                    self.prune(now)
            except Exception:  # noqa: BLE001 — одна ошибка не должна молча оставить без UDP всех
                if time.monotonic() - said >= LOG_EVERY:
                    said = time.monotonic()
                    log("UDP: " + traceback.format_exc().strip())
                time.sleep(0.01)

    def prune(self, now: float) -> None:
        for f in [f for f in self.flows.values() if f.stale(now)]:
            f.close()

    def on_udp(self, port: "Port") -> None:
        for _ in range(64):
            try:
                n, anc, _, src = port.udp.recvmsg_into([self.buf], 64)
            except OSError:
                return
            key = None
            for lev, typ, d in anc:
                if lev == socket.SOL_IP and typ == IP_RECVORIGDSTADDR:
                    key = b"\x01" + d[4:8] + d[2:4]
                elif lev == socket.IPPROTO_IPV6 and typ == IPV6_RECVORIGDSTADDR:
                    key = b"\x04" + d[8:24] + d[2:4]
            if key is None or key[1] == 127 and key[0] == 1:
                continue                      # прислали прямо на порт, а не через правила: куда — неизвестно
            f = self.flows.get((port.ex, src[:2])) or self.new_flow(port.ex, src[:2])
            f.up(port, key, self.buf[:n])

    def new_flow(self, ex: "Exit", src: tuple) -> Flow:
        mine = self.per.setdefault(src[0], set())
        for pool, most in ((mine, UDP_CLIENT if self.prog.ours(src[0]) else UDP_FLOWS), (self.flows.values(), UDP_FLOWS)):
            if len(pool) >= most:
                min(pool, key=lambda f: f.at).close()      # мест нет — уходит та, что молчит дольше всех
        f = self.flows[(ex, src)] = Flow(self, ex, src)
        self.per.setdefault(src[0], set()).add(f)
        LOOP.call_soon_threadsafe(self.prog.associate, f)
        return f

    def forget(self, f: Flow) -> None:
        if self.flows.get((f.ex, f.src)) is f:
            del self.flows[(f.ex, f.src)]
        mine = self.per.get(f.src[0])
        if mine is not None:
            mine.discard(f)
            if not mine:
                del self.per[f.src[0]]

    def answer(self, key: bytes, src: tuple, parts: list) -> None:
        """Ответ редкого собеседника: сокет с его адресом, не соединённый."""
        s = self.spoofs.get(key)
        try:
            if s is None:
                s = socket.socket(family(src[0]), socket.SOCK_DGRAM | socket.SOCK_NONBLOCK)
                try:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    transparent(s)
                    whole(s)
                    s.bind(of_key(key))
                except OSError:
                    s.close()
                    raise
                if len(self.spoofs) >= SPOOFS:
                    self.spoofs.pop(next(iter(self.spoofs))).close()
                self.spoofs[key] = s
            for p in parts:
                s.sendto(p, src)
        except OSError:
            pass

    # --- по просьбе главного потока ---
    def listen(self, port: "Port") -> None:
        self.on(port.udp.fileno(), lambda: self.on_udp(port))

    def unlisten(self, port: "Port") -> None:
        self.off(port.udp.fileno())
        port.udp.close()

    def cut(self, exits: set, clients: set, pairs: set) -> None:
        for f in list(self.flows.values()):
            if f.ex in exits or f.src[0] in clients:
                self.cuts += len(f.conns)
                f.close()
                continue
            for k in [k for k in f.conns if (f.src[0], of_key(k)[0]) in pairs]:
                self.cuts += 1
                f.conns[k].close()

    def regate(self) -> None:
        for f in self.flows.values():
            for c in f.conns.values():
                c.set_gates()

    def finish(self) -> None:
        for f in list(self.flows.values()):
            f.close()
        for s in self.spoofs.values():
            s.close()
        self.spoofs = {}
        self.over = True

    def shut(self) -> None:
        self.ep.close()
        os.close(self.wake)


# --------------------------------------------------------------------------------- программа
class Exit:
    """Один выход: его прокси, пределы, соединения и счётчики. bytes пишет главный поток, ubytes — поток UDP."""

    def __init__(self, prog: "Program", uid: str, d: dict):
        self.prog, self.uid = prog, uid
        self.sessions: set[Session] = set()
        self.bytes, self.ubytes = [0, 0], [0, 0]
        self.fails, self.error, self.error_at = 0, None, 0.0
        self.strange()
        self.fair: list[Fair | None] = [None, None]
        self.set(d)

    def set(self, d: dict) -> None:
        self.d = d
        self.ip, self.port, self.user, self.mark, self.burst = d["ip"], d["port"], d["user"], d["mark"], d["burst"]
        self.login = b"\x01" + bytes([len(d["user"])]) + d["user"] + bytes([len(d["password"])]) + d["password"]

    def strange(self) -> None:
        """Прокси новый: что узнали о прежнем, к нему не относится."""
        self.proved = -BURST_TRUST            # когда прокси последний раз понял пачку
        self.tardy = False                    # первое слово говорит только с ответом сайта
        self.misses, self.missed_at = 0, -1e9 # подряд: пачка — сброс или ни слова, а по шагам ответил сразу

    def missed(self, began: float) -> bool:
        """Ещё один такой раз (соединение начали в began) → пора ли по шагам всегда. Начатые вместе — один раз: сбой был один."""
        if began > self.missed_at:
            self.misses, self.missed_at = self.misses + 1, LOOP.time()
        return self.misses >= BURST_MISSES

    def note(self, why: str) -> None:
        """Соединение через прокси не открылось."""
        self.fails += 1
        self.error, self.error_at = why, time.monotonic()
        self.prog.grumble(f"exit {self.uid}: {why}")

    def gates_down(self, f: Flow, key: bytes) -> tuple:
        p = f.peers.get(key)
        return self.prog.gates(self, p[1].lim if p else None, 1)


class Port:
    """Порт программы: какой выход и какой предел правила."""

    def __init__(self, prog: "Program", host: str, port: int):
        self.ex: Exit | None = None
        self.lim: str | None = None
        self.addr = (host, port)
        self.tcp = self.socket(host, port, socket.SOCK_STREAM)
        try:
            keep(self.tcp, client=True)       # принятые соединения наследуют всё это
            self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, LINGER0)
            if prog.cc:
                try:
                    self.tcp.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, prog.cc.encode())
                except OSError:
                    prog.no_cc = True         # ядро не умеет или нельзя (LXC): как обычно
            self.tcp.listen(4096)
            self.udp = self.socket(host, port, socket.SOCK_DGRAM)
        except OSError:
            self.tcp.close()
            raise
        try:
            if self.udp.family == socket.AF_INET6:
                self.udp.setsockopt(socket.IPPROTO_IPV6, IPV6_RECVORIGDSTADDR, 1)
            else:
                self.udp.setsockopt(socket.SOL_IP, IP_RECVORIGDSTADDR, 1)
            big(self.udp)
        except OSError:
            self.tcp.close()
            self.udp.close()
            raise

    @staticmethod
    def socket(host: str, port: int, typ: int) -> socket.socket:
        s = socket.socket(family(host), typ | socket.SOCK_NONBLOCK)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            transparent(s)
            s.bind((host, port))
        except OSError:
            s.close()
            raise
        return s


class Program:
    def __init__(self, conf_path: str, ctl_path: str = "", hand_path: str = ""):
        self.conf_path, self.ctl_path, self.hand_path = conf_path, ctl_path, hand_path
        self.conf = self.read()
        self.exits: dict[str, Exit] = {}
        self.lims: dict[str, list] = {}       # номер → [Fair от клиентов, Fair к клиентам]
        self.parts: dict[str, list] = {}      # номер общего с ядром предела → наша доля [от клиентов, к клиентам]
        self.nft: tuple = ("", None)          # (таблица, nftread.Reader)
        self.lost: dict[tuple, int] = {}      # (клиент, выход, номер правила | None) → байт UDP от него выброшено с запуска (Щ2.12)
        self.ports: dict[tuple, Port] = {}
        self.clients: dict[str, int] = {}     # адрес клиента → его соединений
        self.count = 0                        # соединений всего
        self.local: dict[tuple, Session] = {}         # соединения самого сервера: (его адрес и порт, адрес и порт сайта) → соединение
        self.links: set[Link] = set()         # посредник правил по доменам
        self.dials: set[Dial] = set()         # рукопожатия связок UDP
        self.pipes, self.held = Pipes(), 0    # held — байт в каналах, чья другая сторона не читает
        self.buf = memoryview(bytearray(COPY_MAX))
        self.cc, self.no_cc = "", False
        self.ceil = tcpmem.Ceiling(LOOP.call_later, self.conf.tcp_mem)
        self.udp = UdpLoop(self)
        self.st = dict(accepted=0, refused=0, stray=0, fd_full=0, cut=0, reloads=0, taken=0, joined=0)
        self._ctl, self._hand, self._spare, self._tasks, self._beat, self._look = None, None, [], set(), None, None
        self.said: dict[str, float] = {}      # строка журнала → когда написана
        self.born = time.monotonic()

    def read(self) -> Conf:
        with open(self.conf_path, "rb") as f:
            return Conf(f.read())

    # --- запуск и останов ---
    def start(self) -> dict:
        """→ порты, которые не открылись."""
        LOOP.set_exception_handler(self.oops)
        if self.ctl_path:
            self._ctl = self.ctl_listen(self.ctl_path)
            LOOP.add_reader(self._ctl.fileno(), self.ctl_accept)
            self.spare()
        if self.hand_path:
            self._hand = self.ctl_listen(self.hand_path, socket.SOCK_SEQPACKET)
            LOOP.add_reader(self._hand.fileno(), self.hand_accept)
        self.udp.start()
        failed = self.apply(self.conf)[1]
        self.beat()
        self._look = LOOP.call_later(LOOK_EVERY, self.look)
        return failed

    def look(self) -> None:
        """Заметить обрыв там, где его не видно (Щ2.15; как socksinput.Server.look): приложение перестало читать, а сайт тем временем
        оборвал — его сокет не читается, пока не ушло прежнее; или сторона своё закончила, и читать её больше незачем: клиента давно
        нет, а прокси своё не закрывает — место держалось бы навсегда (Я2а.21). Дальше — как при любом обрыве: остаток, потом сброс."""
        self._look = LOOP.call_later(LOOK_EVERY, self.look)
        for ex in self.exits.values():
            for s in list(ex.sessions):
                p = next((p for p in s.pumps if (p.blocked or p.eof) and s.lost is None and gone(p.src)), None)
                if p is not None:
                    s.broken(p.src)

    def close(self) -> None:
        for p in self.ports.values():
            LOOP.remove_reader(p.tcp.fileno())
            p.tcp.close()
        for ex in self.exits.values():
            for s in list(ex.sessions):
                s.abort()                     # сбросом: обычный конец выглядел бы докачанным файлом
        for x in list(self.links):
            x.report()                        # последние байты — посреднику
            x.close()
        for d in self.dials:
            d.stop()
        if self.udp.is_alive():
            for p in self.ports.values():
                self.udp.call(self.udp.unlisten, p)
            self.udp.call(self.udp.finish)
            self.udp.join(3)
        self.udp.shut()
        self.ports = {}
        for h in filter(None, (self._beat, self._look)):
            h.cancel()
        if self.nft[1] is not None:
            self.nft[1].close()
        for sk in filter(None, (self._ctl, self._hand)):
            LOOP.remove_reader(sk.fileno())
            sk.close()
        self._ctl = self._hand = None
        for t in self._tasks:
            t.cancel()
        self.pipes.close()
        while self._spare:
            os.close(self._spare.pop())

    def oops(self, loop, ctx: dict) -> None:
        """Ошибка в обработчике одного соединения — закрыть его: событие осталось бы и повторялось бы вечно."""
        o = getattr(getattr(ctx.get("handle"), "_callback", None), "__self__", None)
        self.grumble(f"{ctx.get('message')}: {ctx.get('exception')!r}")
        s = o if isinstance(o, Session) else getattr(o, "s", None)
        if isinstance(s, Session):
            s.abort()
        elif isinstance(o, Dial):
            o.fail("internal error")

    def grumble(self, text: str) -> None:
        """В журнал — не чаще раза в минуту одно и то же."""
        now = time.monotonic()
        if now - self.said.get(text, -LOG_EVERY) >= LOG_EVERY:
            if len(self.said) > 256:
                self.said.clear()
            self.said[text] = now
            log(text)

    def beat(self) -> None:
        self._beat = LOOP.call_later(1.0, self.beat)
        p = self.conf.beat
        if not p or not self.udp.is_alive() or time.monotonic() - self.udp.alive > BEAT_STALE:
            return
        try:
            os.utime(p)
        except FileNotFoundError:
            with contextlib.suppress(OSError):
                open(p, "a").close()
        except OSError:
            pass

    # --- настройки ---
    def apply(self, c: Conf) -> tuple[int, dict]:
        """Новые настройки → (сколько соединений оборвано, порты, которые не открылись). Сначала обрывается то, чей прокси
        сменился: новое соединение через него пошло бы уже к новому."""
        self.conf = c
        self.ceil.set_low(c.tcp_mem)
        self.cc = c.cc
        gone = [ex for uid, ex in self.exits.items() if uid not in c.exits or not Conf.same_proxy(ex.d, c.exits[uid])]
        cut = self.cut(gone)
        for uid in [u for u in self.exits if u not in c.exits]:
            del self.exits[uid]
        for uid, d in c.exits.items():
            ex = self.exits.get(uid)
            if ex is None:
                ex = self.exits[uid] = Exit(self, uid, d)
            elif ex.d != d:
                same = Conf.same_proxy(ex.d, d)
                learned = ex.burst if ex.d["burst"] == d["burst"] and same else d["burst"]
                ex.set(d)
                if not same:
                    ex.strange()
                ex.burst = learned            # что прокси не понимает пачку, программа могла узнать и сама
            ex.fair = [self.fair(ex.fair[i], d["rates"][i]) for i in (0, 1)]
        old, self.lims = self.lims, {}
        self.parts = {k: self.parts.get(k) or [0.5, 0.5] for k in c.shared}
        for k, r in c.limits.items():
            was, part = old.pop(k, (None, None)), self.parts.get(k, (1, 1))
            self.lims[k] = [self.fair(was[i], r[i] * part[i]) for i in (0, 1)]
        for pair in old.values():
            for g in filter(None, pair):
                g.drop()
        for ex in self.exits.values():
            for s in ex.sessions:
                s.set_gates()
        failed = self.listen(c.listen)
        self.udp.call(self.udp.regate)
        return cut, failed

    @staticmethod
    def fair(g: Fair | None, rate: float) -> Fair | None:
        """Предел с новой скоростью: прежний объект остаётся — в его очереди ждут соединения."""
        if not rate:
            if g is not None:
                g.drop()
            return None
        if g is None:
            return Fair(rate)
        if g.rate != rate:
            g.set_rate(rate)
        return g

    def gates(self, ex: Exit, lim: str | None, i: int) -> tuple:
        """Пределы соединения в сторону i (0 — от клиента): правила, потом выхода."""
        r = self.lims.get(lim, (None, None))[i] if lim is not None else None
        e = ex.fair[i]
        return (r, e) if r and e else (r,) if r else (e,) if e else ()

    def listen(self, want: dict) -> dict:
        failed = {}
        for k in [k for k in self.ports if k not in want]:
            p = self.ports.pop(k)
            LOOP.remove_reader(p.tcp.fileno())
            p.tcp.close()
            self.udp.call(self.udp.unlisten, p)
        for k, (uid, lim) in want.items():
            p = self.ports.get(k)
            if p is None:
                try:
                    p = Port(self, *k)
                except OSError as e:
                    failed[str(k[1])] = e.strerror or str(e)
                    log(f"port {k[1]}: {failed[str(k[1])]}")
                    continue
            p.ex, p.lim = self.exits[uid], lim
            if k not in self.ports:
                self.ports[k] = p
                LOOP.add_reader(p.tcp.fileno(), self.on_accept, p)
                self.udp.call(self.udp.listen, p)
        return failed

    def reload(self) -> dict:
        try:
            c = self.with_spare(self.read)
        except BAD as e:
            log(f"the settings are not read, the old ones stay: {e}")
            return {"ok": False, "error": str(e)}
        cut, failed = self.apply(c)
        self.st["reloads"] += 1
        return {"ok": True, "cut": cut, "failed": failed}

    # --- приём ---
    def on_accept(self, port: Port) -> None:
        for _ in range(64):
            try:
                c, peer = port.tcp.accept()
            except (BlockingIOError, InterruptedError):
                return
            except OSError as e:
                if e.errno in FD_ERRORS:
                    self.rest(port.tcp, self.on_accept, port)
                return
            c.setblocking(False)
            self.st["accepted"] += 1
            site = site_of(c)
            if site == port.addr or site[0].startswith("127."):
                self.st["stray"] += 1         # пришли прямо на порт, а не через правила
                reset(c)
                continue
            mine = not self.ours(peer[0])     # соединение самого сервера: посредник, DNS, проверки
            if self.full(peer[0], mine):
                self.st["refused"] += 1
                reset(c)
            else:
                Session(self, port.ex, port.lim, c, peer[0], site, peer=(*peer[:2], *site) if mine else None)

    def full(self, client: str, mine: bool = False) -> bool:
        """Больше соединений нельзя: всего или у этого клиента."""
        return self.count >= SESSIONS_MAX or not mine and self.clients.get(client, 0) >= CLIENT_MAX

    def enter(self, s: Session) -> None:
        self.count += 1
        self.clients[s.client] = self.clients.get(s.client, 0) + 1

    def leave(self, s: Session) -> None:
        self.count -= 1
        n = self.clients.get(s.client, 1) - 1
        if n:
            self.clients[s.client] = n
        else:
            self.clients.pop(s.client, None)

    def own(self, c: socket.socket) -> None:
        """Сокет клиента, который отдал посредник: всё то же, что у принятых здесь (Port)."""
        c.setblocking(False)
        keep(c, client=True)
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, LINGER0)
        if self.cc and not self.no_cc:
            with contextlib.suppress(OSError):
                c.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, self.cc.encode())

    def ours(self, ip: str) -> bool:
        """Адрес клиента, а не самого сервера: посредник правил по доменам ведёт отсюда соединения сразу всех клиентов."""
        a = ipaddress.ip_address(ip)
        return not self.conf.nets or any(a in n for n in self.conf.nets if n.version == a.version)

    def associate(self, f: Flow) -> None:
        """Связка UDP для потока f: рукопожатие — здесь, готовый сокет — в поток UDP."""
        # 0.0.0.0:0 — откуда придут датаграммы, заранее не известно
        def done(sk, bound):
            self.dials.discard(d)
            self.udp.call(f.opened, sk, bound)
        d = Dial(f.ex, CMD_UDP, key_of("::" if ":" in f.ex.ip else "0.0.0.0", 0), done)
        self.dials.add(d)
        d.start()

    # --- обрыв по просьбе панели ---
    def cut(self, exits=(), clients=(), pairs=()) -> int:
        exits, clients, pairs = set(exits), set(clients), set(pairs)
        if not (exits or clients or pairs):
            return 0
        gone = [s for ex in self.exits.values() for s in ex.sessions
                if ex in exits or s.client in clients or (s.client, s.site) in pairs and s.link is None]
        for s in gone:
            s.abort()
        self.udp.call(self.udp.cut, exits, clients, pairs)
        self.st["cut"] += len(gone)
        return len(gone)

    def conns(self, clients, rows=()) -> list:
        """rows — сети за клиентами (behind.py): соединения из них — их же."""
        whose, clients = behind.Behind(rows).client, {str(x) for x in clients}
        want = lambda ip: whose(ip) in clients  # noqa: E731
        out = {(s.client, s.site, uid, socket.IPPROTO_TCP, s.sport) for uid, ex in self.exits.items() for s in ex.sessions
               if want(s.client) and s.link is None}
        for f in list(self.udp.flows.values()):           # другой поток: копии словарей
            if want(f.src[0]):
                out |= {(f.src[0], ip, f.ex.uid, socket.IPPROTO_UDP, port) for ip, port in map(of_key, list(f.conns))}
        return sorted(map(list, out))

    def stats(self) -> dict:
        now = time.monotonic()
        flows = collections.Counter(f.ex.uid for f in list(self.udp.flows.values()))
        return {"ok": True, "version": VERSION, "pid": os.getpid(), "up_secs": round(now - self.born), "conf": self.conf.sum,
                "ports": sorted(k[1] for k in self.ports), "cc": "" if self.no_cc else self.cc,
                "mem": self.ceil.total, "mem_peak": self.ceil.peak, "mem_low": self.ceil.low, "tight": len(self.ceil.tight),
                "pipes": self.pipes.made, "held": self.held, "links": len(self.links), **self.st,
                "exits": {uid: {"up": ex.bytes[0] + ex.ubytes[0], "down": ex.bytes[1] + ex.ubytes[1], "tcp": len(ex.sessions),
                                "udp": flows[uid], "fails": ex.fails, "error": ex.error,
                                "error_age": round(now - ex.error_at) if ex.error else None, "burst": ex.burst}
                          for uid, ex in self.exits.items()}}

    # --- предел, общий с ядром (engine/share.py) ---
    def shares(self, table: str) -> dict:
        """Что идёт под общими пределами у нас и у ядра: по сторонам [от клиентов, к клиентам] — сколько прошло и не поместилось с
        начала, и у скольких клиентов что-то шло. kern — null: счётчиков ядра не прочесть."""
        if self.nft[0] != table and self.parts:
            if self.nft[1] is not None:
                self.nft[1].close()
            try:
                self.nft = (table, nftread.Reader(table))
            except OSError as e:
                log(f"the kernel's counters: {e}")
                self.nft = ("", None)
        nft, out = self.nft[1], {}
        for k, part in self.parts.items():
            pair, who = self.lims[k], set()
            for g in filter(None, pair):
                who |= g.who
                g.who = set()
            on = [w if g else None for w, g in zip("ud", pair)]
            out[k] = {"part": part, "got": [g.got if g else 0 for g in pair], "lack": [g.lack if g else 0 for g in pair], "who": len(who),
                      "kern": nft and {"got": [w and nft.counter(f"rp_{k}_{w}") for w in on],
                                       "lost": [w and nft.counter(f"rd_{k}_{w}") for w in on], "who": nft.count(f"rc_{k}")}}
        return {"ok": True, "lims": out}

    def losses(self) -> dict:
        """Сколько UDP от клиентов выброшено с запуска: [[клиент, выход, номер правила, байт], …]. Номер правила — из метки соединения в
        conntrack (её ставят правила nftables, по ней ядро и считает); записи уже нет — null."""
        with self.udp.mu:
            new, self.udp.lost = self.udp.lost, {}
        ct = None
        if new:
            with contextlib.suppress(OSError):
                ct = nftread.Reader()
        for i, ((uid, ip, port, key), n) in enumerate(new.items()):
            slot = ct.rule(ip, port, *of_key(key)) if ct is not None and i < LOST_ASK else None
            k = (ip, uid, slot)
            self.lost[k] = self.lost.get(k, 0) + n
        if ct is not None:
            ct.close()
        return {"ok": True, "born": self.born, "lost": [[*k, n] for k, n in self.lost.items()]}

    def share(self, want: dict) -> dict:
        """Новые доли: {номер: {"u" | "d": доля}}."""
        for k, ways in want.items():
            for i, w in enumerate("ud"):
                if k in self.parts and w in ways:
                    self.parts[k][i] = min(1.0, max(0.01, float(ways[w])))
                    if self.lims[k][i]:
                        self.lims[k][i].set_rate(self.conf.limits[k][i] * self.parts[k][i])
        return {"ok": True}

    # --- дескрипторы кончились ---
    def spare(self) -> None:
        while len(self._spare) < CTL_SPARE:
            try:
                self._spare.append(os.open(os.devnull, os.O_RDONLY | os.O_CLOEXEC))
            except OSError:
                return

    def with_spare(self, fn):
        """То, что нужно панели (принять её соединение, прочитать настройки): дескриптора нет — отдать запасной."""
        try:
            return fn()
        except OSError as e:
            if e.errno not in FD_ERRORS or not self._spare:
                raise
            os.close(self._spare.pop())
            try:
                return fn()
            finally:
                self.spare()

    def rest(self, sk: socket.socket, cb, *a) -> None:
        """Принять нечем: сокет остаётся готовым, и цикл звал бы приём без остановки. Снять его ненадолго."""
        self.st["fd_full"] += 1
        self.grumble("out of file descriptors: new connections wait")
        fd = sk.fileno()
        LOOP.remove_reader(fd)
        LOOP.call_later(ACCEPT_PAUSE, lambda: sk.fileno() == fd and LOOP.add_reader(fd, cb, *a))

    # --- сокет управления ---
    @staticmethod
    def ctl_listen(path: str, typ: int = socket.SOCK_STREAM) -> socket.socket:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
        s = socket.socket(socket.AF_UNIX, typ)
        old = os.umask(0o077)                 # чужим — ничего, с самого создания
        try:
            s.bind(path)
        except OSError:
            s.close()
            raise
        finally:
            os.umask(old)
        s.listen(8)
        s.setblocking(False)
        return s

    def ctl_accept(self) -> None:
        for _ in range(8):
            try:
                c, _ = self.with_spare(self._ctl.accept)
            except (BlockingIOError, InterruptedError):
                return
            except OSError as e:
                if e.errno in FD_ERRORS:
                    self.rest(self._ctl, self.ctl_accept)
                return
            t = LOOP.create_task(self.ctl_conn(c))
            self._tasks.add(t)
            t.add_done_callback(self._tasks.discard)

    @staticmethod
    def trusted(c: socket.socket) -> bool:
        """С той стороны — root или свой пользователь."""
        return peer_uid(c) in (0, os.geteuid())

    def hand_accept(self) -> None:
        """Подключился посредник правил по доменам."""
        try:
            c, _ = self.with_spare(self._hand.accept)
        except (BlockingIOError, InterruptedError):
            return
        except OSError as e:
            if e.errno in FD_ERRORS:
                self.rest(self._hand, self.hand_accept)
            return
        if not self.trusted(c):
            c.close()
            return
        c.setblocking(False)
        self.links.add(Link(self, c))

    async def ctl_conn(self, c: socket.socket) -> None:
        try:
            c.setblocking(False)
            if not self.trusted(c):
                return
            async with asyncio.timeout(CTL_SECS):
                buf = b""
                while b"\n" not in buf:
                    part = await LOOP.sock_recv(c, CTL_MAX)
                    if not part or len(buf) > CTL_MAX:
                        return
                    buf += part
                req, was = json.loads(buf.split(b"\n", 1)[0]), self.udp.cuts
                ans = self.do(req)
                if isinstance(req, dict) and req.get("op") == "cut" and ans["ok"]:
                    ans["udp"] = await self.udp_done() - was
                await LOOP.sock_sendall(c, json.dumps(ans).encode() + b"\n")
        except (*BAD, TimeoutError) as e:
            log(f"a control message is refused: {e!r}")
        finally:
            c.close()
            self.spare()

    async def udp_done(self) -> int:
        """Поток UDP сделал всё, о чём его просили до этого, — сколько его живых сокетов закрыто по просьбам панели. Не дождаться
        (CTL_SECS) — ответа не будет, и панель спросит снова: сокет, закрытый позже ответа, успел бы принять ещё пакет клиента."""
        f = LOOP.create_future()
        self.udp.call(lambda: LOOP.call_soon_threadsafe(lambda n=self.udp.cuts: f.done() or f.set_result(n)))
        return await f

    def do(self, req) -> dict:
        op = req.get("op") if isinstance(req, dict) else None
        if op == "reload":
            return self.reload()
        if op == "stats":
            return self.stats()
        if op == "shares":
            return self.shares(str(req.get("table") or ""))
        if op == "share":
            return self.share(req["set"])
        if op == "lost":
            return self.losses()
        if op == "conns":
            rows, after = self.conns(req.get("clients") or [], req.get("behind")), req.get("after")
            rows = rows[bisect.bisect_right(rows, after):] if after else rows
            return {"ok": True, "conns": rows[:CONNS_PART], "more": len(rows) > CONNS_PART}
        if op == "cut":
            pairs = [tuple(map(str, x)) for x in req.get("conns") or [] if isinstance(x, list) and len(x) == 2]
            return {"ok": True, "cut": self.cut([self.exits[u] for u in req.get("exits") or [] if u in self.exits],
                                                map(str, req.get("clients") or []), pairs)}
        return {"ok": False, "error": f"unknown op {op!r}"}


def gone(s: socket.socket) -> bool:
    """Соединения больше нет: другая сторона его оборвала (или ядро не дождалось ответа)."""
    try:
        return s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0] == TCP_CLOSE
    except OSError:
        return True


def peer_uid(c: socket.socket) -> int:
    """Чей процесс на той стороне сокета Unix — отвечает ядро."""
    return struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]


def reset(c: socket.socket) -> None:
    with contextlib.suppress(OSError):
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, LINGER0)
    c.close()


# --------------------------------------------------------------------------------- запуск
LOOP: asyncio.AbstractEventLoop = None        # type: ignore[assignment]  — цикл главного потока


def main(argv=None) -> int:
    global LOOP
    import argparse
    p = argparse.ArgumentParser(description="AWG Router SOCKS5 exits")
    p.add_argument("--conf", required=True, help="settings file written by the panel")
    p.add_argument("--ctl", default="", help="control socket")
    p.add_argument("--hand", default="", help="socket where the domain handler passes connections")
    a = p.parse_args(argv)
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft < hard:
        resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
    LOOP = asyncio.new_event_loop()
    try:
        prog = Program(a.conf, a.ctl, a.hand)
        for sig in (signal.SIGTERM, signal.SIGINT):
            LOOP.add_signal_handler(sig, LOOP.stop)
        LOOP.add_signal_handler(signal.SIGHUP, prog.reload)
        failed = prog.start()
    except BAD as e:
        log(f"not started: {e}")
        return 1
    log(f"started: {len(prog.exits)} exits, ports {sorted(k[1] for k in prog.ports)}" + (f", failed {failed}" if failed else ""))
    gc.collect()
    gc.freeze()                               # всё, что есть сейчас, останется до конца: сборщик его не перебирает
    LOOP.run_forever()
    prog.close()
    LOOP.run_until_complete(asyncio.sleep(0))
    LOOP.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
