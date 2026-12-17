"""Вход SOCKS5 — программа на открытом порту (1.27.0, этап 2.4, часть 3; устройство С23–С29 и замер части 2 — журнал
заметок владельца 2026-12-10).

Приложение (Telegram, браузер, программа на самом сервере) пользуется сервером как прокси SOCKS5 с логином и паролем. Для
маршрутизатора каждый пользователь — отдельный клиент, как клиент VPN: всё его — TCP (CONNECT), UDP (UDP ASSOCIATE) и
**запросы имён** — уходит из входа с **его** адреса в подсети входа. По адресу маршрутизатор применяет к нему правила, выходы,
«Блокировать», лимиты и учёт без своих исключений. Адреса пользователей — один маршрут `local` на всю подсеть входа (его
ставит вход, часть 3б): программа только привязывает свои сокеты к адресу пользователя и никогда не открывает соединение без
него — непривязанный сокет ушёл бы с адресом самого входа, а страж входа такое не пропускает.

Только стандартная библиотека; данные TCP — `os.splice` через канал ядра (без копирования в программу: обычный буфер на
соединение — 560 МБ на 1000 соединений, замер части 2). Работает в своём контейнере из образа панели (`python3 -m
app.socksinput`) и в панель ничего не импортирует: панель передаёт ей всё файлом настроек и через сокет управления.

Что делает (и что проверяют тесты `tests/test_v127_socks.py`, каждая защита — с ломкой):
- SOCKS5 (RFC 1928) только с логином и паролем (RFC 1929); CONNECT и UDP ASSOCIATE, BIND — отказ 0x07;
- пароли в файле — солью и SHA-256; неверный пароль отвечается так же, как верный (хеш считается всегда);
- перебор (С28): 8 неверных за 10 минут с адреса (IPv6 — с сети /64) — дальше отказ без проверки, пока окно не пройдёт;
  со всей сети IPv6 /48 — 32; повтор той же неверной пары «логин и пароль» с того же адреса — не новая ошибка (Ч6.04:
  устройство с прежним паролем закрывало прокси всем за тем же адресом), счёт идёт по разным парам; соединения до логина:
  с адреса (IPv6 — /64) до 96 сразу (Ч6.29: телефон «весь через прокси» подключается десятками соединений разом), с сети
  IPv6 /48 — до 192, всего до 1024, на всё до запроса — 10 секунд; всего полно — новое соединение вытесняет самое старое
  ждущее у адреса (сети /48), у которого ждущих больше всех (Н20, часть 5в2: наплыв «пустых» соединений из одной сети не
  закрывает прокси остальным); счётчик «неверный пароль за сутки» и число адресов — для «Сервера» (часть 4), сообщений в
  Telegram нет;
- один логин — не больше 2048 соединений (Ч3а.02: утёкшая ссылка занимала все места программы, и не входил никто), не
  больше 256 имён, которые разбираются сразу (Ч3а.04); лишнему — отказ на запрос, а не на логин;
- дескрипторы процесса кончились — приём ждёт (ACCEPT_PAUSE), а не крутит процессор, открытые соединения ждут канал, а не
  обрываются, а сокет управления и файл настроек берут запасные дескрипторы: панель слышно всегда, удалённый
  пользователь теряет доступ сразу (Ч3а.06);
- «Принимать подключения» (С27) — второй слой после файрвола: «откуда» по адресу отправителя до логина; локальные —
  127/8 и ::1, адреса самого сервера, 10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7, fe80::/10; снятая галочка
  закрывает и уже открытые соединения с таких адресов;
- адрес IPv6 назначения и имя, у которого есть только адреса IPv6, — 0x08 «тип адреса не поддерживается» (правило «готово к
  IPv6»; путь по варианту «IPv6 для клиентов» — 1.28.0); подключение по IPv6 к самому прокси — можно (адрес сервера);
- в свою подсеть, на 127/8, 0/8 и групповые адреса — отказ 0x02 (пользователи не видят друг друга, вход — никого);
- имена (С29) программа спрашивает сама, с адреса пользователя, у серверов из настроек (при «DNS на сервере» страж входа
  ведёт их к общей программе DNS); обрезанный ответ — повтор по TCP с того же адреса; кэш — у каждого пользователя свой;
  сервер ответил ошибкой (не «нет такого имени») — спрашивается следующий (Ч6.19); у имени несколько адресов — пробуются
  по очереди в общем сроке, каждый через запрет назначений (Ч6.28);
- пользователи и настройки меняются на ходу (сокет управления или SIGHUP): удалённый, выключенный, с новым паролем или
  адресом — обрыв его соединений сразу (сбросом, RST: ждущее в очереди к нему не досылается), остальные не замечают;
- порт слушает не она: панель открывает его в сети хоста и передаёт сокеты (SCM_RIGHTS) по сокету управления (С25) — так
  вход видит настоящий адрес каждого клиента; новый порт открытые соединения TCP не рвёт;
- UDP (часть 5в2): связки «с любого порта» одного логина с одного адреса — одна группа (Н17: датаграммы потоков приходят не в
  том порядке, в каком открывались связки, и поток «прилипал» к чужой связке и умирал с ней); ответ — с адреса, на который
  клиент слал (Н18: у сервера несколько адресов); клиенту из интернета, подключившемуся к частному адресу (облако с NAT 1:1),
  в ответе на UDP ASSOCIATE — публичный адрес сервера из настроек (Н19), а не нули; разные логины за одним адресом ждут
  первой датаграммы по очереди (Ч6.09, Turn): пока непонятно, чья датаграмма, она никому не уходит, а с очередью
  «непонятно» не бывает; поток, чью связку успел занять и закрыть соседний поток того же логина, ждёт на её месте
  (Assoc.spare), и датаграмма с порта, который только что был у другого логина, чужой связки не займёт (gone): иначе она
  ушла бы с адреса другого пользователя, по его правилам;
- часть 6в2: кончившаяся связка группы отдаёт сопоставление, которое первым помолчит ASSOC_QUIET, — живой поток рядом не
  трогается (Н26); каналы ядра для os.splice — из общего запаса только на время передачи, молчащие соединения их не держат
  (Н27: от своего пользователя после ~512 соединений каналы были мельче); проверка назначения датаграммы запоминается у
  сопоставления (Н28).

Сокет управления (`--ctl`, Unix, только тот же пользователь — root): одна строка JSON в каждую сторону.
  {"op": "listen"} + сокеты → {"ok": true, "tcp": [порты], "udp": [порты]} — сокеты, которые уже слушаются, не трогаются;
  {"op": "reload"} → {"ok": true, "users": N, "dropped": M} или {"ok": false, "error": …} — прежние настройки остаются;
  {"op": "sites", "users": [адрес пользователя, …]} → {"ok": true, "sites": {адрес пользователя: [адрес сайта, …]}} — с чем
      у них открыты соединения CONNECT;
  {"op": "cut", "conns": [[адрес пользователя, адрес сайта], …]} → {"ok": true, "cut": N} — сбросить эти соединения: у них
      сменился путь (Ч6.27), остальные соединения пользователя живут;
  {"op": "stats"} → счётчики, порты, сколько пользователей подключено, неверные пароли за сутки, отпечаток файла настроек в
      силе (conf).
"""
from __future__ import annotations

import asyncio
import collections
import errno
import fcntl
import hashlib
import hmac
import ipaddress
import json
import logging
import logging.handlers
import os
import re
import resource
import secrets
import signal
import socket
import stat
import struct
import sys
import termios
import time

log = logging.getLogger("awgr.socks")

VERSION = 1                       # формат файла настроек входа

# --------------------------------------------------------------------------------- сроки и пределы (С28)
HANDSHAKE_SECS = 10.0             # от приёма до запроса: пустые соединения вход не занимают
CONNECT_SECS = 10.0               # на запрос CONNECT — на все адреса имени вместе
CONNECT_NEXT = 3.0                # не больше — на адрес, после которого есть следующий (Ч6.28)
ADDRS_MAX = 8                     # адресов имени (больше не пробуем)
DNS_SECS = 2.0                    # ожидание ответа одного сервера DNS
DNS_TRIES = 2                     # обходов списка серверов DNS
DNS_PORT = 53
PRE_PER_KEY = 96                  # соединений до логина с одного адреса (IPv6 — /64; Ч6.29)
PRE_PER_NET = 192                 # соединений до логина с одной сети IPv6 /48 (Н20)
PRE_TOTAL = 1024                  # соединений до логина всего (полно — вытесняется самое старое у самого большого, Н20)
FAIL_MAX, FAIL_NET_MAX, FAIL_WINDOW = 8, 32, 600.0
FAIL_KEYS_MAX = 100_000           # адресов в счётчике перебора (больше — забываются самые старые)
SESSIONS_MAX = 16_384             # соединений всего (у каждого — до 6 дескрипторов)
USER_SESSIONS_MAX = 2048          # соединений одного логина (Ч3а.02; честной программе — десятки, «всему телефону» — сотни)
ACCEPT_PAUSE = 0.2                # дескрипторы кончились: столько ждём, прежде чем пробовать снова (Ч3а.06)
CTL_SPARE = 2                     # запасных дескрипторов: соединение управления и файл настроек
FD_ERRORS = frozenset({errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM})
UDP_BATCH = 64                    # датаграмм за одно пробуждение
RST_WAIT = 30.0                  # сторона оборвала: остаток ждёт другую, пока хоть что-то доходит, и ещё столько
RST_POLL = 0.1                    # как часто смотреть, дошёл ли остаток
PIPES_FREE = 64                   # пустых каналов ядра в запасе (Н27): больше — закрываются
ASSOC_QUIET = 5.0                 # сопоставление группы, которое молчит столько, — тихое: его и отдаёт кончившаяся связка (Н26)
ASSOC_TURN = 3.0                  # очередь логинов одного адреса: связка, молчащая столько, закрывается, если ждёт другой (Ч6.09)
GONE_SECS = 30.0                  # порт клиента столько помнится за логином, чьё сопоставление кончилось (дольше NAT сам меняет порт)
UDP_PENDING_MAX = 64              # датаграмм на имя, которое ещё разбирается
UDP_NAMES_MAX = 64                # имён, которые ждут разбора, у одного сопоставления (Ч3а.04)
UDP_HELD_MAX = 262_144            # байт, которые ждут разбора имён, у одного сопоставления
ASKING_MAX = 256                  # имён одного пользователя, которые спрашиваются сразу (Ч3а.04)
DSTS_MAX = 256                    # проверенных назначений у сопоставления (Н28; больше — проверяются каждый раз)
DNS_CACHE_MAX = 256               # имён в кэше пользователя
DNS_TTL_MAX, DNS_TTL_MIN, DNS_NEG_TTL, DNS_FAIL_TTL = 300, 5, 30, 5
DAY = 86_400
FAIL_ADDRS_MAX = 100_000          # адресов в счётчике «неверный пароль за сутки»
CTL_SECS = 5.0                    # на одно сообщение управления
CTL_MAX = 65_536                  # байт в сообщении панели
ANSWER_MAX = 8 * CTL_MAX          # байт в ответе ("sites" — до SESSIONS_MAX адресов сайтов)
KEEPIDLE, KEEPINTVL, KEEPCNT = 120, 30, 4   # исчезнувший клиент (телефон без сети) не держит соединение вечно

IP_BIND_ADDRESS_NO_PORT = 24      # порт выбирает connect: у каждого адреса пользователя — свои порты
IP_PKTINFO = getattr(socket, "IP_PKTINFO", 8)                 # адрес назначения датаграммы и адрес отправителя ответа (Н18)
IPV6_RECVPKTINFO = getattr(socket, "IPV6_RECVPKTINFO", 49)
IPV6_PKTINFO = getattr(socket, "IPV6_PKTINFO", 50)
ANC_SIZE = socket.CMSG_SPACE(20)  # in6_pktinfo — 20 байт, in_pktinfo — 12
F_GETPIPE_SZ = 1032
SPLICE_FLAGS = getattr(os, "SPLICE_F_MOVE", 1) | getattr(os, "SPLICE_F_NONBLOCK", 2)

REP_OK, REP_FAIL, REP_NOT_ALLOWED, REP_NET, REP_HOST, REP_REFUSED, REP_TTL, REP_CMD, REP_ATYP = range(9)
ATYP_V4, ATYP_NAME, ATYP_V6 = 1, 3, 4
CMD_CONNECT, CMD_BIND, CMD_UDP = 1, 2, 3
M_USERPASS, M_NONE_OK = 2, 0xFF

# локальные (С27): сам сервер, его контейнеры и частные сети; адреса самого сервера панель передаёт в настройках ("own")
LOCAL_NETS = tuple(ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
    "::1/128", "fc00::/7", "fe80::/10"))
# назначения, куда пользователю нельзя никогда: «этот хост», петля входа, групповые и служебные; своя подсеть — из настроек
DENY_ALWAYS = tuple(ipaddress.ip_network(n) for n in ("0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4"))

LABEL_RE = re.compile(r"[A-Za-z0-9_-]{1,63}")
HEX_RE = re.compile(r"[0-9a-f]+")


class Refuse(Exception):
    """Отказ запросу с кодом ответа SOCKS5."""

    def __init__(self, code: int):
        super().__init__(code)
        self.code = code


# --------------------------------------------------------------------------------- адреса
def peer_ip(addr) -> str:
    """Адрес отправителя из ответа accept/recvfrom: '::ffff:1.2.3.4' → '1.2.3.4' (двойной сокет IPv6 принимает и IPv4),
    зона fe80::1%eth0 — без неё."""
    ip = addr[0] if isinstance(addr, tuple) else str(addr)
    ip = ip.split("%", 1)[0]
    if ip.startswith("::ffff:") and "." in ip:
        return ip[7:]
    return ip


def is_local(ip: str, own=frozenset()) -> bool:
    """«Из локальной сети» (С27): петля, адреса самого сервера, частные сети. Остальное — интернет. Непонятный адрес —
    не локальный (галочка «Из интернета» его и решает)."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if ip in own:
        return True
    return any(a.version == n.version and a in n for n in LOCAL_NETS)


def fail_keys(ip: str) -> tuple[str, str | None]:
    """Ключи предела перебора (как у входа в панель, api/auth): адрес IPv4 или сеть IPv6 /64, и у IPv6 — её /48."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ip, None
    if a.version == 4:
        return str(a), None
    return (str(ipaddress.ip_network(f"{a}/64", strict=False)),
            "net:" + str(ipaddress.ip_network(f"{a}/48", strict=False)))


def pre_keys(ip: str) -> tuple[str, str]:
    """Ключи предела соединений до логина (Н20): адрес IPv4 (сеть — он же) или сеть IPv6 /64 и её /48."""
    k, net = fail_keys(ip)
    return k, (net or k)


def bnd_for(local: str, client: str, own=frozenset(), public=()) -> str:
    """Адрес в ответе на UDP ASSOCIATE — куда клиенту слать датаграммы. Адрес, на который он подключился; но если клиент
    из интернета, а этот адрес частный (облако с NAT 1:1: публичного адреса на интерфейсе нет), — публичный адрес сервера
    того же вида из настроек (public — входящие адреса SOCKS5, их даёт панель; Н19, часть 5в2): hev, sing-box и звонки
    Telegram шлют датаграммы ровно на адрес из ответа, и нули у них — «послать самому себе». Публичного того же вида нет —
    нули его вида (Xray подставляет адрес прокси сам)."""
    if is_local(client, own) or not is_local(local):
        return local
    v = ipaddress.ip_address(local).version
    for p in public:
        if ipaddress.ip_address(p).version == v and not is_local(p):
            return p
    return "::" if v == 6 else "0.0.0.0"


def addr_bytes(ip: str) -> bytes:
    """ATYP и адрес для ответа SOCKS5: IPv4 — 1 и 4 байта, IPv6 — 4 и 16."""
    a = ipaddress.ip_address(ip)
    return (bytes([ATYP_V4]) + a.packed) if a.version == 4 else (bytes([ATYP_V6]) + a.packed)


# --------------------------------------------------------------------------------- пароли
def digest(salt_hex: str, password: bytes) -> str:
    return hashlib.sha256(bytes.fromhex(salt_hex) + password).hexdigest()


def hash_password(password: str, salt_hex: str | None = None) -> dict:
    """Пароль для файла настроек входа: соль и SHA-256. Пароль у людей — случайные 20 знаков (С28), вписанный руками — от 8:
    подбор по сети держит предел перебора; файл — только у root, а сам пароль панель хранит у себя (его показывают
    клиенту)."""
    salt_hex = salt_hex or secrets.token_hex(16)
    return {"salt": salt_hex, "hash": digest(salt_hex, password.encode())}


DUMMY_SALT = "00" * 16            # неизвестный логин — хеш всё равно считается (время ответа одно)


# --------------------------------------------------------------------------------- настройки
class User:
    __slots__ = ("login", "salt", "hash", "addr", "sessions", "assocs", "cache", "asking")

    def __init__(self, login: str, salt: str, hash_: str, addr: str):
        self.login, self.salt, self.hash, self.addr = login, salt, hash_, addr
        self.sessions: set = set()
        self.assocs: set = set()
        self.cache: dict = {}         # имя → (адреса по порядку проб | None, до какого времени, код отказа)
        self.asking: dict = {}        # имя → future идущего запроса (одинаковые не спрашиваются дважды)

    def same(self, o: "User") -> bool:
        return (self.salt, self.hash, self.addr) == (o.salt, o.hash, o.addr)


class Conf:
    """Файл настроек входа (его пишет панель, write_config): подсеть пользователей, серверы DNS, «Принимать подключения»,
    адреса самого сервера, пользователи с солью, хешем и адресом. Испорченная запись пользователя пропускается (вслух в
    журнал), испорченный файл — ValueError: программа остаётся на прежних настройках."""

    def __init__(self, d: dict, digest: str = ""):
        if not isinstance(d, dict) or d.get("version") != VERSION:
            raise ValueError("not a settings file of this version")
        self.sum = digest             # SHA-256 прочитанного файла: панель по stats сверяет, тот ли файл в силе (часть 3б2)
        self.subnet = None
        if d.get("subnet"):
            self.subnet = ipaddress.ip_network(str(d["subnet"]), strict=False)
            if self.subnet.version != 4:
                raise ValueError("the users' subnet must be IPv4")
        self.dns = []
        for x in d.get("dns") or []:
            a = ipaddress.ip_address(str(x))
            if a.version != 4:
                raise ValueError(f"DNS server {x}: IPv4 only")
            self.dns.append((str(a), DNS_PORT))
        acc = d.get("accept") if isinstance(d.get("accept"), dict) else {}
        self.internet = acc.get("internet", True) is True
        self.local = acc.get("local", True) is True
        self.own = frozenset(str(ipaddress.ip_address(str(x))) for x in d.get("own") or [])
        # публичные адреса сервера для ответа на UDP ASSOCIATE клиенту из интернета за NAT облака (Н19), по порядку
        self.public = tuple(dict.fromkeys(str(ipaddress.ip_address(str(x))) for x in d.get("public") or []))
        self.users: dict[str, User] = {}
        seen = set()
        users = d.get("users") if isinstance(d.get("users"), dict) else {}
        for login, u in users.items():
            try:
                if not isinstance(login, str) or not 1 <= len(login.encode()) <= 255 or not isinstance(u, dict):
                    raise ValueError("bad login")
                salt, h = str(u["salt"]), str(u["hash"])
                if len(h) != 64 or not HEX_RE.fullmatch(h) or not salt or len(salt) % 2 or not HEX_RE.fullmatch(salt):
                    raise ValueError("bad password hash")
                a = ipaddress.ip_address(str(u["addr"]))
                if a.version != 4 or (self.subnet is not None and a not in self.subnet):
                    raise ValueError(f"address {a} is not in the users' subnet")
                if str(a) in seen:
                    raise ValueError(f"address {a} is taken by another user")
            except (KeyError, ValueError, TypeError) as e:
                log.warning("SOCKS5 user %r is skipped: %s", login, e)
                continue
            seen.add(str(a))
            self.users[login] = User(login, salt, h, str(a))

    def allowed(self, ip: str) -> bool:
        return self.local if is_local(ip, self.own) else self.internet

    def denied(self, ip: str) -> bool:
        """Назначение, куда нельзя: свои адреса входа (подсеть пользователей), петля, групповые."""
        a = ipaddress.ip_address(ip)
        if self.subnet is not None and a in self.subnet:
            return True
        return any(a in n for n in DENY_ALWAYS)


def load_conf(path: str) -> Conf:
    with open(path, "rb") as f:
        raw = f.read()
    return Conf(json.loads(raw.decode("utf-8")), hashlib.sha256(raw).hexdigest())


def build_config(users, subnet: str | None, dns=(), accept: dict | None = None, own=(), old: dict | None = None,
                 public=()) -> dict:
    """Файл настроек входа для панели (часть 3б): users — [{"login", "password", "addr"}] включённых пользователей. Соль и
    хеш прежнего файла (old) остаются, пока пароль тот же: новая соль — «другой пароль», и каждая запись файла обрывала бы
    соединения всех пользователей. public — публичные адреса сервера (Н19; ключа нет — как до части 5в2)."""
    prev = (old or {}).get("users") if isinstance((old or {}).get("users"), dict) else {}
    out = {}
    for u in users:
        login, pw = u["login"], u["password"]
        p = prev.get(login)
        if (isinstance(p, dict) and isinstance(p.get("salt"), str) and isinstance(p.get("hash"), str)
                and HEX_RE.fullmatch(p["salt"]) and hmac.compare_digest(digest(p["salt"], pw.encode()), p["hash"])):
            h = {"salt": p["salt"], "hash": p["hash"]}
        else:
            h = hash_password(pw)
        out[login] = dict(h, addr=u["addr"])
    cfg = {"version": VERSION, "subnet": subnet, "dns": list(dns), "own": list(own),
           "accept": dict(accept or {"internet": True, "local": True}), "users": out}
    if public:
        cfg["public"] = list(public)
    return cfg


def write_config(path: str, cfg: dict) -> None:
    """Целиком и атомарно, 0600: в нём хеши паролей."""
    tmp = f"{path}.tmp-{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


# --------------------------------------------------------------------------------- управление со стороны панели
def _ctl_connect(path: str, timeout: float) -> socket.socket:
    """Подключиться к сокету управления. Длинный путь (больше 107 байт — предел адреса Unix: папка установки бывает
    глубокой, а панель видит её через /proc/1/root) — через дескриптор папки /proc/self/fd/N/имя."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    dfd = None
    try:
        if len(os.fsencode(path)) > 100:
            dfd = os.open(os.path.dirname(path) or ".", os.O_RDONLY | getattr(os, "O_PATH", 0) | os.O_DIRECTORY)
            s.connect(f"/proc/self/fd/{dfd}/{os.path.basename(path)}")
        else:
            s.connect(path)
    except OSError:
        s.close()
        raise
    finally:
        if dfd is not None:
            os.close(dfd)
    return s


def control(path: str, msg: dict, fds=(), timeout: float = CTL_SECS) -> dict:
    """Сообщение программе входа (её сокет управления) → её ответ. Ошибка связи — OSError; ответ не JSON — ValueError."""
    s = _ctl_connect(path, timeout)
    try:
        data = json.dumps(msg).encode() + b"\n"
        if fds:
            socket.send_fds(s, [data], list(fds))
        else:
            s.sendall(data)
        buf = b""
        while b"\n" not in buf:
            part = s.recv(CTL_MAX)
            if not part:
                break
            buf += part
            if len(buf) > ANSWER_MAX:
                raise ValueError("answer too long")
        return json.loads(buf.split(b"\n", 1)[0] or b"null")
    finally:
        s.close()


def listen_sockets(port: int, host: str = "::") -> list[socket.socket]:
    """Слушающие сокеты порта входа для передачи (С25): TCP и UDP, двойные (IPv4 и IPv6) там, где ядро умеет IPv6, иначе
    только IPv4. Порт открывает панель в сети хоста — вход видит настоящие адреса клиентов."""
    out = []
    try:
        for typ in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            out.append(_listener(typ, host, port))
    except OSError as e:
        for s in out:
            s.close()
        if host != "::" or e.errno not in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL, errno.EPROTONOSUPPORT):
            raise
        return listen_sockets(port, "0.0.0.0")
    return out


def _listener(typ: int, host: str, port: int) -> socket.socket:
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(fam, typ)
    try:
        if fam == socket.AF_INET6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        if typ == socket.SOCK_STREAM:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, int(port)))
        if typ == socket.SOCK_STREAM:
            s.listen(1024)
    except OSError:
        s.close()
        raise
    return s


# --------------------------------------------------------------------------------- DNS
def dns_query(name: str, qtype: int) -> tuple[int, bytes]:
    """Запрос DNS (с EDNS0 на 1232 байта — меньше обрезанных ответов) → (номер, байты)."""
    qid = secrets.randbelow(65536)
    q = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 1)
    for lab in name.split("."):
        lb = lab.encode("ascii")
        q += bytes([len(lb)]) + lb
    q += b"\x00" + struct.pack("!HH", qtype, 1)
    q += b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0)
    return qid, q


def _skip_name(r: bytes, i: int) -> int:
    for _ in range(128):
        ln = r[i]
        if ln & 0xC0 == 0xC0:
            return i + 2
        if ln & 0xC0:
            raise ValueError("bad label")
        if ln == 0:
            return i + 1
        i += ln + 1
    raise ValueError("name too long")


def dns_answer(r: bytes, qid: int, qtype: int) -> tuple[list[str], int, bool, int]:
    """Ответ DNS → (адреса вида qtype, наименьший TTL, обрезан ли, код ответа). Чужой номер, не ответ или испорченный —
    ValueError; код ошибки сервера (NXDOMAIN, SERVFAIL, REFUSED) — пустой список."""
    try:
        return _dns_answer(r, qid, qtype)
    except (IndexError, struct.error):
        raise ValueError("cut answer") from None


def _dns_answer(r: bytes, qid: int, qtype: int) -> tuple[list[str], int, bool, int]:
    if len(r) < 12:
        raise ValueError("short answer")
    rid, flags, qd, an = struct.unpack("!HHHH", r[:8])
    if rid != qid or not flags & 0x8000:
        raise ValueError("not our answer")
    tc, rcode = bool(flags & 0x0200), flags & 0xF
    if rcode:
        return [], DNS_NEG_TTL, tc, rcode
    i = 12
    for _ in range(qd):
        i = _skip_name(r, i) + 4
    out, ttl = [], DNS_TTL_MAX
    for _ in range(an):
        i = _skip_name(r, i)
        t, _c, tl, ln = struct.unpack("!HHIH", r[i:i + 10])
        i += 10
        if i + ln > len(r):
            raise ValueError("cut record")
        if t == qtype == 1 and ln == 4:
            out.append(socket.inet_ntoa(r[i:i + 4]))
            ttl = min(ttl, tl)
        elif t == qtype == 28 and ln == 16:
            out.append(socket.inet_ntop(socket.AF_INET6, r[i:i + 16]))
            ttl = min(ttl, tl)
        i += ln
    return out, ttl, tc, 0


def dns_name(host: str) -> str:
    """Имя из запроса → вид для DNS (IDNA, строчные, без точки в конце). Неправильное — Refuse(0x04)."""
    try:
        n = host.rstrip(".").encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        raise Refuse(REP_HOST) from None
    if not n or len(n) > 253 or not all(LABEL_RE.fullmatch(x) for x in n.split(".")):
        raise Refuse(REP_HOST)
    return n


# --------------------------------------------------------------------------------- передача данных TCP
class Pipes:
    """Запас каналов ядра для os.splice (Н27, часть 6в2). Канал нужен соединению, только пока через него идут байты: Pump
    берёт его при чтении и отдаёт пустым, когда всё дошло, — молчащие соединения каналов не держат. Программа работает от
    своего пользователя без возможностей ядра, и ядро считает каналы пользователя общим пределом (pipe-user-pages-soft,
    64 МБ): с каналом на каждое открытое соединение после ~512 соединений новые получали каналы по 8 КБ вместо 64 —
    передача мельче, процессора на байт в 2,5–6 раз больше (стенд busy части 6в). Пустые каналы — в запасе (до PIPES_FREE);
    меньше обычного (выданный, когда предел был занят) в запас не берётся — закрывается."""
    __slots__ = ("free", "full", "made")

    def __init__(self):
        self.free: list = []          # [(чтение, запись, ёмкость)] пустые
        self.full = 0                 # ёмкость обычного канала (первого выданного ядром)
        self.made = 0                 # каналов сейчас всего (в запасе и у соединений) — для stats

    def take(self) -> tuple:
        if self.free:
            return self.free.pop()
        rp, wp = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            cap = fcntl.fcntl(wp, F_GETPIPE_SZ)
        except OSError:
            cap = 4096
        self.full = max(self.full, cap)
        self.made += 1
        return rp, wp, cap

    def give(self, p: tuple, empty: bool) -> None:
        """Канал назад: пустой обычной ёмкости — в запас, остальные (с недошедшими байтами, маленький, запас полон) —
        закрыть."""
        if empty and p[2] >= self.full and len(self.free) < PIPES_FREE:
            self.free.append(p)
            return
        os.close(p[0])
        os.close(p[1])
        self.made -= 1

    def close(self) -> None:
        for rp, wp, _ in self.free:
            os.close(rp)
            os.close(wp)
        self.made -= len(self.free)
        self.free = []


class Pump:
    """Одна сторона соединения: src → канал ядра → dst (os.splice, данные в программу не копируются). Канал — из общего
    запаса (Pipes) только на время передачи: взят при чтении, отдан, когда всё прочитанное дошло (Н27). Размер канала —
    какой даст ядро: каналы считаются пределом пользователя (pipe-user-pages-soft), и большой канал на соединение быстро
    его исчерпал бы."""
    __slots__ = ("s", "src", "dst", "sfd", "dfd", "pipe", "rp", "wp", "cap", "n", "eof", "blocked", "done", "timer")

    def __init__(self, s: "Session", src: socket.socket, dst: socket.socket):
        self.s, self.src, self.dst = s, src, dst
        self.sfd, self.dfd = src.fileno(), dst.fileno()
        self.n = 0
        self.eof = self.blocked = self.done = False
        self.timer = None             # канала не дали (дескрипторы кончились) — когда пробовать снова
        self.pipe = None
        self.rp = self.wp = -1
        self.cap = 0

    def start(self) -> None:
        self.s.loop.add_reader(self.sfd, self.on_read)

    def _give(self, empty: bool) -> None:
        if self.pipe is not None:
            self.s.srv.pipes.give(self.pipe, empty)
            self.pipe = None
            self.rp = self.wp = -1

    def close(self) -> None:
        loop = self.s.loop
        loop.remove_reader(self.sfd)
        if self.timer is not None:
            self.timer.cancel()
            self.timer = None
        if self.blocked:
            loop.remove_writer(self.dfd)
        self._give(self.n == 0)
        self.n = 0

    def on_read(self) -> None:
        if self.pipe is None:
            try:
                self.pipe = self.s.srv.pipes.take()
            except OSError as e:
                if e.errno in FD_ERRORS:
                    # дескрипторов нет: открытое соединение не обрываем — байты ждут в сокете, канал спросим чуть позже (Ч3а.06)
                    self.s.loop.remove_reader(self.sfd)
                    self.timer = self.s.loop.call_later(ACCEPT_PAUSE, self._again)
                else:
                    self.s.close()
                return
            self.rp, self.wp, self.cap = self.pipe
        try:
            k = os.splice(self.sfd, self.wp, self.cap - self.n, flags=SPLICE_FLAGS)
        except (BlockingIOError, InterruptedError):
            if not self.n:
                self._give(True)
            return
        except OSError:
            if self.s.lost is None:
                self.s.broken(self.src)
                if self.s.closed:
                    return
            k = 0                         # пришедшее до обрыва ядро отдало раньше ошибки: это всё
        if k == 0:
            self.eof = True
            self.s.loop.remove_reader(self.sfd)
        else:
            self.n += k
        self.flush()

    def _again(self) -> None:
        self.timer = None
        self.s.loop.add_reader(self.sfd, self.on_read)

    def flush(self) -> None:
        while self.n:
            try:
                k = os.splice(self.rp, self.dfd, self.n, flags=SPLICE_FLAGS)
            except (BlockingIOError, InterruptedError):
                if not self.blocked:
                    self.blocked = True
                    if not self.eof:
                        self.s.loop.remove_reader(self.sfd)
                    self.s.loop.add_writer(self.dfd, self.flush)
                return
            except OSError:
                self.s.broken(self.dst)
                return
            self.n -= k
        self._give(True)                  # всё дошло — канал в запас: молчащее соединение его не держит (Н27)
        if self.blocked:
            self.blocked = False
            self.s.loop.remove_writer(self.dfd)
            if not self.eof:
                self.s.loop.add_reader(self.sfd, self.on_read)
        if self.eof and not self.done:
            self.done = True
            if self.s.lost is not None:
                self.s.last()
                return
            try:
                self.dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            self.s.half()


class Session:
    """Одно подключение клиента к прокси: до логина, CONNECT (два Pump) или управляющее соединение UDP ASSOCIATE."""
    __slots__ = ("srv", "loop", "cli", "ip", "out", "site", "user", "pumps", "closed", "assoc", "halves", "task", "pkey",
                 "lost", "timer")

    def __init__(self, srv: "Server", cli: socket.socket, ip: str):
        self.srv, self.loop, self.cli, self.ip = srv, srv.loop, cli, ip
        self.task = None
        self.pkey = None              # ключи предела до логина (pre_keys), пока соединение до логина
        self.out = None
        self.site = None              # адрес сайта, с которым соединились (CONNECT)
        self.user: User | None = None
        self.pumps: tuple = ()
        self.closed = False
        self.assoc = None
        self.halves = 0
        self.lost: Pump | None = None      # одна сторона оборвала соединение (broken): Pump, который отдаёт другой остаток
        self.timer = None             # ждём, пока остаток дойдёт (last)

    def half(self) -> None:
        self.halves += 1
        if self.halves >= 2:
            self.close()

    def broken(self, dead: socket.socket) -> None:
        """Сторона dead оборвала соединение (сброс, срок ядра) — другая увидит обрыв, как через VPN, а не обычный конец: файл без
        указанной длины выглядел докачанным (владелец 2026-12-18). Пришедшее от dead до обрыва сначала доходит: его Pump дочитывает
        сокет и канал. Слать туда уже некуда: встречный Pump останавливается."""
        if self.lost is not None:         # и другая сторона пропала: досылать остаток некому
            self.abort()
            return
        for p in self.pumps:
            if p.src is dead:
                self.lost = p
            else:
                p.close()
        if self.lost is None or self.lost.done:     # от dead уже пришёл обычный конец и отдан — добавить нечего
            self.close()
            return
        self.last()

    def last(self, seen: tuple = (), quiet: float = 0.0) -> None:
        """Остаток дошёл — сброс (раньше он выбросил бы очередь: хвост у медленного клиента). RST_WAIT секунд ничего не доходит
        или сокет умер — ждать нечего."""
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
        self.timer = self.loop.call_later(RST_POLL, self.last, now, quiet)

    def abort(self) -> None:
        """Обрыв (этап 2.4, часть 3б2): пользователь удалён, выключен, сменил пароль или адрес, снята галочка «Принимать
        подключения» — сброс (RST), а не обычное закрытие: уже пришедшее из интернета и ждущее в очереди к нему не
        досылается (обычное закрытие отдавало его секундами — у медленного клиента дольше), приложение видит обрыв сразу и
        подключается заново (и получает отказ)."""
        for sk in (self.cli, self.out):
            if sk is not None:
                try:
                    sk.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                except OSError:
                    pass
        self.close()

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        if self.pkey is not None:
            self.srv.pre_done(self)   # место до логина — сразу, а не когда отменённая задача дойдёт до finally
        if self.timer is not None:
            self.timer.cancel()
            self.timer = None
        for p in self.pumps:
            p.close()
        if self.assoc is not None:
            self.srv.drop_assoc(self.assoc)
            self.assoc = None
        if self.task is not None and not self.task.done() and self.task is not asyncio.current_task():
            self.task.cancel()
        for sk in (self.cli, self.out):
            if sk is None:
                continue
            try:
                fd = sk.fileno()
                if fd >= 0:
                    self.loop.remove_reader(fd)
                    self.loop.remove_writer(fd)
                sk.close()
            except OSError:
                pass
        if self.user is not None:
            self.user.sessions.discard(self)
        self.srv.sessions.discard(self)


class Assoc:
    """UDP ASSOCIATE — управляющее соединение и его «место»: сокет UDP с адреса пользователя делается сразу (не вышло — отказ
    клиенту, без адреса пользователя — никогда), а забирает его первая датаграмма с нового порта клиента (Bind). Порт клиента
    из запроса (не 0) — только датаграммы с него (bind — его сопоставление); «с любого порта» — связка в группе (Н17).
    spare — связке передан сокет закрытой соседки (Server._hand_over): её первую датаграмму, может быть, заняла та."""
    __slots__ = ("sess", "user", "cip", "cport", "out", "bind", "group", "used", "at", "spare")

    def __init__(self, sess: Session, user: User, cip: str, cport: int):
        self.sess, self.user = sess, user
        self.cip, self.cport = cip, cport
        self.bind = None
        self.group = None
        self.used = False             # сокет уже отдан сопоставлению (первая датаграмма пришла)
        self.at = time.monotonic()    # с какого времени ждёт первой датаграммы (очередь логинов, Ч6.09)
        self.spare = False
        self.out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.out.setblocking(False)
            self.out.bind((user.addr, 0))
        except OSError:
            self.out.close()
            raise


class Bind:
    """Сопоставление «порт клиента ↔ сокет с адреса пользователя»: датаграммы клиента уходят через out, ответы — клиенту
    (caddr) через сокет входа udp, с адреса, на который клиент слал (anc — IP_PKTINFO/IPV6_PKTINFO, Н18); seen — когда через
    него шла последняя датаграмма (Н17). Обратные заголовки (hdrs) и проверенные назначения (dsts: заголовок адреса IPv4 →
    (адрес, порт), адрес имени → True; Н28, часть 6в2) — запомнены: поток датаграмм — к немногим адресам, а проверка «нельзя
    ли туда» на каждую датаграмму стоила больше всего остального пути. Перечитанные настройки (другая подсеть) их
    забывают (Server.reload)."""
    __slots__ = ("user", "key", "caddr", "udp", "anc", "out", "ofd", "hdrs", "dsts", "pending", "held", "seen", "group")

    def __init__(self, a: Assoc, key: tuple, caddr, udp: socket.socket, anc: list, now: float):
        self.user, self.key, self.caddr, self.udp, self.anc = a.user, key, caddr, udp, anc
        self.out, a.out, a.used = a.out, None, True
        self.ofd = self.out.fileno()
        self.hdrs: dict = {}
        self.dsts: dict = {}
        self.pending: dict = {}       # имя → [(данные, порт)] пока имя разбирается
        self.held = 0                 # байт в pending
        self.seen = now
        self.group = a.group


class Group:
    """Связки «с любого порта» одного логина с одного адреса клиента (Н17, часть 5в2). Программа «на всё устройство» (hev,
    sing-box, Xray) открывает связку на каждый поток UDP, а какая датаграмма к какой связке — не сказано: первые датаграммы
    потоков приходят не в том порядке, в каком открывались связки (мобильная сеть), и поток B получал сокет связки A. Поэтому
    сопоставления живут в группе, пока жива хоть одна её связка; кончилась одна — группа должна одно сопоставление (owed) и
    отдаёт то, что первым помолчит ASSOC_QUIET секунд (самое тихое; Н26, часть 6в2): клиенты закрывают связку после срока
    тишины её потока — тогда её сопоставление уже тихое и уходит сразу; а связка «вопрос — ответ — конец» кончается сразу
    после ответа, её сопоставление самое свежее, и «дольше всех без дела» до 6в2 был живой поток рядом (звонок обрывался).
    Живой поток — датаграммы чаще раза в ASSOC_QUIET — не уходит никогда; сокетов на эти секунды на один больше, потом —
    столько же, сколько связок с датаграммами, как и до 5в2. Кончилась последняя — уходят все."""
    __slots__ = ("user", "cip", "assocs", "binds", "owed", "timer")

    def __init__(self, user: User, cip: str):
        self.user, self.cip = user, cip
        self.assocs: set = set()
        self.binds: dict = {}         # ключ клиента (_akey) → Bind
        self.owed = 0                 # сопоставлений, которые группа должна отдать (кончились связки с датаграммами; Н26)
        self.timer = None             # когда самое тихое помолчит ASSOC_QUIET


class Turn:
    """Очередь запросов UDP ASSOCIATE «с любого порта» с одного адреса клиента от разных логинов (Ч6.09): логина у датаграммы
    нет, поэтому ждать первой датаграммы вместе могут только связки одного логина — иначе непонятно, чья она, и её
    отбрасывали у обоих, а ждать переставала только связка, которая датаграмму получила, то есть ни одна. Следующему логину
    отвечаем, когда связки прежнего дождались своих датаграмм (одна задержка сети); молчащая ASSOC_TURN секунд связка
    закрывается — её программа откроет новую, когда будет что слать. Порядок — как пришли."""
    __slots__ = ("q", "timer", "busy")

    def __init__(self):
        self.q: collections.deque = collections.deque()      # сессии, которым ещё не ответили
        self.timer = None             # когда первой из чужих связок исполнится ASSOC_TURN
        self.busy = False             # очередь уже разбирается (закрытие связки зовёт разбор снова)


# --------------------------------------------------------------------------------- сервер
class Server:
    def __init__(self, conf_path: str, ctl_path: str | None = None):
        self.conf_path, self.ctl_path = conf_path, ctl_path
        self.loop: asyncio.AbstractEventLoop | None = None
        self.conf = load_conf(conf_path)
        self.users = self.conf.users
        self.sessions: set[Session] = set()
        self.pre: dict[str, int] = {}                 # адрес (IPv6 — /64) → соединений до логина
        self.pre_net: dict[str, dict] = {}            # адрес (IPv6 — /48) → соединения до логина по возрасту (Н20)
        self.pre_total = 0
        self.fails: dict[str, list[float]] = {}
        self.fail_pairs: dict[str, dict[bytes, float]] = {}      # ключ адреса → отпечаток неверной пары → когда (Ч6.04)
        self.pair_salt = secrets.token_bytes(16)      # отпечатки — со своей солью на запуск: паролей в памяти нет
        self.tcp: list[socket.socket] = []
        self.udp: list[socket.socket] = []
        self.ids: dict[tuple, socket.socket] = {}     # (устройство, номер) сокета → сокет: тот же — не трогать
        self.binds: dict[tuple, Bind] = {}            # (адрес, порт) клиента → сопоставление
        self.waiting: dict[str, list[Assoc]] = {}     # адрес клиента → связки, чей сокет ещё не забран
        self.groups: dict[tuple, Group] = {}          # (логин, адрес клиента) → связки «с любого порта» (Н17)
        self.turns: dict[str, Turn] = {}              # адрес клиента → логины, которые ждут своей очереди (Ч6.09)
        self.gone: dict[tuple, tuple] = {}            # (адрес, порт) клиента → (логин, до какого времени): были у него (Ч6.09)
        self.fail_hours: list[list] = []              # [начало часа, неверных паролей]
        self.fail_addrs: dict[str, float] = {}        # ключ адреса → последний неверный пароль
        self.st = dict(accepted=0, refused_from=0, limited=0, evicted=0, auth_ok=0, auth_fail=0, auth_blocked=0, no_auth=0,
                       connect=0, connect_fail=0, not_allowed=0, atyp=0, udp_in=0, udp_out=0, udp_drop=0,
                       udp_ambiguous=0, dns_q=0, dns_tcp=0, reloads=0, dropped=0, ctl=0, user_full=0, names_full=0,
                       fd_full=0, turned=0, turn_late=0, cut=0)
        self.ubuf = bytearray(65536 + 300)
        self.umv = memoryview(self.ubuf)
        self.pipes = Pipes()                          # каналы ядра для os.splice — только на время передачи (Н27)
        self._ctl = None
        self._tasks: set = set()
        self._spare: list[int] = []                   # запасные дескрипторы для панели (Ч3а.06)
        self._full_log = 0.0

    # --- запуск и останов ---
    async def start(self) -> None:
        self.loop = asyncio.get_running_loop()
        if self.ctl_path:
            self._ctl = self._ctl_listen(self.ctl_path)
            self.loop.add_reader(self._ctl.fileno(), self._ctl_accept)
            self._spare_fill()
        self._spawn(self._prune_loop())

    def _spawn(self, coro) -> asyncio.Task:
        t = self.loop.create_task(coro)
        self._tasks.add(t)
        t.add_done_callback(self._tasks.discard)
        return t

    def close(self) -> None:
        for t in self.turns.values():
            if t.timer is not None:
                t.timer.cancel()
        self.turns = {}                               # раньше сессий: закрытие связки не отвечает следующему в очереди
        for s in list(self.sessions):
            s.close()
        for sk in self.tcp + self.udp:
            self.loop.remove_reader(sk.fileno())
            sk.close()
        self.tcp, self.udp, self.ids = [], [], {}
        if self._ctl is not None:
            self.loop.remove_reader(self._ctl.fileno())
            self._ctl.close()
            self._ctl = None
        for t in [*self._tasks, *(f for u in self.users.values() for f in u.asking.values())]:
            t.cancel()
        self.pipes.close()
        while self._spare:
            os.close(self._spare.pop())

    # --- дескрипторы кончились (Ч3а.06) ---
    def _spare_fill(self) -> None:
        while len(self._spare) < CTL_SPARE:
            try:
                self._spare.append(os.open(os.devnull, os.O_RDONLY | os.O_CLOEXEC))
            except OSError:
                return                                # нет и их: снова — после следующего сообщения панели

    def _with_spare(self, fn):
        """fn() — то, что нужно панели (принять её соединение, прочитать файл настроек); не хватило дескриптора — отдать
        запасной и сделать ещё раз. Между «отдать» и «сделать» цикл ничего другого не запускает."""
        try:
            return fn()
        except OSError as e:
            if e.errno not in FD_ERRORS or not self._spare:
                raise
            os.close(self._spare.pop())
            try:
                return fn()
            finally:
                self._spare_fill()                    # файл уже закрыт — его место снова запасное

    def _rest(self, sk: socket.socket, cb, *args) -> None:
        """Принять соединение нечем: слушающий сокет остаётся готовым, и цикл звал бы приём без остановки — ядро занято
        целиком. Снять его на ACCEPT_PAUSE: соединения ждут в очереди ядра."""
        self.st["fd_full"] += 1
        now = time.monotonic()
        if not self._full_log or now - self._full_log >= 60:
            self._full_log = now
            log.warning("SOCKS5: out of file descriptors: %d connections; new ones wait", len(self.sessions))
        self.loop.remove_reader(sk.fileno())
        self.loop.call_later(ACCEPT_PAUSE, self._rested, sk, cb, *args)

    def _rested(self, sk: socket.socket, cb, *args) -> None:
        if sk is self._ctl or sk in self.tcp:         # сокет за это время не закрыли (другой порт, остановка)
            self.loop.add_reader(sk.fileno(), cb, *args)

    async def _prune_loop(self) -> None:
        while True:
            await asyncio.sleep(60)
            self.prune()

    def prune(self, now: float | None = None) -> None:
        """Забыть старое: счётчики перебора, неверные пароли за сутки, кэш имён."""
        now = time.monotonic() if now is None else now
        for k in [k for k, v in self.fails.items() if not v or v[-1] < now - FAIL_WINDOW]:
            del self.fails[k]
        for k in [k for k in self.fail_pairs if k not in self.fails]:
            del self.fail_pairs[k]
        self._day_prune(time.time())
        for u in self.users.values():
            for n in [n for n, c in u.cache.items() if c[1] <= now]:
                del u.cache[n]

    # --- слушающие сокеты (С25) ---
    def set_listeners(self, socks) -> dict:
        """Сокеты от панели: TCP (слушающие) и UDP. Тот же сокет, что уже слушается (панель передала его снова), не
        трогается; прежние, которых нет в новом наборе, закрываются. Открытые соединения TCP остаются (новый порт их не
        рвёт); связки UDP через закрытый сокет UDP — обрываются: ответить через него больше нельзя, клиент свяжется заново."""
        keep, new_tcp, new_udp = {}, [], []
        for sk in socks:
            try:
                st_ = os.fstat(sk.fileno())
                typ = sk.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)
                if not stat.S_ISSOCK(st_.st_mode) or sk.family not in (socket.AF_INET, socket.AF_INET6):
                    raise ValueError("not an internet socket")
                if typ == socket.SOCK_STREAM and not sk.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN):
                    raise ValueError("a TCP socket that does not listen")
                if typ not in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                    raise ValueError("neither TCP nor UDP")
            except (OSError, ValueError) as e:
                log.warning("SOCKS5: a handed socket is refused: %s", e)
                sk.close()
                continue
            key = (st_.st_dev, st_.st_ino)
            if key in self.ids:
                keep[key] = self.ids[key]
                sk.close()
                continue
            if key in keep:
                sk.close()
                continue
            sk.setblocking(False)
            keep[key] = sk
            (new_tcp if typ == socket.SOCK_STREAM else new_udp).append(sk)
        for key, sk in list(self.ids.items()):
            if key in keep:
                continue
            self.loop.remove_reader(sk.fileno())
            if sk in self.udp:
                self._drop_udp_of(sk)
            sk.close()
        self.tcp = [s for s in self.tcp if s in keep.values()] + new_tcp
        self.udp = [s for s in self.udp if s in keep.values()] + new_udp
        self.ids = keep
        for sk in new_tcp:
            self.loop.add_reader(sk.fileno(), self.on_accept, sk)
        for sk in new_udp:
            try:
                sk.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
                sk.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
            except OSError:
                pass
            _want_pktinfo(sk)
            self.loop.add_reader(sk.fileno(), self.on_udp_client, sk)
        if new_tcp or new_udp:
            log.info("SOCKS5 listens: TCP %s, UDP %s", self.ports(self.tcp), self.ports(self.udp))
        return {"tcp": self.ports(self.tcp), "udp": self.ports(self.udp)}

    def _drop_udp_of(self, sk: socket.socket) -> None:
        """Сокет UDP порта закрывается (новый порт): ответить через него больше нельзя — связки, чьи сопоставления шли через
        него, кончаются (вся группа: её потоки — одной программы с одного адреса), клиент свяжется заново."""
        sess = set()
        for b in list(self.binds.values()):
            if b.udp is sk:
                if b.group is not None:
                    sess.update(a.sess for a in b.group.assocs)
                else:
                    sess.update(a.sess for a in b.user.assocs if a.bind is b)
        for x in sess:
            x.close()

    @staticmethod
    def ports(socks) -> list[int]:
        out = []
        for s in socks:
            try:
                out.append(s.getsockname()[1])
            except OSError:
                pass
        return sorted(set(out))

    # --- приём ---
    def on_accept(self, lsock: socket.socket) -> None:
        for _ in range(64):
            try:
                c, addr = lsock.accept()
            except (BlockingIOError, InterruptedError):
                return
            except OSError as e:
                if e.errno in FD_ERRORS:
                    self._rest(lsock, self.on_accept, lsock)
                return
            ip = peer_ip(addr)
            self.st["accepted"] += 1
            if not self.conf.allowed(ip):
                # «Принимать подключения» (С27): с этого вида адресов — сразу закрыть, ни байта ответа
                self.st["refused_from"] += 1
                c.close()
                continue
            key, net = pre_keys(ip)
            if (len(self.sessions) >= SESSIONS_MAX or self.pre.get(key, 0) >= PRE_PER_KEY
                    or (net != key and len(self.pre_net.get(net, ())) >= PRE_PER_NET)
                    or (self.pre_total >= PRE_TOTAL and not self._evict())):
                self.st["limited"] += 1
                c.close()
                continue
            try:
                c.setblocking(False)
                c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                _keepalive(c)
            except OSError:
                c.close()
                continue
            s = Session(self, c, ip)
            self.sessions.add(s)
            s.pkey = (key, net)
            self.pre[key] = self.pre.get(key, 0) + 1
            self.pre_net.setdefault(net, {})[s] = None
            self.pre_total += 1
            s.task = self.loop.create_task(self.handle(s))

    def pre_done(self, s: Session) -> None:
        """Соединение больше не «до логина» (логин прошёл, отказ, срок, закрыто): его место — свободно. Один раз."""
        if s.pkey is None:
            return
        key, net = s.pkey
        s.pkey = None
        n = self.pre.get(key, 0) - 1
        if n > 0:
            self.pre[key] = n
        else:
            self.pre.pop(key, None)
        d = self.pre_net.get(net)
        if d is not None:
            d.pop(s, None)
            if not d:
                del self.pre_net[net]
        self.pre_total -= 1

    def _evict(self) -> bool:
        """Общий предел до логина полон (Н20): место освобождает самое старое ждущее соединение у адреса (у IPv6 — сети /48),
        у которого ждущих больше всех, — наплыв «пустых» соединений из одной сети вытесняет сам себя, а пользователь с
        другого адреса входит. → освобождено ли место."""
        if not self.pre_net:
            return False
        net = max(self.pre_net, key=lambda n: len(self.pre_net[n]))
        s = next(iter(self.pre_net[net]))
        self.st["evicted"] += 1
        s.close()
        return True

    async def handle(self, s: Session) -> None:
        try:
            try:
                req = await asyncio.wait_for(self.handshake(s), HANDSHAKE_SECS)
            finally:
                self.pre_done(s)
            if req is None or s.closed:
                s.close()
                return
            cmd, host, port, atyp = req
            if len(s.user.sessions) > USER_SESSIONS_MAX:
                # один логин — не все места программы (Ч3а.02); отказ на запрос: отказ на логин приложение показало бы как
                # «неверный пароль»
                self.st["user_full"] += 1
                await self.reply(s, REP_FAIL)
                s.close()
            elif cmd == CMD_CONNECT:
                await self.do_connect(s, host, port, atyp)
            elif cmd == CMD_UDP:
                self.do_assoc(s, port)
            else:
                await self.reply(s, REP_CMD)
                s.close()
        except asyncio.CancelledError:
            s.close()
        except (asyncio.TimeoutError, OSError, ConnectionError, ValueError, IndexError, struct.error):
            s.close()
        except Exception as e:  # noqa: BLE001 — одно соединение не роняет вход
            log.warning("SOCKS5 session error: %r", e)
            s.close()

    async def recvn(self, sk: socket.socket, n: int) -> bytes:
        b = b""
        while len(b) < n:
            part = await self.loop.sock_recv(sk, n - len(b))
            if not part:
                raise ConnectionError("eof")
            b += part
        return b

    # --- перебор паролей (С28) ---
    def blocked(self, ip: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        k1, k2 = fail_keys(ip)
        for k, lim in ((k1, FAIL_MAX), (k2, FAIL_NET_MAX)):
            if k is None:
                continue
            q = self.fails.get(k)
            if not q:
                continue
            if q[0] <= now - FAIL_WINDOW:
                q[:] = [t for t in q if t > now - FAIL_WINDOW]
            if len(q) >= lim:
                return True
        return False

    def pair(self, login: bytes, pw: bytes) -> bytes:
        """Отпечаток неверной пары «логин и пароль»: длина логина впереди — «ab» + «c» и «a» + «bc» разные."""
        return hashlib.blake2b(bytes([len(login)]) + login + pw, key=self.pair_salt, digest_size=16).digest()

    def note_fail(self, ip: str, now: float | None = None, pair: bytes | None = None) -> None:
        """Неверный пароль с адреса ip. Та же пара (pair) с того же адреса в том же окне — не новая ошибка (Ч6.04): подбору
        повтор ничего не даёт, а устройство с прежним паролем или удалённым логином, которое стучится раз в секунду,
        закрывало прокси всем за тем же адресом — дому, офису, — и так без конца. В счётчике за сутки — каждая."""
        now = time.monotonic() if now is None else now
        key = fail_keys(ip)[0]
        self._day_note(key, time.time())
        if pair is not None:
            seen = self.fail_pairs.get(key, {})
            if seen.get(pair, now - FAIL_WINDOW) > now - FAIL_WINDOW:
                return
            seen = {p: t for p, t in seen.items() if t > now - FAIL_WINDOW}
            seen[pair] = now
        for k, lim in zip(fail_keys(ip), (FAIL_MAX, FAIL_NET_MAX)):
            if k is None:
                continue
            q = self.fails.get(k)
            if q is None:
                if len(self.fails) >= FAIL_KEYS_MAX:
                    old = next(iter(self.fails))
                    del self.fails[old]
                    self.fail_pairs.pop(old, None)
                q = self.fails[k] = []
            q.append(now)
            if len(q) > lim:
                del q[:len(q) - lim]
        if pair is not None:
            self.fail_pairs[key] = seen       # после счёта: ключ в fails уже есть — уйдут вместе

    def _day_note(self, key: str, now: float) -> None:
        hour = int(now // 3600) * 3600
        if self.fail_hours and self.fail_hours[-1][0] == hour:
            self.fail_hours[-1][1] += 1
        else:
            self.fail_hours.append([hour, 1])
        self.fail_addrs.pop(key, None)
        if len(self.fail_addrs) >= FAIL_ADDRS_MAX:
            self.fail_addrs.pop(next(iter(self.fail_addrs)))
        self.fail_addrs[key] = now
        self._day_prune(now)

    def _day_prune(self, now: float) -> None:
        while self.fail_hours and self.fail_hours[0][0] + 3600 <= now - DAY:      # час целиком старше суток
            self.fail_hours.pop(0)
        for k in [k for k, t in self.fail_addrs.items() if t <= now - DAY]:
            del self.fail_addrs[k]

    async def handshake(self, s: Session):
        """Приветствие, логин и пароль, запрос → (команда, адрес, порт, вид адреса) или None (отказ уже отправлен)."""
        c = s.cli
        ver, nm = await self.recvn(c, 2)
        if ver != 5:
            return None
        methods = await self.recvn(c, nm) if nm else b""
        if M_USERPASS not in methods:
            self.st["no_auth"] += 1
            await self.loop.sock_sendall(c, bytes([5, M_NONE_OK]))
            return None
        await self.loop.sock_sendall(c, bytes([5, M_USERPASS]))
        v, ul = await self.recvn(c, 2)
        login_b = await self.recvn(c, ul) if ul else b""
        (pl,) = await self.recvn(c, 1)
        pw = await self.recvn(c, pl) if pl else b""
        if v != 1:
            return None
        # от проверки до счёта — без await: несколько соединений с одного адреса не проверят пароли «разом»
        login = login_b.decode("utf-8", "replace")
        u = self.users.get(login)
        limited = self.blocked(s.ip)
        h = digest(u.salt if u else DUMMY_SALT, pw)             # хеш — всегда: по времени ответа не угадать
        good = u is not None and hmac.compare_digest(h, u.hash) and not limited
        if not good:
            if limited:
                self.st["auth_blocked"] += 1
            else:
                self.note_fail(s.ip, pair=self.pair(login_b, pw))
            self.st["auth_fail"] += 1
            await self.loop.sock_sendall(c, b"\x01\x01")
            return None
        self.st["auth_ok"] += 1
        s.user = u
        u.sessions.add(s)
        await self.loop.sock_sendall(c, b"\x01\x00")
        hdr = await self.recvn(c, 4)
        if hdr[0] != 5:
            return None
        cmd, atyp = hdr[1], hdr[3]
        if atyp == ATYP_V4:
            host = socket.inet_ntoa(await self.recvn(c, 4))
        elif atyp == ATYP_NAME:
            (ln,) = await self.recvn(c, 1)
            host = (await self.recvn(c, ln)).decode("utf-8", "replace") if ln else ""
        elif atyp == ATYP_V6:
            host = socket.inet_ntop(socket.AF_INET6, await self.recvn(c, 16))
        else:
            await self.reply(s, REP_ATYP)
            return None
        (port,) = struct.unpack("!H", await self.recvn(c, 2))
        return cmd, host, port, atyp

    async def reply(self, s: Session, rep: int, bnd: tuple[str, int] = ("0.0.0.0", 0)) -> None:
        if s.closed:
            return
        await self.loop.sock_sendall(s.cli, bytes([5, rep, 0]) + addr_bytes(bnd[0]) + struct.pack("!H", bnd[1]))

    # --- куда: адрес или имя ---
    async def target(self, u: User, host: str, atyp: int) -> tuple[str | None, list[str]]:
        """(имя или None, адреса IPv4 назначения по порядку проб) или Refuse: IPv6 — 0x08 (С26), имя — разобрать с адреса
        пользователя. Запрещённые адреса — прочь, каждый проверяется (Ч6.28); других нет — 0x02."""
        name = None
        if atyp == ATYP_V6:
            raise Refuse(REP_ATYP)
        if atyp == ATYP_NAME:
            try:
                a = ipaddress.ip_address(host.strip("[]"))
            except ValueError:
                name = dns_name(host)
                ips = await self.resolve(u, name)
            else:
                if a.version == 6:
                    raise Refuse(REP_ATYP)
                ips = (str(a),)
        else:
            ips = (host,)
        ips = [ip for ip in ips if not self.conf.denied(ip)]
        if not ips:
            raise Refuse(REP_NOT_ALLOWED)
        return name, ips

    async def do_connect(self, s: Session, host: str, port: int, atyp: int) -> None:
        """CONNECT: у имени несколько адресов — по очереди, пока один не ответит (Ч6.28; так делают браузеры, когда имя
        разбирают сами), в общем сроке CONNECT_SECS. Ответивший встаёт первым в кэше: следующие соединения к этому имени не
        ждут мёртвого адреса."""
        u = s.user
        try:
            name, ips = await self.target(u, host, atyp)
        except Refuse as e:
            self._count_refuse(e.code)
            await self.reply(s, e.code)
            s.close()
            return
        end, rep = self.loop.time() + CONNECT_SECS, REP_HOST
        for i, ip in enumerate(ips):
            left = end - self.loop.time()
            if i and left <= 0:
                break
            try:
                out = s.out = _tcp_from(u.addr)
            except OSError as e:
                log.warning("SOCKS5: %s: no own address %s: %s", u.login, u.addr, e)
                rep = REP_FAIL
                break
            more = len(ips) - i - 1
            try:
                await asyncio.wait_for(self.loop.sock_connect(out, (ip, port)),
                                       min(CONNECT_NEXT, left / (more + 1)) if more else left)
            except (OSError, asyncio.TimeoutError) as e:
                rep = _rep_of(e)
                s.out = None
                out.close()
                continue
            rep, s.site = REP_OK, ip
            if i and name:
                self._prefer(s.user, name, ip)
            break
        if s.closed:
            return
        if rep != REP_OK:
            self.st["connect_fail"] += 1
            await self.reply(s, rep)
            s.close()
            return
        self.st["connect"] += 1
        await self.reply(s, REP_OK)       # адрес пользователя программе не нужен: нули
        if s.closed:
            return
        s.pumps = (Pump(s, s.cli, out), Pump(s, out, s.cli))
        for p in s.pumps:
            p.start()

    def _count_refuse(self, code: int) -> None:
        if code == REP_NOT_ALLOWED:
            self.st["not_allowed"] += 1
        elif code == REP_ATYP:
            self.st["atyp"] += 1
        else:
            self.st["connect_fail"] += 1

    # --- имена: с адреса пользователя (С29) ---
    async def resolve(self, u: User, name: str) -> tuple[str, ...]:
        """Адреса IPv4 имени (по порядку проб) или Refuse. Одинаковые имена одного пользователя — один запрос; имён, которые
        спрашиваются сразу, — не больше ASKING_MAX (Ч3а.04: поток датаграмм к новым именам при молчащем DNS держал по
        сокету и задаче на каждое — сотни мегабайт, которые назад не отдаются)."""
        now = time.monotonic()
        c = u.cache.get(name)
        if c and c[1] > now:
            if c[0] is None:
                raise Refuse(c[2])
            return c[0]
        f = u.asking.get(name)
        if f is None:
            if len(u.asking) >= ASKING_MAX:
                self.st["names_full"] += 1
                raise Refuse(REP_HOST)
            f = u.asking[name] = self.loop.create_task(self._resolve(u, name))
            f.add_done_callback(lambda _f, u=u, name=name: _asked(u, name, _f))
        return await asyncio.shield(f)

    async def _resolve(self, u: User, name: str) -> tuple[str, ...]:
        try:
            a, ttl, rcode = await self.query(u, name, 1)
            if a:
                a = tuple(dict.fromkeys(a))[:ADDRS_MAX]
                self._cache(u, name, (a, time.monotonic() + max(DNS_TTL_MIN, min(ttl, DNS_TTL_MAX)), 0))
                return a
            # нет адресов IPv4: есть ли у имени IPv6 (тогда 0x08 — «тип адреса не поддерживается», С26); «нет такого
            # имени» — сразу 0x04
            aaaa = (await self.query(u, name, 28))[0] if rcode != 3 else []
            rep = REP_ATYP if aaaa else REP_HOST
            self._cache(u, name, (None, time.monotonic() + DNS_NEG_TTL, rep))
        except Refuse as e:
            self._cache(u, name, (None, time.monotonic() + DNS_FAIL_TTL, e.code))
            raise
        raise Refuse(rep)

    @staticmethod
    def _cache(u: User, name: str, v: tuple) -> None:
        u.cache.pop(name, None)
        if len(u.cache) >= DNS_CACHE_MAX:
            u.cache.pop(next(iter(u.cache)))
        u.cache[name] = v

    @staticmethod
    def _prefer(u: User, name: str, ip: str) -> None:
        """Подключились к ip, а адреса перед ним не ответили: в кэше имени он — первым, остальные — следом (Ч6.28)."""
        c = u.cache.get(name)
        if c and c[0] and ip in c[0]:
            u.cache[name] = ((ip, *(x for x in c[0] if x != ip)), c[1], c[2])

    async def query(self, u: User, name: str, qtype: int) -> tuple[list[str], int, int]:
        """Спросить имя у серверов DNS по очереди — сокетом с адреса пользователя; обрезанный ответ — тот же сервер по TCP.
        Ответ — только «есть такое имя» и «нет такого имени»; сервер ответил ошибкой (SERVFAIL, REFUSED…) — следующий
        (Ч6.19), а его самого на это имя больше не спрашиваем: второй обход — для потерянных пакетов. Не ответил по делу ни
        один — Refuse(0x04), и помнится это DNS_FAIL_TTL, а не как «нет имени»."""
        if not self.conf.dns:
            raise Refuse(REP_HOST)
        bad = set()
        for _ in range(DNS_TRIES):
            for srv in self.conf.dns:
                if srv in bad:
                    continue
                qid, q = dns_query(name, qtype)
                try:
                    r = await self._udp_ask(u, srv, q, qid)
                    if r is None:
                        continue
                    a, ttl, tc, rcode = dns_answer(r, qid, qtype)
                    if tc:
                        self.st["dns_tcp"] += 1
                        r = await self._tcp_ask(u, srv, q)
                        a, ttl, _, rcode = dns_answer(r, qid, qtype)
                    if rcode not in (0, 3):
                        bad.add(srv)
                        continue
                    return a, ttl, rcode
                except (OSError, ValueError, IndexError, struct.error, asyncio.TimeoutError, ConnectionError):
                    continue
        raise Refuse(REP_HOST)

    async def _udp_ask(self, u: User, srv: tuple, q: bytes, qid: int) -> bytes | None:
        sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sk.setblocking(False)
            sk.bind((u.addr, 0))
            sk.connect(srv)
            self.st["dns_q"] += 1
            await self.loop.sock_sendall(sk, q)
            end = time.monotonic() + DNS_SECS
            while True:
                left = end - time.monotonic()
                if left <= 0:
                    return None
                try:
                    r = await asyncio.wait_for(self.loop.sock_recv(sk, 4096), left)
                except asyncio.TimeoutError:
                    return None
                if len(r) >= 2 and struct.unpack("!H", r[:2])[0] == qid:
                    return r
        finally:
            sk.close()

    async def _tcp_ask(self, u: User, srv: tuple, q: bytes) -> bytes:
        sk = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sk.setblocking(False)
            sk.setsockopt(socket.IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, 1)
            sk.bind((u.addr, 0))
            await asyncio.wait_for(self.loop.sock_connect(sk, srv), DNS_SECS)
            await self.loop.sock_sendall(sk, struct.pack("!H", len(q)) + q)
            (ln,) = struct.unpack("!H", await asyncio.wait_for(self.recvn(sk, 2), DNS_SECS))
            return await asyncio.wait_for(self.recvn(sk, ln), DNS_SECS)
        finally:
            sk.close()

    # --- UDP ASSOCIATE ---
    def _others(self, ip: str, login: str) -> list[Assoc]:
        """Связки других логинов с адреса ip, которые ждут первой датаграммы «с любого порта»."""
        return [a for a in self.waiting.get(ip, ()) if a.cport == 0 and a.user.login != login]

    def do_assoc(self, s: Session, cport: int) -> None:
        """Запрос UDP ASSOCIATE. «С любого порта», а с этого адреса уже ждёт первой датаграммы связка другого логина (или
        ждут очереди другие) — встать в очередь (Turn, Ч6.09); иначе открыть сразу."""
        if cport == 0 and (s.ip in self.turns or self._others(s.ip, s.user.login)):
            self.st["turned"] += 1
            self.turns.setdefault(s.ip, Turn()).q.append(s)
            self.loop.add_reader(s.cli.fileno(), self.on_ctl_conn, s)      # клиент ушёл, не дождавшись, — видно сразу
            self._turn(s.ip)
            return
        self._open_assoc(s, cport)

    def _turn(self, ip: str) -> None:
        """Разобрать очередь адреса: первому (и следующим того же логина) отвечаем, когда связок других логинов, ждущих
        первой датаграммы, нет. Есть — молчащие дольше ASSOC_TURN закрыть (у занятой связки — только отдать запасной сокет:
        её поток жив), остальных подождать. Зовётся в том же шаге, где связка дождалась датаграммы (_bind) или кончилась
        (drop_assoc): иначе между ними встала бы новая."""
        t = self.turns.get(ip)
        if t is None or t.busy:
            return
        if t.timer is not None:
            t.timer.cancel()
            t.timer = None
        t.busy = True
        try:
            while t.q:
                s = t.q[0]
                if s.closed:
                    t.q.popleft()
                    continue
                others = self._others(ip, s.user.login)
                if not others:
                    t.q.popleft()
                    self._open_assoc(s, 0)
                    continue
                now = time.monotonic()
                late = [a for a in others if a.at + ASSOC_TURN <= now]
                if not late:
                    t.timer = self.loop.call_later(min(a.at for a in others) + ASSOC_TURN - now, self._turn, ip)
                    return
                self.st["turn_late"] += len(late)
                for a in late:
                    if a.spare:
                        self._unspare(a)
                    else:
                        a.sess.close()
            if self.turns.get(ip) is t:
                del self.turns[ip]
        finally:
            t.busy = False

    def _open_assoc(self, s: Session, cport: int) -> None:
        """Связка UDP: датаграммы — на тот же номер порта, что TCP (переданный сокет UDP), с того же адреса, что управляющее
        соединение; порт отправителя из запроса (не 0) — точное совпадение. Конец связки — конец управляющего соединения."""
        u = s.user
        if not self.udp:
            self._spawn(self._reply_close(s, REP_FAIL))
            return
        try:
            a = Assoc(s, u, s.ip, cport)
        except OSError as e:
            log.warning("SOCKS5: %s: no own address %s: %s", u.login, u.addr, e)
            self._spawn(self._reply_close(s, REP_FAIL))
            return
        s.assoc = a
        u.assocs.add(a)
        if cport == 0:
            g = self.groups.get((u.login, s.ip))
            if g is None:
                g = self.groups[(u.login, s.ip)] = Group(u, s.ip)
            g.assocs.add(a)
            a.group = g
        self.waiting.setdefault(s.ip, []).append(a)
        try:
            lip, lport = peer_ip(s.cli.getsockname()), s.cli.getsockname()[1]
            uport = next((p for p in self.ports(self.udp) if p == lport), self.ports(self.udp)[0])
            bnd = bnd_for(lip, s.ip, self.conf.own, self.conf.public)
            s.cli.send(bytes([5, REP_OK, 0]) + addr_bytes(bnd) + struct.pack("!H", uport))
        except (OSError, IndexError, ValueError):
            s.close()
            return
        self.loop.add_reader(s.cli.fileno(), self.on_ctl_conn, s)

    async def _reply_close(self, s: Session, rep: int) -> None:
        try:
            await self.reply(s, rep)
        except OSError:
            pass
        s.close()

    def on_ctl_conn(self, s: Session) -> None:
        """Управляющее соединение связки: данных по нему не ждут — что-то пришло, читаем и выбрасываем; закрыто — конец."""
        try:
            d = s.cli.recv(256)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            d = b""
        if not d:
            s.close()

    def drop_assoc(self, a: Assoc) -> None:
        """Связка кончилась (её управляющее соединение закрыто). Её сокет ещё не забран — закрыть. Порт клиента из запроса —
        уходит её сопоставление. «С любого порта» (Н17) — последняя связка группы уносит все сопоставления, иначе — одно, если
        сокет этой связки был забран (сопоставлений не больше, чем связок с датаграммами): то, что первым помолчит
        ASSOC_QUIET (Н26, _settle; живой поток — никогда). Её сокет не забран, а соседняя связка занята — может быть, занял
        её поток этой (_hand_over)."""
        out, a.out = a.out, None
        self._unwait(a)
        g = a.group
        if g is None:
            if a.bind is not None:
                self._drop_bind(a.bind)
                a.bind = None
        else:
            g.assocs.discard(a)
            if not g.assocs:
                if g.timer is not None:
                    g.timer.cancel()
                    g.timer = None
                g.owed = 0
                for b in list(g.binds.values()):
                    self._drop_bind(b)
                if self.groups.get((g.user.login, g.cip)) is g:
                    del self.groups[(g.user.login, g.cip)]
            else:
                if a.used and g.binds:
                    g.owed += 1
                    self._settle(g)
                if out is not None and self._hand_over(g, out):
                    out = None
        if out is not None:
            out.close()
        a.user.assocs.discard(a)
        self._turn(a.cip)                 # ждала, может быть, она: очередь другого логина (Ч6.09)

    def _unwait(self, a: Assoc) -> None:
        w = self.waiting.get(a.cip)
        if w and a in w:
            w.remove(a)
            if not w:
                del self.waiting[a.cip]

    def _hand_over(self, g: Group, out: socket.socket) -> bool:
        """Связка группы кончилась, её сокет никто не забрал, а рядом — занятая. Датаграмма к связке не привязана: первой, кому
        досталась соседка, мог быть поток кончившейся (вопрос и ответ уложились раньше, чем пришла первая датаграмма
        соседнего). Тогда датаграмма соседнего пришла бы, когда не ждёт уже никто, — и пропала, а если следующим открыт
        другой логин — ушла с его адреса, по его правилам. Поэтому сокет — самой новой занятой связке: она ждёт снова,
        пока с её открытия не пройдёт ASSOC_TURN (потом её поток уже начался). → передан ли."""
        now = time.monotonic()
        x = max((x for x in g.assocs if x.out is None and x.at + ASSOC_TURN > now), key=lambda x: x.at, default=None)
        if x is None:
            return False
        x.out, x.spare = out, True
        self.waiting.setdefault(x.cip, []).append(x)
        return True

    def _unspare(self, a: Assoc) -> None:
        """Запасной сокет занятой связки не понадобился — закрыть его; сама связка и её поток остаются."""
        self._unwait(a)
        a.out.close()
        a.out, a.spare = None, False

    def _settle(self, g: Group, now: float | None = None) -> None:
        """Долг группы (Н26): отдать сопоставления, которые молчат ASSOC_QUIET и дольше, — самое тихое первым; пока такого
        нет — ждать, когда самое тихое помолчит столько (его датаграмма раньше — снова посмотреть: тихим станет другое)."""
        if g.timer is not None:
            g.timer.cancel()
            g.timer = None
        now = time.monotonic() if now is None else now
        while g.owed > 0 and g.binds:
            b = min(g.binds.values(), key=lambda x: x.seen)
            wait = b.seen + ASSOC_QUIET - now
            if wait > 0:
                g.timer = self.loop.call_later(wait, self._settle, g)
                return
            self._drop_bind(b)
            g.owed -= 1
        g.owed = 0

    def _drop_bind(self, b: Bind) -> None:
        now = time.monotonic()
        self.gone.pop(b.key, None)
        self.gone[b.key] = (b.user.login, now + GONE_SECS)           # по времени: старые — впереди
        while self.gone[k := next(iter(self.gone))][1] <= now:
            del self.gone[k]
        self.loop.remove_reader(b.ofd)
        b.out.close()
        b.pending.clear()
        if self.binds.get(b.key) is b:
            del self.binds[b.key]
        if b.group is not None and b.group.binds.get(b.key) is b:
            del b.group.binds[b.key]

    def _bind(self, key: tuple, addr, udp: socket.socket, anc: list, now: float) -> Bind | None:
        """Первая датаграмма с нового порта клиента: чей это поток. Точный порт из запроса — его связка; иначе связка «с
        любого порта» — но только если все такие с этого адреса — одного логина: два логина с одного адреса (две программы на
        сервере, 127.0.0.1) иначе могли бы получить датаграммы друг друга, и трафик ушёл бы с чужого адреса пользователя.
        Порт, который только что был у другого логина (его поток кончился, а датаграммы ещё в дороге), — тоже непонятно.
        Сокет связки переходит к новому сопоставлению; у связки «с любого порта» сопоставление — в её группе (Н17). Запасной
        сокет (spare) — последним: он занят — значит, связку этого потока занял кончившийся, его сопоставление группа
        должна отдать."""
        ip = key[0]
        for x in [x for x in self.waiting.get(ip, ()) if x.spare and x.at + ASSOC_TURN <= now]:
            self._unspare(x)
        w = self.waiting.get(ip)
        if not w:
            return None
        a = next((x for x in w if x.cport == key[1]), None)
        if a is None:
            free = [x for x in w if x.cport == 0]
            if not free:
                return None
            was = self.gone.get(key)
            if len({x.user.login for x in free}) > 1 or (was and was[1] > now and was[0] != free[0].user.login):
                self.st["udp_ambiguous"] += 1
                return None
            a = next((x for x in free if not x.spare), free[0])
        self._unwait(a)
        b = Bind(a, key, addr, udp, _reply_anc(udp, anc), now)
        if b.group is None:
            a.bind = b
        else:
            b.group.binds[key] = b
            if a.spare:
                a.spare = False
                b.group.owed += 1
                self._settle(b.group)
        self.binds[key] = b
        self.loop.add_reader(b.ofd, self.on_udp_remote, b)
        self._turn(ip)                    # связка дождалась своей датаграммы — очередь следующего логина (Ч6.09)
        return b

    def on_udp_client(self, udp: socket.socket) -> None:
        buf, mv = self.ubuf, self.umv
        now = time.monotonic()
        for _ in range(UDP_BATCH):
            try:
                n, anc, _fl, addr = udp.recvmsg_into([buf], ANC_SIZE)
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                return
            key = _akey(addr)
            b = self.binds.get(key)
            if b is None:
                b = self._bind(key, addr, udp, anc, now)
                if b is None:
                    self.st["udp_drop"] += 1
                    continue
            elif b.udp is not udp:
                self.st["udp_drop"] += 1
                continue
            b.seen = now
            try:
                dst, off = self._udp_dst(b, mv, n)
            except (IndexError, ValueError, Refuse):
                self.st["udp_drop"] += 1
                continue
            if dst is None:
                continue
            try:
                b.out.sendto(mv[off:n], dst)
                self.st["udp_out"] += 1
            except OSError:
                pass

    def _udp_dst(self, a: Bind, mv: memoryview, n: int):
        """Заголовок датаграммы клиента → ((адрес, порт), начало данных); имя без адреса в кэше — в очередь (None, 0)."""
        if n < 10 or mv[0] or mv[1] or mv[2]:          # RSV и FRAG: кусков не собираем
            raise ValueError("bad header")
        at = mv[3]
        if at == ATYP_V4:
            k = bytes(mv[4:10])
            dst = a.dsts.get(k)
            if dst is None:
                ip = socket.inet_ntoa(k[:4])
                if self.conf.denied(ip):
                    raise Refuse(REP_NOT_ALLOWED)
                dst = (ip, (k[4] << 8) | k[5])
                if len(a.dsts) < DSTS_MAX:
                    a.dsts[k] = dst
            return dst, 10
        if at == ATYP_NAME:
            ln = mv[4]
            if n < 7 + ln or not ln:
                raise ValueError("short header")
            host = bytes(mv[5:5 + ln]).decode("utf-8", "replace")
            port, off = (mv[5 + ln] << 8) | mv[6 + ln], 7 + ln
            try:
                lit = ipaddress.ip_address(host.strip("[]"))
            except ValueError:
                name = dns_name(host)
                c = a.user.cache.get(name)
                if c and c[0] and c[1] > time.monotonic():
                    ip = self._allowed(c[0], a.dsts)
                else:
                    q = a.pending.get(name)
                    if a.held + n - off > UDP_HELD_MAX or (q is None and len(a.pending) >= UDP_NAMES_MAX):
                        raise Refuse(REP_HOST) from None         # имён или байт в очереди слишком много (Ч3а.04)
                    if q is None:
                        q = a.pending[name] = []
                        self._spawn(self._udp_resolve(a, name))
                    if len(q) < UDP_PENDING_MAX:
                        q.append((bytes(mv[off:n]), port))
                        a.held += n - off
                    return None, 0
            else:
                if lit.version == 6:
                    raise Refuse(REP_ATYP)
                ip = self._allowed((str(lit),), a.dsts)
        else:
            raise Refuse(REP_ATYP)                     # IPv6 назначения — нет (С26); в UDP ответить некому
        if ip not in a.dsts and len(a.dsts) < DSTS_MAX:
            a.dsts[ip] = True                          # имя или адрес строкой: этот адрес проверен (Н28)
        return (ip, port), off

    def _allowed(self, ips, known=()) -> str:
        """Первый адрес имени, куда можно (known — проверенные раньше, Н28); такого нет — Refuse(0x02)."""
        for ip in ips:
            if ip in known or not self.conf.denied(ip):
                return ip
        raise Refuse(REP_NOT_ALLOWED)

    async def _udp_resolve(self, a: Bind, name: str) -> None:
        try:
            ip = self._allowed(await self.resolve(a.user, name))
        except (Refuse, OSError):
            ip = None
        q = a.pending.pop(name, [])
        a.held -= sum(len(d) for d, _ in q)
        if ip is None or a.out.fileno() < 0:
            self.st["udp_drop"] += len(q)
            return
        for d, port in q:
            try:
                a.out.sendto(d, (ip, port))
                self.st["udp_out"] += 1
            except OSError:
                pass

    def on_udp_remote(self, a: Bind) -> None:
        buf, mv = self.ubuf, self.umv
        a.seen = time.monotonic()
        for _ in range(UDP_BATCH):
            try:
                n, src = a.out.recvfrom_into(mv[10:])
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                return
            h = a.hdrs.get(src)
            if h is None:
                h = b"\x00\x00\x00" + addr_bytes(src[0]) + struct.pack("!H", src[1])
                if len(a.hdrs) < 256:
                    a.hdrs[src] = h
            buf[0:10] = h
            try:
                if a.anc:                 # с адреса, на который клиент слал (Н18)
                    a.udp.sendmsg((mv[:10 + n],), a.anc, 0, a.caddr)
                else:
                    a.udp.sendto(mv[:10 + n], a.caddr)
                self.st["udp_in"] += 1
            except OSError:
                pass

    # --- настройки на ходу ---
    def reload(self) -> dict:
        """Перечитать файл настроек. Испорченный — прежние остаются. Пользователь, которого нет, или с другим паролем или
        адресом — его соединения и связки обрываются; остальные не замечают. Снятая галочка «Принимать подключения» —
        обрываются соединения с адресов этого вида (и те, что ещё до логина). Другие серверы DNS — кэш имён прочь."""
        try:
            new = self._with_spare(lambda: load_conf(self.conf_path))      # и когда дескрипторов нет (Ч3а.06)
        except (OSError, ValueError, TypeError, AttributeError) as e:
            log.warning("SOCKS5: the settings are not read, the old ones stay: %s", e)
            return {"ok": False, "error": str(e)}
        drop = 0
        for login, old in self.users.items():
            n = new.users.get(login)
            if n is not None and n.same(old):
                n.sessions, n.assocs = old.sessions, old.assocs
                if new.dns == self.conf.dns:
                    n.cache, n.asking = old.cache, old.asking
                for s in n.sessions:
                    s.user = n
                for a in n.assocs:
                    a.user = n
                    if a.bind is not None:
                        a.bind.user = n
                    if a.group is not None:
                        a.group.user = n
                        for b in a.group.binds.values():
                            b.user = n
                continue
            for s in list(old.sessions):
                s.abort()
                drop += 1
            for f in list(old.asking.values()):
                f.cancel()                # и его запросы имён: дальше они шли бы с его адреса уже без его правил (Ч3а.05)
        self.conf, self.users = new, new.users
        for b in self.binds.values():
            b.dsts.clear()                # проверка назначения — по новым настройкам (другая подсеть пользователей; Н28)
        for s in [s for s in self.sessions if not new.allowed(s.ip)]:
            s.abort()
            drop += 1
        self.st["reloads"] += 1
        self.st["dropped"] += drop
        log.info("SOCKS5: settings read: %d users, %d connections dropped", len(self.users), drop)
        return {"ok": True, "users": len(self.users), "dropped": drop}

    def sites(self, users) -> dict[str, list[str]]:
        """С какими адресами сайтов у этих пользователей открыты соединения CONNECT: у каких из них сменился путь, знает
        панель (Ч6.27)."""
        want = {str(a) for a in users}
        got = {u.addr: sorted({s.site for s in u.sessions if s.site}) for u in self.users.values() if u.addr in want}
        return {a: x for a, x in got.items() if x}

    def cut(self, conns) -> int:
        """Сбросить открытые соединения CONNECT, у которых сменился путь (Ч6.27): conns — [адрес пользователя, адрес сайта].
        Сбросом, а не тишиной: приложение, которое только читает (загрузка файла), о новом пути не узнало бы минутами.
        Другие соединения того же пользователя и его UDP не трогаются: датаграммы сами идут новым путём."""
        want = {tuple(map(str, x)) for x in conns if isinstance(x, (list, tuple)) and len(x) == 2}
        gone = [s for u in self.users.values() for s in u.sessions if (u.addr, s.site) in want]
        for s in gone:
            s.abort()
        self.st["cut"] += len(gone)
        return len(gone)

    def stats(self) -> dict:
        now = time.time()
        self._day_prune(now)
        # число, а не логины (Ч3а.08): список на ~7300 подключённых с логинами по 32 знака не помещался в ответ, который
        # панель читает, и она писала «не работает»
        online = sum(1 for u in self.users.values() if u.sessions)
        # conf — отпечаток файла настроек, который сейчас в силе: панель сверяет его с файлом на диске каждый проход и
        # просит перечитать, если они разные (удалённый пользователь не остаётся с доступом, если reload не дошёл)
        return dict(self.st, version=VERSION, pid=os.getpid(), conf=self.conf.sum, users=len(self.users),
                    sessions=len(self.sessions),
                    assocs=sum(len(u.assocs) for u in self.users.values()), binds=len(self.binds), online=online,
                    pipes=self.pipes.made, pipes_free=len(self.pipes.free),
                    tcp=self.ports(self.tcp), udp=self.ports(self.udp),
                    fails_day=sum(c for _, c in self.fail_hours), fail_addrs_day=len(self.fail_addrs))

    # --- сокет управления ---
    @staticmethod
    def _ctl_listen(path: str) -> socket.socket:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old = os.umask(0o077)                     # 0600 с самого создания, а не chmod потом
        try:
            s.bind(path)
        finally:
            os.umask(old)
        s.listen(8)
        s.setblocking(False)
        return s

    def _ctl_accept(self) -> None:
        for _ in range(8):
            try:
                c, _ = self._with_spare(self._ctl.accept)
            except OSError as e:
                if e.errno in FD_ERRORS:              # запасных нет (панель уже говорит двумя соединениями) — чуть позже
                    self._rest(self._ctl, self._ctl_accept)
                return
            self._spawn(self._ctl_conn(c))

    async def _ctl_conn(self, c: socket.socket) -> None:
        fds: list[int] = []
        try:
            c.setblocking(False)
            _pid, uid, _gid = struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                                               struct.calcsize("3i")))
            if uid not in (0, os.geteuid()):
                return
            end = self.loop.time() + CTL_SECS
            buf = b""
            while b"\n" not in buf:
                await self._readable(c.fileno(), end - self.loop.time())
                try:
                    msg, got, _flags, _addr = socket.recv_fds(c, CTL_MAX, 16)
                except (BlockingIOError, InterruptedError):
                    continue
                fds += got
                if not msg:
                    break
                buf += msg
                if len(buf) > CTL_MAX:
                    raise ValueError("message too long")
            req = json.loads(buf.split(b"\n", 1)[0] or b"null")
            self.st["ctl"] += 1
            todo, fds = fds, []           # дальше сокетами владеет _ctl_do: здесь их больше не закрывать
            ans = self._ctl_do(req, todo)
            c.setblocking(True)
            c.settimeout(CTL_SECS)
            c.sendall(json.dumps(ans).encode() + b"\n")
        except (OSError, ValueError, asyncio.TimeoutError) as e:
            log.warning("SOCKS5: a control message is refused: %s", e)
        finally:
            for fd in fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
            c.close()
            self._spare_fill()            # место этого соединения — снова запасное, пока его не занял никто другой

    def _ctl_do(self, req, fds: list[int]) -> dict:
        op = req.get("op") if isinstance(req, dict) else None
        if op == "listen":
            socks = []
            for fd in fds:
                try:
                    socks.append(socket.socket(fileno=fd))
                except OSError:
                    os.close(fd)
            return dict(self.set_listeners(socks), ok=True)
        for fd in fds:
            os.close(fd)
        if op == "reload":
            return self.reload()
        if op == "sites":
            return {"ok": True, "sites": self.sites(req.get("users") or [])}
        if op == "cut":
            return {"ok": True, "cut": self.cut(req.get("conns") or [])}
        if op == "stats":
            return dict(self.stats(), ok=True)
        return {"ok": False, "error": f"unknown op {op!r}"}

    async def _readable(self, fd: int, timeout: float) -> None:
        if timeout <= 0:
            raise asyncio.TimeoutError()
        fut = self.loop.create_future()
        self.loop.add_reader(fd, lambda: fut.done() or fut.set_result(None))
        try:
            await asyncio.wait_for(fut, timeout)
        finally:
            self.loop.remove_reader(fd)


def _asked(u: User, name: str, f: asyncio.Task) -> None:
    """Запрос имени кончился: больше не «идёт»; его отказ забран (все ждавшие могли уйти раньше)."""
    if u.asking.get(name) is f:
        del u.asking[name]
    if not f.cancelled():
        f.exception()


def _akey(addr) -> tuple:
    return peer_ip(addr), addr[1]


def _want_pktinfo(sk: socket.socket) -> None:
    """Сокет UDP порта сообщает адрес назначения каждой датаграммы (Н18): ответ — с него. У двойного сокета IPv6 и для IPv4
    (адрес вида ::ffff:a.b.c.d). Не вышло — ответы с адреса, который выберет ядро (как до 5в2), вслух в журнал."""
    try:
        if sk.family == socket.AF_INET6:
            sk.setsockopt(socket.IPPROTO_IPV6, IPV6_RECVPKTINFO, 1)
        else:
            sk.setsockopt(socket.IPPROTO_IP, IP_PKTINFO, 1)
    except OSError as e:
        log.warning("SOCKS5: UDP replies go from the address the kernel picks: %s", e)


def _reply_anc(udp: socket.socket, anc) -> list:
    """Адрес назначения первой датаграммы клиента → ancillary для ответов с него же (Н18): у сервера несколько адресов
    (дополнительный IPv4, два IPv6 на интерфейсе), и ответ с адреса, который выбрало бы ядро, hev, sing-box и Xray
    отбрасывают — UDP у них не шёл вовсе. Интерфейс — только у адреса fe80::/10 (без него такой адрес не выбрать); у
    остальных путь выбирает маршрут. Нет сведений — [] (ответ с адреса, который выберет ядро)."""
    for level, typ, data in anc or ():
        if level == socket.IPPROTO_IPV6 and typ == IPV6_PKTINFO and len(data) >= 20:
            dst, ifi = data[:16], struct.unpack("=i", data[16:20])[0]
            keep = ifi if dst[0] == 0xFE and dst[1] & 0xC0 == 0x80 else 0
            return [(socket.IPPROTO_IPV6, IPV6_PKTINFO, dst + struct.pack("=i", keep))]
        if level == socket.IPPROTO_IP and typ == IP_PKTINFO and len(data) >= 12:
            return [(socket.IPPROTO_IP, IP_PKTINFO, struct.pack("=i4s4s", 0, data[8:12], bytes(4)))]
    return []


def _tcp_from(addr: str) -> socket.socket:
    """Сокет TCP к сайту — только с адреса пользователя; привязаться не вышло — OSError, без адреса — никогда."""
    out = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        out.setblocking(False)
        out.setsockopt(socket.IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, 1)
        out.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        _keepalive(out)
        out.bind((addr, 0))
    except OSError:
        out.close()
        raise
    return out


def _keepalive(s: socket.socket) -> None:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    for opt, v in (("TCP_KEEPIDLE", KEEPIDLE), ("TCP_KEEPINTVL", KEEPINTVL), ("TCP_KEEPCNT", KEEPCNT)):
        if hasattr(socket, opt):
            s.setsockopt(socket.IPPROTO_TCP, getattr(socket, opt), v)


def _rep_of(e: BaseException) -> int:
    """Ошибка подключения → код ответа SOCKS5."""
    n = getattr(e, "errno", None)
    if n == errno.ECONNREFUSED:
        return REP_REFUSED
    if n == errno.ENETUNREACH:
        return REP_NET
    if n in (errno.EACCES, errno.EPERM):
        return REP_NOT_ALLOWED
    return REP_HOST


# --------------------------------------------------------------------------------- запуск
def _setup_log(path: str | None) -> None:
    h = (logging.handlers.RotatingFileHandler(path, maxBytes=1 << 20, backupCount=1) if path
         else logging.StreamHandler(sys.stderr))
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(h)
    log.setLevel(logging.INFO)


async def _run(a) -> None:
    srv = Server(a.conf, a.ctl or None)
    await srv.start()
    loop = asyncio.get_running_loop()
    loop.add_signal_handler(signal.SIGHUP, srv.reload)
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    if a.listen:
        host, port = a.listen.rsplit(":", 1)
        srv.set_listeners(listen_sockets(int(port), host.strip("[]")))
    log.info("SOCKS5 input started: %d users", len(srv.users))
    await stop.wait()
    srv.close()


def main(argv=None) -> int:
    import argparse
    p = argparse.ArgumentParser(description="AWG Router SOCKS5 input")
    p.add_argument("--conf", required=True, help="settings file written by the panel")
    p.add_argument("--ctl", default="", help="control socket (the panel hands the port over it)")
    p.add_argument("--listen", default="", help="listen by itself on host:port (tests, no panel)")
    p.add_argument("--log", default="")
    a = p.parse_args(argv)
    _setup_log(a.log or None)
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft < hard:
        resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
    try:
        asyncio.run(_run(a))
    except (OSError, ValueError) as e:
        log.error("SOCKS5 input stopped: %s", e)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
