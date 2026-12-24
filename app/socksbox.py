"""Вход SOCKS5 — сторона панели (1.27.0, этап 2.4, часть 3б; устройство С23–С33 — журнал заметок владельца 2026-12-10).

Свой контейнер `config.SOCKS_NAME` (awg-router-socks) из образа панели: в нём запуск (app/socksstart.py — страж раньше
программы) и программа входа (app/socksinput.py). Его создаёт и ведёт панель, как вход WireGuard (wginput.py), — только когда
маршрутизатор работает (С23). Установщик его не делает, но убирает первым на путях ухода (`has_1270`, `socks_down`).

Папка на хосте — `<установка>/awg-server/socks` (0700, root), рядом с папками серверов AmneziaWG и WireGuard:
- socks.conf (0600) — файл панели тем же видом, что конфиг сервера WireGuard: [Interface] — подсеть (Address; первый адрес —
  «сервера», его не получает никто, как у серверов VPN) и порт (ListenPort — TCP и UDP); [Peer] — пользователь: PublicKey —
  его номер в панели (как ключ клиента VPN: по нему личные правила, выход, сроки и лимиты), AllowedIPs — его адрес в подсети,
  Login и Password — открыто (их показывают клиенту, этап 3.2; файл читает только root); выключенный — тем же видом, что
  клиент VPN (awgserver.DISABLED_MARK). Так список, имена, выключение, сроки, лимиты и копии работают с ним тем же кодом;
- clientsTable (0644) — имена, как у серверов VPN;
- run/ (1770: root и группа программы config.SOCKS_UID, «липкая» — программа не удалит и не подменит файлы root) —
  единственное, что видит контейнер (config.SOCKS_DIR): input.json — файл настроек программы (соль и хеш пароля, а не пароль;
  0640: root пишет, группа программы читает), ctl.sock — сокет управления, socks.log — её журнал,
  guard.nft — файл стража (его пишет панель до контейнера; нет — программа не запускается, socksstart).

Порт открывает панель в сети хоста (socksinput.listen_sockets: TCP и UDP, IPv4 и IPv6 на одном номере, и восемь следующих
портов UDP — запасные: второму и следующим логинам с одного адреса, Ш2.01) и передаёт программе
по сокету управления **только после стража** (С25, Engine._sync_socks_port): вход видит настоящий адрес каждого клиента, а
пока стража нет, порт не слушает никто. Себе панель сокетов не оставляет: программа перезапустилась — следующий проход видит
по stats, что порта у неё нет, и открывает его снова."""
from __future__ import annotations

import contextlib
import errno
import hashlib
import ipaddress
import json
import logging
import os
import random
import secrets
import shlex
import socket
import string
import threading
import time
import urllib.parse

from . import awgserver, config, routernet, socksinput, system
from .i18n import Msg

log = logging.getLogger("awgr.socksbox")

CONF_NAME = "socks.conf"
TABLE_NAME = "clientsTable"
RUN = "run"
INPUT_CONF = "input.json"
CTL = "ctl.sock"
LOG = "socks.log"
GUARD = "guard.nft"
LOGIN_LEN, PASSWORD_LEN = 8, 20             # Р28: логин — 8 случайных знаков (не имя клиента), пароль — 20
MODE_LABEL = "awg-router.socks-mode"        # метка контейнера: "host" — сделан для режима хоста (часть 3в2)
PUBLIC_EVERY = 300.0                         # имя входящего адреса разбирается заново не чаще (Н19)
PUBLIC_RETRY = 60.0                          # не разобралось — снова через минуту (прежние адреса остаются)
PUBLIC_MAX = 8
LOGIN_ABC = string.ascii_lowercase + string.digits
PASSWORD_ABC = string.ascii_letters + string.digits


def host_dir() -> str | None:
    """Папка входа SOCKS5 на хосте: рядом с папкой своего контейнера AmneziaWG. Нет папки установки — None: вход не
    создаётся."""
    if config.SOCKS_HOST_DIR:
        return config.SOCKS_HOST_DIR.rstrip("/")
    from . import selfupdate
    try:
        return os.path.join(selfupdate.host_dir(), "awg-server", "socks")
    except Exception as e:  # noqa: BLE001
        log.warning("SOCKS5 input: the install folder is not known: %s", e)
        return None


def _panel(hd: str, *parts: str) -> str:
    """Путь на хосте → путь, как его видит панель (pid: host — корень хоста в /proc/1/root)."""
    return os.path.join(config.HOST_ROOT + hd, *parts)


def read_conf(hd: str | None = None) -> awgserver.ServerConf | None:
    """Файл панели с диска хоста: нет файла или в нём нет подсети — None."""
    hd = hd or host_dir()
    if not hd:
        return None
    try:
        with open(_panel(hd, CONF_NAME)) as f:
            sc = awgserver.parse(f.read())
    except OSError:
        return None
    return sc if sc.network else None


def subnet(hd: str | None = None) -> str | None:
    sc = read_conf(hd)
    return str(sc.network.network) if sc else None


def target_subnet(t) -> str | None:
    """Подсеть пользователей SOCKS5, с которой сверяются подсети других протоколов (одна проверка на все — «Сервер», копия):
    из прохода (t.socks_net) или — у выключенного — из файла на диске: включат, и подсети пересеклись бы. Демо и цели без
    маршрутизатора — None."""
    sn = getattr(t, "socks_net", None)
    if isinstance(sn, str) and sn:
        return sn
    return subnet() if getattr(t, "kind", None) in ("router", "host") else None


# --------------------------------------------------------------------------------- порт и подсеть
def tcp_ports_in_use(paths=("/proc/net/tcp", "/proc/net/tcp6")) -> set[int]:
    """Порты TCP, которые слушают программы хоста (панель — в его сети), и опубликованные Docker."""
    out = set()
    for p in paths:
        try:
            with open(p) as f:
                next(f, None)
                for line in f:
                    parts = line.split()
                    if len(parts) > 3 and parts[3] == "0A" and ":" in parts[1]:     # 0A — LISTEN
                        out.add(int(parts[1].rsplit(":", 1)[1], 16))
        except (OSError, ValueError):
            continue
    try:
        for c in system.docker_get("/containers/json?all=1") or []:
            for pt in c.get("Ports") or []:
                if pt.get("Type") == "tcp" and pt.get("PublicPort"):
                    out.add(int(pt["PublicPort"]))
    except (system.SysError, OSError, ValueError, TypeError):
        pass
    return out


def pick_port(avoid=(), used: set[int] | None = None) -> int:
    """Случайный порт 1000–9999, свободный и для TCP, и для UDP: не порт AmneziaWG, WireGuard и панели (avoid), не их
    исключения (system.AWG_AVOID, AWG_RESERVED). Не 1080 и не другой «известный» порт прокси — его сканеры пробуют первым.
    Сначала — те, за которыми свободны и все запасные (reserve)."""
    from . import wginput
    used = (wginput.udp_ports_in_use() | tcp_ports_in_use()) if used is None else used
    bad = set(system.AWG_AVOID) | set(system.AWG_RESERVED) | set(used) | {int(p) for p in avoid if p} | {1080} | wginput.EXIT_PORTS
    free = [p for p in range(1000, 10000) if p not in bad]
    if not free:
        raise system.SysError(Msg("sys.socks_no_port"))
    return random.choice([p for p in free if not bad.intersection(socksinput.extra_ports(p))] or free)


def reserve(port: int, avoid=()) -> list[int]:
    """Запасные порты UDP порта прокси (Ш2.01) мимо портов других серверов (avoid) и тех, что заняты другими протоколами по
    обычаю (system.AWG_AVOID, AWG_RESERVED)."""
    from . import wginput
    bad = system.AWG_AVOID | system.AWG_RESERVED | {int(p) for p in avoid if p} | wginput.EXIT_PORTS
    return [p for p in socksinput.extra_ports(port) if p not in bad]


def give_way(port: int) -> bool:
    """Порт понадобился другому серверу, а программа входа держит его запасным (Ш2.01): отдать сразу — запасной не важнее
    порта, вписанного человеком или взятого из копии. Порт самого прокси не отдаётся. → свободен ли теперь."""
    hd = None if config.DRY_RUN else host_dir()
    if not hd:
        return False
    try:
        got = control(hd, {"op": "stats"}, timeout=2)
        if port not in (got.get("udp") or []) or port in (got.get("tcp") or []):
            return False
        return port not in control(hd, {"op": "release", "udp": [port]}, timeout=2)["udp"]
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return False


def new_server(hd: str, after: str | None, busy=(), avoid=(), used: set[int] | None = None) -> awgserver.ServerConf:
    """Вход SOCKS5 с нуля: подсеть и порт. Подсеть — первая свободная /24 после подсети последнего входа (after: WireGuard,
    иначе AmneziaWG) мимо занятых (busy: подсети других входов, связь, сети Docker и хоста, адреса выходов и сервера) — одна
    проверка на все протоколы (wginput.clash, pick_subnet). Первый адрес — «сервера» (его не получает ни один пользователь)."""
    from . import wginput
    net = wginput.pick_subnet(after, busy)
    port = pick_port(avoid, used)
    n = ipaddress.ip_network(net)
    sc = awgserver.ServerConf()
    sc.set("Address", f"{next(n.hosts())}/{n.prefixlen}")
    sc.set("ListenPort", str(port))
    os.makedirs(_panel(hd), mode=0o700, exist_ok=True)
    _write(_panel(hd, CONF_NAME), sc.render(), 0o600)
    if not os.path.exists(_panel(hd, TABLE_NAME)):
        _write(_panel(hd, TABLE_NAME), "[]", 0o644)
    log.info("SOCKS5 input: new server, subnet %s, port %s (TCP and UDP)", net, port)
    return sc


def capacity(net: str) -> int:
    """Сколько пользователей помещается в подсеть: все адреса, кроме адреса сети, широковещательного и первого («сервера»)."""
    n = ipaddress.ip_network(net, strict=False)
    return max(0, n.num_addresses - 3)


def renumber(sc: awgserver.ServerConf, net: str) -> None:
    """Подсеть входа — новая, пользователи — в ней (часть 4; в памяти, записывает тот, кто зовёт). Подсеть меняется и при
    пользователях (Р26, С24: их адреса программам не видны — ссылки и пароли те же): каждый, и выключенный, получает адрес
    с тем же номером в новой подсети, если он там есть и свободен, иначе — первый свободный; первый адрес — «сервера», его
    не получает никто. Не помещаются — ошибка до любой записи (srv.socks_subnet_small у поля)."""
    n = ipaddress.ip_network(net, strict=False)
    cur = sc.network
    if len(sc.peers) > capacity(str(n)):
        raise awgserver.ServerConfError(Msg("srv.socks_subnet_small", net=str(n), n=len(sc.peers)))
    first = next(n.hosts())
    taken, rest = {str(first)}, []
    for p in sc.peers:
        ip = p.ip
        new = None
        if cur is not None and ip:
            off = int(ipaddress.IPv4Address(ip)) - int(cur.network.network_address)
            if 2 <= off < n.num_addresses - 1:
                new = str(n.network_address + off)
        if new and new not in taken:
            p.allowed_ips = f"{new}/32"
            taken.add(new)
        else:
            rest.append(p)
    hosts = (str(h) for h in n.hosts())
    for p in rest:
        p.allowed_ips = f"{next(h for h in hosts if h not in taken)}/32"
        taken.add(p.ip)
    sc.set("Address", f"{first}/{n.prefixlen}")


def set_server(hd: str, port: int | None = None, net: str | None = None) -> str:
    """Новый порт (TCP и UDP) и/или подсеть входа — в файл панели (часть 4). Порт программе передаёт проход (новый порт
    открытые TCP не рвёт, связки UDP прежнего — да); подсеть — renumber, а файл стража прежней подсети — прочь: вход
    делается заново (тот, кто зовёт: socksbox.recreate), и до запуска проход пишет стража новой. → прежний текст файла."""
    path = _panel(hd, CONF_NAME)
    with open(path) as f:
        old = f.read()
    sc = awgserver.parse(old)
    if port:
        sc.set("ListenPort", str(int(port)))
    if net:
        renumber(sc, net)
    _write(path, sc.render(), 0o600)
    if net:
        try:
            os.unlink(guard_path(hd))
        except FileNotFoundError:
            pass
    return old


class PortBusy(OSError):
    """Порт держит другая программа (решения Ч, Ч3б.05) — не «программа входа не ответила»: её порт снаружи не открывать."""


def _listen(port: int, udp=(), have=()) -> list:
    """Сокеты порта входа (socksinput.listen_sockets: udp — запасные порты, have — что у программы уже есть): занят другой
    программой — PortBusy."""
    try:
        return socksinput.listen_sockets(int(port), extra=udp, have=have)
    except OSError as e:
        if e.errno == errno.EADDRINUSE:
            raise PortBusy(*e.args) from None
        raise


def port_busy(port: int, own=()) -> OSError | None:
    """Почему порт не открыть прямо сейчас и для TCP, и для UDP (None — свободен): те же сокеты, что потом получит программа.
    Проверка «занят» по спискам портов не видит чужой сокет на одном адресе или гонку. own — порты UDP самой программы входа:
    новый порт прокси бывает одним из прежних запасных."""
    try:
        socks = _listen(port, have={("udp", p) for p in own})
    except OSError as e:
        return e
    for x in socks:
        x.close()
    return None


def port_free(port: int) -> bool:
    return port_busy(port) is None


def udp_free(port: int) -> bool:
    """Свободен ли порт для UDP — запасному порту больше ничего не нужно (Ш2.01)."""
    try:
        socks = _listen(port, have={("tcp", int(port))})
    except OSError:
        return False
    for x in socks:
        x.close()
    return True


def _conf(hd: str, after: str | None, busy, avoid, done: list) -> awgserver.ServerConf | None:
    """Файл панели из папки; нет — новый вход (done += "created"). Файл есть, но не читается (ручная правка) — ошибка:
    пользователей новым входом не затирать. Подсеть последнего входа не прочиталась в этот проход (after None) — вход не
    создаётся (done += "waiting"): выбор начал бы с 10.8.1.0/24 — подсети AmneziaWG по умолчанию (как Ц1-01 у WireGuard)."""
    sc = read_conf(hd)
    if sc is None:
        if os.path.exists(_panel(hd, CONF_NAME)):
            raise system.SysError(Msg("sys.socks_bad_conf", file=os.path.join(hd, CONF_NAME)))
        if not after:
            done.append("waiting")
            return None
        sc = new_server(hd, after, busy() if callable(busy) else busy, avoid() if callable(avoid) else avoid)
        done.append("created")
    return sc


def make_off(hd: str, after: str | None, busy=(), avoid=()) -> tuple[awgserver.ServerConf | None, list[str]]:
    """Файл выключенного входа SOCKS5 (этап 2.5, часть 3в): подсеть и порт — без контейнера, программы и файрвола порта; есть
    — ничего. Тот же выбор, что при создании включённого (_conf). → (файл или None, что сделано)."""
    done: list = []
    return _conf(hd, after, busy, avoid, done), done


def _write(path: str, text: str, mode: int, gid: int | None = None) -> None:
    """Целиком и атомарно; gid — группа файла (владелец — root). Права — до записи содержимого (fchmod: umask не мешает)."""
    tmp = f"{path}.awgr-{os.getpid()}"
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        if gid is not None and os.geteuid() == 0:
            os.fchown(fd, 0, gid)
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w") as f:
            fd = -1
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)          # недописанный (нет места): в нём пароли, и место нужно, чтобы вернуть прежнее (Ч3б.02)
        except OSError:
            pass
        raise
    finally:
        if fd != -1:
            os.close(fd)


# --------------------------------------------------------------------------------- пользователи
def users(sc: awgserver.ServerConf) -> list[dict]:
    """Включённые пользователи файла панели с логином, паролем и адресом: [{"id", "login", "password", "addr"}]. Без
    логина, пароля или адреса в подсети — пропускается (вслух в журнал): программа не получает «пустой» вход."""
    out, logins = [], set()
    net = sc.network
    for p in sc.peers:
        if not p.enabled:
            continue
        ex = {k.lower(): v for k, v in p.extra}
        login, pw, ip = ex.get("login") or "", ex.get("password") or "", p.ip
        if not login or not pw or not ip or login in logins or \
                (net is not None and ipaddress.IPv4Address(ip) not in net.network):
            log.warning("SOCKS5 user %s is skipped: no login, password or address in the subnet", p.public_key[:8])
            continue
        logins.add(login)
        out.append({"id": p.public_key, "login": login, "password": pw, "addr": ip})
    return out


def gen_login(taken=()) -> str:
    while True:
        v = "".join(secrets.choice(LOGIN_ABC) for _ in range(LOGIN_LEN))
        if v not in taken:
            return v


def gen_password() -> str:
    return "".join(secrets.choice(PASSWORD_ABC) for _ in range(PASSWORD_LEN))


def new_id(taken=()) -> str:
    """Номер пользователя в панели — тем же видом, что ключ клиента VPN (44 знака base64): всё, что ведёт клиентов по ключу
    (личные настройки, ссылки, лимиты, копии), принимает его без исключений."""
    import base64
    while True:
        v = base64.b64encode(secrets.token_bytes(32)).decode()
        if v not in taken:
            return v


def logins(sc: awgserver.ServerConf) -> set[str]:
    """Логины всех пользователей файла панели — и выключенных: логин у двух одинаковым быть не может (Р28)."""
    return {v for p in sc.peers for k, v in p.extra if k.lower() == "login"}


def add_user(sc: awgserver.ServerConf, login: str | None = None, password: str | None = None) -> tuple[str, str, str]:
    """Новый пользователь в файл панели (в памяти; записывает тот, кто зовёт): первый свободный адрес подсети, логин и пароль
    (свои — этап 2.4, часть 4, С28: проверены checks.socks_login / socks_password, свободен ли логин — тот, кто зовёт).
    → (номер, логин, пароль)."""
    login = login or gen_login(logins(sc))
    password = password or gen_password()
    pid = new_id({p.public_key for p in sc.peers})
    p = awgserver.Peer(pid, "", f"{sc.next_ip()}/32")
    p.extra = [("Login", login), ("Password", password)]
    sc.peers.append(p)
    return pid, login, password


def set_password(sc: awgserver.ServerConf, pid: str, password: str | None = None) -> str:
    """«Новый пароль» пользователя (этап 2.4, часть 3б2; кнопка — этап 3.2): в файле панели (в памяти; записывает тот, кто
    зовёт). Программа видит другой хеш — обрывает соединения только этого пользователя (socksinput.reload). → пароль."""
    p = sc.peer(pid)
    if p is None:
        raise KeyError(pid)
    password = password or gen_password()
    rest = [(k, v) for k, v in p.extra if k.lower() != "password"]
    p.extra = rest + [("Password", password)]
    return password


def set_login(sc: awgserver.ServerConf, pid: str, login: str) -> None:
    """Свой логин пользователя (С28; в памяти, записывает тот, кто зовёт): программа прежнего логина не знает — соединения
    только его обрываются (socksinput.reload)."""
    p = sc.peer(pid)
    if p is None:
        raise KeyError(pid)
    p.extra = [("Login", login)] + [(k, v) for k, v in p.extra if k.lower() != "login"]


def login_of(p: awgserver.Peer) -> tuple[str, str]:
    """(логин, пароль) пользователя из файла панели."""
    ex = {k.lower(): v for k, v in p.extra}
    return ex.get("login") or "", ex.get("password") or ""


def tg_link(host: str, port: int, login: str, password: str) -> str:
    """Ссылка Telegram «подключить прокси» (Р28): tg://socks?server=…&port=…&user=…&pass=…. Адрес и порт — отдельные поля:
    адрес IPv6 — без квадратных скобок (awgserver.url_host(…, brackets=False) — одна функция на все ссылки с адресом
    сервера, правило «готово к IPv6»); всё — в кодировке адреса (знаки пароля не ломают ссылку)."""
    q = urllib.parse.urlencode({"server": awgserver.url_host(host, brackets=False), "port": int(port),
                                "user": login, "pass": password}, quote_via=urllib.parse.quote)
    return f"tg://socks?{q}"


def proxy_url(host: str, port: int, login: str, password: str) -> str:
    """«Одной строкой» (Р28): socks5://логин:пароль@адрес:порт — для программ с прокси (curl, браузер); адрес IPv6 — в
    квадратных скобках (awgserver.url_host)."""
    q = lambda v: urllib.parse.quote(v, safe="")  # noqa: E731
    return f"socks5://{q(login)}:{q(password)}@{awgserver.url_host(host)}:{int(port)}"


# --------------------------------------------------------------------------------- настройки программы
def run_dir(hd: str) -> str:
    return _panel(hd, RUN)


RUN_MODE = 0o1770             # root и группа программы; «липкая»: программа не удалит и не подменит файлы root (страж)


def _owner() -> tuple[int, int]:
    """Владелец файлов входа: root и группа программы. Не от root (юнит-тесты от nobody) — сам процесс: менять владельца
    он не может, а проверка «по факту» иначе переписывала бы файл каждый раз."""
    return (0, config.SOCKS_UID) if os.geteuid() == 0 else (os.geteuid(), os.getegid())


def ensure_run(hd: str) -> None:
    """Папка run (её видит контейнер): владелец root, группа — программы, 1770. Программа (не root) создаёт в ней свой сокет
    управления и журнал, а файл стража и свой файл настроек (root, 0600 и 0640) прочитать может только второй, подменить или
    удалить — ни тот, ни другой («липкая» папка): программа на открытом порту не ослабит свой страж к следующему запуску и не
    допишет себе пользователей. Запуск входа (root без возможности обходить права) читает файлы как их владелец. Папка входа
    над ней — root 0700: пользователь хоста с тем же номером до сокета не доберётся."""
    os.makedirs(_panel(hd), mode=0o700, exist_ok=True)
    if os.stat(_panel(hd)).st_mode & 0o777 != 0o700:
        os.chmod(_panel(hd), 0o700)
    d = run_dir(hd)
    os.makedirs(d, mode=0o700, exist_ok=True)
    st = os.stat(d)
    if (st.st_uid, st.st_gid) != _owner():
        os.chown(d, *_owner())
    if st.st_mode & 0o7777 != RUN_MODE:
        os.chmod(d, RUN_MODE)


def dns_for(st: dict, lay: dict | None) -> list[str]:
    """Серверы DNS программы входа (С29; решение части 3б). «DNS на сервере» включён — адрес маршрутизатора в связи: там
    общая программа DNS (одна на клиентов всех протоколов), и страж входа ведёт туда любой порт 53 с адресов пользователей.
    Выключен — обычные серверы IPv4 из «Серверов DNS», как в конфигах клиентов VPN (users.client_dns): программа спрашивает
    их сама с адреса пользователя, его путём через маршрутизатор. Шифрованные (DoH, DoT) она не умеет — их и в конфигах VPN
    нет."""
    from . import users
    s = st.get("settings") if isinstance(st.get("settings"), dict) else {}
    if s.get("panel_dns") and lay and lay.get("router"):
        return [lay["router"]]
    out = []
    for d in users.client_dns(s):
        try:
            if ipaddress.ip_address(d).version == 4:
                out.append(str(ipaddress.ip_address(d)))
        except ValueError:
            continue
    return out or list(users.DEFAULT_DNS)


def program_config(hd: str, sc: awgserver.ServerConf, dns, accept: dict | None = None, own=(), public=()) -> dict:
    """Файл настроек программы (socksinput.build_config): соль прежнего файла остаётся, пока пароль тот же; public —
    публичные адреса сервера (Н19, public_addrs)."""
    try:
        with open(os.path.join(run_dir(hd), INPUT_CONF), encoding="utf-8") as f:
            old = json.load(f)
    except (OSError, ValueError):
        old = None
    us = [{"login": u["login"], "password": u["password"], "addr": u["addr"]} for u in users(sc)]
    return socksinput.build_config(us, str(sc.network.network) if sc.network else None, dns, accept, own,
                                   old=old if isinstance(old, dict) else None, public=public)


def sync_program(hd: str, cfg: dict) -> bool:
    """Файл настроек программы — каждый проход по факту: другой (или его нет, или он испорчен, или права не те) — записать
    (root, группа программы, 0640: программа работает не от root и читает его, но не меняет). → записан ли (тогда программе
    — reload)."""
    path = os.path.join(run_dir(hd), INPUT_CONF)
    try:
        with open(path, encoding="utf-8") as f:
            st = os.fstat(f.fileno())
            if json.load(f) == cfg and (st.st_uid, st.st_gid, st.st_mode & 0o777) == (*_owner(), 0o640):
                return False
    except (OSError, ValueError):
        pass
    ensure_run(hd)
    _write(path, json.dumps(cfg, ensure_ascii=False, sort_keys=True), 0o640, gid=_owner()[1])
    return True


def apply_users(hd: str, sc: awgserver.ServerConf) -> bool:
    """Пользователи файла панели — сразу программе (этап 2.4, часть 3б2; так у входа SOCKS5 выглядит «awg syncconf»
    клиентов VPN): файл настроек программы с теми же серверами DNS, «Принимать подключения» и адресами сервера, что в нём уже
    записаны (их сверяет проход — _socks_program), и с пользователями из sc; потом — reload: удалённый, выключенный, с
    новым паролем — обрыв только его. Файла программы ещё нет или он чужой версии — ничего: его напишет проход до запуска
    контейнера (ensure). Программа не ответила (перезапускается, контейнер остановлен) — не ошибка: файл уже на диске,
    при запуске она прочтёт его, а работающую проход сверит по отпечатку в stats (_sync_socks_port) и попросит перечитать.
    → записан ли файл."""
    path = os.path.join(run_dir(hd), INPUT_CONF)
    try:
        with open(path, encoding="utf-8") as f:
            old = json.load(f)
    except (OSError, ValueError):
        return False
    if not isinstance(old, dict) or old.get("version") != socksinput.VERSION:
        return False
    us = [{"login": u["login"], "password": u["password"], "addr": u["addr"]} for u in users(sc)]
    acc = old.get("accept") if isinstance(old.get("accept"), dict) else None
    cfg = socksinput.build_config(us, str(sc.network.network) if sc.network else old.get("subnet"),
                                  old.get("dns") or [], acc, old.get("own") or [], old=old, public=old.get("public") or [])
    if not sync_program(hd, cfg):
        return False
    try:
        ans = control(hd, {"op": "reload"})
    except (OSError, ValueError) as e:
        log.info("SOCKS5 input: reload: %s (the file is written; checked by the next pass)", e)
        return True
    if not (isinstance(ans, dict) and ans.get("ok")):
        log.warning("SOCKS5 input: reload refused: %s", ans)
    return True


def conf_sum(hd: str) -> str | None:
    """Отпечаток файла настроек программы на диске (как его считает программа — socksinput.load_conf): по нему проход
    сверяет, тот ли файл у программы в силе (stats → conf). Файла нет — None."""
    try:
        with open(os.path.join(run_dir(hd), INPUT_CONF), "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None


def own_addrs() -> list[str]:
    """Адреса самого сервера (С27: подключение с них — «из локальной сети»): все адреса интерфейсов хоста (панель — в его
    сети), IPv4 и IPv6."""
    try:
        p = system.run(["ip", "-j", "addr"], check=False, timeout=10)
        out = []
        for x in json.loads(p.stdout or "[]"):
            for a in x.get("addr_info") or []:
                if a.get("family") in ("inet", "inet6") and a.get("local"):
                    ip = str(ipaddress.ip_address(a["local"].split("%", 1)[0]))
                    if ip not in out:
                        out.append(ip)
        return out
    except (OSError, ValueError, TypeError, system.SysError):
        return []


_public: dict[str, tuple[list[str], float]] = {}    # имя → (адреса, когда разбирать снова)
_public_busy: set[str] = set()
_public_lock = threading.Lock()


def public_addrs(hosts, lookup=None) -> list[str]:
    """Публичные адреса сервера для программы входа (Н19, часть 5в2): клиенту из интернета, который подключился к частному
    адресу (облако с NAT 1:1 — публичного адреса на интерфейсе нет), программа называет в ответе на UDP ASSOCIATE адрес
    отсюда, а не нули. hosts — входящие адреса SOCKS5 (адрес или имя; первым — выбранный у протокола): адреса — как есть,
    оба вида (правило «готово к IPv6»: сервер без IPv4 — тоже); имя — его адреса IPv4 и IPv6, разобранные панелью в своём
    потоке (проход DNS не ждёт), не чаще раза в PUBLIC_EVERY; пока не разобрано — его адресов нет (программа называет нули,
    как до 5в2), не разобралось снова — прежние остаются. У имени — по возрастанию: порядок в ответе DNS меняется, и файл
    программы переписывался бы каждый раз (П47)."""
    now = time.monotonic()
    out: list[str] = []
    for h in hosts:
        h = str(h or "").strip().strip("[]")
        if not h:
            continue
        try:
            out.append(str(ipaddress.ip_address(h.split("%", 1)[0])))
            continue
        except ValueError:
            pass
        with _public_lock:
            addrs, until = _public.get(h, ([], 0.0))
            if until <= now and h not in _public_busy:
                _public_busy.add(h)
                threading.Thread(target=_public_lookup, args=(h, lookup or _lookup_all), daemon=True).start()
        out += addrs
    return list(dict.fromkeys(out))[:PUBLIC_MAX]


def _lookup_all(name: str) -> list[str]:
    return [a[4][0] for a in socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)]


def _public_lookup(name: str, lookup) -> None:
    try:
        got = sorted({ipaddress.ip_address(str(a).split("%", 1)[0]) for a in lookup(name)},
                     key=lambda a: (a.version, a))
    except (OSError, UnicodeError, ValueError):
        got = []
    with _public_lock:
        _public_busy.discard(name)
        old = _public.get(name, ([], 0.0))[0]
        if got:
            _public[name] = ([str(a) for a in got], time.monotonic() + PUBLIC_EVERY)
        else:
            _public[name] = (old, time.monotonic() + PUBLIC_RETRY)


def ctl_path(hd: str) -> str:
    return os.path.join(run_dir(hd), CTL)


def control(hd: str, msg: dict, fds=(), timeout: float | None = None) -> dict:
    """Сообщение программе входа по её сокету управления (путь через /proc/1/root длинный — socksinput.control умеет).
    timeout — свой срок (вид вкладки «Сервер» не ждёт дольше пары секунд), без него — socksinput.CTL_SECS."""
    if timeout is None:
        return socksinput.control(ctl_path(hd), msg, fds)
    return socksinput.control(ctl_path(hd), msg, fds, timeout=timeout)


def hand_port(hd: str, port: int, udp=(), got: dict | None = None) -> dict:
    """Открыть порт в сети хоста (TCP и UDP) и запасные порты (udp; занятые — без них) и передать программе (С25); что у неё
    уже есть (got — её stats) — не открывать, а назвать: оно остаётся, а лишнее она закроет. Свои копии сокетов панель сразу
    закрывает: порт держит программа, а её смерть его освобождает — следующий проход откроет снова. PortBusy — порт занят другой
    программой; прочий OSError — программа не ответила (порт она при этом могла и взять)."""
    got = got or {}
    keep = {"tcp": [p for p in got.get("tcp") or [] if p == port],
            "udp": [p for p in got.get("udp") or [] if p == port or p in udp]}
    socks = _listen(port, udp, {(k, p) for k, x in keep.items() for p in x})
    try:
        return control(hd, {"op": "listen", **({"keep": keep} if keep["tcp"] or keep["udp"] else {})}, [s.fileno() for s in socks])
    finally:
        for s in socks:
            s.close()


PART = 1000                       # адресов (пар) в одном сообщении «sites», «seen» и «cut» (оно — до socksinput.CTL_MAX байт)


def sites(hd: str, users: list[str]) -> list[tuple[str, str]]:
    """[(адрес пользователя SOCKS5, адрес сайта)] — открытые соединения этих пользователей (Ч6.27). Программа прежнего образа
    такого сообщения не знает — пусто."""
    out = []
    for i in range(0, len(users), PART):
        got = (control(hd, {"op": "sites", "users": users[i:i + PART]}) or {}).get("sites") or {}
        out += [(a, d) for a, x in got.items() for d in x]
    return out


def seen(hd: str, users: list[str]) -> dict[str, int]:
    """{адрес пользователя SOCKS5: сколько секунд назад был подключён (0 — сейчас)}; не входил с запуска программы — нет. Программа
    прежнего образа такого сообщения не знает — пусто."""
    out = {}
    for i in range(0, len(users), PART):
        out.update((control(hd, {"op": "seen", "users": users[i:i + PART]}, timeout=2) or {}).get("seen") or {})
    return out


def cut(hd: str, conns: list) -> int:
    """Сбросить открытые соединения: [(адрес пользователя, адрес сайта), …] → сколько сброшено."""
    return sum(int((control(hd, {"op": "cut", "conns": conns[i:i + PART]}) or {}).get("cut") or 0)
               for i in range(0, len(conns), PART))


def online(stats: dict) -> int:
    """Сколько пользователей подключено (по stats): число; программа прежнего образа ещё отвечает списком логинов (Ч3а.08)."""
    v = stats.get("online")
    return len(v) if isinstance(v, list) else int(v or 0)


def port_ok(stats: dict, port: int) -> bool:
    """Программа слушает этот порт и TCP, и UDP, и никакого другого TCP (по её stats; запасные порты UDP — отдельно)."""
    return stats.get("tcp") == [int(port)] and int(port) in (stats.get("udp") or [])


# --------------------------------------------------------------------------------- «Принимать подключения»: файрвол
# Первый слой «Принимать подключения» (С27; этап 2.4, часть 4) — на хосте, где панель открывает порт (С25: в сети хоста,
# в обоих режимах; Docker порт не публикует). Второй слой — сама программа входа (accept в её настройках): она проверяет
# настоящий адрес до логина и обрывает уже открытые соединения со снятой стороны.
# - таблица `inet awgr_sport` (правило «готово к IPv6»: inet): одна «Из локальной сети» — к порту (TCP и UDP) с остальных
#   адресов отброшено без ответа (сканер не видит, что порт есть); одна «Из интернета» — отброшено с локальных; обе — таблицы
#   нет. Локальные — те же, что у программы: socksinput.LOCAL_NETS и адреса самого сервера (fib saddr type local);
# - запасные порты UDP (Ш2.01) — под той же таблицей и с теми же правилами, но только UDP: TCP того же номера — чей угодно;
# - правила INPUT с пометкой `awgr-socks-<порт>-<all|local>` (iptables и ip6tables; раньше общих запретов ufw и любого
#   файрвола на iptables, но после запретов по адресу — _fw_spot): «Из интернета» — порт всем, одна «Из локальной сети» — только с петли и частных сетей. Своё панель узнаёт по
#   пометке: правило человека с тем же портом не тронет, а прежний порт и прежний набор убирает по факту.
FW_TABLE = "awgr_sport"
FW_TAG = "awgr-socks"


def _host_native():
    """Команды в сети и файлах хоста (nsenter в процесс 1): и в режиме контейнера (порт SOCKS5 — в сети хоста)."""
    return system.HostTarget(config.AWG_IFACE or "awg0").native


def fw_tag(port: int, accept: dict) -> str:
    """Пометка правил файрвола этого порта и набора: только буквы, цифры и дефис — iptables -S печатает её без кавычек, и
    строку правила можно отдать обратно в -D как есть."""
    return f"{FW_TAG}-{int(port)}-{'all' if accept.get('internet') else 'local'}"


def _nets(version: int, loopback: bool = True) -> list[str]:
    return [str(n) for n in socksinput.LOCAL_NETS if n.version == version and (loopback or not n.is_loopback)]


def _set(ports) -> str:
    """Порты для правила nftables: один — числом, несколько — набором."""
    ps = sorted({int(p) for p in ports})
    return str(ps[0]) if len(ps) == 1 else f"{{ {', '.join(map(str, ps))} }}"


def fw_ruleset(port: int, accept: dict, also=(), udp=()) -> str | None:
    """Таблица inet awgr_sport (одной транзакцией вместо прежней) или None — обе галочки: отбрасывать нечего. also — порты,
    которые программа ещё слушает (смена порта: прежний закрыт той же таблицей, пока программа его не отпустила — этап 2.4,
    часть 5, Н16). Наборы — `typeof`: таблица стоит на хосте, а прежний nft системы на `type` от нового падает (nftgen, host_nft). udp — запасные порты UDP, нынешние и те, что программа ещё держит (Ш2.01)."""
    if accept.get("internet") and accept.get("local"):
        return None
    ports = {int(port), *(int(p) for p in also)}
    more = {int(p) for p in udp} - ports
    tag = f'jump sport comment "{fw_tag(port, accept)}"\n'
    verdict = "accept" if not accept.get("internet") else "drop"
    tail = "\t\tdrop\n" if not accept.get("internet") else ""
    return (f"table inet {FW_TABLE}\ndelete table inet {FW_TABLE}\ntable inet {FW_TABLE} {{\n"
            f"\tset local4 {{\n\t\ttypeof ip saddr\n\t\tflags interval\n\t\telements = {{ {', '.join(_nets(4))} }}\n\t}}\n"
            f"\tset local6 {{\n\t\ttypeof ip6 saddr\n\t\tflags interval\n\t\telements = {{ {', '.join(_nets(6))} }}\n\t}}\n"
            f"\tchain input {{\n\t\ttype filter hook input priority filter - 10; policy accept;\n"
            f"\t\tmeta l4proto {{ tcp, udp }} th dport {_set(ports)} {tag}"
            + (f"\t\tudp dport {_set(more)} {tag}" if more else "") + "\t}\n"
            f"\tchain sport {{\n\t\tfib saddr type local {verdict}\n\t\tip saddr @local4 {verdict}\n"
            f"\t\tip6 saddr @local6 {verdict}\n{tail}\t}}\n}}\n")


def _spans(ports) -> list[str]:
    """Порты для --dport: подряд идущие — одним «от:до»."""
    out: list[list[int]] = []
    for p in sorted({int(p) for p in ports}):
        if out and out[-1][1] == p - 1:
            out[-1][1] = p
        else:
            out.append([p, p])
    return [str(a) if a == b else f"{a}:{b}" for a, b in out]


def fw_rules(port: int, accept: dict, udp=()) -> dict[str, list[str]]:
    """Правила INPUT порта (без «-I INPUT»): {"iptables": […], "ip6tables": […]}. «Из интернета» — порт всем (одну «Из
    интернета» дотягивает таблица: локальных она отбрасывает); одна «Из локальной сети» — петля (с неё же — адреса самого
    сервера) и частные сети. udp — запасные порты: только UDP."""
    tag = fw_tag(port, accept)
    dports = [("tcp", str(int(port))), *(("udp", x) for x in _spans([port, *udp]))]
    out = {}
    for tool, ver in (("iptables", 4), ("ip6tables", 6)):
        srcs = [""] if accept.get("internet") else ["-i lo "] + [f"-s {n} " for n in _nets(ver, loopback=False)]
        out[tool] = [f"{src}-p {proto} --dport {dport} -m comment --comment {tag} -j ACCEPT"
                     for src in srcs for proto, dport in dports]
    return out


# Правила INPUT: где они стоят (решения Ч, Ч3б.03). Порт панель открывает сама, раньше запретов «всем» (решение владельца
# 2026-12-11 (1)), но запрет человека по адресу отправителя — `ufw deny from X`, `iptables -I INPUT -s X -j DROP`, набор
# ipset, fail2ban, CrowdSec — действует и на порт прокси: наши правила стоят после него. У ufw правила человека — внутри
# ufw-before-input (ufw6-… у IPv6), общий отказ — после неё. Меняется всё одной транзакцией iptables-restore: порта без
# правила не бывает ни на миг, и правило, вставленное в этот миг кем-то ещё, не заденет.
FW_FAILED = "its INPUT rules were refused: "     # начало строки fw_sync: правило не встало (Ч3б.04)
FW_TRIES = 3                                     # столько раз ставим, если файрвол в тот же миг меняет кто-то ещё (Ш2.08)
# цели, которые пакета не решают: он идёт дальше по цепочке (Ш2.07)
FW_PASS_BY = frozenset({"", "ACCEPT", "RETURN", "LOG", "NFLOG", "ULOG", "MARK", "CONNMARK", "SET", "TCPMSS", "TRACE", "CT", "NOTRACK",
                        "AUDIT", "SECMARK", "CONNSECMARK", "DSCP", "TOS", "TTL", "HL", "ECN", "CLASSIFY", "LED", "CHECKSUM",
                        "RATEEST", "TEE", "HMARK", "IDLETIMER", "ufw-before-logging-input", "ufw6-before-logging-input"})
_FW_READ = ('for T in iptables ip6tables; do command -v "$T" >/dev/null 2>&1 || continue; echo "AWGR_FW $T"; '
            '"$T" -w 5 -S 2>&1 || echo AWGR_FW_FAIL; done; [ -s /proc/net/if_inet6 ] && echo "AWGR_FW v6"; exit 0')


def _fw_arg(r: list[str], *flags: str) -> str | None:
    """Значение ключа правила; с отрицанием («! -s …») — None: правило тогда о всех остальных."""
    for i, w in enumerate(r[:-1]):
        if w in flags and (i == 0 or r[i - 1] != "!"):
            return r[i + 1]
    return None


def _fw_key(r: list[str]) -> tuple:
    """Правило порта по смыслу: iptables -S печатает его чуть иначе, чем оно задано («-m tcp»)."""
    return tuple(_fw_arg(r, f) for f in ("-s", "-i", "-p", "--dport", "--comment", "-j"))


def _fw_other_port(r: list[str], port: int, udp=(), tcp: bool = True) -> bool:
    """Правило только о других портах или не о TCP и UDP — пакета к порту прокси (и к запасным, UDP) не касается. tcp=False — порт
    только UDP (обратные выходы, revexit): правило о TCP его не касается."""
    proto = _fw_arg(r, "-p") or ""
    if proto not in ("", "tcp", "udp") or proto == "tcp" and not tcp:
        return True
    ports = _fw_arg(r, "--dport", "--dports")
    if not ports:
        return False
    ours = (port,) if proto == "tcp" else (port, *udp)
    for x in ports.split(","):
        lo, _, hi = x.partition(":")
        if not lo.isdigit() or not (hi or lo).isdigit() or any(int(lo) <= p <= int(hi or lo) for p in ours):
            return False
    return True


def _fw_odd(r: list[str]) -> bool:
    """Правило только о пакетах, которыми обычное подключение не начинается (Ш2.07): испорченные, вторые куски (-f), TCP с
    флагами, при которых первого пакета (один SYN) оно не касается, — наборы «против сканеров» (NULL, XMAS, SYN+FIN) и «новое
    соединение не с SYN»."""
    state = _fw_arg(r, "--ctstate", "--state")
    if state and set(state.split(",")) <= {"INVALID", "UNTRACKED"}:
        return True
    if any(w in ("-f", "--fragment") and (i == 0 or r[i - 1] != "!") for i, w in enumerate(r)):
        return True
    if "--syn" in r:
        i = r.index("--syn")
        return i > 0 and r[i - 1] == "!"
    if "--tcp-flags" not in r[:-2]:
        return False
    i = r.index("--tcp-flags")
    mask, flags = (set() if x == "NONE" else {"FIN", "SYN", "RST", "PSH", "ACK", "URG"} if x == "ALL" else set(x.split(","))
                   for x in r[i + 1:i + 3])
    hit = ({"SYN"} & mask) == flags
    return hit == (i > 0 and r[i - 1] == "!")


def _fw_words(line: str) -> list[str]:
    """Правило `-A <цепочка> …` словами, без «-A <цепочка>». Разбор кавычек — только где они есть: запретов бывают тысячи."""
    if '"' in line:
        with contextlib.suppress(ValueError):
            return shlex.split(line)[2:]
    return line.split()[2:]


def _fw_means(r: list[str], port: int, chains: dict[str, list[str]], seen: tuple = (), udp=(), tcp: bool = True) -> str:
    """Что чужое правило значит для порта прокси: "ban" — отказ по адресу отправителя, "refuse" — может отказать любому, "" —
    никому или порта не касается. Своя цепочка — по её содержимому: одни запреты по адресу (CrowdSec, своя MYBANS) — тоже
    "ban", иначе панель поднимала бы своё правило над ней. Чего обычное подключение не касается (_fw_odd) и что пакета не
    решает (FW_PASS_BY), — "": иначе правило панели вставало бы над ним и над всеми запретами ниже (Ш2.07)."""
    act = _fw_arg(r, "-j", "-g") or ""
    if act in ("ufw-before-input", "ufw6-before-input") or act.startswith("f2b-"):
        return "ban"
    if act in FW_PASS_BY:
        return ""
    ipset = r[r.index("--match-set") + 2] if "--match-set" in r[:-2] and _fw_arg(r, "--match-set") else ""
    if _fw_arg(r, "-s", "--src-range", "--src-cc") or "src" in ipset.split(","):
        return "ban"
    if _fw_other_port(r, port, udp, tcp) or _fw_odd(r):
        return ""
    if act not in chains or act in seen:
        return "refuse"
    got = {_fw_means(_fw_words(x), port, chains, (*seen, act), udp, tcp) for x in chains[act]}
    return "refuse" if "refuse" in got else "ban" if "ban" in got else ""


def _fw_spot(rules: list[list[str]], port: int, chains: dict[str, list[str]], udp=(), tcp: bool = True) -> tuple[int, int]:
    """Где стоять нашим правилам среди чужих: после первых lo (все запреты по адресу отправителя) и не позже первых hi —
    дальше правило, которое может отказать любому."""
    lo = 0
    for i, r in enumerate(rules):
        what = _fw_means(r, port, chains, udp=udp, tcp=tcp)
        if what == "refuse":
            return lo, i
        if what == "ban":
            lo = i + 1
    return lo, len(rules)


def _fw_restore(have: list[str], want: list[str], port: int, udp=(), tag: str = FW_TAG, tcp: bool = True) -> str | None:
    """Вход iptables-restore -n: наши правила — нужные и на своём месте (_fw_spot); None — так и стоит. have — строки
    `iptables -S`, want — правила без «-A INPUT» (fw_rules). tag — чьи правила: порта SOCKS5 или обратных выходов (revexit) —
    друг друга они не трогают."""
    chains: dict[str, list[str]] = {}
    for x in have:
        if x.startswith(("-A ", "-N ")):
            chains.setdefault(x.split(None, 2)[1], []).extend([x] if x[1] == "A" else [])
    rows = [(x, _fw_words(x)) for x in chains.pop("INPUT", [])]
    ours = [(x, r) for x, r in rows if (_fw_arg(r, "--comment") or "").startswith(tag + "-")]
    lo, hi = _fw_spot([r for x, r in rows if (x, r) not in ours], port, chains, udp, tcp)
    before = []                         # сколько чужих правил перед каждым нашим
    n = 0
    for x, r in rows:
        if (x, r) in ours:
            before.append(n)
        else:
            n += 1
    keys = [_fw_key(r.split()) for r in want]
    if [_fw_key(r) for _, r in ours] == keys and all(lo <= b <= hi for b in before):
        return None
    return "\n".join(["*filter", *(x.replace("-A ", "-D ", 1) for x, _ in ours),
                      *(f"-I INPUT {lo + 1} {r}" for r in reversed(want)), "COMMIT"]) + "\n"


def _fw_input(native, port: int, accept: dict, udp=(), want: dict | None = None, tag: str = FW_TAG, tcp: bool = True) -> list[str]:
    """Правила INPUT порта (iptables и ip6tables) — по факту: те ли и на месте ли. → строки; отказ — FW_FAILED (порт при этом
    отдаётся: без файрвола на сервере он открыт и так). ip6tables без IPv6 в ядре правил не принимает — это не отказ.
    Записали — читаем снова (Ш2.08): между чтением и записью правила мог сменить fail2ban, ufw или человек — номер строки
    устарел, наше встало выше запрета или не встало вовсе. Не так — ещё раз, до FW_TRIES; отказ — только после них."""
    want, done, why = want or fw_rules(port, accept, udp), {}, {}
    for n in range(FW_TRIES + 1):
        out = native(["sh", "-c", _FW_READ], check=False, timeout=30).stdout or ""
        v6 = "AWGR_FW v6" in out.splitlines()
        parts = {p.split("\n", 1)[0].strip(): p.split("\n")[1:] for p in out.split("AWGR_FW ")[1:]}
        again = False
        for tool in ("iptables", "ip6tables"):
            have = parts.get(tool)
            if have is None or tool == "ip6tables" and not v6 and tool in why:
                continue                # такого файрвола на сервере нет; IPv6 нет — правил он не примет, сколько ни проси
            if "AWGR_FW_FAIL" in have:
                why[tool] = next((x for x in have if x and not x.startswith(("#", "-", "AWGR_FW"))), "?")
                continue
            text = _fw_restore(have, want[tool], port, udp, tag, tcp)
            if not text:
                why.pop(tool, None)
                continue
            if n == FW_TRIES:
                why.setdefault(tool, "the rules keep changing")
                continue
            again = True
            q = shlex.quote(text)
            p = native(["sh", "-c", f"printf %s {q} | {tool}-restore -w 5 -n 2>/dev/null || "
                                    f"printf %s {q} | {tool}-restore -n 2>&1"], check=False, timeout=30)
            if p.returncode != 0:
                why[tool] = next((x for x in (p.stdout or p.stderr or "").splitlines() if x.strip() and x[0] != "#"), "?")
            else:
                done[tool] = f"its INPUT rules ({tool}) are put after the server's own bans by address"
        if not again:
            break
    bad = [f"{tool}: {x.strip()[:200]}" for tool, x in why.items() if tool == "iptables" or v6]
    return [*done.values(), *([FW_FAILED + "; ".join(bad)] if bad else [])]


def _fw_drop_script(tag: str = FW_TAG) -> str:
    """Скрипт «убрать все правила INPUT с нашей пометкой» (любой порт: прежний мог остаться от оборванной смены)."""
    body = (f'"$T" -S INPUT 2>/dev/null | grep -- "--comment {tag}-" | sed "s/^-A /-D /" | '
            f'while read -r r; do "$T" $r >/dev/null 2>&1 && echo AWGR_FW_DEL; done')
    return "set -u\n" + "\n".join(f'T={t}\nif command -v "$T" >/dev/null 2>&1; then\n  {body}\nfi'
                                  for t in ("iptables", "ip6tables")) + "\nexit 0\n"


def _nft_host(text: str) -> None:
    system.run(["nsenter", "-t", "1", "-n", "--", "nft", "-f", "-"], input=text, timeout=15)


def fw_nft_ok(port: int, accept: dict) -> bool:
    """Таблица файрвола порта стоит такой, как нужна (по пометке её правила), а при обеих галочках её нет — по факту, у
    ядра: её стирают и сбросом всех правил (nft flush ruleset)."""
    p = system.run(["nsenter", "-t", "1", "-n", "--", "nft", "list", "chain", "inet", FW_TABLE, "input"],
                   check=False, timeout=15)
    if fw_ruleset(port, accept) is None:
        return p.returncode != 0
    return p.returncode == 0 and f'"{fw_tag(port, accept)}"' in (p.stdout or "")


def fw_sync(port: int, accept: dict, native=None, also=(), udp=(), old_udp=()) -> list[str]:
    """Файрвол порта (оба слоя на хосте) — таким, как нужно: сначала таблица (закрывающее — раньше открывающего: снятая
    «Из интернета» закрывает порт до того, как правило INPUT его откроет), потом правила INPUT. Таблица не встала —
    исключение (тот, кто зовёт, порт программе не передаёт), правило INPUT — строка FW_FAILED. also — порты, которые
    программа ещё слушает (fw_ruleset); udp — запасные порты UDP (Ш2.01), old_udp — прежние запасные, которых программа ещё не
    отпустила: их только закрывает таблица. → что сделано, строками."""
    text = fw_ruleset(port, accept, also, (*udp, *old_udp))
    _nft_host(text or f"table inet {FW_TABLE}\ndelete table inet {FW_TABLE}\n")
    done = [f"the SOCKS5 port {int(port)}: " + ("only from the local network" if not accept.get("internet") else
                                                "only from the internet" if not accept.get("local") else
                                                "from the internet and the local network")]
    return done + _fw_input(native or _host_native(), int(port), accept, tuple(udp))


def fw_drop(native=None) -> list[str]:
    """Файрвол порта прочь (выключатель, откат, удаление, переход режима): правила INPUT с нашей пометкой (любого порта) и
    таблица. Сначала правила — порт закрывается, потом таблица. Ошибка — строкой (порт без программы и так никого не
    ждёт). → что сделано, строками для установщика."""
    done = []
    try:
        out = (native or _host_native())(["sh", "-c", _fw_drop_script()], check=False, timeout=30).stdout or ""
        if "AWGR_FW_DEL" in out:
            done.append("the SOCKS5 port's INPUT rules are removed")
    except Exception as e:  # noqa: BLE001
        log.warning("SOCKS5 input: its INPUT rules: %s", e)
        done.append(f"the SOCKS5 port's INPUT rules could not be checked: {e}")
    try:
        p = system.run(["nsenter", "-t", "1", "-n", "--", "nft", "delete", "table", "inet", FW_TABLE],
                       check=False, timeout=15)
        if p.returncode == 0:
            done.append(f"the SOCKS5 port's table inet {FW_TABLE} is removed")
    except Exception as e:  # noqa: BLE001
        log.warning("SOCKS5 input: its firewall table: %s", e)
        done.append(f"the SOCKS5 port's table inet {FW_TABLE} could not be checked: {e}")
    return done


# ниже — имена интерфейсов Docker и панели: их адреса — не «адрес сервера в локальной сети»
LOCAL_SKIP = ("lo", "docker", "br-", "veth", "awg", "awl", "dm-")


def local_hosts() -> list[str]:
    """Адреса, по которым к порту подключаются свои (Р27 — оранжевая строка, Р28 — ссылки при одной «Из локальной сети»):
    127.0.0.1 (программы самого сервера) и частные IPv4 сервера в локальной сети — не интерфейсов Docker и панели."""
    out = ["127.0.0.1"]
    try:
        p = system.run(["ip", "-j", "-4", "addr"], check=False, timeout=10)
        for x in json.loads(p.stdout or "[]"):
            if str(x.get("ifname") or "").startswith(LOCAL_SKIP):
                continue
            for a in x.get("addr_info") or []:
                ip = a.get("local") if a.get("family") == "inet" else None
                if ip and ip not in out and socksinput.is_local(ip) and not ipaddress.ip_address(ip).is_loopback:
                    out.append(ip)
    except (OSError, ValueError, TypeError, AttributeError, system.SysError):
        pass
    return out


# --------------------------------------------------------------------------------- контейнер
def create_body(hd: str, image: str, lay: dict) -> dict:
    """Тело `POST /containers/create` входа SOCKS5 (С23). Образ панели: программа входа — её модуль. Портов Docker не
    публикует: порт открывает панель в сети хоста и передаёт программе (С25) — docker-proxy подменял бы адрес клиента.
    Сеть — только связь: macvlan (постоянный адрес +5, подключение — при создании) или, где ядро без macvlan, «none» и пара
    veth от панели после запуска (до неё стража нет — закрыт, а порт программе не передан). Своей дороги наружу у входа
    нет вовсе. NET_ADMIN — только для стража при запуске: программа потом работает от своего пользователя без возможностей
    ядра (socksstart). В контейнер — только подпапка run. Проверки здоровья панели нет (Н31): Docker наследует её от образа —
    вход был всегда «unhealthy», а раз в 30 с — лишний процесс и событие Docker."""
    veth = lay.get("driver") == "veth"
    labels = {"awg-router": "socks"}
    if lay.get("host"):
        labels[MODE_LABEL] = "host"         # режим хоста (часть 3в2): «кабель» к хосту, а не связь с маршрутизатором
    body = {
        "Image": image,
        "Entrypoint": ["python3", "-m", "app.socksstart"], "Cmd": [], "Healthcheck": {"Test": ["NONE"]},
        "Env": [f"AWGR_SOCKS_DIR={config.SOCKS_DIR}", f"AWGR_SOCKS_UID={config.SOCKS_UID}"],
        "Labels": labels,
        "HostConfig": {
            "RestartPolicy": {"Name": "always"}, "CapDrop": ["ALL"], "CapAdd": ["NET_ADMIN", "SETUID", "SETGID"],
            "LogConfig": {"Type": "none"}, "ReadonlyRootfs": True, "SecurityOpt": ["no-new-privileges"],
            "Binds": [f"{hd.rstrip('/')}/{RUN}:{config.SOCKS_DIR}"],
            "Sysctls": {"net.ipv4.conf.all.rp_filter": "2", "net.ipv4.conf.default.rp_filter": "2"},
            "NetworkMode": "none" if veth else config.LINK_NAME,
        },
    }
    if not veth:
        body["NetworkingConfig"] = {"EndpointsConfig": {config.LINK_NAME: {
            "IPAMConfig": {"IPv4Address": lay["socks"]}}}}
    return body


def _inspect() -> dict:
    return system.docker_get(f"/containers/{urllib.parse.quote(config.SOCKS_NAME)}/json") or {}


def _netmode(info: dict) -> str:
    return str(((info or {}).get("HostConfig") or {}).get("NetworkMode") or "")


def mode_of(info: dict) -> str:
    """Для какого режима сделан контейнер входа: "host" — с «кабелем» к хосту (часть 3в2), иначе "container" (и все,
    сделанные до этой части: метки у них нет)."""
    return "host" if (((info or {}).get("Config") or {}).get("Labels") or {}).get(MODE_LABEL) == "host" else "container"


def _fits(info: dict, lay: dict, want_image: str | None) -> str | None:
    """Почему этот контейнер не годится и его надо сделать заново (None — годится): другой образ (обновление), другой режим
    (контейнер режима хоста в режиме контейнера и наоборот: у обоих связь — «none» и пара veth от панели, но концы разные —
    кабель к хосту остался бы в нём и не дал бы положить пару к мосту маршрутизатора с тем же именем), другой вид связи
    (macvlan ↔ veth), другой адрес в связи."""
    if want_image and info.get("Image") != want_image:
        return "a new image"
    if mode_of(info) != ("host" if lay.get("host") else "container"):
        return "another mode"
    if lay.get("driver") == "veth":
        if _netmode(info) != "none":
            return "the link is a veth pair now"
    elif _netmode(info) != config.LINK_NAME or routernet.link_ip_of(info) != lay["socks"]:
        return "the link is macvlan now"
    return None


def guard_path(hd: str) -> str:
    return os.path.join(run_dir(hd), GUARD)


def write_guard(hd: str, text: str) -> None:
    ensure_run(hd)
    _write(guard_path(hd), text, 0o600)


def ensure(lay: dict, guard_text, program, after: str | None, busy=(), avoid=(), image: str | None = None,
           router_pid: int | None = None, hd: str | None = None) -> tuple[system.Target | None, str | None, list[str]]:
    """Вход SOCKS5 на месте: файл панели (нет — новый вход), файл стража (нет — guard_text(подсеть): программа без него не
    запускается), файл настроек программы (program(файл панели) → настройки; каждый проход по факту, до контейнера:
    программа без него не стартует; записан — done += "conf", работающей программе — reload у того, кто зовёт), контейнер
    (нет — create → start; стоит — start; образ или вид связи не те — сделать заново). Звать только когда маршрутизатор
    работает. Связь вида veth — пара от панели, когда контейнер уже работает. → (SocksTarget работающего входа или None,
    подсеть, что сделано)."""
    hd = hd or host_dir()
    if not hd:
        raise system.SysError(Msg("sys.socks_no_dir"))
    done = []
    sc = _conf(hd, after, busy, avoid, done)
    if sc is None:
        return None, None, done
    net = str(sc.network.network)
    ensure_run(hd)
    if not os.path.exists(guard_path(hd)):
        write_guard(hd, guard_text(net))
    if sync_program(hd, program(sc)):
        done.append("conf")
    img = image or config.SOCKS_IMAGE
    want = (system.docker_get(f"/images/{urllib.parse.quote(img)}/json") or {}).get("Id")
    info = _inspect()
    why = _fits(info, lay, want) if info else None
    if why:
        recreate()
        log.info("SOCKS5 input %s is made again: %s", config.SOCKS_NAME, why)
        done.append("recreated")
        info = {}
    q = urllib.parse.quote(config.SOCKS_NAME)
    if not info:
        if not want:
            raise system.SysError(Msg("sys.socks_no_image", image=img))
        system.docker_api("POST", f"/containers/create?name={q}", body=create_body(hd, img, lay), timeout=60)
        info = _inspect()
        done.append("made")
    st = info.get("State") or {}
    if ((info.get("HostConfig") or {}).get("RestartPolicy") or {}).get("Name") == "no":
        # был выключен (stop): включили — снова сам поднимается после перезагрузки и перезапуска Docker (С31)
        system.docker_api("POST", f"/containers/{q}/update", body={"RestartPolicy": {"Name": "always"}}, timeout=30)
        done.append("autostart")
    if not st.get("Running"):
        system.docker_api("POST", f"/containers/{q}/start", timeout=60)
        info = _inspect()
        st = info.get("State") or {}
        done.append("started")
    if not st.get("Running") or not st.get("Pid"):
        return None, net, done
    if lay.get("driver") == "veth" and router_pid:
        if routernet.ensure_veth(lay, router_pid, int(st["Pid"]), "socks"):
            done.append("linked")
    srv = system.SocksTarget(config.SOCKS_NAME, int(st["Pid"]), hd, st.get("StartedAt", ""))
    return srv, net, done


def stop() -> bool:
    """Выключатель SOCKS5 (С31): «выключен» — контейнер остановлен и без автозапуска; с программой уходят и сокеты порта
    (панель своих не держит) — порт закрыт. Сначала автозапуск «no», потом остановка: перезагрузка между ними не поднимет его.
    Нет контейнера — ничего. → изменилось ли что-то."""
    info = _inspect()
    if not info:
        return False
    q = urllib.parse.quote(config.SOCKS_NAME)
    changed = False
    if ((info.get("HostConfig") or {}).get("RestartPolicy") or {}).get("Name") != "no":
        system.docker_api("POST", f"/containers/{q}/update", body={"RestartPolicy": {"Name": "no"}}, timeout=30)
        changed = True
    if (info.get("State") or {}).get("Running"):
        system.docker_api("POST", f"/containers/{q}/stop?t=5", timeout=40)
        changed = True
    return changed


def exists() -> bool:
    """Контейнер входа есть — работающий или остановленный."""
    return bool(_inspect())


def recreate() -> None:
    """Контейнер входа прочь (следующий проход сделает его заново) — с безымянными томами (`v=1`, Н31): у входа, сделанного из
    образа с VOLUME (до этапа 2.5), при каждом пересоздании оставался пустой том."""
    system.docker_api("DELETE", f"/containers/{urllib.parse.quote(config.SOCKS_NAME)}?force=1&v=1", timeout=60)


def remove(host: bool | None = None, native=None) -> list[str]:
    """Вход SOCKS5 прочь целиком — работающий и **остановленный** (откат ниже 1.27.0, удаление, переход режима; первым — до
    маршрутизатора: прежняя версия и жизнь без панели его не знают). С контейнером уходят его сеть, программа и сокеты порта.
    Файл стража — прочь (вернётся 1.27.0 — панель напишет его заново до запуска); пользователи остаются в папке. Ошибка
    Docker — исключение: решает тот, кто зовёт. host — режим хоста (часть 3в2; None — по AWG_MODE или по кабелю, который
    сейчас есть): и всё, что вход ставил на хост (host_down: пересылка и NAT его подсети, входящие с его интерфейса) — и когда
    контейнера уже нет. Файрвол его порта (fw_drop) — в обоих режимах, после контейнера. → что сделано, строками для
    установщика."""
    if host is None:
        host = config.AWG_MODE == "host" or os.path.isdir(f"/sys/class/net/{config.SOCKS_IFACE}")
    info = _inspect()
    d = None
    for m in (info or {}).get("Mounts") or []:
        if m.get("Destination") == config.SOCKS_DIR and m.get("Type") == "bind" and m.get("Source"):
            d = os.path.dirname(m["Source"].rstrip("/"))
    # режим хоста: сначала кабель и пересылка (контейнер, которого Docker не убрал, тогда не ведёт никуда), потом контейнер
    done = host_down(native, d) if host else []
    if info:
        recreate()
        done.append(f"the SOCKS5 input {config.SOCKS_NAME} is removed" + system.keys_stay(d, "its users"))
        if d:
            try:
                os.unlink(guard_path(d))
            except FileNotFoundError:
                pass
            except OSError as e:
                log.warning("SOCKS5 input: %s: %s", GUARD, e)
    # файрвол его порта (этап 2.4, часть 4) — после контейнера: порт закрылся с программой, а таблица «только локальная сеть»
    # держала его закрытым снаружи до этого мига; прежняя версия о правилах с пометкой awgr-socks не знает
    done += fw_drop(native)
    return done


def backup_files(hd: str) -> dict | None:
    """Вход SOCKS5 для резервной копии (С32; этап 2.4, часть 4в): файл панели (подсеть, порт, пользователи с логинами и
    паролями — их показывает панель, а прежний выпуск раздел server_socks не читает) и имена — с диска хоста при любом
    состоянии контейнера (у выключенного и остановленного тоже). Файла нет (вход ещё не включали) — None."""
    files = {}
    for n in (CONF_NAME, TABLE_NAME):
        try:
            with open(_panel(hd, n), encoding="utf-8") as f:
                files[n] = f.read()
        except OSError:
            continue
    return {"conf": CONF_NAME, "files": files} if CONF_NAME in files else None


def put_files(hd: str, conf: str, table: str | None, new_subnet: bool) -> None:
    """Файлы входа из резервной копии (проверены — api/backup.clean_socks_files) — в его папку: файл панели (0600) и имена
    (0644). Другая подсеть — файл стража прежней прочь (как set_server): вход делается заново, и до запуска проход пишет
    стража новой. Файл настроек программы проход сверяет по факту (_socks_program) — его здесь не трогать."""
    os.makedirs(_panel(hd), mode=0o700, exist_ok=True)
    w = system.SocksFiles(hd)               # оба файла или ни одного (Ч3б.02, Ч6.18)
    w.write_files([(w.conf_path, conf, 0o600), *([(w.clients_table_path, table, 0o644)] if table is not None else [])])
    if new_subnet:
        try:
            os.unlink(guard_path(hd))
        except FileNotFoundError:
            pass


def files(hd: str | None = None) -> system.Target | None:
    """Файлы входа в его папке (system.SocksFiles): откуда движок берёт его пользователей при любом состоянии контейнера (как
    WgFiles, Ц1-02). Папка не известна — None."""
    hd = hd or host_dir()
    return system.SocksFiles(hd) if hd else None



# --------------------------------------------------------------------------------- режим хоста (этап 2.4, часть 3в2)
# Хост и есть маршрутизатор (как у сервера WireGuard на хосте): вход — тот же контейнер, только без сети Docker вовсе, а
# связь с хостом — «кабель», пара veth от панели. Конец на хосте — config.SOCKS_IFACE (awgs0): для правил панели это ещё
# один интерфейс клиентов (system.client_ifaces), и пользователи прокси приходят с него со своими адресами, как клиенты VPN
# со своего интерфейса. Конец во входе — routernet.VETH_NAME с адресом входа: по нему socksstart находит связь, страж ведёт
# пользователей только в кабель к адресу хоста (тот же routernet.socks_guard_ruleset, что в режиме контейнера). Подсеть
# пользователей во входе — маршрут local (как в режиме контейнера); на хосте — маршрут через адрес входа в кабеле.
def cable_layout(subnet: str) -> dict:
    """Адреса кабеля по его подсети /28 (те же кандидаты, что у связи маршрутизатора — routernet.LINK_CANDIDATES: связи в
    режиме хоста нет; routernet.layout): хост — "router" (+2; он же "ready" — следующий шаг стража, и адрес DNS на сервере и
    посредника правил по доменам для пользователей прокси), вход — "socks" (+5). driver "veth" — у контейнера нет сети
    Docker (create_body: «none»); host — метка режима у контейнера (_fits)."""
    lay = routernet.layout(subnet)
    return {**lay, "ready": lay["router"], "driver": "veth", "host": True}


def _addrs_of(out: str, dev: str) -> list[tuple[str, int]]:
    """Адреса IPv4 интерфейса dev по выводу `ip -j -4 addr`: [(адрес, длина префикса)]."""
    try:
        return [(a["local"], int(a.get("prefixlen", 32))) for x in json.loads(out or "[]") if x.get("ifname") == dev
                for a in x.get("addr_info") or [] if a.get("family") == "inet" and a.get("local")]
    except (ValueError, TypeError, AttributeError):
        return []


def cable_now() -> str | None:
    """Подсеть кабеля, который сейчас лежит: адрес хоста на SOCKS_IFACE — адрес "router" одной из подсетей-кандидатов. Нет
    интерфейса или адрес чужой — None. Панель — в сети хоста (network_mode: host)."""
    p = system.run(["ip", "-j", "-4", "addr", "show", "dev", config.SOCKS_IFACE], check=False, timeout=10)
    have = _addrs_of(p.stdout, config.SOCKS_IFACE)
    for c in routernet.LINK_CANDIDATES:
        lay = routernet.layout(c)
        if (lay["router"], lay["prefix"]) in have:
            return lay["subnet"]
    return None


def pick_cable(busy) -> dict:
    """Кабель этого прохода: тот, что лежит (cable_now) и ни с чем не пересекается, — он же: адрес DNS и следующий шаг стража
    не прыгают с прохода на проход; иначе — первая свободная подсеть-кандидат (routernet.pick_subnet). Сеть самого кабеля
    (она видна среди сетей интерфейсов хоста) занятой не считается. busy — что занято (подсети клиентов, сети Docker и хоста,
    адреса выходов и сервера)."""
    cur = cable_now()
    nets = []
    for b in busy or ():
        try:
            n = ipaddress.ip_network(str(b), strict=False)
        except ValueError:
            continue
        if str(n) != cur:
            nets.append(n)
    if cur and not any(n.version == 4 and n.overlaps(ipaddress.ip_network(cur)) for n in nets):
        return cable_layout(cur)
    return cable_layout(routernet.pick_subnet([str(n) for n in nets]))


def cable_up(lay: dict, pid: int) -> bool:
    """Кабель на месте (по факту, каждый проход): на хосте SOCKS_IFACE с адресом хоста, во входе VETH_NAME с адресом входа.
    Вход перезапустился — его конец ушёл вместе с его сетью, а с ним и конец на хосте (пара veth): кабеля нет."""
    p = system.run(["ip", "-j", "-4", "addr", "show", "dev", config.SOCKS_IFACE], check=False, timeout=10)
    if (lay["router"], lay["prefix"]) not in _addrs_of(p.stdout, config.SOCKS_IFACE):
        return False
    q = system.run([*routernet._in(pid), "ip", "-j", "-4", "addr"], check=False, timeout=10)
    return routernet.iface_of(q.stdout, lay["socks"]) == routernet.VETH_NAME


def drop_cable(pid: int | None = None) -> None:
    """Кабель прочь: конец на хосте (уносит и второй) и недоделанные концы оборванной укладки — на хосте и во входе."""
    system.run(["ip", "link", "del", config.SOCKS_IFACE], check=False, timeout=10)
    routernet._drop([], routernet._TMP_RE)
    if pid:
        routernet._drop(routernet._in(pid), f"{routernet.VETH_NAME}|{routernet._TMP_RE}")


def ensure_cable(lay: dict, pid: int, subnet: str) -> bool:
    """Кабель входа к хосту и маршрут к подсети пользователей через адрес входа в нём. Всё на месте — ничего; нет — заново
    (прежние и недоделанные концы — прочь; оборвалась укладка — тоже прочь, ошибка — тому, кто зовёт). Звать только после
    правил панели с SOCKS_IFACE (Engine._socks_host_up): пакет пользователя с кабеля — уже «от клиента».
    → положен ли заново (тогда страж — заново: связь новая)."""
    made = False
    if not cable_up(lay, pid):
        drop_cable(pid)
        a, b = f"awlr{pid % 100000}", f"awli{pid % 100000}"
        ins = routernet._in(pid)
        system.run(["ip", "link", "add", a, "type", "veth", "peer", "name", b], timeout=10)
        try:
            system.run(["ip", "link", "set", b, "netns", str(pid)], timeout=10)
            system.run([*ins, "ip", "link", "set", b, "name", routernet.VETH_NAME], timeout=10)
            system.run([*ins, "ip", "addr", "add", f"{lay['socks']}/{lay['prefix']}", "dev", routernet.VETH_NAME],
                       timeout=10)
            system.run([*ins, "ip", "link", "set", routernet.VETH_NAME, "up"], timeout=10)
            system.run(["ip", "link", "set", a, "name", config.SOCKS_IFACE], timeout=10)
            system.run(["ip", "addr", "add", f"{lay['router']}/{lay['prefix']}", "dev", config.SOCKS_IFACE], timeout=10)
            system.run(["ip", "link", "set", config.SOCKS_IFACE, "up"], timeout=10)
        except Exception:
            drop_cable(pid)
            raise
        made = True
        log.info("SOCKS5 input: its cable to the host — %s (%s) ↔ %s (%s)", config.SOCKS_IFACE, lay["router"],
                 routernet.VETH_NAME, lay["socks"])
    p = system.run(["ip", "-j", "-4", "route", "show", subnet], check=False, timeout=10)
    try:
        rows = json.loads(p.stdout or "[]")
    except ValueError:
        rows = []
    if not any(r.get("dst") == subnet and r.get("gateway") == lay["socks"] and r.get("dev") == config.SOCKS_IFACE
               for r in rows if isinstance(r, dict)):
        system.run(["ip", "route", "replace", subnet, "via", lay["socks"], "dev", config.SOCKS_IFACE], timeout=10)
    return made


def hook_rules(subnet: str) -> list[tuple[str, str]]:
    """Пересылка и NAT подсети пользователей на хосте — те же правила iptables, что PostUp серверов на хосте
    (awgserver.nat_hooks, с интерфейсом кабеля): Docker ставит пересылке DROP, а «Напрямую» в режиме хоста — MASQUERADE
    системы. → [(добавить, проверить)], как awgserver.hook_rules."""
    up, _ = awgserver.nat_hooks(subnet)
    sc = awgserver.ServerConf()
    sc.set("PostUp", up)
    return awgserver.hook_rules(sc, config.SOCKS_IFACE)


def hooks_on(native, subnet: str) -> int:
    """Правила hook_rules на хосте — по факту: чего нет, то поставить (проверка `-C`, как Engine._host_nat_back). → сколько
    поставлено."""
    script = "set -o pipefail\n" + "\n".join(
        f"if ! {{ {chk} ; }} >/dev/null 2>&1; then {{ {add} ; }} >/dev/null 2>&1 && echo AWGR_BACK; fi"
        for add, chk in hook_rules(subnet))
    return (native(["bash", "-c", script], check=False, timeout=30).stdout or "").count("AWGR_BACK")


def host_down(native=None, hd: str | None = None) -> list[str]:
    """Режим хоста: всё, что вход ставил на хост, — прочь (выключатель, пересечение подсетей, откат, удаление, переход в
    режим контейнера): кабель (конец на хосте — второй уходит с ним, маршрут к подсети пользователей — тоже), пересылка и NAT
    его подсети (hook_rules; подсеть — из файла панели: пользователи и подсеть остаются в папке), входящие к DNS на сервере
    и посреднику с его интерфейса (Engine._input_rule). Сначала они, потом контейнер: остановка, которой Docker отказал, не
    оставляет пользователям дороги. → что сделано, строками для установщика."""
    if native is None:
        native = system.HostTarget(config.AWG_IFACE or "awg0").native
    try:
        hd = hd or host_dir()
        sc = read_conf(hd) if hd else None
    except Exception:  # noqa: BLE001 — подсеть не прочиталась: пересылку с интерфейса убрать всё равно (она без подсети)
        sc = None
    net = str(sc.network.network) if sc is not None and sc.network else None
    rules = [chk for _, chk in hook_rules(net or "192.0.2.0/24") if net or " FORWARD " in chk]
    dev = config.SOCKS_IFACE
    rules += [f"iptables -C INPUT -i {dev} -p {p} --dport {int(port)} -j ACCEPT"
              for p, port in (("udp", 53), ("tcp", 53), ("tcp", config.SNI_PROXY_PORT))]
    script = (f"ip link del {dev} >/dev/null 2>&1 && echo AWGR_CABLE\n"
              "command -v iptables >/dev/null 2>&1 || exit 0\n" + "\n".join(
                  f"while {{ {chk} ; }} >/dev/null 2>&1; do {{ {chk.replace(' -C ', ' -D ', 1)} ; }} >/dev/null 2>&1 "
                  "|| break; echo AWGR_HOOK; done" for chk in rules))
    try:
        out = native(["sh", "-c", script], check=False, timeout=30).stdout or ""
    except Exception as e:  # noqa: BLE001 — сказать; правила без кабеля никого не пропускают
        log.warning("SOCKS5 input: its forwarding on the host: %s", e)
        return [f"the SOCKS5 input's forwarding and NAT on the host could not be checked: {e}"]
    done = []
    if "AWGR_CABLE" in out:
        done.append(f"the SOCKS5 input's cable to the host ({dev}) is removed")
    if "AWGR_HOOK" in out:
        done.append(f"the SOCKS5 input's forwarding and NAT on the host ({dev}) are removed")
    return done
