"""Вход SOCKS5 — сторона панели (1.27.0, этап 2.4, часть 3б; устройство С23–С33 — журнал заметок владельца 2026-12-10).

Свой контейнер `config.SOCKS_NAME` (awg-router-socks) из образа панели: в нём запуск (app/socksstart.py — страж раньше
программы) и программа входа (app/socksinput.py). Его создаёт и ведёт панель, как вход WireGuard (wginput.py), — только когда
маршрутизатор работает; установщик о нём не знает (С23).

Папка на хосте — `<установка>/awg-server/socks` (0700, root), рядом с папками серверов AmneziaWG и WireGuard:
- socks.conf (0600) — файл панели тем же видом, что конфиг сервера WireGuard: [Interface] — подсеть (Address; первый адрес —
  «сервера», его не получает никто, как у серверов VPN) и порт (ListenPort — TCP и UDP); [Peer] — пользователь: PublicKey —
  его номер в панели (как ключ клиента VPN: по нему личные правила, выход, сроки и лимиты), AllowedIPs — его адрес в подсети,
  Login и Password — открыто (их показывают клиенту, этап 3.2; файл читает только root); выключенный — тем же видом, что
  клиент VPN (awgserver.DISABLED_MARK). Так список, имена, выключение, сроки, лимиты и копии работают с ним тем же кодом;
- clientsTable (0644) — имена, как у серверов VPN;
- run/ (0700, пользователь программы config.SOCKS_UID) — единственное, что видит контейнер (config.SOCKS_DIR): input.json —
  файл настроек программы (соль и хеш пароля, а не пароль; 0600), ctl.sock — сокет управления, socks.log — её журнал,
  guard.nft — файл стража (его пишет панель до контейнера; нет — программа не запускается, socksstart).

Порт открывает панель в сети хоста (socksinput.listen_sockets: TCP и UDP, IPv4 и IPv6 на одном номере) и передаёт программе
по сокету управления **только после стража** (С25, Engine._sync_socks_port): вход видит настоящий адрес каждого клиента, а
пока стража нет, порт не слушает никто. Себе панель сокетов не оставляет: программа перезапустилась — следующий проход видит
по stats, что порта у неё нет, и открывает его снова."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import random
import secrets
import string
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
    исключения (system.AWG_AVOID, AWG_RESERVED). Не 1080 и не другой «известный» порт прокси — его сканеры пробуют первым."""
    from . import wginput
    used = (wginput.udp_ports_in_use() | tcp_ports_in_use()) if used is None else used
    bad = set(system.AWG_AVOID) | set(system.AWG_RESERVED) | set(used) | {int(p) for p in avoid if p} | {1080}
    free = [p for p in range(1000, 10000) if p not in bad]
    if not free:
        raise system.SysError(Msg("sys.socks_no_port"))
    return random.choice(free)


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
    finally:
        if fd != -1:
            os.close(fd)
    os.replace(tmp, path)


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


def add_user(sc: awgserver.ServerConf, login: str | None = None, password: str | None = None) -> tuple[str, str, str]:
    """Новый пользователь в файл панели (в памяти; записывает тот, кто зовёт): первый свободный адрес подсети, логин и пароль
    (свои — этап 2.4, часть 4, С28, с одной проверкой в app/checks.py). → (номер, логин, пароль)."""
    logins = {v for p in sc.peers for k, v in p.extra if k.lower() == "login"}
    login = login or gen_login(logins)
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


def program_config(hd: str, sc: awgserver.ServerConf, dns, accept: dict | None = None, own=()) -> dict:
    """Файл настроек программы (socksinput.build_config): соль прежнего файла остаётся, пока пароль тот же."""
    try:
        with open(os.path.join(run_dir(hd), INPUT_CONF), encoding="utf-8") as f:
            old = json.load(f)
    except (OSError, ValueError):
        old = None
    us = [{"login": u["login"], "password": u["password"], "addr": u["addr"]} for u in users(sc)]
    return socksinput.build_config(us, str(sc.network.network) if sc.network else None, dns, accept, own,
                                   old=old if isinstance(old, dict) else None)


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
                                  old.get("dns") or [], acc, old.get("own") or [], old=old)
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


def ctl_path(hd: str) -> str:
    return os.path.join(run_dir(hd), CTL)


def control(hd: str, msg: dict, fds=()) -> dict:
    """Сообщение программе входа по её сокету управления (путь через /proc/1/root длинный — socksinput.control умеет)."""
    return socksinput.control(ctl_path(hd), msg, fds)


def hand_port(hd: str, port: int) -> dict:
    """Открыть порт в сети хоста (TCP и UDP) и передать программе (С25). Свои копии сокетов панель сразу закрывает: порт
    держит программа, а её смерть его освобождает — следующий проход откроет снова. OSError — порт занят или программа не
    ответила."""
    socks = socksinput.listen_sockets(int(port))
    try:
        return control(hd, {"op": "listen"}, [s.fileno() for s in socks])
    finally:
        for s in socks:
            s.close()


def port_ok(stats: dict, port: int) -> bool:
    """Программа слушает ровно этот порт и TCP, и UDP (по её stats)."""
    return stats.get("tcp") == [int(port)] and stats.get("udp") == [int(port)]


# --------------------------------------------------------------------------------- контейнер
def create_body(hd: str, image: str, lay: dict) -> dict:
    """Тело `POST /containers/create` входа SOCKS5 (С23). Образ панели: программа входа — её модуль. Портов Docker не
    публикует: порт открывает панель в сети хоста и передаёт программе (С25) — docker-proxy подменял бы адрес клиента.
    Сеть — только связь: macvlan (постоянный адрес +5, подключение — при создании) или, где ядро без macvlan, «none» и пара
    veth от панели после запуска (до неё стража нет — закрыт, а порт программе не передан). Своей дороги наружу у входа
    нет вовсе. NET_ADMIN — только для стража при запуске: программа потом работает от своего пользователя без возможностей
    ядра (socksstart). В контейнер — только подпапка run."""
    veth = lay.get("driver") == "veth"
    body = {
        "Image": image,
        "Entrypoint": ["python3", "-m", "app.socksstart"], "Cmd": [],
        "Env": [f"AWGR_SOCKS_DIR={config.SOCKS_DIR}", f"AWGR_SOCKS_UID={config.SOCKS_UID}"],
        "Labels": {"awg-router": "socks"},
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


def _fits(info: dict, lay: dict, want_image: str | None) -> str | None:
    """Почему этот контейнер не годится и его надо сделать заново (None — годится): другой образ (обновление), другой вид
    связи (macvlan ↔ veth), другой адрес в связи."""
    if want_image and info.get("Image") != want_image:
        return "a new image"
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


def recreate() -> None:
    system.docker_api("DELETE", f"/containers/{urllib.parse.quote(config.SOCKS_NAME)}?force=1", timeout=60)


def remove() -> list[str]:
    """Вход SOCKS5 прочь целиком — работающий и **остановленный** (откат ниже 1.27.0, удаление, переход режима; первым — до
    маршрутизатора: прежняя версия и жизнь без панели его не знают). С контейнером уходят его сеть, программа и сокеты порта.
    Файл стража — прочь (вернётся 1.27.0 — панель напишет его заново до запуска); пользователи остаются в папке. Ошибка
    Docker — исключение: решает тот, кто зовёт. → что сделано, строками для установщика."""
    info = _inspect()
    if not info:
        return []
    recreate()
    d = None
    for m in info.get("Mounts") or []:
        if m.get("Destination") == config.SOCKS_DIR and m.get("Type") == "bind" and m.get("Source"):
            d = os.path.dirname(m["Source"].rstrip("/"))
    done = [f"the SOCKS5 input {config.SOCKS_NAME} is removed" + (f" (its users stay in {d})" if d else "")]
    if d:
        try:
            os.unlink(guard_path(d))
        except FileNotFoundError:
            pass
        except OSError as e:
            log.warning("SOCKS5 input: %s: %s", GUARD, e)
    return done


def files(hd: str | None = None) -> system.Target | None:
    """Файлы входа в его папке (system.SocksFiles): откуда движок берёт его пользователей при любом состоянии контейнера (как
    WgFiles, Ц1-02). Папка не известна — None."""
    hd = hd or host_dir()
    return system.SocksFiles(hd) if hd else None

