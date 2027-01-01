"""Вход обычного WireGuard (1.27.0, этап 2.2; решения С4, С5, С8, С9, С21 — журнал заметок 2026-12-04).

Второй сервер рядом с AmneziaWG — свой контейнер `config.WG_NAME` (awg-router-wg) из того же образа, что маршрутизатор и
свой контейнер AmneziaWG (один образ на всё — образ панели, этап 2.5): его создаёт и ведёт сама панель (С21). Установщик его
не делает, но знает о нём на всех путях ухода: откат, удаление, смена режима (`has_1270`, `router_down`, `wg_host_down`). Он —
вход, как контейнер AmneziaWG: сервер, его порт и страж; всё, что решает, куда идёт трафик, — в маршрутизаторе.

Порядок создания — тот же, что у своего входа AmneziaWG в установщике (подводный камень 29): конфиг и **файл стража** —
до контейнера (start.sh ставит стража раньше сервера; без файла вход WireGuard закрыт — «прежнего пути» со своим NAT у него
нет), create → подключение к связи с постоянным адресом (+4) → start, ничего долгого между create и start. Контейнер не
запускается, пока маршрутизатор не работает: панель зовёт это из прохода после router_target.

Папка сервера — на диске хоста рядом с папкой своего контейнера AmneziaWG (`<установка>/awg-server/wg`): ключ, порт,
подсеть, клиенты переживают пересоздание контейнера (новый образ при обновлении, смена порта). Подсеть — первая свободная
/24 после подсети AmneziaWG (С8): протокол клиента в маршрутизаторе — по подсети, пересечься они не могут. Порт — случайный
свободный 1000–9999, как у AmneziaWG (С9).

Режим хоста (часть 3): тот же сервер из той же папки — служба systemd `awg-router-wg` (unit_text), рядом со службой
AmneziaWG на хосте; «маршрутизатор» — сам хост, правила панели смотрят оба интерфейса клиентов (system.client_ifaces).
Порядок тот же: правила панели с awgw0 — раньше сервера (служба без них не запускается: ExecStartPre), пересылка и NAT —
PostUp, как у AmneziaWG на хосте (Docker ставит пересылке DROP). Переход в режим хоста оставляет тот же сервер — ключ, порт,
подсеть, клиенты: их конфиги работают дальше."""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import random
import re
import shutil
import subprocess
import urllib.parse

from . import awgserver, config, routernet, system
from .i18n import Msg

log = logging.getLogger("awgr.wginput")

CONF = f"{config.WG_DIR}/{config.WG_IFACE}.conf"
TABLE = f"{config.WG_DIR}/clientsTable"
MTU = 1420                        # Р5: MTU клиентов WireGuard (настройка на «Сервере» — этап 2.3)
KEEPALIVE = "25"
# подсети клиентов — только из частных сетей: адрес клиента не должен совпасть с сайтом в интернете
PRIVATE = (ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"),
           ipaddress.ip_network("192.168.0.0/16"))


def host_dir(ask: bool = True) -> str | None:
    """Папка сервера WireGuard на хосте: рядом с папкой своего контейнера AmneziaWG. Нет папки установки (панель не
    знает, где она) — None: вход не создаётся. ask=False — только если уже известна: Docker, который молчит, держал бы ответ до 10 с."""
    if config.WG_HOST_DIR:
        return config.WG_HOST_DIR.rstrip("/")
    from . import selfupdate
    if not ask and not selfupdate._dir:
        return None
    try:
        return os.path.join(selfupdate.host_dir(), "awg-server", "wg")
    except Exception as e:  # noqa: BLE001
        log.warning("WireGuard input: the install folder is not known: %s", e)
        return None


def _panel(hd: str, *parts: str) -> str:
    """Путь на хосте → путь, как его видит панель (pid: host — корень хоста в /proc/1/root)."""
    return os.path.join(config.HOST_ROOT + hd, *parts)


def conf_text(hd: str | None = None) -> str | None:
    hd = hd or host_dir()
    if not hd:
        return None
    try:
        return system.read_text(_panel(hd, f"{config.WG_IFACE}.conf"))
    except OSError:
        return None


def read_conf(hd: str | None = None) -> awgserver.ServerConf | None:
    """Конфиг сервера WireGuard с диска хоста: нет файла или в нём нет подсети — None."""
    text = conf_text(hd)
    sc = awgserver.parse(text) if text is not None else None
    return sc if sc is not None and sc.network else None


def subnet(hd: str | None = None) -> str | None:
    sc = read_conf(hd)
    return str(sc.network.network) if sc else None


def target_subnet(t) -> str | None:
    """Подсеть WireGuard, с которой сверяется подсеть AmneziaWG (смена на «Сервере», восстановление копии): из прохода
    (t.wg_net) или — у выключенного — из его конфига на диске: включат, и подсети пересеклись бы. Демо и цели без
    маршрутизатора — None."""
    return getattr(t, "wg_net", None) or (subnet() if getattr(t, "kind", None) in ("router", "host") else None)


# --------------------------------------------------------------------------------- подсеть (С8)
def _nets(items) -> list:
    out = []
    for b in items or ():
        try:
            out.append(ipaddress.ip_network(str(b).strip(), strict=False))
        except ValueError:
            continue
    return [n for n in out if n.version == 4]


def clash(a, b) -> bool:
    """Одна проверка на обе подсети (С8): пересекаются ли подсети клиентов двух протоколов — ответы не тому серверу и
    протокол клиента по адресу иначе перестали бы быть однозначными (у всех клиентов AmneziaWG не стало бы интернета). Её
    зовут каждый проход для записанных подсетей (Engine._wg_clash: пересеклись — сервер WireGuard остановлен), смена
    подсети AmneziaWG на «Сервере» и восстановление копии (проверка Ц, Ц1-01). Выбор подсети нового сервера WireGuard
    (pick_subnet) обходит подсеть AmneziaWG сам, а без неё сервер не создаётся (_conf)."""
    na, nb = _nets([a]), _nets([b])
    return bool(na and nb and na[0].overlaps(nb[0]))


def pick_subnet(awg_net: str | None, busy=()) -> str:
    """Первая свободная /24 после подсети AmneziaWG (10.8.1.0/24 → 10.8.2.0/24, дальше 10.8.3.0/24 …), мимо занятых:
    подсеть AmneziaWG, связь, сети Docker и интерфейсов хоста, адреса выходов и сервера. Только частные сети."""
    taken = _nets([awg_net, *busy])
    base = _nets([awg_net])
    start = int(base[0].broadcast_address) + 1 if base else int(ipaddress.IPv4Address("10.8.1.0"))
    start -= start % 256
    for a in _candidates(start):
        cand = ipaddress.ip_network(f"{ipaddress.IPv4Address(a)}/24")
        if not any(cand.overlaps(n) for n in taken):
            return str(cand)
    raise system.SysError(Msg("sys.wg_no_subnet"))


def _candidates(start: int):
    """Начала /24 по порядку: от start до конца его частной сети, потом её начало, потом другие частные сети."""
    first = next((b for b in PRIVATE if start <= int(b.broadcast_address) and start >= int(b.network_address)), None)
    for b in ([first] if first else []) + [b for b in PRIVATE if b is not first]:
        lo, hi = int(b.network_address), int(b.broadcast_address)
        if b is first:
            yield from range(start, hi + 1, 256)
            yield from range(lo, start, 256)
        else:
            yield from range(lo, hi + 1, 256)


def host_addrs() -> list[tuple[str, ipaddress.IPv4Interface]]:
    """Адреса IPv4 на интерфейсах хоста (панель — в сети хоста): [(интерфейс, адрес с длиной сети)]."""
    try:
        p = system.run(["ip", "-j", "-4", "addr"], check=False, timeout=10)
        out = []
        for x in json.loads(p.stdout or "[]"):
            for a in x.get("addr_info") or []:
                if a.get("family") == "inet" and a.get("local"):
                    out.append((str(x.get("ifname") or ""), ipaddress.IPv4Interface(f'{a["local"]}/{a.get("prefixlen", 32)}')))
        return out
    except (OSError, ValueError, TypeError, subprocess.SubprocessError, system.SysError):
        return []


def host_nets() -> list[str]:
    """Сети на интерфейсах хоста."""
    return [str(i.network) for _, i in host_addrs()]


# интерфейсы самой панели на хосте: серверы, кабель входа SOCKS5, выходы (у выхода часто адрес из той же подсети 10.8.1.x, что и у
# клиентов этого сервера, — они друг другу не мешают, так было всегда)
_OWN_IF = re.compile(rf"awg0|{config.WG_IFACE}|{config.SOCKS_IFACE}|{routernet.VETH_NAME}|{config.IFACE_PREFIX}[0-9]+")


def own_net_clash(net: str, skip=()) -> str | None:
    """Новая подсеть клиентов — на сети самого сервера (Ч2а6.05): сервер «работал», а у клиентов не было интернета, и с первым
    клиентом подсеть уже не сменить. Занято: сети Docker (адрес в них получает любой контейнер, а клиентам они закрыты) и **адрес
    самого сервера** — не вся сеть вокруг него: у части хостеров сервер стоит в 10.0.0.0/8, и подсеть 10.8.1.0/24 внутри неё
    работает (её дорога точнее). Интерфейсы панели не в счёт (_OWN_IF, skip — интерфейс сервера с другим именем). Docker или ядро
    не ответили — не мешать. → сеть, с которой пересеклось, или None."""
    n = _nets([net])
    if not n:
        return None
    try:
        for d in _nets(system.docker_nets()[0]):
            if n[0].overlaps(d):
                return str(d)
    except Exception as e:  # noqa: BLE001
        log.warning("Docker networks for the subnet check: %s", e)
    for name, i in host_addrs():
        if i.ip in n[0] and name not in skip and not _OWN_IF.fullmatch(name):
            return str(i.network)
    return None


# --------------------------------------------------------------------------------- порт (С9)
def udp_ports_in_use(paths=("/proc/net/udp", "/proc/net/udp6")) -> set[int]:
    """Порты UDP, занятые программами хоста (панель — в его сети), и опубликованные Docker."""
    out = set()
    for p in paths:
        try:
            with open(p) as f:
                next(f, None)
                for line in f:
                    parts = line.split()
                    if len(parts) > 1 and ":" in parts[1]:
                        out.add(int(parts[1].rsplit(":", 1)[1], 16))
        except (OSError, ValueError):
            continue
    try:
        for c in system.docker_get("/containers/json?all=1") or []:
            for pt in c.get("Ports") or []:
                if pt.get("Type") == "udp" and pt.get("PublicPort"):
                    out.add(int(pt["PublicPort"]))
    except (system.SysError, OSError, ValueError, TypeError):
        pass
    return out


def udp_taken_at(port: int, at: str | None, skip=(), paths=("/proc/net/udp", "/proc/net/udp6")) -> bool:
    """Держит ли порт UDP программа хоста или контейнер Docker на этом адресе: на нём самом или на всех сразу (0.0.0.0, [::]). На другом
    адресе и на 127.0.0.0/8 — не помеха. at None — на любом адресе сервера, кроме skip (адреса сервера в VPN). Сокет с собеседником — чей-то
    исходящий запрос, а не служба."""
    def hit(ip) -> bool:
        ip = getattr(ip, "ipv4_mapped", None) or ip
        return ip.is_unspecified or not ip.is_loopback and (str(ip) == at if at else ip.version == 4 and str(ip) not in skip)
    for p in paths:
        try:
            with open(p) as f:
                next(f, None)
                for line in f:
                    x = line.split()
                    if len(x) < 3 or int(x[1].rsplit(":", 1)[1], 16) != port or int(x[2].rsplit(":", 1)[1], 16):
                        continue
                    raw = bytes.fromhex(x[1].rsplit(":", 1)[0])         # слова по 4 байта, порядок байт машины
                    if hit(ipaddress.ip_address(b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4)))):
                        return True
        except (OSError, ValueError, IndexError):
            continue
    try:
        for c in system.docker_get("/containers/json") or []:
            for pt in c.get("Ports") or []:
                if pt.get("Type") == "udp" and pt.get("PublicPort") == port and hit(ipaddress.ip_address(pt.get("IP") or "0.0.0.0")):
                    return True
    except (system.SysError, OSError, ValueError, TypeError, AttributeError):
        pass
    return False


# Порты обратных выходов (этап 3.1, часть 6а; revexit): их сокет слушает на хосте. Порт сервера протокола не может быть таким портом —
# одна проверка на все протоколы и пути, и выбор свободного порта их обходит. Держит движок (каждым проходом и сразу после
# сохранения выхода, Engine.exit_ports_known)
EXIT_PORTS: frozenset[int] = frozenset()
# Свои порты дополнительных входящих адресов (этап 4; app/inaddr.py): {порт: чьи протоколы}. Панель ведёт такой порт на порт сервера
# своего протокола — ни сервер другого протокола, ни обратный выход его занять не может. Держит движок (Engine.in_ports_known)
OWN_PORTS: dict[int, frozenset] = {}


def port_number(v) -> int | None:
    """Порт, вписанный человеком: 1–65535 — число или строка из цифр ASCII. Одна проверка: порт сервера и свой порт входящего адреса."""
    if isinstance(v, bool) or not (isinstance(v, int) or (isinstance(v, str) and v.strip().isascii() and v.strip().isdigit())):
        return None
    return int(v) if 1 <= int(v) <= 65535 else None


def port_problem(port, current: int | None = None, used: set[int] | None = None, others=(), exits=None, proto: str | None = None) -> Msg | None:
    """Порт, вписанный для сервера протокола (С9, Р6): число 1–65535, не порт DNS (system.AWG_RESERVED; STUN 3478 из
    AWG_AVOID обходит только случайный выбор порта — вписать его можно, проверка Ц, Ц1-04), не порт сервера другого
    протокола (others) и не занятый на хосте ни программой, ни опубликованным портом Docker (свой нынешний current — не
    «занят»). → сообщение для ошибки у поля или None. Одна проверка на все протоколы (этап 2.3): её зовут и смена порта
    WireGuard, и смена порта AmneziaWG (users.update_server). exits — порты обратных выходов: None — нынешние (EXIT_PORTS);
    восстановление из копии считает их само — нынешние выходы уходят (Щ2.04). proto — чей это порт: свой порт входящего адреса того же
    протокола ему не помеха (OWN_PORTS). Порт, который держит запасным прокси SOCKS5 (Ш2.01), — свободен:
    программа входа отдаёт его тут же (socksbox.give_way), и минуту его никто не возьмёт снова (Engine._socks_reserve)."""
    port = port_number(port)
    if port is None:
        return Msg("srv.bad_port")
    if port == current:
        return None
    if port in system.AWG_RESERVED:
        return Msg("srv.port_dns", port=port)
    used = udp_ports_in_use() if used is None else used
    if port in {int(p) for p in others if p} or port in (EXIT_PORTS if exits is None else exits) or OWN_PORTS.get(port, frozenset()) - {proto}:
        return Msg("srv.port_busy", port=port)
    if port in used:
        from . import socksbox
        if not socksbox.give_way(port):
            return Msg("srv.port_busy", port=port)
    return None


def set_server(hd: str, port: int | None = None, net: str | None = None, host_mode: bool = False) -> str:
    """Новый порт (С9) и/или подсеть (С8, только пока клиентов нет) — в конфиг сервера WireGuard на диске (ключ тот же).
    Адрес сервера в новой подсети — в том же виде, что был (первый адрес — как создаёт панель); в режиме хоста — NAT в
    PostUp на новую подсеть (стандартный панели). Файлы стража входа с прежней подсетью — прочь: новый контейнер получит
    стража новой подсети до запуска (ensure). → прежний текст конфига (вернуть, если сервер не поднялся)."""
    path = _panel(hd, f"{config.WG_IFACE}.conf")
    old = system.read_text(path)
    sc = awgserver.parse(old)
    if port:
        sc.set("ListenPort", str(int(port)))
    if net:
        n = ipaddress.ip_network(net, strict=False)
        cur = sc.network
        sc.set_network(str(n) if cur is not None and cur.ip == cur.network.network_address
                       else f"{next(n.hosts())}/{n.prefixlen}")
        if host_mode:
            awgserver.safe_hooks(sc, host_mode=True)
        for g in (routernet.GUARD_NAME, routernet.GUARD6_NAME):
            try:
                os.unlink(_panel(hd, g.format(iface=config.WG_IFACE)))
            except FileNotFoundError:
                pass
    _write(path, sc.render(), 0o600)
    return old


def put_back(hd: str, text: str) -> None:
    _write(_panel(hd, f"{config.WG_IFACE}.conf"), text, 0o600)


def put_files(hd: str, conf: str, table: str | None) -> None:
    """Файлы сервера WireGuard из резервной копии (1.27.0, этап 2.3, С16; проверены — api/backup.clean_server_files) — в его
    папку: конфиг (ключ сервера, порт, подсеть, клиенты; 0600) и имена клиентов (0644). Файлы стража прочь: новый вход получит
    стража своей подсети до запуска (ensure — как при смене подсети, set_server); в режиме хоста их нет. Запуск с новыми
    файлами — у того, кто зовёт (пересоздать вход или перезапустить службу)."""
    os.makedirs(_panel(hd), mode=0o700, exist_ok=True)
    w = system.WgFiles(hd)                  # оба файла или ни одного (Ч3б.02, Ч6.18)
    w.write_files([(w.conf_path, conf, 0o600), *([(w.clients_table_path, table, 0o644)] if table is not None else [])])
    for g in (routernet.GUARD_NAME, routernet.GUARD6_NAME):
        try:
            os.unlink(_panel(hd, g.format(iface=config.WG_IFACE)))
        except FileNotFoundError:
            pass


def pick_port(avoid=(), used: set[int] | None = None) -> int:
    """Случайный свободный порт 1000–9999 с исключениями порта AmneziaWG (system.AWG_AVOID, AWG_RESERVED), не порт
    AmneziaWG и панели (avoid), не занятый на хосте ни программой, ни опубликованным портом Docker."""
    used = udp_ports_in_use() if used is None else used
    bad = set(system.AWG_AVOID) | set(system.AWG_RESERVED) | set(used) | {int(p) for p in avoid if p} | EXIT_PORTS | set(OWN_PORTS)
    free = [p for p in range(1000, 10000) if p not in bad]
    if not free:
        raise system.SysError(Msg("sys.wg_no_port"))
    return random.choice(free)


# --------------------------------------------------------------------------------- контейнер
def create_body(port: int, hd: str, image: str) -> dict:
    """Тело `POST /containers/create` входа WireGuard — как своего контейнера AmneziaWG в установщике
    (run_server_container): без --privileged, NET_ADMIN и SYS_MODULE (модуль wireguard с /lib/modules хоста), /dev/net/tun
    (amneziawg-go там, где ядро без WireGuard); пересылка и мягкая проверка обратного пути — настройками Docker (внутри
    контейнера они только для чтения): ответы клиентам приходят из связи, а своя дорога контейнера — его сеть. Образ — один
    на всё (этап 2.5): у него нет своей точки входа (CMD — панель), и без своей вход запустил бы панель вместо сервера;
    проверки здоровья нет (Docker наследует её от образа)."""
    p = f"{int(port)}/udp"
    return {
        "Image": image,
        "Entrypoint": ["dumb-init", "/opt/amnezia/start.sh"], "Cmd": [], "Healthcheck": {"Test": ["NONE"]},
        "Env": ["AWGR_PROTO=wg", f"AWGR_IFACE={config.WG_IFACE}", f"AWGR_AWG_DIR={config.WG_DIR}"],
        "Labels": {"awg-router": "wg"},
        "ExposedPorts": {p: {}},
        "HostConfig": {
            "RestartPolicy": {"Name": "always"}, "CapAdd": ["NET_ADMIN", "SYS_MODULE"], "LogConfig": {"Type": "none"},
            "Devices": [{"PathOnHost": "/dev/net/tun", "PathInContainer": "/dev/net/tun", "CgroupPermissions": "rwm"}],
            "PortBindings": {p: [{"HostPort": str(int(port))}]},
            "Binds": ["/lib/modules:/lib/modules:ro", f"{hd}:{config.WG_DIR}"],
            "Sysctls": {"net.ipv4.ip_forward": "1", "net.ipv4.conf.all.src_valid_mark": "1",
                        "net.ipv4.conf.all.rp_filter": "2", "net.ipv4.conf.default.rp_filter": "2"},
        },
    }


def _write(path: str, text: str, mode: int) -> None:
    tmp = f"{path}.awgr-{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def new_server(hd: str, awg_net: str | None, busy=(), avoid=(), used: set[int] | None = None) -> awgserver.ServerConf:
    """Сервер WireGuard с нуля: ключ, порт, подсеть. Адрес сервера в VPN — первый адрес подсети, клиенты — со второго;
    без PostUp: подмену адреса делает маршрутизатор, а до него страж никуда не пускает."""
    net = pick_subnet(awg_net, busy)
    port = pick_port(avoid, used)
    priv = system.genkey()[0]
    sc = awgserver.new_server(priv, port, net, {}, wan_masq=False)
    d = _panel(hd)
    os.makedirs(d, mode=0o700, exist_ok=True)
    _write(_panel(hd, f"{config.WG_IFACE}.conf"), sc.render(), 0o600)
    if not os.path.exists(_panel(hd, "clientsTable")):
        _write(_panel(hd, "clientsTable"), "[]", 0o644)
    log.info("WireGuard input: new server, subnet %s, port %s", net, port)
    return sc


def _conf(hd: str, awg_net: str | None, busy, avoid, done: list) -> awgserver.ServerConf | None:
    """Конфиг сервера WireGuard из папки; нет — новый сервер (done += "created"). Файл есть, но не читается (ручная правка)
    — ошибка: ключ и клиентов новым сервером не затирать. Что занято (busy, avoid — списки или функции) спрашивается, только
    когда сервер создаётся: каждый проход спрашивать Docker и ядро незачем. Подсеть AmneziaWG в этот проход не прочиталась
    (awg_net None: её контейнер упал под рукой, конфиг переписывается) — сервер не создаётся, None (done += "waiting"):
    выбор начал бы с 10.8.1.0/24 — подсети AmneziaWG по умолчанию, и у всех её клиентов не стало бы интернета (проверка Ц,
    Ц1-01); следующий проход создаст его рядом с ней."""
    sc = read_conf(hd)
    if sc is None:
        if os.path.exists(_panel(hd, f"{config.WG_IFACE}.conf")):
            raise system.SysError(Msg("sys.wg_bad_conf", file=os.path.join(hd, f"{config.WG_IFACE}.conf")))
        if not awg_net:
            done.append("waiting")
            return None
        sc = new_server(hd, awg_net, busy() if callable(busy) else busy, avoid() if callable(avoid) else avoid)
        done.append("created")
    if not 1 <= sc.port <= 65535:       # строку порта стёрли или испортили: среди опубликованных его нет никогда, и вход пересоздавался без конца (Я6а.06)
        raise system.SysError(Msg("sys.wg_bad_conf", file=os.path.join(hd, f"{config.WG_IFACE}.conf")))
    return sc


def make_off(hd: str, awg_net: str | None, busy=(), avoid=()) -> tuple[awgserver.ServerConf | None, list[str]]:
    """Файлы выключенного сервера WireGuard (этап 2.5, часть 3в): ключ, порт, подсеть и таблица клиентов — без контейнера и
    службы; есть — ничего. Тот же выбор подсети и порта, что при создании включённого (_conf): подсеть AmneziaWG не
    прочиталась — не создаётся (done += "waiting"). Включат — контейнер или служба сделаются уже на них (ensure, ensure_host:
    PostUp режима хоста ставит ensure_host). → (конфиг или None, что сделано)."""
    done: list = []
    return _conf(hd, awg_net, busy, avoid, done), done


def files(hd: str | None = None) -> system.Target | None:
    """Файлы сервера WireGuard в его папке (system.WgFiles): откуда движок берёт список его клиентов при любом состоянии
    контейнера или службы (Ц1-02, Ц2-01). Папка не известна — None."""
    hd = hd or host_dir()
    return system.WgFiles(hd) if hd else None


def _inspect() -> dict:
    return system.docker_get(f"/containers/{urllib.parse.quote(config.WG_NAME)}/json") or {}


def _published(info: dict) -> list[int]:
    return system._udp_ports(info)


def dir_of(info: dict) -> str | None:
    """Папка сервера WireGuard по `docker inspect` его контейнера (bind с config.WG_DIR) — путь на хосте."""
    for m in (info or {}).get("Mounts") or []:
        if m.get("Destination") == config.WG_DIR and m.get("Type") == "bind" and m.get("Source"):
            return m["Source"].rstrip("/") or None
    return None


def remove() -> list[str]:
    """Вход WireGuard прочь целиком (этап 2.2, С17, С21): откат ниже 1.27.0, удаление панели, переход в режим хоста —
    routernet.dismantle и app.leave. Прежняя версия WireGuard не знает: оставленный вход с опубликованным портом жил бы
    рядом с ней, а без маршрутизатора его клиентам некуда идти. Работающий и **остановленный** (inspect по имени находит
    оба — урок проверки Ф «остановленный — тоже»): с контейнером уходят его сеть, конец пары veth и страж. Файлы стража из
    его папки — прочь (вернётся 1.27.0 — панель напишет их заново до запуска). Ключ, порт, подсеть и клиенты остаются в
    папке: снова вперёд — тот же сервер, те же конфиги (С17). Ошибка Docker — исключение: решает тот, кто зовёт.
    → что сделано, строками для установщика."""
    info = _inspect()
    if not info:
        return []
    d = dir_of(info)
    if not d:
        try:
            d = host_dir()
        except Exception:  # noqa: BLE001
            d = None
    # v=1 — с безымянными томами (Н31): их у входа быть не должно, но образ, в котором есть VOLUME, оставил бы их на диске
    system.docker_api("DELETE", f"/containers/{urllib.parse.quote(config.WG_NAME)}?force=1&v=1", timeout=60)
    done = [f"the WireGuard input {config.WG_NAME} is removed" + system.keys_stay(d, "its keys and clients")]
    if d:
        for n in (routernet.GUARD_NAME, routernet.GUARD6_NAME):
            try:
                os.unlink(_panel(d, n.format(iface=config.WG_IFACE)))
            except FileNotFoundError:
                pass
            except OSError as e:
                log.warning("WireGuard input: %s: %s", n, e)
    return done


def stop() -> bool:
    """Выключатель WireGuard (С7, Р3): «выключен» — контейнер входа остановлен и без автозапуска, порт закрыт; ключ, порт,
    подсеть и клиенты — в папке, включили — тот же сервер. Сначала автозапуск «no», потом остановка: перезагрузка между
    ними не поднимет его снова. Нет контейнера — ничего. → изменилось ли что-то."""
    info = _inspect()
    if not info:
        return False
    q = urllib.parse.quote(config.WG_NAME)
    changed = False
    if ((info.get("HostConfig") or {}).get("RestartPolicy") or {}).get("Name") != "no":
        system.docker_api("POST", f"/containers/{q}/update", body={"RestartPolicy": {"Name": "no"}}, timeout=30)
        changed = True
    if (info.get("State") or {}).get("Running"):
        system.docker_api("POST", f"/containers/{q}/stop?t=5", timeout=40)
        changed = True
    return changed


def recreate(name: str | None = None) -> None:
    """Пересоздать вход WireGuard (смена порта; новый образ): прежний прочь, следующий проход создаст его заново с тем же
    конфигом — клиенты WireGuard переподключаются, AmneziaWG и выходы этого не замечают (С9)."""
    q = urllib.parse.quote(name or config.WG_NAME)
    system.docker_api("DELETE", f"/containers/{q}?force=1&v=1", timeout=60)       # и его безымянные тома (Н31)


def ensure(lay: dict, awg_net: str | None, guard_text, busy=(), avoid=(), image: str | None = None,
           router_pid: int | None = None, hd: str | None = None) -> tuple[system.Target | None, str | None, list[str]]:
    """Вход WireGuard на месте: конфиг (нет — новый сервер), файл стража (нет — guard_text(подсеть) — настоящий, с
    LINK_TOKEN), контейнер (нет — create → связь → start; стоит — start; порт или образ не те — пересоздать). Звать только
    когда маршрутизатор работает (после router_target). busy и avoid — списки или функции (зовутся, только когда сервер
    создаётся). Связь — пара veth (запасной способ): её конец с адресом входа и порт в мосту маршрутизатора (router_pid)
    кладёт панель, когда контейнер уже работает (у него ещё нет сети раньше); до этого его start.sh закрыт — клиенты ждут.
    Сервера ещё нет, а подсеть AmneziaWG не прочиталась — ничего (None, None, ["waiting"]): создаст следующий проход.
    hd — папка сервера (её уже знает тот, кто зовёт). → (WgTarget работающего входа или None, подсеть, что сделано)."""
    hd = hd or host_dir()
    if not hd:
        raise system.SysError(Msg("sys.wg_no_dir"))
    done = []
    sc = _conf(hd, awg_net, busy, avoid, done)
    if sc is None:
        return None, None, done
    if any(k in awgserver.HOOK_KEYS for k, _ in sc.iface):
        # PostUp NAT службы на хосте (папка та же после перехода хост ↔ контейнер): в контейнере NAT и пересылку делает
        # маршрутизатор, а вход без стража закрыт — команды хоста там лишние
        awgserver.safe_hooks(sc, host_mode=False)
        _write(_panel(hd, f"{config.WG_IFACE}.conf"), sc.render(), 0o600)
    net = str(sc.network.network)
    gpath = _panel(hd, routernet.GUARD_NAME.format(iface=config.WG_IFACE))
    if not os.path.exists(gpath):
        # до первого запуска: start.sh ставит стража раньше сервера; без файла он закрыт, но лучше сразу настоящий
        _write(gpath, guard_text(net), 0o600)
    img = image or config.ROUTER_IMAGE
    want = (system.docker_get(f"/images/{urllib.parse.quote(img)}/json") or {}).get("Id")
    info = _inspect()
    if info and (sc.port not in _published(info) or (want and info.get("Image") != want)):
        why = "a new port" if sc.port not in _published(info) else "a new image"
        recreate()
        log.info("WireGuard input %s is made again: %s", config.WG_NAME, why)
        done.append("recreated")
        info = {}
    q = urllib.parse.quote(config.WG_NAME)
    if not info:
        if not want:
            raise system.SysError(Msg("sys.router_no_image", image=img))
        system.docker_api("POST", f"/containers/create?name={q}", body=create_body(sc.port, hd, img), timeout=60)
        info = _inspect()
        done.append("made")
    if lay.get("driver") != "veth" and routernet.link_ip_of(info) != lay["wg"]:
        # к связи — до запуска, одной командой (как установщик со своим входом AmneziaWG): start.sh сразу находит дорогу
        # стража. Пара veth (запасной способ) — ниже, когда контейнер работает; до тех пор страж закрыт
        routernet.connect(config.WG_NAME, lay["wg"], info)
    st = info.get("State") or {}
    if ((info.get("HostConfig") or {}).get("RestartPolicy") or {}).get("Name") == "no":
        # был выключен (stop): включили — снова сам поднимается после перезагрузки и перезапуска Docker (С7)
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
        # запасной способ (ядро без macvlan): пара к мосту маршрутизатора — каждый проход проверяет, на месте ли она
        if routernet.ensure_veth(lay, router_pid, int(st["Pid"]), "wg"):
            done.append("linked")
    srv = system.WgTarget(config.WG_NAME, int(st["Pid"]), config.WG_IFACE, CONF, st.get("StartedAt", ""))
    return srv, net, done


# --------------------------------------------------------------------------------- режим хоста (этап 2.2, часть 3)
HOST_BIN = "/usr/local/bin"                 # awg-quick панели (запасной путь на ядре без WireGuard)
# wg и wg-quick панели — в её своей папке (system.WG_BIN_DIR, проверка Ц, Ц2-03): wg-quick зовёт wg по имени, поэтому эта
# папка в PATH службы — первой; дальше — путь systemd по умолчанию (ip, iptables, nft, modprobe, awg-quick и awg)
UNIT_PATH = f"{system.WG_BIN_DIR}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def _unit_arg(path: str) -> str:
    """Путь аргументом строки Exec службы systemd: в кавычках, \\ и " экранированы, % и $ — удвоены (иначе systemd читает
    их как свои подстановки). Скрипт оболочки берёт его как $0 — путь не становится текстом команды."""
    if any(ord(c) < 32 or ord(c) == 127 for c in path):
        raise system.SysError(f"the WireGuard server folder has control characters in its path: {path!r}")
    q = path.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")
    return f'"{q}"'


def hold_paths(hd: str) -> tuple[str, str]:
    """Файлы правил «до панели» службы WireGuard (пишет Engine._save_hold) — в папке сервера, как у AmneziaWG на хосте."""
    return tuple(f"{hd}/{n.format(iface=config.WG_IFACE)}" for n in (system.HOLD_NAME, system.HOLD6_NAME))


# правила «до панели» под «Когда панель останавливают → Вернуть всё напрямую»: без панели клиенты WireGuard идут напрямую
# (как в режиме контейнера с этим выбором: файл маршрутизатора — подмена адреса), а служба без правил не запускается —
# этот файл ей и разрешает (nft -f с одними комментариями — успех)
HOLD_RESTORE = "# AWG Router: «When the panel stops → Send everything direct» — WireGuard clients go direct without it\n"


def unit_text(hd: str) -> str:
    """Служба сервера WireGuard на хосте. Как служба AmneziaWG (system.UNIT_TEXT) — правила «до панели» раньше сервера, но
    строже: WireGuard работает только с панелью, и без её правил (таблицы панели нет, а файл «до панели» не встал или nft
    нет) сервер не запускается — его клиенты ждут панель, а не идут NAT из PostUp мимо выходов (как вход WireGuard без
    файла стража в режиме контейнера). WireGuard ядра; ядро его не умеет (OpenVZ, LXC) — awg-quick: модуль AmneziaWG или
    amneziawg-go, без маскировки они совместимы с WireGuard (С4)."""
    conf = f"{hd}/{config.WG_IFACE}.conf"
    hold, hold6 = hold_paths(hd)
    T = config.NFT_TABLE
    return f"""[Unit]
Description=WireGuard server {config.WG_IFACE} (AWG Router)
After=network-online.target nss-lookup.target
Wants=network-online.target nss-lookup.target

[Service]
Type=oneshot
RemainAfterExit=yes
Environment=PATH={UNIT_PATH}
ExecStartPre=/bin/sh -c 'command -v nft >/dev/null 2>&1 || {{ echo "AWG Router: no nft on the host - the WireGuard server is not started" >&2; exit 1; }}; nft list table ip {T} >/dev/null 2>&1 && exit 0; [ -f "$$0" ] && nft -f "$$0" && exit 0; echo "AWG Router: no rules of the panel - the WireGuard server waits for the panel" >&2; exit 1' {_unit_arg(hold)}
ExecStartPre=-/bin/sh -c '[ -f "$$0" ] && command -v nft >/dev/null 2>&1 && nft -f "$$0"; exit 0' {_unit_arg(hold6)}
ExecStart=/bin/sh -c 'modprobe -q wireguard 2>/dev/null; if ip link add awgr-wgprobe type wireguard 2>/dev/null; then ip link del awgr-wgprobe; exec {system.WG_BIN_DIR}/wg-quick up "$$0"; fi; echo "AWG Router: no WireGuard in this kernel - the WireGuard server runs on AmneziaWG without masking"; exec {HOST_BIN}/awg-quick up "$$0"' {_unit_arg(conf)}
ExecStop=-/bin/sh -c '{system.WG_BIN_DIR}/wg-quick down "$$0" 2>/dev/null || {HOST_BIN}/awg-quick down "$$0"' {_unit_arg(conf)}

[Install]
WantedBy=multi-user.target
"""


def _host(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return system.run(["nsenter", "-t", "1", "-m", "-u", "-i", "-n", "-p", "--"] + cmd, **kw)


def host_present() -> bool:
    """Есть ли служба сервера WireGuard на хосте (файл службы): откат ниже 1.27.0 и удаление её убирают."""
    return os.path.exists(config.HOST_ROOT + system.WG_UNIT_PATH)


def host_active() -> bool:
    return (_host(["systemctl", "is-active", system.WG_UNIT], check=False).stdout or "").strip() == "active"


def host_enabled() -> bool:
    """Служба включена (поднимается после перезагрузки): не включена — её выключали выключателем (С7) или её ещё нет."""
    return (_host(["systemctl", "is-enabled", system.WG_UNIT], check=False).stdout or "").strip() == "enabled"


def ensure_host(t, awg_net: str | None, busy=(), avoid=(), hd: str | None = None
                ) -> tuple[system.Target | None, str | None, list[str]]:
    """Сервер WireGuard на хосте на месте, но не запущен этим вызовом: конфиг (нет — новый сервер), NAT и пересылка в
    PostUp (как у AmneziaWG на хосте; Docker ставит пересылке DROP), wg и wg-quick на хосте, файл службы. Запускает его
    start_host — только после правил панели с его интерфейсом (Engine). Сервера ещё нет, а подсеть AmneziaWG не
    прочиталась — ничего (None, None, ["waiting"]). → (WgHostTarget, подсеть, что сделано)."""
    hd = hd or host_dir()
    if not hd:
        raise system.SysError(Msg("sys.wg_no_dir"))
    done = []
    sc = _conf(hd, awg_net, busy, avoid, done)
    if sc is None:
        return None, None, done
    net = str(sc.network.network)
    if sc.get("PostUp") != awgserver.nat_hooks(net)[0]:
        # PostUp панели (или чужие строки из папки, перенесённой руками) — стандартный NAT этой подсети
        awgserver.safe_hooks(sc, host_mode=True)
        _write(_panel(hd, f"{config.WG_IFACE}.conf"), sc.render(), 0o600)
        done.append("hooks")
    if not all(os.path.exists(config.HOST_ROOT + f"{system.WG_BIN_DIR}/{n}") for n in system.WG_PROGRAMS):
        system.install_host_runtime(t)
    unit = config.HOST_ROOT + system.WG_UNIT_PATH
    text = unit_text(hd)
    try:
        with open(unit) as f:
            cur = f.read()
    except OSError:
        cur = None
    if cur != text:
        _write(unit, text, 0o644)
        _host(["systemctl", "daemon-reload"], check=False, timeout=30)
        done.append("unit")
    return system.WgHostTarget(hd), net, done


def host_up() -> bool:
    """Есть ли на хосте интерфейс сервера WireGuard — что бы ни говорила служба (Ч2а5.03)."""
    return _host(["ip", "link", "show", config.WG_IFACE], check=False, timeout=10).returncode == 0


def _conf_or_none() -> awgserver.ServerConf | None:
    """Конфиг сервера с диска — правила его PostUp, когда службу снимает сама панель (system.unit_off)."""
    try:
        return read_conf()
    except Exception:  # noqa: BLE001
        return None


def start_host(srv) -> None:
    """Включить и запустить службу (С7: включён — поднимается и после перезагрузки) и открыть порт в ufw, если он включён.
    Звать только когда правила панели с интерфейсом WireGuard уже стоят. Интерфейс, оставшийся без службы, — сначала прочь.
    Запустился ли — по интерфейсу и его порту, как у AmneziaWG (system.awg_switch_on_host): `enable --now` отвечает «готово» и про
    службу, которая не поднялась. Порт занят другой программой — панель писала «запущен» каждые полсекунды, шапка была зелёной, а
    сервера не было (стенд этапа 3.2, часть 4). Не поднялся — исключение с причиной, служба остановлена: следующая попытка — начисто."""
    sc = _conf_or_none()
    system.unit_ready(_host, system.WG_UNIT, config.WG_IFACE, sc)
    why = None
    try:
        _host(["systemctl", "enable", "--now", system.WG_UNIT], timeout=60)
        up = srv._iface_now()
    except (system.SysError, OSError, subprocess.SubprocessError) as e:
        up, why = False, e
    if not up:
        _host(["systemctl", "stop", "--no-block", system.WG_UNIT], check=False, timeout=10)
        if sc is not None and sc.port in system.udp_held():
            raise system.SysError(Msg("srv.port_busy", port=sc.port)) from None
        raise why or system.SysError(Msg("sys.unit_not_up", unit=system.WG_UNIT))
    try:
        system.open_firewall_udp(srv, awgserver.parse(srv.read_file(srv.conf_path) or "").port)
    except Exception as e:  # noqa: BLE001 — ufw не ответил: сервер работает, порт откроет человек
        log.warning("WireGuard server: ufw: %s", e)


def stop_host() -> bool:
    """Выключатель на хосте (С7): служба выключена и остановлена — `disable --now`: сначала автозапуск, потом остановка
    (перезагрузка между ними не поднимет её снова). PostDown убирает NAT и пересылку; не остановилась за срок или упала при
    остановке — интерфейс и его правила снимает панель (system.unit_off; Ч2а5.03). Нет службы — ничего. → изменилось ли что-то."""
    if not host_present():
        return False
    was = host_up()
    if not host_enabled() and not host_active() and not was:
        return False
    return system.unit_off(_host, system.WG_UNIT, config.WG_IFACE, _conf_or_none()) or was


def _drop_programs() -> bool:
    """Своя папка программ панели на хосте (wg, wg-quick: system.WG_BIN_ROOT) прочь — их зовёт только служба WireGuard, а
    прежняя версия и другие программы о ней не знают (Ц2-03: из /usr/local/bin они оставались навсегда впереди программ
    дистрибутива). → была ли."""
    p = config.HOST_ROOT + system.WG_BIN_ROOT
    if not os.path.isdir(p):
        return False
    try:
        shutil.rmtree(p)
    except OSError as e:            # не повод держать откат: служба уже убрана, программы без неё никто не зовёт
        log.warning("WireGuard server: %s: %s", p, e)
        return False
    return True


def remove_host() -> list[str]:
    """Служба WireGuard на хосте прочь (откат ниже 1.27.0, удаление панели): выключена и остановлена, файл службы и файлы
    правил «до панели» — прочь, за ней — своя папка программ панели (wg, wg-quick). Ключ, порт, подсеть и клиенты — в папке
    сервера (вернутся с 1.27.0, С17). Службу, которую systemd не остановил, снимает панель: интерфейс и правила — прочь
    (system.unit_off); так же — интерфейс, оставшийся, когда файла службы уже нет (Ч2а5.03: «убрать всё» оставляло сервер с
    открытым портом и NAT до перезагрузки). Интерфейс не ушёл — исключение: решает тот, кто зовёт. → что сделано, строками для
    установщика."""
    if not host_present():
        done = []
        if host_up():
            system.unit_off(_host, system.WG_UNIT, config.WG_IFACE, _conf_or_none())
            done.append(f"the interface {config.WG_IFACE} left of the WireGuard server on the host is removed")
        return done + (["the WireGuard programs of the panel on the host are removed"] if _drop_programs() else [])
    system.unit_off(_host, system.WG_UNIT, config.WG_IFACE, _conf_or_none())
    try:
        os.unlink(config.HOST_ROOT + system.WG_UNIT_PATH)
    except FileNotFoundError:
        pass
    _host(["systemctl", "daemon-reload"], check=False, timeout=30)
    hd = None
    try:
        hd = host_dir()
    except Exception:  # noqa: BLE001
        pass
    if hd:
        for p in hold_paths(hd):
            try:
                os.unlink(config.HOST_ROOT + p)
            except FileNotFoundError:
                pass
            except OSError as e:
                log.warning("WireGuard server: %s: %s", p, e)
    _drop_programs()
    return [f"the WireGuard server on the host ({system.WG_UNIT}) is removed" + system.keys_stay(hd, "its keys and clients")]
