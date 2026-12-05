"""Вход обычного WireGuard (1.27.0, этап 2.2; решения С4, С5, С8, С9, С21 — журнал заметок 2026-12-04).

Второй сервер рядом с AmneziaWG — свой контейнер `config.WG_NAME` (awg-router-wg) из образа сервера (тот же, что у
маршрутизатора и своего контейнера AmneziaWG): его создаёт и ведёт сама панель, установщик о нём не знает (С21). Он —
вход, как контейнер AmneziaWG: сервер, его порт и страж; всё, что решает, куда идёт трафик, — в маршрутизаторе.

Порядок создания — тот же, что у своего входа AmneziaWG в установщике (подводный камень 29): конфиг и **файл стража** —
до контейнера (start.sh ставит стража раньше сервера; без файла вход WireGuard закрыт — «прежнего пути» со своим NAT у него
нет), create → подключение к связи с постоянным адресом (+4) → start, ничего долгого между create и start. Контейнер не
запускается, пока маршрутизатор не работает: панель зовёт это из прохода после router_target.

Папка сервера — на диске хоста рядом с папкой своего контейнера AmneziaWG (`<установка>/awg-server/wg`): ключ, порт,
подсеть, клиенты переживают пересоздание контейнера (новый образ при обновлении, смена порта). Подсеть — первая свободная
/24 после подсети AmneziaWG (С8): протокол клиента в маршрутизаторе — по подсети, пересечься они не могут. Порт — случайный
свободный 1000–9999, как у AmneziaWG (С9)."""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import random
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


def host_dir() -> str | None:
    """Папка сервера WireGuard на хосте: рядом с папкой своего контейнера AmneziaWG. Нет папки установки (панель не
    знает, где она) — None: вход не создаётся."""
    if config.WG_HOST_DIR:
        return config.WG_HOST_DIR.rstrip("/")
    from . import selfupdate
    try:
        return os.path.join(selfupdate.host_dir(), "awg-server", "wg")
    except Exception as e:  # noqa: BLE001
        log.warning("WireGuard input: the install folder is not known: %s", e)
        return None


def _panel(hd: str, *parts: str) -> str:
    """Путь на хосте → путь, как его видит панель (pid: host — корень хоста в /proc/1/root)."""
    return os.path.join(config.HOST_ROOT + hd, *parts)


def read_conf(hd: str | None = None) -> awgserver.ServerConf | None:
    """Конфиг сервера WireGuard с диска хоста: нет файла или в нём нет подсети — None."""
    hd = hd or host_dir()
    if not hd:
        return None
    try:
        with open(_panel(hd, f"{config.WG_IFACE}.conf")) as f:
            sc = awgserver.parse(f.read())
    except OSError:
        return None
    return sc if sc.network else None


def subnet(hd: str | None = None) -> str | None:
    sc = read_conf(hd)
    return str(sc.network.network) if sc else None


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
    """Одна проверка на обе подсети (С8): пересекаются ли подсети клиентов двух протоколов. Её зовут и выбор подсети
    WireGuard, и смена подсети AmneziaWG на «Сервере» — ответы не тому серверу и протокол клиента по адресу иначе
    перестали бы быть однозначными."""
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


def host_nets() -> list[str]:
    """Сети на интерфейсах хоста (панель — в сети хоста)."""
    try:
        p = system.run(["ip", "-j", "-4", "addr"], check=False, timeout=10)
        out = []
        for x in json.loads(p.stdout or "[]"):
            for a in x.get("addr_info") or []:
                if a.get("family") == "inet" and a.get("local"):
                    out.append(str(ipaddress.ip_interface(f'{a["local"]}/{a.get("prefixlen", 32)}').network))
        return out
    except (OSError, ValueError, TypeError, system.SysError):
        return []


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


def port_problem(port, current: int | None = None, used: set[int] | None = None, others=()) -> Msg | None:
    """Порт, вписанный для сервера WireGuard (С9, Р6): число 1–65535, не порт DNS и STUN (system.AWG_RESERVED), не порт
    сервера другого протокола (others) и не занятый на хосте ни программой, ни опубликованным портом Docker (свой нынешний
    current — не «занят»). → сообщение для ошибки у поля или None. Одна проверка: её же возьмёт этап 2.3 для полей «Сервера»."""
    if isinstance(port, bool) or not (isinstance(port, int) or (isinstance(port, str) and port.strip().isascii()
                                                                and port.strip().isdigit())):
        return Msg("srv.bad_port")
    port = int(port)
    if not 1 <= port <= 65535:
        return Msg("srv.bad_port")
    if port == current:
        return None
    if port in system.AWG_RESERVED:
        return Msg("srv.port_dns", port=port)
    used = udp_ports_in_use() if used is None else used
    if port in {int(p) for p in others if p} or port in used:
        return Msg("srv.port_busy", port=port)
    return None


def set_port(hd: str, port: int) -> str:
    """Новый порт — в конфиг сервера WireGuard на диске (ключ, подсеть и клиенты те же). → прежний текст конфига (вернуть,
    если вход на новом порту не поднялся)."""
    path = _panel(hd, f"{config.WG_IFACE}.conf")
    with open(path) as f:
        old = f.read()
    sc = awgserver.parse(old)
    sc.set("ListenPort", str(int(port)))
    _write(path, sc.render(), 0o600)
    return old


def put_back(hd: str, text: str) -> None:
    _write(_panel(hd, f"{config.WG_IFACE}.conf"), text, 0o600)


def pick_port(avoid=(), used: set[int] | None = None) -> int:
    """Случайный свободный порт 1000–9999 с исключениями порта AmneziaWG (system.AWG_AVOID, AWG_RESERVED), не порт
    AmneziaWG и панели (avoid), не занятый на хосте ни программой, ни опубликованным портом Docker."""
    used = udp_ports_in_use() if used is None else used
    bad = set(system.AWG_AVOID) | set(system.AWG_RESERVED) | set(used) | {int(p) for p in avoid if p}
    free = [p for p in range(1000, 10000) if p not in bad]
    if not free:
        raise system.SysError(Msg("sys.wg_no_port"))
    return random.choice(free)


# --------------------------------------------------------------------------------- контейнер
def create_body(port: int, hd: str, image: str) -> dict:
    """Тело `POST /containers/create` входа WireGuard — как своего контейнера AmneziaWG в установщике
    (run_server_container): без --privileged, NET_ADMIN и SYS_MODULE (модуль wireguard с /lib/modules хоста), /dev/net/tun
    (amneziawg-go там, где ядро без WireGuard); пересылка и мягкая проверка обратного пути — настройками Docker (внутри
    контейнера они только для чтения): ответы клиентам приходят из связи, а своя дорога контейнера — его сеть."""
    p = f"{int(port)}/udp"
    return {
        "Image": image,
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
    system.docker_api("DELETE", f"/containers/{urllib.parse.quote(config.WG_NAME)}?force=1", timeout=60)
    done = [f"the WireGuard input {config.WG_NAME} is removed" + (f" (its keys and clients stay in {d})" if d else "")]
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
    system.docker_api("DELETE", f"/containers/{q}?force=1", timeout=60)


def ensure(lay: dict, awg_net: str | None, guard_text, busy=(), avoid=(), image: str | None = None,
           router_pid: int | None = None) -> tuple[system.Target | None, str | None, list[str]]:
    """Вход WireGuard на месте: конфиг (нет — новый сервер), файл стража (нет — guard_text(подсеть) — настоящий, с
    LINK_TOKEN), контейнер (нет — create → связь → start; стоит — start; порт или образ не те — пересоздать). Звать только
    когда маршрутизатор работает (после router_target). busy и avoid — списки или функции (зовутся, только когда сервер
    создаётся). Связь — пара veth (запасной способ): её конец с адресом входа и порт в мосту маршрутизатора (router_pid)
    кладёт панель, когда контейнер уже работает (у него ещё нет сети раньше); до этого его start.sh закрыт — клиенты ждут.
    → (WgTarget работающего входа или None, подсеть, что сделано)."""
    hd = host_dir()
    if not hd:
        raise system.SysError(Msg("sys.wg_no_dir"))
    done = []
    sc = read_conf(hd)
    if sc is None:
        if os.path.exists(_panel(hd, f"{config.WG_IFACE}.conf")):
            # файл есть, но не читается (ручная правка): не затирать ключ и клиентов новым сервером
            raise system.SysError(Msg("sys.wg_bad_conf", file=os.path.join(hd, f"{config.WG_IFACE}.conf")))
        # что занято — только когда сервер создаётся: каждый проход спрашивать Docker и ядро незачем
        sc = new_server(hd, awg_net, busy() if callable(busy) else busy, avoid() if callable(avoid) else avoid)
        done.append("created")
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
