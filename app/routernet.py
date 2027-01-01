"""Маршрутизатор режима контейнера (1.27.0, вариант Б, этап 2.1).

Всё, что решает, куда идёт трафик клиентов, живёт в своём контейнере `config.ROUTER_NAME` (awg-router-net): правила
панели, выходы, DNS на сервере, посредник правил по доменам, очереди скорости, учёт, сети исходящих адресов. Контейнер
AmneziaWG (свой или поставленный не панелью) — вход: сервер, его порт и страж (своя маленькая таблица nft): трафик
клиентов — только маршрутизатору.

Связь — внутренняя сеть Docker `config.LINK_NAME` вида **macvlan** (Internal, родитель — пустой интерфейс, который делает
сам Docker): обычный «мост» Docker трафик клиентов с чужими адресами отправителя не пропускает на Docker 24 и 26 и везде,
где загружен br_netfilter; «мост» без пометки «внутренний» Docker делает главной дорогой маршрутизатора (шлюз выбирается
по имени сети) и не пропускает на 28.5 и 29 с br_netfilter. macvlan прошла все 12 сочетаний (Docker 24.0–29.10,
br_netfilter есть и нет, ufw; стенд audit-tmp-127-link, прогон 47296825513), выхода наружу у неё нет вовсе.

Адреса в сети связи — постоянные (`layout`): шлюз (Docker держит его за собой), маршрутизатор, вход AmneziaWG, вход
WireGuard (этап 2.2) и **адрес готовности**: вход отдаёт трафик клиентов только на него, а маршрутизатор ставит его себе
только после своих правил (`router.sh`, панель — после удачного применения). Внутри контейнера настройки ядра только для
чтения (стенд: на всех версиях), поэтому «включить пересылку после правил» скрипт маршрутизатора не может — адрес
готовности делает то же самое: нет правил — нет адреса — трафику некуда идти. Docker его не отдаст никому
(AuxiliaryAddresses при создании сети).

Запасной способ (решение владельца 2026-12-04): где ядро хоста не умеет macvlan (OpenVZ, LXC), связь кладёт сама панель
(`ensure_veth`): в маршрутизаторе — мост `VETH_NAME` с адресом маршрутизатора (и адресом готовности — после правил), к нему
— по паре veth от каждого входа (порт `awlp<вход>`, у входа его конец — `VETH_NAME` со своим постоянным адресом). Так
входов сколько угодно, а у маршрутизатора по-прежнему один интерфейс связи — `c_link`, DNS на сервере, посредник и очереди
скорости на нём (решение владельца 2026-12-06 02:10: мост, сразу на любое число входов; будут и другие протоколы). Docker
пару не помнит: перезапуск входа уносит его пару (конец пропадает вместе с сетью контейнера, а с ним и порт), перезапуск
маршрутизатора — мост и все порты, и панель кладёт их заново в начале прохода — раньше стража и адреса готовности. После
перезагрузки до панели связи нет: router.sh не ставит адреса готовности, страж входа закрыт — клиенты ждут панель, а не идут
мимо. Вид связи и подсеть — отметка панели `LINK_MARK`. До этапа 2.2 пара была одна, прямо между маршрутизатором и входом
AmneziaWG: такой конец в маршрутизаторе панель убирает и кладёт мост — один раз, клиенты переподключаются."""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import subprocess
import sys
import types
import urllib.parse

from . import config
from .i18n import Msg

log = logging.getLogger("awgr.routernet")

# папка маршрутизатора внутри его контейнера (том Docker ROUTER_VOLUME): файлы «до панели», маршруты к клиентам
ROUTER_DIR = "/opt/awgr"
ROUTER_VOLUME = "awgr-router"
ROUTER_HOLD = f"{ROUTER_DIR}/awgr-hold.nft"
ROUTER_HOLD6 = f"{ROUTER_DIR}/awgr-hold6.nft"
ROUTER_ROUTES = f"{ROUTER_DIR}/routes"
# имя интерфейса связи в файлах, которые применяет сам контейнер (router.sh, start.sh входа): Docker даёт интерфейсам
# имена eth0… по порядку подключения, и после перезапуска они меняются местами (П34) — скрипт подставляет настоящее
LINK_TOKEN = "@LINK@"
# страж входа: файл рядом с конфигом сервера (свой контейнер применяет его в start.sh до awg-quick up)
GUARD_NAME = "awgr-guard-{iface}.nft"
GUARD6_NAME = "awgr-guard6-{iface}.nft"
GUARD_TABLE = "awgr_guard"
GUARD_RT = 7000                 # таблица и приоритет ip rule стража во входе: «от клиентов — на адрес готовности»
# запасной способ связи (мост и пары veth от панели): имя моста в маршрутизаторе и конца пары во входе — не eth* (их имена
# даёт Docker) и не awgr* (туннели выходов: строки nftgen «oifname awgr*» сочли бы связь выходом)
VETH_NAME = "awlink0"
# порт моста — конец пары входа в маршрутизаторе: awlp<вход> (awlpawg, awlpwg, …), не больше 15 знаков
PORT_PREFIX = "awlp"
# недоделанные концы оборванной укладки: имена по номеру процесса входа (awlr — уходит в маршрутизатор, awli — во вход)
_TMP_RE = r"awl[ri]\d+"
# вид связи («macvlan» или «veth») и её подсеть — отметка панели: подсеть пары veth не держит ни одна сеть Docker
LINK_MARK = os.path.join(config.DATA_DIR, "link.json")
_probe: dict = {}                # проверка macvlan — один раз на запуск панели
# подсети связи: первая свободная. /28: шлюз, маршрутизатор, вход AmneziaWG, вход WireGuard, будущие входы, готовность
# у кого связь уже есть, у того она та же (кандидаты дописываются в конец): подсетей клиентов уже две, этап 2.4 добавит третью
# — и сети Docker на первых местах не должны оставлять связь без подсети (проверка Ц, Ц1-03)
LINK_CANDIDATES = ("10.255.255.240/28", "10.255.254.240/28", "10.255.253.240/28", "172.31.255.240/28",
                   "192.168.255.240/28", "10.255.252.240/28", "10.255.251.240/28", "172.31.254.240/28",
                   "192.168.254.240/28")


def layout(subnet: str) -> dict:
    """Постоянные адреса в сети связи по её подсети /28."""
    net = ipaddress.ip_network(subnet, strict=False)
    if net.version != 4 or net.prefixlen > 28:
        raise ValueError(f"link subnet {subnet}: an IPv4 /28 or larger is needed")
    a = net.network_address
    return {"subnet": str(net), "prefix": net.prefixlen, "gateway": str(a + 1), "router": str(a + 2),
            "awg": str(a + 3), "wg": str(a + 4), "socks": str(a + 5), "ready": str(a + 14)}


def pick_subnet(busy) -> str:
    """Первая подсеть связи, которая ни с чем не пересекается (подсети клиентов, сети Docker и интерфейсов хоста)."""
    nets = []
    for b in busy:
        try:
            nets.append(ipaddress.ip_network(str(b), strict=False))
        except ValueError:
            continue
    for c in LINK_CANDIDATES:
        n = ipaddress.ip_network(c)
        if not any(n.version == b.version and n.overlaps(b) for b in nets):
            return c
    raise RuntimeError("no free subnet for the link network")


def link_ours(info: dict | None) -> bool:
    """Сеть Docker с именем связи сделала панель (её метка, create_body). Чужую с тем же именем не занимать и не удалять: связь на чужом
    мосту не работала с непонятной ошибкой Docker, а удаление панели, откат и переход на пару veth стирали сеть человека — его контейнеры
    оставались без сети (Я1б.14)."""
    return ((info or {}).get("Labels") or {}).get("awg-router") == "link"


def link_from_info(info: dict) -> dict | None:
    """Сеть связи по ответу Docker (`GET /networks/<имя>`): адреса, вид сети. Не та сеть — None."""
    if not link_ours(info):
        return None
    for c in ((info.get("IPAM") or {}).get("Config") or []):
        try:
            lay = layout(str(c.get("Subnet") or ""))
        except ValueError:
            continue
        aux = c.get("AuxiliaryAddresses") or {}
        if aux.get("ready") and aux["ready"] != lay["ready"]:
            continue
        return {**lay, "driver": info.get("Driver") or "", "internal": bool(info.get("Internal")),
                "id": info.get("Id") or ""}
    return None


def create_body(subnet: str) -> dict:
    """Тело `POST /networks/create` сети связи: macvlan, внутренняя (без шлюза наружу), адрес готовности зарезервирован."""
    lay = layout(subnet)
    return {"Name": config.LINK_NAME, "Driver": "macvlan", "Internal": True, "CheckDuplicate": True,
            "IPAM": {"Driver": "default", "Config": [{"Subnet": lay["subnet"], "Gateway": lay["gateway"],
                                                       "AuxiliaryAddresses": {"ready": lay["ready"]}}]},
            "Labels": {"awg-router": "link"}}


def router_body(image: str, lay: dict) -> dict:
    """Тело `POST /containers/create` маршрутизатора. Сеть bridge — его дорога в интернет («Напрямую»); связь
    подключается после создания с постоянным адресом. NET_ADMIN — свои правила, маршруты и адрес готовности. Пересылка и
    мягкая проверка обратного пути — настройками Docker при создании (внутри контейнера они только для чтения): адрес
    готовности, а не выключенная пересылка, держит трафик до правил. Образ — один на всё (этап 2.5): точка входа своя,
    проверки здоровья нет (Docker наследует её от образа в каждый контейнер, который её не отключил)."""
    return {
        "Image": image,
        "Entrypoint": ["dumb-init", "/opt/amnezia/router.sh"], "Cmd": [], "Healthcheck": {"Test": ["NONE"]},
        "Env": [f"AWGR_LINK_IP={lay['router']}", f"AWGR_READY_IP={lay['ready']}", f"AWGR_LINK_PREFIX={lay['prefix']}"],
        "Labels": {"awg-router": "router"},
        "HostConfig": {
            "RestartPolicy": {"Name": "always"}, "CapAdd": ["NET_ADMIN"], "LogConfig": {"Type": "none"},
            "Sysctls": {"net.ipv4.ip_forward": "1", "net.ipv4.conf.all.src_valid_mark": "1",
                        "net.ipv4.conf.all.rp_filter": "2", "net.ipv4.conf.default.rp_filter": "2"},
            "Mounts": [{"Type": "volume", "Source": ROUTER_VOLUME, "Target": ROUTER_DIR}],
            "NetworkMode": "bridge",
        },
    }


def connect_body(name: str, ip: str) -> dict:
    return {"Container": name, "EndpointConfig": {"IPAMConfig": {"IPv4Address": ip}}}


def link_ip_of(info: dict) -> str | None:
    """Адрес контейнера в сети связи по `docker inspect`: None — не подключён. У работающего — выданный, а не заказанный (Я1б.09): Docker,
    отказав в подключении (адрес занят), заказ запоминает (до 29-й версии), и панель считала вход подключённым, пока его не перезапустят
    — его клиенты без связи, а шапка «Работает». У стоящего и между перезапусками выданного нет — заказанный: его Docker даст при запуске."""
    nw = ((info.get("NetworkSettings") or {}).get("Networks") or {}).get(config.LINK_NAME)
    if not nw:
        return None
    st = info.get("State") or {}
    want = None if st.get("Pid") else (nw.get("IPAMConfig") or {}).get("IPv4Address")
    return want or nw.get("IPAddress") or None


def iface_of(addr_json: str, ip: str) -> str | None:
    """Имя интерфейса с адресом ip по выводу `ip -j -4 addr` в сети контейнера (имена eth* меняются, П34)."""
    return link_of(addr_json, ip)[0]


def link_of(addr_json: str, ip: str) -> tuple[str | None, int | None]:
    """(имя, номер) интерфейса с адресом ip по выводу `ip -j -4 addr`: номер другой — интерфейс тот же по имени, но новый
    (пару veth панель положила заново, и маршруты стража на прежнем пропали вместе с ним)."""
    try:
        for x in json.loads(addr_json or "[]"):
            for a in x.get("addr_info") or []:
                if a.get("family") == "inet" and a.get("local") == ip:
                    return x.get("ifname"), x.get("ifindex")
    except (ValueError, TypeError, AttributeError):
        pass
    return None, None


# --------------------------------------------------------------------------------- вид связи
PROBE_TRIES = 3


def _probe_once(n: int) -> bool:
    from . import system
    tag = f"{n}{os.getpid() % 10000}"
    d, m = f"awmvd{tag}", f"awmvm{tag}"          # своё имя у каждой попытки: занятое имя — не «ядро не умеет» (Ф1б-01)
    try:
        system.run(["ip", "link", "del", d], check=False, timeout=10)
        return system.run(["ip", "link", "add", d, "type", "dummy"], check=False, timeout=10).returncode == 0 and \
            system.run(["ip", "link", "add", "link", d, "name", m, "type", "macvlan", "mode", "bridge"],
                       check=False, timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False
    finally:
        try:
            system.run(["ip", "link", "del", d], check=False, timeout=10)        # macvlan уходит вместе с родителем
        except (OSError, subprocess.TimeoutExpired):
            pass


def macvlan_ok() -> bool:
    """Умеет ли ядро хоста macvlan: пустой интерфейс и macvlan на нём в сети панели (она в сети хоста — как сделал бы сам
    Docker), сразу удалить. OpenVZ и LXC часто не умеют: модуль не загрузить изнутри. Один раз на запуск панели — до
    PROBE_TRIES попыток: одна неудача (занятое имя, тайм-аут под нагрузкой) иначе переводила связь на пару veth до
    следующего запуска панели, с обрывом у всех (проверка Ф, Ф1б-01)."""
    if "ok" not in _probe:
        import time
        ok = False
        for n in range(PROBE_TRIES):
            if _probe_once(n):
                ok = True
                break
            time.sleep(0.5)
        _probe["ok"], _probe["failed"] = ok, not ok       # «нет» — от своей неудачной попытки
        if not ok:
            log.warning("macvlan is not available here: the link is a veth pair made by the panel")
    return _probe["ok"]


def link_mark() -> dict:
    """Отметка вида связи: {"kind": "macvlan" | "veth", "subnet": …}; нет или испорчена — {}."""
    try:
        with open(LINK_MARK) as f:
            got = json.load(f)
        return got if isinstance(got, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_mark(kind: str, subnet: str) -> None:
    if link_mark() == {"kind": kind, "subnet": subnet}:
        return
    tmp = LINK_MARK + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"kind": kind, "subnet": subnet}, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, LINK_MARK)


# --------------------------------------------------------------------------------- Docker
def ensure_link(busy=()) -> dict:
    """Связь входа и маршрутизатора → её адреса (layout) с видом в "driver". busy — подсети клиентов всех входов (список или
    функция: спрашивается, только когда подсеть связи выбирается или сверяется). Ядро умеет macvlan — сеть Docker: есть — её
    адреса; нет — создать (подсеть — первая свободная). Не умеет (OpenVZ, LXC) — запасной способ, пара veth от панели
    (ensure_veth): подсеть — из отметки или первая свободная; сеть Docker с этим именем, оставшаяся от macvlan, убирается
    (контейнер, подключённый к сети, которую ядро не может сделать, Docker не запустит). "from" — прежний вид связи, если
    он сменился (router_target убирает концы прежней пары)."""
    from . import system
    q = urllib.parse.quote(config.LINK_NAME)
    info = system.docker_get(f"/networks/{q}")      # Docker ответил ошибкой — не «сети нет»: вторую не создавать (Я1б.03)
    was = link_mark().get("kind")
    taken = busy

    def busy() -> list:
        return list(taken() if callable(taken) else taken)

    def docker_nets() -> list:
        try:
            return list(system.docker_nets()[0])
        except Exception:  # noqa: BLE001
            return []
    ok = macvlan_ok()
    if not ok and _probe.get("failed") and info and info.get("Driver") == "macvlan" and info.get("Containers"):
        # сеть связи macvlan, к которой подключены работающие контейнеры, — сама доказательство: ядро macvlan умеет, а
        # пробный интерфейс не вышел по другой причине (занятое имя, тайм-аут под нагрузкой). Не ломать работающую связь
        # (Ф1б-01). Ответ, заданный снаружи без попытки (сетевой тест перехода на пару veth), — как есть
        log.warning("macvlan probe failed, but the link network works: macvlan stays")
        _probe["ok"] = ok = True
    if ok:
        lay = link_from_info(info or {})
        if not lay:
            if info:
                raise system.SysError(Msg("sys.link_foreign", name=config.LINK_NAME))
            subnet = pick_subnet(busy() + docker_nets())
            system.docker_api("POST", "/networks/create", body=create_body(subnet))
            log.info("link network %s created: %s", config.LINK_NAME, subnet)
            lay = link_from_info(system.docker_get(f"/networks/{q}") or {}) or \
                {**layout(subnet), "driver": "macvlan", "internal": True, "id": ""}
        _save_mark("macvlan", lay["subnet"])
        return {**lay, **({"from": was} if was and was != "macvlan" else {})}
    if not link_ours(info):
        info = None                         # чужая сеть с этим именем паре veth не мешает — пусть живёт
    if info:
        drop_docker_link(info)
    nets = [n for n in docker_nets() if not (info and _same(n, info))]
    mark = link_mark()
    subnet = mark.get("subnet") if mark.get("kind") == "veth" else None
    try:
        lay = layout(subnet) if subnet else None
        if lay and any(ipaddress.ip_network(lay["subnet"]).overlaps(ipaddress.ip_network(str(b), strict=False))
                       for b in busy() + list(nets)):
            lay = None                      # подсеть заняли (новая сеть Docker, другая подсеть клиентов) — другую
    except ValueError:
        lay = None
    lay = lay or layout(pick_subnet(busy() + list(nets)))
    _save_mark("veth", lay["subnet"])
    return {**lay, "driver": "veth", "internal": True, "id": "",
            **({"from": was} if was and was != "veth" else {})}


def _same(net: str, info: dict) -> bool:
    return any(str(c.get("Subnet")) == str(net) for c in ((info.get("IPAM") or {}).get("Config") or []))


def link_members(info: dict) -> list[str]:
    """Все контейнеры в сети связи — и остановленные (проверка Ф, Ф2-02): Docker перечисляет в самой сети (`Containers`)
    только работающие, а остановленный, оставшийся записанным в удалённой сети, больше не запускается («network … not
    found») — вход, остановленный на время отката, удаления или перехода в режим хоста, и прежний контейнер, оставленный
    «на всякий случай» (`-moved-`, `-prev-`)."""
    from . import system
    ids = list(info.get("Containers") or {})
    flt = urllib.parse.quote(json.dumps({"network": [config.LINK_NAME]}))
    try:
        got = system.docker_get(f"/containers/json?all=1&filters={flt}")
        for c in got if isinstance(got, list) else []:
            if isinstance(c, dict) and c.get("Id") and c["Id"] not in ids:
                ids.append(c["Id"])
    except (system.SysError, OSError) as e:
        log.info("link network: containers: %s", e)
    return ids


def drop_docker_link(info: dict, why: str = "the link is a veth pair now") -> None:
    """Убрать сеть связи Docker (переход на пару veth; устройство снимается — dismantle): сначала отключить контейнеры,
    и остановленные."""
    from . import system
    q = urllib.parse.quote(config.LINK_NAME)
    for cid in link_members(info):
        try:
            system.docker_api("POST", f"/networks/{q}/disconnect", body={"Container": cid, "Force": True})
        except system.SysError as e:
            log.info("link network: disconnect %s: %s", cid[:12], e)
    try:
        system.docker_api("DELETE", f"/networks/{q}")
        log.warning("link network %s removed: %s", config.LINK_NAME, why)
    except system.SysError as e:
        log.info("link network: %s", e)


def _in(pid) -> list:
    return ["nsenter", "-t", str(pid), "-n", "--"] if pid else []


def _links(ns: list) -> dict:
    """Интерфейсы сети: имя → {"kind": вид (bridge, veth, …), "master": мост, к которому подключён}."""
    from . import system
    p = system.run([*ns, "ip", "-d", "-j", "link", "show"], check=False, timeout=10)
    out = {}
    try:
        for x in json.loads(p.stdout or "[]"):
            if x.get("ifname"):
                out[x["ifname"]] = {"kind": (x.get("linkinfo") or {}).get("info_kind") or "",
                                    "master": x.get("master") or ""}
    except (ValueError, TypeError, AttributeError):
        pass
    return out


def _drop(ns: list, pattern: str) -> None:
    """Интерфейсы сети, чьё имя целиком подходит под pattern, — прочь (конец пары уносит и второй, где бы он ни был)."""
    from . import system
    for name in _links(ns):
        if re.fullmatch(pattern, name):
            system.run([*ns, "ip", "link", "del", name], check=False, timeout=10)


def port_name(key: str) -> str:
    """Порт моста в маршрутизаторе — конец пары входа key ("awg", "wg", …)."""
    return f"{PORT_PREFIX}{key}"[:15]


def _drop_ends(router_pid, input_pid, key: str) -> None:
    """Прежние и недоделанные концы пары одного входа — прочь: его порт в маршрутизаторе, его конец во входе и
    недоделанные (awlr<n>, awli<n>) во всех трёх сетях. Имя недоделанного конца — по номеру процесса, и оборванная попытка
    (вход упал между двумя переносами) оставляет его там, где следующая не ищет: один конец уже в маршрутизаторе, второй —
    в сети панели. Пока такой конец есть, новую пару с тем же именем туда не перенести («File exists») — связи не было бы до
    перезапуска маршрутизатора (стенд части 2б этапа 2.1). Мост и порты других входов не трогаются."""
    _drop([], _TMP_RE)
    if router_pid:
        _drop(_in(router_pid), f"{re.escape(port_name(key))}|{_TMP_RE}")
    if input_pid:
        _drop(_in(input_pid), f"{re.escape(VETH_NAME)}|{_TMP_RE}")


def _bridge_mac() -> str:
    """Свой адрес оборудования моста (местный, случайный): без него мост берёт наименьший адрес своих портов и меняет его,
    когда порт приходит или уходит, — входы слали бы трафик клиентов на прежний адрес, пока не спросят заново."""
    b = bytearray(os.urandom(6))
    b[0] = (b[0] & 0xFE) | 0x02
    return ":".join(f"{x:02x}" for x in b)


def ensure_bridge(lay: dict, router_pid: int) -> bool:
    """Мост связи в маршрутизаторе (запасной способ): VETH_NAME вида bridge с адресом маршрутизатора. Есть — ничего.
    Нет (маршрутизатор перезапущен: мост ушёл вместе с его сетью) — заново. На его месте конец пары прежнего вида (до этапа
    2.2: одна пара прямо между маршрутизатором и входом AmneziaWG) или порты без моста — прочь, один раз: связь ляжет
    мостом, клиенты переподключатся. Адрес готовности на мост ставит не он — панель после правил (_router_ready).
    → True, если мост сделан заново (пары всех входов — тоже заново)."""
    from . import system
    ns = _in(router_pid)
    # br_netfilter (Docker и файрвол Proxmox грузят его сами, и позже панели — потому каждый проход): с ним пакет, который лимит
    # отдачи вернул из ifb на мост, сеть маршрутизатора не пропускала — VPN не было ни у кого из клиентов (Ч2б.04). Правилам
    # маршрутизатора он не нужен: они на L3. Модуля нет — нет и ключей (-e)
    system.run([*ns, "sysctl", "-e", "-qw", *(f"net.bridge.bridge-nf-call-{k}=0" for k in ("iptables", "ip6tables", "arptables"))],
               check=False, timeout=10)
    links = _links(ns)
    p = system.run([*ns, "ip", "-j", "-4", "addr"], check=False, timeout=10)
    if (links.get(VETH_NAME) or {}).get("kind") == "bridge" and iface_of(p.stdout, lay["router"]) == VETH_NAME:
        return False
    for name in links:
        if name == VETH_NAME or name.startswith(PORT_PREFIX) or re.fullmatch(_TMP_RE, name):
            system.run([*ns, "ip", "link", "del", name], check=False, timeout=10)
    system.run([*ns, "ip", "link", "add", VETH_NAME, "address", _bridge_mac(), "type", "bridge"], timeout=10)
    try:
        system.run([*ns, "ip", "addr", "add", f"{lay['router']}/{lay['prefix']}", "dev", VETH_NAME], timeout=10)
        system.run([*ns, "ip", "link", "set", VETH_NAME, "up"], timeout=10)
    except Exception:
        system.run([*ns, "ip", "link", "del", VETH_NAME], check=False, timeout=10)
        raise
    log.info("link: bridge %s in %s", VETH_NAME, config.ROUTER_NAME)
    return True


def ensure_veth(lay: dict, router_pid: int, input_pid: int, key: str = "awg") -> bool:
    """Запасной способ связи для одного входа (key — "awg", "wg", …; его постоянный адрес — lay[key]): мост в
    маршрутизаторе (ensure_bridge) и пара veth — порт port_name(key) в мосту, конец VETH_NAME с адресом входа во входе. Всё на
    месте — ничего. Нет моста, порта или конца (перезапустился маршрутизатор или вход: конец пропал вместе с его сетью, а с
    ним и второй) — пара заново; прежние и недоделанные концы этого входа (_drop_ends) — прочь. Звать раньше стража и адреса
    готовности (начало прохода: router_target, вход WireGuard — сразу после его запуска). → True, если пара положена заново."""
    from . import system
    made = ensure_bridge(lay, router_pid)
    rns, ins = _in(router_pid), _in(input_pid)
    port, ip = port_name(key), lay[key]
    if not made and (_links(rns).get(port) or {}).get("master") == VETH_NAME:
        p = system.run([*ins, "ip", "-j", "-4", "addr"], check=False, timeout=10)
        if iface_of(p.stdout, ip) == VETH_NAME:
            return False
    _drop_ends(router_pid, input_pid, key)
    a, b = f"awlr{input_pid % 100000}", f"awli{input_pid % 100000}"
    system.run(["ip", "link", "add", a, "type", "veth", "peer", "name", b], timeout=10)
    try:
        system.run(["ip", "link", "set", a, "netns", str(router_pid)], timeout=10)
        system.run(["ip", "link", "set", b, "netns", str(input_pid)], timeout=10)
        system.run([*rns, "ip", "link", "set", a, "name", port], timeout=10)
        system.run([*rns, "ip", "link", "set", port, "master", VETH_NAME], timeout=10)
        system.run([*rns, "ip", "link", "set", port, "up"], timeout=10)
        system.run([*ins, "ip", "link", "set", b, "name", VETH_NAME], timeout=10)
        system.run([*ins, "ip", "addr", "add", f"{ip}/{lay['prefix']}", "dev", VETH_NAME], timeout=10)
        system.run([*ins, "ip", "link", "set", VETH_NAME, "up"], timeout=10)
    except Exception:
        _drop_ends(router_pid, input_pid, key)
        raise
    # у входа новый адрес оборудования: маршрутизатор, помнящий прежний, слал бы ответы клиентам в никуда, пока не спросит
    system.run([*rns, "ip", "neigh", "flush", "to", ip], check=False, timeout=10)
    log.info("link: veth pair between the bridge of %s and the input %s", config.ROUTER_NAME, key)
    return True


def drop_veth(pids) -> None:
    """Запасной способ связи — прочь (переход обратно на macvlan: Docker даст интерфейсам те же адреса): мост и порты в
    маршрутизаторе, концы во входах, недоделанные — везде. Порт уносит с собой конец входа, даже если сам вход не назван."""
    _drop([], _TMP_RE)
    for pid in pids:
        if pid:
            _drop(_in(pid), f"{re.escape(VETH_NAME)}|{re.escape(PORT_PREFIX)}\\w+|{_TMP_RE}")


def ensure_router(lay: dict, image: str | None = None) -> dict:
    """Контейнер маршрутизатора: нет — создать и запустить; стоит — запустить; не подключён к связи — подключить.
    → его `docker inspect`."""
    from . import system
    name = urllib.parse.quote(config.ROUTER_NAME)
    info = system.docker_get(f"/containers/{name}/json")
    if not info:
        img = image or config.ROUTER_IMAGE
        if not system.docker_get(f"/images/{urllib.parse.quote(img)}/json"):
            raise system.SysError(Msg("sys.router_no_image", image=img))
        try:
            system.docker_api("POST", f"/containers/create?name={name}", body=router_body(img, lay), timeout=60)
            log.info("router container %s created", config.ROUTER_NAME)
        except system.SysError as e:
            # создал кто-то другой в ту же секунду (установщик и проход прежней панели при обновлении) — тот же контейнер
            if "HTTP 409" not in str(e):
                raise
        info = system.docker_get(f"/containers/{name}/json") or {}
    if lay.get("driver") != "veth" and link_ip_of(info) != lay["router"]:
        connect(config.ROUTER_NAME, lay["router"], info)
    nets = (info.get("NetworkSettings") or {}).get("Networks")
    if isinstance(nets, dict) and "bridge" not in nets:
        # его дорога в интернет (router_body): отключили уборкой сетей (Portainer, чужой скрипт) — без неё интернета нет ни у кого, а
        # панель была зелёной и не чинила (Я1б.06). Маршрут по умолчанию Docker ставит сам
        system.docker_api("POST", "/networks/bridge/connect", body={"Container": config.ROUTER_NAME})
        log.warning("router container %s had lost its network bridge: connected again", config.ROUTER_NAME)
    if not (info.get("State") or {}).get("Running"):
        system.docker_api("POST", f"/containers/{name}/start", timeout=60)
    return system.docker_get(f"/containers/{name}/json") or {}


def connect(name: str, ip: str, info: dict | None = None) -> None:
    """Подключить контейнер к связи с постоянным адресом (подключён с другим — переподключить). Docker помнит это
    подключение и сам восстанавливает его при каждом запуске контейнера — после перезагрузки связь есть и без панели. Записан, но без
    адреса (Docker отказал в прошлый раз) — просто подключить: отключить такого Docker отказывается («is not connected», 500)."""
    from . import system
    if info is None:
        info = system.docker_get(f"/containers/{urllib.parse.quote(name)}/json") or {}
    cur = link_ip_of(info)
    if cur == ip:
        return
    q = urllib.parse.quote(config.LINK_NAME)
    if cur:
        system.docker_api("POST", f"/networks/{q}/disconnect", body={"Container": name, "Force": True})
    system.docker_api("POST", f"/networks/{q}/connect", body=connect_body(name, ip))


# --------------------------------------------------------------------------------- страж входа
def reachable(addrs, addr_json: str | None, skip=()) -> list[str]:
    """Адреса из addrs, до которых вход достаёт своей сетью (`ip -j -4 addr` его сети: сеть какого-нибудь интерфейса, кроме
    skip, их содержит). Свой контейнер, в который установщик перенёс сервер контейнера приложения (этап 2.3, часть 5а),
    подключён и к сети AmneziaDNS приложения — DNS приложения ему по пути; в другой сети — нет (не вести туда клиентов)."""
    nets = []
    try:
        for x in json.loads(addr_json or "[]"):
            if x.get("ifname") in skip:
                continue
            for a in x.get("addr_info") or []:
                try:
                    nets.append(ipaddress.ip_network(f"{a.get('local')}/{a.get('prefixlen')}", strict=False))
                except (ValueError, TypeError):
                    pass
    except (ValueError, TypeError, AttributeError):
        return []
    out = []
    for d in addrs:
        try:
            ip = ipaddress.ip_address(d)
        except ValueError:
            continue
        if any(ip in n for n in nets if n.prefixlen < 32):
            out.append(str(ip))
    return sorted(set(out))


def guard_ruleset(server_iface: str, lay: dict, subnet: str, dns_to: str | None = None,
                  direct_dns=(), link: str = LINK_TOKEN, c2c: bool = False, input_ip: str | None = None,
                  nat_direct: bool = False) -> str:
    """Страж входа: маленькая неизменная защита в сети контейнера AmneziaWG. Трафик клиентов (с интерфейса сервера) —
    только в связь и только на адрес готовности маршрутизатора (`rt ip nexthop`): нет маршрутизатора или его правил —
    трафику некуда идти. Исключение — DNS приложения AmneziaVPN (direct_dns, порт 53: его вписывает своим клиентам
    приложение, а маршрутизатор не в его сети). dns_to — «DNS на сервере» включён: запросы клиентов к любому адресу на
    порт 53 — в DNS на сервере в маршрутизаторе (одна программа на клиентов всех протоколов, порт 53). Из связи — только
    ответы клиентам и новые соединения самого маршрутизатора (Я4б.15: выход SOCKS5 — прокси на устройстве клиента; клиенты других
    протоколов приходят оттуда со своими адресами — им по-прежнему нельзя). Размер сегментов TCP — по туннелю клиентов (Я4б.14): у
    компьютера за роутером-клиентом они по 1460, сервер слал такие же, а «пакет велик» вход отвечал своей сетью Docker — сайты
    «Напрямую», через SOCKS5 и по имени не открывались. И сами такие ответы — ошибки ICMP о соединениях клиентов — в сеть Docker
    входа не выходят (g_out, Я1а.10): хостинг видел бы, с каким сайтом говорят, а сайту с внутренним адресом они бесполезны; размер
    знает маршрутизатор (Engine._router_routes). Своя подмена адреса отправителя на «себя» раньше чужого NAT: правило MASQUERADE контейнера приложения (eth1) иначе подменило бы адрес клиента на адрес
    входа, и маршрутизатор не отличал бы клиентов. link — имя интерфейса связи или LINK_TOKEN (файл для start.sh).
    c2c — «Клиенты видят друг друга» (проверка Ф, Ф1-04): клиент к клиенту этого сервера — прямо во входе, мимо
    маршрутизатора (как до 1.27.0); выключено — отказ сразу. Из связи к клиентам — по-прежнему только ответы.
    input_ip — адрес этого входа в связи (по нему start.sh находит интерфейс связи): вход WireGuard — lay["wg"] (этап 2.2),
    по умолчанию — вход AmneziaWG. nat_direct — подмена адреса клиентов к DNS приложения здесь же (свой контейнер: его
    start.sh со стражем своего NAT не ставит, а у контейнера приложения подменяет его MASQUERADE; этап 2.3, часть 5а)."""
    w, ready = server_iface, lay["ready"]
    me = input_ip or lay["awg"]
    # первой: дальше — accept, до конца цепочки первый пакет соединения не доходит. Ядро только уменьшает
    fwd = ["\t\ttcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu",
           f'\t\tiifname "{w}" oifname "{w}" ip daddr {subnet} accept' if c2c else
           f'\t\tiifname "{w}" ip daddr {subnet} reject with icmp type admin-prohibited',
           f'\t\tiifname "{w}" oifname "{link}" rt ip nexthop {ready} accept']
    post = [f'\t\toifname "{link}" ip saddr {subnet} snat to ip saddr']
    if direct_dns:
        ds = ", ".join(sorted(set(direct_dns)))
        fwd.append(f'\t\tiifname "{w}" ip daddr {{ {ds} }} meta l4proto {{ tcp, udp }} th dport 53 accept')
        if nat_direct:
            post.append(f'\t\toifname != "{link}" ip saddr {subnet} ip daddr {{ {ds} }} meta l4proto {{ tcp, udp }} '
                        'th dport 53 masquerade')
    fwd += [f'\t\tiifname "{w}" reject with icmp type admin-prohibited',
            f'\t\tiifname "{link}" oifname "{w}" ct state established,related accept',
            f'\t\tiifname "{link}" oifname "{w}" ip saddr {lay["router"]} ct state new accept',
            f'\t\tiifname "{link}" drop']
    icmp = f'\t\toifname != {{ "{link}", "{w}" }} meta l4proto icmp'
    dns = ""
    if dns_to:
        dns = ("\tchain g_dns {\n\t\ttype nat hook prerouting priority dstnat - 1; policy accept;\n"
               f'\t\tiifname "{w}" meta l4proto {{ tcp, udp }} th dport 53 dnat to {dns_to}:53\n\t}}\n')
    T = GUARD_TABLE
    return (f"# awgr-guard iface={w} input={me} ready={ready} subnet={subnet} table={GUARD_RT}"
            f"{' direct=' + ','.join(sorted(set(direct_dns))) if direct_dns else ''}{' c2c=1' if c2c else ''}\n"
            f"table ip {T}\ndelete table ip {T}\ntable ip {T} {{\n"
            "\tchain g_forward {\n\t\ttype filter hook forward priority filter - 2; policy accept;\n"
            + "\n".join(fwd) + "\n\t}\n"
            "\tchain g_input {\n\t\ttype filter hook input priority filter - 2; policy accept;\n"
            f'\t\tiifname "{link}" ct state established,related accept\n'
            f'\t\tiifname "{link}" drop\n\t}}\n'
            "\tchain g_out {\n\t\ttype filter hook output priority filter - 2; policy accept;\n"
            # записи нет (вход перезапускали, а сайт ещё шлёт): первый такой пакет новое ядро числит начатым сайтом, другие — ничьим
            + "".join(f"{icmp} {x} drop\n" for x in (f"ct original ip saddr {subnet}", f"ct original ip daddr {subnet}", "ct state invalid")) + "\t}\n"
            "\tchain g_post {\n\t\ttype nat hook postrouting priority srcnat - 10; policy accept;\n"
            + "\n".join(post) + "\n\t}\n"
            + dns + "}\n")


def closed_ruleset(server_iface: str) -> str:
    """Закрытый страж (как у start.sh, когда связи нет): трафик клиентов — отказ, ни в связь, ни мимо неё."""
    T = GUARD_TABLE
    return (f"table ip {T}\ndelete table ip {T}\ntable ip {T} {{\n"
            "\tchain g_forward {\n\t\ttype filter hook forward priority filter - 2; policy accept;\n"
            f'\t\tiifname "{server_iface}" reject with icmp type admin-prohibited\n\t}}\n}}\n')


def guard_standing(srv) -> bool:
    """Есть ли во входе страж (любой: настоящий или закрытый)."""
    return srv.ns(["nft", "list", "table", "ip", GUARD_TABLE], check=False).returncode == 0


def guard_way(srv, link: str, ready: str, fam: str = "ip", table: str = GUARD_TABLE) -> bool | None:
    """Чей страж стоит во входе **сейчас**: None — никакого, True — настоящий (в нём строка «в связь на адрес готовности»), False —
    закрытый. Стража ставят двое — start.sh входа и проход панели, — и порядка между ними нет: «таблица есть» закрытого, который
    лёг поверх настоящего, не отличало, и VPN не было ни у кого, а панель была зелёной (Щ4.08)."""
    p = srv.ns(["nft", "list", "table", fam, table], check=False)
    if p.returncode != 0:
        return None
    return f'oifname "{link}" rt ip nexthop {ready} accept' in (p.stdout or "")


def close_input(srv) -> bool:
    """«Не можешь поставить настоящего стража — закрытый» (проверка Ф, Ф1-01): вход работает, а стража в нём нет никакого
    (маршрутизатор не встал, страж не применился) — трафик клиентов в отказ. Без этого контейнер, поставленный не
    панелью, вёл бы клиентов своим NAT мимо маршрутизатора, едва откроются ворота его порта. Стоящий страж не трогать: он и так
    ведёт только на адрес готовности. → True, если закрыт сейчас."""
    try:
        if guard_standing(srv):
            return False
        srv.ns(["nft", "-f", "-"], input=closed_ruleset(srv.iface), timeout=30)
    except Exception as e:  # noqa: BLE001
        log.warning("input %s: could not close it: %s", getattr(srv, "name", "?"), e)
        return False
    log.warning("input %s: no guard and no way to the router — clients are refused until there is", srv.name)
    return True


def guard6_ruleset(server_iface: str) -> str:
    """IPv6 клиентов во входе — отказ (правила панели только для IPv4; приложение сразу берёт IPv4)."""
    return (f"table ip6 {GUARD_TABLE}6\ndelete table ip6 {GUARD_TABLE}6\ntable ip6 {GUARD_TABLE}6 {{\n"
            "\tchain g_forward {\n\t\ttype filter hook forward priority filter - 2; policy accept;\n"
            f'\t\tiifname "{server_iface}" reject with icmpv6 type admin-prohibited\n\t}}\n}}\n')


# --------------------------------------------------------------------------------- страж входа SOCKS5 (этап 2.4, часть 3б)
SOCKS_GUARD_TABLE = "awgr_sguard"


def socks_guard_ruleset(lay: dict, subnet: str, dns_to: str | None = None, link: str = LINK_TOKEN) -> str:
    """Страж входа SOCKS5 (С26): у этого входа клиентов «за интерфейсом» нет — пользователей прокси представляет сама
    программа входа, привязывая свои сокеты к адресу пользователя (маршрут `local` на всю подсеть). Поэтому страж — на
    **исходящем** трафике самого входа (хук output): с адресов пользователей — только в связь и только на адрес готовности
    маршрутизатора (`rt ip nexthop`, маршрут — `socks_guard_routes`); в свою подсеть (пользователь к пользователю) — нет;
    всё остальное из входа (его собственный адрес, IPv6) — нет. Из связи — только ответы пользователям. dns_to — «DNS на
    сервере» включён: порт 53 с адресов пользователей — к общей программе DNS в маршрутизаторе (как guard_dns других
    входов; программа входа и так спрашивает её, страж держит это и при неверном файле настроек). Таблица inet — правило
    «готово к IPv6»: IPv6 закрыт здесь же одной строкой, а не отдельной таблицей. Программа входа без стража не
    запускается (socksstart), а порт панель отдаёт ей только после стража (Engine._sync_socks_port)."""
    ready, me = lay["ready"], lay["socks"]
    T = SOCKS_GUARD_TABLE
    # drop, а не reject: ответ отказа на исходящий пакет входа адресован его же адресу (пользователя) и прошёл бы этой
    # же цепочкой — сам попал бы под отказ. Отброшенный здесь UDP получает EPERM сразу, TCP — ждёт срока программы
    # (CONNECT_SECS); сама программа в такие места и не идёт (отказ 0x02 и 0x08 до сокета) — страж держит её ошибку
    out = ["\t\tmeta nfproto ipv6 drop",
           f"\t\tip daddr {subnet} drop",
           f'\t\tip saddr {subnet} oifname "{link}" rt ip nexthop {ready} accept',
           "\t\tdrop"]
    inp = [f'\t\tiifname "{link}" ip daddr {subnet} ct state established,related accept',
           "\t\tdrop"]
    dns = ""
    if dns_to:
        dns = ("\tchain g_dns {\n\t\ttype nat hook output priority dstnat - 1; policy accept;\n"
               f"\t\tip saddr {subnet} meta l4proto {{ tcp, udp }} th dport 53 dnat ip to {dns_to}:53\n\t}}\n")
    return (f"# awgr-guard kind=socks input={me} ready={ready} subnet={subnet} table={GUARD_RT}\n"
            f"table inet {T}\ndelete table inet {T}\ntable inet {T} {{\n"
            "\tchain g_out {\n\t\ttype filter hook output priority filter - 2; policy accept;\n"
            + "\n".join(out) + "\n\t}\n"
            "\tchain g_in {\n\t\ttype filter hook input priority filter - 2; policy accept;\n"
            + "\n".join(inp) + "\n\t}\n" + dns + "}\n")


def socks_closed_ruleset() -> str:
    """Закрытый страж входа SOCKS5: из входа и в него — ничего (связи нет, страж не встал, файла стража нет)."""
    T = SOCKS_GUARD_TABLE
    return (f"table inet {T}\ndelete table inet {T}\ntable inet {T} {{\n"
            "\tchain g_out {\n\t\ttype filter hook output priority filter - 2; policy accept;\n"
            "\t\tdrop\n\t}\n"
            "\tchain g_in {\n\t\ttype filter hook input priority filter - 2; policy accept;\n"
            "\t\tdrop\n\t}\n}\n")


def socks_guard_routes(lay: dict, subnet: str, link: str) -> list[str]:
    """Команды `ip -batch` стража входа SOCKS5: адреса пользователей — свои (маршрут `local` на всю подсеть: программа
    привязывается к любому из них, добавление пользователя ядро не трогает — замер части 2), от них — в свою таблицу с
    единственной дорогой на адрес готовности."""
    return [f"rule del pref {GUARD_RT}",
            f"route flush table {GUARD_RT}",
            f"route replace local {subnet} dev lo table local",
            f"route replace default via {lay['ready']} dev {link} onlink table {GUARD_RT}",
            f"rule add pref {GUARD_RT} from {subnet} lookup {GUARD_RT}"]


GUARD_PREFS = 9                 # приоритеты ip rule стража: GUARD_RT, DNS приложения (до 7), клиент к клиенту (GUARD_C2C)
GUARD_C2C = GUARD_RT - 8


def guard_routes(server_iface: str, lay: dict, subnet: str, link: str, direct_dns=(), c2c: bool = False) -> list[str]:
    """Команды `ip -batch` стража: от клиентов — в свою таблицу с единственной дорогой на адрес готовности; адреса DNS
    приложения и (c2c) клиенты этого сервера — по основной таблице входа. Сначала убираются прежние (повторное
    применение)."""
    out = [f"rule del pref {GUARD_RT - i}" for i in range(0, GUARD_PREFS)]
    out += [f"route flush table {GUARD_RT}",
            f"route replace default via {lay['ready']} dev {link} onlink table {GUARD_RT}",
            f"rule add pref {GUARD_RT} from {subnet} iif {server_iface} lookup {GUARD_RT}"]
    for i, d in enumerate(sorted(set(direct_dns))[:7], start=1):
        out.append(f"rule add pref {GUARD_RT - i} to {d}/32 iif {server_iface} lookup main")
    if c2c:
        out.append(f"rule add pref {GUARD_C2C} to {subnet} iif {server_iface} lookup main")
    return out


def parse_guard_header(text: str) -> dict:
    """Первая строка файла стража («# awgr-guard ключ=значение …») — для start.sh и тестов."""
    first = (text or "").split("\n", 1)[0]
    if not first.startswith("# awgr-guard "):
        return {}
    return dict(kv.split("=", 1) for kv in first[len("# awgr-guard "):].split() if "=" in kv)


# --------------------------------------------------------------------------------- маршрутизатор
def restore_ruleset(link: str = LINK_TOKEN) -> str:
    """«Когда панель останавливают → Вернуть всё напрямую» (on_stop = restore): без панели всё должно идти напрямую — в
    маршрутизаторе это подмена адреса клиентов на его выходе в интернет, без правил панели. С «DNS на сервере» страж входа
    ведёт порт 53 клиентов к адресу маршрутизатора, а программы DNS без панели нет: имён у клиентов нет, и запросы дальше не
    уходят (владелец 2026-12-23: «ничего мимо правил никогда не уходит»). Подмена — всему, что уходит не
    в связь: интерфейса, откуда пришёл пакет, ядро до 5.7 здесь не помнит (nftgen.link_chains), а свой адрес на свой же — не подмена."""
    T = "awgr"
    return (f"table ip {T}\ndelete table ip {T}\ntable ip {T} {{\n"
            "\tchain c_postrouting {\n\t\ttype nat hook postrouting priority srcnat - 1; policy accept;\n"
            f'\t\toifname != {{ "{link}", "lo" }} masquerade\n\t}}\n}}\n')


def routes_text(routes) -> str:
    """Файл маршрутов к подсетям клиентов для router.sh: «подсеть адрес_входа [размер пакета]» построчно."""
    return "".join(" ".join(str(x) for x in r if x) + "\n" for r in routes)


# --------------------------------------------------------------------------------- установщик: обновление, откат, удаление
def router_refresh(image: str | None = None) -> bool:
    """Обновление (установщик, app.linkup): маршрутизатор на прежнем образе — прочь, ensure_router создаст его из нового.
    Том с правилами «до панели» остаётся: новый router.sh ставит их сразу, клиенты ждут секунды, а не панель. → True, если
    удалён."""
    from . import system
    q = urllib.parse.quote
    info = system.docker_get(f"/containers/{q(config.ROUTER_NAME)}/json")
    if not info:
        return False
    want = (system.docker_get(f"/images/{q(image or config.ROUTER_IMAGE)}/json") or {}).get("Id")
    if not want or info.get("Image") == want:
        return False
    tunnels_off(info)
    system.docker_api("DELETE", f"/containers/{q(config.ROUTER_NAME)}?force=1", timeout=60)
    log.info("router container %s removed: it is made again from the new image", config.ROUTER_NAME)
    return True


def present() -> bool:
    """Есть ли хоть что-то от устройства 1.27.0: контейнер маршрутизатора, сеть связи, отметка вида связи, вход WireGuard
    (этап 2.2: и он один — откат и удаление его убирают), вход SOCKS5 (этап 2.4, часть 3в: и он один — его открытый порт
    без панели не нужен никому)."""
    from . import system
    q = urllib.parse.quote
    if os.path.exists(LINK_MARK):
        return True
    try:
        return bool(system.docker_get(f"/containers/{q(config.ROUTER_NAME)}/json")
                    or link_ours(system.docker_get(f"/networks/{q(config.LINK_NAME)}"))
                    or system.docker_get(f"/containers/{q(config.WG_NAME)}/json")
                    or system.docker_get(f"/containers/{q(config.SOCKS_NAME)}/json"))
    except (system.SysError, OSError):
        return False                        # Docker не отвечает (или его нет): маршрутизатора не найти


def drop_tunnels(srv) -> None:
    """Туннели выходов (awgrN) — прочь по именам: их держит ядро, и новый движок (удаление, уход из режима) о них не знает.
    Выходы WireGuard — на WireGuard ядра и там, где сервер на amneziawg-go (этап 3.1, часть 4)."""
    p = srv.ns(["ip", "-j", "link", "show"], check=False)
    try:
        names = [x.get("ifname") or "" for x in json.loads(p.stdout or "[]")]
    except (ValueError, TypeError, AttributeError):
        return
    for n in names:
        if n.startswith(config.IFACE_PREFIX) and n[len(config.IFACE_PREFIX):].isdigit():
            srv.ns(["ip", "link", "del", n], check=False)


def near_rule(rule: dict) -> str | None:
    """Правило «к подсети клиентов — основная таблица» (приоритет RULE_PRIO_CLIENTS) из `ip -j rule` → чем его удалить («priority … to …
    lookup main»); None — не оно. Узнаётся по виду, а не по номеру: на сервере с тем же приоритетом может жить чужое правило — его
    панель стирала, а без «to» ещё и спотыкалась на нём, и выходы SOCKS5 не работали (Щ3.04)."""
    if rule.get("priority") != config.RULE_PRIO_CLIENTS or not rule.get("dst") or rule.get("dst") == "all" \
            or str(rule.get("table")) not in ("main", "254") or rule.get("src", "all") != "all" \
            or set(rule) - {"priority", "src", "dst", "dstlen", "table", "protocol"}:
        return None
    return f"priority {config.RULE_PRIO_CLIENTS} to {rule['dst']}/{rule.get('dstlen', 32)} lookup main"


def tunnels_off(info: dict) -> None:
    """Туннели выходов — прочь раньше самого маршрутизатора (info — его inspect), которого сейчас уберут силой: ловушка router.sh
    при этом не сработает. Его сеть переживает контейнер, пока в ней есть незакрытое соединение (~105 с), а с ней и сокет
    туннеля обратного выхода на хосте: новый туннель всё это время получал «порт занят» (Щ3.06)."""
    from . import system
    st = info.get("State") or {}
    if not st.get("Running") or not st.get("Pid"):
        return
    try:
        drop_tunnels(types.SimpleNamespace(ns=lambda cmd, **kw: system.run([*_in(st["Pid"]), *cmd], **{"timeout": 15, **kw})))
    except Exception as e:  # noqa: BLE001 — убирать маршрутизатор это не мешает: порт освободится сам, позже
        log.info("exit tunnels of the router before it goes: %s", e)


def clean_input(srv, keep=()) -> None:
    """Из сети входа — всё, что панель ставила туда до 1.27.0 (правила, учёт, «фильтр по DNS», IPv6, туннели выходов, их ip
    rule). Обновление с 1.26.0: у контейнера, поставленного не панелью, сеть та же (Engine._clean_input); откат и удаление
    — заодно, если панель 1.27.0 ещё не успела. Повторно — безвредно. keep — таблицы, которые только что поставили
    (откат: правила «до панели» прежнего вида уже на месте прежних)."""
    from . import nftgen
    for fam, tab in (("ip", config.NFT_TABLE), ("ip", nftgen.OLD_DOM_TABLE), ("ip", nftgen.ACCT_TABLE),
                     ("ip", nftgen.RACCT_TABLE), ("ip6", "awgr6")):
        if (fam, tab) not in keep:
            srv.ns(["nft", "delete", "table", fam, tab], check=False)
    drop_tunnels(srv)
    p = srv.ns(["ip", "-j", "rule", "show"], check=False)
    try:
        for rule in json.loads(p.stdout or "[]"):
            prio = rule.get("priority", 0)
            if (near := near_rule(rule)):
                srv.ns(["ip", "rule", "del", *near.split()], check=False)
            if config.RULE_PRIO_BASE < prio <= config.ADDR_PRIO_BASE + config.ADDR_MAX:
                srv.ns(["ip", "rule", "del", "priority", str(prio)], check=False)
            for lo, table, n in ((config.RULE_PRIO_BASE, config.TABLE_BASE, config.MAX_UPSTREAMS),
                                 (config.ADDR_PRIO_BASE, config.ADDR_TABLE_BASE, config.ADDR_MAX)):
                if lo < prio <= lo + n:         # туннель забрал свой маршрут с собой, а «некуда» оставалось до перезапуска контейнера
                    srv.ns(["ip", "route", "flush", "table", str(table + prio - lo)], check=False)
    except (ValueError, TypeError, AttributeError):
        pass


def guard_off(srv) -> None:
    """Снять стража с работающего входа: ip rule и таблицу его маршрутов, конец пары veth, записи соединений клиентов
    (flush_clients), и только потом таблицы nft. Повторно — безвредно.
    Порядок — без окна (проверка Х, Х1-04): записи соединений, начатых под стражем, держат его «нулевую» подмену адреса.
    Таблицы первыми — и до сброса записей пакеты потока клиента уходили с его адресом (стенд: 6–7 пакетов UDP за ~20 мс).
    Пока таблица стоит, всё, что маршрутизация повела не в связь, она отбрасывает; запись, начатая в эти миллисекунды, не
    подтверждается (пакет отброшен) — после сброса новые соединения идут уже обычной подменой входа."""
    for i in range(0, GUARD_PREFS):
        srv.ns(["ip", "rule", "del", "pref", str(GUARD_RT - i)], check=False)
    srv.ns(["ip", "route", "flush", "table", str(GUARD_RT)], check=False)
    srv.ns(["ip", "link", "del", VETH_NAME], check=False)
    flush_clients(srv)
    srv.ns(["nft", "delete", "table", "ip", GUARD_TABLE], check=False)
    srv.ns(["nft", "delete", "table", "ip6", GUARD_TABLE + "6"], check=False)


CTFLUSH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ctflush.py")


def flush_clients(srv) -> None:
    """Записи conntrack соединений клиентов во входе — прочь, когда устройство входа сменилось: страж встал (переезд —
    у контейнера, поставленного не панелью, записи с подменой адреса его NAT: в связи маршрутизатор такой адрес не
    пропустит) или снят (откат, удаление — записи с «нулевой» подменой стража: пакеты уходили бы с адресом клиента, и
    ответ не возвращался — стенд части 3 на тестовом VPS: соединение, которое клиент не прерывает, висело после отката
    больше 4 минут). Соединение начинается заново уже по новому пути. Подсеть клиентов — из конфига сервера."""
    from . import awgserver
    try:
        net = awgserver.parse(srv.read_file(srv.conf_path) or "").network
    except Exception:  # noqa: BLE001
        net = None
    if net is None:
        return
    srv.ns([sys.executable, CTFLUSH], input=json.dumps({"subnets": [str(net.network)]}), check=False, timeout=30)


def flush_dns(t, nets, timeout: int = 15) -> None:
    """Записи conntrack DNS клиентов этих подсетей (порт 53, UDP и TCP) в сети t — прочь: сменился тот, кто отвечает (панель
    остановлена с «Вернуть всё напрямую» или запущена, переключили «DNS на сервере»; Ч1б.03). NAT ядро решает один раз на
    соединение, а пересыльщик DNS (роутер за целой домашней сетью) спрашивает всегда с одного порта: без этого он шёл прежним
    путём, пока шлёт, — к программе, которой нет, или мимо неё и мимо выхода. Остальные соединения не трогаются. Звать после
    новых правил; не вышло — только строка в журнал."""
    nets = [str(n) for n in nets if n]
    if not nets or config.DRY_RUN:
        return
    try:
        t.ns([sys.executable, CTFLUSH], input=json.dumps({"subnets": nets, "dport": 53}), check=False, timeout=timeout)
    except Exception as e:  # noqa: BLE001
        log.warning("DNS connections of the clients keep their old way: %s", e)


def flush_exits(t, nets, marks, nat=(), timeout: int = 15) -> None:
    """Записи conntrack клиентов, шедших через выходы с этими метками и адресами туннелей (nat), — прочь: панель ушла (остановка с «Вернуть всё
    напрямую», удаление), и выходов больше нет (этап 3.1, часть 3г). NAT ядро решает один раз на соединение: звонок или чужой
    VPN (UDP) шёл бы дальше с прежней подменой — у выхода SOCKS5 с адресом клиента, у AmneziaWG с адресом туннеля — и молчал,
    пока приложение само не сделает паузу (стенд: больше минуты). Звать после снятия ip rule выходов."""
    nets = [str(n) for n in nets if n]
    if not nets or config.DRY_RUN:
        return
    try:
        t.ns([sys.executable, CTFLUSH], input=json.dumps({"subnets": nets, "marks": list(marks), "nat": list(nat)}), check=False,
             timeout=timeout)
    except Exception as e:  # noqa: BLE001
        log.warning("connections through the exits keep their old way: %s", e)


def flush_unnatted(t, subnet: str) -> None:
    """Записи conntrack клиентов **без подмены адреса** в только что запущенном маршрутизаторе — прочь (проверка Ф, Ф1-02).
    Docker до 28 даёт маршрутизатору прежний адрес оборудования, и вход шлёт ему трафик клиентов ещё до его правил: запись,
    сделанная в эти доли секунды, так и держит адрес клиента — поток уходил без подмены, ответ не возвращался, соединение
    висело. Звать после правил «до панели» и до туннелей выходов: тогда записей без подмены, кроме этих, в нём нет."""
    t.ns([sys.executable, CTFLUSH], input=json.dumps({"subnets": [subnet], "nonat": True}), check=False, timeout=30)


# --------------------------------------------------------------------------------- клиенты — только через маршрутизатор
# Защита на самом хосте (проверка Ф, Ф1-02): пакет с адресом клиента, который выходит из сетей Docker маршрутизатора
# наружу, — отказ. В работе таких нет вовсе: маршрутизатор подменяет адрес всему, что идёт не в связь и не в туннели
# выходов (nftgen, c_link_nat). Есть они, только когда маршрутизатор пересылает без своих правил: Docker до 28 после
# перезапуска даёт ему прежний адрес оборудования, и вход шлёт ему трафик клиентов за доли секунды до правил — мимо
# «Блокировать» и выходов, с адресом клиента (11–23 пакета на обновление). Таблица живёт на хосте, не в маршрутизаторе:
# переживает его перезапуск и остановку панели; убирает её только снятие устройства (dismantle). После перезагрузки до
# панели её нет — но тогда и окна нет: вход запускается заново и спрашивает маршрутизатор с нуля.
OUT_TABLE = "awgr_out"
_BR_RE = re.compile(r"[A-Za-z0-9_.-]{1,15}\Z")


def bridges_of(info: dict) -> list[str]:
    """Мосты Docker на хосте, через которые маршрутизатор выходит наружу (bridge, сети исходящих адресов), — по его
    `docker inspect`. Имя устройства: у сети bridge — из её настроек (docker0), у остальных — br-<12 знаков Id>."""
    from . import system
    out = set()
    for name, nw in ((info.get("NetworkSettings") or {}).get("Networks") or {}).items():
        if name == config.LINK_NAME:
            continue
        try:
            net = system.docker_get(f"/networks/{urllib.parse.quote(nw.get('NetworkID') or name)}") or {}
        except system.SysError:
            continue
        if net.get("Driver") != "bridge":
            continue
        dev = (net.get("Options") or {}).get("com.docker.network.bridge.name") or \
            (f"br-{net['Id'][:12]}" if net.get("Id") else "")
        if _BR_RE.match(dev):
            out.add(dev)
    return sorted(out)


def outguard_ruleset(subnets, bridges) -> str:
    """Таблица хоста: из мостов маршрутизатора наружу (не в другой его мост) с адресом клиента — отказ."""
    nets = ", ".join(sorted({str(ipaddress.ip_network(str(s), strict=False)) for s in subnets}))
    br = ", ".join(f'"{b}"' for b in sorted(set(bridges)) if _BR_RE.match(b))
    return (f"table inet {OUT_TABLE}\ndelete table inet {OUT_TABLE}\ntable inet {OUT_TABLE} {{\n"
            "\tchain c_out {\n\t\ttype filter hook forward priority filter - 5; policy accept;\n"
            f"\t\tiifname {{ {br} }} oifname != {{ {br} }} ip saddr {{ {nets} }} counter drop\n\t}}\n}}\n")


def _host_nft(args: list[str], text: str | None = None, check: bool = False):
    from . import system
    return system.run(["nsenter", "-t", "1", "-n", "--", "nft", *args], input=text, check=check, timeout=15)


def outguard_present() -> bool:
    return _host_nft(["list", "table", "inet", OUT_TABLE]).returncode == 0


def outguard_apply(subnets, bridges) -> None:
    _host_nft(["-f", "-"], outguard_ruleset(subnets, bridges), check=True)


def outguard_drop() -> None:
    try:
        _host_nft(["delete", "table", "inet", OUT_TABLE])
    except (OSError, subprocess.TimeoutExpired) as e:
        log.info("host table %s: %s", OUT_TABLE, e)


def input_dir(name: str) -> str | None:
    """Папка сервера входа на диске хоста (свой контейнер: том с конфигом) — путь из сети панели (pid хоста). Нет такой
    папки (контейнер, поставленный не панелью, держит конфиг внутри себя) — None."""
    from . import system
    info = system.docker_get(f"/containers/{urllib.parse.quote(name)}/json") or {}
    for m in info.get("Mounts") or []:
        if m.get("Destination") == config.AWG_DIR and m.get("Type") == "bind" and m.get("Source"):
            return os.path.join("/proc/1/root", m["Source"].lstrip("/"))
    return None


def dismantle(name: str | None, srv=None, hold: tuple[str, str] | None = None, restart: bool = True,
              strict: bool = False, stop: bool = False) -> list[str]:
    """Снять устройство 1.27.0: всё снова в контейнере AmneziaWG, как до маршрутизатора. Откат ниже 1.27.0 (app.leave:
    hold — правила «до панели» прежнего вида, их и IPv6) и удаление панели или переход в режим хоста (hold=None: без
    панели вход ничего не блокирует).
    name — контейнер AmneziaWG (может не работать), srv — его ContainerTarget, если работает. Порядок — без пакетов мимо:
    сначала правила во вход (выходы — блок, «Напрямую» — его NAT), потом стража прочь; маршрутизатор — последним. Свой вход
    (наш start.sh) — без файла стража, с файлом правил «до панели» (откат) или без него (удаление), и перезапуск: со
    стражем он сам не делает NAT, после перезапуска start.sh идёт прежним путём. Контейнер, поставленный не панелью,
    делает NAT сам — перезапуск ему не нужен. Входы SOCKS5 (этап 2.4, часть 3в) и WireGuard (этап 2.2) — первыми и
    целиком (socksbox.remove, wginput.remove): прежняя версия и жизнь без панели их не знают, а у входа SOCKS5 — открытый
    порт, на котором программа принимает логины, а вошедшим идти некуда; не убрался — откат (strict) не идёт дальше,
    удаление и режим хоста идут (их установщик снимет его сам, router_down). stop — удаление «убрать и сервер» (этап 2.4, часть 6б2, Н22): свой
    вход не перезапускается, а останавливается, и раньше, чем снят страж, — его сейчас же уберёт установщик. → что сделано, строками для установщика."""
    from . import socksbox, system, wginput
    q = urllib.parse.quote
    done = []
    # открытый порт — первым: пока он слушает, программа входа принимает логины, а вошедшим без маршрутизатора идти некуда
    for remove, what in ((socksbox.remove, f"the SOCKS5 input {config.SOCKS_NAME}"),
                         (wginput.remove, f"the WireGuard input {config.WG_NAME}")):
        try:
            done += remove()
        except (system.SysError, OSError) as e:
            if strict:
                raise
            done.append(f"{what} could not be removed: {e}")
    own = bool(srv is not None and srv.guard_capable())
    d = input_dir(name) if name else None
    iface = srv.iface if srv is not None else "awg0"
    if stop and own:
        # удаление «убрать и сервер» (этап 2.4, часть 6б2, Н22): свой вход уходит вместе с панелью — и останавливается первым, пока
        # на нём страж. Запущенный без стража (обновление с 1.26.0: страж встал на работающий) он делает NAT и сам: страж прочь — и
        # клиенты шли мимо «Блокировать» и выходов, пока вход не остановят после маршрутизатора (стенд этапа 3.1, части 3г: 0,25 с на
        # машине GitHub, до секунды на тестовом VPS). Не остановился — ошибка: страж остаётся, установщик повторит
        system.docker_api("POST", f"/containers/{q(name)}/stop?t=3", timeout=60)
        done.append(f"{name} is stopped: it goes with the panel")
        srv = None                          # его сети больше нет: снимать в ней нечего, файлы — ниже
    if srv is not None:
        if hold:
            # правила «до панели» — раньше уборки прежних таблиц: они заменяют таблицу панели одной транзакцией (delete и
            # новая — вместе), окна «без правил» нет. Уборка первой оставляла вход на миг без всяких правил: под стражем
            # это не видно (клиенты всё равно идут в маршрутизатор), а вход без стража — новая панель после обновления с
            # 1.26.0 не запустилась, во входе ещё правила прежней — на эти миллисекунды пускал клиентов своим NAT мимо
            # выходов (стенд исправлений Ф, Ф2-07: 27 пакетов к сайту за «Блокировать»)
            from .engine.common import RUN_DIR
            os.makedirs(RUN_DIR, exist_ok=True)
            for text, fn in ((hold[0], "leave-hold.nft"), (hold[1], "leave-hold6.nft")):
                path = os.path.join(RUN_DIR, fn)
                with open(path, "w") as f:
                    f.write(text)
                srv.ns(["nft", "-f", path], check=fn == "leave-hold.nft", timeout=60)
            clean_input(srv, keep=(("ip", config.NFT_TABLE), ("ip6", "awgr6")))
            done.append(f"the panel's rules «before the panel» are back in {name}")
        else:
            clean_input(srv)
        guard_off(srv)                      # и записи соединений клиентов — прочь (flush_clients)
        done.append(f"the guard of {name} is off")
    if d:
        for n in (GUARD_NAME, GUARD6_NAME):
            try:
                os.unlink(os.path.join(d, n.format(iface=iface)))
            except FileNotFoundError:
                pass
        if hold and own:
            # свой вход после перезапуска (и после пересоздания старым установщиком) ставит их сам, до сервера
            srv.write_file(os.path.join(srv.dir, system.HOLD_NAME.format(iface=iface)), hold[0], 0o600)
            srv.write_file(os.path.join(srv.dir, system.HOLD6_NAME.format(iface=iface)), hold[1], 0o600)
        elif hold and srv is None:
            # свой вход, который не поднялся (откат, проверка Ф, Ф2-02): файлом — на диске хоста. Его поставит start.sh
            # прежней версии, когда установщик запустит или пересоздаст этот вход
            for text, n in ((hold[0], system.HOLD_NAME), (hold[1], system.HOLD6_NAME)):
                path = os.path.join(d, n.format(iface=iface))
                fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w") as f:
                    f.write(text)
                os.replace(path + ".tmp", path)
        elif not hold:
            for n in (system.HOLD_NAME, system.HOLD6_NAME):
                try:
                    os.unlink(os.path.join(d, n.format(iface=iface)))
                except FileNotFoundError:
                    pass
    link = system.docker_get(f"/networks/{q(config.LINK_NAME)}")
    foreign = bool(link) and not link_ours(link)        # чужая сеть с этим именем — не наша: ни входов из неё, ни её саму (Я1б.14)
    if name and not foreign:
        try:
            system.docker_api("POST", f"/networks/{q(config.LINK_NAME)}/disconnect",
                              body={"Container": name, "Force": True})
        except system.SysError as e:
            log.info("link network: disconnect %s: %s", name, e)
    if (info := system.docker_get(f"/containers/{q(config.ROUTER_NAME)}/json")):
        tunnels_off(info)
        system.docker_api("DELETE", f"/containers/{q(config.ROUTER_NAME)}?force=1", timeout=60)
        done.append(f"the router container {config.ROUTER_NAME} is removed")
    try:
        system.docker_api("DELETE", f"/volumes/{q(ROUTER_VOLUME)}", timeout=30)
    except system.SysError as e:
        log.info("router volume: %s", e)
    info = None if foreign else system.docker_get(f"/networks/{q(config.LINK_NAME)}")
    if info:
        drop_docker_link(info, "the router is gone")
        done.append(f"the link network {config.LINK_NAME} is removed")
    try:
        os.unlink(LINK_MARK)
    except FileNotFoundError:
        pass
    from . import inaddr
    done += inaddr.drop()                   # свои порты входящих адресов (этап 4): вели прямо во вход; ворота на них — до этого места
    system.gate_open(always=True)
    if restart and own and not stop:
        system.docker_api("POST", f"/containers/{q(name)}/restart?t=3", timeout=60)
        done.append(f"{name} is restarted: it does its own NAT again")
    # без маршрутизатора защита хоста ни к чему — но только когда свой вход снова делает NAT сам: со снятым стражем и до
    # перезапуска он своей подмены не делает, а мост у него с маршрутизатором общий (docker0) — без защиты пакеты клиентов
    # уходили с их адресом (проверка Х, Х1-04)
    outguard_drop()
    return done
