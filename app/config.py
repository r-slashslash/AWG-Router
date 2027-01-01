"""Настройки из переменных окружения."""
import os
import re
import sys


def _bool(name: str, default: bool = False) -> bool:
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


def _num(name: str, default: int, lo: int = 1, hi: int = 65535) -> int:
    """Число из .env. Стёрли его или написали слово — панель не запускалась вовсе и перезапускалась по кругу, а RECONCILE_INTERVAL=0
    занимал ядро целиком (Я8б.14). Теперь — значение по умолчанию и строка в журнале контейнера; пусто — значит, не задано."""
    v = os.environ.get(name, "").strip()
    if not v:
        return default
    if re.fullmatch(r"[0-9]{1,9}", v) and lo <= int(v) <= hi:
        return int(v)
    return _wrong(name, v, default)


def _wrong(name: str, v: str, default):
    print(f"{name}={v[:40]!r} in .env is not valid: {default} is used", file=sys.stderr, flush=True)   # вывод модулей читает установщик
    return default


DATA_DIR = os.environ.get("DATA_DIR", "/data")
DRY_RUN = _bool("DRY_RUN")

# Где сервер AWG: auto (контейнер Amnezia, если есть, иначе хост) | container | host
AWG_MODE = os.environ.get("AWG_MODE", "auto").strip().lower() or "auto"
# Каталог конфигов AWG на хосте (режим host)
HOST_AWG_DIR = os.environ.get("HOST_AWG_DIR", "/etc/amnezia/amneziawg")
# Создать сервер на хосте при первом запуске (ставит установщик): UDP-порт
AWG_INIT_PORT = _num("AWG_INIT_PORT", 0, lo=0)
AWG_INIT_SUBNET = os.environ.get("AWG_INIT_SUBNET", "10.8.1.0/24")

# Адрес сервера для клиентских конфигов и сертификата (IP или домен)
PUBLIC_HOST = os.environ.get("PUBLIC_HOST", "").strip()

# HTTPS панели: letsencrypt | selfsigned | off
TLS_MODE = os.environ.get("TLS_MODE", "off").strip().lower() or "off"
TLS_DOMAIN = os.environ.get("TLS_DOMAIN", "").strip()       # пусто = PUBLIC_HOST
ACME_EMAIL = os.environ.get("ACME_EMAIL", "").strip()
ACME_SERVER = os.environ.get("ACME_SERVER", "https://acme-v02.api.letsencrypt.org/directory")
ACME_HTTP_PORT = _num("ACME_HTTP_PORT", 80)
# Корень файловой системы хоста, как его видит панель (pid: host). Пусто — свой корень (демо, тесты)
HOST_ROOT = os.environ.get("HOST_ROOT", "" if DRY_RUN else "/proc/1/root").rstrip("/")

# Контейнер Amnezia: пусто = автопоиск (amnezia-awg2, затем amnezia-awg)
AWG_CONTAINER = os.environ.get("AWG_CONTAINER", "").strip()
# Каталог конфигов внутри контейнера Amnezia
AWG_DIR = os.environ.get("AWG_DIR", "/opt/amnezia/awg")
# Имя интерфейса сервера: пусто = по имени .conf (awg0 / wg0)
AWG_IFACE = os.environ.get("AWG_IFACE", "").strip()

DOCKER_SOCK = os.environ.get("DOCKER_SOCK", "/var/run/docker.sock")
# Файл сокета у панели смонтирован поштучно (docker-compose.yml): Docker пересоздал его на хосте (обновление пакета, перезапуск
# docker.socket), а контейнеры пережили это (live-restore) — у панели остался мёртвый. Живой — через корень PID 1 (pid: host)
DOCKER_SOCK_MOUNT = "/var/run/docker.sock"
DOCKER_SOCK_HOST = "/proc/1/root/run/docker.sock"

# Режим контейнера с 1.27.0 (вариант Б, этап 2.1): всё, что решает, куда идёт трафик клиентов (правила, выходы, DNS на
# сервере, посредник, очереди скорости, учёт, сети исходящих адресов), — в своём контейнере-маршрутизаторе; контейнер
# AmneziaWG — вход: сервер, его порт и страж. Связь — внутренняя сеть Docker вида macvlan (routernet.py).
ROUTER_NAME = os.environ.get("AWGR_ROUTER_NAME", "awg-router-net").strip() or "awg-router-net"
# образ маршрутизатора и входа WireGuard (в нём nft, ip, iptables и скрипты запуска router.sh и start.sh) под своим именем:
# приложение AmneziaVPN называет свой образ тоже amnezia-awg2 и пересоздаёт свой контейнер по этому имени — с нашим образом
# под ним оно запустило бы наш start.sh вместо своего (установщик ставит тег awg-router-net, свой контейнер — и amnezia-awg2).
# Этап 2.5 — один образ на всё: это тот же образ, что у панели и входа SOCKS5 (SOCKS_IMAGE), под своим тегом — его ставит
# установщик, когда маршрутизатору и серверам пора на новый образ; у образа нет своей точки входа — её называет каждое тело
# создания (routernet.router_body, wginput.create_body)
ROUTER_IMAGE = os.environ.get("AWGR_ROUTER_IMAGE", "awg-router-net").strip() or "awg-router-net"
LINK_NAME = os.environ.get("AWGR_LINK_NAME", "awgr-link").strip() or "awgr-link"
# Вход обычного WireGuard (1.27.0, этап 2.2): свой контейнер рядом с контейнером AmneziaWG, его создаёт и ведёт панель
# (wginput.py). Имя окончательное (журнал 2026-12-06): рядом с awg-router (панель) и awg-router-net (маршрутизатор).
# Интерфейс сервера — awgw0, а не wg0: на хосте (режим хоста, этап 2.2, часть 3) wg0 часто уже чей-то
WG_NAME = os.environ.get("AWGR_WG_NAME", "awg-router-wg").strip() or "awg-router-wg"
WG_IFACE = "awgw0"
# папка сервера WireGuard внутри его контейнера (на хосте — <папка установки>/awg-server/wg); AWGR_WG_HOST_DIR — путь на
# хосте задан явно (тесты; без него — по метке Compose панели, selfupdate.host_dir)
WG_DIR = "/opt/amnezia/wg"
WG_HOST_DIR = os.environ.get("AWGR_WG_HOST_DIR", "").strip()
# Вход SOCKS5 (1.27.0, этап 2.4; С23): свой контейнер из образа панели (программа входа — app.socksinput), его создаёт и ведёт
# панель (socksbox.py). Папка на хосте — <папка установки>/awg-server/socks (AWGR_SOCKS_HOST_DIR — явно: тесты); в контейнер
# — только её подпапка run (SOCKS_DIR): файл настроек программы, сокет управления, журнал, файл стража
SOCKS_NAME = os.environ.get("AWGR_SOCKS_NAME", "awg-router-socks").strip() or "awg-router-socks"
SOCKS_DIR = "/opt/awgr-socks"
SOCKS_HOST_DIR = os.environ.get("AWGR_SOCKS_HOST_DIR", "").strip()
# образ входа — образ панели (тег, который ставит установщик; новый образ при обновлении — вход пересоздаётся); с этапа 2.5 —
# один образ на всё, ROUTER_IMAGE — его же другой тег
SOCKS_IMAGE = os.environ.get("AWGR_SOCKS_IMAGE", "awg-router:latest").strip() or "awg-router:latest"
# пользователь, под которым работает программа входа после стража (socksstart): без прав root и без возможностей ядра — на
# открытом порту; свой номер, а не nobody: сокет управления и предел каналов ядра (pipe-user-pages) — только её
SOCKS_UID = 39_180
# режим хоста (этап 2.4, часть 3в2): «кабель» входа SOCKS5 к хосту — пара veth от панели; конец на хосте — интерфейс клиентов
# этого входа (правила панели «от клиентов», учёт, очереди скорости). Имя — awg<буква>…: иначе shaping.ifb_of не даст ему ifb
# отдачи (awgqs0); не awgr* — так называются туннели выходов
SOCKS_IFACE = "awgs0"

# userspace (amneziawg-go, по умолчанию) или kernel (модуль amneziawg на хосте)
# туннели к выходам: auto — выходы AmneziaWG тем же, чем сервер (модуль ядра или amneziawg-go), выходы WireGuard — на
# WireGuard ядра; go — все на amneziawg-go, kernel — все в ядре, не глядя на сервер
EXIT_ENGINE = os.environ.get("EXIT_ENGINE", "").strip().lower() or "auto"
if EXIT_ENGINE not in ("auto", "go", "kernel"):
    EXIT_ENGINE = _wrong("EXIT_ENGINE", EXIT_ENGINE, "auto")

PANEL_HOST = os.environ.get("PANEL_HOST", "0.0.0.0")
PANEL_PORT = _num("PANEL_PORT", 8080)
PANEL_PASSWORD = os.environ.get("PANEL_PASSWORD", "")
# Секретный префикс URL, например /my-secret-path
PANEL_BASE_PATH = "/" + os.environ.get("PANEL_BASE_PATH", "").strip("/")
if PANEL_BASE_PATH == "/":
    PANEL_BASE_PATH = ""

# Команда SSH-туннеля в боте (панель только через SSH): кто входит и порт сервера SSH, если не 22. Их пишет
# install.sh (ssh_user, ssh_port) в .env; непохожее на имя пользователя или порт — как без них (root, 22)
SSH_USER = os.environ.get("SSH_USER", "").strip()
if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9._-]{0,31}", SSH_USER):
    SSH_USER = "root"
SSH_PORT = os.environ.get("SSH_PORT", "").strip()
SSH_PORT = int(SSH_PORT) if SSH_PORT.isdigit() and 0 < int(SSH_PORT) < 65536 and int(SSH_PORT) != 22 else 0

RECONCILE_INTERVAL = _num("RECONCILE_INTERVAL", 10, hi=86400)

# Нумерация служебных объектов
IFACE_PREFIX = "awgr"          # awgr1, awgr2 ...
TABLE_BASE = 2000              # таблица маршрутизации = 2000 + N
MARK_BASE = 0x2000             # fwmark = 0x2000 + N
RULE_PRIO_BASE = 20000         # приоритет ip rule = 20000 + N
# «к подсетям клиентов — основная таблица»: раньше правил выходов, пока есть выход SOCKS5 (engine/sox.py): в его таблице всё —
# «этот сервер», и обратная проверка адреса клиента (ядро делает её с меткой пакета: src_valid_mark) отбрасывала бы всё подряд
RULE_PRIO_CLIENTS = 19990
MARK_BLOCK = 0xB10C
NFT_TABLE = "awgr"
MAX_UPSTREAMS = 200
# «Напрямую» с дополнительного исходящего адреса номер K (1.25.0): метка ADDR_MARK_BASE + K → ip rule
# ADDR_PRIO_BASE + K → таблица ADDR_TABLE_BASE + K (маршрут по умолчанию с этим адресом отправителя; на хосте —
# и подмена адреса в цепочке c_addr_nat, в контейнере — через сеть Docker адреса). K = 1 … srcaddr.OUT_HOSTS_MAX (16).
# Метки — младшие 16 бит, рядом с метками выходов 0x20xx; на пакете целиком, без лишних битов (ip rule сравнивает всё)
ADDR_MARK_BASE = 0x2100
ADDR_TABLE_BASE = 2300
ADDR_PRIO_BASE = 20300
ADDR_MAX = 16
# Правила по доменам (sniproxy.py): порт на адресе сервера в туннеле, куда
# nftables перенаправляет TCP 80/443 клиентов с такими правилами
SNI_PROXY_PORT = _num("SNI_PROXY_PORT", 10443)
# Свои выходы SOCKS5 (socksout.py): порты программы на 127.0.0.1 в сети цели — у каждого выхода свой и ещё по одному на пару
# «выход, ограничение скорости правила». Занят другой программой (режим хоста) — берётся следующий
SOX_PORTS = range(10500, 12500)
SNIFF_MARK = 0xD000            # пакет клиента → в sniproxy.py
SNIFF_OUT_BASE = 0xD100        # соединения sniproxy.py: метка = база + номер политики клиента
DIRECT_CT_MARK = 0x2000        # метка в conntrack у такого соединения «напрямую» (MARK_BASE: выхода с номером 0 не бывает)
# QUIC по имени (sniproxy.py, очередь ядра): номер очереди и метки вердикта
QUIC_QUEUE = 2310
QUIC_PASS_MARK = 0xE100        # сайт не из правил: дальше обычные правила политики
QUIC_DIRECT_MARK = 0xE101      # сайт из правила «напрямую»: метка без ip rule — основная таблица
QUIC_CT_BIT = 0x40000000       # в ct mark: решение по имени уже принято, остальные пакеты берут его
# Учёт трафика по правилам (1.24.0): номер правила в политике клиента — метка соединения в conntrack (ct label N:
# бит N), «По умолчанию» — RULE_DEFAULT_SLOT. QUIC, разобранный по имени, несёт номер правила+1 в битах
# QUIC_SLOT_MASK метки вердикта: цепочка q_lab ставит по нему метку соединения и снимает эти биты до маршрутизации
RULE_DEFAULT_SLOT = 63
# Правил в одном списке (общие, свои правила клиента) не больше: номер правила + 1 должен влезать в 6 бит QUIC_SLOT_MASK
# вердикта QUIC и не доходить до RULE_DEFAULT_SLOT — иначе бит переполнится в QUIC_CT_BIT, и QUIC уйдёт мимо выхода
MAX_RULES = 50
QUIC_SLOT_MASK = 0x3F000000
QUIC_SLOT_SHIFT = 24
# Ограничение скорости правила (1.24.0): у соединения правила с ограничением j ещё метки conntrack RULE_LIM_BASE + j
# и RULE_LIM_ANY («есть ограничение»: остальной трафик проверяется одной строкой). Ограничивает общий для обеих
# сторон «limit» nftables там, куда пакеты приходят: от клиента и из сети — и у транзитных, и у соединений
# sniproxy.py. Посредник передаёт номер ограничения в метке своих сокетов, вердикт QUIC — в метке вердикта:
# (j + 1) << RULE_LIM_SHIFT в битах RULE_LIM_MASK; цепочки rl_lab и q_lab ставят по ним метку соединения и снимают
# эти биты до маршрутизации
RULE_LIM_BASE = 64
RULE_LIM_MAX = 63                # j = 0…62
RULE_LIM_ANY = 127
RULE_LIM_MASK = 0x00FF0000
RULE_LIM_SHIFT = 16
# Сокет посредника без своей метки (к клиенту, «напрямую») с номером ограничения: младшие 16 бит —
# эта служебная метка, а не 0. Цепочки вывода (rl_lab) и защита c_guard_post смотрят только на метки панели (выход,
# политика, эта): на сервере «на хосте» те же биты 0x00FF0000 занимают чужие программы — Tailscale (0x40000, 0x80000)
RULE_LIM_TAG = 0xE1F0
# Младшие 16 бит меток панели, у которых могут быть биты номера ограничения (метки сокетов посредника): выходы
# MARK_BASE + N, исходящие адреса ADDR_MARK_BASE + K (1.25.0), политики sniproxy.py, RULE_LIM_TAG. Другие метки с
# этими битами — чужие, их не трогаем
RULE_LIM_OWN = (f"{MARK_BASE:#x}-{MARK_BASE + 0xFF:#x}, {ADDR_MARK_BASE + 1:#x}-{ADDR_MARK_BASE + ADDR_MAX:#x}, "
                f"{SNIFF_OUT_BASE:#x}-{QUIC_PASS_MARK - 1:#x}, {RULE_LIM_TAG:#x}")
